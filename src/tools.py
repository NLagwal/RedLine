"""Mid-call safety tools: PII redaction, watermarked SMS, DTMF traps, voice swap."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from .scenarios import DRILL_PREFIX, Scenario

logger = logging.getLogger("redline.tools")

# ── PII redaction ──────────────────────────────────────────────────────────

_REDACTED = "[REDACTED]"
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_PASSWORD_RE = re.compile(
    r"(?i)\b(password|passcode|passwd|pwd|secret)\b(\s*(?:is|:|=)?\s*)([^\s,;]+)"
)
_PIN_CONTEXT_RE = re.compile(
    r"(?i)\b(pin|otp|one[- ]time code|verification code|code|token)\b"
    r"(\s*(?:is|:|=)\s*|\s+is\s+)(\d{4,8})\b"
)
_LONG_NUMBER_RE = re.compile(r"\b\d{6,}\b")
_SEPARATED_NUMBER_RE = re.compile(r"(?<![\w+])\+?\d[\d\s().-]{5,}\d(?![\w])")


def _scrub_separated_number(match: re.Match[str]) -> str:
    candidate = match.group(0)
    digit_count = sum(1 for ch in candidate if ch.isdigit())
    if digit_count >= 7:
        return "[REDACTED_NUMBER]"
    return candidate


def redact_pii(text: str | None) -> str:
    """Scrub passwords, credit cards, SSNs, codes and sensitive numbers.

    Applied before logging, persisting to memory, or streaming transcripts to
    the dashboard. Idempotent-safe: placeholders contain no digits.
    """
    if not text:
        return ""
    cleaned = str(text)
    cleaned = _SSN_RE.sub("[REDACTED_SSN]", cleaned)
    cleaned = _CARD_RE.sub("[REDACTED_CARD]", cleaned)
    cleaned = _PASSWORD_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", cleaned)
    cleaned = _PIN_CONTEXT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", cleaned)
    cleaned = _LONG_NUMBER_RE.sub("[REDACTED_NUMBER]", cleaned)
    cleaned = _SEPARATED_NUMBER_RE.sub(_scrub_separated_number, cleaned)
    return cleaned


# ── Watermarked trap SMS ───────────────────────────────────────────────────


def build_drill_sms(scenario: Scenario, code: str) -> str:
    """Build a watermarked mid-call trap SMS for the scenario."""
    body = scenario.render_sms(code)
    if not body:
        return ""
    if not body.startswith(DRILL_PREFIX):
        body = f"{DRILL_PREFIX} — DO NOT SHARE REAL INFO] {body}"
    return body


def is_watermarked_drill_sms(body: str | None) -> bool:
    return bool(body) and body.startswith(DRILL_PREFIX)


@dataclass
class SendResult:
    ok: bool
    sid: str | None = None
    dry_run: bool = False
    error: str | None = None


class SMSSender:
    """Send SMS through Twilio REST, or simulate in dry-run mode."""

    def __init__(self, settings: Any):
        self.settings = settings

    async def send(self, to: str, body: str) -> SendResult:
        if self.settings.dry_run:
            return SendResult(ok=True, sid="SM_DRY_RUN", dry_run=True)

        from twilio.rest import Client

        settings = self.settings

        def _send() -> str:
            client = Client(settings.twilio_account_sid, settings.twilio_auth_token)
            message = client.messages.create(
                to=to,
                from_=settings.twilio_phone_number,
                body=body,
            )
            return str(message.sid)

        try:
            sid = await asyncio.to_thread(_send)
            return SendResult(ok=True, sid=sid)
        except Exception as exc:  # noqa: BLE001 - delivery failures are reported, never crash a call
            logger.warning("Drill SMS delivery failed (%s)", type(exc).__name__)
            return SendResult(ok=False, error=type(exc).__name__)


@dataclass
class TrapDelivery:
    trap_type: str
    sms_body: str = ""
    sms_sent: bool = False
    sms_sid: str | None = None
    dry_run: bool = False
    error: str | None = None


class TrapExecutor:
    """Fires a scenario's mid-call trap (watermarked SMS or pure DTMF)."""

    def __init__(self, sms_sender: Any):
        self.sms_sender = sms_sender

    async def fire(self, scenario: Scenario, to_number: str, code: str | None) -> TrapDelivery:
        if scenario.trap_type in ("sms_otp", "sms_token"):
            sms_body = build_drill_sms(scenario, code or "")
            result = await self.sms_sender.send(to_number, sms_body)
            return TrapDelivery(
                trap_type=scenario.trap_type,
                sms_body=sms_body,
                sms_sent=result.ok,
                sms_sid=result.sid,
                dry_run=result.dry_run,
                error=result.error,
            )
        return TrapDelivery(trap_type=scenario.trap_type)


# ── ConversationRelay live controls ────────────────────────────────────────


def build_voice_swap_config(
    voice_id: str,
    *,
    tts_provider: str = "Google",
    language: str = "en-US",
) -> dict[str, Any]:
    """Build a ConversationRelay ``config`` message that swaps the active voice."""
    return {
        "type": "config",
        "language": {
            "code": language,
            "ttsProvider": tts_provider,
            "voice": voice_id,
        },
    }


def build_chime_play_message(url: str) -> dict[str, Any]:
    """Build a ConversationRelay ``play`` message for the mask-drop chime."""
    return {
        "type": "play",
        "source": url,
        "loop": 1,
        "preemptible": True,
        "interruptible": False,
    }


async def send_relay_message(voice_channel: Any, conversation_id: str, payload: dict[str, Any]) -> bool:
    """Send a raw JSON message on a conversation's ConversationRelay socket."""
    try:
        websocket = voice_channel.get_websocket(conversation_id)
    except Exception:  # noqa: BLE001
        websocket = None
    if websocket is None:
        return False
    try:
        await websocket.send_text(json.dumps(payload))
        return True
    except Exception as exc:  # noqa: BLE001 - socket may have closed mid-call
        logger.debug("Could not send ConversationRelay message (%s)", type(exc).__name__)
        return False


async def swap_to_coach_voice(
    voice_channel: Any,
    conversation_id: str,
    *,
    coach_voice_id: str,
    tts_provider: str = "Google",
    language: str = "en-US",
) -> bool:
    """Send a live ConversationRelay ``config`` message switching to the coach voice."""
    payload = build_voice_swap_config(
        coach_voice_id,
        tts_provider=tts_provider,
        language=language,
    )
    return await send_relay_message(voice_channel, conversation_id, payload)


async def play_mask_drop_chime(
    voice_channel: Any,
    conversation_id: str,
    chime_url: str,
) -> bool:
    """Play the mask-drop chime over ConversationRelay when a public URL is set."""
    if not chime_url:
        return False
    return await send_relay_message(
        voice_channel,
        conversation_id,
        build_chime_play_message(chime_url),
    )
