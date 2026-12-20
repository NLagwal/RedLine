"""Typed configuration loader for RedLine.

All environment access is centralised here so runtime code never reads raw
``os.environ`` values directly and tests can build deterministic Settings
objects without touching the process environment.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator, model_validator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = PROJECT_ROOT / "static"

_PHONE_STRIP_RE = re.compile(r"[\s\-().]")


class SettingsError(RuntimeError):
    """Raised when required RedLine environment configuration is missing."""


def normalize_phone(value: str | None) -> str:
    """Normalize a phone number to a compact E.164-ish string."""
    if not value:
        return ""
    return _PHONE_STRIP_RE.sub("", str(value).strip())


def is_valid_e164(value: str | None) -> bool:
    """Validate a normalized E.164 number (``+`` followed by 8-15 digits)."""
    if not value:
        return False
    return bool(re.fullmatch(r"\+[1-9]\d{7,14}", value))


def _split_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return int(raw.strip())


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return float(raw.strip())


class Settings(BaseModel):
    """Resolved RedLine runtime settings."""

    # Twilio credentials / routing
    twilio_account_sid: str = ""
    twilio_auth_token: str = ""
    twilio_api_key: str = ""
    twilio_api_secret: str = ""
    twilio_phone_number: str = ""
    twilio_phone_numbers: list[str] = Field(default_factory=list)
    twilio_region: str | None = None
    voice_public_domain: str = "localhost:8000"

    # Conversation Orchestrator / Memory
    twilio_conversation_configuration_id: str | None = None
    twilio_memory_store_sid: str | None = None
    memory_trait_groups: list[str] | None = None

    # Safety
    allowed_test_numbers: list[str] = Field(default_factory=list)
    extra_safe_words: list[str] = Field(default_factory=list)

    # Gemini
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    llm_max_output_tokens: int = 120
    llm_temperature: float = 0.9

    # ConversationRelay tuning
    tts_provider: str = "Google"
    attacker_voice_id: str = "en-US-Neural2-D"
    coach_voice_id: str = "en-US-Neural2-C"
    language: str = "en-US"
    transcription_provider: str = "Deepgram"
    speech_model: str = "flux"
    eot_threshold: float = 0.65
    speech_timeout: int = 1500
    interruptible: str = "any"
    ignore_backchannel: bool = True
    echo_prompt_filtering: bool = True
    application_reconnect: bool = True
    turn_detection: bool = True
    dtmf_detection: bool = True

    # Runtime / local fallback
    sqlite_path: str = str(PROJECT_ROOT / "data" / "redline.db")
    dry_run: bool = False
    trap_after_turns: int = 1
    static_dir: str = str(STATIC_DIR)
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    model_config = {"extra": "forbid"}

    @field_validator("voice_public_domain", mode="before")
    @classmethod
    def _clean_domain(cls, value: Any) -> str:
        if value is None:
            return "localhost:8000"
        text = str(value).strip()
        for scheme in ("https://", "http://", "wss://", "ws://"):
            if text.lower().startswith(scheme):
                text = text[len(scheme) :]
                break
        return text.rstrip("/") or "localhost:8000"

    @field_validator("twilio_conversation_configuration_id", "twilio_memory_store_sid", "twilio_region", "gemini_api_key", mode="before")
    @classmethod
    def _blank_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("twilio_phone_numbers", "allowed_test_numbers", mode="before")
    @classmethod
    def _normalize_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            items = _split_csv(value)
        else:
            items = list(value)
        normalized: list[str] = []
        for item in items:
            normalized_item = normalize_phone(str(item))
            if normalized_item and normalized_item not in normalized:
                normalized.append(normalized_item)
        return normalized

    @model_validator(mode="after")
    def _normalize_phone_set(self) -> Settings:
        default = normalize_phone(self.twilio_phone_number)
        numbers = list(self.twilio_phone_numbers)
        if default and default not in numbers:
            numbers.insert(0, default)
        if not default and numbers:
            default = numbers[0]
        self.twilio_phone_number = default
        self.twilio_phone_numbers = numbers
        return self

    @property
    def voice_callback_domain(self) -> str:
        return self.voice_public_domain

    @property
    def chime_url(self) -> str:
        return f"https://{self.voice_public_domain}/static/mask-drop-chime.mp3"

    @classmethod
    def from_env(cls, *, load_env_file: bool = True) -> Settings:
        """Load settings from environment variables (optionally from ``.env``)."""
        if load_env_file:
            load_dotenv(override=False)

        required = {
            "TWILIO_ACCOUNT_SID": os.environ.get("TWILIO_ACCOUNT_SID", "").strip(),
            "TWILIO_AUTH_TOKEN": os.environ.get("TWILIO_AUTH_TOKEN", "").strip(),
            "TWILIO_API_KEY": os.environ.get("TWILIO_API_KEY", "").strip(),
            "TWILIO_API_SECRET": os.environ.get("TWILIO_API_SECRET", "").strip(),
        }
        missing = [key for key, value in required.items() if not value]
        if missing:
            raise SettingsError(
                "Missing required Twilio environment variables: " + ", ".join(missing) +
                ". Copy .env.example to .env and fill them in."
            )

        phone_numbers = _split_csv(os.environ.get("TWILIO_PHONE_NUMBERS"))
        default_phone = os.environ.get("TWILIO_PHONE_NUMBER", "").strip()
        if not default_phone and phone_numbers:
            default_phone = phone_numbers[0]
        if not default_phone:
            raise SettingsError(
                "Set TWILIO_PHONE_NUMBER (or TWILIO_PHONE_NUMBERS) to a voice/SMS-capable Twilio number."
            )

        trait_groups_raw = os.environ.get("TWILIO_MEMORY_PROFILE_TRAIT_GROUPS")
        trait_groups = _split_csv(trait_groups_raw) if trait_groups_raw else None

        return cls(
            twilio_account_sid=required["TWILIO_ACCOUNT_SID"],
            twilio_auth_token=required["TWILIO_AUTH_TOKEN"],
            twilio_api_key=required["TWILIO_API_KEY"],
            twilio_api_secret=required["TWILIO_API_SECRET"],
            twilio_phone_number=default_phone,
            twilio_phone_numbers=phone_numbers,
            twilio_region=os.environ.get("TWILIO_REGION"),
            voice_public_domain=os.environ.get("TWILIO_VOICE_PUBLIC_DOMAIN", "localhost:8000"),
            twilio_conversation_configuration_id=os.environ.get("TWILIO_CONVERSATION_CONFIGURATION_ID"),
            twilio_memory_store_sid=os.environ.get("TWILIO_MEMORY_STORE_SID"),
            memory_trait_groups=trait_groups,
            allowed_test_numbers=_split_csv(os.environ.get("ALLOWED_TEST_NUMBERS")),
            extra_safe_words=_split_csv(os.environ.get("REDLINE_SAFE_WORDS")),
            gemini_api_key=os.environ.get("GEMINI_API_KEY"),
            gemini_model=os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"),
            llm_max_output_tokens=_env_int("REDLINE_LLM_MAX_TOKENS", 120),
            llm_temperature=_env_float("REDLINE_LLM_TEMPERATURE", 0.9),
            tts_provider=os.environ.get("TTS_PROVIDER", "Google"),
            attacker_voice_id=os.environ.get("ATTACKER_VOICE_ID", "en-US-Neural2-D"),
            coach_voice_id=os.environ.get("COACH_VOICE_ID", "en-US-Neural2-C"),
            language=os.environ.get("REDLINE_LANGUAGE", "en-US"),
            transcription_provider=os.environ.get("TRANSCRIPTION_PROVIDER", "Deepgram"),
            speech_model=os.environ.get("SPEECH_MODEL", "flux"),
            eot_threshold=_env_float("REDLINE_EOT_THRESHOLD", 0.65),
            speech_timeout=_env_int("REDLINE_SPEECH_TIMEOUT", 1500),
            interruptible=os.environ.get("REDLINE_INTERRUPTIBLE", "any"),
            ignore_backchannel=_env_bool("REDLINE_IGNORE_BACKCHANNEL", True),
            echo_prompt_filtering=_env_bool("REDLINE_ECHO_PROMPT_FILTERING", True),
            application_reconnect=_env_bool("REDLINE_APPLICATION_RECONNECT", True),
            turn_detection=_env_bool("REDLINE_TURN_DETECTION", True),
            dtmf_detection=_env_bool("REDLINE_DTMF_DETECTION", True),
            sqlite_path=os.environ.get("REDLINE_SQLITE_PATH", str(PROJECT_ROOT / "data" / "redline.db")),
            dry_run=_env_bool("REDLINE_DRY_RUN", False),
            trap_after_turns=_env_int("REDLINE_TRAP_AFTER_TURNS", 1),
            static_dir=os.environ.get("REDLINE_STATIC_DIR", str(STATIC_DIR)),
            host=os.environ.get("REDLINE_HOST", "127.0.0.1"),
            port=_env_int("REDLINE_PORT", 8000),
            log_level=os.environ.get("REDLINE_LOG_LEVEL", "INFO"),
        )

    @classmethod
    def for_tests(
        cls,
        *,
        sqlite_path: str = ":memory:",
        dry_run: bool = True,
        allowed_test_numbers: list[str] | None = None,
        voice_public_domain: str = "test.ngrok.app",
        **overrides: Any,
    ) -> Settings:
        """Build a fully isolated Settings object for unit/server tests."""
        base: dict[str, Any] = {
            "twilio_account_sid": "AC" + "0" * 32,
            "twilio_auth_token": "test-auth-token",
            "twilio_api_key": "SK" + "0" * 32,
            "twilio_api_secret": "test-api-secret",
            "twilio_phone_number": "+15550001111",
            "twilio_phone_numbers": ["+15550001111"],
            "voice_public_domain": voice_public_domain,
            "sqlite_path": sqlite_path,
            "dry_run": dry_run,
            "gemini_api_key": None,
            "allowed_test_numbers": allowed_test_numbers or [],
            "trap_after_turns": 1,
            "static_dir": str(STATIC_DIR),
        }
        base.update(overrides)
        return cls(**base)
