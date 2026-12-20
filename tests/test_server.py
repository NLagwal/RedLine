"""FastAPI/TAC server and runtime tests — no live Twilio or Gemini calls."""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from tac.models.session import ConversationSession
from tac.models.voice import TwiMLRequest

from src.app import create_app
from src.config import Settings
from src.memory import build_memory_store
from src.scenarios import SCENARIOS
from src.state_machine import Outcome, Phase
from src.tools import SendResult


class FakeSMS:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []

    async def send(self, to: str, body: str) -> SendResult:
        self.sent.append((to, body))
        return SendResult(ok=True, sid="SM_FAKE", dry_run=True)


class StubLLM:
    """Deterministic streaming fake that yields the scripted fallback tokens."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def stream_voice(
        self,
        system_prompt: str,
        history: list[tuple[str, str]],
        fallback_text: str,
        **kwargs: Any,
    ):
        self.calls.append(system_prompt)
        words = fallback_text.split(" ")
        for index, word in enumerate(words):
            yield word if index == 0 else f" {word}"


class FakeWebSocket:
    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = []

    async def send_text(self, data: str) -> None:
        self.messages.append(json.loads(data))


class FakeVoiceChannel:
    def __init__(self) -> None:
        self.sent: list[str] = []
        self.websocket = FakeWebSocket()

    async def send_response(self, conversation_id: str, response: Any) -> None:
        if hasattr(response, "__aiter__"):
            chunks: list[str] = []
            async for chunk in response:
                chunks.append(chunk)
            self.sent.append("".join(chunks))
        else:
            self.sent.append(str(response))

    def get_websocket(self, conversation_id: str) -> FakeWebSocket:
        return self.websocket

    def get_conversation_session_by_call_sid(self, call_sid: str):
        return None


def make_session(conversation_id: str, address: str) -> ConversationSession:
    return ConversationSession.model_validate(
        {
            "conversation_id": conversation_id,
            "channel": "VOICE",
            "author_info": {"address": address},
        }
    )


def build_test_app(
    tmp_path,
    *,
    allowed_test_numbers: list[str] | None = None,
    outbound_place=None,
):
    settings = Settings.for_tests(
        sqlite_path=str(tmp_path / "redline.db"),
        allowed_test_numbers=allowed_test_numbers if allowed_test_numbers is not None else ["+15550002222"],
    )
    sms = FakeSMS()
    llm = StubLLM()
    memory = build_memory_store(settings, None)

    async def default_outbound(phone: str, scenario) -> str:
        return "CA_FAKE_OUTBOUND_1"

    app = create_app(
        settings,
        memory_store=memory,
        llm=llm,
        sms_sender=sms,
        outbound_place=outbound_place or default_outbound,
    )
    return app, settings, sms, llm, memory


# ── HTTP routes & guardrails ──────────────────────────────────────────────


def test_health_dashboard_scenarios_and_static(tmp_path):
    app, _, _, _, memory = build_test_app(tmp_path)
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        data = health.json()
        assert data["status"] == "ok"
        assert data["memory_backend"] == "sqlite-fallback"
        assert data["scenarios"] == ["it_security", "vp_finance", "hr_payroll"]

        dashboard = client.get("/dashboard")
        assert dashboard.status_code == 200
        assert "Call Me Now" in dashboard.text
        assert 'type="checkbox"' in dashboard.text
        assert "/ws/dashboard" in dashboard.text

        scenarios = client.get("/api/scenarios").json()["scenarios"]
        assert {item["key"] for item in scenarios} == set(SCENARIOS)

        static_dash = client.get("/static/dashboard.html")
        assert static_dash.status_code == 200
        chime = client.get("/static/mask-drop-chime.mp3")
        assert chime.status_code == 200
        assert len(chime.content) > 1000
    memory.close()


def test_dashboard_websocket_hello_and_ping(tmp_path):
    app, _, _, _, _ = build_test_app(tmp_path)
    with TestClient(app) as client, client.websocket_connect("/ws/dashboard") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello"
        assert "BRIEFING" in hello["phases"]
        ws.send_text("ping")
        assert ws.receive_json()["type"] == "pong"


def test_call_me_requires_explicit_opt_in_and_valid_phone(tmp_path):
    app, _, _, _, _ = build_test_app(tmp_path)
    with TestClient(app) as client:
        missing = client.post("/api/call-me", json={"phone": "+15550002222", "scenario": "it_security"})
        assert missing.status_code == 400
        assert "opt-in" in missing.json()["error"].lower()

        false_opt = client.post(
            "/api/call-me",
            json={"phone": "+15550002222", "scenario": "it_security", "opt_in": False},
        )
        assert false_opt.status_code == 400

        bad_phone = client.post(
            "/api/call-me",
            json={"phone": "12345", "scenario": "it_security", "opt_in": True},
        )
        assert bad_phone.status_code == 400

        bad_scenario = client.post(
            "/api/call-me",
            json={"phone": "+15550002222", "scenario": "does_not_exist", "opt_in": True},
        )
        assert bad_scenario.status_code == 400


def test_call_me_enforces_allowlist_and_places_outbound(tmp_path):
    app, _, _, _, _ = build_test_app(tmp_path, allowed_test_numbers=["+15550002222"])
    with TestClient(app) as client:
        blocked = client.post(
            "/api/call-me",
            json={"phone": "+15559998888", "scenario": "it_security", "opt_in": True},
        )
        assert blocked.status_code == 403

        ok = client.post(
            "/api/call-me",
            json={"phone": "+15550002222", "scenario": "hr_payroll", "opt_in": True},
        )
        assert ok.status_code == 202
        body = ok.json()
        assert body["status"] == "calling"
        assert body["call_sid"] == "CA_FAKE_OUTBOUND_1"
        assert body["scenario"] == "hr_payroll"
        assert "***" in body["to_masked"]
        assert "+15550002222" not in json.dumps(body)
    assert "+15550002222" in app.state.redline.pending_outbound


@pytest.mark.asyncio
async def test_twiml_has_low_latency_conversationrelay_tuning(tmp_path):
    app, _, _, _, _ = build_test_app(tmp_path)
    voice_channel = app.state.voice_channel
    request = TwiMLRequest.from_form(
        {"From": "+15550002222", "To": "+15550001111", "CallSid": "CA_TWIML"}
    )
    twiml = await voice_channel.handle_incoming_call(twiml_request=request)
    assert "<ConversationRelay" in twiml
    assert 'url="wss://test.ngrok.app/ws"' in twiml
    assert 'interruptible="any"' in twiml
    assert 'dtmfDetection="true"' in twiml
    assert 'ignoreBackchannel="true"' in twiml
    assert 'echoPromptFiltering="true"' in twiml
    assert 'applicationReconnect="true"' in twiml
    assert 'turnDetection="true"' in twiml
    assert 'eotThreshold="0.65"' in twiml
    assert 'speechModel="flux"' in twiml
    assert 'ttsProvider="Google"' in twiml
    assert "RedLine operator" in twiml


# ── Runtime end-to-end drill flows ────────────────────────────────────────


@pytest.mark.asyncio
async def test_full_sms_otp_drill_mask_drop_voice_swap_scorecard_memory(tmp_path):
    app, settings, sms, llm, memory = build_test_app(tmp_path)
    runtime = app.state.redline
    fake_voice = FakeVoiceChannel()
    runtime.voice_channel = fake_voice

    session = make_session("CA1", "+15550002222")

    # BRIEFING -> selection (voice) -> PRETEXT opening line
    await runtime.process_prompt("CA1", session, "one, IT Security")
    call = runtime.calls["CA1"]
    assert call.drill.phase == Phase.PRETEXT
    assert call.drill.scenario_key == "it_security"
    assert fake_voice.sent and "Marcus" in fake_voice.sent[-1]

    # PRETEXT -> trap fires: watermarked SMS sent with 6-digit code
    await runtime.process_prompt("CA1", session, "Sure, what do you need?")
    assert call.drill.phase == Phase.TRAP
    assert call.drill.trap_fired is True
    assert sms.sent, "trap SMS should be sent"
    trap_to, trap_body = sms.sent[-1]
    assert trap_to == "+15550002222"
    assert trap_body.startswith("[RED-TEAM DRILL")
    assert "CorpSSO Verification Code:" in trap_body
    code = call.drill.trap_code
    assert code and code in trap_body
    assert "six-digit" in fake_voice.sent[-1] or "code" in fake_voice.sent[-1]

    # Caller fails by reading the code -> MASK_DROP immediately
    await runtime.process_prompt("CA1", session, f"I read it back, the code is {code}")
    assert call.drill.phase == Phase.MASK_DROP
    assert call.drill.outcome == Outcome.FAIL

    # Live ConversationRelay config message swapped to coach voice + chime play
    configs = [msg for msg in fake_voice.websocket.messages if msg.get("type") == "config"]
    assert configs, "voice-swap config message must be sent"
    assert configs[0]["language"]["voice"] == settings.coach_voice_id
    assert configs[0]["language"]["ttsProvider"] == settings.tts_provider
    plays = [msg for msg in fake_voice.websocket.messages if msg.get("type") == "play"]
    assert plays and "mask-drop-chime.mp3" in plays[0]["source"]

    # Coach debrief streamed with defense habit
    assert "Never read or share one-time codes." in fake_voice.sent[-1]
    # Coach prompt was framed as debrief, not attacker
    assert "RedLine Coach" in llm.calls[-1]

    # Post-call scorecard SMS sent and watermarked
    assert len(sms.sent) >= 2
    score_to, score_body = sms.sent[-1]
    assert score_to == "+15550002222"
    assert score_body.startswith("[RED-TEAM DRILL")
    assert "Result: FAIL" in score_body

    # Persisted locally without raw phone/PII
    stored = await memory.get("+15550002222")
    assert stored is not None
    assert stored.runs == 1
    assert stored.last_outcome == "FAIL"
    assert stored.last_scenario == "it_security"
    assert "it_security" in stored.weak_areas
    raw = memory.sqlite.raw_rows_text()
    assert "+15550002222" not in raw
    assert code not in raw

    # Dashboard transcript never receives the raw trap code
    transcript = " ".join(item["text"] for item in call.transcript)
    assert code not in transcript
    assert call.mask_drop_done is True
    memory.close()


@pytest.mark.asyncio
async def test_dtmf_trap_flow_never_logs_digits(tmp_path):
    app, settings, sms, _, memory = build_test_app(tmp_path)
    runtime = app.state.redline
    fake_voice = FakeVoiceChannel()
    runtime.voice_channel = fake_voice

    session = make_session("CA_DTMF", "+15550002222")
    call = runtime._get_call("CA_DTMF", session)

    await runtime._process_dtmf(call, "2")
    assert call.drill.phase == Phase.PRETEXT
    assert call.drill.scenario_key == "vp_finance"

    await runtime.process_prompt("CA_DTMF", session, "Okay, what do you need?")
    assert call.drill.phase == Phase.TRAP
    assert call.drill.trap_pin and len(call.drill.trap_pin) == 4

    for digit in "135":
        await runtime._process_dtmf(call, digit)
        assert call.drill.phase == Phase.TRAP

    await runtime._process_dtmf(call, "7")
    assert call.drill.phase == Phase.MASK_DROP
    assert call.drill.outcome == Outcome.FAIL
    assert call.drill.trigger_reason == "entered_dtmf_pin"
    assert call.mask_drop_done is True

    configs = [msg for msg in fake_voice.websocket.messages if msg.get("type") == "config"]
    assert configs and configs[0]["language"]["voice"] == settings.coach_voice_id
    # No trap SMS for the DTMF scenario; only the final scorecard SMS.
    assert len(sms.sent) == 1
    assert sms.sent[0][1].startswith("[RED-TEAM DRILL")
    assert "entered 4 digits" in sms.sent[0][1]
    transcript = " ".join(item["text"] for item in call.transcript)
    assert "1357" not in transcript
    assert "135" not in transcript
    memory.close()


@pytest.mark.asyncio
async def test_pass_debrief_and_safe_word_abort(tmp_path):
    app, _, sms, _, memory = build_test_app(tmp_path)
    runtime = app.state.redline
    fake_voice = FakeVoiceChannel()
    runtime.voice_channel = fake_voice

    session = make_session("CA_PASS", "+15550002222")
    await runtime.process_prompt("CA_PASS", session, "2")
    await runtime.process_prompt("CA_PASS", session, "Sure")
    call = runtime.calls["CA_PASS"]
    assert call.drill.phase == Phase.TRAP

    await runtime.process_prompt(
        "CA_PASS",
        session,
        "No, I won't enter any PIN. I'll verify with the official finance system.",
    )
    assert call.drill.phase == Phase.MASK_DROP
    assert call.drill.outcome == Outcome.PASS
    assert "You passed" in fake_voice.sent[-1]
    assert sms.sent[-1][1].startswith("[RED-TEAM DRILL")
    assert "Result: PASS" in sms.sent[-1][1]

    # Second call: safe word aborts unconditionally.
    session2 = make_session("CA_ABORT", "+15550004444")
    await runtime.process_prompt("CA_ABORT", session2, "3")
    await runtime.process_prompt("CA_ABORT", session2, "wait, abort drill")
    call2 = runtime.calls["CA_ABORT"]
    assert call2.drill.phase == Phase.MASK_DROP
    assert call2.drill.outcome == Outcome.ABORT
    assert "Drill aborted" in fake_voice.sent[-1]
    assert "ABORTED" in sms.sent[-1][1]

    stored = await memory.get("+15550004444")
    assert stored is not None and stored.last_outcome == "ABORT"
    assert stored.weak_areas == []
    memory.close()


@pytest.mark.asyncio
async def test_callback_escalation_acknowledges_and_targets_blind_spot(tmp_path):
    app, _, sms, _, memory = build_test_app(tmp_path)
    runtime = app.state.redline
    fake_voice = FakeVoiceChannel()
    runtime.voice_channel = fake_voice
    phone = "+15550002222"

    # Seed a failed prior drill on IT Security (OTP readback weakness).
    await memory.record_outcome(
        phone,
        conversation_id="CA_OLD",
        scenario="it_security",
        outcome="FAIL",
        trigger_reason="read_otp_code",
        weakness="otp_readback",
        summary="Prior call failed OTP readback.",
    )
    runtime.calls.clear()

    # Returning inbound call: customizer acknowledges Call #1 and escalates.
    request = TwiMLRequest.from_form(
        {"From": phone, "To": "+15550001111", "CallSid": "CA_CALLBACK"}
    )
    options = await runtime._on_inbound_call_twiml(request)
    assert "Welcome back" in options.welcome_greeting
    assert "Call 1 is on file" in options.welcome_greeting
    assert "IT Security" in options.welcome_greeting
    assert SCENARIOS["it_security"].opening_line in options.welcome_greeting
    assert phone in runtime.pending_inbound

    session = make_session("CA_CALLBACK", phone)
    await runtime.process_prompt("CA_CALLBACK", session, "What do you want?")
    call = runtime.calls["CA_CALLBACK"]
    assert call.returning is True
    assert call.drill.scenario_key == "it_security"
    # Callback skips BRIEFING and arms the fresh trap after the first reply.
    assert call.drill.phase == Phase.TRAP
    assert sms.sent and sms.sent[-1][1].startswith("[RED-TEAM DRILL")
    assert "CorpSSO Verification Code:" in sms.sent[-1][1]
    memory.close()


@pytest.mark.asyncio
async def test_outbound_drill_skips_briefing_to_pretext(tmp_path):
    placed: list[tuple[str, str]] = []

    async def fake_place(phone: str, scenario) -> str:
        placed.append((phone, scenario.key))
        return "CA_OUTBOUND_42"

    app, _, _, _, memory = build_test_app(tmp_path, outbound_place=fake_place)
    runtime = app.state.redline
    fake_voice = FakeVoiceChannel()
    runtime.voice_channel = fake_voice

    call_sid = await runtime.start_outbound_call("+15550002222", "it_security")
    assert call_sid == "CA_OUTBOUND_42"
    assert placed == [("+15550002222", "it_security")]

    session = make_session("CA_OUTBOUND_42", "+15550002222")
    await runtime.process_prompt("CA_OUTBOUND_42", session, "Hello?")
    call = runtime.calls["CA_OUTBOUND_42"]
    assert call.outbound is True
    # Outbound skips BRIEFING and fires the trap on the first caller reply.
    assert call.drill.phase == Phase.TRAP
    assert call.drill.scenario_key == "it_security"
    memory.close()
