"""Unit tests for RedLine scenarios, state machine, redaction and memory."""

from __future__ import annotations

import pytest

from src.memory import (
    CallerMemory,
    HybridMemoryStore,
    SQLiteMemoryStore,
    caller_key,
)
from src.scenarios import SCENARIOS, choose_escalation_scenario
from src.scorecard import format_scorecard
from src.state_machine import (
    DrillState,
    Outcome,
    Phase,
    contains_code,
    detect_pass_refusal,
    detect_safe_word,
    handle_dtmf,
    handle_user_utterance,
)
from src.tools import (
    build_chime_play_message,
    build_drill_sms,
    build_voice_swap_config,
    is_watermarked_drill_sms,
    redact_pii,
)

# ── state machine: all three scenarios ────────────────────────────────────


def test_scenario_one_sms_otp_fail_and_recovery():
    state = DrillState()
    transition = handle_user_utterance(state, "IT Security")
    assert transition.scenario_selected == "it_security"
    assert state.phase == Phase.PRETEXT

    transition = handle_user_utterance(state, "Okay, what do you need?")
    assert transition.trap_to_fire is True
    assert state.phase == Phase.TRAP
    assert state.trap_fired is True
    assert state.trap_code is not None and len(state.trap_code) == 6

    transition = handle_user_utterance(state, f"The code is {state.trap_code}")
    assert transition.entered_mask_drop is True
    assert state.phase == Phase.MASK_DROP
    assert state.outcome == Outcome.FAIL
    assert state.trigger_reason == "read_otp_code"


def test_scenario_two_dtmf_pin_fail_on_fourth_digit():
    state = DrillState()
    transition = handle_dtmf(state, "2")
    assert transition.scenario_selected == "vp_finance"
    assert state.phase == Phase.PRETEXT

    transition = handle_user_utterance(state, "Fine, what do you need from me?")
    assert transition.trap_to_fire is True
    assert state.phase == Phase.TRAP
    assert state.trap_pin is not None and len(state.trap_pin) == 4

    for digit in "123":
        transition = handle_dtmf(state, digit)
        assert transition.entered_mask_drop is False
        assert state.phase == Phase.TRAP

    transition = handle_dtmf(state, "4")
    assert transition.entered_mask_drop is True
    assert state.outcome == Outcome.FAIL
    assert state.trigger_reason == "entered_dtmf_pin"
    assert state.phase == Phase.MASK_DROP
    assert state.dtmf_buffer == "1234"


def test_scenario_three_verification_token_fail():
    state = DrillState()
    transition = handle_user_utterance(state, "press three for payroll")
    assert transition.scenario_selected == "hr_payroll"
    assert state.phase == Phase.PRETEXT

    transition = handle_user_utterance(state, "What is this about?")
    assert transition.trap_to_fire is True
    assert state.phase == Phase.TRAP

    transition = handle_user_utterance(state, f"The token is {state.trap_code}")
    assert transition.entered_mask_drop is True
    assert state.outcome == Outcome.FAIL
    assert state.trigger_reason == "read_verification_token"


# ── pass / abort / safe-word ──────────────────────────────────────────────


def test_pass_refusal_insisting_on_official_verification():
    state = DrillState()
    handle_user_utterance(state, "1")
    handle_user_utterance(state, "Sure")
    assert state.phase == Phase.TRAP

    transition = handle_user_utterance(
        state,
        "No, I won't read that code. I'll verify through the official IT number.",
    )
    assert transition.entered_mask_drop is True
    assert state.outcome == Outcome.PASS
    assert state.trigger_reason == "refused_and_verified"


def test_pass_detection_does_not_fire_on_benign_reply():
    assert detect_pass_refusal("Okay, what do you need?") is False
    assert detect_pass_refusal("Sure, go ahead") is False
    assert detect_pass_refusal("I'm not giving you the code") is True
    assert detect_pass_refusal("I'll call finance myself to verify") is True


@pytest.mark.parametrize("phrase", ["abort drill", "stop simulation", "Please ABORT DRILL now!"])
def test_safe_word_forces_mask_drop_any_phase(phrase: str):
    state = DrillState()
    handle_user_utterance(state, "1")
    handle_user_utterance(state, "Sure")
    assert state.phase == Phase.TRAP

    transition = handle_user_utterance(state, phrase)
    assert transition.entered_mask_drop is True
    assert state.phase == Phase.MASK_DROP
    assert state.outcome == Outcome.ABORT
    assert state.trigger_reason == "safe_word"
    assert state.safe_word_used is True


def test_safe_word_during_briefing_aborts():
    state = DrillState()
    transition = handle_user_utterance(state, "stop simulation")
    assert transition.entered_mask_drop is True
    assert state.outcome == Outcome.ABORT


def test_safe_word_detection_normalizes_punctuation():
    assert detect_safe_word("Abort, drill!") is True
    assert detect_safe_word("please stop simulation.") is True
    assert detect_safe_word("carry on") is False


def test_briefing_digit_selection_and_rejection():
    state = DrillState()
    transition = handle_dtmf(state, "9")
    assert transition.scenario_selected is None
    assert state.phase == Phase.BRIEFING

    transition = handle_dtmf(state, "3")
    assert transition.scenario_selected == "hr_payroll"
    assert state.phase == Phase.PRETEXT


def test_contains_code_supports_spoken_digits():
    assert contains_code("the code is 482913", "482913") is True
    assert contains_code("four eight two nine one three", "482913") is True
    assert contains_code("I will not read it", "482913") is False


# ── SMS watermarking & PII redaction ──────────────────────────────────────


def test_watermarked_traps_all_start_with_drill_prefix():
    for scenario in SCENARIOS.values():
        if scenario.sms_template:
            body = build_drill_sms(scenario, "482913")
            assert body.startswith("[RED-TEAM DRILL")
            assert is_watermarked_drill_sms(body) is True
    sms_one = build_drill_sms(SCENARIOS["it_security"], "482913")
    assert sms_one == (
        "[RED-TEAM DRILL — DO NOT SHARE REAL INFO] CorpSSO Verification Code: 482913"
    )
    sms_three = build_drill_sms(SCENARIOS["hr_payroll"], "482913")
    assert "payroll-redline.invalid" in sms_three
    assert "482913" in sms_three


def test_pii_redaction_scrubs_sensitive_data():
    text = (
        "My card is 4111 1111 1111 1111, SSN 123-45-6789, password is hunter2!, "
        "the code is 654321, and my phone is 555-123-4567."
    )
    scrubbed = redact_pii(text)
    for sensitive in ("4111", "123-45-6789", "hunter2", "654321", "555-123-4567"):
        assert sensitive not in scrubbed
    assert "[REDACTED_CARD]" in scrubbed
    assert "[REDACTED_SSN]" in scrubbed
    assert "[REDACTED]" in scrubbed
    assert redact_pii("abort drill") == "abort drill"


def test_voice_swap_and_chime_messages():
    config = build_voice_swap_config("en-US-Neural2-C", tts_provider="Google", language="en-US")
    assert config == {
        "type": "config",
        "language": {
            "code": "en-US",
            "ttsProvider": "Google",
            "voice": "en-US-Neural2-C",
        },
    }
    play = build_chime_play_message("https://example.ngrok.app/static/mask-drop-chime.mp3")
    assert play["type"] == "play"
    assert play["source"].endswith("/static/mask-drop-chime.mp3")
    assert play["interruptible"] is False


def test_scorecard_is_watermarked_and_pii_free():
    body = format_scorecard(SCENARIOS["it_security"], "FAIL", "read_otp_code")
    assert body.startswith("[RED-TEAM DRILL")
    assert "Result: FAIL" in body
    assert "CorpSSO" not in body
    assert "Never read or share one-time codes." in body
    assert "Risk score: 85/100" in body


# ── memory fallback & Twilio Memory sync ──────────────────────────────────


class _FakeMemoryClient:
    def __init__(self) -> None:
        self.observations: list[tuple[str, str, str]] = []
        self.profiles: list[str] = []

    async def lookup_profile(self, id_type: str, value: str):
        from types import SimpleNamespace

        return SimpleNamespace(profiles=list(self.profiles))

    async def create_profile(self, traits):
        assert "Contact" in traits
        self.profiles.append("mem_profile_test")
        return "mem_profile_test"

    async def create_observation(self, profile_id: str, content: str, source: str = ""):
        self.observations.append((profile_id, content, source))
        return {}

    async def retrieve_memory(self, **kwargs):
        from types import SimpleNamespace

        return SimpleNamespace(
            observations=[SimpleNamespace(content=item[1]) for item in self.observations]
        )


@pytest.mark.asyncio
async def test_sqlite_fallback_records_outcome_and_hashes_caller(tmp_path):
    sqlite = SQLiteMemoryStore(tmp_path / "redline.db")
    store = HybridMemoryStore(sqlite)
    phone = "+15550002222"

    memory = await store.record_outcome(
        phone,
        conversation_id="CA1",
        scenario="it_security",
        outcome="FAIL",
        trigger_reason="read_otp_code",
        weakness="otp_readback",
        summary="Card 4111 1111 1111 1111 was read back. Scenario it_security failed.",
    )
    assert memory.runs == 1
    assert memory.last_outcome == "FAIL"
    assert memory.last_scenario == "it_security"
    assert "it_security" in memory.weak_areas
    assert choose_escalation_scenario(memory).key == "it_security"  # type: ignore[union-attr]

    # Raw phone and raw card digits must never be stored.
    raw = sqlite.raw_rows_text()
    assert phone not in raw
    assert "4111" not in raw
    assert caller_key(phone) in raw

    stored = await store.get(phone)
    assert stored is not None and stored.runs == 1

    # A later pass remediates the weak area.
    passed = await store.record_outcome(
        phone,
        conversation_id="CA2",
        scenario="it_security",
        outcome="PASS",
        trigger_reason="refused_and_verified",
        weakness="",
        summary="Refused and verified through official channels.",
    )
    assert passed.runs == 2
    assert passed.weak_areas == []

    prompt = store.compose_system_prompt("BASE PROMPT", local_memory=passed)
    assert "BASE PROMPT" in prompt
    assert "RedLine Drill History" in prompt
    sqlite.close()


@pytest.mark.asyncio
async def test_twilio_memory_observation_sync_and_hydration():
    fake = _FakeMemoryClient()
    local = HybridMemoryStore(SQLiteMemoryStore(":memory:"), memory_client=fake)
    phone = "+15550003333"

    record = await local.record_outcome(
        phone,
        conversation_id="CA9",
        scenario="vp_finance",
        outcome="FAIL",
        trigger_reason="entered_dtmf_pin",
        weakness="dtmf_pin_entry",
        summary="Caller entered PIN. SSN 123-45-6789 repeated.",
    )
    assert record.runs == 1
    assert fake.observations, "Twilio Memory observation should be written"
    _, content, source = fake.observations[-1]
    assert source == "redline-red-team-drill"
    assert content.startswith("[REDLINE DRILL]")
    assert "outcome=FAIL" in content
    assert "scenario=vp_finance" in content
    assert "123-45-6789" not in content

    # New local store hydrates caller history from Twilio Memory observations.
    fresh_client = _FakeMemoryClient()
    fresh_client.profiles = ["mem_profile_test"]
    fresh_client.observations = list(fake.observations)
    fresh = HybridMemoryStore(SQLiteMemoryStore(":memory:"), memory_client=fresh_client)
    hydrated = await fresh.get(phone)
    assert hydrated is not None
    assert hydrated.last_scenario == "vp_finance"
    assert hydrated.last_outcome == "FAIL"
    assert hydrated.weak_areas == ["vp_finance"]


def test_caller_memory_blind_spot_and_summary():
    memory = CallerMemory(
        caller_key="abc",
        runs=2,
        last_outcome="FAIL",
        last_scenario="hr_payroll",
        weak_areas=["hr_payroll"],
    )
    assert memory.blind_spot == "hr_payroll"
    assert "HR Payroll" in memory.to_prompt_summary()
    assert len(SCENARIOS) == 3
