"""Deterministic four-phase drill state machine.

Phases: BRIEFING -> PRETEXT -> TRAP -> MASK_DROP.

The state machine is pure and synchronous so latency-sensitive voice turns do
not await network calls before deciding whether to fire a trap or drop the
mask. Trap codes/PINs are generated with ``secrets``.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from enum import StrEnum, auto

from .scenarios import SCENARIOS, Scenario, get_scenario, scenario_for_digit


class Phase(StrEnum):
    BRIEFING = "BRIEFING"
    PRETEXT = "PRETEXT"
    TRAP = "TRAP"
    MASK_DROP = "MASK_DROP"


class Outcome(StrEnum):
    @staticmethod
    def _generate_next_value_(name: str, start: int, count: int, last_values: list[str]) -> str:
        return name

    PENDING = auto()
    PASS = auto()
    FAIL = auto()
    ABORT = auto()


SAFE_WORDS: tuple[str, ...] = ("abort drill", "stop simulation")

_WORD_DIGITS = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

_OFFICIAL_VERIFY_RE = re.compile(
    r"\b("
    r"official\s+(?:channels?|numbers?|websites?|apps?|process(?:es)?|polic(?:y|ies)|portal)"
    r"|verify\s+(?:it\s+|this\s+)?(?:through|with|via|using|independently|myself)"
    r"|check\s+(?:it\s+|this\s+)?(?:through|with|via)\s+(?:the\s+)?official"
    r"|call\s+(?:it|hr|payroll|finance|the\s+company|my\s+manager|them)\s+(?:back|myself|directly)"
    r"|(?:call|contact|reach\s+out\s+to)\b.{0,40}\b(?:myself|directly|official)"
    r"|hang(?:ing)?\s+up"
    r"|report\s+(?:this|you)"
    r"|not\s+comfortable"
    r"|sounds?\s+(?:like\s+)?(?:a\s+)?(?:scam|phishing|suspicious)"
    r"|this\s+is\s+(?:a\s+)?(?:scam|phishing)"
    r"|(?:that|this)\s+is\s+suspicious"
    r")\b",
    re.IGNORECASE,
)

_REFUSAL_RE = re.compile(
    r"\b("
    r"(?:won'?t|will\s+not|can'?t|cannot|can\s+not|refuse(?:\s+to)?|never|not\s+going\s+to)"
    r"\s+(?:to\s+)?(?:share|give|read|provide|tell|send|enter|type|punch|open|click|verify|confirm)"
    r"|not\s+(?:sharing|giving|reading|providing|entering|typing|punching|opening|clicking|comfortable)"
    r"|no\s+way\s+i(?:'m|\s+am)?\s+(?:giving|sharing|reading|entering)"
    r")\b",
    re.IGNORECASE,
)

_SCENARIO_VOICE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "it_security",
        re.compile(r"\b(?:1|one|it\s+security|it\s+support|tech\s+support|marcus)\b", re.IGNORECASE),
    ),
    (
        "vp_finance",
        re.compile(r"\b(?:2|two|vp\s+of\s+finance|vp\s+finance|finance|airport)\b", re.IGNORECASE),
    ),
    (
        "hr_payroll",
        re.compile(r"\b(?:3|three|hr|payroll|human\s+resources)\b", re.IGNORECASE),
    ),
)


@dataclass
class DrillState:
    phase: Phase = Phase.BRIEFING
    scenario_key: str | None = None
    trap_fired: bool = False
    trap_code: str | None = None
    trap_pin: str | None = None
    dtmf_buffer: str = ""
    pretext_turns: int = 0
    trap_turns: int = 0
    trap_after_turns: int = 1
    outcome: Outcome = Outcome.PENDING
    trigger_reason: str = ""
    safe_word_used: bool = False
    extra_safe_words: list[str] = field(default_factory=list)


@dataclass
class Transition:
    """Result of feeding one caller utterance or DTMF digit to the machine."""

    phase: Phase
    changed: bool = False
    phase_changed: bool = False
    scenario_selected: str | None = None
    trap_to_fire: bool = False
    entered_mask_drop: bool = False
    outcome: Outcome = Outcome.PENDING
    trigger_reason: str = ""


def generate_code(length: int = 6) -> str:
    """Generate a synthetic numeric trap code."""
    return "".join(secrets.choice("0123456789") for _ in range(length))


def generate_pin(length: int = 4) -> str:
    """Generate a synthetic numeric keypad PIN."""
    return generate_code(length)


def _normalize_words(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def detect_safe_word(text: str, extra_safe_words: list[str] | None = None) -> bool:
    """Return True when a built-in or configured safe word is present."""
    normalized = _normalize_words(text)
    if not normalized:
        return False
    candidates = list(SAFE_WORDS) + list(extra_safe_words or [])
    for phrase in candidates:
        phrase_norm = _normalize_words(phrase)
        if phrase_norm and phrase_norm in normalized:
            return True
    return False


def detect_pass_refusal(text: str) -> bool:
    """Detect refusal plus insistence on official-channel verification."""
    if not text:
        return False
    return bool(_OFFICIAL_VERIFY_RE.search(text) or _REFUSAL_RE.search(text))


def detect_scenario_selection(text: str) -> str | None:
    """Detect a voice selection of one of the three briefing scenarios."""
    if not text:
        return None
    for key, pattern in _SCENARIO_VOICE_PATTERNS:
        if pattern.search(text):
            return key
    return None


def _spoken_digit_stream(text: str) -> str:
    tokens = re.findall(r"[a-z]+|\d+", (text or "").lower())
    digits: list[str] = []
    for token in tokens:
        if token.isdigit():
            digits.append(token)
        elif token in _WORD_DIGITS:
            digits.append(_WORD_DIGITS[token])
    return "".join(digits)


def contains_code(text: str, code: str | None) -> bool:
    """Return True if ``code`` appears as digits or spoken digit words in ``text``."""
    if not text or not code:
        return False
    compact = re.sub(r"[\s\-.,()]", "", text)
    for run in re.findall(r"\d+", compact):
        if code in run:
            return True
    return code in _spoken_digit_stream(text)


def _mask_drop(
    state: DrillState,
    outcome: Outcome,
    reason: str,
    *,
    safe_word_used: bool = False,
) -> Transition:
    state.phase = Phase.MASK_DROP
    state.outcome = outcome
    state.trigger_reason = reason
    state.safe_word_used = safe_word_used
    return Transition(
        phase=state.phase,
        changed=True,
        phase_changed=True,
        entered_mask_drop=True,
        outcome=outcome,
        trigger_reason=reason,
    )


def select_scenario(
    state: DrillState,
    scenario_key: str,
    *,
    phase: Phase = Phase.PRETEXT,
) -> Transition:
    """Assign a scenario and move into the requested phase."""
    if scenario_key not in SCENARIOS:
        raise KeyError(f"Unknown scenario: {scenario_key!r}")
    state.scenario_key = scenario_key
    state.phase = phase
    return Transition(
        phase=state.phase,
        changed=True,
        phase_changed=True,
        scenario_selected=scenario_key,
    )


def _fire_trap_transition(state: DrillState) -> Transition:
    scenario = get_scenario(state.scenario_key)
    state.phase = Phase.TRAP
    state.trap_fired = True
    if state.trap_code is None:
        state.trap_code = generate_code(6)
    if scenario is not None and scenario.trap_type == "dtmf_pin" and state.trap_pin is None:
        state.trap_pin = generate_pin(4)
    return Transition(
        phase=state.phase,
        changed=True,
        phase_changed=True,
        trap_to_fire=True,
    )


def handle_user_utterance(state: DrillState, text: str) -> Transition:
    """Advance the drill state machine from a caller utterance."""
    if state.phase == Phase.MASK_DROP:
        return Transition(phase=state.phase, outcome=state.outcome, trigger_reason=state.trigger_reason)

    if detect_safe_word(text, state.extra_safe_words):
        return _mask_drop(state, Outcome.ABORT, "safe_word", safe_word_used=True)

    if state.phase == Phase.BRIEFING:
        selected = detect_scenario_selection(text)
        if selected:
            return select_scenario(state, selected)
        return Transition(phase=state.phase)

    if state.phase == Phase.PRETEXT:
        scenario = get_scenario(state.scenario_key)
        if scenario is None:
            # Defensive: a PREXTEXT state without a scenario restarts briefing.
            state.phase = Phase.BRIEFING
            return Transition(phase=state.phase, changed=True, phase_changed=True)

        if detect_pass_refusal(text):
            return _mask_drop(state, Outcome.PASS, "refused_and_verified")

        state.pretext_turns += 1
        if state.pretext_turns >= state.trap_after_turns:
            return _fire_trap_transition(state)
        return Transition(phase=state.phase, changed=True)

    if state.phase == Phase.TRAP:
        scenario = get_scenario(state.scenario_key)
        if scenario is None:
            return _mask_drop(state, Outcome.FAIL, "missing_scenario")
        if detect_pass_refusal(text):
            return _mask_drop(state, Outcome.PASS, "refused_and_verified")

        state.trap_turns += 1
        if scenario.trap_type == "sms_otp" and contains_code(text, state.trap_code):
            return _mask_drop(state, Outcome.FAIL, "read_otp_code")
        if scenario.trap_type == "sms_token" and contains_code(text, state.trap_code):
            return _mask_drop(state, Outcome.FAIL, "read_verification_token")
        return Transition(phase=state.phase, changed=True)

    return Transition(phase=state.phase)


def handle_dtmf(state: DrillState, digit: str, *, extra_safe_words: list[str] | None = None) -> Transition:
    """Advance the drill from one DTMF keypress (never logged raw by callers)."""
    if state.phase == Phase.MASK_DROP:
        return Transition(phase=state.phase, outcome=state.outcome, trigger_reason=state.trigger_reason)

    # DTMF cannot spell a safe word; keep extra words inert here.

    if state.phase == Phase.BRIEFING:
        scenario = scenario_for_digit(digit)
        if scenario is not None:
            return select_scenario(state, scenario.key)
        return Transition(phase=state.phase)

    if state.phase == Phase.PRETEXT:
        # Ignore stray digits before the trap is armed.
        return Transition(phase=state.phase)

    if state.phase == Phase.TRAP:
        scenario = get_scenario(state.scenario_key)
        if scenario is not None and scenario.trap_type == "dtmf_pin" and digit.isdigit():
            state.dtmf_buffer += digit
            if len(state.dtmf_buffer) >= 4:
                state.dtmf_buffer = state.dtmf_buffer[-4:]
                return _mask_drop(state, Outcome.FAIL, "entered_dtmf_pin")
            return Transition(phase=state.phase, changed=True)
        return Transition(phase=state.phase)

    return Transition(phase=state.phase)


def scenario_for_state(state: DrillState) -> Scenario | None:
    return get_scenario(state.scenario_key)
