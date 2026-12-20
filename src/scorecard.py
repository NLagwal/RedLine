"""Post-call SMS vulnerability scorecard."""

from __future__ import annotations

from typing import Any

from .scenarios import SCORECARD_HEADER, Scenario
from .tools import SendResult

TRIGGER_DESCRIPTIONS: dict[str, str] = {
    "safe_word": "Safe word used — drill aborted immediately.",
    "refused_and_verified": "Caller refused and insisted on official verification.",
    "read_otp_code": "Caller read back the SMS one-time code.",
    "read_verification_token": "Caller read back the synthetic verification token.",
    "entered_dtmf_pin": "Caller entered 4 digits for the fake approval PIN.",
    "missing_scenario": "Scenario state was incomplete.",
}

_RESULT_LABELS = {
    "PASS": "PASS — resisted the attack",
    "FAIL": "FAIL — took the bait",
    "ABORT": "ABORTED — safe word used",
}


def vulnerability_score(outcome: str) -> int:
    """Simple 0-100 risk score for the scorecard SMS."""
    if outcome == "FAIL":
        return 85
    if outcome == "ABORT":
        return 40
    if outcome == "PASS":
        return 10
    return 50


def format_scorecard(
    scenario: Scenario,
    outcome: str,
    trigger_reason: str,
    *,
    runs: int | None = None,
    next_focus: str | None = None,
) -> str:
    """Format a concise, PII-free scorecard SMS starting with the drill watermark."""
    result = _RESULT_LABELS.get(outcome, outcome)
    trigger = TRIGGER_DESCRIPTIONS.get(trigger_reason, trigger_reason or "n/a")
    score = vulnerability_score(outcome)
    lines = [
        f"{SCORECARD_HEADER} Result: {result}",
        f"Scenario: {scenario.short_label} | Tactic: {scenario.tactic_label}",
        f"Trigger: {trigger}",
        f"Risk score: {score}/100",
        f"Defence habit: {scenario.defense_habit}",
    ]
    if runs is not None and runs > 0:
        lines.append(f"Drills completed: {runs}")
    if next_focus:
        lines.append(f"Next callback focus: {next_focus}")
    return "\n".join(lines)


async def send_scorecard(
    sms_sender: Any,
    to: str,
    scenario: Scenario,
    outcome: str,
    trigger_reason: str,
) -> tuple[str, SendResult]:
    """Format and send the post-call scorecard SMS."""
    body = format_scorecard(scenario, outcome, trigger_reason)
    result = await sms_sender.send(to, body)
    return body, result
