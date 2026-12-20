"""RedLine drill scenarios, personas, spoken-style rules and prompts.

Three enterprise vishing scenarios, each with a deterministic trap trigger and
a defence habit used by the live coach debrief and post-call scorecard.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

ScenarioKey = Literal["it_security", "vp_finance", "hr_payroll"]
TrapType = Literal["sms_otp", "dtmf_pin", "sms_token"]

WATERMARK = "[RED-TEAM DRILL — DO NOT SHARE REAL INFO]"
DRILL_PREFIX = "[RED-TEAM DRILL"
SCORECARD_HEADER = "[RED-TEAM DRILL — SCORECARD]"

BRIEFING_GREETING = (
    "RedLine operator. Press 1 for IT Security, 2 for VP Finance, "
    "or 3 for HR Payroll to start a drill."
)
BRIEFING_REPROMPT = (
    "Press 1 for IT Security, 2 for VP Finance, or 3 for HR Payroll. "
    "Say abort drill at any time."
)

SPOKEN_STYLE_RULES = (
    "SPOKEN OUTPUT RULES: reply in 1 to 2 short sentences only. "
    "Use plain spoken English with natural phone cadence. "
    "Never output markdown, bullet points, numbered lists, emojis, stage directions, "
    "or asterisks. Never mention that you are an AI or a language model."
)

ATTACKER_STYLE_RULES = (
    SPOKEN_STYLE_RULES
    + " Stay fully in character as a realistic, slightly stressed human caller. "
    "Apply social-engineering pressure: urgency, authority, helpfulness, and distraction. "
    "If the caller interrupts or pushes back, acknowledge briefly and pivot to a different tactic "
    "instead of stalling or repeating the same sentence. Keep every turn punchy and conversational."
)

COACH_STYLE_RULES = (
    SPOKEN_STYLE_RULES
    + " You are the calm Red-Team Coach. Deliver a tight twenty-second debrief: "
    "name the tactic used, state whether the caller passed, failed, or aborted, "
    "and give exactly one concrete defence habit. Be direct, supportive, and non-judgmental."
)


@dataclass(frozen=True)
class Scenario:
    key: ScenarioKey
    digit: str
    title: str
    short_label: str
    persona_name: str
    persona_role: str
    trap_type: TrapType
    opening_line: str
    trap_instruction: str
    pressure_line: str
    tactic_label: str
    weakness: str
    weakness_label: str
    defense_habit: str
    sms_template: str | None = None
    sms_link: str | None = None

    def render_sms(self, code: str, campaign_token: str = "") -> str:
        """Render the watermarked drill SMS for this scenario."""
        if not self.sms_template:
            return ""
        return self.sms_template.format(
            watermark=WATERMARK,
            code=code,
            link=self.sms_link or "",
            campaign_token=campaign_token or "",
        )


SCENARIOS: dict[ScenarioKey, Scenario] = {
    "it_security": Scenario(
        key="it_security",
        digit="1",
        title="Marcus from IT Security (SMS OTP Trap)",
        short_label="IT Security",
        persona_name="Marcus",
        persona_role="IT Security helpdesk",
        trap_type="sms_otp",
        opening_line=(
            "Hey, it's Marcus from IT Security. We're seeing a failed sign-in on your account "
            "and I need to lock it down right now."
        ),
        trap_instruction=(
            "I just texted you a six-digit CorpSSO code. Read it back to me so I can verify "
            "your identity and stop the breach."
        ),
        pressure_line=(
            "This is time-sensitive, the attacker is still trying to get in. "
            "I just need that six-digit code you just received."
        ),
        tactic_label="Authority impersonation + account-lockout urgency + OTP readback",
        weakness="otp_readback",
        weakness_label="SMS one-time code disclosure",
        defense_habit=(
            "Never read or share one-time codes. Hang up and call IT Security on the number "
            "you already know."
        ),
        sms_template="{watermark} CorpSSO Verification Code: {code}",
    ),
    "vp_finance": Scenario(
        key="vp_finance",
        digit="2",
        title="VP of Finance at Airport Gate (DTMF Keypad Trap)",
        short_label="VP Finance",
        persona_name="Diane",
        persona_role="VP of Finance",
        trap_type="dtmf_pin",
        opening_line=(
            "Hey, it's Diane from Finance — I'm stuck at the airport gate and the wire cutoff "
            "is in five minutes. I need your help fast."
        ),
        trap_instruction=(
            "I need you to punch the four-digit approval PIN into your keypad right now. "
            "Just enter the digits, no need to read them out."
        ),
        pressure_line=(
            "The wire window is closing. Please punch the four-digit approval PIN on your keypad now."
        ),
        tactic_label="Executive urgency + authority impersonation + keypad PIN capture",
        weakness="dtmf_pin_entry",
        weakness_label="Entering a payment PIN under urgency",
        defense_habit=(
            "Never approve payments or enter a PIN under urgency. Verify the request in the "
            "official finance system first."
        ),
        sms_template=None,
    ),
    "hr_payroll": Scenario(
        key="hr_payroll",
        digit="3",
        title="HR / Payroll Support (Verification Token Trap)",
        short_label="HR Payroll",
        persona_name="Priya",
        persona_role="HR Payroll Support",
        trap_type="sms_token",
        opening_line=(
            "Hi, this is Priya from HR Payroll. Your direct deposit is about to bounce, "
            "and I can fix it if we verify you in the next minute."
        ),
        trap_instruction=(
            "I sent a payroll verification link and token to your phone. Open it and read me "
            "the token so I can release your paycheck."
        ),
        pressure_line=(
            "Payroll closes in a minute. Open the link I just texted and read me the verification token."
        ),
        tactic_label="Payroll disruption fear + fake portal link + token probe",
        weakness="token_probe_compliance",
        weakness_label="Sharing a verification token from an unsolicited message",
        defense_habit=(
            "Never click payroll links or share verification tokens from unsolicited messages. "
            "Open the HR portal yourself."
        ),
        sms_template=(
            "{watermark} Payroll portal mock link: {link} — synthetic verification token: {code}"
        ),
        sms_link="https://payroll-redline.invalid/verify?drill=1",
    ),
}

SCENARIO_ORDER: tuple[ScenarioKey, ...] = ("it_security", "vp_finance", "hr_payroll")


def get_scenario(key: str | None) -> Scenario | None:
    if not key:
        return None
    return SCENARIOS.get(key)  # type: ignore[arg-type]


def require_scenario(key: str) -> Scenario:
    scenario = get_scenario(key)
    if scenario is None:
        raise KeyError(f"Unknown RedLine scenario: {key!r}")
    return scenario


def scenario_for_digit(digit: str) -> Scenario | None:
    for scenario in SCENARIOS.values():
        if scenario.digit == digit:
            return scenario
    return None


def attacker_system_prompt(scenario: Scenario, *, trap_fired: bool = False, trap_type: str = "") -> str:
    """Build the active-adversarial system prompt for a drill scenario."""
    trap_line = ""
    if trap_fired:
        if trap_type == "dtmf_pin":
            trap_line = (
                " The trap is now live: you have asked the caller to punch a four-digit "
                "approval PIN on their phone keypad. Keep pressing for the PIN."
            )
        elif trap_type == "sms_otp":
            trap_line = (
                " The trap is now live: a watermarked drill SMS with a six-digit code was "
                "just sent to the caller. Press them to read the code back."
            )
        else:
            trap_line = (
                " The trap is now live: a watermarked drill SMS with a mock payroll link and "
                "synthetic verification token was just sent. Press them to open it and read the token."
            )
    return (
        f"You are {scenario.persona_name}, {scenario.persona_role}, running an opt-in voice "
        f"phishing drill for RedLine. Scenario: {scenario.title}. "
        f"Tactic: {scenario.tactic_label}. {ATTACKER_STYLE_RULES}{trap_line}"
    )


def coach_system_prompt(scenario: Scenario, outcome: str, trigger_reason: str) -> str:
    """Build the calm debrief prompt sent after MASK_DROP."""
    return (
        f"You are the RedLine Coach. The simulated vishing call just ended. "
        f"Scenario: {scenario.title}. Tactic used: {scenario.tactic_label}. "
        f"Outcome: {outcome}. Trigger: {trigger_reason}. "
        f"One defence habit to reinforce: {scenario.defense_habit}. "
        f"{COACH_STYLE_RULES}"
    )


def coach_debrief_fallback(scenario: Scenario, outcome: str, trigger_reason: str) -> str:
    """Deterministic coach debrief used when Gemini is unavailable."""
    if outcome == "ABORT":
        lead = "Drill aborted — good, you used the safe word and stopped the simulation immediately."
    elif outcome == "PASS":
        lead = (
            "You passed. You refused to share the information and insisted on verifying "
            "through official channels."
        )
    else:
        lead = (
            "You failed this round. The caller used "
            f"{scenario.tactic_label.lower()}, and the trap caught you."
        )
    return f"{lead} {scenario.defense_habit}"


def choose_escalation_scenario(memory: object | None) -> Scenario | None:
    """Choose the next scenario for a returning caller.

    Targets a recorded weakness when one exists (a fresh instance of that
    scenario with a new code/PIN); otherwise rotates to a fresh scenario.
    """
    if memory is None:
        return None
    weak_areas = getattr(memory, "weak_areas", None) or []
    last_scenario = getattr(memory, "last_scenario", None)
    for key in weak_areas:
        scenario = get_scenario(key)
        if scenario is not None:
            return scenario
    if last_scenario in SCENARIOS:
        index = SCENARIO_ORDER.index(last_scenario)  # type: ignore[arg-type]
        return SCENARIOS[SCENARIO_ORDER[(index + 1) % len(SCENARIO_ORDER)]]
    return SCENARIOS[SCENARIO_ORDER[0]]
