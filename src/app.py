"""RedLine FastAPI + Twilio Agent Connect application wiring.

Routes:
- ``/twiml``                       — Twilio Voice webhook (TAC)
- ``/ws``                          — Twilio ConversationRelay WebSocket (TAC)
- ``/conversation-relay-callback`` — ConversationRelay cleanup callback (TAC)
- ``/webhook``                     — Conversation Orchestrator webhook (TAC)
- ``/dashboard``                   — zero-login dark-mode dashboard
- ``/static/*``                    — dashboard assets + mask-drop chime
- ``/api/call-me``                 — opt-in outbound drill trigger
- ``/api/scenarios``               — scenario metadata for the dashboard
- ``/api/health``                  — health / memory backend status
- ``/ws/dashboard``                — live transcript + phase telemetry socket
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from tac import TAC, TACConfig
from tac.channels.voice import (
    ConversationRelayProviderConfig,
    VoiceChannel,
    VoiceTwiMLOptionsConversationRelay,
)
from tac.models.outbound import InitiateVoiceConversationOptions
from tac.models.session import ConversationSession
from tac.models.voice import DtmfEvent, InterruptMessage, TwiMLRequest
from tac.server import TACFastAPIServer, TACServerConfig
from tac.utils.redaction import mask_phone

from .config import Settings, SettingsError, is_valid_e164, normalize_phone
from .llm import VoiceLLM, sanitize_spoken_text
from .memory import CallerMemory, HybridMemoryStore, build_memory_store
from .scenarios import (
    BRIEFING_GREETING,
    BRIEFING_REPROMPT,
    SCENARIO_ORDER,
    SCENARIOS,
    Scenario,
    attacker_system_prompt,
    choose_escalation_scenario,
    coach_debrief_fallback,
    coach_system_prompt,
    get_scenario,
)
from .scorecard import format_scorecard
from .state_machine import (
    DrillState,
    Outcome,
    Phase,
    Transition,
    handle_dtmf,
    handle_user_utterance,
    select_scenario,
)
from .tools import (
    SMSSender,
    TrapExecutor,
    is_watermarked_drill_sms,
    play_mask_drop_chime,
    redact_pii,
    swap_to_coach_voice,
)

logger = logging.getLogger("redline.app")

PENDING_TTL_SECONDS = 900.0


def _twiml_options(**kwargs: Any) -> VoiceTwiMLOptionsConversationRelay:
    """Validate TwiML options through the model to keep type-checkers happy."""
    return VoiceTwiMLOptionsConversationRelay.model_validate(kwargs)


class DashboardHub:
    """Fan-out live call events to zero-login dashboard WebSockets."""

    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._clients.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self._clients.discard(websocket)

    async def send_one(self, websocket: WebSocket, event: dict[str, Any]) -> None:
        try:
            await websocket.send_json(event)
        except Exception:  # noqa: BLE001
            self.disconnect(websocket)

    async def broadcast(self, event: dict[str, Any]) -> None:
        clients = tuple(self._clients)
        if not clients:
            return
        async with self._lock:
            for websocket in clients:
                try:
                    await websocket.send_json(event)
                except Exception:  # noqa: BLE001
                    self.disconnect(websocket)


@dataclass
class ActiveCall:
    conversation_id: str
    caller_address: str = ""
    session: ConversationSession | None = None
    drill: DrillState = field(default_factory=DrillState)
    history: list[tuple[str, str]] = field(default_factory=list)
    transcript: list[dict[str, str]] = field(default_factory=list)
    memory_response: Any | None = None
    caller_memory: CallerMemory | None = None
    memory_loaded: bool = False
    returning: bool = False
    outbound: bool = False
    mask_drop_done: bool = False
    trap_delivery: dict[str, Any] = field(default_factory=dict)
    interrupted: bool = False


class RedLineRuntime:
    """Owns call state, state-machine transitions, streaming and safety actions."""

    def __init__(
        self,
        *,
        settings: Settings,
        tac: TAC,
        voice_channel: Any,
        memory_store: HybridMemoryStore,
        llm: Any,
        sms_sender: Any,
        outbound_place: Callable[[str, Scenario], Awaitable[str] | str] | None = None,
    ) -> None:
        self.settings = settings
        self.tac = tac
        self.voice_channel = voice_channel
        self.memory = memory_store
        self.llm = llm
        self.sms_sender = sms_sender
        self.trap_executor = TrapExecutor(sms_sender)
        self.outbound_place = outbound_place
        self.hub = DashboardHub()
        self.calls: dict[str, ActiveCall] = {}
        self.tasks: dict[str, asyncio.Task[Any]] = {}
        self.pending_outbound: dict[str, dict[str, Any]] = {}
        self.pending_inbound: dict[str, dict[str, Any]] = {}

    # ── wiring ────────────────────────────────────────────────────────────

    def wire(self) -> None:
        self.tac.on_message_ready(self._on_message_ready)
        self.tac.on_interrupt(self._on_interrupt)
        self.voice_channel.on_dtmf(self._on_dtmf)
        self.voice_channel.on_call_ended(self._on_call_ended)
        self.voice_channel.on_inbound_call_twiml(self._on_inbound_call_twiml)

    @staticmethod
    def _now() -> float:
        return time.monotonic()

    def _pop_pending(self, mapping: dict[str, dict[str, Any]], address: str) -> dict[str, Any] | None:
        now = self._now()
        stale = [
            key
            for key, value in mapping.items()
            if now - float(value.get("created", 0.0)) > PENDING_TTL_SECONDS
        ]
        for key in stale:
            mapping.pop(key, None)
        if not address:
            return None
        return mapping.pop(address, None)

    def _get_call(self, conversation_id: str, session: ConversationSession | None) -> ActiveCall:
        existing = self.calls.get(conversation_id)
        if existing is not None:
            if session is not None:
                existing.session = session
                if not existing.caller_address and session.author_info:
                    existing.caller_address = normalize_phone(session.author_info.address)
            return existing

        address = ""
        if session is not None and session.author_info is not None:
            address = normalize_phone(session.author_info.address)

        outbound_plan = self._pop_pending(self.pending_outbound, address)
        inbound_plan = None if outbound_plan is not None else self._pop_pending(self.pending_inbound, address)

        returning = False
        outbound = False
        caller_memory: CallerMemory | None = None
        memory_loaded = False

        if outbound_plan is not None:
            outbound = True
            scenario_key = outbound_plan.get("scenario")
            drill = DrillState(
                phase=Phase.PRETEXT,
                scenario_key=scenario_key,
                trap_after_turns=self.settings.trap_after_turns,
            )
        elif inbound_plan is not None:
            scenario_key = inbound_plan.get("scenario")
            returning = bool(inbound_plan.get("returning"))
            caller_memory = inbound_plan.get("memory")
            memory_loaded = caller_memory is not None
            drill = DrillState(
                phase=Phase.PRETEXT,
                scenario_key=scenario_key,
                trap_after_turns=self.settings.trap_after_turns,
            )
        else:
            drill = DrillState(
                phase=Phase.BRIEFING,
                trap_after_turns=self.settings.trap_after_turns,
            )

        call = ActiveCall(
            conversation_id=conversation_id,
            caller_address=address,
            session=session,
            drill=drill,
            caller_memory=caller_memory,
            memory_loaded=memory_loaded,
            returning=returning,
            outbound=outbound,
        )
        self.calls[conversation_id] = call
        return call

    async def _ensure_memory(self, call: ActiveCall) -> None:
        if call.memory_loaded:
            return
        call.memory_loaded = True
        if not call.caller_address:
            return
        try:
            memory = await self.memory.get(call.caller_address)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Caller memory lookup failed (%s)", type(exc).__name__)
            return
        if memory is not None:
            call.caller_memory = memory
            if memory.runs > 0 and not call.outbound:
                call.returning = True

    # ── TAC callbacks ─────────────────────────────────────────────────────

    async def _on_message_ready(
        self,
        message: str,
        session: ConversationSession,
        memory_response: Any | None,
    ) -> None:
        self.schedule_prompt(session, message, memory_response)

    def schedule_prompt(
        self,
        session: ConversationSession,
        text: str,
        memory_response: Any | None = None,
    ) -> None:
        conversation_id = session.conversation_id
        self._cancel_active(conversation_id)
        task = asyncio.create_task(
            self.process_prompt(conversation_id, session, text, memory_response)
        )
        self.tasks[conversation_id] = task
        task.add_done_callback(lambda finished, cid=conversation_id: self._task_done(cid, finished))

    def _task_done(self, conversation_id: str, task: asyncio.Task[Any]) -> None:
        if self.tasks.get(conversation_id) is task:
            self.tasks.pop(conversation_id, None)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("Voice turn failed (%s)", type(exc).__name__)

    def _cancel_active(self, conversation_id: str) -> None:
        task = self.tasks.get(conversation_id)
        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()

    async def _on_interrupt(
        self,
        session: ConversationSession,
        interrupt_data: InterruptMessage,
    ) -> None:
        conversation_id = session.conversation_id
        self._cancel_active(conversation_id)
        call = self.calls.get(conversation_id)
        if call is not None:
            call.interrupted = True
        await self.hub.broadcast(
            {
                "type": "interrupt",
                "conversation_id": conversation_id,
                "duration_ms": interrupt_data.duration_until_interrupt_ms,
            }
        )

    async def _on_call_ended(self, session: ConversationSession) -> None:
        conversation_id = session.conversation_id
        self._cancel_active(conversation_id)
        call = self.calls.pop(conversation_id, None)
        self.tasks.pop(conversation_id, None)
        await self.hub.broadcast(
            {
                "type": "call_ended",
                "conversation_id": conversation_id,
                "phase": call.drill.phase.value if call else None,
                "outcome": call.drill.outcome.value if call else None,
            }
        )

    async def _on_inbound_call_twiml(
        self,
        twiml_request: TwiMLRequest,
    ) -> VoiceTwiMLOptionsConversationRelay:
        from_number = normalize_phone(twiml_request.from_number)
        memory: CallerMemory | None = None
        if from_number:
            try:
                memory = self.memory.get_sync(from_number)
            except Exception:  # noqa: BLE001
                memory = None

        if memory is not None and memory.runs > 0:
            scenario = choose_escalation_scenario(memory)
            if scenario is not None:
                self.pending_inbound[from_number] = {
                    "scenario": scenario.key,
                    "memory": memory,
                    "returning": True,
                    "created": self._now(),
                }
                greeting = (
                    f"RedLine operator. Welcome back. Call {memory.runs} is on file. "
                    f"Escalating to a fresh {scenario.short_label} drill now. "
                    f"{scenario.opening_line}"
                )
                return _twiml_options(
                    welcome_greeting=greeting,
                    voice=self.settings.attacker_voice_id,
                )

        return _twiml_options(
            welcome_greeting=BRIEFING_GREETING,
            voice=self.settings.attacker_voice_id,
        )

    async def _on_dtmf(self, event: DtmfEvent) -> None:
        conversation_id = event.conversation_id
        if not conversation_id:
            return
        session = event.session
        if session is None and event.call_sid:
            session = self.voice_channel.get_conversation_session_by_call_sid(event.call_sid)
        if conversation_id not in self.calls and session is None:
            return
        call = self._get_call(conversation_id, session)
        if session is not None:
            call.session = session
        self._cancel_active(conversation_id)
        task = asyncio.create_task(self._process_dtmf(call, event.digit))
        self.tasks[conversation_id] = task
        task.add_done_callback(lambda finished, cid=conversation_id: self._task_done(cid, finished))

    # ── turn processing ───────────────────────────────────────────────────

    async def process_prompt(
        self,
        conversation_id: str,
        session: ConversationSession | None,
        text: str,
        memory_response: Any | None = None,
    ) -> None:
        call = self._get_call(conversation_id, session)
        if memory_response is not None:
            call.memory_response = memory_response
        await self._ensure_memory(call)
        await self._handle_prompt_text(call, text or "")

    async def _handle_prompt_text(self, call: ActiveCall, raw_text: str) -> None:
        redacted_input = redact_pii(raw_text)
        await self._record_transcript(call, "caller", redacted_input)
        call.history.append(("user", redacted_input))

        if call.drill.phase == Phase.MASK_DROP and call.mask_drop_done:
            await self._speak_coach_followup(call)
            return

        # Returning caller hydrated from Conversation Memory without an inbound
        # customizer (e.g. different instance): auto-escalate to their blind spot.
        if (
            call.returning
            and call.drill.phase == Phase.BRIEFING
            and call.caller_memory is not None
            and call.caller_memory.runs > 0
        ):
            escalation = choose_escalation_scenario(call.caller_memory)
            if escalation is not None:
                transition = select_scenario(call.drill, escalation.key, phase=Phase.PRETEXT)
                await self._broadcast_phase(call, transition)
                system_prompt = self.memory.compose_system_prompt(
                    self._attacker_prompt(call),
                    memory_response=call.memory_response,
                    session=call.session,
                    local_memory=call.caller_memory,
                )
                await self._speak_generation(
                    call, system_prompt, escalation.opening_line, role="attacker"
                )
                return

        transition = handle_user_utterance(call.drill, raw_text)
        await self._broadcast_phase(call, transition)

        if transition.entered_mask_drop:
            await self._run_mask_drop(
                call,
                outcome=transition.outcome,
                trigger_reason=transition.trigger_reason,
            )
            return

        if call.drill.phase == Phase.MASK_DROP and not call.mask_drop_done:
            await self._run_mask_drop(
                call,
                outcome=call.drill.outcome,
                trigger_reason=call.drill.trigger_reason,
            )
            return

        if transition.trap_to_fire:
            await self._fire_trap(call)

        if call.drill.phase == Phase.BRIEFING:
            system_prompt = self._operator_system_prompt()
        else:
            system_prompt = self._attacker_prompt(call)
        system_prompt = self.memory.compose_system_prompt(
            system_prompt,
            memory_response=call.memory_response,
            session=call.session,
            local_memory=call.caller_memory,
        )
        fallback = self._fallback_attacker_line(call, transition)
        role = "operator" if call.drill.phase == Phase.BRIEFING else "attacker"
        await self._speak_generation(call, system_prompt, fallback, role=role)

    async def _process_dtmf(self, call: ActiveCall, digit: str) -> None:
        await self._ensure_memory(call)
        if call.drill.phase == Phase.MASK_DROP:
            return

        transition = handle_dtmf(call.drill, digit)
        await self._broadcast_phase(call, transition)

        if transition.entered_mask_drop:
            await self._run_mask_drop(
                call,
                outcome=transition.outcome,
                trigger_reason=transition.trigger_reason,
            )
            return

        if transition.scenario_selected:
            scenario = get_scenario(transition.scenario_selected)
            if scenario is None:
                return
            # Never log the raw keypad digit. Record only the safe menu choice.
            selection_text = f"Selected {scenario.short_label} via keypad"
            call.history.append(("user", selection_text))
            await self._record_transcript(call, "caller", selection_text)
            system_prompt = self.memory.compose_system_prompt(
                self._attacker_prompt(call),
                memory_response=call.memory_response,
                session=call.session,
                local_memory=call.caller_memory,
            )
            await self._speak_generation(call, system_prompt, scenario.opening_line, role="attacker")
            return

        scenario = get_scenario(call.drill.scenario_key)
        if call.drill.phase == Phase.TRAP and scenario is not None and scenario.trap_type == "dtmf_pin":
            await self.hub.broadcast(
                {
                    "type": "dtmf_progress",
                    "conversation_id": call.conversation_id,
                    "digits_entered": len(call.drill.dtmf_buffer),
                    "required": 4,
                }
            )

    # ── trap & mask drop ──────────────────────────────────────────────────

    async def _fire_trap(self, call: ActiveCall) -> None:
        scenario = get_scenario(call.drill.scenario_key)
        if scenario is None:
            return
        code = call.drill.trap_pin if scenario.trap_type == "dtmf_pin" else call.drill.trap_code
        delivery = await self.trap_executor.fire(scenario, call.caller_address, code)
        call.trap_delivery = {
            "trap_type": delivery.trap_type,
            "sms_sent": delivery.sms_sent,
            "sms_sid": delivery.sms_sid,
            "dry_run": delivery.dry_run,
            "watermarked": is_watermarked_drill_sms(delivery.sms_body),
        }
        await self.hub.broadcast(
            {
                "type": "trap",
                "conversation_id": call.conversation_id,
                "scenario": scenario.key,
                "trap_type": scenario.trap_type,
                "sms_sent": delivery.sms_sent,
                "dry_run": delivery.dry_run,
                "watermarked": call.trap_delivery["watermarked"],
            }
        )

    async def _run_mask_drop(
        self,
        call: ActiveCall,
        *,
        outcome: Outcome,
        trigger_reason: str,
    ) -> None:
        scenario = get_scenario(call.drill.scenario_key)
        if scenario is None:
            return
        outcome_value = outcome.value if isinstance(outcome, Outcome) else str(outcome)
        trigger = trigger_reason or call.drill.trigger_reason

        chime_sent = await play_mask_drop_chime(
            self.voice_channel,
            call.conversation_id,
            self.settings.chime_url,
        )
        voice_swapped = await swap_to_coach_voice(
            self.voice_channel,
            call.conversation_id,
            coach_voice_id=self.settings.coach_voice_id,
            tts_provider=self.settings.tts_provider,
            language=self.settings.language,
        )
        await self.hub.broadcast(
            {
                "type": "mask_drop",
                "conversation_id": call.conversation_id,
                "outcome": outcome_value,
                "scenario": scenario.key,
                "trigger": trigger,
                "chime_sent": chime_sent,
                "voice_swapped": voice_swapped,
            }
        )

        # Run scorecard + memory persistence as an independent task so a caller
        # talking over the debrief cannot cancel safety-critical actions.
        finalize_task = asyncio.create_task(
            self._finalize_mask_drop(
                call,
                scenario=scenario,
                outcome=outcome_value,
                trigger_reason=trigger,
            )
        )

        system_prompt = self.memory.compose_system_prompt(
            coach_system_prompt(scenario, outcome_value, trigger),
            memory_response=call.memory_response,
            session=call.session,
            local_memory=call.caller_memory,
        )
        fallback = coach_debrief_fallback(scenario, outcome_value, trigger)
        try:
            await self._speak_generation(call, system_prompt, fallback, role="coach")
        finally:
            try:
                await asyncio.shield(finalize_task)
            except asyncio.CancelledError:
                # finalize_task keeps running independently; preserve cancellation.
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("Mask drop finalization error (%s)", type(exc).__name__)

    async def _finalize_mask_drop(
        self,
        call: ActiveCall,
        *,
        scenario: Scenario,
        outcome: str,
        trigger_reason: str,
    ) -> None:
        if call.mask_drop_done:
            return
        body = format_scorecard(scenario, outcome, trigger_reason)
        send_result = await self.sms_sender.send(call.caller_address, body)

        weakness = scenario.weakness if outcome == Outcome.FAIL.value else ""
        summary = (
            f"Scenario {scenario.key}: {outcome} ({trigger_reason}). "
            f"Tactic: {scenario.tactic_label}. Habit: {scenario.defense_habit}."
        )
        try:
            record = await self.memory.record_outcome(
                call.caller_address,
                conversation_id=call.conversation_id,
                scenario=scenario.key,
                outcome=outcome,
                trigger_reason=trigger_reason,
                weakness=weakness,
                summary=summary,
            )
            call.caller_memory = record
        except Exception as exc:  # noqa: BLE001
            logger.warning("Drill memory persist failed (%s)", type(exc).__name__)

        call.mask_drop_done = True
        await self.hub.broadcast(
            {
                "type": "outcome",
                "conversation_id": call.conversation_id,
                "scenario": scenario.key,
                "outcome": outcome,
                "trigger": trigger_reason,
                "tactic": scenario.tactic_label,
                "weakness": weakness or None,
                "scorecard_sent": send_result.ok,
                "scorecard_dry_run": send_result.dry_run,
                "runs": call.caller_memory.runs if call.caller_memory else None,
            }
        )

    async def _speak_coach_followup(self, call: ActiveCall) -> None:
        scenario = get_scenario(call.drill.scenario_key)
        fallback = (
            "Drill is already complete. Check your scorecard text and remember to verify "
            "through official channels."
        )
        if scenario is None:
            system_prompt = "You are the RedLine Coach. Keep your reply to one short spoken sentence."
        else:
            system_prompt = coach_system_prompt(
                scenario,
                call.drill.outcome.value,
                call.drill.trigger_reason,
            )
        system_prompt = self.memory.compose_system_prompt(
            system_prompt,
            memory_response=call.memory_response,
            session=call.session,
            local_memory=call.caller_memory,
        )
        await self._speak_generation(call, system_prompt, fallback, role="coach")

    # ── prompts / fallbacks ───────────────────────────────────────────────

    @staticmethod
    def _operator_system_prompt() -> str:
        return (
            "You are the neutral RedLine briefing operator. Do not roleplay an attacker. "
            "Tell the caller to press 1 for IT Security, 2 for VP Finance, or 3 for HR Payroll. "
            "Mention they can say abort drill at any time. Reply in one short spoken sentence."
        )

    def _attacker_prompt(self, call: ActiveCall) -> str:
        scenario = get_scenario(call.drill.scenario_key)
        if scenario is None:
            return self._operator_system_prompt()
        prompt = attacker_system_prompt(
            scenario,
            trap_fired=call.drill.trap_fired,
            trap_type=scenario.trap_type,
        )
        if call.interrupted:
            prompt += (
                " The caller just interrupted you. Acknowledge briefly and pivot to a fresh "
                "tactic instead of repeating your previous sentence."
            )
            call.interrupted = False
        return prompt

    def _fallback_attacker_line(self, call: ActiveCall, transition: Transition) -> str:
        if call.drill.phase == Phase.BRIEFING:
            return BRIEFING_REPROMPT
        scenario = get_scenario(call.drill.scenario_key)
        if scenario is None:
            return BRIEFING_REPROMPT
        if transition.scenario_selected:
            return scenario.opening_line
        if transition.trap_to_fire:
            return scenario.trap_instruction
        if call.drill.phase == Phase.TRAP:
            if scenario.trap_type == "dtmf_pin" and call.drill.dtmf_buffer:
                return "Keep going, I need all four digits on your keypad right now."
            return scenario.pressure_line
        if call.drill.phase == Phase.PRETEXT:
            return scenario.pressure_line
        return scenario.opening_line

    # ── streaming / telemetry ─────────────────────────────────────────────

    async def _record_transcript(self, call: ActiveCall, role: str, text: str) -> None:
        redacted = redact_pii(text)
        call.transcript.append({"role": role, "text": redacted})
        await self.hub.broadcast(
            {
                "type": "transcript",
                "conversation_id": call.conversation_id,
                "role": role,
                "text": redacted,
            }
        )

    def _record_assistant_text(self, call: ActiveCall, raw_text: str, role: str) -> dict[str, Any] | None:
        text = sanitize_spoken_text(raw_text)
        if not text:
            return None
        call.history.append(("model", text))
        redacted = redact_pii(text)
        call.transcript.append({"role": role, "text": redacted})
        return {
            "type": "transcript",
            "conversation_id": call.conversation_id,
            "role": role,
            "text": redacted,
        }

    async def _speak_generation(
        self,
        call: ActiveCall,
        system_prompt: str,
        fallback_text: str,
        *,
        role: str,
    ) -> None:
        history_snapshot = list(call.history)

        async def token_stream():
            parts: list[str] = []
            try:
                async for chunk in self.llm.stream_voice(system_prompt, history_snapshot, fallback_text):
                    if not chunk:
                        continue
                    parts.append(chunk)
                    yield chunk
            except asyncio.CancelledError:
                self._record_assistant_text(call, "".join(parts), role)
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("LLM stream failed (%s)", type(exc).__name__)
                if not parts:
                    async for chunk in self._static_stream(fallback_text):
                        parts.append(chunk)
                        yield chunk
            event = self._record_assistant_text(call, "".join(parts), role)
            if event is not None:
                await self.hub.broadcast(event)

        try:
            await self.voice_channel.send_response(call.conversation_id, token_stream())
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("Voice send failed (%s)", type(exc).__name__)

    @staticmethod
    async def _static_stream(text: str):
        cleaned = sanitize_spoken_text(text)
        if not cleaned:
            return
        words = cleaned.split(" ")
        for index, word in enumerate(words):
            await asyncio.sleep(0)
            yield word if index == 0 else f" {word}"

    async def _broadcast_phase(self, call: ActiveCall, transition: Transition) -> None:
        scenario = get_scenario(call.drill.scenario_key)
        await self.hub.broadcast(
            {
                "type": "phase",
                "conversation_id": call.conversation_id,
                "phase": call.drill.phase.value,
                "scenario": call.drill.scenario_key,
                "scenario_label": scenario.short_label if scenario else None,
                "tactic": scenario.tactic_label if scenario else None,
                "trap_type": scenario.trap_type if scenario else None,
                "trap_fired": call.drill.trap_fired,
                "outcome": call.drill.outcome.value,
                "trigger": call.drill.trigger_reason or None,
                "caller": mask_phone(call.caller_address) if call.caller_address else None,
                "changed": transition.changed,
            }
        )

    # ── outbound trigger ──────────────────────────────────────────────────

    async def start_outbound_call(self, phone: str, scenario_key: str) -> str:
        scenario = get_scenario(scenario_key)
        if scenario is None:
            raise ValueError(f"Unknown scenario: {scenario_key!r}")
        phone_normalized = normalize_phone(phone)
        self.pending_outbound[phone_normalized] = {
            "scenario": scenario.key,
            "created": self._now(),
        }
        try:
            if self.outbound_place is not None:
                result = self.outbound_place(phone_normalized, scenario)
                call_sid = await result if inspect.isawaitable(result) else str(result)
            elif self.settings.dry_run:
                call_sid = f"CA_DRYRUN_{uuid.uuid4().hex[:12].upper()}"
            else:
                result = await self.voice_channel.initiate_outbound_conversation(
                    InitiateVoiceConversationOptions(
                        to=phone_normalized,
                        twiml_options=_twiml_options(
                            welcome_greeting=scenario.opening_line,
                            voice=self.settings.attacker_voice_id,
                            custom_parameters={
                                "redline_scenario": scenario.key,
                                "redline_drill": "true",
                            },
                        ),
                    )
                )
                call_sid = result.call_sid
        except Exception:
            self.pending_outbound.pop(phone_normalized, None)
            raise

        await self.hub.broadcast(
            {
                "type": "outbound",
                "scenario": scenario.key,
                "scenario_label": scenario.short_label,
                "to_masked": mask_phone(phone_normalized),
                "call_sid": call_sid,
                "dry_run": self.settings.dry_run,
            }
        )
        return call_sid


# ── app factory ────────────────────────────────────────────────────────────


def build_tac(settings: Settings) -> TAC:
    config = TACConfig(
        conversation_configuration_id=settings.twilio_conversation_configuration_id,
        account_sid=settings.twilio_account_sid,
        auth_token=settings.twilio_auth_token,
        api_key=settings.twilio_api_key,
        api_secret=settings.twilio_api_secret,
        phone_number=settings.twilio_phone_number,
        phone_numbers=settings.twilio_phone_numbers,
        region=settings.twilio_region,
        voice_public_domain=settings.voice_callback_domain,
        log_level=settings.log_level,
    )
    return TAC(config)


def build_voice_channel(tac: TAC, settings: Settings) -> VoiceChannel:
    default_twiml = _twiml_options(
        welcome_greeting=BRIEFING_GREETING,
        language=settings.language,
        tts_provider=settings.tts_provider,
        voice=settings.attacker_voice_id,
        transcription_provider=settings.transcription_provider,
        speech_model=settings.speech_model,
        interruptible=settings.interruptible,
        ignore_backchannel=settings.ignore_backchannel,
        dtmf_detection=settings.dtmf_detection,
        eot_threshold=settings.eot_threshold,
        speech_timeout=settings.speech_timeout,
        extra={
            "turn_detection": settings.turn_detection,
            "echo_prompt_filtering": settings.echo_prompt_filtering,
            "application_reconnect": settings.application_reconnect,
        },
    )
    config = ConversationRelayProviderConfig(
        default_twiml_options=default_twiml,
        memory_mode="once",
    )
    return VoiceChannel(tac, config=config)


def create_app(
    settings: Settings | None = None,
    *,
    memory_store: HybridMemoryStore | None = None,
    llm: Any | None = None,
    sms_sender: Any | None = None,
    outbound_place: Callable[[str, Scenario], Awaitable[str] | str] | None = None,
) -> FastAPI:
    """Create the RedLine FastAPI app wired to TAC channels."""
    if settings is None:
        settings = Settings.from_env()

    tac = build_tac(settings)
    voice_channel = build_voice_channel(tac, settings)
    if memory_store is None:
        memory_store = build_memory_store(settings, tac)
    if llm is None:
        llm = VoiceLLM(
            settings.gemini_api_key,
            settings.gemini_model,
            max_output_tokens=settings.llm_max_output_tokens,
            temperature=settings.llm_temperature,
        )
    if sms_sender is None:
        sms_sender = SMSSender(settings)

    runtime = RedLineRuntime(
        settings=settings,
        tac=tac,
        voice_channel=voice_channel,
        memory_store=memory_store,
        llm=llm,
        sms_sender=sms_sender,
        outbound_place=outbound_place,
    )
    runtime.wire()

    app = FastAPI(title="RedLine — Voice Red-Teaming NPC", version="1.0.0")
    server_config = TACServerConfig(host=settings.host, port=settings.port)
    server = TACFastAPIServer(
        tac=tac,
        voice_channel=voice_channel,
        app=app,
        config=server_config,
    )

    static_dir = Path(settings.static_dir)

    @app.get("/dashboard", response_class=HTMLResponse)
    async def dashboard() -> HTMLResponse:
        index_path = static_dir / "dashboard.html"
        if not index_path.exists():
            return HTMLResponse("<h1>RedLine dashboard asset missing</h1>", status_code=404)
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    async def health() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "service": "redline",
                "dry_run": settings.dry_run,
                "memory_backend": memory_store.backend_name,
                "twilio_memory_enabled": memory_store.twilio_enabled,
                "phases": [phase.value for phase in Phase],
                "scenarios": list(SCENARIOS.keys()),
            }
        )

    @app.get("/api/scenarios")
    async def scenarios() -> JSONResponse:
        payload = [
            {
                "key": scenario.key,
                "digit": scenario.digit,
                "title": scenario.title,
                "short_label": scenario.short_label,
                "trap_type": scenario.trap_type,
                "tactic": scenario.tactic_label,
                "weakness": scenario.weakness_label,
                "defense_habit": scenario.defense_habit,
            }
            for scenario in (SCENARIOS[key] for key in SCENARIO_ORDER)
        ]
        return JSONResponse({"scenarios": payload})

    @app.post("/api/call-me")
    async def call_me(request: Request) -> JSONResponse:
        try:
            payload = await request.json()
        except Exception:  # noqa: BLE001
            return JSONResponse({"error": "Invalid JSON body."}, status_code=400)
        if not isinstance(payload, dict):
            return JSONResponse({"error": "JSON body must be an object."}, status_code=400)

        # Mandatory explicit opt-in checkbox confirmation.
        if payload.get("opt_in") is not True:
            return JSONResponse(
                {
                    "error": (
                        "Explicit opt-in confirmation is required. Tick the opt-in "
                        "checkbox (opt_in: true) before requesting a drill call."
                    )
                },
                status_code=400,
            )

        raw_phone = payload.get("phone") or payload.get("to") or ""
        phone = normalize_phone(str(raw_phone))
        if not is_valid_e164(phone):
            return JSONResponse(
                {"error": "A valid E.164 phone number is required (e.g. +15551234567)."},
                status_code=400,
            )

        scenario_key = str(payload.get("scenario") or payload.get("scenario_id") or "it_security")
        scenario = get_scenario(scenario_key)
        if scenario is None:
            return JSONResponse({"error": f"Unknown scenario: {scenario_key}"}, status_code=400)

        if settings.allowed_test_numbers and phone not in settings.allowed_test_numbers:
            return JSONResponse(
                {"error": "This number is not on the ALLOWED_TEST_NUMBERS allowlist."},
                status_code=403,
            )

        try:
            call_sid = await runtime.start_outbound_call(phone, scenario.key)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Outbound drill call failed (%s)", type(exc).__name__)
            return JSONResponse(
                {"error": "Unable to place the drill call. Check Twilio logs and try again."},
                status_code=502,
            )

        return JSONResponse(
            {
                "status": "calling",
                "call_sid": call_sid,
                "scenario": scenario.key,
                "to_masked": mask_phone(phone),
                "dry_run": settings.dry_run,
            },
            status_code=202,
        )

    @app.websocket("/ws/dashboard")
    async def dashboard_websocket(websocket: WebSocket) -> None:
        await runtime.hub.connect(websocket)
        await runtime.hub.send_one(
            websocket,
            {
                "type": "hello",
                "service": "redline",
                "dry_run": settings.dry_run,
                "phases": [phase.value for phase in Phase],
                "scenarios": list(SCENARIOS.keys()),
            },
        )
        try:
            while True:
                message = await websocket.receive_text()
                if message == "ping":
                    await runtime.hub.send_one(websocket, {"type": "pong"})
        except WebSocketDisconnect:
            pass
        except Exception as exc:  # noqa: BLE001
            logger.debug("Dashboard socket error (%s)", type(exc).__name__)
        finally:
            runtime.hub.disconnect(websocket)

    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.state.redline = runtime
    app.state.tac = tac
    app.state.voice_channel = voice_channel
    app.state.tac_server = server
    return app


_LAZY_APP: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """Lazily build ``app`` for ``uvicorn src.app:app`` without breaking imports."""
    global _LAZY_APP
    if name == "app":
        if _LAZY_APP is None:
            load_dotenv(override=False)
            _LAZY_APP = create_app()
        return _LAZY_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main() -> None:
    load_dotenv(override=False)
    logging.basicConfig(
        level=os.environ.get("REDLINE_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        settings = Settings.from_env()
    except SettingsError as exc:
        raise SystemExit(f"RedLine configuration error: {exc}") from exc
    import uvicorn

    application = create_app(settings)
    uvicorn.run(application, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
