"""Twilio Conversation Memory integration with local SQLite fallback.

Design:
- Structured caller progress is always stored locally in SQLite (keyed by a
  SHA-256 hash of the phone number, never the raw number).
- When Twilio Conversation Memory is configured (via TAC or
  ``TWILIO_MEMORY_STORE_SID``), outcomes and weaknesses are also written as
  observations on the caller's Twilio profile, and caller history can be
  hydrated from Twilio when local state is empty.
- TAC's ``MemoryPromptBuilder`` composes memory/profile context into the
  system prompt.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import Settings, normalize_phone
from .scenarios import SCENARIOS, choose_escalation_scenario
from .tools import redact_pii

logger = logging.getLogger("redline.memory")

_SOURCE = "redline-red-team-drill"


def caller_key(address: str | None) -> str:
    """Hash a phone/address before it touches local storage."""
    normalized = normalize_phone(address)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:32]


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class CallerMemory:
    """Structured per-caller RedLine drill history."""

    caller_key: str
    runs: int = 0
    last_outcome: str = ""
    last_scenario: str = ""
    weak_areas: list[str] = field(default_factory=list)
    updated_at: str = ""

    @property
    def blind_spot(self) -> str | None:
        """Most relevant scenario to re-test on a callback."""
        if self.weak_areas:
            for key in self.weak_areas:
                if key in SCENARIOS:
                    return key
        if self.last_scenario in SCENARIOS:
            return self.last_scenario
        return None

    def to_prompt_summary(self) -> str:
        """Redacted, PII-free summary injected into the LLM system prompt."""
        if self.runs <= 0:
            return ""
        weakness = ", ".join(self.weak_areas) if self.weak_areas else "none recorded"
        lines = [
            "## RedLine Drill History (returning caller)",
            f"- Completed drills: {self.runs}",
            f"- Last outcome: {self.last_outcome or 'unknown'}",
            f"- Last scenario: {self.last_scenario or 'unknown'}",
            f"- Weak areas: {weakness}",
        ]
        escalation = choose_escalation_scenario(self)
        if escalation is not None:
            lines.append(
                f"- Recommended callback focus: {escalation.short_label} "
                f"({escalation.tactic_label})"
            )
        return "\n".join(lines)


class SQLiteMemoryStore:
    """Local SQLite fallback + telemetry store."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS caller_memory (
                    caller_key TEXT PRIMARY KEY,
                    runs INTEGER NOT NULL DEFAULT 0,
                    last_outcome TEXT NOT NULL DEFAULT '',
                    last_scenario TEXT NOT NULL DEFAULT '',
                    weak_areas TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS redline_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    caller_key TEXT NOT NULL,
                    conversation_id TEXT,
                    scenario TEXT,
                    outcome TEXT,
                    trigger_reason TEXT,
                    redacted_summary TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    @staticmethod
    def _row_to_memory(row: sqlite3.Row) -> CallerMemory:
        try:
            weak_areas = json.loads(row["weak_areas"] or "[]")
        except json.JSONDecodeError:
            weak_areas = []
        if not isinstance(weak_areas, list):
            weak_areas = []
        return CallerMemory(
            caller_key=row["caller_key"],
            runs=int(row["runs"] or 0),
            last_outcome=row["last_outcome"] or "",
            last_scenario=row["last_scenario"] or "",
            weak_areas=[str(item) for item in weak_areas],
            updated_at=row["updated_at"] or "",
        )

    def get_sync(self, address: str | None) -> CallerMemory | None:
        if not address:
            return None
        key = caller_key(address)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM caller_memory WHERE caller_key = ?", (key,)
            ).fetchone()
        return self._row_to_memory(row) if row is not None else None

    async def get(self, address: str | None) -> CallerMemory | None:
        return self.get_sync(address)

    def save_sync(self, memory: CallerMemory) -> CallerMemory:
        memory.updated_at = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO caller_memory
                    (caller_key, runs, last_outcome, last_scenario, weak_areas, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(caller_key) DO UPDATE SET
                    runs = excluded.runs,
                    last_outcome = excluded.last_outcome,
                    last_scenario = excluded.last_scenario,
                    weak_areas = excluded.weak_areas,
                    updated_at = excluded.updated_at
                """,
                (
                    memory.caller_key,
                    memory.runs,
                    memory.last_outcome,
                    memory.last_scenario,
                    json.dumps(memory.weak_areas),
                    memory.updated_at,
                ),
            )
            self._conn.commit()
        return memory

    async def save(self, memory: CallerMemory) -> CallerMemory:
        return self.save_sync(memory)

    def record_event_sync(
        self,
        *,
        key: str,
        conversation_id: str | None,
        scenario: str | None,
        outcome: str | None,
        trigger_reason: str | None,
        summary: str,
    ) -> None:
        safe_summary = redact_pii(summary)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO redline_events
                    (caller_key, conversation_id, scenario, outcome, trigger_reason,
                     redacted_summary, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    conversation_id,
                    scenario,
                    outcome,
                    trigger_reason,
                    safe_summary,
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    def updated_record_after_drill(
        self,
        address: str,
        *,
        scenario: str,
        outcome: str,
        weakness: str,
        conversation_id: str | None,
        trigger_reason: str,
        summary: str,
    ) -> CallerMemory:
        key = caller_key(address)
        memory = self.get_sync(address) or CallerMemory(caller_key=key)
        memory.runs += 1
        memory.last_outcome = outcome
        memory.last_scenario = scenario
        if outcome == "FAIL" and scenario:
            if scenario not in memory.weak_areas:
                memory.weak_areas.append(scenario)
        elif outcome == "PASS" and scenario and scenario in memory.weak_areas:
            memory.weak_areas.remove(scenario)
        self.save_sync(memory)
        self.record_event_sync(
            key=key,
            conversation_id=conversation_id,
            scenario=scenario,
            outcome=outcome,
            trigger_reason=trigger_reason,
            summary=summary,
        )
        return memory

    def count_events(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM redline_events").fetchone()
        return int(row["n"]) if row else 0

    def raw_rows_text(self) -> str:
        """Debug helper used by tests to prove no raw PII was persisted."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT caller_key, last_outcome, last_scenario, weak_areas FROM caller_memory"
            ).fetchall()
            events = self._conn.execute(
                "SELECT redacted_summary FROM redline_events"
            ).fetchall()
        return " ".join(str(tuple(row)) for row in rows + events)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class HybridMemoryStore:
    """SQLite-first store with optional Twilio Conversation Memory sync."""

    def __init__(
        self,
        sqlite: SQLiteMemoryStore,
        *,
        memory_client: Any | None = None,
        settings: Settings | None = None,
    ):
        self.sqlite = sqlite
        self.memory_client = memory_client
        self.settings = settings

    @property
    def twilio_enabled(self) -> bool:
        return self.memory_client is not None

    @property
    def backend_name(self) -> str:
        return "twilio-conversation-memory+sqlite" if self.twilio_enabled else "sqlite-fallback"

    def get_sync(self, address: str | None) -> CallerMemory | None:
        return self.sqlite.get_sync(address)

    async def get(self, address: str | None) -> CallerMemory | None:
        local = await self.sqlite.get(address)
        if local is not None:
            return local
        if self.memory_client is None or not address:
            return None
        hydrated = await self._hydrate_from_twilio(address)
        if hydrated is not None:
            await self.sqlite.save(hydrated)
        return hydrated

    async def record_outcome(
        self,
        address: str,
        *,
        conversation_id: str | None,
        scenario: str,
        outcome: str,
        trigger_reason: str,
        weakness: str,
        summary: str,
    ) -> CallerMemory:
        safe_summary = redact_pii(summary)
        memory = self.sqlite.updated_record_after_drill(
            address,
            scenario=scenario,
            outcome=outcome,
            weakness=weakness,
            conversation_id=conversation_id,
            trigger_reason=trigger_reason,
            summary=safe_summary,
        )
        if self.memory_client is not None and address:
            try:
                await self._persist_twilio(
                    address=address,
                    memory=memory,
                    scenario=scenario,
                    outcome=outcome,
                    weakness=weakness,
                    trigger_reason=trigger_reason,
                    summary=safe_summary,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - never fail a call on memory sync
                logger.warning(
                    "Twilio Conversation Memory sync failed; SQLite kept local copy (%s)",
                    type(exc).__name__,
                )
        return memory

    async def _resolve_profile_id(self, address: str) -> str | None:
        client = self.memory_client
        if client is None:
            return None
        lookup = await client.lookup_profile(id_type="phone", value=normalize_phone(address))
        if lookup.profiles:
            return str(lookup.profiles[0])
        return str(
            await client.create_profile({"Contact": {"phone": normalize_phone(address)}})
        )

    @staticmethod
    def _observation_content(
        *,
        memory: CallerMemory,
        scenario: str,
        outcome: str,
        weakness: str,
        trigger_reason: str,
        summary: str,
    ) -> str:
        safe_summary = redact_pii(summary)
        return (
            f"[REDLINE DRILL] runs={memory.runs}; outcome={outcome}; "
            f"scenario={scenario}; weakness={weakness or 'none'}; "
            f"trigger={trigger_reason}; summary={safe_summary}"
        )[:4096]

    async def _persist_twilio(
        self,
        *,
        address: str,
        memory: CallerMemory,
        scenario: str,
        outcome: str,
        weakness: str,
        trigger_reason: str,
        summary: str,
    ) -> None:
        client = self.memory_client
        if client is None:
            return
        profile_id = await self._resolve_profile_id(address)
        if not profile_id:
            return
        content = self._observation_content(
            memory=memory,
            scenario=scenario,
            outcome=outcome,
            weakness=weakness,
            trigger_reason=trigger_reason,
            summary=summary,
        )
        await client.create_observation(
            profile_id=profile_id,
            content=content,
            source=_SOURCE,
        )

    async def _hydrate_from_twilio(self, address: str) -> CallerMemory | None:
        client = self.memory_client
        if client is None:
            return None
        lookup = await client.lookup_profile(id_type="phone", value=normalize_phone(address))
        if not lookup.profiles:
            return None
        profile_id = str(lookup.profiles[0])
        response = await client.retrieve_memory(
            profile_id=profile_id,
            query="RedLine drill outcome weakness",
            observations_limit=10,
            summaries_limit=0,
            communications_limit=0,
        )
        observations = getattr(response, "observations", None) or []
        parsed: CallerMemory | None = None
        for observation in observations:
            content = getattr(observation, "content", "") or ""
            if "[REDLINE DRILL]" not in content:
                continue
            fields = _parse_observation(content)
            if fields:
                parsed = CallerMemory(
                    caller_key=caller_key(address),
                    runs=int(fields.get("runs", "1") or 1),
                    last_outcome=fields.get("outcome", ""),
                    last_scenario=fields.get("scenario", ""),
                    weak_areas=(
                        [fields["scenario"]]
                        if fields.get("outcome") == "FAIL" and fields.get("scenario")
                        else []
                    ),
                )
                break
        return parsed

    def compose_system_prompt(
        self,
        system_prompt: str,
        *,
        memory_response: Any | None = None,
        session: Any | None = None,
        local_memory: CallerMemory | None = None,
    ) -> str:
        """Use TAC's MemoryPromptBuilder then append local drill history."""
        base = system_prompt or ""
        try:
            from tac.adapters.options import AdapterOptions
            from tac.adapters.prompt_builder import MemoryPromptBuilder

            options: AdapterOptions
            if self.settings is not None and self.settings.memory_trait_groups:
                options = AdapterOptions(profile_traits=self.settings.memory_trait_groups)
            else:
                options = AdapterOptions()
            base = MemoryPromptBuilder.compose(
                base,
                memory_response=memory_response,
                context=session,
                options=options,
            )
        except Exception:  # noqa: BLE001 - memory prompt enrichment must be best-effort
            logger.debug("MemoryPromptBuilder unavailable; using base prompt")
        if local_memory is not None:
            summary = redact_pii(local_memory.to_prompt_summary())
            if summary:
                base = f"{base}\n\n{summary}" if base else summary
        return base

    def close(self) -> None:
        self.sqlite.close()


def _parse_observation(content: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for key in ("runs", "outcome", "scenario", "weakness", "trigger"):
        marker = f"{key}="
        idx = content.find(marker)
        if idx == -1:
            continue
        rest = content[idx + len(marker) :]
        for sep in ("; ", "\n"):
            end = rest.find(sep)
            if end != -1:
                rest = rest[:end]
        result[key] = rest.strip()
    return result


def build_memory_store(settings: Settings, tac: Any | None = None) -> HybridMemoryStore:
    """Build the hybrid store, degrading to SQLite when Twilio Memory is absent."""
    sqlite = SQLiteMemoryStore(settings.sqlite_path)
    memory_client = getattr(tac, "conversation_memory_client", None) if tac is not None else None
    if (
        memory_client is None
        and settings.twilio_memory_store_sid
        and settings.twilio_api_key
        and settings.twilio_api_secret
    ):
        try:
            from tac.context.memory import MemoryClient

            memory_client = MemoryClient(
                store_id=settings.twilio_memory_store_sid,
                api_key=settings.twilio_api_key,
                api_secret=settings.twilio_api_secret,
                region=settings.twilio_region,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Twilio Conversation Memory client unavailable; SQLite fallback active (%s)",
                type(exc).__name__,
            )
            memory_client = None
    if memory_client is None:
        logger.info("Twilio Conversation Memory not configured; using local SQLite memory fallback")
    return HybridMemoryStore(sqlite, memory_client=memory_client, settings=settings)
