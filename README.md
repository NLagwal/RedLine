# RedLine — Enterprise Voice Red-Teaming NPC

**Twilio Voice AI Hackathon · Track 2 (“Voice-First NPC”)**  
Live, opt-in AI vishing (“voice phishing”) drills over real phone calls. RedLine plays a realistic, socially-engineered attacker, fires a mid-call trap, then **breaks character the instant the caller passes or fails** and coaches them in a calm second voice.

> Every drill is authorized, watermarked, opt-in, and stoppable with **“abort drill”** or **“stop simulation”**.

![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB) ![Twilio Agent Connect](https://img.shields.io/badge/Twilio-Agent%20Connect-E11D48) ![Google Gemini](https://img.shields.io/badge/Gemini-2.5%20Flash-4285F4) ![License MIT](https://img.shields.io/badge/License-MIT-green)

---

## What RedLine Does

| Phase | Role | What happens |
|-------|------|--------------|
| **1 · `BRIEFING`** | Neutral operator | Inbound callers hear a menu and pick a drill by voice or keypad (`1` IT Security, `2` VP Finance, `3` HR Payroll). Outbound calls triggered from the web dashboard skip straight to `PRETEXT`. |
| **2 · `PRETEXT`** | Active adversary | A realistic, urgent, slightly stressed persona applies social-engineering pressure (urgency, authority, helpfulness, distraction). Spoken turns stay to 1–2 short sentences; live barge-in pivots the tactic. |
| **3 · `TRAP`** | Multi-channel trigger | Mid-call, without pausing the conversation: a watermarked drill SMS is sent (Scenarios 1 & 3), or the caller is pressed to punch a fake 4-digit PIN on their keypad via `dtmfDetection` (Scenario 2). |
| **4 · `MASK_DROP`** | Calm Red-Team Coach | Triggered the instant the caller fails, passes, or says the safe word. Plays a synthetic chime, sends a live ConversationRelay `config` message swapping to the coach voice, delivers a tight ~20-second debrief, sends a post-call vulnerability scorecard by SMS, and persists the outcome/weakness in Twilio Conversation Memory. |

### Scenarios

| # | Scenario | Trap | Fail trigger | Defense habit |
|---|----------|------|--------------|---------------|
| 1 | **Marcus from IT Security** | Watermarked SMS: `[RED-TEAM DRILL — DO NOT SHARE REAL INFO] CorpSSO Verification Code: {6 digits}` | Caller reads back the 6-digit code | Never read or share one-time codes. Hang up and call IT Security on a number you already know. |
| 2 | **VP of Finance at Airport Gate** | DTMF keypad trap: fake 4-digit approval PIN | Caller enters 4 keypad digits | Never approve payments or enter a PIN under urgency. Verify in the official finance system. |
| 3 | **HR / Payroll Support** | Watermarked SMS with mock payroll link + synthetic verification token | Caller reads back the token | Never click payroll links or share verification tokens from unsolicited messages. Open the HR portal yourself. |

A caller **passes** by refusing and insisting on verification through official channels. Saying **`"abort drill"`** or **`"stop simulation"`** unconditionally forces `MASK_DROP` in any phase.

### Callback Escalation

When the same caller dials back, RedLine looks up their stored profile, acknowledges the previous drill on the call (“Welcome back. Call 1 is on file.”), and automatically starts a fresh drill targeting their recorded blind spot with a new code/PIN.

---

## Architecture

```mermaid
flowchart TD
    Caller["Caller / Employee"] -->|"dials Twilio number"| Relay["Twilio Voice + ConversationRelay"]
    UI["Zero-login /dashboard"] -->|"opt-in + POST /api/call-me"| App["RedLine FastAPI + TAC"]
    Relay -->|"/twiml + /ws"| App
    App --> SM["State machine: BRIEFING -> PRETEXT -> TRAP -> MASK_DROP"]
    SM -->|"trap"| Trap["Watermarked SMS / DTMF / Gemini streaming"]
    SM -->|"fail, pass, safe word"| Coach["Relay config: swap to coach voice"]
    Coach --> Score["Post-call scorecard SMS"]
    Coach --> Mem["Conversation Memory + SQLite fallback"]
    Mem -->|"callback escalation"| SM
```

**Stack**

- **Twilio Agent Connect (`tac`)** — `TACConfig`, `TAC`, `TACFastAPIServer`, `VoiceChannel`, `ConversationRelayProviderConfig`, `on_message_ready`, `on_interrupt`, `on_dtmf`, `on_inbound_call_twiml`, outbound `InitiateVoiceConversationOptions`.
- **FastAPI + WebSockets** — `/twiml`, `/ws`, `/api/call-me`, `/api/health`, `/dashboard`, `/ws/dashboard`.
- **Google Gemini (`google-genai`, `gemini-2.5-flash`)** — token-streamed directly into ConversationRelay `text` frames for minimal time-to-first-audio. Deterministic spoken fallbacks keep calls alive if Gemini is unavailable.
- **Twilio Conversation Memory** — outcomes/weaknesses written as observations via TAC/Memory API and injected into prompts with TAC's `MemoryPromptBuilder`. Degrades gracefully to SQLite when Memory is not configured.

---

## ConversationRelay Low-Latency Tuning

Configured on `ConversationRelayProviderConfig.default_twiml_options` (verified in `tests/test_server.py::test_twiml_has_low_latency_conversationrelay_tuning`):

| TwiML attribute | Value | Why |
|-----------------|-------|-----|
| `transcriptionProvider` | `Deepgram` | Fast streaming STT with Flux support |
| `speechModel` | `flux` | Combines transcription + semantic turn detection; unlocks `eotThreshold` |
| `eotThreshold` | `0.65` | Lower than the `0.8` default for snappier end-of-turn replies |
| `speechTimeout` | `1500` ms | Ceiling on silence before Flux forces the turn closed |
| `turnDetection` | `true` | Additional turn-detection flag for dynamic config |
| `interruptible` | `any` | Caller speech or DTMF immediately interrupts TTS; NPC pivots on barge-in |
| `ignoreBackchannel` | `true` | Filters “uh-huh / yeah” so backchannel doesn’t cut the attacker off |
| `echoPromptFiltering` | `true` | Filters agent audio echo from STT |
| `applicationReconnect` | `true` | ConversationRelay reconnect support on transient WebSocket drops |
| `dtmfDetection` | `true` | Required for Scenario 2 PIN capture and BRIEFING keypad menu |
| `ttsProvider` / `voice` | `Google` · `en-US-Neural2-D` | Frantic attacker voice (configurable via `ATTACKER_VOICE_ID`) |
| Coach voice swap | `config` message → `en-US-Neural2-C` | Live mid-call voice change without dropping audio (`COACH_VOICE_ID`) |

**Streaming:** `VoiceLLM.stream_voice()` uses Gemini's async `generate_content_stream` and yields cleaned spoken tokens to `VoiceChannel.send_response()` as an async generator. Markdown, bullets, emojis and newlines are stripped from every chunk.

**Mask-drop sequence:** synthetic chime `play` message (`static/mask-drop-chime.mp3` served publicly at `/static/…`) → ConversationRelay `config` message changing the active language's `voice`/`ttsProvider` to the coach → streamed coach debrief → scorecard SMS + memory write. Scorecard/memory finalization runs in an independent task so a caller talking over the debrief cannot cancel safety actions.

---

## Mandatory Safety & Trust Guardrails

- **PII redaction** — `src/tools.py::redact_pii()` scrubs credit cards, SSNs, passwords, PIN/OTP context and long/unprompted sensitive numbers before anything is logged, stored in SQLite, persisted to Twilio Memory, or streamed to the dashboard.
- **Watermarked traps** — every drill SMS begins with `[RED-TEAM DRILL…` (full watermark `[RED-TEAM DRILL — DO NOT SHARE REAL INFO]`); the post-call scorecard also starts with `[RED-TEAM DRILL — SCORECARD]`.
- **Opt-in enforcement** — `POST /api/call-me` rejects any request unless `opt_in` is JSON boolean `true`, validates E.164 format, and honors an optional `ALLOWED_TEST_NUMBERS` allowlist.
- **Instant safe word** — `"abort drill"` / `"stop simulation"` (normalized, case-insensitive) unconditionally forces `MASK_DROP` with outcome `ABORT`, independent of scenario phase.
- **No raw DTMF logging** — keypad digits from Scenario 2 are only counted (`digits_entered/4`); raw digits never reach logs, transcript, dashboard or memory. Briefing menu digits are recorded only as the scenario label.
- **Hashed caller keys** — local SQLite stores a SHA-256 hash of the phone number, never the raw number.
- **Resilient fallback** — without `TWILIO_CONVERSATION_CONFIGURATION_ID` or `TWILIO_MEMORY_STORE_SID`, RedLine boots in ConversationRelay-only mode with local SQLite memory; without `GEMINI_API_KEY`, deterministic scripted lines keep the drill functional.
- **Dry-run mode** — `REDLINE_DRY_RUN=true` simulates outbound calls and SMS without hitting Twilio.

---

## Quick Start

### 1. Prerequisites

- Python 3.12 + [`uv`](https://docs.astral.sh/uv/)
- A Twilio account with a voice + SMS capable number
- [ngrok](https://ngrok.com/) (or any public HTTPS tunnel)
- Optional: Google AI Studio API key for Gemini; optional Twilio Conversation Orchestrator + Conversation Memory

### 2. Install and configure

```bash
uv sync
cp .env.example .env
# Edit .env with your credentials and public domain
```

Expose port 8000 publicly and put the host (without `https://`) into `TWILIO_VOICE_PUBLIC_DOMAIN`:

```bash
ngrok http 8000
# e.g. TWILIO_VOICE_PUBLIC_DOMAIN=abc123.ngrok-free.app
```

In the Twilio Console, configure your phone number’s **Voice webhook** to `POST https://<your-domain>/twiml`.

### 3. Run locally

```bash
uv run python -m src.app
# or explicitly:
uv run uvicorn src.app:app --host 127.0.0.1 --port 8000
```

Open `http://localhost:8000/dashboard` for the zero-login dashboard (Call Me Now opt-in form + live transcript/tactic tracker). Health check: `GET http://localhost:8000/api/health`.

### 4. Test

```bash
uv run pytest -q          # 29 tests, no live Twilio/Gemini calls required
uv run ruff check src tests
```

### 5. Docker

```bash
docker build -t redline .
docker run --rm -p 8000:8000 --env-file .env redline
```

---

## Environment Variables (`.env` keys to fill in)

| Variable | Required | Description |
|----------|----------|-------------|
| `TWILIO_ACCOUNT_SID` | Yes | Twilio Account SID (`AC…`) |
| `TWILIO_AUTH_TOKEN` | Yes | Twilio Auth Token |
| `TWILIO_API_KEY` | Yes | Twilio API Key SID (`SK…`) |
| `TWILIO_API_SECRET` | Yes | Twilio API Key Secret |
| `TWILIO_PHONE_NUMBER` | Yes | Voice + SMS sender number (E.164) |
| `TWILIO_PHONE_NUMBERS` | No | Comma-separated full sender allowlist |
| `TWILIO_VOICE_PUBLIC_DOMAIN` | Yes | ngrok/public host without `https://` |
| `TWILIO_CONVERSATION_CONFIGURATION_ID` | No | Enables orchestrated TAC + Twilio Memory retrieval |
| `TWILIO_MEMORY_STORE_SID` | No | Direct Memory store ID when not using full orchestration |
| `TWILIO_MEMORY_PROFILE_TRAIT_GROUPS` | No | e.g. `Contact,Preferences` |
| `ALLOWED_TEST_NUMBERS` | Recommended | Comma-separated allowlist for outbound calls |
| `GEMINI_API_KEY` | Optional | Enables Gemini streaming; scripted fallback without it |
| `GEMINI_MODEL` | No | Default `gemini-2.5-flash` |
| `TTS_PROVIDER` | No | Default `Google` |
| `ATTACKER_VOICE_ID` | No | Default `en-US-Neural2-D` |
| `COACH_VOICE_ID` | No | Default `en-US-Neural2-C` |
| `REDLINE_LANGUAGE` | No | Default `en-US` |
| `TRANSCRIPTION_PROVIDER` | No | Default `Deepgram` |
| `SPEECH_MODEL` | No | Default `flux` |
| `REDLINE_EOT_THRESHOLD` | No | Default `0.65` |
| `REDLINE_SPEECH_TIMEOUT` | No | Default `1500` ms |
| `REDLINE_SQLITE_PATH` | No | Default `data/redline.db` |
| `REDLINE_DRY_RUN` | No | `true` simulates calls/SMS without Twilio network |
| `REDLINE_TRAP_AFTER_TURNS` | No | Caller turns before trap fires (default `1`) |
| `REDLINE_HOST` / `REDLINE_PORT` | No | Default `127.0.0.1:8000` |

> **Twilio Memory fallback:** if neither `TWILIO_CONVERSATION_CONFIGURATION_ID` nor `TWILIO_MEMORY_STORE_SID` is set, RedLine still boots and runs end-to-end with local SQLite memory. Configure either to mirror outcomes/weaknesses into Twilio Conversation Memory.

---

## Project Structure

```text
RedLine/
├── LICENSE                      # MIT (Copyright 2026 Nakul Lagwal)
├── .gitignore
├── .env.example                 # Documented environment keys
├── README.md
├── Dockerfile
├── pyproject.toml
├── uv.lock
├── static/
│   ├── mask-drop-chime.mp3      # Synthetic 0.6s two-tone mask-drop chime
│   └── dashboard.html           # Dark-mode opt-in + live dashboard
├── src/
│   ├── __init__.py
│   ├── config.py                # Typed Settings + voice IDs
│   ├── scenarios.py             # 3 personas, prompts, spoken-only rules
│   ├── state_machine.py         # Deterministic 4-phase state machine
│   ├── tools.py                 # PII redactor, watermarked SMS, DTMF, voice swap
│   ├── memory.py                # TAC MemoryPromptBuilder + SQLite fallback
│   ├── scorecard.py             # Post-call SMS scorecard formatter/sender
│   ├── llm.py                   # Streaming Gemini client + voice sanitization
│   └── app.py                   # FastAPI + TAC wiring and dashboard sockets
└── tests/
    ├── test_state_machine.py    # Scenarios, DTMF, pass/abort, redaction, memory
    └── test_server.py           # FastAPI/TAC routes, guardrails, runtime flows
```

## API Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/twiml` | Twilio Voice webhook → ConversationRelay TwiML (TAC signature validated) |
| `WS` | `/ws` | ConversationRelay media/control socket (TAC) |
| `POST` | `/conversation-relay-callback` | ConversationRelay cleanup callback (TAC) |
| `POST` | `/webhook` | Conversation Orchestrator webhook (TAC) |
| `GET` | `/dashboard` | Zero-login dark-mode dashboard |
| `POST` | `/api/call-me` | Opt-in outbound “Call Me Now” trigger |
| `GET` | `/api/scenarios` | Scenario metadata for the dashboard |
| `GET` | `/api/health` | Health + memory backend status |
| `WS` | `/ws/dashboard` | Live transcript, phase, trap and outcome events |
| `GET` | `/static/*` | Dashboard assets + mask-drop chime |

---

## License

MIT © 2026 Nakul Lagwal — see [LICENSE](LICENSE).
