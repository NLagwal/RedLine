"""Streaming Google Gemini client with strict spoken-voice formatting.

Tokens are streamed as they arrive so ConversationRelay can start TTS early.
If ``GEMINI_API_KEY`` is missing or the API fails before any token is emitted,
a deterministic scripted fallback is streamed instead so a live drill never
stalls.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import AsyncIterator

logger = logging.getLogger("redline.llm")

_MARKDOWN_RE = re.compile(r"[*_`#>|~]+")
_EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF\U00002600-\U000027BF\U0001F1E6-\U0001F1FF]+",
    flags=re.UNICODE,
)
_MULTISPACE_RE = re.compile(r"[ \t]+")
_NEWLINE_RE = re.compile(r"[\r\n]+")


def sanitize_spoken_text(text: str | None) -> str:
    """Strip markdown, bullets, emojis and newlines from spoken output."""
    if not text:
        return ""
    cleaned = _MARKDOWN_RE.sub("", text)
    cleaned = _EMOJI_RE.sub("", cleaned)
    cleaned = _NEWLINE_RE.sub(" ", cleaned)
    cleaned = re.sub(r"^\s*[-•]\s*", "", cleaned)
    cleaned = _MULTISPACE_RE.sub(" ", cleaned)
    return cleaned.strip()


def _clean_stream_chunk(text: str) -> str:
    """Clean a streaming chunk without destroying leading word spacing."""
    if not text:
        return ""
    cleaned = _MARKDOWN_RE.sub("", text)
    cleaned = _EMOJI_RE.sub("", cleaned)
    cleaned = _NEWLINE_RE.sub(" ", cleaned)
    cleaned = _MULTISPACE_RE.sub(" ", cleaned)
    # Drop bullet markers that start a token.
    if cleaned.strip() in {"-", "•"}:
        return ""
    return cleaned


def _chunk_words(text: str) -> list[str]:
    words = text.split(" ")
    chunks: list[str] = []
    for idx, word in enumerate(words):
        if not word:
            continue
        chunks.append(word if idx == 0 else " " + word)
    return chunks


class VoiceLLM:
    """Async streaming Gemini wrapper tuned for short spoken turns."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str = "gemini-2.5-flash",
        *,
        max_output_tokens: int = 120,
        temperature: float = 0.9,
    ):
        self.api_key = api_key
        self.model = model
        self.max_output_tokens = max_output_tokens
        self.temperature = temperature
        self._client = None

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def _get_client(self):
        if self._client is None:
            from google import genai

            self._client = genai.Client(api_key=self.api_key)
        return self._client

    async def stream_voice(
        self,
        system_prompt: str,
        history: list[tuple[str, str]],
        fallback_text: str,
        *,
        max_output_tokens: int | None = None,
    ) -> AsyncIterator[str]:
        """Yield spoken tokens for one turn (falls back if Gemini is unavailable)."""
        if not self.api_key:
            async for chunk in self._stream_fallback(fallback_text):
                yield chunk
            return

        from google.genai import types

        contents: list[types.Content] = []
        for role, text in history[-10:]:
            gemini_role = "user" if role == "user" else "model"
            contents.append(
                types.Content(
                    role=gemini_role,
                    parts=[types.Part.from_text(text=sanitize_spoken_text(text) or "…")],
                )
            )
        if not contents:
            contents.append(
                types.Content(role="user", parts=[types.Part.from_text(text="Begin the call.")])
            )

        emitted = False
        try:
            config = types.GenerateContentConfig(
                system_instruction=system_prompt,
                temperature=self.temperature,
                max_output_tokens=max_output_tokens or self.max_output_tokens,
                thinking_config=types.ThinkingConfig(thinking_budget=0),
            )
            stream = await self._get_client().aio.models.generate_content_stream(
                model=self.model,
                contents=contents,
                config=config,
            )
            async for chunk in stream:
                chunk_text = getattr(chunk, "text", None)
                if not chunk_text:
                    continue
                cleaned = _clean_stream_chunk(chunk_text)
                if cleaned:
                    emitted = True
                    yield cleaned
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - keep the call alive on LLM failure
            logger.warning("Gemini streaming failed (%s); using fallback", type(exc).__name__)
            if not emitted:
                async for chunk in self._stream_fallback(fallback_text):
                    yield chunk

        if not emitted:
            async for chunk in self._stream_fallback(fallback_text):
                yield chunk

    async def _stream_fallback(self, fallback_text: str) -> AsyncIterator[str]:
        text = sanitize_spoken_text(fallback_text)
        if not text:
            return
        for chunk in _chunk_words(text):
            await asyncio.sleep(0)
            yield chunk
