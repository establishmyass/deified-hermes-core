"""Self-contained audio magic-byte sniffer and OpenAI-compatible HTTP ASR/TTS providers.

Eliminates any dependency on legacy upstream tools/ or agent/ packages while
enforcing strict size caps, container header validation, and credential redaction.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import httpx

HARD_MAX_AUDIO_BYTES = 25 * 1024 * 1024
HARD_MAX_TIMEOUT_SEC = 120.0

CONTAINER_TO_EXT = {c: f".{c}" for c in ("m4a", "mp4", "ogg", "flac", "wav", "mp3", "aac", "webm", "caf")}
_MP4_AUDIO_BRANDS = (b"m4a ", b"m4b ")
_PREFIX_CONTAINERS = ((b"OggS", "ogg"), (b"fLaC", "flac"), (b"ID3", "mp3"), (b"caff", "caf"))
_SUPPORTED_TTS_FORMATS = frozenset({"mp3", "wav", "ogg", "opus", "flac", "webm"})


def sniff_container(data: bytes) -> str | None:
    """Return canonical audio container type from magic bytes, or None when unrecognized."""
    if len(data) >= 8 and data[4:8] == b"ftyp":
        if len(data) >= 12 and data[8:12].lower() in _MP4_AUDIO_BRANDS:
            return "m4a"
        return "mp4"
    for prefix, container in _PREFIX_CONTAINERS:
        if data.startswith(prefix):
            return container
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0:
        return "aac" if (data[1] & 0xF6) == 0xF0 else "mp3"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "webm"
    return None


class AudioServiceError(ValueError):
    """Safe error message suitable for server-side logging without leaking upstream secrets."""


class _BaseHttpAudioProvider:
    name = "http"

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout_sec: float = 60.0,
        max_bytes: int = HARD_MAX_AUDIO_BYTES,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        try:
            url = httpx.URL(base_url)
        except (TypeError, httpx.InvalidURL):
            raise ValueError("Invalid audio base_url.") from None
        if url.scheme not in {"http", "https"} or not url.host or url.userinfo or url.query or url.fragment:
            raise ValueError("Audio base_url must be an HTTP(S) API base URL.")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("Audio model is required.")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 0 < max_bytes <= HARD_MAX_AUDIO_BYTES:
            raise ValueError("Audio max_bytes must be a positive integer of at most 25 MiB.")
        if (
            not isinstance(timeout_sec, (int, float))
            or isinstance(timeout_sec, bool)
            or not 0 < timeout_sec <= HARD_MAX_TIMEOUT_SEC
        ):
            raise ValueError("Audio timeout_sec must be positive and at most 120 seconds.")

        self.base_url = str(url).rstrip("/")
        if not self.base_url.endswith("/v1"):
            self.base_url += "/v1"
        self.model = model.strip()
        self.max_bytes = max_bytes
        self.timeout_sec = float(timeout_sec)
        if api_key and not (isinstance(api_key, str) and api_key.isascii() and api_key.isprintable()):
            raise ValueError("Invalid audio API key.")
        self._api_key = api_key
        self._headers = {"Accept-Encoding": "identity"}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"
        self._transport = transport

    def _post(self, endpoint: str, limit: int, **kwargs: Any) -> bytes:
        try:
            with httpx.Client(transport=self._transport, timeout=self.timeout_sec) as client:
                with client.stream(
                    "POST", f"{self.base_url}/audio/{endpoint}", headers=self._headers, **kwargs
                ) as response:
                    if not response.is_success:
                        raise AudioServiceError(f"Audio service returned HTTP {response.status_code}.")
                    media_type = response.headers.get("content-type", "").partition(";")[0].lower()
                    if endpoint == "speech" and media_type and not (
                        media_type.startswith("audio/") or media_type == "application/octet-stream"
                    ):
                        raise AudioServiceError("Audio service returned a non-audio response.")
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        if len(body) + len(chunk) > limit:
                            raise AudioServiceError("Audio service response exceeds the size limit.")
                        body.extend(chunk)
                    if not body:
                        raise AudioServiceError("Audio service returned an empty response.")
                    return bytes(body)
        except AudioServiceError:
            raise
        except httpx.TimeoutException:
            raise AudioServiceError("Audio service deadline exceeded.") from None
        except Exception:
            raise AudioServiceError("Audio service request failed.") from None


class HttpOpenAICompatibleTTSProvider(_BaseHttpAudioProvider):
    """Synchronous OpenAI-compatible HTTP speech synthesis provider."""

    def synthesize(
        self,
        text: str,
        output_path: str | Path | None = None,
        *,
        voice: str | None = None,
        model: str | None = None,
        speed: float | None = None,
        format: str = "mp3",
    ) -> bytes:
        fmt = format if format in _SUPPORTED_TTS_FORMATS else "mp3"
        payload: dict[str, Any] = {
            "input": text,
            "model": model or self.model,
            "voice": voice or "alloy",
            "response_format": "opus" if fmt == "ogg" else fmt,
        }
        if speed is not None:
            payload["speed"] = speed
        audio = self._post("speech", self.max_bytes, json=payload)
        if not sniff_container(audio):
            raise AudioServiceError("Audio service returned invalid audio bytes.")
        if self._api_key and self._api_key.encode("ascii") in audio:
            raise AudioServiceError("Audio service returned a reflected credential.")
        if output_path is not None:
            out = Path(output_path)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(out, flags, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(audio)
        return audio


class HttpOpenAICompatibleASRProvider(_BaseHttpAudioProvider):
    """Synchronous OpenAI-compatible HTTP audio transcription provider."""

    def transcribe(
        self,
        file_path: str | Path,
        *,
        model: str | None = None,
        language: str | None = None,
        prompt: str | None = None,
    ) -> dict[str, Any]:
        try:
            path = Path(file_path)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            with os.fdopen(fd, "rb") as handle:
                st = os.fstat(handle.fileno())
                if not stat.S_ISREG(st.st_mode):
                    return {"success": False, "error": "Audio input must be a regular file."}
                if st.st_size > self.max_bytes:
                    return {"success": False, "error": "Audio file exceeds the size limit."}
                audio = handle.read(self.max_bytes + 1)
            if len(audio) > self.max_bytes:
                return {"success": False, "error": "Audio file exceeds the size limit."}
            if not sniff_container(audio):
                return {"success": False, "error": "Invalid audio file header."}
            fields: dict[str, str] = {"model": model or self.model}
            if language:
                fields["language"] = language
            if prompt:
                fields["prompt"] = prompt
            raw = self._post("transcriptions", HARD_MAX_AUDIO_BYTES, data=fields, files={"file": (path.name, audio)})
            transcript = json.loads(raw.decode("utf-8"))["text"]
            if not isinstance(transcript, str):
                raise TypeError("Expected string transcript")
            if self._api_key and self._api_key in transcript:
                transcript = transcript.replace(self._api_key, "[REDACTED]")
            return {"success": True, "transcript": transcript, "text": transcript}
        except FileNotFoundError:
            return {"success": False, "error": "Audio file not found."}
        except AudioServiceError as exc:
            return {"success": False, "error": str(exc)}
        except Exception:
            return {"success": False, "error": "Could not transcribe audio payload."}
