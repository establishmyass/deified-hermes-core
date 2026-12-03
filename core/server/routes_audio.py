"""Server-side audio relay (/api/audio/transcribe and /api/audio/speak); upstream keys stay server-side."""

from __future__ import annotations

import asyncio
import os
import tempfile
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from core.audio import sniff_container
from core.storage.models import UserRecord

from .auth import get_state, require_non_viewer

router = APIRouter(prefix="/api/audio", tags=["audio"])

_ALLOWED_AUDIO_MIMES = frozenset({
    "audio/mpeg",
    "audio/mp3",
    "audio/wav",
    "audio/x-wav",
    "audio/wave",
    "audio/ogg",
    "audio/opus",
    "audio/flac",
    "audio/x-flac",
    "audio/mp4",
    "audio/m4a",
    "audio/x-m4a",
    "audio/webm",
    "application/octet-stream",
})

_FORMAT_TO_MIME = {
    "mp3": "audio/mpeg",
    "wav": "audio/wav",
    "ogg": "audio/ogg",
    "opus": "audio/ogg",
    "flac": "audio/flac",
    "m4a": "audio/mp4",
    "webm": "audio/webm",
}


class SpeakBody(BaseModel):
    text: str = Field(min_length=1, max_length=8000)
    voice: str | None = Field(default=None, max_length=64)
    output_format: str = Field(default="mp3", pattern=r"^(mp3|wav|ogg|opus|flac|webm)$")


@router.post("/transcribe")
async def transcribe_audio(
    request: Request,
    user: UserRecord = Depends(require_non_viewer),
) -> dict[str, Any]:
    state = get_state(request)
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type and content_type not in _ALLOWED_AUDIO_MIMES:
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="Unsupported audio media type")

    limit = state.config.max_audio_bytes
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > limit:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Audio exceeds 25 MiB limit")

    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > limit:
            raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Audio exceeds 25 MiB limit")
        buf.extend(chunk)

    if not buf:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty audio payload")

    detected = sniff_container(bytes(buf[:64]))
    if detected is None:
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="Unrecognized audio container")

    if state.asr_provider is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="ASR provider is not configured")

    tmp_dir = state.config.data_root / "tmp"
    tmp_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix="asr-", suffix=f".{detected}", dir=tmp_dir)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(buf)
        result = await asyncio.to_thread(state.asr_provider.transcribe, tmp_path)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail="Audio transcription service failed"
        ) from None
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

    if isinstance(result, dict):
        if result.get("success") is False:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY, detail="Audio transcription service failed"
            )
        transcript = str(result.get("transcript") or result.get("text") or "")
    else:
        transcript = str(result or "")
    return {"transcript": transcript, "format": detected}


@router.post("/speak")
async def speak_audio(
    body: SpeakBody,
    request: Request,
    user: UserRecord = Depends(require_non_viewer),
) -> Response:
    state = get_state(request)
    if state.tts_provider is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="TTS provider is not configured")

    tmp_dir = state.config.data_root / "tmp"
    tmp_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix="tts-", suffix=f".{body.output_format}", dir=tmp_dir)
    os.close(fd)
    try:
        kwargs: dict[str, Any] = {"output_path": tmp_path}
        if body.voice:
            kwargs["voice"] = body.voice
        raw = await asyncio.to_thread(state.tts_provider.synthesize, body.text, **kwargs)
        if isinstance(raw, (bytes, bytearray)) and raw:
            audio_bytes = bytes(raw)
        elif os.path.exists(tmp_path) and os.path.getsize(tmp_path) > 0:
            with open(tmp_path, "rb") as handle:
                audio_bytes = handle.read(state.config.max_audio_bytes + 1)
        else:
            raise RuntimeError("Empty TTS output")
        if len(audio_bytes) > state.config.max_audio_bytes:
            raise RuntimeError("TTS output exceeded limit")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail="Speech synthesis service failed"
        ) from None
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

    return Response(
        content=audio_bytes,
        media_type=_FORMAT_TO_MIME.get(body.output_format, "audio/mpeg"),
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )
