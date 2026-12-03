"""Bounded, bidirectional JSON RPC on the child stdio socket.

Nested ctx requests run on the calling thread, in its authenticated workspace
context. A single deadline covers the whole exchange, including partial frames.
"""

import itertools
import json
import struct
import time


class PluginHostUnavailable(RuntimeError):
    """The generation exited, timed out, or lost its transport."""


_LIMIT = 1 << 20
_ERRORS = {cls.__name__: cls for cls in (PermissionError, ValueError, TypeError, RuntimeError,
                                         FileNotFoundError, KeyError, PluginHostUnavailable)}


class Channel:
    def __init__(self, stream, generation, handle):
        self.stream = stream
        self.generation = generation
        self.handle = handle
        self.ids = itertools.count(1)
        self.origin = None

    def _timeout(self, deadline):
        seconds = None if deadline is None else deadline - time.monotonic()
        if seconds is not None and seconds <= 0:
            raise TimeoutError("plugin RPC deadline expired")
        self.stream.settimeout(seconds)

    def _read(self, size, deadline):
        data = bytearray()
        while len(data) < size:
            self._timeout(deadline)
            try:
                part = self.stream.recv(size - len(data))
            except OSError as exc:
                raise PluginHostUnavailable("plugin channel read failed") from exc
            if not part:
                raise PluginHostUnavailable("plugin channel closed")
            data.extend(part)
        return data

    def receive(self, deadline):
        size, = struct.unpack("!I", self._read(4, deadline))
        if size > _LIMIT:
            raise PluginHostUnavailable("oversized plugin frame")
        try:
            frame = json.loads(self._read(size, deadline))
            if (isinstance(frame, dict) and frame.get("generation") == self.generation
                    and type(frame.get("id")) is int):
                if "method" in frame:
                    if isinstance(frame["method"], str) and isinstance(frame.get("params"), dict):
                        return frame
                elif "error" in frame:
                    if isinstance(frame["error"], str) and isinstance(frame.get("message"), str):
                        return frame
                elif "result" in frame:
                    return frame
        except (ValueError, RecursionError):
            pass
        raise PluginHostUnavailable("invalid plugin frame")

    def send(self, frame, deadline):
        data = json.dumps({**frame, "generation": self.generation}, allow_nan=False,
                          separators=(",", ":")).encode()
        if len(data) > _LIMIT:
            raise ValueError("plugin RPC exceeds frame limit")
        self._timeout(deadline)
        try:
            self.stream.sendall(struct.pack("!I", len(data)) + data)
        except OSError as exc:
            raise PluginHostUnavailable("plugin channel write failed") from exc

    def serve(self, frame, deadline):
        previous, self.origin = self.origin, frame["id"]
        try:
            result = self.handle(frame["method"], frame["params"])
            self.send({"id": self.origin, "result": result}, deadline)
        except MemoryError:
            raise
        except PluginHostUnavailable:
            raise
        except Exception as exc:
            self.send_error(exc, deadline)
        finally:
            self.origin = previous

    def send_error(self, exc, deadline):
        self.send({"id": self.origin, "error": type(exc).__name__, "message": str(exc)[:512]}, deadline)

    def call(self, method, params, deadline=None):
        request = next(self.ids)
        self.send({"id": request, "origin": self.origin, "method": method, "params": params}, deadline)
        while True:
            reply = self.receive(deadline)
            if "method" in reply and reply.get("origin") == request:
                self.serve(reply, deadline)
            elif "method" not in reply and reply["id"] == request:
                if "error" in reply:
                    raise _ERRORS.get(reply["error"], RuntimeError)(reply.get("message", ""))
                if "result" in reply:
                    return reply["result"]
                raise PluginHostUnavailable("missing plugin result")
            else:
                raise PluginHostUnavailable("unexpected plugin RPC origin")
