"""Synchronous HTTP dispatch, ordered target failover and group-local circuit cooldowns."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator
from contextlib import closing, nullcontext
from dataclasses import replace
from threading import Lock
from time import monotonic

import httpx

from .adapters.anthropic import AnthropicAdapter
from .adapters.gemini import GeminiAdapter
from .adapters.openai_chat import ChatAdapter
from .adapters.openai_responses import ResponsesAdapter
from .store import EndpointStore
from .types import (
    Json,
    NormalizedRequest,
    NormalizedResponse,
    ProviderEndpoint,
    StreamEvent,
    WireAdapter,
)


RouterRequest = NormalizedRequest | Callable[[str, str, str], NormalizedRequest]


_ADAPTERS: dict[str, type[WireAdapter]] = {
    "openai_chat": ChatAdapter,
    "openai_responses": ResponsesAdapter,
    "anthropic": AnthropicAdapter,
    "gemini": GeminiAdapter,
}


def register_wire_adapter(name: str, adapter_cls: type[WireAdapter]) -> None:
    """Register a stateless adapter implementing the WireAdapter protocol."""
    if not name or not isinstance(adapter_cls, type):
        raise ValueError("A wire adapter requires a name and a class")
    _ADAPTERS[name] = adapter_cls


class ProviderError(Exception):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class RetryableProviderError(ProviderError):
    pass


class NonRetryableProviderError(ProviderError):
    pass


def _status_error(status: int) -> ProviderError:
    cls = (
        RetryableProviderError
        if status == 429 or 500 <= status < 600
        else NonRetryableProviderError
    )
    return cls(f"Provider returned HTTP {status}", status)


def _check_payload(body: Json) -> None:
    if (
        body.get("error")
        or body.get("type") in ("error", "response.failed")
        or body.get("status") == "failed"
    ):
        error = body.get("error") or (body.get("response") or {}).get("error") or body
        code = (
            (error.get("code") or error.get("type"))
            if isinstance(error, dict)
            else None
        )
        if type(code) is int and 100 <= code <= 599:
            raise _status_error(code)
        status = {
            "overloaded_error": 529,
            "rate_limit_error": 429,
            "rate_limit_exceeded": 429,
            "server_error": 500,
            "api_error": 500,
        }.get(code)
        if status:
            raise _status_error(status)
        raise NonRetryableProviderError("Provider rejected the request")


def _frames(response: httpx.Response) -> Iterator[Json]:
    data = []
    for line in response.iter_lines():
        if line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
        elif not line and data:
            payload = "\n".join(data)
            data.clear()
            if payload == "[DONE]":
                return
            body = json.loads(payload)
            _check_payload(body)
            yield body
    if data:
        raise EOFError("Incomplete SSE frame")


_WIRE_LOGGER_PREFIXES = ("httpx", "httpcore", "hpack", "h2")


def _suppress_wire_loggers() -> None:
    """Keep HTTP/1.1 & HTTP/2 wire/HPACK loggers at >= WARNING so headers/keys never log."""
    for name in _WIRE_LOGGER_PREFIXES:
        parent = logging.getLogger(name)
        if parent.getEffectiveLevel() < logging.WARNING:
            parent.setLevel(logging.WARNING)
        for child_name in list(logging.root.manager.loggerDict):
            if child_name.startswith(name + "."):
                child = logging.getLogger(child_name)
                if child.getEffectiveLevel() < logging.WARNING:
                    child.setLevel(logging.WARNING)


class FailoverRouter:
    """The caller owns a shared HTTP client. A request factory runs once per attempted
    destination so cache policy can follow the actual wire through failover.
    """

    def __init__(
        self,
        store: EndpointStore,
        client: httpx.Client | None = None,
        *,
        clock: Callable[[], float] = monotonic,
    ):
        _suppress_wire_loggers()
        self.store = store
        self._client = client
        self._clock = clock
        self._cooldowns: dict[tuple[str, str, str], float] = {}
        self._lock = Lock()

    def _wire(
        self,
        endpoint: ProviderEndpoint,
        model: str,
        request: RouterRequest,
        stream: bool,
    ) -> Iterator[StreamEvent]:
        cls = _ADAPTERS.get(endpoint.wire_style)
        if cls is None:
            raise NonRetryableProviderError("Unregistered wire style")
        adapter = cls()
        if callable(request):
            request = request(endpoint.wire_style, endpoint.base_url, model)
        path, body = adapter.request(request, model, stream)
        base = endpoint.base_url.rstrip("/")
        if httpx.URL(base).path == "/":
            base += "/" + adapter.version
        url = f"{base}/{path}"
        headers = httpx.Headers(getattr(adapter, "default_headers", {}))
        headers.update(endpoint.extra_headers)
        key = self.store._credentials(endpoint)
        auth = (
            "Authorization" if endpoint.auth_mode == "bearer" else adapter.auth_header
        )
        if key and "Authorization" not in headers and auth not in headers:
            headers[auth] = f"Bearer {key}" if auth == "Authorization" else key
        session = (
            nullcontext(self._client) if self._client is not None else httpx.Client()
        )
        # Re-clamp wire/HPACK loggers before every outbound credential-bearing request.
        _suppress_wire_loggers()
        # A shared pool's default credentials, cookies and query params belong to no target.
        outbound = httpx.Request(
            "POST",
            url,
            json=body,
            headers=headers,
            extensions={"timeout": httpx.Timeout(endpoint.timeout_sec).as_dict()},
        )
        with (
            session as client,
            closing(
                client.send(outbound, stream=True, auth=None, follow_redirects=False)
            ) as response,
        ):
            if not response.is_success:
                raise _status_error(response.status_code)
            if stream:
                yield from adapter.events(_frames(response))
            else:
                response.read()
                body = response.json()
                _check_payload(body)
                yield StreamEvent("done", response=adapter.parse(body))

    def _attempt(
        self,
        endpoint_id: str,
        model: str,
        request: RouterRequest,
        stream: bool,
    ) -> Iterator[StreamEvent]:
        try:
            endpoint = self.store._endpoint(endpoint_id)
            for event in self._wire(endpoint, model, request, stream):
                if event.response is not None and not event.response.model:
                    event = replace(
                        event, response=replace(event.response, model=model)
                    )
                yield event
            return
        except httpx.HTTPStatusError as exc:
            error = _status_error(exc.response.status_code)
        except ProviderError as exc:
            # Plugin exceptions may also contain provider bodies or request headers.
            if type(exc.status_code) is int and 100 <= exc.status_code <= 599:
                error = _status_error(exc.status_code)
            elif isinstance(exc, RetryableProviderError):
                error = RetryableProviderError("Temporary provider failure")
            else:
                error = NonRetryableProviderError("Provider rejected the request")
        except (
            httpx.TimeoutException,
            httpx.NetworkError,
            httpx.RemoteProtocolError,
            TimeoutError,
            ConnectionError,
            EOFError,
        ):
            error = RetryableProviderError(
                "Provider connection timed out or was interrupted"
            )
        except Exception:
            # Upstream bodies, SDK exceptions and arbitrary header values are secret-bearing.
            error = NonRetryableProviderError(
                "Invalid provider configuration, request or response"
            )
        raise error

    def _dispatch(
        self, group_id: str, request: RouterRequest, stream: bool
    ) -> Iterator[StreamEvent]:
        group = self.store.get_group(group_id)
        last_error = RetryableProviderError(
            "No enabled target available outside cooldown"
        )
        for endpoint_id, model in group.ordered_targets:
            config = self.store.get_endpoint(endpoint_id)
            model = model or config["default_model"]
            target = (group_id, endpoint_id, model)
            with self._lock:
                if (
                    not config["enabled"]
                    or self._cooldowns.get(target, float("-inf")) > self._clock()
                ):
                    continue
                self._cooldowns.pop(target, None)
            delivered = False
            try:
                with closing(
                    self._attempt(endpoint_id, model, request, stream)
                ) as events:
                    for event in events:
                        delivered = True
                        yield event
                        if event.type == "done":
                            return
                raise RetryableProviderError("Provider stream ended before completion")
            except RetryableProviderError as exc:
                with self._lock:
                    self._cooldowns[target] = self._clock() + group.cooldown_seconds
                if delivered:
                    raise
                last_error = exc
        raise last_error

    def complete(self, group_id: str, request: RouterRequest) -> NormalizedResponse:
        with closing(self._dispatch(group_id, request, False)) as events:
            return next(events).response

    def stream(self, group_id: str, request: RouterRequest) -> Iterator[StreamEvent]:
        return self._dispatch(group_id, request, True)

    def test_endpoint(self, endpoint_id: str, model: str | None = None) -> Json:
        start = self._clock()
        wire_style, error = None, None
        try:
            config = self.store.get_endpoint(endpoint_id)
            wire_style = config["wire_style"]
            ping = NormalizedRequest(
                [{"role": "user", "content": "ping"}], max_tokens=16
            )
            with closing(
                self._attempt(
                    endpoint_id, model or config["default_model"], ping, False
                )
            ) as events:
                next(events)
        except ProviderError as exc:
            error = str(exc)
        except Exception:
            error = "Unable to read provider endpoint"
        return {
            "ok": error is None,
            "latency_ms": round((self._clock() - start) * 1000, 2),
            "wire_style": wire_style,
            "error": error,
        }
