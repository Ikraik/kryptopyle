"""Shared lightweight ASGI body-size cap and defensive response-header middleware."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Awaitable, Callable

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class SecurityAndBodyLimitMiddleware:
    """Enforces raw HTTP body byte/chunk/time caps prior to parsing and adds security headers."""

    def __init__(
        self,
        app: ASGIApp,
        max_body_bytes: int,
        *,
        body_timeout_seconds: float = 15.0,
        max_chunks: int = 4096,
    ) -> None:
        self.app = app
        self.max_body_bytes = max(4096, int(max_body_bytes))
        self.body_timeout_seconds = max(0.1, float(body_timeout_seconds))
        self.max_chunks = max(1, int(max_chunks))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Check Content-Length header eagerly and reject malformed/negative values
        for k, v in scope.get("headers", ()):
            if k.lower() == b"content-length":
                try:
                    cl_val = int(v.decode("ascii").strip())
                except (ValueError, UnicodeDecodeError):
                    await self._send_error(send, 400, "Invalid Content-Length header")
                    return
                if cl_val < 0:
                    await self._send_error(send, 400, "Negative Content-Length header")
                    return
                if cl_val > self.max_body_bytes:
                    await self._send_413(send)
                    return

        buf = bytearray()
        chunks_seen = 0
        disconnected = False
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.body_timeout_seconds
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                await self._send_error(send, 408, "Request body read timed out")
                return
            try:
                msg = await asyncio.wait_for(receive(), timeout=remaining)
            except asyncio.TimeoutError:
                await self._send_error(send, 408, "Request body read timed out")
                return
            if msg["type"] != "http.request":
                disconnected = msg["type"] == "http.disconnect"
                break
            chunks_seen += 1
            if chunks_seen > self.max_chunks:
                await self._send_error(send, 413, "Request body exceeded chunk limit")
                return
            chunk = msg.get("body", b"")
            if len(buf) + len(chunk) > self.max_body_bytes:
                await self._send_413(send)
                return
            buf.extend(chunk)
            if not msg.get("more_body", False):
                break

        replayed = False
        body_bytes = bytes(buf)

        async def replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed and not disconnected:
                replayed = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.disconnect"}

        async def wrapped_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", ()))
                existing = {hk.lower() for hk, _ in headers}
                for hdr_k, hdr_v in (
                    (b"x-content-type-options", b"nosniff"),
                    (b"cache-control", b"no-store"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                ):
                    if hdr_k not in existing:
                        headers.append((hdr_k, hdr_v))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, replay_receive, wrapped_send)

    async def _send_error(self, send: Send, status: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"cache-control", b"no-store"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _send_413(self, send: Send) -> None:
        await self._send_error(
            send, 413, f"Request body exceeds limit ({self.max_body_bytes} bytes)"
        )
