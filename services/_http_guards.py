"""Shared lightweight ASGI body-size cap and defensive response-header middleware."""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class SecurityAndBodyLimitMiddleware:
    """Enforces raw HTTP body byte caps prior to JSON/Pydantic parsing and adds security headers."""

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max(4096, int(max_body_bytes))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Check Content-Length header eagerly
        for k, v in scope.get("headers", ()):
            if k.lower() == b"content-length":
                try:
                    if int(v.decode("ascii")) > self.max_body_bytes:
                        await self._send_413(send)
                        return
                except (ValueError, UnicodeDecodeError):
                    pass

        received_bytes = 0
        buffered_messages = []
        while True:
            msg = await receive()
            if msg["type"] != "http.request":
                buffered_messages.append(msg)
                break
            chunk = msg.get("body", b"")
            received_bytes += len(chunk)
            if received_bytes > self.max_body_bytes:
                await self._send_413(send)
                return
            buffered_messages.append(msg)
            if not msg.get("more_body", False):
                break

        msg_idx = 0

        async def replay_receive() -> dict[str, Any]:
            nonlocal msg_idx
            if msg_idx < len(buffered_messages):
                out = buffered_messages[msg_idx]
                msg_idx += 1
                return out
            return {"type": "http.disconnect"}

        async def wrapped_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", ()))
                headers.append((b"x-content-type-options", b"nosniff"))
                headers.append((b"cache-control", b"no-store"))
                headers.append((b"x-frame-options", b"DENY"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, replay_receive, wrapped_send)

    async def _send_413(self, send: Send) -> None:
        body = json.dumps(
            {"detail": f"Request body exceeds limit ({self.max_body_bytes} bytes)"}
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
