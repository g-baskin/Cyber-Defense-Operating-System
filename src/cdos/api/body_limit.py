"""ENG-036b request body limit as a pure ASGI middleware.

Counts the bytes actually received for every HTTP request (declared length or chunked) and answers
413 ``request_too_large`` as soon as the cap is exceeded. The inner application never receives the
excess bytes, so FastAPI cannot buffer, parse or validate an oversized body, and no route or audit
code runs for it. A declared ``Content-Length`` over the cap (or not a plain integer) is refused
before the application is called at all.
"""

from __future__ import annotations

from uuid import uuid4

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from cdos.api.errors import ErrorBody, ErrorResponse


class _BodyTooLarge(Exception):
    """Raised inside the wrapped ``receive``; never leaves this middleware."""


class BodyLimitMiddleware:
    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            await _reject(send)
            return

        received = 0
        exceeded = False
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            if exceeded:
                raise _BodyTooLarge
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise _BodyTooLarge
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if exceeded:
                return  # the inner app's reaction to the cut-off body is replaced by the 413
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except BaseException:
            if not exceeded:
                raise
        if exceeded and not response_started:
            await _reject(send)


async def _reject(send: Send) -> None:
    body = (
        ErrorResponse(
            error=ErrorBody(
                code="request_too_large",
                message="The request body is too large.",
                request_id=str(uuid4()),
            )
        )
        .model_dump_json()
        .encode()
    )
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"x-content-type-options", b"nosniff"),
                (b"cache-control", b"no-store"),
                (b"connection", b"close"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


__all__ = ["BodyLimitMiddleware"]
