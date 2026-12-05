"""HTTP request limits for the guard APIs."""
from fastapi import HTTPException, Request
from fastapi.routing import APIRoute

MAX_BODY = 256 * 1024


class BoundedBodyRoute(APIRoute):
    """Stop oversized bodies before FastAPI parses their JSON."""

    def get_route_handler(self):
        handle = super().get_route_handler()

        async def bounded(request: Request):
            declared = request.headers.get("content-length")
            if declared is not None:
                try:
                    length = int(declared)
                except ValueError:
                    raise HTTPException(400, "Invalid Content-Length") from None
                if length < 0:
                    raise HTTPException(400, "Invalid Content-Length")
                if length > MAX_BODY:
                    raise HTTPException(413, "Request too large")

            size = 0

            async def receive():
                nonlocal size
                message = await request.receive()
                size += len(message.get("body", b""))
                if size > MAX_BODY:
                    raise HTTPException(413, "Request too large")
                return message

            return await handle(Request(request.scope, receive))

        return bounded
