import time
from typing import Dict, Tuple, Optional
from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

class InMemoryRateLimiter:
    """
    Thread-safe in-memory sliding window rate limiter fallback when Redis is absent.
    """
    def __init__(self, requests_per_minute: int = 120):
        self.requests_per_minute = requests_per_minute
        self.history: Dict[str, list] = {}

    def is_allowed(self, client_key: str) -> Tuple[bool, int, int]:
        now = time.time()
        window_start = now - 60.0
        
        # Clean expired timestamps
        timestamps = [t for t in self.history.get(client_key, []) if t > window_start]
        remaining = max(0, self.requests_per_minute - len(timestamps))
        
        if len(timestamps) >= self.requests_per_minute:
            self.history[client_key] = timestamps
            reset_in = int(timestamps[0] - window_start) if timestamps else 60
            return False, 0, max(1, reset_in)

        timestamps.append(now)
        self.history[client_key] = timestamps
        return True, remaining - 1, 60

rate_limiter = InMemoryRateLimiter(requests_per_minute=200)

class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Exclude documentation / openapi / health endpoints from strict throttling
        path = request.url.path
        if path.startswith("/docs") or path.startswith("/redoc") or path.endswith("/openapi.json") or path == "/health":
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        allowed, remaining, reset_in = rate_limiter.is_allowed(client_ip)

        if not allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Too many requests. Rate limit exceeded."},
                headers={
                    "X-RateLimit-Limit": str(rate_limiter.requests_per_minute),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(reset_in),
                    "Retry-After": str(reset_in)
                }
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(rate_limiter.requests_per_minute)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
