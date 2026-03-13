"""
Rate Limiting — 5 requests/min per IP (slowapi + Redis-like in-memory)
"""

from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from fastapi import Request
from fastapi.responses import JSONResponse

from config.settings import settings

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[f"{settings.rate_limit_per_minute}/minute"],
    storage_uri="memory://",
)


async def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={
            "error": "rate_limit_exceeded",
            "message": f"Too many requests. Limit: {settings.rate_limit_per_minute} req/min per IP.",
            "retry_after": 60,
        },
        headers={"Retry-After": "60", "X-RateLimit-Limit": str(settings.rate_limit_per_minute)},
    )
