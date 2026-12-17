from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
import math
import time

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings


def get_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        first_hop = forwarded_for.split(",")[0].strip()
        if first_hop:
            return first_hop
    return request.client.host if request.client else "unknown"


class LoginAttemptTracker:
    """In-memory brute-force throttle for failed login attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300, lockout_seconds: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.failures: dict[str, deque[float]] = defaultdict(deque)
        self.locked_until: dict[str, float] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self.failures[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def remaining_lockout(self, key: str) -> int:
        now = time.monotonic()
        until = self.locked_until.get(key)
        if until is None:
            return 0
        if now >= until:
            self.locked_until.pop(key, None)
            self.failures.pop(key, None)
            return 0
        return max(1, math.ceil(until - now))

    def record_failure(self, key: str) -> int:
        now = time.monotonic()
        bucket = self._prune(key, now)
        bucket.append(now)
        if len(bucket) >= self.max_attempts:
            self.locked_until[key] = now + self.lockout_seconds
            return self.lockout_seconds
        return 0

    def reset(self, key: str) -> None:
        self.failures.pop(key, None)
        self.locked_until.pop(key, None)


login_attempt_tracker = LoginAttemptTracker()


class InMemoryRateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: object) -> None:
        super().__init__(app)
        self.requests: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        if request.url.path in {"/health", "/"}:
            return await call_next(request)

        client = get_client_ip(request)
        now = time.monotonic()
        window_start = now - 60
        bucket = self.requests[client]
        while bucket and bucket[0] < window_start:
            bucket.popleft()

        if len(bucket) >= settings.rate_limit_per_minute:
            return Response(content="Rate limit exceeded.", status_code=429)

        bucket.append(now)
        return await call_next(request)
