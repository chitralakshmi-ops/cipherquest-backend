import time
from collections import defaultdict, deque

from fastapi import HTTPException


class RateLimiter:
    """Allows max_calls per key within a sliding window. In-memory, which suits a single instance."""

    def __init__(self, max_calls: int, window_seconds: int):
        self.max_calls = max_calls
        self.window = window_seconds
        self.calls = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        q = self.calls[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.max_calls:
            raise HTTPException(
                status_code=429,
                detail="Too many investigations. Please wait a few minutes and try again.",
            )
        q.append(now)
