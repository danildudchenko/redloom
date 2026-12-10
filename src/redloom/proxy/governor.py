"""Noise governor: rate limit, concurrency cap, request budget and backoff for the target.

One governor per run: ``rules.rate_limit`` and ``rules.request_budget`` are limits for the whole
engagement, so they apply across all hosts and agents together.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

MAX_BACKOFF_SECONDS = 60.0
BACKOFF_STATUSES = frozenset({429, 503})


class BudgetExhausted(Exception):
    pass


class Governor:
    def __init__(
        self,
        *,
        requests_per_second: float,
        burst: int,
        max_concurrency: int,
        budget: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate = requests_per_second
        self.burst = burst
        self.budget = budget
        self.sent = 0
        self._tokens = float(burst)
        self._clock = clock
        self._last = clock()
        self._pause_until = 0.0
        self._backoff = 0.0
        self._lock = asyncio.Lock()
        self._slots = asyncio.Semaphore(max_concurrency)

    @property
    def remaining(self) -> int:
        return max(0, self.budget - self.sent)

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
        self._last = now

    async def acquire(self) -> None:
        """Wait for a concurrency slot and a rate token. Raises ``BudgetExhausted``."""
        await self._slots.acquire()
        try:
            async with self._lock:  # FIFO-ish: one waiter takes tokens at a time
                while True:
                    if self.sent >= self.budget:
                        raise BudgetExhausted(f"request budget of {self.budget} is used up")
                    self._refill()
                    wait = max(0.0, self._pause_until - self._clock())
                    if wait == 0.0 and self._tokens >= 1:
                        self._tokens -= 1
                        self.sent += 1
                        return
                    if wait == 0.0:
                        wait = (1 - self._tokens) / self.rate
                    await asyncio.sleep(wait)
        except BaseException:
            self._slots.release()
            raise

    def release(self) -> None:
        self._slots.release()

    def observe(self, status: int | None) -> float | None:
        """Feed back a response status. Returns the new backoff in seconds if one started."""
        if status in BACKOFF_STATUSES:
            self._backoff = min(MAX_BACKOFF_SECONDS, max(1.0, self._backoff * 2))
            self._pause_until = self._clock() + self._backoff
            return self._backoff
        if status is not None and status < 500:
            self._backoff = 0.0
        return None
