"""Approval gate: hold a request (``flow.intercept()``) until the operator decides or it times out.

No answer within ``rules.approval.timeout_seconds`` means the request is blocked.
"""

from __future__ import annotations

import asyncio
import itertools
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

Verdict = Literal["approved", "denied", "timeout", "killed"]


@dataclass
class Pending:
    id: int
    method: str
    url: str
    agent: str
    task: str | None
    reason: str
    future: asyncio.Future[Verdict] = field(repr=False)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "method": self.method,
            "url": self.url,
            "agent": self.agent,
            "task": self.task,
            "reason": self.reason,
        }


class ApprovalGate:
    def __init__(self, timeout_seconds: float) -> None:
        self.timeout = timeout_seconds
        self._ids = itertools.count(1)
        self._pending: dict[int, Pending] = {}
        self.listeners: list[Callable[[Pending], None]] = []

    def pending(self) -> list[Pending]:
        return list(self._pending.values())

    async def wait(
        self, *, method: str, url: str, agent: str, task: str | None, reason: str
    ) -> tuple[Pending, Verdict]:
        loop = asyncio.get_running_loop()
        item = Pending(next(self._ids), method, url, agent, task, reason, loop.create_future())
        self._pending[item.id] = item
        for listener in self.listeners:
            listener(item)
        try:
            verdict = await asyncio.wait_for(asyncio.shield(item.future), self.timeout)
        except TimeoutError:
            verdict = "timeout"
        finally:
            self._pending.pop(item.id, None)
        return item, verdict

    def decide(self, approval_id: int, approve: bool) -> bool:
        item = self._pending.get(approval_id)
        if item is None or item.future.done():
            return False
        item.future.set_result("approved" if approve else "denied")
        return True

    def deny_all(self, verdict: Verdict = "killed") -> int:
        count = 0
        for item in list(self._pending.values()):
            if not item.future.done():
                item.future.set_result(verdict)
                count += 1
        return count
