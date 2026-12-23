"""A :class:`FakeCloud` whose answers a test holds back, to overlap device-list fetches."""

from __future__ import annotations

import asyncio
import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from eufy_home_security.cloud import const
from eufy_home_security.testing import FakeCloud


class Hold:
    """One held answer: ``read`` once the cloud took its content, sent on ``release``."""

    def __init__(self) -> None:
        self.read = asyncio.Event()
        self._sent = asyncio.Event()

    def release(self) -> None:
        self._sent.set()

    async def wait(self) -> None:
        self.read.set()
        await self._sent.wait()


@dataclass
class HeldCloud(FakeCloud):
    """Answers with the state at the request, however long :meth:`hold` keeps the answer."""

    holds: list[tuple[str, Hold]] = field(default_factory=list)

    def hold(self, path: str = const.DEVICES_PATH) -> Hold:
        """Hold back the answer of the next request of ``path`` not held yet."""
        hold = Hold()
        self.holds.append((path, hold))
        return hold

    async def _answer(self, path: str, payload: Mapping[str, Any]) -> Any:
        found = next((held for held in self.holds if held[0] == path), None)
        if found is None:
            return await super()._answer(path, payload)
        self.holds.remove(found)
        answer = copy.deepcopy(await super()._answer(path, payload))
        await found[1].wait()
        return answer
