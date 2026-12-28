"""Which command an answer on a WebRTC data channel is for.

An answer names the command's frame type, not the command, and answers come in the order of
the sends. :class:`AnswerOrder` keeps every send of a type until its answer came, or for
:data:`LATE_ANSWER` seconds: the answer of a command whose caller gave up is then still taken
as that command's, and does not confirm a later one that asks for its ``own`` answer (a
talkback start). A caller that does not (a live open, a live stop) takes the next answer of
its type, so one command the station never answers does not fail the next one.

Whether an answer is a late one or the first one never came cannot be told, so an answer that
settles a given-up send also passes its time on (:func:`pass_time_on`): commands get their own
answers again :data:`LATE_ANSWER` after the last one left unanswered, however many followed it.
The price: a late answer can confirm a later command when it comes that long after its own
send, or after an earlier send whose caller gave up. On a live call an unanswered live open
or stop of the type passes on the shorter time it has there
(:data:`~.media_command.ANSWER_WINDOW`).
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Protocol

LATE_ANSWER: Final = 20.0
"""Seconds after its send that a command's answer may still come: as long as the eufy app
waits for one on the data channel (declared, eufy app)."""


class Owed(Protocol):
    """A send that may still be answered."""

    until: float


def pass_time_on(until: float, later: Iterable[Owed]) -> None:
    """An answer settled a given-up send that had until ``until``: it may as well have been the
    answer of one of the ``later`` sends, so each keeps no more time than the one before it had
    and the newest one's time is gone."""
    for sent in later:
        sent.until, until = min(sent.until, until), sent.until


@dataclass(eq=False, slots=True)
class Sent:
    """One command sent: whether a caller waits for its answer, whether only its ``own``
    answer will do, and until when (the loop's clock) one may come once nobody waits."""

    until: float
    waiting: bool = False
    own: bool = False


class AnswerOrder:
    """The sends of one connection that may still be answered, per frame type."""

    def __init__(self) -> None:
        self._sent: dict[int, deque[Sent]] = {}

    def add(self, frame_type: int) -> Sent:
        """Note a send of ``frame_type``; its caller sets :attr:`Sent.waiting`."""
        now = asyncio.get_running_loop().time()
        sent = Sent(now + LATE_ANSWER)
        self._due(frame_type, now).append(sent)
        return sent

    def remove(self, frame_type: int, sent: Sent) -> None:
        """Forget a send that did not go out."""
        queue = self._sent.get(frame_type)
        if queue and sent in queue:
            queue.remove(sent)

    def take(self, frame_type: int) -> Sent | None:
        """The send whose caller gets the answer of ``frame_type`` that just came, no longer
        waiting; None when it is for nobody who waits. The answer settles the oldest send."""
        queue = self._due(frame_type, asyncio.get_running_loop().time())
        if not queue:
            return None
        oldest = queue.popleft()
        if not oldest.waiting:
            pass_time_on(oldest.until, queue)
            waiter = next((sent for sent in queue if sent.waiting), None)
            if waiter is None or waiter.own:
                return None
            oldest = waiter
        oldest.waiting = False
        return oldest

    def _due(self, frame_type: int, now: float) -> deque[Sent]:
        queue = self._sent.setdefault(frame_type, deque())
        while queue and not queue[0].waiting and queue[0].until <= now:
            queue.popleft()
        return queue


__all__ = ["LATE_ANSWER", "AnswerOrder", "Sent", "pass_time_on"]
