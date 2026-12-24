"""What a station session did last: its connects and its commands, for diagnostics.

Counters say how often something failed; the two lists here say in which order, after
what and how fast. :class:`SessionRecorder` keeps them for one session, in memory and at
most :data:`RECORD_LIMIT` entries each. An entry holds fixed words and numbers only: never
a value sent or received, a serial, a name, an address, a path or an error's text.

The session only reports to the recorder, which starts no task or timer, does no I/O and
never raises into the call it observes.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import time
from collections.abc import Callable, Coroutine, Iterator
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Final, Protocol, Self, cast

from ..._logging import error_fields
from ...devices.command_types import COMMAND_NAMES
from ...exceptions import (
    CommandNotAppliedError,
    CommandRejectedError,
    CommunicationError,
    DeviceTimeoutError,
)
from ..xzyh import FrameType

if TYPE_CHECKING:
    from types import TracebackType

    from ...events import DisconnectCause
    from .link import LinkStats

_LOGGER = logging.getLogger(__name__)

RECORD_LIMIT: Final = 20
"""Entries each list keeps (:meth:`_Log.add` says which)."""


class LinkKind(StrEnum):
    """What a session's link runs over."""

    LOCAL = "local"
    """P2P, on the LAN or through the station's rendezvous servers."""
    WEBRTC = "webrtc"


class Purpose(StrEnum):
    """What a connect or a command was for."""

    START = "start"
    """The session's start (:meth:`~.StationSession.async_start`)."""
    RECONNECT = "reconnect"
    """The supervisor, after a loss or a failed connect."""
    COMMAND = "command"
    READ = "read"
    LIVE_VIEW = "live_view"
    RECORDING = "recording"
    """A recording opened to play, to download or for its trigger frame."""
    UNKNOWN = "unknown"
    """Nobody said: a consumer's own ``async_connect``."""


class ConnectResult(StrEnum):
    """How a connect ended (:attr:`ConnectRecord.result`)."""

    CONNECTING = "connecting"
    CONNECTED = "connected"
    FAILED = "failed"
    CANCELLED = "cancelled"
    """Its caller gave up."""


class LinkStep(StrEnum):
    """The last step a P2P connect began (:attr:`ConnectRecord.step`)."""

    LAN_SEARCH = "lan_search"
    """Searching the LAN alone."""
    RENDEZVOUS = "rendezvous"
    """Searching the LAN and through the station's rendezvous servers."""
    HANDSHAKE = "handshake"
    """The link stands; waiting for the CONN_INIT reply."""
    KEY = "key"
    """The reply came; loading the cipher's key and opening the reply with it."""


class CommandForm(StrEnum):
    """The frame a command travelled in (:attr:`CommandRecord.form`)."""

    PAYLOAD = "payload"
    """A 1350 command object."""
    DOORBELL = "doorbell"
    """A 1700 command object, a standalone device's."""
    SCALAR = "scalar"
    STRING = "string"
    JSON = "json"
    """A JSON text under the command's own frame type (a mode table)."""
    BARE = "bare"
    """A frame of the command's own type without a command object."""


class CommandResult(StrEnum):
    """How a command ended (:attr:`CommandRecord.result`)."""

    PENDING = "pending"
    APPLIED = "applied"
    """The station's result or report says so; a live view: its first picture came; a lock:
    its state is the one asked for."""
    DELIVERED = "delivered"
    """The station took the command (its receipt says 0) and no result came. An ``error``
    says how the wait for the result or the read-back ended."""
    REFUSED = "refused"
    NOT_APPLIED = "not_applied"
    """Acknowledged, and then not done: no result where one was due, or another state."""
    NO_ANSWER = "no_answer"
    """It went out and the station said nothing to it, at most acknowledged its packets;
    without an ``error`` the call returned all the same. A read: its reply did not come."""
    LINK_LOST = "link_lost"
    NOT_SENT = "not_sent"
    """Nothing left the client; ``error`` says why."""
    CANCELLED = "cancelled"
    """Its caller gave up; a live view: closed before its first picture."""
    FAILED = "failed"
    """Any other error."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ConnectRecord:
    """One connect of a station session and the link it brought up."""

    link: LinkKind
    trigger: Purpose
    result: ConnectResult
    step: str | None = None
    """The last step begun, unless it connected: a :class:`LinkStep`, or on WebRTC
    ``identity`` or a :class:`~....rtc.session.ConnectStep`."""
    path: str | None = None
    """The way the link came up (``SessionStats.connect_path``); None without a P2P link."""
    error: str | None = None
    """The class name of the error that ended it."""
    error_code: int | None = None
    ms: int = 0
    """How long the connect took."""
    up_s: int | None = None
    """How long the link lasted, or has so far; None when it did not connect."""
    ended: str | None = None
    """Why the link ended, a :class:`~....events.DisconnectCause` value or ``unknown``; None
    while it is up. On a failed connect: why its link went during the handshake."""
    ended_error: str | None = None
    ended_code: int | None = None
    extra_session: bool = False
    """Whether it was an extra session to the station (a second live view, a recording);
    only failed ones are listed."""
    age_s: int = 0
    """Whole seconds from its begin to the snapshot; of a joined entry, its newest."""
    count: int = 1
    """How many alike this entry stands for; the other fields are the newest's."""
    first_age_s: int | None = None
    """``age_s`` of the oldest of a joined entry; None for a single one."""


@dataclass(frozen=True, slots=True, kw_only=True)
class CommandRecord:
    """One command of a station session."""

    link: LinkKind
    kind: Purpose
    form: CommandForm | None
    """None for a media open that was not sent."""
    command: int
    sub_command: int | None = None
    """The query a database (1306) or storage (1307) command carried."""
    command_name: str | None = None
    """The eufy app's name of ``command``; None when the library knows none."""
    channel: int | None = None
    """The device channel it named, 255 for the station; None for a read of the station."""
    result: CommandResult
    code: int | None = None
    """The code of ``error`` where it has one: the station's, of a refusal."""
    error: str | None = None
    """The class name of the error it raised."""
    sent_after_ms: int | None = None
    """From its begin (the wait for a link and for other commands) to its first send."""
    ms: int = 0
    """From its begin to its end."""
    age_s: int = 0
    """As :attr:`ConnectRecord.age_s`."""
    count: int = 1
    """As :attr:`ConnectRecord.count`."""
    first_age_s: int | None = None
    """As :attr:`ConnectRecord.first_age_s`."""


@dataclass(frozen=True, slots=True)
class CommandId:
    """Which command a call sends, as :func:`recorded` learns it from the call."""

    kind: Purpose
    form: CommandForm | None
    command: int
    sub_command: int | None = None
    channel: int | None = None


def command_form(frame_type: int) -> CommandForm:
    """The form of a recipe or media open sent as ``frame_type``."""
    if frame_type == FrameType.CMD_TRANSFER:
        return CommandForm.PAYLOAD
    return CommandForm.DOORBELL if frame_type == FrameType.DOORBELL_PAYLOAD else CommandForm.BARE


def _never_raises[**P, T](method: Callable[P, T]) -> Callable[P, T | None]:
    """``method``, with None in place of any error: a record is dropped, not raised."""

    @functools.wraps(method)
    def call(*args: P.args, **kwargs: P.kwargs) -> T | None:
        try:
            return method(*args, **kwargs)
        except Exception as err:
            _LOGGER.debug("a session record was dropped: %s", type(err).__name__)
            return None

    return call


type _Record = ConnectRecord | CommandRecord


@dataclass(slots=True, eq=False)
class _Entry[R: _Record]:
    """A record and the monotonic times its ages are counted from."""

    record: R
    began: float
    first: float
    up_at: float | None = None
    """When its link came up, while it stands."""

    def alike(self) -> R:
        """The record without its times and count: equal for entries that can be joined."""
        record = replace(self.record, ms=0, count=1)
        if isinstance(record, ConnectRecord):
            return cast(R, replace(record, up_s=None))
        return cast(R, replace(record, sent_after_ms=None))

    def at(self, now: float) -> R:
        """The record as of ``now``."""
        record = replace(
            self.record,
            age_s=_seconds(now - self.began),
            first_age_s=_seconds(now - self.first) if self.record.count > 1 else None,
        )
        if self.up_at is not None and isinstance(record, ConnectRecord):
            return cast(R, replace(record, up_s=_seconds(now - self.up_at)))
        return record


class _Log[R: _Record]:
    """At most :data:`RECORD_LIMIT` entries, oldest first."""

    def __init__(self, worth: Callable[[R], int]) -> None:
        self._worth = worth
        """How long an entry is kept when no two are alike: the lowest goes first."""
        self._entries: list[_Entry[R]] = []

    def add(self, entry: _Entry[R]) -> None:
        """Add ``entry``. One too many: the two alike closest together (the oldest such
        pair) become one, which counts both. Without two alike the oldest entry of the
        lowest worth goes, never that of the link that is up."""
        self._entries.append(entry)
        if len(self._entries) <= RECORD_LIMIT:
            return
        pair: tuple[int, int] | None = None
        seen: dict[R, int] = {}
        for index, held in enumerate(self._entries):
            alike = held.alike()
            before = seen.get(alike)
            if before is not None and (pair is None or index - before < pair[1] - pair[0]):
                pair = before, index
            seen[alike] = index
        if pair is None:
            worth = [(held.up_at is not None, self._worth(held.record)) for held in self._entries]
            del self._entries[worth.index(min(worth))]
            return
        older, newer = self._entries[pair[0]], self._entries[pair[1]]
        newer.first = min(older.first, newer.first)
        newer.record = replace(newer.record, count=older.record.count + newer.record.count)
        del self._entries[pair[0]]

    def snapshot(self, now: float, running: list[_Entry[R]]) -> tuple[R, ...]:
        """The entries and those still ``running``, the newest :data:`RECORD_LIMIT` by begin."""
        entries = sorted([*self._entries, *running], key=lambda entry: entry.began)
        return tuple(entry.at(now) for entry in entries[-RECORD_LIMIT:])


def _connect_worth(record: ConnectRecord) -> int:
    return 0 if record.result is ConnectResult.CONNECTED else 1


def _command_worth(record: CommandRecord) -> int:
    if record.error is None and record.result in (CommandResult.APPLIED, CommandResult.DELIVERED):
        return 0
    return 1 if record.kind in _FAILURES_ONLY else 2


_FAILURES_ONLY: Final = frozenset({Purpose.READ, Purpose.RECORDING})
"""What is listed only when it did not work: polls and fetches that run by themselves (a
recording works once its first picture came)."""


@dataclass(slots=True, eq=False)
class Running:
    """A command under way."""

    id: CommandId
    began: float
    task: asyncio.Task[Any] | None
    sent_at: float | None = None
    taken: bool = False
    """Whether the station answered it with code 0 (:meth:`SessionRecorder.taken`)."""
    result: CommandResult | None = None
    """What the session itself said of the result (:meth:`SessionRecorder.note`)."""
    handed_over: bool = False
    """Whether a media stream ends it, not the call that opened the stream."""


class SessionRecorder:
    """The last connects and commands of one station session.

    A command is known by the task that runs it, so a step of it (a read-back) is no
    entry of its own and a connect it needs carries its purpose.
    """

    def __init__(
        self,
        link: LinkKind,
        link_stats: Callable[[], LinkStats],
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._link = link
        self._link_stats = link_stats
        self._clock = clock
        self._connects = _Log(_connect_worth)
        self._commands = _Log(_command_worth)
        self._running: dict[asyncio.Task[Any] | None, Running] = {}
        self._purposes: dict[asyncio.Task[Any] | None, Purpose] = {}
        self._connecting: _Connecting | None = None
        self._up: _Entry[ConnectRecord] | None = None
        """The entry of the link that stands."""
        self._extra = False

    def record_into(self, owner: SessionRecorder) -> None:
        """Record into the lists of ``owner``, whose extra session this recorder's is."""
        self._connects, self._commands = owner._connects, owner._commands
        self._running, self._purposes = owner._running, owner._purposes
        self._extra = True

    # ── connects ─────────────────────────────────────────────────────────────

    @contextlib.contextmanager
    def purpose(self, purpose: Purpose) -> Iterator[None]:
        """Within the block, a connect of this task is for ``purpose``."""
        task = _task()
        before = self._purposes.get(task)
        self._purposes[task] = purpose
        try:
            yield
        finally:
            if before is None:
                self._purposes.pop(task, None)
            else:
                self._purposes[task] = before

    def connecting(self) -> _Connecting:
        """A context manager around one connect: records it as it ends."""
        return _Connecting(self)

    def _trigger(self) -> Purpose:
        task = _task()
        if (purpose := self._purposes.get(task)) is not None:
            return purpose
        running = self._running.get(task)
        return Purpose.UNKNOWN if running is None else running.id.kind

    @_never_raises
    def link_ended(self, cause: DisconnectCause | None, error: BaseException | None = None) -> None:
        """The link went down: for ``cause``, None when nobody said."""
        name, code = (None, None) if error is None else error_fields(error)
        entry, self._up = self._up, None
        if entry is not None:
            now = self._clock()
            up_at = now if entry.up_at is None else entry.up_at
            entry.up_at = None
            entry.record = replace(
                entry.record,
                up_s=_seconds(now - up_at),
                ended="unknown" if cause is None else cause.value,
                ended_error=name,
                ended_code=code,
            )
        elif self._connecting is not None and cause is not None:
            self._connecting.ended = cause.value, name, code

    def last_connects(self) -> tuple[ConnectRecord, ...]:
        """The connects kept, by begin, the one under way included."""
        return self._last_connects() or ()

    @_never_raises
    def _last_connects(self) -> tuple[ConnectRecord, ...]:
        now = self._clock()
        running = self._connecting
        return self._connects.snapshot(now, [] if running is None else [running.entry(now, None)])

    # ── commands ─────────────────────────────────────────────────────────────

    @_never_raises
    def begin(self, wanted: Callable[[], CommandId]) -> Running | None:
        """A command begins in this task; None for a step of one that runs here."""
        task = _task()
        if task in self._running:
            return None
        asked = wanted()
        command = replace(asked, command=int(asked.command), channel=_number(asked.channel))
        running = Running(command, self._clock(), task)
        self._running[task] = running
        return running

    @_never_raises
    def sent(self) -> None:
        """This task's command went out (its first send counts)."""
        running = self._running.get(_task())
        if running is None or running.id.form is None:
            return  # a media open: what goes out before it is the stop of another stream
        if running.sent_at is None:
            running.sent_at = self._clock()

    @_never_raises
    def taken(self, taken: bool = True) -> None:
        """The station answered this task's command with code 0: a wait that then ends
        without more is no silence. False: it refused it (it may go out again)."""
        if (running := self._running.get(_task())) is not None:
            running.taken = taken

    @_never_raises
    def note(self, result: CommandResult) -> None:
        """This task's command ended so, whatever its answer or error says."""
        if (running := self._running.get(_task())) is not None:
            running.result = result

    @_never_raises
    def hand_over(self, command: int, form: CommandForm) -> Running | None:
        """This task's media open went out as ``command``: the caller's stream says how it
        ended (:meth:`end`)."""
        task = _task()
        running = self._running.pop(task, None)
        if running is None:
            return None
        running.id = replace(running.id, command=command, form=form)
        running.sent_at = self._clock()
        running.handed_over = True
        return running

    @_never_raises
    def returned(
        self, running: Running | None, error: BaseException | None, answer: object
    ) -> None:
        """The call of ``running`` ended, in ``error`` or with ``answer``."""
        if running is None or running.handed_over:
            return
        if self._running.get(running.task) is running:
            del self._running[running.task]
        self.end(running, error, answer)

    @_never_raises
    def end(
        self, running: Running | None, error: BaseException | None, answer: object = None
    ) -> None:
        """List ``running``, which ended in ``error`` or with ``answer``."""
        if running is None:
            return
        entry = self._entry(running, self._clock(), error, answer)
        if running.id.kind not in _FAILURES_ONLY or _command_worth(entry.record):
            self._commands.add(entry)

    def _entry(
        self, running: Running, now: float, error: BaseException | None, answer: object
    ) -> _Entry[CommandRecord]:
        name: str | None = None
        code: int | None = None
        result = running.result or _answered(answer, taken=running.taken)
        if error is not None:
            result = running.result or _failed(
                error, sent=running.sent_at is not None, taken=running.taken
            )
            if result is not CommandResult.CANCELLED:
                name, code = error_fields(error)
            if running.result is not None:
                code = None  # the error's code is no code of the station
        what, sent_at = running.id, running.sent_at
        record = CommandRecord(
            link=self._link,
            kind=what.kind,
            form=what.form,
            command=what.command,
            sub_command=what.sub_command,
            command_name=COMMAND_NAMES.get(what.command),
            channel=what.channel,
            result=result,
            code=code,
            error=name,
            sent_after_ms=None if sent_at is None else _millis(sent_at - running.began),
            ms=_millis(now - running.began),
        )
        return _Entry(record, running.began, running.began)

    def last_commands(self) -> tuple[CommandRecord, ...]:
        """The commands kept, by begin, the writes under way included."""
        return self._last_commands() or ()

    @_never_raises
    def _last_commands(self) -> tuple[CommandRecord, ...]:
        now = self._clock()
        running = [
            self._entry(held, now, None, CommandResult.PENDING)
            for task, held in self._running.items()
            if held.task is task and held.id.kind not in _FAILURES_ONLY
        ]
        return self._commands.snapshot(now, running)


class OneCommand:
    """A block recorded as one command, whatever it sends: a command whose answer is more
    than the station's, or that goes out again. It is ``applied`` when the block ends, else
    what the block's error says."""

    def __init__(self, recorder: SessionRecorder, wanted: Callable[[], CommandId]) -> None:
        self._recorder = recorder
        self._wanted = wanted
        self._running: Running | None = None

    def __enter__(self) -> Self:
        self._running = self._recorder.begin(self._wanted)
        return self

    def __exit__(
        self,
        _type: type[BaseException] | None,
        exc: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self._recorder.returned(self._running, exc, None)

    @_never_raises
    def to(self, channel: int | None) -> None:
        """The channel the command goes to, as known so far."""
        if self._running is not None:
            self._running.id = replace(self._running.id, channel=_number(channel))

    @contextlib.contextmanager
    def step(self) -> Iterator[None]:
        """Within the block, what another task sends is a step of this command."""
        running, task = self._recorder._running, _task()
        if self._running is None or task in running:
            yield
            return
        running[task] = self._running
        try:
            yield
        finally:
            running.pop(task, None)


class _Connecting:
    """One connect under way (:meth:`SessionRecorder.connecting`)."""

    __slots__ = ("_began", "_recorder", "_trigger", "ended")

    def __init__(self, recorder: SessionRecorder) -> None:
        self._recorder = recorder
        self._began: float | None = None
        self._trigger = Purpose.UNKNOWN
        self.ended: tuple[str | None, str | None, int | None] = (None, None, None)
        """Why its link went before the connect was over: cause, error class, code."""

    def __enter__(self) -> Self:
        self._begin()
        return self

    @_never_raises
    def _begin(self) -> None:
        self._trigger = self._recorder._trigger()
        self._began = self._recorder._clock()
        self._recorder._connecting = self

    def __exit__(
        self,
        _type: type[BaseException] | None,
        exc: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self._recorder._connecting = None
        self._over(exc)

    @_never_raises
    def _over(self, exc: BaseException | None) -> None:
        recorder = self._recorder
        now = recorder._clock()
        if recorder._extra and exc is None:
            return
        entry = self.entry(now, exc, over=True)
        if exc is None:
            entry.up_at = now
            recorder._up = entry
        recorder._connects.add(entry)

    def entry(
        self, now: float, exc: BaseException | None, *, over: bool = False
    ) -> _Entry[ConnectRecord]:
        recorder, link = self._recorder, self._recorder._link_stats()
        name, code = (None, None) if exc is None else error_fields(exc)
        if not over:
            result = ConnectResult.CONNECTING
        elif exc is None:
            result = ConnectResult.CONNECTED
        elif isinstance(exc, _GIVEN_UP):
            result, name, code = ConnectResult.CANCELLED, None, None
        else:
            result = ConnectResult.FAILED
        connected = result is ConnectResult.CONNECTED
        # Before a link stands, the link's path is still that of the one before.
        own_path = connected or link.step in (LinkStep.HANDSHAKE, LinkStep.KEY)
        cause, ended_error, ended_code = self.ended
        began = now if self._began is None else self._began
        record = ConnectRecord(
            link=recorder._link,
            trigger=self._trigger,
            result=result,
            step=None if connected else link.step,
            path=link.connect_path if own_path else None,
            error=name,
            error_code=code,
            ms=_millis(now - began),
            ended=None if connected else cause,
            ended_error=None if connected else ended_error,
            ended_code=None if connected else ended_code,
            extra_session=recorder._extra,
        )
        return _Entry(record, began, began)


class _Recorded(Protocol):
    """What :func:`recorded` needs of a method's object."""

    @property
    def _recorder(self) -> SessionRecorder: ...


def recorded[F: Callable[..., Coroutine[Any, Any, Any]]](
    wanted: Callable[..., CommandId],
) -> Callable[[F], F]:
    """Record each call of an async method as one command; ``wanted``, called with the
    call's own arguments, says which."""

    def decorate(method: F) -> F:
        @functools.wraps(method)
        async def observed(self: _Recorded, *args: Any, **kwargs: Any) -> Any:
            recorder = self._recorder
            running = recorder.begin(lambda: wanted(self, *args, **kwargs))
            try:
                answer = await method(self, *args, **kwargs)
            except BaseException as err:
                recorder.returned(running, err, None)
                raise
            recorder.returned(running, None, answer)
            return answer

        return cast(F, observed)

    return decorate


def recorded_read[F: Callable[..., Coroutine[Any, Any, Any]]](
    command: int, sub_command: int | None = None, *, form: CommandForm = CommandForm.PAYLOAD
) -> Callable[[F], F]:
    """:func:`recorded` for a method that reads ``command`` from the station."""
    wanted = CommandId(Purpose.READ, form, command, sub_command)
    return recorded(lambda *_, **__: wanted)


_GIVEN_UP: Final = (asyncio.CancelledError, GeneratorExit)


def _answered(answer: object, *, taken: bool) -> CommandResult:
    """The result of a call that returned ``answer``: a ``CommandOutcome`` or what carries
    one, True and False for a receipt and none, anything else for a result."""
    outcome = getattr(answer, "outcome", answer)
    if outcome is CommandResult.PENDING:
        return CommandResult.PENDING
    if outcome is False:
        return CommandResult.NO_ANSWER
    if outcome is True:
        return CommandResult.DELIVERED
    if outcome == CommandResult.DELIVERED:  # also said of a transport ACK alone
        return CommandResult.DELIVERED if taken else CommandResult.NO_ANSWER
    return CommandResult.APPLIED


def _failed(error: BaseException, *, sent: bool, taken: bool) -> CommandResult:
    if isinstance(error, _GIVEN_UP):
        return CommandResult.CANCELLED
    if not sent:
        return CommandResult.NOT_SENT
    if isinstance(error, CommandNotAppliedError):
        return CommandResult.NOT_APPLIED
    if isinstance(error, CommandRejectedError):
        return CommandResult.REFUSED
    if taken and isinstance(error, CommunicationError):
        return CommandResult.DELIVERED
    if isinstance(error, DeviceTimeoutError):
        return CommandResult.NO_ANSWER
    if isinstance(error, CommunicationError):
        return CommandResult.LINK_LOST
    return CommandResult.FAILED


def _task() -> asyncio.Task[Any] | None:
    try:
        return asyncio.current_task()
    except RuntimeError:  # no running event loop
        return None


def _number(value: object) -> int | None:
    return int(value) if isinstance(value, int) else None


def _millis(seconds: float) -> int:
    return max(0, round(seconds * 1000))


def _seconds(seconds: float) -> int:
    return max(0, int(seconds))
