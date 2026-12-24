"""Event history queries of a station session (``DB_QUERY_HISTORY``, ``DB_QUERY_LOCAL_EVENTS``)."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import date, timedelta
from types import TracebackType
from typing import cast

from ...devices.types import DeviceKind, model_for_serial
from ...events import HistoryRecord
from ...exceptions import (
    DeviceTimeoutError,
    RecordingRefError,
    RecordNotFoundError,
    UnsupportedError,
)
from ...recordings import RecordingRef, encode_ref, issue_ref, row_started, second_after
from .._json import json_int
from ..messages import (
    CMD_DATABASE,
    DB_QUERY_HISTORY,
    DB_QUERY_LOCAL_EVENTS,
    flatten_history_rows,
    history_cursor_time,
    history_query_device,
    history_query_payload,
    history_query_verb,
    lists_local_events,
    local_events_query_payload,
    record_id_day,
)
from ..xzyh import FrameType
from .core import Inbound, RequestCore
from .recorder import CommandForm, CommandId, Purpose, SessionRecorder, recorded

_LOGGER = logging.getLogger(__name__)

HISTORY_PAGE_SIZE = 50
"""Default history page size for a ``DB_QUERY_HISTORY`` station."""
HISTORY_LOCAL_PAGE_SIZE = 20
"""The page the app asks of a station queried with ``DB_QUERY_LOCAL_EVENTS``."""
HISTORY_MAX_PAGES = 1000
"""Pages read for one day before giving up on a station that never runs out."""
HISTORY_DATE_FORMAT = "%Y%m%d"
HISTORY_JOIN_WINDOW = 8.0
"""Seconds after a day's walk began during which a request for the same day joins it, as
long as its first page has not arrived **[declared: app]**. Later requests walk the day
again (see docs/protocol/commands.md § Shared day walks)."""

_Ask = Callable[[int, str, int], Awaitable[tuple[list[HistoryRecord], int | None]]]
"""One page of a walk, from its ID cursor, time cursor and physical count."""


@dataclass(frozen=True, slots=True)
class _WalkKey:
    """What a request shares with a walk of a day it joins: the same pages, the same bound."""

    day: date
    verb: int
    device_sn: str | None
    """The native device filter named in ``device_info``, None: station-wide."""
    page_size: int
    start_id: int
    """The ``DB_QUERY_HISTORY`` cursor the walk starts at (0: the newest row)."""
    timeout: float
    """The bound of each query: a request joins only a walk asked under its own."""


@dataclass(slots=True)
class _Page:
    """A page of a walk and why the day ends after it (None: it does not)."""

    rows: list[HistoryRecord]
    ending: str | None
    readers: int = 0
    """Callers that have read it: the first one logs it as asked, the rest as shared."""


class _DayWalk:
    """One walk of a station day's pages, read by every request that joined it.

    A page is asked when a reader needs it and no reader has asked it yet, so the walk goes
    as far as its furthest reader. It ends at the day's end, on an error (every reader that
    needs a page it has not got raises it) or when its last reader leaves while a page is
    asked (that query is cancelled).
    """

    def __init__(
        self,
        ask: _Ask,
        key: _WalkKey,
        *,
        log_name: str,
        settled: Callable[[_DayWalk], None],
    ) -> None:
        self.started = time.monotonic()
        self._ask = ask
        self._key = key
        self._log_name = log_name
        self._settled = settled
        self._pages: list[_Page] = []
        self._local = key.verb == DB_QUERY_LOCAL_EVENTS
        self._cursor = key.start_id
        self._time_cursor = "0"
        self._wire_count = key.page_size
        self._local_times: dict[int, str] = {}
        self._local_time_counts: dict[str, int] = {}
        self._boundary: str | None = None
        self._inclusive_cursor = False
        self._seen: set[int] = {key.start_id} if key.start_id else set()
        self._next: asyncio.Task[None] | None = None
        self._error: Exception | None = None
        self._error_tb: TracebackType | None = None
        self._readers = 0

    def joinable(self) -> bool:
        """Whether a request for the same day joins this walk, held as the day's walk
        (until its first page, error or abandonment): it began less than
        :data:`HISTORY_JOIN_WINDOW` seconds ago."""
        return time.monotonic() - self.started < HISTORY_JOIN_WINDOW

    def enter(self) -> None:
        """A reader starts reading the walk."""
        self._readers += 1

    def leave(self) -> None:
        """A reader is done (or cancelled); the last one cancels a page still asked."""
        self._readers -= 1
        if self._readers == 0 and self._next is not None:
            self._next.cancel()
            self._settled(self)

    async def page(self, number: int) -> _Page:
        """Page ``number`` (from 0; never past a page that ends the day), asked when no
        reader has asked it yet."""
        while number >= len(self._pages):
            if self._error is not None:
                # the walk's own traceback for every reader, not one grown by the others
                raise self._error.with_traceback(self._error_tb)
            if self._next is None:
                self._next = asyncio.create_task(self._ask_next())
            # asyncio.wait: a cancelled reader leaves the page asked for the others
            await asyncio.wait((self._next,))
        return self._pages[number]

    async def _ask_next(self) -> None:
        """Ask the walk's next page; an error is kept for every reader, not raised here."""
        try:
            rows, oldest = await self._ask(
                0 if self._local else self._cursor,
                self._time_cursor,
                self._wire_count,
            )
            ending = self._ending(rows, oldest)
        except Exception as err:  # raised to the readers by page()
            self._error = err
            self._error_tb = err.__traceback__
            self._settled(self)
            return
        finally:
            self._next = None
        self._pages.append(_Page(rows, ending))
        if len(self._pages) == 1:
            self._settled(self)

    def _ending(self, rows: list[HistoryRecord], oldest: int | None) -> str | None:
        """Why the day ends after ``rows`` (None: ask the next page), the next cursor set."""
        if self._local:
            return self._local_ending(rows)

        fresh = [r for r in rows if not r.record_id or r.record_id not in self._seen]
        self._seen.update(r.record_id for r in fresh)
        if len(rows) < self._key.page_size:
            return "short page"
        if not fresh or oldest is None or oldest == self._cursor:
            return "no new cursor"
        self._cursor = oldest
        if len(self._pages) + 1 >= HISTORY_MAX_PAGES:
            _LOGGER.warning(
                "%s: history of %s still had rows after %d pages; the rest is left out",
                self._log_name,
                self._key.day.isoformat(),
                HISTORY_MAX_PAGES,
            )
            return "page limit"
        return None

    def _local_ending(self, rows: list[HistoryRecord]) -> str | None:
        """Continue a timestamp walk without losing rows tied at its boundary.

        Query one second after the oldest timestamp, including the boundary on
        stations with either exclusive or inclusive cursors. Keep the logical
        page size during normal progression; compensate for known overlap
        identities only when a full page makes no progress.
        """
        if len(rows) > self._wire_count:
            return self._local_warning("local history exceeded its requested count")

        short = len(rows) < self._wire_count
        if short:
            return "short page"

        # Preserve access to rows without timestamps, but do not
        # advance a cursor from a page with an uncertain time boundary.
        if any(not row.start_time for row in rows):
            reason = (
                "no start_time to page from"
                if not any(row.start_time for row in rows)
                else "incomplete start_time data"
            )
            return self._local_warning(reason)

        fresh = False
        times: list[str] = []
        for row in rows:
            stamp = history_cursor_time(row.start_time or "")
            if not row.record_id:
                return self._local_warning("local history has no stable pagination identity")

            try:
                second_after(stamp)
            except ValueError:
                return self._local_warning("local history has an invalid pagination timestamp")

            if self._time_cursor != "0" and stamp > self._time_cursor:
                return self._local_warning("local history returned rows beyond its cursor")

            if stamp == self._time_cursor:
                self._inclusive_cursor = True

            previous = self._local_times.get(row.record_id)
            if previous is None:
                fresh = True
                self._local_times[row.record_id] = stamp
                self._local_time_counts[stamp] = self._local_time_counts.get(stamp, 0) + 1
            elif previous != stamp:
                return self._local_warning(
                    "local history changed a pagination identity's timestamp"
                )

            times.append(stamp)

        if not fresh:
            # A full overlap-only page may hide further identities.
            # Expand at the same cursor under either cursor reading.
            overlap = self._local_time_counts.get(self._boundary or "", 0)
            if self._inclusive_cursor:
                overlap += self._local_time_counts.get(self._time_cursor, 0)

            expanded = self._key.page_size + overlap
            if expanded > self._wire_count and len(self._pages) + 1 < HISTORY_MAX_PAGES:
                self._wire_count = expanded
                _LOGGER.debug(
                    "%s: local history continuation count %d (%d logical, %d overlap)",
                    self._log_name,
                    self._wire_count,
                    self._key.page_size,
                    overlap,
                )
                return None
            return self._local_warning("local history pagination made no progress")

        boundary = min(times)
        if self._boundary is not None and boundary > self._boundary:
            return self._local_warning("local history pagination moved backwards")

        if len(self._pages) + 1 >= HISTORY_MAX_PAGES:
            _LOGGER.warning(
                "%s: history of %s still had rows after %d pages; the rest is left out",
                self._log_name,
                self._key.day.isoformat(),
                HISTORY_MAX_PAGES,
            )
            return "page limit"

        self._boundary = boundary
        self._time_cursor = second_after(boundary)
        self._wire_count = self._key.page_size
        return None

    def _local_warning(self, reason: str) -> str:
        """End this day's walk, retaining received rows for every reader."""
        _LOGGER.warning("%s: local history pagination stopped: %s", self._log_name, reason)
        return reason


class HistoryQueries:
    """A station's event history over its session: day pages, one record, a reference.

    Queries are serialised: a reply without a ``transaction`` binds to any. Requests for
    the same day's pages under the same ``timeout`` while its walk waits for its first page
    share that walk (:data:`HISTORY_JOIN_WINDOW`). Every ``timeout`` is a number; the
    session resolves the default (``p2p.session.HISTORY_QUERY_TIMEOUT``) before calling.
    """

    def __init__(self, core: RequestCore) -> None:
        self._core = core
        self._lock = asyncio.Lock()
        self._walks: dict[_WalkKey, _DayWalk] = {}
        self._native_camera_filter_disabled = False

    def _is_native_camera_query(self, device_sn: str | None) -> bool:
        """Whether ``device_sn`` is a camera named under a station's recorded camera filter
        (:func:`~..messages.history_query_device`), which a foreign row can turn off."""
        if device_sn is None:
            return False
        model = model_for_serial(device_sn)
        return (model is None or model.kind is not DeviceKind.SENSOR) and history_query_device(
            self._core.serial, device_sn, sensor_list=False
        ) == device_sn

    def _query_device(self, device_sn: str | None, *, sensor_list: bool = True) -> str | None:
        """Select the wire filter under this station's current capability policy."""
        named = history_query_device(self._core.serial, device_sn, sensor_list=sensor_list)
        if self._native_camera_filter_disabled and self._is_native_camera_query(named):
            return None
        return named

    def _observe_device_filter(self, device_sn: str | None, rows: list[HistoryRecord]) -> None:
        """Disable native camera filtering on positive evidence of foreign rows.

        Inspect the physical response, not the rows kept by individual readers.
        Missing device identifiers alone are not evidence of filter rejection.
        Affected native walks restart from the beginning of their day.
        """
        if self._native_camera_filter_disabled or not self._is_native_camera_query(device_sn):
            return
        if any(row.device_sn and row.device_sn != device_sn for row in rows):
            self._native_camera_filter_disabled = True
            _LOGGER.warning(
                "%s: native camera history filter returned another device's rows; "
                "using station-wide history for subsequent camera walks and lookups",
                self._core._log_name,
            )

    async def list_by_day(
        self,
        start_date: str,
        end_date: str | None = None,
        *,
        count: int | None = None,
        before: int | None = None,
        before_day: date | None = None,
        keep: Callable[[HistoryRecord], bool] | None = None,
        stop: Callable[[HistoryRecord], bool] | None = None,
        device_sn: str | None = None,
        page_size: int | None = None,
        timeout: float,
        camera_scan: bool = False,
    ) -> list[tuple[date, HistoryRecord]]:
        """See :meth:`StationSession.async_list_history_by_day`.

        A camera-image scan uses the camera query policy and lets its predicate
        inspect all fresh rows, including those rejected by the local device filter.
        """
        self._require_local_events()
        verb = history_query_verb(self._core.serial)
        if device_sn is not None:
            # The device's rows are picked here, whether or not the query names it.
            keep = _of_device(device_sn, keep, inspect_all=camera_scan)
        if page_size is None:
            page_size = HISTORY_PAGE_SIZE if verb == DB_QUERY_HISTORY else HISTORY_LOCAL_PAGE_SIZE
        if page_size < 2:
            raise ValueError("page_size must be at least 2")
        if count is not None and count < 1:
            raise ValueError("count must be at least 1")
        first = _parse_day(start_date)
        last = first if end_date is None else _parse_day(end_date)
        if first > last:
            raise ValueError(f"start date {start_date} is after end date {end_date}")
        cursor_day = _cursor_day(before, before_day)
        records: list[tuple[date, HistoryRecord]] = []
        seen: set[int] = set()
        day = last if cursor_day is None else min(last, cursor_day)
        while day >= first:
            stopped = await self._history_day(
                day,
                records,
                seen,
                verb=verb,
                count=count,
                start_id=before if day == cursor_day else None,
                keep=keep,
                stop=stop,
                device_sn=self._query_device(device_sn, sensor_list=not camera_scan),
                page_size=page_size,
                timeout=timeout,
            )
            if count is not None and len(records) >= count:
                return records[:count]
            if stopped:
                break
            day -= timedelta(days=1)
        return records

    async def record(self, record_id: int, *, timeout: float) -> HistoryRecord | None:
        """See :meth:`StationSession.async_history_record`."""
        self._require_local_events()
        day = _record_day(record_id)
        page, _ = await self._history_page(day, record_id, 2, timeout)
        row = next((r for r in page if r.record_id == record_id), None)
        return (
            None if row is None else self._with_ref(row, day, history_query_verb(self._core.serial))
        )

    async def find(self, ref: RecordingRef, *, timeout: float) -> HistoryRecord:
        """See :meth:`StationSession.async_find_history_record`."""
        self._require_local_events()
        if history_query_verb(self._core.serial) == DB_QUERY_LOCAL_EVENTS:
            row = await self._find_local_event(ref, timeout)
        else:
            page, _ = await self._history_page(ref.day, ref.record_id, 2, timeout)
            names = (ref.record_id, ref.device_sn)
            row = next((r for r in page if (r.record_id, r.device_sn) == names), None)
        if row is None:
            raise RecordNotFoundError(
                f"{self._core._log_name}: the station lists no such recording",
                device_sn=ref.device_sn,
            )
        return replace(row, ref=encode_ref(ref, station_sn=self._core.serial))

    async def _find_local_event(self, ref: RecordingRef, timeout: float) -> HistoryRecord | None:
        """The row ``ref`` names under ``DB_QUERY_LOCAL_EVENTS``, or None (see
        :meth:`find`)."""
        cursors = ref.time_cursors()
        if cursors is None:
            raise RecordingRefError("the recording reference names no start time to ask by")
        named = self._query_device(ref.device_sn, sensor_list=False)
        row = await self._find_local_event_pages(ref, timeout, named)
        if (
            row is None
            and self._native_camera_filter_disabled
            and self._is_native_camera_query(named)
        ):
            return await self._find_local_event_pages(ref, timeout, None)
        return row

    async def _find_local_event_pages(
        self, ref: RecordingRef, timeout: float, named: str | None
    ) -> HistoryRecord | None:
        """Find an exact reference under one fixed wire-filter policy."""
        cursors = ref.time_cursors()
        if cursors is None:
            raise RecordingRefError("the recording reference names no start time to ask by")
        names = (ref.record_id, ref.device_sn, ref.started)
        for cursor in cursors:
            page, _ = await self._history_page(
                ref.day,
                0,
                HISTORY_LOCAL_PAGE_SIZE,
                timeout,
                verb=DB_QUERY_LOCAL_EVENTS,
                start_time=cursor,
                device_sn=named,
            )
            for row in page:
                if (row.record_id, row.device_sn, row_started(row)) == names:
                    return row
            if self._native_camera_filter_disabled and self._is_native_camera_query(named):
                return None
            starts = [s for r in page if (s := row_started(r)) is not None]
            # a full page with no row started before the ref may hide it: ask on once
            if len(page) < HISTORY_LOCAL_PAGE_SIZE or min(starts, default=cursors[1]) < cursors[1]:
                return None
        return None

    def _require_local_events(self) -> None:
        """Refuse, before anything is sent, a station the app never asks for its local
        events (:func:`~..messages.lists_local_events`)."""
        if not lists_local_events(self._core.serial):
            raise UnsupportedError(
                "the app never asks this station for its local events"
                " (it shows the cloud's event list)"
            )

    def _with_ref(self, row: HistoryRecord, day: date, verb: int) -> HistoryRecord:
        """``row`` listed under the station ``day`` with its reference (see
        :func:`~...recordings.issue_ref`; under ``DB_QUERY_LOCAL_EVENTS`` a row is found
        again by its start time)."""
        ref = issue_ref(
            row, day, station_sn=self._core.serial, need_started=verb == DB_QUERY_LOCAL_EVENTS
        )
        return row if ref is None else replace(row, ref=ref)

    async def _history_day(
        self,
        day: date,
        records: list[tuple[date, HistoryRecord]],
        seen: set[int],
        *,
        verb: int = DB_QUERY_HISTORY,
        count: int | None,
        start_id: int | None = None,
        keep: Callable[[HistoryRecord], bool] | None = None,
        stop: Callable[[HistoryRecord], bool] | None = None,
        device_sn: str | None = None,
        page_size: int,
        timeout: float,
    ) -> bool:
        """Add one day's records to ``records``, page by page, until the day or ``count``
        runs out; ``seen`` holds the ``record_id`` values already met. With
        ``start_id`` the day is paged from that row, which is left out (under
        ``DB_QUERY_LOCAL_EVENTS`` the day is paged from its newest row and the rows
        from ``start_id`` up are left out); only rows ``keep`` accepts are added.
        The pages come from the day's walk (:meth:`_walk`), shared with the requests
        that joined it. Returns True when a page held a row ``stop`` accepts (no older
        page is asked)."""
        local = verb == DB_QUERY_LOCAL_EVENTS
        if start_id:
            seen.add(start_id)  # the first page starts with the cursor row
        key = _WalkKey(day, verb, device_sn, page_size, 0 if local else start_id or 0, timeout)
        native = self._is_native_camera_query(device_sn)
        initial_count = len(records)
        initial_seen = seen.copy() if native else set()
        replaying = False

        # Retain predicate decisions for unchanged rows replayed after a
        # downgrade, including the camera-image diagnostic predicate.
        keep_results: dict[HistoryRecord, tuple[HistoryRecord, bool]] = {}
        stop_results: dict[HistoryRecord, tuple[HistoryRecord, bool]] = {}

        def evaluate(
            predicate: Callable[[HistoryRecord], bool],
            row: HistoryRecord,
            results: dict[HistoryRecord, tuple[HistoryRecord, bool]],
        ) -> bool:
            if replaying:
                previous = results.get(row)
                if previous is not None and previous[0].raw == row.raw:
                    return previous[1]
            accepted = predicate(row)
            if native:
                results[row] = (row, accepted)
            return accepted

        walk = self._walk(key)
        try:
            number = 0
            while True:
                page = await walk.page(number)
                if native and key.device_sn is not None and self._native_camera_filter_disabled:
                    # A selective reply is no longer authoritative. Restore
                    # this reader's state and join a fresh station-wide walk.
                    walk.leave()
                    key = replace(key, device_sn=None)
                    walk = self._walk(key)
                    del records[initial_count:]
                    seen.clear()
                    seen.update(initial_seen)
                    number = 0
                    replaying = True
                    continue
                number += 1
                wanted = page.rows
                if local and start_id:
                    wanted = [r for r in wanted if not r.record_id or r.record_id < start_id]
                fresh = [r for r in wanted if not r.record_id or r.record_id not in seen]
                seen.update(r.record_id for r in fresh)
                kept = [r for r in fresh if keep is None or evaluate(keep, r, keep_results)]
                records.extend((day, self._with_ref(r, day, verb)) for r in kept)
                ending = page.ending
                if count is not None and len(records) >= count:
                    ending = "enough rows"
                elif stop is not None and any(evaluate(stop, r, stop_results) for r in page.rows):
                    ending = "older rows not wanted"
                shared = page.readers > 0
                page.readers += 1
                _LOGGER.debug(
                    "%s: history of %s, page %d%s: %d row(s), %d new, %d kept; %s",
                    self._core._log_name,
                    day.isoformat(),
                    number,
                    " (shared)" if shared else "",
                    len(page.rows),
                    len(fresh),
                    len(kept),
                    f"last page ({ending})" if ending else "asking the next",
                )
                if ending:
                    return ending == "older rows not wanted"
        finally:
            walk.leave()

    def _walk(self, key: _WalkKey) -> _DayWalk:
        """The walk of ``key``'s day a request reads, entered: the running one while it
        takes joiners (:meth:`_DayWalk.joinable`), else a new one."""
        walk = self._walks.get(key)
        if walk is not None and walk.joinable():
            _LOGGER.debug(
                "%s: history of %s: joining the walk asked %.1fs ago",
                self._core._log_name,
                key.day.isoformat(),
                time.monotonic() - walk.started,
            )
        else:

            async def ask(
                cursor: int, time_cursor: str, wire_count: int
            ) -> tuple[list[HistoryRecord], int | None]:
                return await self._history_page(
                    key.day,
                    cursor,
                    wire_count,
                    key.timeout,
                    resend=True,
                    verb=key.verb,
                    start_time=time_cursor,
                    device_sn=key.device_sn,
                )

            walk = _DayWalk(ask, key, log_name=self._core._log_name, settled=self._settled)
            self._walks[key] = walk
        walk.enter()
        return walk

    def _settled(self, walk: _DayWalk) -> None:
        """Forget ``walk`` once it takes no joiners (first page, error, abandoned)."""
        for key, held in list(self._walks.items()):
            if held is walk:
                del self._walks[key]

    @property
    def _recorder(self) -> SessionRecorder:
        return self._core._recorder

    @recorded(
        lambda *_, verb=DB_QUERY_HISTORY, **__: CommandId(
            Purpose.READ, CommandForm.PAYLOAD, CMD_DATABASE, verb
        )
    )
    async def _history_page(
        self,
        day: date,
        start_id: int,
        page_size: int,
        timeout: float,
        *,
        resend: bool = False,
        verb: int = DB_QUERY_HISTORY,
        start_time: str = "0",
        device_sn: str | None = None,
    ) -> tuple[list[HistoryRecord], int | None]:
        """One page of a day's history and the cursor for the next (its oldest ``record_id``).

        ``verb`` picks the query: ``DB_QUERY_HISTORY`` pages from ``start_id``,
        ``DB_QUERY_LOCAL_EVENTS`` from ``start_time``. ``resend``: after a timeout, ask
        the same page once more; a late reply to the first query answers the second as
        well.
        """
        await self._core.async_connect()
        creds = self._core._require_creds()
        sent: set[str] = set()

        def send() -> None:
            transaction = str(int(time.time() * 1000))
            sent.add(transaction)
            dates = (
                day.strftime(HISTORY_DATE_FORMAT),
                (day + timedelta(days=1)).strftime(HISTORY_DATE_FORMAT),
            )
            if verb == DB_QUERY_LOCAL_EVENTS:
                payload = local_events_query_payload(
                    *dates,
                    count=page_size,
                    start_time=start_time,
                    device_sns=() if device_sn is None else (device_sn,),
                    transaction=transaction,
                )
            else:
                payload = history_query_payload(
                    *dates, count=page_size, start_id=start_id, transaction=transaction
                )
            self._core._send_secure(
                self._core._station_msg(creds.account_id, CMD_DATABASE, payload)
            )

        def match(inbound: Inbound) -> tuple[list[HistoryRecord], int | None] | None:
            if inbound.type != FrameType.DB_SYNC or (obj := inbound.json()) is None:
                return None
            if json_int(obj.get("cmd")) != verb:
                return None
            echoed = obj.get("transaction")
            if echoed is not None and str(echoed) not in sent:
                return None  # another client's page: every session sees the replies
            page = [HistoryRecord.from_row(row) for row in flatten_history_rows(obj)]
            ids = [r.record_id for r in page if r.record_id]
            oldest = json_int(obj.get("end_id"))
            if oldest is None or oldest not in ids:
                oldest = min(ids, default=None)
            return page, oldest

        async with self._lock:
            try:
                result = await self._core._request(
                    send, match, timeout=timeout, label="history query", send_only_under_lock=True
                )
            except DeviceTimeoutError:
                if not resend:
                    raise
                _LOGGER.info(
                    "%s: history query of %s unanswered within %.0fs; asking once more",
                    self._core._log_name,
                    day.isoformat(),
                    timeout,
                )
                result = await self._core._request(
                    send, match, timeout=timeout, label="history query", send_only_under_lock=True
                )
        rows, oldest = cast(tuple[list[HistoryRecord], int | None], result)
        if verb == DB_QUERY_LOCAL_EVENTS:
            self._observe_device_filter(device_sn, rows)
        return rows, oldest


def _of_device(
    device_sn: str,
    keep: Callable[[HistoryRecord], bool] | None,
    *,
    inspect_all: bool = False,
) -> Callable[[HistoryRecord], bool]:
    """``keep`` narrowed to the rows of ``device_sn``.

    A diagnostic scan inspects every fresh row before rejecting another device.
    Ordinary listings still call the predicate only for the requested device.
    """
    if inspect_all and keep is not None:
        return lambda row: keep(row) and row.device_sn == device_sn
    return lambda row: row.device_sn == device_sn and (keep is None or keep(row))


def _record_day(record_id: int) -> date:
    """The day of a date-prefixed ``record_id``; ValueError when it has none."""
    day = record_id_day(record_id)
    if day is None:
        raise ValueError(f"record_id {record_id} carries no day")
    return day


def _cursor_day(before: int | None, before_day: date | None) -> date | None:
    """The day a history cursor pages from: the day ``before`` carries, else
    ``before_day``; ValueError for a cursor without a day or two that disagree."""
    if before is None:
        if before_day is not None:
            raise ValueError("before_day needs before")
        return None
    own = record_id_day(before)
    if own is None:
        if before_day is None:
            raise ValueError(f"record_id {before} carries no day")
        return before_day
    if before_day is not None and before_day != own:
        raise ValueError(f"before_day {before_day} is not the day record_id {before} carries")
    return own


def _parse_day(text: str) -> date:
    """A ``YYYYMMDD`` date; ValueError for anything else."""
    if len(text) != 8 or not text.isascii() or not text.isdigit():
        raise ValueError(f"not a YYYYMMDD date: {text!r}")
    return date(int(text[:4]), int(text[4:6]), int(text[6:]))
