from __future__ import annotations

import asyncio
import base64
import contextlib
import gc
import json
import logging
import os
import socket
import struct
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, date, datetime
from typing import Any, Literal, cast

import pytest

import eufy_home_security.p2p.session as session_mod
import eufy_home_security.p2p.session as session_module
import eufy_home_security.p2p.session.core as session_core
import eufy_home_security.p2p.session.link as link_module
import eufy_home_security.p2p.session.media_stream as media_stream_module
from eufy_home_security._logging import redact_serial, set_secret_logging, set_wire_logging
from eufy_home_security.devices.recipes import (
    PanTilt,
    Recipe,
    RecipeCommand,
    ResultFrom,
    goto_preset,
    pan_tilt,
    query_preset_positions,
    set_default_preset,
)
from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.events import (
    AccountMismatch,
    AlarmChanged,
    AlarmDelayChanged,
    AlarmStopSource,
    ConnectionChanged,
    DisconnectCause,
    Event,
    EventSource,
    GuardModeChanged,
    HistoryRecord,
    ParamChanged,
    SecurityEvent,
    StorageChanged,
)
from eufy_home_security.exceptions import (
    AccountRejectedError,
    CameraWakeError,
    CipherUnavailableError,
    CipherUnusableError,
    CommandNotAppliedError,
    CommandRejectedError,
    CommandUnsupportedError,
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    HandshakeError,
    KeyRejectedError,
    ProtocolError,
    RateLimitedError,
    RecordingRefError,
    RecordNotFoundError,
    RefreshCooldownError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.models import STATION_CHANNEL, GuardMode, ValueSource
from eufy_home_security.p2p import transport as transport_module
from eufy_home_security.p2p.alarm import AlarmFrame
from eufy_home_security.p2p.crypto import (
    CONN_INIT_ECC_VERSION,
    FRAME_PLAIN,
    FRAME_SESSION_ECB,
    FRAME_STATIC_ECB,
    ecb_encrypt,
)
from eufy_home_security.p2p.did import Did, static_key
from eufy_home_security.p2p.encoder import StreamEncoder
from eufy_home_security.p2p.media import (
    VIDEO_CODEC_H264,
    LiveAudio,
    MediaDecoder,
    MediaFrame,
    MediaKeyType,
    MediaKind,
    Still,
    StillFormat,
    VideoCodec,
    generate_media_ecc_key,
    generate_media_rsa_key,
)
from eufy_home_security.p2p.messages import (
    CMD_SET_ARMING,
    CMD_SET_DEVS_TONE_FILE,
    HISTORY_RECORD_COUNTER,
    RECEIPT_CODES,
    RECEIPT_LEN,
    RECEIPT_NOT_HANDLED,
    STANDALONE_RECEIPT_LEN,
    history_cursor_time,
)
from eufy_home_security.p2p.session import (
    PARAM_SETTLE,
    STATION_HEADER_CHANNEL,
    CommandOutcome,
    CredentialProvider,
    EventSummary,
    MemoryKeyRefreshLatch,
    P2PCredentials,
    StationSession,
    _scalar_result,
)
from eufy_home_security.p2p.session.core import Inbound, _receipt_error
from eufy_home_security.p2p.session.media_stream import MediaStream
from eufy_home_security.p2p.session.param_state import ParamOrigin
from eufy_home_security.p2p.storage_info import CMD_SD_INFO
from eufy_home_security.p2p.transport import PPPPTransport
from eufy_home_security.p2p.xzyh import Frame, FrameCipher, FrameType
from eufy_home_security.recordings import RecordingRef, decode_ref, encode_ref
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import (
    MEDIA_AUDIO,
    MEDIA_GOP,
    MEDIA_HEIGHT,
    MEDIA_KEYFRAME,
    MEDIA_PFRAME,
    MEDIA_RECORDING_PFRAME,
    MEDIA_WIDTH,
    RSA_SESSION_KEY,
    SESSION_KEY,
    EccMediaKey,
    FakeStation,
    audio_record,
    ecc_video_record,
    frame_parts,
    media_keyframe,
    media_keyframe_parts,
    request_params,
    synthetic_hub_storage,
    v1_still,
    v2_still,
    video_record,
)
from tests.p2p.codec_frames import readable_nal_units, video_pes_payloads
from tests.p2p.test_messages import RESULT_LENGTHS


class Provider:
    def __init__(
        self,
        station: FakeStation,
        *,
        account_id: str = SYNTHETIC.account_id,
        stale_key: str | None = None,
    ) -> None:
        self.station = station
        self.account_id = account_id
        self.stale_key = stale_key
        self.calls: list[bool] = []

    async def __call__(self, *, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        self.calls.append(refresh)
        key = (
            self.stale_key if (self.stale_key and not refresh) else self.station.ecc_private_key_hex
        )
        return P2PCredentials(self.account_id, "user", key)


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation()
    await fake.start()
    yield fake
    fake.stop()


@pytest.fixture
def short_result_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """A command without an answer goes out again after 0.1 s and is given up after 0.5 s."""
    monkeypatch.setattr(session_module, "COMMAND_RESEND_AFTER", 0.1)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.5)


def make_session(station: FakeStation, provider: Provider, **kwargs: Any) -> StationSession:
    return StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port, **kwargs
    )


async def wait_until(predicate: object, timeout: float = 3.0) -> None:
    assert callable(predicate)
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.02)


def reply_later(station: FakeStation, obj: dict[str, Any], delay: float = 0.3) -> None:
    """Have the station send a 0x0547 JSON frame while a request is in flight."""
    asyncio.get_running_loop().call_later(delay, station.send_json, FrameType.NOTIFY_PAYLOAD, obj)


async def test_closing_during_a_start_leaves_no_supervisor_behind(
    station: FakeStation,
) -> None:
    """A start/close race must not leak a task that supervises a dead session.

    ``async_close`` cancels the supervisor, but ``async_start`` creates one in its
    ``finally``. A close while the start is still connecting must stop that one too;
    otherwise nothing cancels it and it loops forever on a closed session: retrying the
    connect, re-entering the credential provider, and emitting ConnectionChanged to
    subscribers the consumer already dropped. One would leak per config-entry reload.
    """
    session = make_session(station, Provider(station))
    starting = asyncio.create_task(session.async_start())
    await asyncio.sleep(0)  # let the start reach its first await
    await session.async_close()
    with contextlib.suppress(EufySecurityError, asyncio.CancelledError):
        await starting

    assert session._supervisor is None or session._supervisor.done(), (
        "a closed session must supervise nothing"
    )


async def test_an_unexpected_supervisor_error_retries_instead_of_stopping(
    station: FakeStation, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bug in the supervisor must degrade to a retry, not end supervision.

    Catching only EufySecurityError would let any other exception kill the task for
    good: no more probes, no more reconnects, while ``connected`` keeps reporting the
    last value it saw — a station that looks healthy and is in fact dead until the
    process restarts. Driving ``_supervise`` directly keeps the test to that one contract.
    """
    session = make_session(station, Provider(station))
    calls = 0

    async def exploding() -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            msg = "a decoder bug"
            raise ValueError(msg)

    session.async_connect = exploding  # type: ignore[method-assign]
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    supervisor = asyncio.create_task(session._supervise(0.01, 0.01))
    try:
        with caplog.at_level(logging.ERROR):
            await wait_until(lambda: calls >= 2, timeout=20.0)
        assert not supervisor.done(), "the supervisor survived the unexpected error"
        assert any("unexpected supervisor error" in r.message for r in caplog.records), (
            "and said so, rather than failing silently"
        )
    finally:
        supervisor.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await supervisor
        await session.async_close()


@pytest.mark.parametrize("secrets", [False, True])
async def test_handshake_logs_key_material_only_with_secret_logging(
    station: FakeStation, caplog: pytest.LogCaptureFixture, secrets: bool
) -> None:
    session = make_session(station, Provider(station))
    set_secret_logging(secrets)
    try:
        with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p"):
            await session.async_get_params()
    finally:
        set_secret_logging(False)
        await session.async_close()
    text = caplog.text
    for step in ("LAN_SEARCH", "PUNCH_PKT", "sending CONN_INIT", "GCM session key", "answered in"):
        assert step in text
    for secret in (
        SESSION_KEY.hex(),
        station.static_key.hex(),
        station.ecc_private_key_hex,
        SYNTHETIC.account_id,
    ):
        assert (secret in text) is secrets


async def test_connect_reads_params_and_guard_mode(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    station.params[255][1224] = "1"
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session"):
            dump = await session.async_get_params()
    finally:
        await session.async_close()
    assert dump.guard_mode == GuardMode.HOME
    assert dump.devices[0][1101] == "87"  # the camera block, delivered before the station's
    assert session.did is not None
    assert station.conn_inits == 1
    assert any(isinstance(e, ConnectionChanged) and e.connected for e in events)
    assert (
        GuardModeChanged(
            station_sn=SYNTHETIC.station_sn,
            mode=GuardMode.HOME,
            active_mode=GuardMode.HOME,  # no 1151 in the dump: outside Schedule, the same
            source=EventSource.P2P,
        )
        in events
    )


@pytest.mark.real_param_settle
async def test_params_return_as_soon_as_every_expected_channel_reported(
    station: FakeStation,
) -> None:
    assert session_module.PARAM_SETTLE == PARAM_SETTLE == 1.0
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        expect_channels={0},  # the default for every read that names none
    )
    try:
        started = time.monotonic()
        dump = await session.async_get_params()
        quick = time.monotonic() - started
        started = time.monotonic()
        await session.async_get_params(expect_channels={0, 7})  # channel 7 never reports
        bounded = time.monotonic() - started
    finally:
        await session.async_close()
    assert set(dump.devices) == {0, 255}
    assert quick < PARAM_SETTLE / 2
    assert PARAM_SETTLE <= bounded < PARAM_SETTLE * 2


async def test_first_search_after_close_is_ignored(station: FakeStation) -> None:
    station.ignore_searches = 1
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
    finally:
        await session.async_close()
    assert station.searches >= 2


async def test_arm_reports_the_applied_mode(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        applied = await session.async_set_guard_mode(GuardMode.HOME)
        again = await session.async_set_guard_mode(GuardMode.AWAY)
    finally:
        await session.async_close()
    assert applied == GuardMode.HOME
    assert again == GuardMode.AWAY
    assert station.guard_mode == GuardMode.AWAY
    assert station.conn_inits == 1  # one session serves every request
    assert station.received[0]["payload"] == {"mode_type": 1, "user_name": "user"}


def _modes(events: list[Event]) -> list[tuple[object, object]]:
    return [(e.mode, e.active_mode) for e in events if isinstance(e, GuardModeChanged)]


async def test_schedule_is_two_modes(station: FakeStation) -> None:
    station.params[255] |= {1224: "0", 1151: "0"}
    station.schedule_mode = GuardMode.HOME
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()
        # The report after selecting Schedule carries the slot's mode: confirmed by 1224.
        assert await session.async_set_guard_mode(GuardMode.SCHEDULE) is GuardMode.SCHEDULE
        assert (session.guard_mode, session.active_mode) == (GuardMode.SCHEDULE, GuardMode.HOME)
        station.send_alarm_mode(GuardMode.AWAY)  # a slot boundary
        await wait_until(lambda: session.active_mode == GuardMode.AWAY)
        station.send_alarm_mode(GuardMode.AWAY)  # the same report again
        await asyncio.sleep(0.3)
        assert await session.async_set_guard_mode(GuardMode.DISARMED) is GuardMode.DISARMED
    finally:
        await session.async_close()
    assert _modes(events) == [
        (GuardMode.AWAY, GuardMode.AWAY),
        (GuardMode.SCHEDULE, GuardMode.HOME),
        (GuardMode.SCHEDULE, GuardMode.AWAY),
        (GuardMode.DISARMED, GuardMode.DISARMED),  # the arm's own report leaves Schedule
    ]


async def test_a_report_under_schedule_moves_only_the_effective_mode(
    station: FakeStation,
) -> None:
    station.params[255] |= {1224: "2", 1151: "1"}
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()
        # cast: the plain None assignment narrows the attribute for the whole function,
        # which would make the "a read is due again" assert below look unreachable.
        session._reprobe_at = cast("float | None", None)
        station.send_alarm_mode(GuardMode.DISARMED)  # a boundary, or the app leaving Schedule
        await wait_until(lambda: session.active_mode == GuardMode.DISARMED)
    finally:
        await session.async_close()
    assert session.guard_mode is GuardMode.SCHEDULE
    assert session._reprobe_at is not None  # a read tells the two apart
    assert _modes(events) == [
        (GuardMode.SCHEDULE, GuardMode.HOME),
        (GuardMode.SCHEDULE, GuardMode.DISARMED),
    ]


async def test_a_mode_read_is_cued_only_where_the_station_will_answer_it(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "UNSOLICITED_REPROBE_DELAY", 0.1)
    station.params[255] |= {1224: "1", 1151: "1"}
    held = make_session(station, Provider(station))
    try:
        for on_demand in (False, True):
            unheld = make_session(station, Provider(station), on_demand=on_demand)
            if on_demand:
                await unheld.async_start()
            await unheld.async_get_params()
            assert unheld.connected
            assert not unheld.cue_mode_read()  # nothing reads on a cue
            await unheld.async_close()
        assert not held.cue_mode_read()
        await held.async_start(probe_every=600.0)
        reads = station.param_queries
        assert held.cue_mode_read()
        due = held._reprobe_at
        assert held.cue_mode_read()
        assert held._reprobe_at == due  # a second cue does not put the read off
        await wait_until(lambda: station.param_queries == reads + 1)
        await held.async_set_guard_mode(GuardMode.DISARMED)
        assert held.cue_mode_read()  # also once the held mode is this client's own write
        held._teardown("test", cause=DisconnectCause.IDLE)
        assert not held.cue_mode_read()
    finally:
        await held.async_close()


@pytest.mark.parametrize("absent", [1224, 1151])
async def test_no_mode_read_is_cued_where_the_dump_lacks_the_mode(
    station: FakeStation, absent: int
) -> None:
    station.params[255] |= {1224: "1", 1151: "1"}
    del station.params[255][absent]
    session = make_session(station, Provider(station))
    try:
        await session.async_start(probe_every=600.0)
        station.send_alarm_mode(GuardMode.AWAY)
        await wait_until(lambda: session.guard_mode == GuardMode.AWAY)
        assert not session.cue_mode_read()
    finally:
        await session.async_close()


async def test_a_station_picked_up_after_a_failed_start_is_asked_for_its_mode(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    station.params[255] |= {1224: "1", 1151: "1"}
    credentials = Provider(station)
    failures = [RateLimitedError()]

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        if failures:
            raise failures.pop()
        return await credentials(refresh=refresh, cipher_id=cipher_id)

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        with pytest.raises(RateLimitedError):
            await session.async_start(probe_every=600.0)
        assert not session.cue_mode_read()
        await wait_until(lambda: session.guard_mode == GuardMode.HOME)
        assert session.cue_mode_read()
    finally:
        await session.async_close()


@pytest.mark.usefixtures("short_result_wait")
async def test_an_unanswered_arm_to_the_current_mode_is_confirmed_by_read_back(
    station: FakeStation,
) -> None:
    station.params[255][1224] = "0"  # already Away
    station.unanswered_commands = {1224}  # no result, no report
    session = make_session(station, Provider(station))
    try:
        assert await session.async_set_guard_mode(GuardMode.AWAY, timeout=0.5) == GuardMode.AWAY
    finally:
        await session.async_close()
    assert station.received[-1]["cmd"] == 1224


async def test_an_arm_only_acknowledged_is_not_applied(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A receipt 0 (the station took the arm off its queue) stops the resend; with no
    result and no report, it is no success."""
    monkeypatch.setattr(session_module, "COMMAND_RESEND_AFTER", 0.1)
    session = make_session(station, Provider(station, account_id="f" * 40))
    try:
        with pytest.raises(CommandNotAppliedError, match=r"took the arm \(receipt 0\)"):
            await session.async_set_guard_mode(GuardMode.HOME, timeout=1.0)
    finally:
        await session.async_close()
    assert [o["cmd"] for o in station.received] == [1224]  # never resent
    assert station.guard_mode == 0
    assert session.guard_mode != GuardMode.HOME


async def test_arm_takes_only_its_own_reply_as_the_result(station: FakeStation) -> None:
    # A foreign account: the station takes every arm off its queue (receipt 0) and
    # drops it, so only injected frames answer.
    session = make_session(station, Provider(station, account_id="f" * 40))
    events: list[Event] = []
    session.subscribe(events.append)
    loop = asyncio.get_running_loop()
    try:
        await session.async_connect()
        reply_later(station, {"cmd": 1004, "code": -104})  # another command's reply
        loop.call_later(0.2, station.push_camera_event)
        with pytest.raises(CommandNotAppliedError):
            await session.async_set_guard_mode(GuardMode.HOME, timeout=1.0)
        assert session.guard_mode != GuardMode.HOME
        reply_later(station, {"cmd": 1224, "code": -104})
        with pytest.raises(CommandRejectedError) as rejected:
            await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0)
        assert session.guard_mode != GuardMode.HOME
        reply_later(station, {"cmd": "1224", "code": 0})  # the arm's own zero result
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0)
    finally:
        await session.async_close()
    assert rejected.value.code == -104
    assert armed is GuardMode.HOME
    assert session.guard_mode is GuardMode.HOME
    assert [e.mode for e in events if isinstance(e, GuardModeChanged)][-1] is GuardMode.HOME


async def test_a_receipt_then_a_rejecting_result_rejects_the_arm(station: FakeStation) -> None:
    """A GCM receipt 0 only takes the arm off the queue: the result that follows decides."""
    session = make_session(station, Provider(station, account_id="f" * 40))
    try:
        await session.async_connect()
        reply_later(station, {"cmd": 1224, "code": -104})
        with pytest.raises(AccountRejectedError) as rejected:
            await session.async_set_guard_mode(GuardMode.HOME, timeout=2.0)
        receipts = session.stats().receipts_by_code
    finally:
        await session.async_close()
    assert (rejected.value.command, rejected.value.code) == (1224, -104)
    assert receipts == {"0": 1}  # the arm's receipt came first
    assert session.guard_mode != GuardMode.HOME


@pytest.mark.usefixtures("short_result_wait")
@pytest.mark.parametrize("ticks", [0, 1, 2, 3, 5])
async def test_another_requests_receipt_is_not_the_arms_result(
    station: FakeStation, ticks: int
) -> None:
    """A still fetch's receipt 0, landing in any order around the arm's send, does not
    apply an arm the station never answers."""
    station.images["/zx/a.jpg"] = b"\xff\xd8image-A"
    station.unanswered_commands = {1224}
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params()
        still = asyncio.ensure_future(session.async_fetch_still("/zx/a.jpg"))
        for _ in range(ticks):
            await asyncio.sleep(0)
        with pytest.raises(CommandNotAppliedError):
            await session.async_set_guard_mode(GuardMode.HOME, timeout=0.5)
        await still
    finally:
        await session.async_close()
    assert station.guard_mode != GuardMode.HOME
    assert session.guard_mode != GuardMode.HOME


async def test_a_dump_key_the_library_does_not_read_is_kept_and_logged_once(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    station.dump_extra = {"future_list": [{"channel": 0}], "db_bypass_str": []}
    session = make_session(station, Provider(station))
    caplog.set_level(logging.INFO, logger="eufy_home_security.p2p.session")
    try:
        dump = await session.async_get_params(expect_channels={0})
        await session.async_get_params(expect_channels={0})
    finally:
        await session.async_close()
    assert dump.unread == {"future_list": [{"channel": 0}]}
    assert any("future_list" in obj for obj in dump.received)
    assert session.unread_dump_keys == {"future_list"}
    logged = [r for r in caplog.records if "future_list" in r.getMessage()]
    assert len(logged) == 1


async def test_a_gcm_session_takes_state_under_the_static_key(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """A parameter dump, a guard-mode report and an alarm frame under the static key
    (ECB) are taken, unauthenticated, and logged at INFO once per frame type."""
    caplog.set_level(logging.INFO, logger=session_module.__name__)
    station.params_cipher = FrameCipher.ECB
    station.params[255][1224] = "0"
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params(expect_channels={0})
        station.params[255][1224] = "63"
        station.send_param_dump(cipher=FrameCipher.ECB)
        await wait_until(lambda: session.guard_mode == GuardMode.DISARMED)
        for _ in range(2):
            station.send_alarm_mode(GuardMode.HOME, cipher=FrameCipher.ECB)
            station.send_alarm_frame(
                FrameType.ALARM_TONE_NOTIFY, 3, 30, channel=1, cipher=FrameCipher.ECB
            )
        taken = 2 * len(station.params) + 4  # two dumps, two reports, two tone frames
        await wait_until(lambda: session.stats().state_frames_by_encryption.get("ecb") == taken)
        stats = session.stats()
    finally:
        await session.async_close()
    modes = [e.mode for e in events if isinstance(e, GuardModeChanged)]
    assert modes == [GuardMode.AWAY, GuardMode.DISARMED, GuardMode.HOME]
    assert [e.alarming for e in events if isinstance(e, AlarmChanged)] == [True]
    assert stats.state_frames_by_encryption == {"ecb": taken}
    assert (stats.state_authenticated, stats.ecb_state_refused) == (False, 0)
    logged = _messages(caplog, "(unauthenticated), taken as the eufy app does")
    assert sorted(logged) == sorted(
        f"{session._log_name}: station state 0x{t:04x} arrived under the fixed key "
        "(unauthenticated), taken as the eufy app does"
        for t in (0x044F, 0x047F, 0x04B1)
    )


@pytest.mark.parametrize("rsa", [False, True], ids=["gcm", "rsa"])
async def test_alarm_frames_become_param_and_alarm_changes(station: FakeStation, rsa: bool) -> None:
    """Alarm frames under the session's cipher (GCM, or an RSA session's key) count; one
    that does not decrypt is dropped."""
    session = make_rsa_session(station) if rsa else make_session(station, Provider(station))
    events: list[Event] = []
    started = datetime.now(UTC)
    try:
        await session.async_get_params()
        session.apply_local_params(1, {1202: "7"})  # a value no dump delivered
        assert (1, 1202) in session.param_origins
        session.subscribe(events.append)
        tone, siren, light = (
            FrameType.ALARM_TONE_NOTIFY,
            FrameType.SIREN_NOTIFY,
            FrameType.LIGHT_NOTIFY,
        )
        station.send_alarm_frame(light, 0, channel=1)  # at the detection
        station.send_alarm_frame(tone, 3, 30, channel=1)  # the trigger
        station.send_alarm_frame(siren, 25, 30, channel=1)
        station.send_alarm_frame(light, 1, channel=1)
        undecodable = bytes([FrameCipher.GCM, 0, 1, 2, 0, 0])  # no GCM tag, not whole blocks
        station.send_frame(
            tone, bytes(40), cipher=FrameCipher.GCM, channel=2, subheader=undecodable, sealed=True
        )
        station.send_alarm_frame(tone, 16, 0, channel=255)  # stopped from the app
        station.send_alarm_frame(tone, 0, 0, channel=0)  # no alarm on: not a transition
        await wait_until(lambda: (0, 1201) in session.params)
    finally:
        await session.async_close()
    assert (1, 1202) not in session.param_origins  # the frame's value is the station's own
    params = [(e.channel, e.param_id, e.old, e.new) for e in events if isinstance(e, ParamChanged)]
    assert params == [
        (1, 1400, None, "0"),
        (1, 1201, None, "3"),
        (1, 1202, "7", "25"),
        (1, 1400, "0", "1"),
        (255, 1201, None, "16"),
        (0, 1201, None, "0"),
    ]
    alarms = [e for e in events if isinstance(e, AlarmChanged)]
    assert all(started <= e.at <= datetime.now(UTC) for e in alarms)  # when it arrived
    assert alarms == [
        AlarmChanged(
            station_sn=SYNTHETIC.station_sn,
            alarming=True,
            source=EventSource.P2P,
            channel=1,
            event_type=3,
            duration_s=30,
        ),
        AlarmChanged(
            station_sn=SYNTHETIC.station_sn,
            alarming=False,
            source=EventSource.P2P,
            channel=255,
            event_type=16,
            stop_source=AlarmStopSource.APP,
        ),
    ]
    assert session.stats().dropped_undecodable == 1


async def test_an_alarm_delay_frame_announces_the_delay(station: FakeStation) -> None:
    """``0x048C`` starts the delay on the frame's channel (255: station-wide, as a
    HomeBase 3 sends it; the alarm's tone then comes on the sensor's channel); the end
    comes once, after a start; the alarm type is filed as param 1164 of that channel."""
    session = make_session(station, Provider(station))
    events: list[Event] = []
    delay = FrameType.ALARM_DELAY_NOTIFY
    try:
        await session.async_get_params()
        session.subscribe(events.append)
        station.send_alarm_frame(delay, 0, 0, channel=255)  # no delay running: no end
        station.send_alarm_frame(delay, 6, 30, channel=255)
        station.send_alarm_frame(delay, 0, 0, channel=255)
        station.send_alarm_frame(delay, 0, 0, channel=255)
        station.send_alarm_frame(delay, 6, 30, channel=255)
        station.send_alarm_frame(FrameType.ALARM_TONE_NOTIFY, 6, 30, channel=19)  # the alarm
        station.send_alarm_frame(delay, 0, 0, channel=255)
        await wait_until(lambda: session.params.get((19, 1201)) == "6")
        await asyncio.sleep(0.1)
    finally:
        await session.async_close()
    delays = [
        (e.delaying, e.channel, e.alarm_type, e.seconds)
        for e in events
        if isinstance(e, AlarmDelayChanged)
    ]
    assert delays == [(True, 255, 6, 30), (False, 255, None, None), (True, 255, 6, 30)]
    assert session.params[(255, 1164)] == "0"
    assert (19, 1164) not in session.params


_DOOR_OPEN_NOTIFIES = {
    "sensor-status": {"cmd": 1829, "payload": {"params": [{"param_type": 1550, "param_value": 1}]}},
    "entry-status": {"cmd": 1550, "payload": {"status": 1}},
    "update-info": {"cmd": 1550, "payload": {"type": "updateCameraInfo", "value": "1"}},
}


@pytest.mark.parametrize("rsa", [False, True], ids=["gcm", "rsa"])
@pytest.mark.parametrize("form", sorted(_DOOR_OPEN_NOTIFIES))
async def test_a_parameter_notify_updates_the_held_parameter(
    station: FakeStation, form: str, rsa: bool
) -> None:
    """Each notify form files its value on the frame's channel, marked as a notify's,
    emits ``ParamChanged`` with source ``NOTIFY`` and signals the dump listeners."""
    station.params[16] = {1550: "0", 1141: "-60"}
    session = make_rsa_session(station) if rsa else make_session(station, Provider(station))
    events: list[Event] = []
    signals: list[None] = []
    try:
        await session.async_get_params(expect_channels={0, 16})
        session.subscribe(events.append)
        session.add_dump_listener(lambda: signals.append(None))
        station.send_json(FrameType.NOTIFY_PAYLOAD, _DOOR_OPEN_NOTIFIES[form], device_channel=16)
        await wait_until(lambda: session.params.get((16, 1550)) == "1")
        stats = session.stats()
    finally:
        await session.async_close()
    changes = [e for e in events if isinstance(e, ParamChanged)]
    assert changes == [
        ParamChanged(
            station_sn=SYNTHETIC.station_sn,
            channel=16,
            param_id=1550,
            old="0",
            new="1",
            source=ValueSource.NOTIFY,
        )
    ]
    assert session.param_origins[(16, 1550)] is ParamOrigin.NOTIFY
    assert (16, 1141) not in session.param_origins
    assert signals == [None]
    assert sum(stats.state_frames_by_encryption.values()) > len(station.params)


@pytest.mark.parametrize("cipher", [FrameCipher.GCM, FrameCipher.ECB])
async def test_a_notify_the_session_does_not_use_is_named_in_the_debug_log(
    station: FakeStation, caplog: pytest.LogCaptureFixture, cipher: FrameCipher
) -> None:
    """Every time it comes, by its command numbers and never by its content. One the session
    reads is not named so: a parameter, a camera push."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    session = make_session(station, Provider(station))
    other = {"cmd": 1350, "payload": {"cmd": 6250, "name": "Front door", "person": 4711}}
    try:
        await session.async_get_params(expect_channels={0})
        caplog.clear()
        station.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 1550, "payload": {"status": 1}}, device_channel=16
        )
        push = {"msg_type": 18, "event_type": 3102, "device_sn": SYNTHETIC.camera_sn}
        station.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 2037, "payload": json.dumps(push)})
        for _ in range(2):
            station.send_json(FrameType.NOTIFY_PAYLOAD, other, device_channel=3, cipher=cipher)
        await wait_until(lambda: caplog.text.count("not used by the session") == 2)
    finally:
        await session.async_close()
    lines = [r.getMessage() for r in caplog.records if "not used by the session" in r.getMessage()]
    assert (
        lines
        == [
            f"{redact_serial(SYNTHETIC.station_sn)}: notify 1350 (payload cmd 6250) ch3: "
            "not used by the session itself"
        ]
        * 2
    )
    assert session.params[(16, 1550)] == "1"
    assert "camera push 18:3102" in caplog.text
    assert "Front door" not in caplog.text
    assert "4711" not in caplog.text


async def test_the_answer_to_a_request_is_not_logged_as_an_unused_notify(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params(expect_channels={0})
        waiter = session._add_waiter(
            lambda inbound: inbound.json() if inbound.type == FrameType.NOTIFY_PAYLOAD else None
        )
        station.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1350, "payload": {"cmd": 6250}})
        async with asyncio.timeout(2):
            await waiter.future
    finally:
        await session.async_close()
    assert "rx frame 0x0547" in caplog.text
    assert "not used by the session" not in caplog.text


async def test_a_notify_that_cannot_be_read_is_named_in_the_debug_log(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params(expect_channels={0})
        station.send_frame(
            FrameType.NOTIFY_PAYLOAD,
            bytes(64),
            cipher=FrameCipher.GCM,
            channel=1,
            subheader=bytes([FrameCipher.GCM, 0, 3, FrameCipher.GCM, 0, 0]),
            sealed=True,
        )
        await wait_until(lambda: "notify that cannot be read" in caplog.text)
    finally:
        await session.async_close()


async def test_a_later_dump_replaces_a_notified_value(station: FakeStation) -> None:
    """The station's next dump is its newer state: it wins over an earlier notify."""
    station.params[16] = {1550: "0"}
    session = make_session(station, Provider(station))
    events: list[Event] = []
    try:
        await session.async_get_params(expect_channels={0, 16})
        session.subscribe(events.append)
        station.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 1550, "payload": {"status": 1}}, device_channel=16
        )
        await wait_until(lambda: session.params.get((16, 1550)) == "1")
        await session.async_get_params(expect_channels={0, 16})
    finally:
        await session.async_close()
    assert session.params[(16, 1550)] == "0"
    assert (16, 1550) not in session.param_origins
    changes = [(e.old, e.new, e.source) for e in events if isinstance(e, ParamChanged)]
    assert changes == [("0", "1", ValueSource.NOTIFY), ("1", "0", ValueSource.P2P)]


async def test_a_notified_value_is_not_replaced_by_an_older_cloud_value(
    station: FakeStation,
) -> None:
    """A cloud snapshot dated before the notify does not overwrite it; a newer one does."""
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params(expect_channels={0})
        before = time.time()
        station.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 1550, "payload": {"status": 1}}, device_channel=0
        )
        await wait_until(lambda: session.params.get((0, 1550)) == "1")
        assert session.ingest_cloud_params(0, [(1550, "0", before - 60)]) == 0
        assert session.params[(0, 1550)] == "1"
        assert session.ingest_cloud_params(0, [(1550, "0", time.time() + 60)]) == 1
    finally:
        await session.async_close()
    assert session.params[(0, 1550)] == "0"
    assert session.param_origins[(0, 1550)] is ParamOrigin.CLOUD


async def test_a_session_knows_which_parameters_a_dump_has_carried(station: FakeStation) -> None:
    """A later notify, write or cloud value does not change it; only a dump's own values
    count, until a full read shows the device gone."""
    station.params[16] = {1550: "0"}
    session = make_session(station, Provider(station), expect_channels={16})
    try:
        assert not session.dump_has_carried(16, 1550)
        await session.async_get_params()
        session.apply_reported_params(16, {1550: "1", 1551: "1"})
        session.apply_local_params(16, {1550: "0", 1552: "1"})
        session.ingest_cloud_params(16, [(1550, "1", time.time() + 60), (1553, "1", None)])
        carried = [p for p in range(1550, 1554) if session.dump_has_carried(16, p)]
        assert (carried, session.dump_has_carried(0, 1550)) == ([1550], False)
        del station.params[16]
        await session.async_get_params()
        assert not session.dump_has_carried(16, 1550)
    finally:
        await session.async_close()


async def test_unusable_parameter_notifies_are_ignored_with_one_debug_line(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """A notify item without an id or value is left out, the rest filed; the skip is
    logged once per notify kind."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    session = make_session(station, Provider(station))
    events: list[Event] = []
    bad = {"cmd": 1829, "payload": {"params": [{"param_type": "x"}, {"param_type": 61015}]}}
    try:
        await session.async_get_params(expect_channels={0})
        session.subscribe(events.append)
        station.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 1829, "payload": {"params": [{"param_type": 1550, "param_value": 1}]}},
            device_channel=0,
        )
        for _ in range(2):
            station.send_json(FrameType.NOTIFY_PAYLOAD, bad, device_channel=0)
        await wait_until(lambda: (0, 1550) in session.params)
        await wait_until(lambda: len(_messages(caplog, "parameter notify 1829")) == 1)
        await asyncio.sleep(0.1)
        stats = session.stats()
    finally:
        await session.async_close()
    assert [(e.param_id, e.new) for e in events if isinstance(e, ParamChanged)] == [(1550, "1")]
    assert (0, 61015) not in session.params
    # the dump's blocks and the one notify that carried a value
    assert sum(stats.state_frames_by_encryption.values()) == len(station.params) + 1
    logged = _messages(caplog, "parameter notify 1829")
    assert logged == [f"{session._log_name}: parameter notify 1829 ch0: 2 item(s) without a value"]


async def test_an_ecb_mode_report_is_an_arms_result(station: FakeStation) -> None:
    """A guard-mode report under the static key answers an arm, as the eufy app takes it;
    one that does not decode does not."""
    station.params[255][1224] = "0"
    station.unanswered_commands = {1224}  # only the injected report answers
    session = make_session(station, Provider(station))
    loop = asyncio.get_running_loop()
    try:
        await session.async_connect()
        undecodable = bytes([FrameCipher.ECB, 0, 0xFF, FRAME_STATIC_ECB, 0, 0])
        loop.call_later(
            0.1,
            lambda: station.send_frame(
                FrameType.ALARM_MODE_NOTIFY, bytes(8), cipher=0, channel=2, subheader=undecodable
            ),
        )
        loop.call_later(0.2, lambda: station.send_alarm_mode(1, cipher=FrameCipher.ECB))
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0)
    finally:
        await session.async_close()
    assert armed == session.guard_mode == GuardMode.HOME
    assert session.stats().state_frames_by_encryption.get("ecb") == 1


@pytest.mark.parametrize("late", [0.1, 0.4])  # inside the settle, and just after the read
async def test_late_sub_device_blocks_do_not_cue_a_reprobe(
    station: FakeStation, late: float, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.3)
    monkeypatch.setattr(session_module, "UNSOLICITED_REPROBE_DELAY", 0.1)
    station.sub_blocks_after = late
    session = make_session(station, Provider(station))
    try:
        await session.async_start(probe_every=600.0)
        # A cued reprobe would run within the delay plus one 1 s supervisor tick.
        await asyncio.sleep(late + session_module.UNSOLICITED_REPROBE_DELAY + 1.5)
        assert (0, 1101) in session.params
    finally:
        await session.async_close()
    assert station.param_queries == 1


async def test_a_block_later_than_the_settle_after_a_read_cues_a_reprobe(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No late part of the read any more: something changed, so everything is read again."""
    monkeypatch.setattr(session_module, "UNSOLICITED_REPROBE_DELAY", 0.1)
    session = make_session(station, Provider(station))
    try:
        await session.async_start(probe_every=600.0)
        await wait_until(lambda: station.param_queries == 1 and (0, 1101) in session.params)
        await asyncio.sleep(4 * session_module.PARAM_SETTLE)
        station.send_param_dump()
        await wait_until(lambda: station.param_queries == 2, timeout=3.0)
    finally:
        await session.async_close()


async def test_only_a_full_read_drops_vanished_blocks(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    station.params[1] = {1101: "40"}
    session = make_session(station, Provider(station))
    session.expect_channels = {0, 1}
    signals: list[None] = []
    session.add_dump_listener(lambda: signals.append(None))

    def broken() -> None:
        raise RuntimeError("listener bug")

    session.add_dump_listener(broken)
    try:
        await session.async_get_params()
        del station.params[1]
        await session.async_get_params(expect_channels={0})  # a read-back: not full
        assert (1, 1101) in session.params
        await session.async_get_params()  # waits for every paired channel: full
    finally:
        await session.async_close()
    assert (1, 1101) not in session.params
    assert (0, 1101) in session.params
    assert len(signals) == 3
    assert "parameter dump listener failed" in caplog.text


async def test_unusable_did_is_not_a_handshake_failure(station: FakeStation) -> None:
    provider = Provider(station)
    session = StationSession("T8030", provider, host="127.0.0.1", port=station.discovery_port)
    try:
        with pytest.raises(ProtocolError, match="static key") as info:
            await session.async_connect()
        assert session._p2p._transport is None  # before close: the failed link was not kept
    finally:
        await session.async_close()
    assert not isinstance(info.value, HandshakeError)
    assert provider.calls == []  # no credentials before CONN_INIT, no re-fetch after
    assert station.conn_inits == 0


async def test_send_takes_only_its_own_zero_code_reply_as_applied(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    body = {"night_sion": 1, "channel": 0}
    try:
        await session.async_connect()
        reply_later(station, {"cmd": 1004, "code": 0})
        asyncio.get_running_loop().call_later(0.2, station.push_camera_event)
        foreign = await session.async_send_command(1277, channel=0, payload=body, timeout=1.0)
        reply_later(station, {"cmd": 1277, "code": -104})
        with pytest.raises(AccountRejectedError) as rejected:
            await session.async_send_command(1277, channel=0, payload=body, timeout=3.0)
        reply_later(station, {"cmd": "1277", "mIntRet": 0})
        applied = await session.async_send_command(1277, channel=0, payload=body, timeout=3.0)
    finally:
        await session.async_close()
    assert foreign is CommandOutcome.DELIVERED
    assert rejected.value.code == -104
    assert applied is CommandOutcome.APPLIED


@pytest.mark.real_param_settle
async def test_session_loss_mid_request_raises_instead_of_a_partial_result(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    station.unanswered_commands = {1224}
    session = make_session(station, Provider(station, account_id="f" * 40))
    loop = asyncio.get_running_loop()
    try:
        await session.async_connect()
        loop.call_later(0.3, station.send_close)  # while settling for channel 7
        with pytest.raises(StationUnreachableError):
            await session.async_get_params(expect_channels={0, 7})
        await session.async_connect()
        loop.call_later(0.3, station.send_close)  # while waiting for the (ignored) arm
        with pytest.raises(StationUnreachableError):
            await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0)
        gc.collect()
        await asyncio.sleep(0.05)
    finally:
        await session.async_close()
    assert "never retrieved" not in caplog.text


async def test_a_closed_session_does_not_reconnect(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    await session.async_start()
    await session.async_close()
    with pytest.raises(StationUnreachableError, match="closed"):
        await session.async_get_params()
    with pytest.raises(StationUnreachableError, match="closed"):
        await session.async_start()
    with pytest.raises(StationUnreachableError, match="closed"):
        await session.async_open_live(0)
    assert session._supervisor is None
    assert station.conn_inits == 1


async def test_cancelled_connect_leaves_no_open_link(station: FakeStation) -> None:
    station.answer_conn_init = False
    session = make_session(station, Provider(station))
    task = asyncio.create_task(session.async_connect())
    await wait_until(lambda: station.conn_inits >= 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert session._p2p._transport is None
    await session.async_close()


async def test_pinned_local_port_survives_an_immediate_reconnect(station: FakeStation) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        local_port=port,
    )
    try:
        await session.async_connect()
        # as the supervisor does
        session._teardown("parameter probe unanswered", cause=DisconnectCause.PROBE_UNANSWERED)
        await session.async_connect()
        assert session.connected
    finally:
        await session.async_close()


async def test_stale_cipher_key_is_refreshed_once(station: FakeStation) -> None:
    other = FakeStation()
    provider = Provider(station, stale_key=other.ecc_private_key_hex)
    session = make_session(station, provider)
    try:
        await session.async_connect()
        assert session.connected
    finally:
        await session.async_close()
    assert provider.calls == [False, True]
    assert station.conn_inits == 2
    stats = session.stats()
    assert (stats.handshake_failures, stats.key_refreshes, stats.connects) == (1, 1, 1)
    assert (stats.conn_init_version, stats.cipher_id) == (CONN_INIT_ECC_VERSION, station.cipher_id)


async def test_a_rejected_refetched_key_latches_until_released(station: FakeStation) -> None:
    wrong = FakeStation().ecc_private_key_hex
    provider = Provider(station, stale_key=wrong)
    provider.station = FakeStation()  # every key it hands out is wrong, re-fetched or not
    latch = MemoryKeyRefreshLatch()
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
    )
    try:
        with pytest.raises(KeyRejectedError):  # re-fetched once, rejected again
            await session.async_connect()
        assert provider.calls == [False, True]
        with pytest.raises(KeyRejectedError, match="already re-fetched"):
            await session.async_connect()
        assert provider.calls == [False, True, False]  # no second fetch while latched

        await latch.async_accepted()  # the release path
        provider.station = station  # and the re-fetch now brings the right key
        await session.async_connect()
        assert session.connected
        assert provider.calls == [False, True, False, False, True]
        assert latch.retry_blocked_for() == 0.0  # the handshake cleared the latch
    finally:
        await session.async_close()


async def test_a_failed_refetch_sets_no_latch(station: FakeStation) -> None:
    wrong = FakeStation().ecc_private_key_hex
    calls: list[bool] = []

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        calls.append(refresh)
        if refresh:
            raise RateLimitedError("throttled", code=26145)
        return P2PCredentials(SYNTHETIC.account_id, "user", wrong)

    latch = MemoryKeyRefreshLatch()
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
    )
    try:
        for _ in range(2):
            with pytest.raises(RateLimitedError):
                await session.async_connect()
    finally:
        await session.async_close()
    assert calls == [False, True, False, True]  # each rejection may try a fetch again
    assert latch.retry_blocked_for() == 0.0


@pytest.mark.parametrize(
    ("failure", "error_type", "cause"),
    [
        (None, HandshakeError, DisconnectCause.KEY_REJECTED),  # a key that never unwraps
        (RateLimitedError(), RateLimitedError, DisconnectCause.CREDENTIALS_UNAVAILABLE),
        (ProtocolError("unexpected"), ProtocolError, DisconnectCause.PROTOCOL),
    ],
)
async def test_failed_first_start_raises_and_reports_its_cause(
    station: FakeStation,
    failure: EufySecurityError | None,
    error_type: type[EufySecurityError],
    cause: DisconnectCause,
) -> None:
    wrong = FakeStation().ecc_private_key_hex

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        if failure is not None:
            raise failure
        return P2PCredentials(SYNTHETIC.account_id, "user", wrong)

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        with pytest.raises(error_type) as info:
            await session.async_start()
        await asyncio.sleep(0.3)  # the supervisor's first retry fails the same way
    finally:
        await session.async_close()
    changes = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [(e.connected, e.cause) for e in changes] == [(False, cause)]
    assert changes[0].error is info.value
    assert session.last_error is not None


async def test_ecb_scalar_success_and_rejection(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        await session.async_send_ecb_scalar(1250, 30, channel=0)
        await session.async_send_ecb_scalar(1253, 1)
    finally:
        await session.async_close()
    assert station.ecb_received == [(1250, 0, 30), (1253, 255, 1)]

    rejected = make_session(station, Provider(station, account_id="f" * 40))
    try:
        with pytest.raises(AccountRejectedError) as info:
            await rejected.async_send_ecb_scalar(1253, 1)
    finally:
        await rejected.async_close()
    assert info.value.code == -104


@pytest.mark.parametrize("encryption", [None, FRAME_PLAIN, FRAME_STATIC_ECB, FRAME_SESSION_ECB])
async def test_an_rsa_session_sends_ecb_scalars_and_reads_results_under_any_encryption(
    station: FakeStation, encryption: int | None
) -> None:
    """The result code is read in clear under any encryption type (None: the station's
    default, its session key), counted as a result and never as undecodable."""
    station.answer_encryption = encryption
    session = make_rsa_session(station)
    try:
        await session.async_send_ecb_scalar(1250, 30, channel=0)
        station.account_id = "f" * 40  # the next command is not the owner's
        with pytest.raises(CommandRejectedError) as info:
            await session.async_send_ecb_scalar(1253, 1)
        stats = session.stats()
    finally:
        await session.async_close()
    assert station.ecb_received == [(1250, 0, 30), (1253, 255, 1)]
    assert info.value.code == -104  # read in clear
    assert (stats.receipts_by_code, stats.dropped_undecodable) == ({"0": 1, "-104": 1}, 0)


async def test_a_channel_value_command_carries_no_account(station: FakeStation) -> None:
    """1013 goes out like an ECB scalar with an eight-byte body ``[channel][value]``."""
    session = make_session(station, Provider(station))
    try:
        await session.async_send_ecb_scalar(1013, 1, channel=3)
    finally:
        await session.async_close()
    assert station.ecb_received == [(1013, 3, 1)]
    assert station.ecb_bodies[-1] == struct.pack("<II", 3, 1) + bytes(8)


async def test_a_string_command_carries_its_number_and_logs_no_coordinates(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    set_wire_logging(True)
    session = make_session(station, Provider(station))
    try:
        await session.async_send_string_command(
            1414, '{"lat": "59.437","lng": "24.7536"}', channel=0, number=1
        )
        await session.async_send_json_frame(
            1404, lambda account: json.dumps({"account_id": account}).encode()
        )
    finally:
        await session.async_close()
        set_wire_logging(False)
    text = '{"lat": "59.437","lng": "24.7536"}'
    assert station.string_commands_received == [(1414, 0, text)]
    assert station.string_numbers == [1]
    assert station.string_dev_types == [0xFF]
    assert "tx string cmd 1414 ch0 number 1" in caplog.text
    assert "tx JSON frame 1404 ch255" in caplog.text
    for secret in ("59.437", "24.7536", station.account_id):
        assert secret not in caplog.text


@pytest.mark.parametrize("rsa", [False, True], ids=["gcm", "session-ecb"])
async def test_a_string_body_is_hexdumped_masked_in_the_wire_log(
    station: FakeStation, caplog: pytest.LogCaptureFixture, rsa: bool
) -> None:
    """The frame line of a string + int body (not JSON) masks the coordinates and the
    owner account id it carries, in text and in hex, under either session cipher."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    set_wire_logging(True)
    session = make_rsa_session(station) if rsa else make_session(station, Provider(station))
    try:
        await session.async_send_string_command(
            1414, '{"lat": "59.437","lng": "24.7536"}', channel=0, number=1, timeout=1.0
        )
        await session.async_send_string_command(1215, "JST-9|1.1307", channel=0, timeout=1.0)
    finally:
        await session.async_close()
        set_wire_logging(False)
    frame_lines = [r.getMessage() for r in caplog.records if "tx " in r.getMessage()]
    assert any("frame 0x0586" in line for line in frame_lines)
    assert any("frame 0x04bf" in line for line in frame_lines)
    for secret in ("59.437", "24.7536", station.account_id):
        assert secret not in caplog.text
        assert secret.encode().hex() not in caplog.text


@pytest.mark.parametrize(("header", "sent"), [(None, 0xFF), (3, 3), (0, 0)])
async def test_a_json_frame_names_the_header_channel_it_is_given(
    station: FakeStation, header: int | None, sent: int
) -> None:
    session = make_session(station, Provider(station))
    kwargs = {} if header is None else {"header_channel": header}
    try:
        written = await session.async_send_json_frame(
            1271, lambda _account: b'{"snooze_time":1800}', **kwargs
        )
    finally:
        await session.async_close()
    assert written
    assert station.json_frames_received == [(1271, sent, b'{"snooze_time":1800}')]


async def test_a_string_command_is_stored_on_its_channel_and_a_foreign_one_refused(
    station: FakeStation,
) -> None:
    session = make_session(station, Provider(station))
    try:
        await session.async_send_string_command(1215, "JST-9|1.1307", channel=0)
        with pytest.raises(ValueError, match="ASCII"):
            await session.async_send_string_command(1215, "Zürich", channel=0)
    finally:
        await session.async_close()
    assert station.string_commands_received == [(1215, 0, "JST-9|1.1307")]
    assert station.params[0][1215] == "JST-9|1.1307"

    rejected = make_session(station, Provider(station, account_id="f" * 40))
    try:
        with pytest.raises(AccountRejectedError) as info:
            await rejected.async_send_string_command(1215, "GMT0|1.1000", channel=0)
    finally:
        await rejected.async_close()
    assert info.value.code == -104
    assert station.params[0][1215] == "JST-9|1.1307"


async def test_setting_without_reply_is_delivered_not_applied(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        # Past the resend point: the receipt (code 0) says the station took it.
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}, timeout=2.0
        )
        station.reply_to_settings = True
        applied = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 3, "channel": 0}
        )
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.DELIVERED
    assert applied is CommandOutcome.APPLIED
    assert [o["cmd"] for o in station.received] == [1277, 1277]  # never resent


@pytest.mark.parametrize(("channel", "header"), [(0, 0), (1, 1), (STATION_CHANNEL, 0xFF)])
async def test_a_command_names_its_device_channel_in_the_subheader(
    station: FakeStation, channel: int, header: int
) -> None:
    """Byte 2 of a 1350 command carries the device's channel, 255 for the station; the
    body's ``mChannel`` names the same channel."""
    station.reply_to_settings = True
    session = make_session(station, Provider(station))
    try:
        await session.async_send_command(
            1277, channel=channel, payload={"night_sion": 1, "channel": channel}
        )
    finally:
        await session.async_close()
    assert station.received_header_channels == [header]
    assert [o["mChannel"] for o in station.received] == [channel]


@pytest.mark.usefixtures("short_result_wait")
@pytest.mark.parametrize(
    ("channel", "command_channel", "header"),
    [(1, STATION_CHANNEL, 1), (STATION_CHANNEL, STATION_CHANNEL, 0xFF), (STATION_CHANNEL, 0, 0)],
)
async def test_a_resent_command_names_the_same_subheader_channel(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    channel: int,
    command_channel: int,
    header: int,
) -> None:
    """A command sent again for want of a receipt or ACK keeps its subheader channel."""
    station.unanswered_commands = {1277}
    session = make_session(station, Provider(station), command_channel=command_channel)
    try:
        await session.async_connect()
        monkeypatch.setattr(session._link, "acked", lambda _indices, _channel=0: False)
        with pytest.raises(DeviceTimeoutError):
            await session.async_send_command(
                1277, channel=channel, payload={"night_sion": 1, "channel": channel}, timeout=0.3
            )
    finally:
        await session.async_close()
    assert station.received_header_channels == [header, header]


async def _list_history(session: StationSession) -> object:
    return await session.async_list_history("20260916")


async def _set_guard_mode(session: StationSession) -> object:
    return await session.async_set_guard_mode(GuardMode.HOME)


_STATION_REQUESTS: dict[str, tuple[Callable[[StationSession], Any], int]] = {
    "parameter query": (lambda s: s.async_get_params(), FrameType.PARAM_NOTIFY),
    "guard mode": (_set_guard_mode, FrameType.CMD_TRANSFER),
    "storage": (lambda s: s.async_get_storage(), FrameType.CMD_TRANSFER),
    "medium info": (lambda s: s.async_get_sd_info(), CMD_SD_INFO),
    "events": (
        lambda s: s.async_query_events([SYNTHETIC.camera_sn], "20260101", "20260102"),
        FrameType.CMD_TRANSFER,
    ),
    "history dates": (
        lambda s: s.async_list_history_dates(date(2026, 9, 14), date(2026, 9, 16)),
        FrameType.CMD_TRANSFER,
    ),
    "event summary": (
        lambda s: s.async_event_summary(SYNTHETIC.camera_sn),
        FrameType.CMD_TRANSFER,
    ),
    "event summaries": (lambda s: s.async_event_summaries(), FrameType.CMD_TRANSFER),
    "still": (lambda s: s.async_fetch_still("/zx/crop.jpg"), FrameType.CMD_TRANSFER),
    "history": (_list_history, FrameType.CMD_TRANSFER),
}


@pytest.mark.parametrize("request_name", list(_STATION_REQUESTS))
async def test_a_station_level_request_names_the_station_header_channel(
    station: FakeStation, request_name: str
) -> None:
    """Every frame of a request to the station itself carries 255 in subheader byte 2."""
    call, frame_type = _STATION_REQUESTS[request_name]
    station.sd_info = (0, 8000, 2000)
    station.images["/zx/crop.jpg"] = b"\xff\xd8jpeg-bytes\xff\xd9"
    station.event_summaries = {SYNTHETIC.camera_sn: {"event_count": 1}}
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        station.received_frame_headers.clear()
        await call(session)
    finally:
        await session.async_close()
    headers = station.received_frame_headers
    assert frame_type in {ftype for ftype, _ in headers}
    assert {header for _, header in headers} == {0xFF}


@pytest.mark.parametrize(
    "request_name",
    [n for n, (_, ftype) in _STATION_REQUESTS.items() if ftype == FrameType.CMD_TRANSFER],
)
async def test_a_station_level_command_names_the_station_in_its_body(
    station: FakeStation, request_name: str
) -> None:
    """A 1350 command to the station itself names the subheader's 255 in ``mChannel`` too."""
    call, _ = _STATION_REQUESTS[request_name]
    station.images["/zx/crop.jpg"] = b"\xff\xd8jpeg-bytes\xff\xd9"
    station.event_summaries = {SYNTHETIC.camera_sn: {"event_count": 1}}
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        station.received.clear()
        station.received_header_channels.clear()
        await call(session)
    finally:
        await session.async_close()
    assert station.received
    assert [o["mChannel"] for o in station.received] == station.received_header_channels
    assert {o["mChannel"] for o in station.received} == {0xFF}


_STATION_COMMANDS = [
    n for n, (_, ftype) in _STATION_REQUESTS.items() if ftype == FrameType.CMD_TRANSFER
]


async def _send_station_command(session: StationSession) -> object:
    return await session.async_send_command(1277, payload={"night_sion": 1}, timeout=0.5)


@pytest.mark.parametrize(("command_channel", "header"), [(0, 0), (3, 3), (-1, 0xFF)])
@pytest.mark.parametrize("request_name", [*_STATION_COMMANDS, "command"])
async def test_a_standalone_session_names_its_own_channel_in_station_commands(
    station: FakeStation, request_name: str, command_channel: int, header: int
) -> None:
    """A 1350 command to a standalone device itself names the device's channel in byte 2
    and ``mChannel``; a device without a channel (-1) has 255 in byte 2 and -1 in the body."""
    call = (
        _send_station_command if request_name == "command" else _STATION_REQUESTS[request_name][0]
    )
    station.images["/zx/crop.jpg"] = b"\xff\xd8jpeg-bytes\xff\xd9"
    station.event_summaries = {SYNTHETIC.camera_sn: {"event_count": 1}}
    session = make_session(station, Provider(station), command_channel=command_channel)
    try:
        await session.async_connect()
        station.received.clear()
        station.received_header_channels.clear()
        await call(session)
    finally:
        await session.async_close()
    assert station.received
    assert {o["mChannel"] for o in station.received} == {command_channel}
    assert set(station.received_header_channels) == {header}


async def test_a_standalone_session_still_names_255_where_the_app_always_does(
    station: FakeStation,
) -> None:
    """The parameter query, an empty-body query, a string command and a JSON-text frame
    carry 255 in byte 2 on a standalone session too."""
    station.sd_info = (0, 8000, 2000)
    session = make_session(station, Provider(station), command_channel=0)
    try:
        await session.async_connect()
        station.received_frame_headers.clear()
        await session.async_get_params()
        await session.async_get_sd_info()
        await session.async_send_string_command(1215, "JST-9|1.1307", channel=0)
        await session.async_send_json_frame(1256, lambda account: b'{"a":1}', timeout=0.5)
    finally:
        await session.async_close()
    assert set(station.received_frame_headers) == {
        (FrameType.PARAM_NOTIFY, 0xFF),
        (CMD_SD_INFO, 0xFF),
        (1215, 0xFF),
        (1256, 0xFF),
    }


async def test_a_command_to_a_paired_device_keeps_its_channel_on_any_session(
    station: FakeStation,
) -> None:
    """Only the station's own 255 is replaced by the session's command channel."""
    station.reply_to_settings = True
    session = make_session(station, Provider(station), command_channel=0)
    try:
        await session.async_send_command(1277, channel=2, payload={"night_sion": 1})
    finally:
        await session.async_close()
    assert station.received_header_channels == [2]
    assert [o["mChannel"] for o in station.received] == [2]


@pytest.mark.parametrize(
    ("channel", "command_channel", "header"),
    [
        (STATION_CHANNEL, 0, 0),
        (STATION_CHANNEL, 3, 3),
        (STATION_CHANNEL, -1, 0xFF),
        (STATION_CHANNEL, STATION_CHANNEL, 0xFF),
        (2, 0, 2),
    ],
)
async def test_a_1700_recipe_to_the_station_itself_names_the_command_channel(
    station: FakeStation, channel: int, command_channel: int, header: int
) -> None:
    """A 1700 recipe to the station itself (255) carries the session's command channel in
    subheader byte 2, as a 1350 command does; one to a paired device keeps its channel."""
    session = make_session(station, Provider(station), command_channel=command_channel)
    try:
        await session.async_run_recipe(goto_preset(1), channel=channel)
    finally:
        await session.async_close()
    assert [subheader[2] for subheader in station.doorbell_subheaders] == [header]


@pytest.mark.parametrize("channel", [-2, 256, True, "0"])
def test_a_command_channel_outside_minus_one_to_255_is_refused(channel: object) -> None:
    kwargs: dict[str, Any] = {"command_channel": channel}
    with pytest.raises(ValueError, match="command_channel"):
        StationSession(SYNTHETIC.station_sn, Provider(FakeStation()), **kwargs)
    session = StationSession(SYNTHETIC.station_sn, Provider(FakeStation()))
    with pytest.raises(ValueError, match="command_channel"):
        session.command_channel = channel  # type: ignore[assignment]
    assert session.command_channel == STATION_CHANNEL


@pytest.mark.parametrize("channel", [-1, 0, 255])
def test_a_command_channel_from_minus_one_to_255_is_taken(channel: int) -> None:
    session = StationSession(SYNTHETIC.station_sn, Provider(FakeStation()), command_channel=channel)
    assert session.command_channel == channel
    assert session._short_lived_session().command_channel == channel


async def test_a_recording_open_names_no_camera_in_the_subheader(station: FakeStation) -> None:
    """A 1350 recording open keeps 0 in subheader byte 2; the camera is in its JSON."""
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_recording("/zx/clip.zxvideo", 1, idle_timeout=1.0)
        assert [frame async for frame in stream]
    finally:
        await session.async_close()
    opened = next(i for i, o in enumerate(station.received) if o["cmd"] == 1025)
    assert station.received[opened]["mChannel"] == 1
    assert station.received_header_channels[opened] == 0


async def test_a_late_not_handled_receipt_is_awaited_and_raised(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 3.0)
    station.unhandled_commands.add(1107)
    station.rejection_delay = 1.0  # after the command's own timeout, as on the real station
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with (
            caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session"),
            pytest.raises(CommandUnsupportedError) as rejected,
        ):
            await session.async_send_command(1107, timeout=0.5)
        await session.async_get_params()
        stats = session.stats()
    finally:
        await session.async_close()
    assert (rejected.value.command, rejected.value.code) == (1107, -108)
    assert isinstance(rejected.value, CommandRejectedError)
    assert isinstance(rejected.value, UnsupportedError)
    assert [o["cmd"] for o in station.received] == [1107]  # acknowledged: never resent
    assert stats.receipts_by_code == {"-108": 1, "0": 1}  # the command's, the query's
    assert stats.dropped_undecodable == 0
    assert "failed GCM" not in caplog.text


async def test_image_and_event_history(station: FakeStation) -> None:
    station.images["/zx/thumb.jpg"] = b"\xff\xd8jpeg-bytes\xff\xd9"
    station.images["/zx/crop.jpg"] = b"v2_eufysecurity" + b"\x00" * 16
    station.rows = [{"device_sn": SYNTHETIC.camera_sn, "thumb_path": "/zx/thumb.jpg"}]
    session = make_session(station, Provider(station))
    try:
        image = await session.async_fetch_image("/zx/thumb.jpg")
        still = await session.async_fetch_still("/zx/crop.jpg")
        rows = await session.async_query_events([SYNTHETIC.camera_sn], "20260101", "20260102")
    finally:
        await session.async_close()
    assert image == station.images["/zx/thumb.jpg"]
    assert still == Still("/zx/crop.jpg", station.images["/zx/crop.jpg"], StillFormat.V2)
    assert not still.is_image
    assert rows == station.rows
    assert session.stats().stills_by_format == {"jpeg": 1, "v2_eufysecurity": 1}


@pytest.mark.parametrize("echo_file", [True, False])
async def test_late_still_reply_never_answers_the_next_request(
    station: FakeStation, echo_file: bool
) -> None:
    station.images["/zx/a.jpg"] = b"\xff\xd8image-A"
    station.images["/zx/b.jpg"] = b"\xff\xd8image-B"
    station.image_reply_delay["/zx/a.jpg"] = 0.5  # after the client gave up on it
    if not echo_file:
        station.image_reply_file = {"/zx/a.jpg": None, "/zx/b.jpg": None}
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.async_fetch_still("/zx/a.jpg", timeout=0.2)
        await asyncio.sleep(0.5)  # A's reply arrives with nothing outstanding
        late_before_b = session.still_late_replies
        station.image_reply_delay["/zx/b.jpg"] = 0.1
        b = await session.async_fetch_still("/zx/b.jpg")
    finally:
        await session.async_close()
    assert late_before_b == 1
    assert b.data == station.images["/zx/b.jpg"]


@pytest.mark.parametrize("echo_file", [True, False])  # bound by its path, or by timing alone
async def test_late_still_reply_arriving_during_the_next_request_is_discarded(
    station: FakeStation, echo_file: bool
) -> None:
    """A stale reply must never be served as the next request's image."""
    assert session_module.BIND_STILL_REPLY_TO_PATH
    station.images["/zx/a.jpg"] = b"\xff\xd8image-A"
    station.images["/zx/b.jpg"] = b"\xff\xd8image-B"
    if not echo_file:
        station.image_reply_file = {"/zx/a.jpg": None, "/zx/b.jpg": None}
    station.image_reply_delay = {"/zx/a.jpg": 0.4, "/zx/b.jpg": 0.5}
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.async_fetch_still("/zx/a.jpg", timeout=0.2)
        b = await session.async_fetch_still("/zx/b.jpg")  # A's reply lands first
    finally:
        await session.async_close()
    assert b.data == station.images["/zx/b.jpg"]
    assert session.still_late_replies == 1


async def test_a_retry_of_a_timed_out_path_gets_its_own_reply(
    station: FakeStation,
) -> None:
    """One slow fetch must not become a run of failures.

    A timed-out fetch leaves the path owed. Without superseding that entry, the retry's
    own reply is taken for the late answer to its predecessor and discarded — and the
    retry then owes the path again, so every attempt fails in turn until the window
    expires.
    """
    station.images["/zx/a.jpg"] = b"\xff\xd8image-A"
    station.image_reply_delay["/zx/a.jpg"] = 0.5
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.async_fetch_still("/zx/a.jpg", timeout=0.2)
        station.image_reply_delay["/zx/a.jpg"] = 0.05  # the station is responsive again
        again = await session.async_fetch_still("/zx/a.jpg", timeout=2.0)
    finally:
        await session.async_close()
    assert again.data == station.images["/zx/a.jpg"], "the retry got its own reply"


async def test_a_live_fetch_outranks_the_late_reply_bookkeeping(
    station: FakeStation,
) -> None:
    """A retry must not be starved by the entry its own timeout left behind.

    A station that echoes ``file`` — which real hardware does — binds every reply to its
    path, so the only way a request can lose its answer is through its own stale owed
    entry. Dropping that entry before sending is what keeps a retry working.
    """
    station.images["/zx/a.jpg"] = b"\xff\xd8image-A"
    station.images["/zx/b.jpg"] = b"\xff\xd8image-B"
    station.image_reply_delay["/zx/a.jpg"] = 0.5
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.async_fetch_still("/zx/a.jpg", timeout=0.2)
        station.image_reply_delay["/zx/b.jpg"] = 0.1
        b = await session.async_fetch_still("/zx/b.jpg", timeout=2.0)
    finally:
        await session.async_close()
    assert b.data == station.images["/zx/b.jpg"], "B got B's image, not A's"


async def test_an_abandoned_media_stream_is_reclaimed(station: FakeStation) -> None:
    """A stream nobody reads must not hold the session's one media slot for good.

    Its deadlines are evaluated inside ``__anext__``, so ``async for ... : break``
    without closing must still free the slot; otherwise the camera sends until the
    process ends and every later open raises "already open".
    """
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_live(0, first_frame_timeout=3.0, idle_timeout=0.3)
        async for _frame in stream:
            break  # abandoned: no aclose(), no __aexit__
        assert session._media_slot.stream is not None, "held while the stream is still fresh"

        # The station keeps sending, so the queue fills and every frame is dropped:
        # the deadlines never fire, and that is what marks the stream abandoned.
        async with asyncio.timeout(8):
            while not session._media_slot.stream._expired(time.monotonic()):
                await asyncio.sleep(0.05)

        again = await session.async_open_live(0, first_frame_timeout=3.0, idle_timeout=0.3)
        await again.aclose()  # the open reclaimed the slot rather than raising
    finally:
        await session.async_close()


async def test_a_stream_kept_open_is_not_reclaimed_until_its_scope_ends(
    station: FakeStation,
) -> None:
    """A reader that keeps its stream open (a command sent meanwhile) keeps the slot while
    the queue is full or past the deadlines; the scope ends with its block, also on a raise."""
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_live(0, first_frame_timeout=3.0, idle_timeout=0.3)
        await anext(stream)
        async with asyncio.timeout(8):
            while not stream._expired(time.monotonic()):
                await asyncio.sleep(0.05)
        with stream.keep_open():
            with stream.keep_open():
                pass
            assert not stream._expired(time.monotonic()), "the outer scope still keeps it"
            session._media_slot.close_abandoned()
            assert session._media_slot.stream is stream, "kept open: not reclaimed"
        with stream.keep_open():
            stream._frames.clear()  # the deadline path: queue not full, deadline long past
            assert not stream._expired(time.monotonic() + 1000), "kept open: past its deadline"
        async with asyncio.timeout(8):
            while not stream._expired(time.monotonic()):
                await asyncio.sleep(0.05)
        with pytest.raises(RuntimeError), stream.keep_open():
            raise RuntimeError
        assert stream._expired(time.monotonic()), "the scope ended with its block"
        session._media_slot.close_abandoned()
        assert session._media_slot.stream is None
    finally:
        await session.async_close()


async def test_the_supervisor_reclaims_an_abandoned_media_stream(
    station: FakeStation,
) -> None:
    """With no further open, a supervised session frees the slot on its own."""
    session = make_session(station, Provider(station))
    try:
        await session.async_start(probe_every=30.0, stale_after=5.0)
        stream = await session.async_open_live(0, first_frame_timeout=3.0, idle_timeout=0.3)
        async for _frame in stream:
            break
        assert session._media_slot.stream is not None
        async with asyncio.timeout(8):
            while session._media_slot.stream is not None:
                await asyncio.sleep(0.05)
    finally:
        await session.async_close()


async def test_concurrent_recipes_do_not_take_each_others_receipts(
    station: FakeStation,
) -> None:
    """A 1700 receipt must reach the recipe that earned it, and no other.

    A recipe's receipt is bound by frame type alone, and every standalone-device recipe
    is type 1700 — so two in flight could each complete or fail on the other's receipt.
    One "busy" rejection reaches its own caller only; raised into both, it would make
    ``_ptz_recipe`` retry a command the camera never rejected.
    """
    session = make_session(station, Provider(station))
    try:
        first = asyncio.create_task(session.async_run_recipe(query_preset_positions(), channel=0))
        second = asyncio.create_task(session.async_run_recipe(query_preset_positions(), channel=1))
        results = await asyncio.gather(first, second, return_exceptions=True)
        # Serialised, so the station handled them one after the other and each got its
        # own answer; sharing a waiter would give one of them the other's.
        sent = [body.get("commandType") for body in station.doorbell_payloads]
        assert sent.count(6034) == 2
        assert not [r for r in results if isinstance(r, CommandRejectedError)]
    finally:
        await session.async_close()


@pytest.mark.parametrize("bind", [False, True])
async def test_still_reply_file_mismatch_follows_the_binding_policy(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, bind: bool
) -> None:
    monkeypatch.setattr(session_module, "BIND_STILL_REPLY_TO_PATH", bind)
    station.images["/zx/a.jpg"] = b"\xff\xd8image-A"
    station.image_reply_file["/zx/a.jpg"] = "zx/a.jpg"  # a normalised echo
    session = make_session(station, Provider(station))
    try:
        if bind:
            with pytest.raises(DeviceTimeoutError):
                await session.async_fetch_still("/zx/a.jpg", timeout=0.3)
        else:
            assert (await session.async_fetch_still("/zx/a.jpg")).data == b"\xff\xd8image-A"
    finally:
        await session.async_close()
    assert session.still_file_mismatches == 1


async def test_list_history_parses_records(station: FakeStation) -> None:
    station.rows = [
        {
            "record_id": 2026091400034,
            "device_sn": SYNTHETIC.camera_sn,
            "station_sn": SYNTHETIC.station_sn,
            "start_time": "2026-09-14 15:14:43",  # hygiene: ok
            "storage_type": 5,
            "thumb_path": "/zx/rec.jpg",
            "str_extra": '{"arm_mode":63,"msg_type":9,"user_name":"someone"}',
        }
    ]
    session = make_session(station, Provider(station))
    try:
        history = await session.async_list_history("20260914", "20260915")
    finally:
        await session.async_close()
    assert len(history) == 1
    rec = history[0]
    assert rec.record_id == 2026091400034
    assert rec.device_sn == SYNTHETIC.camera_sn
    assert (rec.arm_mode, rec.msg_type, rec.user_name) == (63, 9, "someone")


_HB2_SN = SYNTHETIC.homebase2_station_sn


def _history_row(day: str, counter: int) -> dict[str, Any]:
    return {
        "record_id": int(day) * 100_000 + counter,
        "device_sn": SYNTHETIC.camera_sn,
        "start_time": f"{day[:4]}-{day[4:6]}-{day[6:]} 12:{counter // 60:02d}:{counter % 60:02d}",
        "storage_path": f"/zx/{day}/{counter}.zxvideo",
    }


async def test_history_pages_every_day_of_the_window(station: FakeStation) -> None:
    """A window of two days lists the rows of both, newest first.

    The station answers each query with its start day only, a page at a time, and
    appends the whole person library to every page.
    """
    yesterday = [_history_row("20260915", n) for n in range(22, 36)]  # hygiene: ok
    today = [_history_row("20260916", n) for n in range(21, 131) if n % 7]  # gaps in ids
    station.rows = [*yesterday, *today]  # hygiene: ok
    station.history_side_tables = {
        "person_basic_info": [{"person_id": n, "name": f"stranger{n}"} for n in range(49)]
    }
    session = make_session(station, Provider(station))
    try:
        history = await session.async_list_history("20260915", "20260916", page_size=30)
        pages = len(station.history_queries)
        capped = await session.async_list_history("20260916", count=40)
        assert len(station.history_queries) == pages + 1  # stops paging at the cap
    finally:
        await session.async_close()
    newest_first = sorted(
        [*yesterday, *today],  # hygiene: ok
        key=lambda r: r["record_id"],
        reverse=True,
    )
    assert [r.record_id for r in history] == [r["record_id"] for r in newest_first]
    days = [
        (q["start_date"], q["end_date"], q["start_id"], q["count"]) for q in station.history_queries
    ]
    assert days[0] == ("20260916", "20260917", 0, 30)  # today first, the app's window
    assert days[1][:2] == ("20260916", "20260917")
    assert days[1][2] == history[29].record_id  # the next page starts at the last one seen
    assert ("20260915", "20260916", 0, 30) in days
    assert [r.record_id for r in capped] == [r["record_id"] for r in newest_first[:40]]


@pytest.mark.parametrize(("stop_at", "queries"), [(None, 5), (100, 2), (25, 4)])
async def test_history_stops_at_the_page_holding_a_row_older_than_wanted(
    station: FakeStation, stop_at: int | None, queries: int
) -> None:
    """``stop`` ends the walk at the page holding a row it accepts: no later page of the
    day and no earlier day is asked; that page's rows still count."""
    station.rows = [_history_row("20260915", n) for n in range(22, 36)]  # hygiene: ok
    station.rows += [_history_row("20260916", n) for n in range(21, 131)]  # hygiene: ok
    session = make_session(station, Provider(station))
    try:
        history = await session.async_list_history(
            "20260915",  # hygiene: ok
            "20260916",  # hygiene: ok
            page_size=30,
            stop=None if stop_at is None else (lambda row: row.record_id % 100_000 < stop_at),
        )
    finally:
        await session.async_close()
    assert len(station.history_queries) == queries
    if stop_at == 100:
        assert [r.record_id % 100_000 for r in history] == list(range(130, 71, -1))


async def test_a_station_outside_the_homebase_3_family_is_paged_by_start_time() -> None:
    """A HomeBase 2 gets the app's 10017 query: the filters at their "all" values, no
    ids, a page of 20, and an overlapping continuation one second after the
    oldest start_time of the last;
    ``before`` keeps the rows older than its record from the day's newest."""
    station = FakeStation(serial=_HB2_SN)
    await station.start()
    yesterday = [_history_row("20260915", n) for n in range(22, 36)]  # hygiene: ok
    today = [_history_row("20260916", n) for n in range(21, 71) if n % 7]  # gaps in ids
    station.rows = [*yesterday, *today]  # hygiene: ok
    session = StationSession(
        _HB2_SN, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        history = await session.async_list_history("20260915", "20260916")
        pages = len(station.history_queries)
        older = await session.async_list_history("20260916", before=today[10]["record_id"])
    finally:
        await session.async_close()
        station.stop()
    newest_first = sorted(
        [*yesterday, *today],  # hygiene: ok
        key=lambda r: r["record_id"],
        reverse=True,
    )
    assert [r.record_id for r in history] == [r["record_id"] for r in newest_first]
    first = station.history_queries[0]
    assert first == {
        "count": 20,
        "start_date": "20260916",
        "end_date": "20260917",
        "start_time": "0",
        "event_type": 0,
        "ai_type": 0,
        "storage_cloud": -1,
        "trigger_type": 0,
        "detection_type": 0,
        "flag": 0,
    }
    second = station.history_queries[1]
    assert second["start_date"] == "20260916"
    assert history[19].start_time is not None
    assert history_cursor_time(history[19].start_time) == "20260916120047"
    assert second["start_time"] == "20260916120048"
    assert second["count"] == 20
    assert pages == 3 + 1  # 43 distinct rows in three pages; 14 in one  # hygiene: ok
    assert [r.record_id for r in older] == [r["record_id"] for r in today[9::-1]]
    assert all(q["start_time"] == "0" for q in station.history_queries[pages : pages + 1])


def _sequential_row(day: str, record_id: int) -> dict[str, Any]:
    """A row as a HomeBase 2 keeps it: a sequential ``record_id`` without a day."""
    return {**_history_row(day, record_id % 60), "record_id": record_id}


async def test_a_record_id_without_a_day_pages_from_the_day_given_beside_it() -> None:
    """Each row comes with the day its query named; ``before`` with ``before_day`` pages
    a sequential id from that day, the later days not asked."""
    station = FakeStation(serial=_HB2_SN)
    await station.start()
    station.rows = [_sequential_row("20260915", n) for n in range(100, 105)]
    station.rows += [_sequential_row("20260916", n) for n in range(105, 110)]
    session = StationSession(
        _HB2_SN, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        listed = await session.async_list_history_by_day("20260915", "20260916")
        station.history_queries.clear()
        older = await session.async_list_history(
            "20260915", "20260916", before=107, before_day=date(2026, 9, 16)
        )
        station.history_queries.clear()
        oldest = await session.async_list_history(
            "20260915", "20260916", before=103, before_day=date(2026, 9, 15)
        )
        asked = [q["start_date"] for q in station.history_queries]
    finally:
        await session.async_close()
        station.stop()
    assert [(d.isoformat(), r.record_id) for d, r in listed] == [
        *(("2026-09-16", n) for n in range(109, 104, -1)),  # hygiene: ok
        *(("2026-09-15", n) for n in range(104, 99, -1)),  # hygiene: ok
    ]
    assert [r.record_id for r in older] == [106, 105, 104, 103, 102, 101, 100]
    assert [r.record_id for r in oldest] == [102, 101, 100]
    assert asked == ["20260915"]


_OTHER_CAMERA_SN = "T8160P2000099999"
_CAMERAS = (SYNTHETIC.camera_sn, _OTHER_CAMERA_SN)


def _hb2_row(record_id: int, second: int, device_sn: str = SYNTHETIC.camera_sn) -> dict[str, Any]:
    """A HomeBase 2 row of 20260916: a sequential id, started ``second`` s after noon."""
    return {
        "record_id": record_id,
        "device_sn": device_sn,
        "start_time": f"2026-09-16 12:{second // 60:02d}:{second % 60:02d}",  # hygiene: ok
        "storage_path": f"/zx/{record_id}.zxvideo",
    }


async def test_a_listed_row_is_found_again_by_its_reference_with_one_query(
    station: FakeStation,
) -> None:
    """The HomeBase 3 family: the reference names the id's day, and the lookup asks one
    page of 2 from the id; a lookup by id carries the same reference."""
    station.rows = [_history_row("20260916", n) for n in range(1, 6)]
    station.rows.append({**_history_row("20260916", 6), "start_time": ""})
    session = make_session(station, Provider(station))
    try:
        listed = await session.async_list_history("20260916")
        target = listed[3]
        assert target.ref is not None
        named = decode_ref(target.ref, station_sn=SYNTHETIC.station_sn, device_sns=_CAMERAS)
        station.history_queries.clear()
        found = await session.async_find_history_record(named)
        by_id = await session.async_history_record(target.record_id)
        assert listed[0].ref is not None
        timeless = decode_ref(listed[0].ref, station_sn=SYNTHETIC.station_sn, device_sns=_CAMERAS)
        found_timeless = await session.async_find_history_record(timeless)
    finally:
        await session.async_close()
    # named by day and id alone: a start time filled in later keeps the text
    assert named == RecordingRef(date(2026, 9, 16), target.record_id, SYNTHETIC.camera_sn)
    assert (found, found.ref) == (target, target.ref)
    assert by_id is not None
    assert by_id.ref == target.ref
    asked = [(q["start_date"], q["start_id"], q["count"]) for q in station.history_queries]
    assert asked[:2] == [("20260916", target.record_id, 2)] * 2
    # found by its id here: a row without a start time gets one too
    assert (timeless.started, found_timeless) == (None, listed[0])


async def test_a_homebase_2_row_is_found_by_its_day_and_start_second() -> None:
    """Ids without a day, paged by start time: the reference carries the day its query
    named and the row's start, and the lookup asks one page from the second after it,
    which holds the row however many newer rows the day has; a row without a start time
    gets no reference."""
    station = FakeStation(serial=_HB2_SN)
    await station.start()
    station.rows = [_hb2_row(10 * n, n) for n in range(100, 140)]
    station.rows.append(_hb2_row(1101, 110, _OTHER_CAMERA_SN))  # the same second
    station.rows.append({**_hb2_row(990, 99), "start_time": ""})
    session = StationSession(
        _HB2_SN, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        listed = {r.record_id: r for r in await session.async_list_history("20260916")}
        named = decode_ref(listed[1100].ref, station_sn=_HB2_SN, device_sns=_CAMERAS)
        other = decode_ref(listed[1101].ref, station_sn=_HB2_SN, device_sns=_CAMERAS)
        station.history_queries.clear()
        found = await session.async_find_history_record(named)
        found_other = await session.async_find_history_record(other)
    finally:
        await session.async_close()
        station.stop()
    assert named == RecordingRef(date(2026, 9, 16), 1100, SYNTHETIC.camera_sn, "20260916120150")
    assert other == RecordingRef(date(2026, 9, 16), 1101, _OTHER_CAMERA_SN, "20260916120150")
    assert listed[990].ref is None
    assert (found, found.ref) == (listed[1100], listed[1100].ref)
    assert (found_other, found_other.ref) == (listed[1101], listed[1101].ref)
    asked = [(q["start_date"], q["start_time"], q["count"]) for q in station.history_queries]
    assert asked == [("20260916", "20260916120151", 20)] * 2


@pytest.mark.parametrize(
    ("rows", "ref"),
    [
        pytest.param(
            [_hb2_row(111, 111)],
            RecordingRef(date(2026, 9, 16), 110, SYNTHETIC.camera_sn, "20260916120150"),
            id="gone",
        ),
        pytest.param(
            [_hb2_row(110, 105)],
            RecordingRef(date(2026, 9, 16), 110, SYNTHETIC.camera_sn, "20260916120150"),
            id="id-names-an-older-start",
        ),
        pytest.param(
            [_hb2_row(110, 110, _OTHER_CAMERA_SN)],
            RecordingRef(date(2026, 9, 16), 110, SYNTHETIC.camera_sn, "20260916120150"),
            id="id-names-another-camera",
        ),
        pytest.param(
            [_hb2_row(111, 110)],
            RecordingRef(date(2026, 9, 16), 110, SYNTHETIC.camera_sn, "20260916120150"),
            id="another-id-of-the-camera-in-that-second",
        ),
    ],
)
async def test_a_reference_whose_row_is_gone_raises_not_found(
    rows: list[dict[str, Any]], ref: RecordingRef
) -> None:
    station = FakeStation(serial=_HB2_SN)
    await station.start()
    station.rows = rows
    session = StationSession(
        _HB2_SN, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        with pytest.raises(RecordNotFoundError, match="no such recording"):
            await session.async_find_history_record(ref)
    finally:
        await session.async_close()
        station.stop()
    foreign = any(row.get("device_sn") != ref.device_sn for row in rows)
    assert len(station.history_queries) == (2 if foreign else 1)
    assert station.history_queries[0]["device_info"] == [{"device_sn": ref.device_sn}]
    if foreign:
        assert "device_info" not in station.history_queries[1]
        assert station.history_queries[1]["start_time"] == station.history_queries[0]["start_time"]


@pytest.mark.parametrize(
    "ref",
    [
        pytest.param(
            RecordingRef(date(2026, 9, 16), 2026091600004, SYNTHETIC.camera_sn), id="gone"
        ),
        pytest.param(
            RecordingRef(date(2026, 9, 16), 2026091600005, _OTHER_CAMERA_SN),
            id="id-names-another-camera",
        ),
    ],
)
async def test_a_homebase_3_reference_whose_row_is_gone_raises_not_found(
    station: FakeStation, ref: RecordingRef
) -> None:
    station.rows = [_history_row("20260916", 5)]
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(RecordNotFoundError, match="no such recording"):
            await session.async_find_history_record(ref)
    finally:
        await session.async_close()
    assert len(station.history_queries) == 1


async def test_a_homebase_3_row_is_found_by_its_id_and_camera_whatever_its_start(
    station: FakeStation,
) -> None:
    """The id names one row of its day: a start time other than the reference's does
    not hide it, and the row comes back with the reference of the lookup."""
    station.rows = [_history_row("20260916", 5)]
    ref = RecordingRef(date(2026, 9, 16), 2026091600005, SYNTHETIC.camera_sn, "20260916110000")
    session = make_session(station, Provider(station))
    try:
        found = await session.async_find_history_record(ref)
    finally:
        await session.async_close()
    assert found.start_time == "2026-09-16 12:00:05"  # hygiene: ok
    assert found.ref == encode_ref(ref, station_sn=SYNTHETIC.station_sn)
    assert len(station.history_queries) == 1


_TARGET = RecordingRef(date(2026, 9, 16), 1000, SYNTHETIC.camera_sn, "20260916120230")


async def _find_on_hb2(
    station: FakeStation, rows: list[dict[str, Any]], ref: RecordingRef = _TARGET
) -> tuple[HistoryRecord | None, list[str]]:
    """``ref`` looked up on a HomeBase 2 listing ``rows`` (None: RecordNotFoundError),
    and the ``start_time`` cursor of every query sent."""
    await station.start()
    station.rows = rows
    session = StationSession(
        _HB2_SN, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        async with asyncio.timeout(10):
            found: HistoryRecord | None = await session.async_find_history_record(ref)
    except RecordNotFoundError:
        found = None
    finally:
        await session.async_close()
        station.stop()
    return found, [q["start_time"] for q in station.history_queries]


def _crowd(first_id: int, second: int, n: int) -> list[dict[str, Any]]:
    """``n`` rows of the other camera started ``second`` s after noon, ids from ``first_id`` up."""
    return [_hb2_row(first_id + i, second, _OTHER_CAMERA_SN) for i in range(n)]


@pytest.mark.parametrize(
    ("up_to", "next_second", "own_second", "asked"),
    [
        pytest.param(False, 22, 5, ["20260916120231"], id="before-cursor"),
        pytest.param(
            True, 22, 5, ["20260916120231", "20260916120230"], id="up-to-cursor-next-second-full"
        ),
        pytest.param(
            True, 12, 12, ["20260916120231", "20260916120230"], id="up-to-cursor-both-seconds"
        ),
        pytest.param(True, 3, 5, ["20260916120231"], id="up-to-cursor-one-page"),
    ],
)
async def test_a_homebase_2_row_behind_a_full_page_of_later_rows_is_found(
    up_to: bool, next_second: int, own_second: int, asked: list[str]
) -> None:
    """Rows of the next second and of the row's own second ahead of it: a full first
    page whose rows started no earlier than the row is followed by one page from the
    row's start, under either reading of the cursor."""
    rows = [
        *_crowd(1100, 151, next_second),
        *_crowd(1050, 150, own_second),
        _hb2_row(1000, 150),
        *_crowd(900, 149, 30),
    ]
    found, cursors = await _find_on_hb2(
        FakeStation(serial=_HB2_SN, local_events_up_to_cursor=up_to), rows
    )
    assert found is not None
    assert (found.record_id, found.ref) == (1000, encode_ref(_TARGET, station_sn=_HB2_SN))
    assert cursors == (asked[:1] + asked if len(asked) == 2 else asked)


@pytest.mark.parametrize("up_to", [False, True], ids=["before-cursor", "up-to-cursor"])
async def test_a_homebase_2_row_behind_a_full_page_of_its_own_second_is_not_reached(
    up_to: bool,
) -> None:
    """A start-time cursor cannot page within one second: after the page from the row's
    start the lookup gives up."""
    rows = [*_crowd(1050, 150, 20), _hb2_row(1000, 150)]
    found, cursors = await _find_on_hb2(
        FakeStation(serial=_HB2_SN, local_events_up_to_cursor=up_to), rows
    )
    assert (found, cursors) == (None, ["20260916120231", "20260916120231", "20260916120230"])


async def test_a_homebase_2_full_page_reaching_older_rows_ends_the_lookup() -> None:
    found, cursors = await _find_on_hb2(FakeStation(serial=_HB2_SN), _crowd(900, 149, 30))
    assert (found, cursors) == (None, ["20260916120231", "20260916120231"])


async def test_a_homebase_2_full_page_without_start_times_asks_from_the_rows_start() -> None:
    """A full page whose rows carry no start time shows no older row: one more page."""
    rows = [{**_timeless_row(n), "device_sn": _OTHER_CAMERA_SN} for n in range(1, 26)]
    found, cursors = await _find_on_hb2(FakeStation(serial=_HB2_SN), rows)
    assert (found, cursors) == (None, ["20260916120231", "20260916120231", "20260916120230"])


class _CursorIgnoringStation(FakeStation):
    """A 10017 station answering every page as the first one of the day."""

    def _answer_local_events(self, inner: dict[str, Any]) -> None:
        super()._answer_local_events({**inner, "payload": {**inner["payload"], "start_time": "0"}})


async def test_a_homebase_2_station_repeating_its_page_ends_the_lookup() -> None:
    found, cursors = await _find_on_hb2(
        _CursorIgnoringStation(serial=_HB2_SN), _crowd(1100, 160, 25)
    )
    assert (found, len(cursors)) == (None, 3)


async def test_a_reference_without_a_start_is_refused_where_rows_page_by_start_time() -> None:
    station = FakeStation(serial=_HB2_SN)
    await station.start()
    session = StationSession(
        _HB2_SN, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        with pytest.raises(RecordingRefError, match="no start time"):
            await session.async_find_history_record(
                RecordingRef(date(2026, 9, 16), 110, SYNTHETIC.camera_sn)
            )
    finally:
        await session.async_close()
        station.stop()
    assert station.history_queries == []


def _timeless_row(counter: int) -> dict[str, Any]:
    return {**_history_row("20260916", counter), "start_time": ""}


def _repeating_rows() -> list[dict[str, Any]]:
    """Rows without a reliable timestamp boundary: one timed row among timeless ones."""
    rows = [_timeless_row(n) for n in range(1, 31)]
    rows[24] = _history_row("20260916", 25)  # in the first page of 20, not its first row
    return rows


@pytest.mark.parametrize(
    ("serial", "rows", "kwargs", "expected"),
    [
        pytest.param(
            _HB2_SN,
            [_history_row("20260916", n) for n in range(1, 26)],
            {"keep": lambda r: r.record_id % 2 == 0},
            [
                "page 1: 20 row(s), 20 new, 10 kept; asking the next",
                "page 2: 6 row(s), 5 new, 2 kept; last page (short page)",
            ],
            id="short-page",
        ),
        pytest.param(
            _HB2_SN,
            [_history_row("20260916", n) for n in range(1, 26)],
            {"count": 5},
            ["page 1: 20 row(s), 20 new, 20 kept; last page (enough rows)"],
            id="enough-rows",
        ),
        pytest.param(
            _HB2_SN,
            [_timeless_row(n) for n in range(1, 21)],
            {},
            ["page 1: 20 row(s), 20 new, 20 kept; last page (no start_time to page from)"],
            id="no-start-time",
        ),
        pytest.param(
            _HB2_SN,
            _repeating_rows(),
            {},
            [
                "page 1: 20 row(s), 20 new, 20 kept; last page (incomplete start_time data)",
            ],
            id="incomplete-start-time",
        ),
        pytest.param(
            SYNTHETIC.station_sn,
            [{"device_sn": SYNTHETIC.camera_sn} for _ in range(30)],
            {"page_size": 30},
            ["page 1: 30 row(s), 30 new, 30 kept; last page (no new cursor)"],
            id="no-new-cursor",
        ),
    ],
)
async def test_each_history_page_is_logged_with_its_counts_and_why_paging_stops(
    caplog: pytest.LogCaptureFixture,
    serial: str,
    rows: list[dict[str, Any]],
    kwargs: dict[str, Any],
    expected: list[str],
) -> None:
    """One DEBUG line per answered page: rows, new and kept counts, and whether the
    day goes on or why it ends; no record ids, times or paths."""
    station = FakeStation(serial=serial)
    await station.start()
    station.rows = rows
    session = StationSession(
        serial, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session"):
            await session.async_list_history("20260916", **kwargs)
    finally:
        await session.async_close()
        station.stop()
    marker = ": history of 2026-09-16, page"  # hygiene: ok
    lines = [r.getMessage() for r in caplog.records if marker in r.getMessage()]
    assert [line.split(", ", 1)[1] for line in lines] == expected
    assert len(station.history_queries) == len(expected)
    for needle in ("/zx/", "12:", "202609160"):  # a path, a time, a record id
        assert not [line for line in lines if needle in line]


@pytest.mark.parametrize(
    ("start", "end", "kwargs", "match"),
    [
        ("2026-09-15", "20260916", {}, "YYYYMMDD"),  # hygiene: ok
        ("20260916", "20260915", {}, "after end date"),
        ("20260915", "20261301", {}, "month must be"),
        ("20260915", None, {"page_size": 1}, "page_size"),
        ("20260915", None, {"count": 0}, "count"),
        ("20260915", None, {"before": 42}, "no day"),
        ("20260915", None, {"before_day": date(2026, 9, 15)}, "before_day needs before"),
        (
            "20260915",
            None,
            {"before": 2026091500001, "before_day": date(2026, 9, 14)},
            "not the day record_id",
        ),
    ],
)
async def test_history_arguments_are_checked_before_sending(
    station: FakeStation, start: str, end: str | None, kwargs: dict[str, Any], match: str
) -> None:
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(ValueError, match=match):
            await session.async_list_history(start, end, **kwargs)
    finally:
        await session.async_close()
    assert station.history_queries == []


async def test_a_history_record_id_without_a_day_is_refused(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(ValueError, match="carries no day"):
            await session.async_history_record(42)
        assert station.history_queries == []
    finally:
        await session.async_close()


async def test_storage_is_read_kept_and_announced_on_change(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    changes: list[StorageChanged] = []
    session.subscribe(lambda e: changes.append(e) if isinstance(e, StorageChanged) else None)
    try:
        before = session.storage
        info = await session.async_get_storage()
        request = next(obj for obj in station.received if obj["cmd"] == 1307)
        assert request_params(request) == {"cmd": 11001, "version": 0, "mChannel": 255}
        assert request["payload"]["transaction"].isdigit()
        disk = info.disk
        assert disk is not None
        assert disk.used_mib == 14500
        assert (before, session.storage) == (None, info)
        assert [c.storage for c in changes] == [info]
        assert changes[0].station_sn == SYNTHETIC.station_sn

        station.send_storage()  # another client's query: the same record
        await session.async_get_storage()  # the answer that proves the push was handled
        assert len(changes) == 1

        station.storage["hdd_info"]["parted_status"] = 2  # a format started elsewhere
        station.send_storage()
        await wait_until(lambda: len(changes) == 2)
        assert session.storage is not None
        assert session.storage.formatting

        station.storage["hdd_info"]["parted_status"] = 1
        station.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 1307, "payload": {"cmd": 11001, "body": station.storage}},
            cipher=FrameCipher.ECB,  # forgeable: never station state
        )
        await session.async_get_params()
        assert session.storage.formatting
        assert len(changes) == 2
    finally:
        await session.async_close()


async def test_storage_answer_is_taken_under_either_cipher(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        for cipher in (FrameCipher.ECB, FrameCipher.GCM):
            station.storage_reply_cipher = cipher
            info = await session.async_get_storage()
            assert info.disk is not None
            assert session.storage == info
    finally:
        await session.async_close()


async def test_a_reply_queued_while_the_event_loop_was_blocked_is_still_taken(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A loop blocked past the deadline fires the timer late, ahead of the replies that
    arrived meanwhile; the request waits a grace period for them instead of failing."""
    timeout = 0.2
    sent = station.send_storage

    def answer_then_block(*, cipher: int = FrameCipher.GCM) -> None:
        for _ in range(4):  # frames ahead of the record, one datagram each
            station.send_receipt(FrameType.CMD_TRANSFER, 0)
        sent(cipher=cipher)
        time.sleep(timeout + 0.2)  # another component holds the loop past the deadline

    monkeypatch.setattr(station, "send_storage", answer_then_block)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        info = await session.async_get_storage(timeout=timeout)
    finally:
        await session.async_close()
    assert info.disk is not None


async def test_a_loop_held_twice_past_the_deadline_still_takes_the_reply(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each stretch the loop is held moves the deadline out, not only the first."""
    timeout = 0.2
    sent = station.send_storage
    loop = asyncio.get_running_loop()

    def answer_then_block_twice(*, cipher: int = FrameCipher.GCM) -> None:
        for _ in range(4):
            station.send_receipt(FrameType.CMD_TRANSFER, 0)
        sent(cipher=cipher)
        time.sleep(timeout + 0.1)
        loop.call_soon(time.sleep, 0.3)  # held again before the queued reply is read

    monkeypatch.setattr(station, "send_storage", answer_then_block_twice)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        info = await session.async_get_storage(timeout=timeout)
    finally:
        await session.async_close()
    assert info.disk is not None


async def test_a_loop_held_before_a_resend_still_takes_the_parameter_dump(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The held-loop credit covers a request's resend phase too: a dump queued while the
    loop was held there past the whole timeout is still taken, and not asked for twice."""
    monkeypatch.setattr(session_module, "PARAM_QUERY_RESEND_AFTER", 0.1)
    timeout = 0.2
    sent = station.send_param_dump

    def answer_then_block(*, cipher: int = FrameCipher.GCM) -> None:
        for _ in range(4):
            station.send_receipt(FrameType.CMD_TRANSFER, 0)
        sent(cipher=cipher)
        time.sleep(timeout + 0.2)

    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        monkeypatch.setattr(station, "send_param_dump", answer_then_block)
        dump = await session.async_get_params(timeout=timeout)
    finally:
        await session.async_close()
    assert dump.station == station.params[STATION_CHANNEL]
    assert station.param_queries == 1


async def test_a_loop_held_before_a_command_resend_still_takes_the_result(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A command's result queued while the loop was held in its first wait is taken as
    APPLIED, and the command is not resent."""
    station.reply_to_settings = True
    timeout = 0.2
    answer = station._on_command

    def answer_then_block(obj: dict[str, Any], subheader: bytes) -> None:
        for _ in range(4):
            station.send_receipt(FrameType.PARAM_NOTIFY, 0, dev_type=1)
        answer(obj, subheader)
        time.sleep(timeout + 0.2)

    monkeypatch.setattr(station, "_on_command", answer_then_block)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}, timeout=timeout
        )
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.APPLIED
    assert [o["cmd"] for o in station.received] == [1277]


async def test_a_wait_entered_past_its_deadline_still_reads_what_is_queued(
    station: FakeStation,
) -> None:
    """A wait that starts after its deadline yields to the loop once before giving up."""
    session = make_session(station, Provider(station))
    future: asyncio.Future[object] = asyncio.get_running_loop().create_future()
    asyncio.get_running_loop().call_soon(future.set_result, True)
    assert await session._wait_until(future, time.monotonic() - 1.0, "test")


async def test_storage_rejection_and_silence_are_typed_errors(station: FakeStation) -> None:
    station.storage_reply_code = -104
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(AccountRejectedError) as rejected:
            await session.async_get_storage()
        assert (rejected.value.command, rejected.value.code) == (1307, -104)
        station.storage_reply_code = 0
        station.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 1307, "payload": {"cmd": 11001, "mIntRet": 0}}
        )
        await session.async_get_params()
        assert session.storage is None  # a record without a body is not state
        station.stop()
        with pytest.raises(DeviceTimeoutError):
            await session.async_get_storage(timeout=0.3)
    finally:
        await session.async_close()


@pytest.mark.parametrize("command", [1307, 55000])
async def test_a_refused_storage_query_fails_at_its_receipt(
    station: FakeStation, command: int
) -> None:
    """A station that refuses a storage query sends receipt -1 and no record: the
    query fails at once with that code instead of waiting out its timeout."""
    station.refused_commands = {command: -1}
    session = make_session(station, Provider(station))
    read = session.async_get_storage if command == 1307 else session.async_get_hub_storage
    try:
        await session.async_connect()
        started = time.monotonic()
        with pytest.raises(CommandRejectedError) as rejected:
            await read(timeout=5)
        assert time.monotonic() - started < 2
    finally:
        await session.async_close()
    assert (rejected.value.command, rejected.value.code) == (command, -1)


async def test_a_hub_storage_read_takes_only_its_own_reply(station: FakeStation) -> None:
    """A 1307 record arriving while 55000 is in flight is not its answer; the 55000
    reply is, and a non-zero ``mIntRet`` in it is a rejection."""
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        station.send_storage()
        with pytest.raises(DeviceTimeoutError):
            await session.async_get_hub_storage(timeout=0.3)
        station.hub_storage = synthetic_hub_storage()
        info = await session.async_get_hub_storage(timeout=2)
        assert info.emmc is not None
        assert session.storage == info
        station.hub_storage = {**synthetic_hub_storage(), "mIntRet": -3}
        with pytest.raises(CommandRejectedError) as rejected:
            await session.async_get_hub_storage(timeout=2)
    finally:
        await session.async_close()
    assert (rejected.value.command, rejected.value.code) == (55000, -3)
    assert not isinstance(rejected.value, CommandUnsupportedError)


async def test_pushes_become_events(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()
        station.push_camera_event()
        station.params[0][1101] = "86"
        station.send_param_dump()
        await wait_until(lambda: any(isinstance(e, ParamChanged) for e in events))
        await wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))
    finally:
        await session.async_close()
    push = next(e for e in events if isinstance(e, SecurityEvent))
    assert push.source is EventSource.P2P
    assert push.device_sn == SYNTHETIC.camera_sn
    assert push.thumb_path == "/zx/thumb.jpg"
    change = next(e for e in events if isinstance(e, ParamChanged))
    assert (change.channel, change.param_id, change.old, change.new) == (0, 1101, "87", "86")


@pytest.mark.parametrize(
    ("cipher", "authenticated"), [(FrameCipher.GCM, True), (FrameCipher.ECB, False)]
)
async def test_camera_push_carries_its_frame_cipher(
    station: FakeStation, cipher: FrameCipher, authenticated: bool
) -> None:
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    inner = {"msg_type": 18, "event_type": 3102, "device_sn": SYNTHETIC.camera_sn}
    try:
        await session.async_get_params()  # a session key exists
        station.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 2037, "payload": json.dumps(inner)}, cipher=cipher
        )
        await wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))
    finally:
        await session.async_close()
    push = next(e for e in events if isinstance(e, SecurityEvent))
    assert push.frame_cipher is cipher  # an ECB push is delivered, not refused
    assert push.authenticated is authenticated


async def test_stats_count_pushes_by_type_and_cipher(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    assert session.stats().seconds_since_last_event is None
    try:
        await session.async_get_params()
        station.push_camera_event(cipher=FrameCipher.GCM)
        station.push_camera_event(cipher=FrameCipher.ECB)
        await wait_until(lambda: session.stats().events_by_type.get("18:3102") == 2)
        stats = session.stats()
    finally:
        await session.async_close()
    assert stats.frames_by_cipher == {"gcm": 1, "ecb": 1}
    assert stats.seconds_since_last_event is not None
    assert stats.seconds_since_last_probe is not None
    assert (stats.dropped_undecodable, stats.ecb_state_refused) == (0, 0)
    assert stats.state_frames_by_encryption == {"gcm": 2}  # the dump, no push
    assert stats.state_authenticated is True


OTHER_ACCOUNT_ID = "fedcba9876543210fedcba9876543210fedcba98"


def push_stamped(
    station: FakeStation,
    accounts: list[str],
    *,
    event_type: int = 3102,
    cipher: FrameCipher = FrameCipher.GCM,
) -> None:
    """A camera push whose ``rec_content`` records carry ``accounts``."""
    inner = {
        "msg_type": 18,
        "event_type": event_type,
        "device_sn": SYNTHETIC.camera_sn,
        "trigger_time": 1_700_000_000_000,
        "rec_content": [{"device_sn": SYNTHETIC.camera_sn, "account": a} for a in accounts],
    }
    station.send_json(
        FrameType.NOTIFY_PAYLOAD, {"cmd": 2037, "payload": json.dumps(inner)}, cipher=cipher
    )


def _count(events: list[Event], kind: type, event_type: int | None = None) -> int:
    return sum(
        1
        for e in events
        if isinstance(e, kind)
        and (event_type is None or getattr(e, "event_type", None) == event_type)
    )


async def test_a_foreign_account_stamp_is_reported_once_per_connection(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()
        push_stamped(station, [OTHER_ACCOUNT_ID])
        push_stamped(station, [OTHER_ACCOUNT_ID])
        push_stamped(station, [SYNTHETIC.account_id], event_type=3107)  # sentinel
        await wait_until(lambda: _count(events, SecurityEvent, 3107) == 1)
        assert _count(events, AccountMismatch) == 1
        station.send_close()
        await wait_until(lambda: not session.connected)
        await session.async_get_params()
        push_stamped(station, [OTHER_ACCOUNT_ID])
        push_stamped(station, [SYNTHETIC.account_id], event_type=3107)
        await wait_until(lambda: _count(events, SecurityEvent, 3107) == 2)
    finally:
        await session.async_close()
    mismatches = [e for e in events if isinstance(e, AccountMismatch)]
    assert mismatches == [AccountMismatch(station_sn=SYNTHETIC.station_sn)] * 2
    assert OTHER_ACCOUNT_ID not in caplog.text
    assert SYNTHETIC.account_id not in caplog.text


@pytest.mark.parametrize(
    ("stamps", "cipher"),
    [
        ([SYNTHETIC.account_id.upper()], FrameCipher.GCM),  # ids compare case-insensitively
        ([OTHER_ACCOUNT_ID, SYNTHETIC.account_id], FrameCipher.GCM),  # one stamp is the session's
        ([], FrameCipher.GCM),  # nothing stamped
        ([OTHER_ACCOUNT_ID], FrameCipher.ECB),  # forgeable by anyone on the LAN
    ],
)
async def test_no_account_mismatch_without_an_authenticated_foreign_stamp(
    station: FakeStation, stamps: list[str], cipher: FrameCipher
) -> None:
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()
        push_stamped(station, stamps, cipher=cipher)
        push_stamped(station, [SYNTHETIC.account_id], event_type=3107)
        await wait_until(lambda: _count(events, SecurityEvent, 3107) == 1)
    finally:
        await session.async_close()
    assert _count(events, SecurityEvent, 3102) == 1
    assert _count(events, AccountMismatch) == 0


async def test_station_close_is_reported_and_next_request_reconnects(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()  # announced: a parameter read answered
        station.send_close()
        await wait_until(lambda: not session.connected)
        await session.async_get_params()
        stats = session.stats()
    finally:
        await session.async_close()
    # The counters survive the reconnect; the error name outlives the recovery.
    assert (stats.connected, stats.connects, stats.reconnects) == (True, 2, 1)
    assert stats.last_error == "StationUnreachableError"
    assert session.last_error is None
    changes = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [(e.connected, e.cause) for e in changes] == [
        (True, None),
        (False, DisconnectCause.STATION_CLOSED),
        (True, None),
        (False, DisconnectCause.CLOSED),
    ]
    assert changes[1].reason == "the station closed the session"
    assert station.conn_inits == 2


async def test_a_silent_link_is_reported_apart_from_a_station_close(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A held session whose station stops sending is LINK_SILENT, not STATION_CLOSED."""
    monkeypatch.setattr(transport_module, "SILENCE_TIMEOUT", 0.5)
    monkeypatch.setattr(transport_module, "KEEPALIVE_INTERVAL", 0.1)
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()
        station.stop()
        await wait_until(lambda: not session.connected)
    finally:
        await session.async_close()
    down = [e for e in events if isinstance(e, ConnectionChanged) and not e.connected]
    assert down[0].cause is DisconnectCause.LINK_SILENT
    assert down[0].reason.startswith("no datagram from the station for")
    assert isinstance(down[0].error, StationUnreachableError)


async def test_lost_drw_is_retransmitted(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    station.drop_first_drw = True
    try:
        await session.async_connect()  # the CONN_INIT itself is the dropped chunk
    finally:
        await session.async_close()
    assert station.conn_inits == 1


async def test_station_off_at_start_is_reported_once_per_outage_and_picked_up_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
    monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.3)
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.2,))

    fake = FakeStation()
    await fake.start()
    fake.ignore_searches = 10**6  # "off": never answers discovery
    provider = Provider(fake)
    session = make_session(fake, provider)
    events: list[Event] = []
    session.subscribe(events.append)
    attempts = 0
    establish = session._p2p._establish

    async def counted(creds: P2PCredentials | None) -> P2PCredentials:
        nonlocal attempts
        attempts += 1
        return await establish(creds)

    monkeypatch.setattr(session._p2p, "_establish", counted)

    def changes() -> list[tuple[bool, DisconnectCause | None]]:
        return [(e.connected, e.cause) for e in events if isinstance(e, ConnectionChanged)]

    try:
        with pytest.raises(StationUnreachableError):
            await session.async_start()
        assert session._supervisor is not None
        await wait_until(lambda: attempts >= 3, timeout=6.0)  # retried
        first = changes()
        assert first == [(False, DisconnectCause.UNREACHABLE)]
        # the property is read into a local: an isinstance() on it would narrow it for
        # the rest of the function and make the "cleared" assert below look unreachable.
        outage_error = session.last_error

        fake.ignore_searches = 0  # the station comes online
        await wait_until(lambda: session.announced, timeout=6.0)
        cleared = session.last_error

        fake.ignore_searches = 10**6  # and goes off again: a new outage
        fake.send_close()
        await wait_until(lambda: len(changes()) >= 4, timeout=6.0)
    finally:
        await session.async_close()
        fake.stop()
    outages = changes()
    assert isinstance(outage_error, StationUnreachableError)
    assert cleared is None  # the reconnect cleared the outage
    assert outages == [
        (False, DisconnectCause.UNREACHABLE),
        (True, None),
        (False, DisconnectCause.STATION_CLOSED),
        (False, DisconnectCause.UNREACHABLE),
    ]


async def test_probe_schedule_ignores_media_traffic(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        await session.async_start(probe_every=0.5, stale_after=5.0)
        async with await session.async_open_live(0) as stream:
            assert (await anext(stream)).is_keyframe
            before = station.param_queries
            async with asyncio.timeout(5):  # the frames keep coming
                while station.param_queries < before + 2:
                    await anext(stream)
    finally:
        await session.async_close()


async def test_unanswered_probes_back_off_without_flapping(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.5, 60.0))
    session = make_session(station, Provider(station))
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_start(probe_every=0.2, stale_after=0.3)
        station.answer_params = False  # the link punches and handshakes; nothing answers
        await asyncio.sleep(3.0)
    finally:
        await session.async_close()
    assert [(e.connected, e.cause) for e in events if isinstance(e, ConnectionChanged)] == [
        (True, None),
        (False, DisconnectCause.PROBE_UNANSWERED),
    ]
    assert station.conn_inits <= 3  # one reconnect, then a long backoff — not a loop


async def test_discovery_reply_from_another_station_is_ignored(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every station answers a broadcast; a session only adopts the reply carrying its own DID."""
    monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
    monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.2)
    other = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        did="EUPRAMA-654321-ZZZZZ",
    )
    with pytest.raises(StationUnreachableError):
        await other.async_connect()
    await other.async_close()

    mine = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        did=SYNTHETIC.did,
    )
    try:
        await mine.async_connect()
        assert mine.connected
    finally:
        await mine.async_close()


# ── media ────────────────────────────────────────────────────────────────────


def _video(frames: list[MediaFrame]) -> list[MediaFrame]:
    return [f for f in frames if f.kind is MediaKind.VIDEO]


@pytest.mark.parametrize("channel", [0, 1])
async def test_live_stream_starts_at_a_keyframe_and_stops_on_close(
    station: FakeStation, channel: int
) -> None:
    session = make_session(station, Provider(station))
    try:
        frames: list[MediaFrame] = []
        async with await session.async_open_live(channel) as stream:
            async for frame in stream:
                frames.append(frame)
                if len(_video(frames)) > MEDIA_GOP:
                    break
            assert stream.other_camera_frames == 0
        video = _video(frames)
        # The P-frame sent before the first keyframe is not delivered: it cannot decode.
        assert (video[0].kind, video[0].data, video[0].is_keyframe) == (
            MediaKind.VIDEO,
            MEDIA_KEYFRAME,
            True,
        )
        assert [f.data for f in video[1:MEDIA_GOP]] == [MEDIA_PFRAME] * (MEDIA_GOP - 1)
        assert video[MEDIA_GOP].is_keyframe
        assert any(f.kind is MediaKind.AUDIO and f.data == MEDIA_AUDIO for f in frames)
        # The header fields a muxer needs ride along: codec, size and a rising clock.
        assert video[0].codec is VideoCodec.HEVC
        assert (video[0].width, video[0].height) == (MEDIA_WIDTH, MEDIA_HEIGHT)
        stamps = [f.timestamp_ms for f in video]
        assert stamps == sorted(stamps)
        assert stamps[0] > 0
        assert video[0].pts == video[0].timestamp_ms * 90

        opened = next(o for o in station.received if o["cmd"] == 1003)
        assert (opened["mChannel"], opened["mValue3"], opened["mValueStrSub"]) == (
            channel,
            1003,
            SYNTHETIC.account_id,
        )
        assert station.live_opens == [channel]

        await wait_until(lambda: station.received[-1]["cmd"] == 1004)
        assert station.received[-1]["payload"] == {"channel": channel}
        # closing released the session for the next stream
        async with await session.async_open_live(1 - channel) as again:
            assert (await anext(again)).is_keyframe
    finally:
        await session.async_close()


# A playback ends on the station's end frame, GCM-tagged or under the static key; a
# download with no end-of-download frame, on the idle fallback.
@pytest.mark.parametrize(
    ("download", "command", "end_cipher"),
    [(False, 1025, FrameCipher.GCM), (False, 1025, FrameCipher.ECB), (True, 1024, None)],
    ids=["playback-gcm-end", "playback-static-key-end", "download-no-end"],
)
async def test_recording_plays_to_its_end(
    station: FakeStation,
    download: bool,
    command: int,
    end_cipher: int | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    end_frame = end_cipher is not None
    if end_cipher is None:
        station.playback_end_delay = station.download_end_delay = None
    else:
        station.playback_end_cipher = end_cipher
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_recording(
            "/zx/clip.zxvideo", 1, download=download, idle_timeout=1.0
        )
        started = time.monotonic()
        frames = [frame async for frame in stream]
        assert (time.monotonic() - started < 1.0) is end_frame
        assert len(_video(frames)) == station.recording_frames
        assert stream.closed
        assert (stream.ended, stream.end_frame) == (True, end_frame)
        opened = next(o for o in station.received if o["cmd"] == command)
        assert opened["payload"]["filepath"] == "/zx/clip.zxvideo"
        assert opened["mChannel"] == 1
        await asyncio.sleep(0.1)
        assert [o["cmd"] for o in station.received] == [command]  # no stop: none works
    finally:
        await session.async_close()
    ends = [m for m in caplog.messages if "rx frame 0x0402" in m]
    assert len(ends) == (0 if end_cipher is None else 1)
    assert all(f"rx frame 0x0402 ch2 v{end_cipher} " in m for m in ends)  # the form sent


@pytest.mark.parametrize("kind", ["live", "recording", "download"])
async def test_an_unanswered_open_fails_after_the_default_first_frame_wait(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """With no ``first_frame_timeout`` an open waits the default patched on p2p.session."""
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_FIRST_FRAME_TIMEOUT", 0.3)
    monkeypatch.setattr(session_mod, "MEDIA_RECORDING_FIRST_FRAME_TIMEOUT", 0.3)
    session = make_session(station, Provider(station, account_id="f" * 40))

    async def write(chunk: bytes) -> None:
        pass

    async def open_and_read() -> None:
        if kind == "download":
            await session.async_download_recording("/zx/clip.zxvideo", 1, write)
            return
        stream = (
            await session.async_open_live(0)
            if kind == "live"
            else await session.async_open_recording("/zx/clip.zxvideo", 1)
        )
        await anext(stream)

    try:
        with pytest.raises(EufySecurityError):
            await asyncio.wait_for(open_and_read(), 5.0)
    finally:
        await session.async_close()


async def test_a_recording_without_an_end_frame_ends_after_the_default_idle_wait(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no ``idle_timeout`` a playback ends on the idle default patched on p2p.session."""
    monkeypatch.setattr(session_mod, "MEDIA_IDLE_TIMEOUT", 0.2)
    station.playback_end_delay = None
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_recording("/zx/clip.zxvideo", 1)

        async def drain() -> list[Any]:
            return [frame async for frame in stream]

        frames = await asyncio.wait_for(drain(), 3.0)
        assert len(_video(frames)) == station.recording_frames
    finally:
        await session.async_close()


@pytest.mark.parametrize("cipher", [FrameCipher.GCM, FrameCipher.ECB], ids=["clear", "static-key"])
async def test_an_rsa_recording_ends_on_its_end_of_playback_frame(
    station: FakeStation, cipher: int
) -> None:
    """The fake sends its GCM-form end frame to an RSA session in clear."""
    station.playback_end_cipher = cipher
    session = make_rsa_session(station)
    try:
        stream = await session.async_open_recording("/zx/clip.zxvideo", 1, idle_timeout=1.0)
        started = time.monotonic()
        frames = [frame async for frame in stream]
        assert time.monotonic() - started < 1.0  # ended by the frame, not the idle timeout
    finally:
        await session.async_close()
    assert len(_video(frames)) == station.recording_frames


async def test_unanswered_media_open_is_not_applied(station: FakeStation) -> None:
    session = make_session(station, Provider(station, account_id="f" * 40))
    try:
        stream = await session.async_open_live(0, first_frame_timeout=0.5)
        with pytest.raises(CommandNotAppliedError):
            await anext(stream)
        assert stream.closed
    finally:
        await session.async_close()


async def test_a_playback_end_before_the_first_keyframe_belongs_to_an_earlier_stream(
    station: FakeStation,
) -> None:
    _, rsa_key = generate_media_rsa_key()
    session = make_session(station, Provider(station))
    stream = MediaStream(
        session,
        command=1025,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=None,
        first_frame_timeout=1.0,
        idle_timeout=1.0,
    )
    session._media_slot.set_stream(stream)
    end = Frame(
        type=FrameType.RECORD_PLAY_CTRL,
        subheader=bytes([FrameCipher.GCM, 0, 0, 0, 0, 0]),
        payload=bytes.fromhex("0200000000"),
    )
    session._dispatch(Inbound(2, end, session))
    assert not stream.closed
    key = media_keyframe(rsa_key.public_key(), os.urandom(16))
    session._dispatch(
        Inbound(1, Frame(FrameType.VIDEO_FRAME, b"", video_record(key, keyframe=True)), session)
    )
    session._dispatch(Inbound(2, end, session))
    frames = [frame.data async for frame in stream]
    assert (stream.closed, session._media_slot.stream) == (True, None)
    assert frames == [MEDIA_KEYFRAME]  # queued frames first


def _started_recording(
    session: StationSession, command: int = 1025
) -> tuple[MediaStream, Callable[[Frame], None]]:
    """A stream of ``command`` on ``session`` that has taken its first keyframe, and a
    function that dispatches a frame to the session as received on DRW channel 2."""
    _, rsa_key = generate_media_rsa_key()
    stream = MediaStream(
        session,
        command=command,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=None,
        first_frame_timeout=1.0,
        idle_timeout=1.0,
    )
    session._media_slot.set_stream(stream)
    key = media_keyframe(rsa_key.public_key(), os.urandom(16))
    session._dispatch(
        Inbound(1, Frame(FrameType.VIDEO_FRAME, b"", video_record(key, keyframe=True)), session)
    )

    def dispatch(frame: Frame) -> None:
        session._dispatch(Inbound(2, frame, session))

    return stream, dispatch


def _sealed_end_frame(station: FakeStation, value: int) -> Frame:
    """A GCM-tagged end frame whose body is sealed under the session key."""
    gcm = station.playback_end_frame(value, cipher=FrameCipher.GCM)
    return replace(gcm, payload=station._seal(gcm.payload))


@pytest.mark.parametrize("form", ["gcm", "gcm-sealed", "static-key"])
async def test_only_the_end_value_ends_a_playback(
    station: FakeStation, form: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Pause (1), drop (3) and unknown values are logged by name and leave the stream open."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    session = make_session(station, Provider(station))
    session._keys.static_key = station.static_key
    session._keys.session_key = station.session_key

    def end(value: int) -> Frame:
        if form == "gcm-sealed":
            return _sealed_end_frame(station, value)
        cipher = FrameCipher.ECB if form == "static-key" else FrameCipher.GCM
        return station.playback_end_frame(value, cipher=cipher)

    stream, dispatch = _started_recording(session)
    for value in (1, 3, 7):
        dispatch(end(value))
    assert not stream.closed
    dispatch(end(0x0102))  # the first byte is the value
    frames = [frame.data async for frame in stream]
    assert (stream.closed, frames) == (True, [MEDIA_KEYFRAME])
    controls = [r.getMessage().split(": ", 1)[1] for r in caplog.records if "control" in r.msg]
    assert controls == [
        "playback control 1 (paused)",
        "playback control 3 (dropped)",
        "playback control 7 (unknown)",
        "playback control 2 (ended)",
    ]


async def test_an_end_frame_under_another_key_does_not_end_this_playback(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    session = make_session(station, Provider(station))
    session._keys.static_key = bytes(16)
    stream, dispatch = _started_recording(session)
    dispatch(station.playback_end_frame(cipher=FrameCipher.ECB))
    assert not stream.closed
    session._keys.static_key = None
    dispatch(station.playback_end_frame(cipher=FrameCipher.ECB))
    assert not stream.closed
    assert "playback control None (undecodable)" in caplog.messages[-1]


@pytest.mark.parametrize("cipher", [FrameCipher.GCM, FrameCipher.ECB], ids=["gcm", "static-key"])
async def test_an_end_frame_does_not_end_a_live_stream(station: FakeStation, cipher: int) -> None:
    session = make_session(station, Provider(station))
    session._keys.static_key = station.static_key
    stream, dispatch = _started_recording(session, command=1003)
    dispatch(station.playback_end_frame(cipher=cipher))
    assert not stream.closed
    stream._end()


async def test_rejected_media_open_raises_the_code(station: FakeStation) -> None:
    station.media_reply_code = -104
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_recording("/zx/clip.zxvideo", 0)
        with pytest.raises(AccountRejectedError, match=r"code -104: INVALID_ACCOUNT$"):
            await anext(stream)
    finally:
        await session.async_close()
    stats = session.stats()
    assert stats.media_opens == 1
    assert stats.media_failures_by_type == {"AccountRejectedError": 1}
    assert stats.media_failures_by_channel == {"0": {"AccountRejectedError": 1}}


async def test_a_wake_failure_receipt_fails_the_live_open_at_once(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """-204 on a HomeBase live open raises CameraWakeError, not the 20 s not-applied."""
    station.live_open_receipt_code = -204
    station.live_open_receipt_delay = 0.2
    session = make_session(station, Provider(station))
    caplog.set_level(logging.INFO, logger="eufy_home_security.p2p.session")
    try:
        stream = await session.async_open_live(0, first_frame_timeout=5.0)
        started = time.monotonic()
        with pytest.raises(CameraWakeError) as caught:
            await anext(stream)
        elapsed = time.monotonic() - started
        assert session._media_slot.stream is None  # the slot is free again
        await session.async_get_params()  # the session itself is fine
    finally:
        await session.async_close()
    assert elapsed < 2.0
    err = caught.value
    assert (err.command, err.code, err.retry_after) == (1003, -204, None)
    assert str(err).endswith("could not wake the camera (XM_WIFI_WAKEUP_FAIL)")
    assert isinstance(err, CommunicationError)
    assert not isinstance(err, StationUnreachableError)  # the station itself answered
    assert session.stats().media_failures_by_type == {"CameraWakeError": 1}
    assert any("refused for 60s" in r.message for r in caplog.records)


async def test_a_camera_that_did_not_wake_is_not_woken_again_during_the_backoff(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Opens of that channel are refused locally, others go out; a stream clears it."""
    monkeypatch.setattr(session_module, "WAKE_BACKOFF", (0.5, 5.0))
    station.live_open_receipt_code = -204
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(CameraWakeError):
            await anext(await session.async_open_live(0))
        with pytest.raises(CameraWakeError) as refused:
            await session.async_open_live(0)
        left_first = refused.value.retry_after
        assert station.live_opens == [0]  # refused without a wake

        station.live_open_receipt_code = 0
        async with await session.async_open_live(1) as other:  # another camera: sent
            assert (await anext(other)).is_keyframe

        await asyncio.sleep(0.6)  # the first backoff passed: one more attempt goes out
        station.live_open_receipt_code = -204
        with pytest.raises(CameraWakeError):
            await anext(await session.async_open_live(0, wait=True))
        left_second = session.wake_backoff_left(0)

        session.clear_wake_backoff(0)  # the owner knows better (camera back online)
        station.live_open_receipt_code = 0
        async with await session.async_open_live(0, wait=True) as stream:
            assert (await anext(stream)).is_keyframe
        cleared = session.wake_backoff_left(0)
    finally:
        await session.async_close()
    assert left_first is not None
    assert 0 < left_first <= 0.5
    assert 0.5 < left_second <= 5.0  # the second failure waits longer
    assert cleared == 0.0
    assert station.live_opens == [0, 1, 0, 0]


async def test_a_started_stream_clears_the_wake_backoff(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "WAKE_BACKOFF", (0.3,))
    station.live_open_receipt_code = -204
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(CameraWakeError):
            await anext(await session.async_open_live(0))
        await asyncio.sleep(0.35)
        station.live_open_receipt_code = 0
        async with await session.async_open_live(0, wait=True) as stream:
            assert (await anext(stream)).is_keyframe
        assert session._wake_backoff.failures == {}
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    ("code", "kind", "text"),
    [
        (-108, CommandUnsupportedError, "NOT_HANDLED"),
        (-103, CommandUnsupportedError, "command receipt INVALID_COMMAND"),
        (-104, AccountRejectedError, "command receipt INVALID_ACCOUNT"),
        (-204, CameraWakeError, "could not wake the camera (XM_WIFI_WAKEUP_FAIL)"),
        (-205, CameraWakeError, "(XM_WIFI_TIMEOUT)"),
        (-114, CommandRejectedError, "command receipt DEV_BUSY"),
        (-999, CommandRejectedError, "command receipt"),
    ],
)
def test_a_command_receipt_error_names_its_code(
    code: int, kind: type[CommandRejectedError], text: str
) -> None:
    err = _receipt_error(1234, code)
    assert type(err) is kind
    assert (err.command, err.code) == (1234, code)
    assert str(err).endswith(text)


@pytest.mark.parametrize(
    ("code", "kind", "text"),
    [
        (-104, AccountRejectedError, "code -104: INVALID_ACCOUNT"),
        (-103, CommandUnsupportedError, "code -103: INVALID_COMMAND"),
        (-110, CommandRejectedError, "code -110: INVALID_PARAM"),
        (-1, CommandRejectedError, "code -1"),
    ],
)
def test_a_result_code_raises_its_error(
    code: int, kind: type[CommandRejectedError], text: str
) -> None:
    with pytest.raises(CommandRejectedError) as err:
        session_module._raise_for_code(1234, code)
    assert type(err.value) is kind
    assert (err.value.command, err.value.code) == (1234, code)
    assert str(err.value).endswith(text)
    session_module._raise_for_code(1234, 0)  # success raises nothing


async def test_one_media_stream_per_session(station: FakeStation) -> None:
    """A recording does not get an extra session: it waits for or refuses the busy slot."""
    session = make_session(station, Provider(station))
    try:
        async with await session.async_open_live(0):
            with pytest.raises(CommunicationError, match="already open"):
                await session.async_open_recording("/zx/clip.zxvideo", 1)
            with pytest.raises(CommunicationError, match=r"still open on this session after 0\.3s"):
                await session.async_open_recording(
                    "/zx/clip.zxvideo", 1, wait=True, first_frame_timeout=0.3
                )
    finally:
        await session.async_close()


@pytest.mark.real_param_settle
async def test_waiting_open_takes_the_slot_without_blocking_commands(
    station: FakeStation,
) -> None:
    session = make_session(station, Provider(station))
    try:
        first = await session.async_open_live(0)
        assert (await anext(first)).is_keyframe
        waiting = asyncio.create_task(
            session.async_open_recording("/zx/clip.zxvideo", 1, wait=True)
        )
        await asyncio.sleep(0.1)
        started = time.monotonic()
        await session.async_get_params(expect_channels=(0,))
        elapsed = time.monotonic() - started
        assert not waiting.done()
        await first.aclose()
        async with await waiting as second:
            assert (await anext(second)).is_keyframe
    finally:
        await session.async_close()
    assert elapsed < 1.0
    assert station.opened_while_streaming == [False, False]


async def test_lost_session_ends_the_stream_with_an_error(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_live(0)
        assert (await anext(stream)).is_keyframe
        station.send_close()
        with pytest.raises(StationUnreachableError):
            async for _ in stream:
                pass
    finally:
        await session.async_close()


async def test_slow_reader_drops_video_until_the_next_keyframe(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(media_stream_module, "MEDIA_QUEUE_FRAMES", 3)
    session = make_session(station, Provider(station))
    try:
        async with await session.async_open_live(0) as stream:
            await wait_until(lambda: station.media_frames_sent > 3 * MEDIA_GOP)
            buffered = [await anext(stream) for _ in range(3)]
            assert buffered[0].is_keyframe
            assert stream.dropped > 0
            later: list[MediaFrame] = []
            while not later or not later[-1].is_keyframe:
                frame = await anext(stream)
                if frame.kind is MediaKind.VIDEO:
                    later.append(frame)
            # A keyframe held when the queue filled (a held P-frame is dropped), then the next.
            assert all(frame.is_keyframe for frame in later)
    finally:
        await session.async_close()


async def test_stopped_recording_never_reaches_the_next_stream(station: FakeStation) -> None:
    station.recording_frames = 200  # still playing when closed: no command stops it
    session = make_session(station, Provider(station))
    try:
        recording = await session.async_open_recording("/zx/clip.zxvideo", 1)
        assert (await anext(recording)).is_keyframe
        await recording.aclose()
        assert station.streaming
        video: list[bytes] = []
        async with await session.async_open_live(0) as live:
            async for frame in live:
                if frame.kind is MediaKind.VIDEO:
                    video.append(frame.data)
                if len(video) >= 3 * MEDIA_GOP:
                    break
    finally:
        await session.async_close()
    assert station.opened_while_streaming == [False, False]  # the open waited for quiet
    assert MEDIA_RECORDING_PFRAME not in video
    assert video[0] == MEDIA_KEYFRAME


async def test_media_drain_does_not_hold_up_other_commands(station: FakeStation) -> None:
    station.recording_frames = 300  # still playing when closed: no command stops it
    station.reply_to_settings = True
    session = make_session(station, Provider(station))
    try:
        recording = await session.async_open_recording("/zx/clip.zxvideo", 1)
        assert (await anext(recording)).is_keyframe
        await recording.aclose()
        opening = asyncio.create_task(session.async_open_live(0))
        await asyncio.sleep(0.1)  # the open is draining the recording
        started = time.monotonic()
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}
        )
        elapsed = time.monotonic() - started
        assert not opening.done()
        async with await opening as live:
            assert (await anext(live)).is_keyframe
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.APPLIED
    assert elapsed < session_module.MEDIA_DRAIN_GAP
    assert station.opened_while_streaming == [False, False]


async def test_first_good_keyframe_pins_the_stream_key(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    _, rsa_key = generate_media_rsa_key()
    _, other_key = generate_media_rsa_key()
    public = rsa_key.public_key()

    def keyframe(clear: bytes = MEDIA_KEYFRAME, to: Any = public) -> bytes:
        return video_record(media_keyframe(to, os.urandom(16), clear), keyframe=True)

    stream = MediaStream(
        make_session(station, Provider(station)),
        command=1003,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=lambda: (0, b""),
        first_frame_timeout=1.0,
        idle_timeout=1.0,
    )
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p"):
        # Before the first keyframe, one not wrapped for this stream's key is another
        # stream's: wrapped to another RSA key, or decrypting to something not Annex-B.
        stream._feed(FrameType.VIDEO_FRAME, keyframe(to=other_key.public_key()))
        stream._feed(FrameType.VIDEO_FRAME, keyframe(bytes(range(256)) * 2))
        stream._feed(FrameType.VIDEO_FRAME, keyframe())  # decodes: pins its wrapped key
        stream._feed(FrameType.VIDEO_FRAME, keyframe())  # wrapped differently: another stream's
        stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._end()  # sends the held P-frame out
    frames = [await anext(stream), await anext(stream)]
    assert [(f.kind, f.data, f.is_keyframe) for f in frames] == [
        (MediaKind.VIDEO, MEDIA_KEYFRAME, True),
        # the foreign keyframe did not re-arm the wait
        (MediaKind.VIDEO, MEDIA_PFRAME, False),
    ]
    assert not stream._frames
    assert stream.dropped == 0
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("not wrapped for this stream's key" in r.getMessage() for r in caplog.records)


async def test_a_stream_whose_keyframes_never_decode_warns_at_the_first_frame_timeout(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    _, rsa_key = generate_media_rsa_key()
    _, other_key = generate_media_rsa_key()
    stream = MediaStream(
        make_session(station, Provider(station)),
        command=1003,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=lambda: (0, b""),
        first_frame_timeout=0.2,
        idle_timeout=1.0,
    )
    foreign = media_keyframe(other_key.public_key(), os.urandom(16))
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p"):
        for _ in range(3):
            stream._feed(FrameType.VIDEO_FRAME, video_record(foreign, keyframe=True))
        assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
        with pytest.raises(ProtocolError, match="no keyframe decoded"):
            await anext(stream)
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "3 keyframe(s) not wrapped for this stream's key" in warnings[0]


async def test_a_corrupt_keyframe_with_the_pinned_key_still_warns(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    _, rsa_key = generate_media_rsa_key()
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    corrupt = body[:129] + bytes(16) + body[145:]  # same wrapped key, garbled first block
    session = make_session(station, Provider(station))
    stream = MediaStream(
        session,
        command=1003,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=lambda: (0, b""),
        first_frame_timeout=1.0,
        idle_timeout=1.0,
    )
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True, timestamp_ms=1000))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p"):
        stream._feed(FrameType.VIDEO_FRAME, video_record(corrupt, keyframe=True, timestamp_ms=1960))
        stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    assert [(await anext(stream)).data for _ in range(2)] == [MEDIA_KEYFRAME, MEDIA_PFRAME]
    assert not stream._frames  # video waits for the next keyframe
    assert (stream.dropped, stream.skipped) == (0, 1)
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings == ["undecodable media frame 0x0514: keyframe did not decrypt to Annex-B"]
    stats = session.stats()
    assert (stats.media_frames_dropped_for_reader, stats.media_frames_skipped_for_keyframe) == (
        0,
        1,
    )
    assert [(s.outcome, s.variant, s.key_flag, s.codec) for s in stats.media_first_records] == [
        ("keyframe", "none", 1, "hevc"),
        ("frame", "none", 0, "hevc"),
        ("not_annex_b", "none", 1, "hevc"),
        ("waiting_keyframe", "none", 0, "hevc"),
    ]
    rejected = stats.media_rejected_keyframe
    assert rejected is not None
    assert rejected.since_keyframe_ms == 960
    assert stats.media_first_records[0].head == MEDIA_KEYFRAME[:5].hex()
    assert stats.media_keyframes_rejected == 1
    assert rejected.gap_ms is not None
    assert rejected.gap_ms >= 0
    assert rejected == replace(
        stats.media_first_records[2],
        since_keyframe_ms=960,
        channel=0,
        gap_ms=rejected.gap_ms,
        previous_outcome="frame",
    )
    assert rejected.probe == "none"  # no layout yields a start code
    assert rejected.record_len == len(corrupt) + 22


async def test_a_keyframe_sent_in_parts_is_joined_into_one_picture(
    station: FakeStation,
) -> None:
    """A keyframe whose rest follows in keyframe-flagged records without a start code is
    delivered whole, as the app's player joins it (a HomeBase 2 camera)."""
    station.keyframe_parts = 2
    session = make_session(station, Provider(station))
    try:
        frames: list[MediaFrame] = []
        async with await session.async_open_live(0) as stream:
            async for frame in stream:
                frames.append(frame)
                if len(_video(frames)) > MEDIA_GOP:
                    break
        stats = session.stats()
    finally:
        await session.async_close()
    video = _video(frames)
    assert [f.data for f in video if f.is_keyframe] == [MEDIA_KEYFRAME] * 2
    assert [f.data for f in video[1:MEDIA_GOP]] == [MEDIA_PFRAME] * (MEDIA_GOP - 1)
    assert stats.media_keyframes_rejected == 0
    assert stats.media_keyframe_continuations >= 2
    outcomes = [s.outcome for s in stats.media_first_records]
    assert outcomes[outcomes.index("keyframe") + 1] == "continuation"


async def test_the_held_frame_is_delivered_when_the_stream_goes_quiet(
    station: FakeStation,
) -> None:
    """At the idle timeout the held last frame and the audio behind it are delivered
    and the stream then ends; it reads as closed from that frame on, so a reader can
    tell a frame the end released."""
    _, stream, rsa_key = _rsa_stream(station, idle_timeout=0.3)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    assert (await anext(stream)).data == MEDIA_KEYFRAME
    assert not stream.closed
    last = await anext(stream)
    assert (last.data, stream.closed, stream.ended) == (MEDIA_PFRAME, True, True)
    assert (await anext(stream)).kind is MediaKind.AUDIO
    with pytest.raises(StopAsyncIteration):
        await anext(stream)


async def test_a_consumer_close_after_the_end_discards_what_is_left(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """Frames the idle end left queued are not read after the client closes the stream,
    and the end-of-stream line is logged once, at the end."""
    _, stream, rsa_key = _rsa_stream(station, idle_timeout=0.2)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    for _ in range(2):
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session.media_stream"):
        assert [(await anext(stream)).data for _ in range(2)] == [MEDIA_KEYFRAME, MEDIA_PFRAME]
        await stream.aclose()
        with pytest.raises(StopAsyncIteration):
            await anext(stream)
    summaries = [r for r in caplog.records if "closed after" in r.getMessage()]
    assert len(summaries) == 1
    assert "0 frame(s) dropped for a slow reader, 0 skipped" in summaries[0].getMessage()


_PLAIN_AUDIO = bytes([2, 0, 0, 0, 10, 0])
"""The subheader of clear audio whose header names its stream type."""
_SILENT = "not delivered, the view stays silent while the camera sends it"


def _audio_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    """The stream's lines about its audio, a closing line from its audio part on."""
    return [m[m.index("audio") :] for m in caplog.messages if "audio" in m]


def _start_live(stream: MediaStream, rsa_key: Any) -> None:
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))


async def test_a_live_view_logs_its_audio_kind_once_and_at_a_change(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    session, stream, rsa_key = _rsa_stream(station)
    _start_live(stream, rsa_key)
    floodlight = bytes([1, 0, 0, 0, 10, 3])
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session.media_stream"):
        for subheader, stream_type, body in (
            (_PLAIN_AUDIO, 0, MEDIA_AUDIO),
            (_PLAIN_AUDIO, 7, b"\x8c\x01"),
            (floodlight, 0, b"\xd5\xd5"),
            (_PLAIN_AUDIO, 0, b"\x12\x34"),
        ):
            for _ in range(3):
                record = audio_record(body, stream_type=stream_type)
                stream._feed(FrameType.AUDIO_FRAME, record, 0, subheader)
        await stream.aclose()
    assert _audio_lines(caplog) == [
        "audio is AAC-LC: delivered",
        f"audio is AAC-ELD: {_SILENT}",
        f"audio is other (g711, stream type 0): {_SILENT}",
        "audio is other (aac, stream type 0): delivered as it came, a player may not play it",
        "audio: 3 AAC-LC, 3 AAC-ELD (not delivered), 3 other (not delivered), 3 other",
    ]
    assert caplog.messages[0].startswith(f"{session._log_name}: media (cmd 1003 ch0) audio is ")
    assert station.serial not in caplog.text


async def test_the_closing_line_counts_the_audio_of_a_live_view(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """None, records dropped before the first picture, a view the client closes, and one that
    fails; another camera's audio is not the view's."""
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session.media_stream"):
        _, silent, rsa_key = _rsa_stream(station)
        _start_live(silent, rsa_key)
        silent._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO), 1, _PLAIN_AUDIO)
        assert silent.other_camera_frames == 1
        await silent.aclose()
        _, early, rsa_key = _rsa_stream(station)
        early._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO), 0, _PLAIN_AUDIO)
        _start_live(early, rsa_key)
        early._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO), 0, _PLAIN_AUDIO)
        early._end()
        _, failed, _ = _rsa_stream(station)
        failed._fail(ProtocolError("lost"))
    assert _audio_lines(caplog) == [
        "audio: none",
        "audio is AAC-LC: delivered",
        "audio: 1 AAC-LC, 1 dropped",
        "audio: none",
    ]
    assert caplog.messages[-1] == "media (cmd 1003 ch0) failed: lost; audio: none"


async def test_a_recording_logs_nothing_about_its_audio(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    _, rsa_key = generate_media_rsa_key()
    stream = MediaStream(
        make_session(station, Provider(station)),
        command=1025,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=None,
        first_frame_timeout=1.0,
        idle_timeout=1.0,
    )
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session.media_stream"):
        _start_live(stream, rsa_key)
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO), 0, _PLAIN_AUDIO)
        await stream.aclose()
    assert stream.live_audio is LiveAudio.AAC_LC
    assert _audio_lines(caplog) == []
    assert caplog.messages[-1].endswith("0 quiet gap(s)")


async def test_a_failed_or_closed_stream_has_not_ended(station: FakeStation) -> None:
    """``ended`` names only an end the stream reached by itself."""
    _, failed, _ = _rsa_stream(station)
    failed._fail(ProtocolError("lost"))
    _, closed, _ = _rsa_stream(station)
    await closed.aclose()
    _, ended, _ = _rsa_stream(station)
    ended._end()
    assert [(s.closed, s.ended) for s in (failed, closed, ended)] == [
        (True, False),
        (True, False),
        (True, True),
    ]


async def test_a_live_stream_ended_by_its_idle_wait_stops_and_frees_the_slot(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The idle end with a held frame sends the stop and frees the media slot: the next
    open goes through at once."""
    monkeypatch.setattr(session_mod, "MEDIA_PING_INTERVAL", 9999)
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_IDLE_TIMEOUT", 0.1)
    station.live_ends_unpinged_after = 0.05
    session = make_session(station, Provider(station))
    try:
        stream = await session.async_open_live(0)
        frames = [frame async for frame in stream]
        assert stream.ended
        assert _video(frames)
        await wait_until(lambda: station.received[-1]["cmd"] == 1004)
        async with asyncio.timeout(2):
            again = await session.async_open_live(0)
            assert (await anext(again)).is_keyframe
        await again.aclose()
    finally:
        await session.async_close()


def _keyframe_in_two_parts(rsa_key: Any) -> tuple[bytes, bytes]:
    first, rest = media_keyframe_parts(rsa_key.public_key(), bytes(range(16)), 2)
    return (
        video_record(first, keyframe=True, timestamp_ms=1000),
        video_record(rest, keyframe=True, timestamp_ms=1000),
    )


async def test_a_keyframe_part_after_a_pause_is_still_joined(station: FakeStation) -> None:
    """The held keyframe waits for the next video record however long it takes, as the
    app's player does: a late part is joined, not rejected."""
    session, stream, rsa_key = _rsa_stream(station)
    first, rest = _keyframe_in_two_parts(rsa_key)
    stream._feed(FrameType.VIDEO_FRAME, first)
    reading = asyncio.ensure_future(anext(stream))
    await asyncio.sleep(0.3)
    assert not reading.done()
    stream._feed(FrameType.VIDEO_FRAME, rest)
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._end()
    frame = await reading
    assert (frame.data, frame.is_keyframe) == (MEDIA_KEYFRAME, True)
    assert (await anext(stream)).data == MEDIA_PFRAME
    assert session.stats().media_keyframes_rejected == 0


async def test_audio_between_keyframe_parts_goes_out_after_the_joined_keyframe(
    station: FakeStation,
) -> None:
    session, stream, rsa_key = _rsa_stream(station)
    first, rest = _keyframe_in_two_parts(rsa_key)
    stream._feed(FrameType.VIDEO_FRAME, first)
    stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO, timestamp_ms=1000))
    stream._feed(FrameType.VIDEO_FRAME, rest)
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._end()
    frames = [await anext(stream) for _ in range(3)]
    assert [(f.kind, f.data if f.kind is MediaKind.VIDEO else b"") for f in frames] == [
        (MediaKind.VIDEO, MEDIA_KEYFRAME),
        (MediaKind.AUDIO, b""),
        (MediaKind.VIDEO, MEDIA_PFRAME),
    ]
    assert session.stats().media_keyframes_rejected == 0


async def test_another_cameras_record_between_keyframe_parts_does_not_split_them(
    station: FakeStation,
) -> None:
    """On a HomeBase a record tagged for another camera is dropped before the join."""
    session, stream, rsa_key = _rsa_stream(station)
    assert session.tags_live_camera
    first, rest = _keyframe_in_two_parts(rsa_key)
    stream._feed(FrameType.VIDEO_FRAME, first, camera=0)
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False), camera=3)
    stream._feed(FrameType.VIDEO_FRAME, rest, camera=0)
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False), camera=0)
    frame = await anext(stream)
    assert (frame.data, frame.is_keyframe) == (MEDIA_KEYFRAME, True)
    assert session.stats().media_keyframes_rejected == 0


async def test_video_dropped_after_a_reader_overflow_counts_as_reader_lag(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The P-frames dropped until the next keyframe after an overflow, the held one
    included, are the reader's lag (``dropped``), not frames skipped after one that did
    not decode."""
    monkeypatch.setattr(media_stream_module, "MEDIA_QUEUE_FRAMES", 2)
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    for _ in range(3):  # the third overflows the queue and drops the held second
        stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    assert [(await anext(stream)).is_keyframe for _ in range(2)] == [True, False]
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stats = session.stats()
    assert (stream.dropped, stream.skipped) == (3, 0)
    assert (stats.media_frames_dropped_for_reader, stats.media_frames_skipped_for_keyframe) == (
        3,
        0,
    )


#: An H.264 keyframe (SPS, PPS, IDR) and P-frame, as a HomeBase 2 camera sends them.
H264_KEYFRAME = (
    b"\x00\x00\x00\x01\x67\x4d\x00\x1f"
    + b"\x00\x00\x00\x01\x68\xee\x3c\x80"
    + b"\x00\x00\x00\x01\x65"
    + bytes((i * 5 + 1) & 0xFF for i in range(300))
)
H264_PFRAME = b"\x00\x00\x00\x01\x41\x9a" + bytes(range(1, 60))


def _rsa_stream(
    station: FakeStation, *, idle_timeout: float = 1.0
) -> tuple[StationSession, MediaStream, Any]:
    _, rsa_key = generate_media_rsa_key()
    session = make_session(station, Provider(station))
    stream = MediaStream(
        session,
        command=1003,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=lambda: (0, b""),
        first_frame_timeout=1.0,
        idle_timeout=idle_timeout,
    )
    return session, stream, rsa_key


async def test_a_stream_takes_its_codec_from_the_keyframe_picture(station: FakeStation) -> None:
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)), clear=H264_KEYFRAME)
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))  # header: HEVC
    stream._feed(FrameType.VIDEO_FRAME, video_record(H264_PFRAME, keyframe=False))
    stream._end()
    key, pframe = await anext(stream), await anext(stream)
    assert (key.codec, pframe.codec) == (VideoCodec.H264, VideoCodec.H264)
    assert key.data == H264_KEYFRAME
    stats = session.stats()
    assert stats.media_codec_overrides == {"hevc->h264": 1}
    assert [s.codec for s in stats.media_first_records] == ["hevc", "hevc"]  # the headers
    assert stats.media_codecs_by_channel == {"0": "h264"}
    assert (session.video_codec(0), session.video_codec(1)) == (VideoCodec.H264, None)


async def test_a_keyframe_whose_picture_matches_its_header_keeps_the_header_codec(
    station: FakeStation,
) -> None:
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    assert (await anext(stream)).codec is VideoCodec.HEVC
    assert session.stats().media_codec_overrides == {}


async def test_a_keyframe_of_another_codec_is_counted_and_logged(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    h264 = media_keyframe(rsa_key.public_key(), bytes(range(16)), clear=H264_KEYFRAME)
    wrapped = len(body) - 1 - len(MEDIA_KEYFRAME)  # the RSA-wrapped stream key comes first
    switched = body[:wrapped] + h264[wrapped:]  # the same stream key, another picture
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session.media_stream"):
        stream._feed(
            FrameType.VIDEO_FRAME,
            video_record(switched, keyframe=True, codec=VIDEO_CODEC_H264, width=640, height=920),
        )
        stream._feed(
            FrameType.VIDEO_FRAME,
            video_record(H264_PFRAME, keyframe=False, codec=VIDEO_CODEC_H264),
        )
        await anext(stream)
    assert (await anext(stream)).codec is VideoCodec.H264
    assert session.stats().media_codec_changes == {"hevc->h264": 1}
    assert "ch0): the video codec changed hevc -> h264 at 640x920" in caplog.text


def _in_two_records(body: bytes) -> tuple[bytes, bytes]:
    """A clear P-frame in two records, the second without a start code."""
    head, tail = frame_parts(body, 2)
    return video_record(head, keyframe=False), video_record(tail, keyframe=False)


async def test_a_pframe_sent_in_parts_is_joined_into_one_picture(station: FakeStation) -> None:
    """A record without a start code after a P-frame is its rest and is delivered joined
    to it, as the app's player does (a HomeBase 2 camera splits a large P-frame); audio
    between the parts goes out after the joined frame."""
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    head, tail = _in_two_records(MEDIA_PFRAME)
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, head)
    stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    stream._feed(FrameType.VIDEO_FRAME, tail)
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._end()  # the station's end frame sends the last held frame out
    frames = [frame async for frame in stream]
    assert [(f.kind, f.data, f.is_keyframe) for f in frames] == [
        (MediaKind.VIDEO, MEDIA_KEYFRAME, True),
        (MediaKind.VIDEO, MEDIA_PFRAME, False),
        (MediaKind.AUDIO, MEDIA_AUDIO, False),
        (MediaKind.VIDEO, MEDIA_PFRAME, False),
    ]
    stats = session.stats()
    assert (stats.media_pframes_without_start_code, stats.media_keyframe_continuations) == (1, 0)
    assert [s.outcome for s in stats.media_first_records] == [
        "keyframe",
        "frame",
        "continuation",
        "frame",
    ]


async def test_a_part_with_no_frame_to_join_is_dropped_and_video_waits_for_a_keyframe(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A record without a start code whose frame already went out (audio filled the hold)
    is dropped, and the P-frames after it until the next keyframe: no delivered frame
    lacks a start code."""
    monkeypatch.setattr(media_stream_module, "MEDIA_QUEUE_FRAMES", 2)
    session, stream, rsa_key = _rsa_stream(station)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    head, tail = _in_two_records(MEDIA_PFRAME)
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._feed(FrameType.VIDEO_FRAME, head)
    for _ in range(3):  # the third finds the held audio full and sends the frame out
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    early = [await anext(stream) for _ in range(5)]
    assert [f.kind for f in early] == [MediaKind.VIDEO] * 2 + [MediaKind.AUDIO] * 3
    stream._feed(FrameType.VIDEO_FRAME, tail)
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._end()
    assert [(f.data, f.is_keyframe) async for f in stream] == [(MEDIA_KEYFRAME, True)]
    stats = session.stats()
    assert (stream.dropped, stream.skipped) == (0, 2)
    assert stats.media_pframes_without_start_code == 1
    assert [s.outcome for s in stats.media_first_records][-3:] == [
        "part_dropped",
        "waiting_keyframe",
        "keyframe",
    ]


def _clear_part(size: int) -> bytes:
    """A record without a start code."""
    return video_record(b"\x55" * size, keyframe=False)


@pytest.mark.parametrize("held", ["keyframe", "pframe"])
async def test_a_picture_whose_parts_pass_the_bound_is_dropped_and_video_waits_for_a_keyframe(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    monkeypatch.setattr(media_stream_module, "MEDIA_PICTURE_BYTES", 4000)
    session, stream, rsa_key = _rsa_stream(station)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    pframe = video_record(MEDIA_PFRAME, keyframe=False)
    begun = MEDIA_KEYFRAME if held == "keyframe" else MEDIA_PFRAME
    stream._feed(FrameType.VIDEO_FRAME, key)
    if held == "pframe":
        stream._feed(FrameType.VIDEO_FRAME, pframe)
    for _ in range(2):
        stream._feed(FrameType.VIDEO_FRAME, _clear_part((4000 - len(begun)) // 2))
    stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    assert stream._held is not None
    stream._feed(FrameType.VIDEO_FRAME, _clear_part(2))  # one byte or two too many
    assert not stream._held_parts
    for _ in range(2):
        stream._feed(FrameType.VIDEO_FRAME, _clear_part(3000))
    stream._feed(FrameType.VIDEO_FRAME, pframe)
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._end()
    early = [] if held == "keyframe" else [MEDIA_KEYFRAME]
    assert [f.data async for f in stream] == [*early, MEDIA_AUDIO, MEDIA_KEYFRAME]
    assert (stream.dropped, stream.skipped) == (0, 4)  # the picture, two parts, the P-frame
    outcomes = [s.outcome for s in session.stats().media_first_records]
    assert outcomes[-5:] == ["part_dropped", *["waiting_keyframe"] * 3, "keyframe"]


async def test_pictures_too_large_are_logged_once(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(media_stream_module, "MEDIA_PICTURE_BYTES", 4000)
    _, stream, rsa_key = _rsa_stream(station)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    for _ in range(2):
        stream._feed(FrameType.VIDEO_FRAME, key)
        stream._feed(FrameType.VIDEO_FRAME, _clear_part(4000))
        assert stream._held is None
    assert sum("a picture of more than 4000 bytes" in r.getMessage() for r in caplog.records) == 1


@pytest.mark.parametrize(
    ("bound", "size", "parts"),
    [
        (4000, 4000, 3),  # just the bound
        (None, 600_000, 40),  # larger than any keyframe measured, at the real bound
    ],
)
async def test_a_picture_in_parts_within_the_bound_is_delivered_whole(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, bound: int | None, size: int, parts: int
) -> None:
    if bound is not None:
        monkeypatch.setattr(media_stream_module, "MEDIA_PICTURE_BYTES", bound)
    _, stream, rsa_key = _rsa_stream(station)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    rest = b"\x55" * (size - len(MEDIA_KEYFRAME))
    step = -(-len(rest) // parts)
    stream._feed(FrameType.VIDEO_FRAME, key)
    for at in range(0, len(rest), step):
        record = video_record(rest[at : at + step], keyframe=False)
        stream._feed(FrameType.VIDEO_FRAME, record)
    stream._end()
    (frame,) = [f async for f in stream]
    assert type(frame.data) is bytes
    assert frame.data == MEDIA_KEYFRAME + rest
    assert stream.skipped == 0


async def test_closing_a_stream_lets_go_of_the_held_parts(station: FakeStation) -> None:
    _, stream, rsa_key = _rsa_stream(station)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._feed(FrameType.VIDEO_FRAME, _clear_part(100))
    assert stream._held_parts
    await stream.aclose()
    assert stream._held_parts == []


async def test_a_part_after_lost_video_is_not_joined(station: FakeStation) -> None:
    """After a video record that did not decode, a part may be that record's rest: it is
    not joined, and the held frame goes out as it was."""
    session, stream, rsa_key = _rsa_stream(station)
    first, rest = _keyframe_in_two_parts(rsa_key)
    stream._feed(FrameType.VIDEO_FRAME, first)
    stream._feed(FrameType.VIDEO_FRAME, rest)
    stream._feed(FrameType.VIDEO_FRAME, first[:-200])  # truncated: does not decode
    stream._feed(FrameType.VIDEO_FRAME, rest)
    stream._end()
    assert [f.data async for f in stream] == [MEDIA_KEYFRAME]
    stats = session.stats()
    assert (stats.media_keyframe_continuations, stats.media_keyframes_rejected) == (1, 1)


SC = b"\x00\x00\x00\x01"
TWO_SLICES = SC + b"\x02\x01" + b"A" * 50 + SC + b"\x02\x01" + b"B" * 50


@pytest.mark.parametrize(
    ("frame", "cut", "joined", "empty"),
    [
        # Split just after the inner start code: the head ends in it, the tail continues it.
        (TWO_SLICES, TWO_SLICES.index(SC, 4) + 4, TWO_SLICES, 0),
        # The tail carries an empty NAL unit: removed from the joined frame.
        (
            SC + b"\x02\x01" + b"A" * 50 + SC + SC + b"\x02\x01" + b"B" * 50,
            40,
            TWO_SLICES,
            1,
        ),
    ],
)
async def test_empty_nal_units_are_removed_from_the_joined_frame(
    station: FakeStation, frame: bytes, cut: int, joined: bytes, empty: int
) -> None:
    """Empty NAL units are removed once, from the joined frame: a start code that ends a
    part is not one."""
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, video_record(frame[:cut], keyframe=False))
    stream._feed(FrameType.VIDEO_FRAME, video_record(frame[cut:], keyframe=False))
    stream._end()
    assert [f.data async for f in stream] == [MEDIA_KEYFRAME, joined]
    stats = session.stats()
    assert (stats.media_empty_nals, stats.media_pframes_without_start_code) == (empty, 1)


async def test_a_held_pframe_whose_rest_is_lost_is_dropped(station: FakeStation) -> None:
    """A record that does not decode after a held P-frame may be its rest: the P-frame
    is dropped with the video up to the next keyframe, never delivered truncated."""
    _, stream, rsa_key = _rsa_stream(station)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    head, tail = _in_two_records(MEDIA_PFRAME)
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._feed(FrameType.VIDEO_FRAME, head)
    stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    stream._feed(FrameType.VIDEO_FRAME, tail[:-10])  # truncated: does not decode
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._end()
    frames = [(f.kind, f.data) async for f in stream]
    assert frames == [
        (MediaKind.VIDEO, MEDIA_KEYFRAME),
        (MediaKind.AUDIO, MEDIA_AUDIO),
        (MediaKind.VIDEO, MEDIA_KEYFRAME),
    ]
    assert (stream.dropped, stream.skipped) == (0, 2)


@pytest.mark.parametrize("loss", ["queue_full", "undecodable"])
async def test_lost_audio_keeps_the_held_pframe(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, loss: str
) -> None:
    """Only lost video can take a held P-frame's rest: an audio record lost to a full
    queue or that does not decode leaves the P-frame held and delivered."""
    monkeypatch.setattr(media_stream_module, "MEDIA_QUEUE_FRAMES", 2)
    _, stream, rsa_key = _rsa_stream(station)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    if loss == "queue_full":
        # The second P-frame fills the queue (key, first P-frame) and is held.
        stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    else:
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO)[:10])  # truncated
    lost_audio = int(loss == "queue_full")
    stream._end()
    video = [f.data async for f in stream if f.kind is MediaKind.VIDEO]
    assert video == [MEDIA_KEYFRAME] + [MEDIA_PFRAME] * (1 + lost_audio)
    assert (stream.dropped, stream.skipped) == (lost_audio, 0)


async def test_a_waiting_reader_gets_the_audio_behind_a_dropped_pframe(
    station: FakeStation,
) -> None:
    """Dropping a held P-frame queues the audio held behind it and wakes the reader."""
    _, stream, rsa_key = _rsa_stream(station, idle_timeout=5.0)
    key = video_record(media_keyframe(rsa_key.public_key(), bytes(range(16))), keyframe=True)
    head, tail = _in_two_records(MEDIA_PFRAME)
    stream._feed(FrameType.VIDEO_FRAME, key)
    stream._feed(FrameType.VIDEO_FRAME, head)
    assert (await anext(stream)).data == MEDIA_KEYFRAME
    stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    reading = asyncio.ensure_future(anext(stream))
    await asyncio.sleep(0.05)
    assert not reading.done()
    stream._feed(FrameType.VIDEO_FRAME, tail[:-10])  # truncated: does not decode
    frame = await asyncio.wait_for(reading, 1.0)
    assert frame.kind is MediaKind.AUDIO
    await stream.aclose()


async def test_another_streams_ecc_record_drops_the_held_pframe(station: FakeStation) -> None:
    """An ECC record wrapped for another key re-arms the wait for a keyframe, so the
    held P-frame's rest can no longer join it: the P-frame is dropped, not delivered
    truncated."""
    public_hex, ecc_key = generate_media_ecc_key()
    mine = EccMediaKey.for_offer(public_hex)
    other = EccMediaKey.for_offer(generate_media_ecc_key()[0])
    stream = MediaStream(
        make_session(station, Provider(station)),
        command=1003,
        channel=0,
        decoder=MediaDecoder(ecc_private_key=ecc_key),
        stop_body=lambda: (0, b""),
        first_frame_timeout=1.0,
        idle_timeout=1.0,
    )
    ecc = bytes([8, 0, 0, 1, 10, 0])  # media version 8: ECC

    def record(body: bytes, wrap: EccMediaKey = mine, *, keyframe: bool = False) -> bytes:
        return ecc_video_record(video_record(body, keyframe=keyframe), wrap)

    head, tail = frame_parts(MEDIA_PFRAME, 2)
    records = [
        record(MEDIA_KEYFRAME, keyframe=True),
        record(head),
        record(MEDIA_PFRAME, other),
        record(tail),
        record(MEDIA_PFRAME),
        record(MEDIA_KEYFRAME, keyframe=True),
    ]
    for payload in records:
        stream._feed(FrameType.VIDEO_FRAME, payload, None, ecc)
    stream._end()
    assert [f.data async for f in stream] == [MEDIA_KEYFRAME] * 2
    assert stream.skipped == 3  # the held head, its tail, the P-frame after it


async def test_a_split_pframe_muxes_into_access_units_a_consumer_can_read(
    station: FakeStation,
) -> None:
    """Every video PES of the muxed stream carries a NAL unit after a start code, for a
    consumer that reads only those (an H.264 camera behind a HomeBase 2: parts under an
    HEVC header)."""
    _, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)), clear=H264_KEYFRAME)
    head, tail = _in_two_records(H264_PFRAME)
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True, timestamp_ms=1000))
    stream._feed(FrameType.VIDEO_FRAME, head)
    stream._feed(FrameType.VIDEO_FRAME, tail)
    stream._feed(FrameType.VIDEO_FRAME, video_record(H264_PFRAME, keyframe=False))
    stream._end()
    encoder = StreamEncoder(settle=0)
    ts = b"".join([encoder.feed(frame).data async for frame in stream])
    units = video_pes_payloads(ts)
    assert len(units) == 3
    assert all(readable_nal_units(unit, VideoCodec.H264) for unit in units)
    sent = (H264_KEYFRAME, H264_PFRAME, H264_PFRAME)
    assert all(unit.endswith(frame) for unit, frame in zip(units, sent, strict=True))


async def test_a_station_that_splits_every_frame_streams_whole_pictures(
    station: FakeStation,
) -> None:
    """Keyframes and P-frames sent in several records come out whole, each starting with
    a start code (a HomeBase 2 camera)."""
    station.keyframe_parts = 2
    station.pframe_parts = 3
    session = make_session(station, Provider(station))
    try:
        frames: list[MediaFrame] = []
        async with await session.async_open_live(0) as stream:
            async for frame in stream:
                frames.append(frame)
                if len(_video(frames)) > 2 * MEDIA_GOP:
                    break
        stats = session.stats()
    finally:
        await session.async_close()
    video = _video(frames)
    assert [f.data for f in video] == ([MEDIA_KEYFRAME] + [MEDIA_PFRAME] * (MEDIA_GOP - 1)) * 2 + [
        MEDIA_KEYFRAME
    ]
    assert stats.media_pframes_without_start_code >= 2 * 2 * (MEDIA_GOP - 1)  # two parts each
    assert stats.media_frames_skipped_for_keyframe == 0


async def test_a_keyframe_whose_picture_is_silent_takes_a_changed_header_codec(
    station: FakeStation,
) -> None:
    """Its NAL units name no codec: a header that changed codec marks the next codec."""
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    silent = b"\x00\x00\x00\x01\x09\xf0" + bytes((i * 5 + 1) & 0xFF for i in range(300))
    other = media_keyframe(rsa_key.public_key(), bytes(range(16)), clear=silent)
    wrapped = len(body) - 1 - len(MEDIA_KEYFRAME)  # the RSA-wrapped stream key comes first
    switched = body[:wrapped] + other[wrapped:]
    stream._feed(
        FrameType.VIDEO_FRAME, video_record(switched, keyframe=True, codec=VIDEO_CODEC_H264)
    )
    stream._feed(
        FrameType.VIDEO_FRAME, video_record(H264_PFRAME, keyframe=False, codec=VIDEO_CODEC_H264)
    )
    stream._end()
    codecs = [(await anext(stream)).codec for _ in range(3)]
    assert codecs == [VideoCodec.HEVC, VideoCodec.H264, VideoCodec.H264]
    assert session.stats().media_codec_changes == {"hevc->h264": 1}


async def test_a_pframe_whose_header_codec_changed_carries_the_header_codec(
    station: FakeStation,
) -> None:
    """Its picture cannot tell: the header's change marks it as the next codec's."""
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._feed(
        FrameType.VIDEO_FRAME,
        video_record(H264_PFRAME, keyframe=False, codec=VIDEO_CODEC_H264),
    )
    stream._end()
    codecs = [(await anext(stream)).codec for _ in range(3)]
    assert codecs == [VideoCodec.HEVC, VideoCodec.HEVC, VideoCodec.H264]
    assert session.stats().media_codec_changes == {}


async def test_a_pframe_with_an_unknown_header_codec_keeps_the_stream_codec(
    station: FakeStation,
) -> None:
    _, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False, codec=7))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    assert [(await anext(stream)).codec for _ in range(2)] == [VideoCodec.HEVC, VideoCodec.HEVC]


async def test_empty_nal_units_never_reach_the_reader(station: FakeStation) -> None:
    session, stream, rsa_key = _rsa_stream(station)
    body = media_keyframe(rsa_key.public_key(), bytes(range(16)), clear=H264_KEYFRAME)
    stream._feed(FrameType.VIDEO_FRAME, video_record(body, keyframe=True))
    with_empty = H264_PFRAME + b"\x00\x00\x00\x01"  # a trailing start code: an empty unit
    stream._feed(FrameType.VIDEO_FRAME, video_record(with_empty, keyframe=False))
    only_empty = b"\x00\x00\x00\x01\x00\x00\x00\x01"
    stream._feed(FrameType.VIDEO_FRAME, video_record(only_empty, keyframe=False))
    stream._feed(FrameType.VIDEO_FRAME, video_record(H264_PFRAME, keyframe=False))
    frames = [await anext(stream), await anext(stream)]
    assert [f.data for f in frames] == [H264_KEYFRAME, H264_PFRAME]
    assert not stream._frames, "after a frame with no NAL unit, video waits for a keyframe"
    stats = session.stats()
    assert (stats.media_empty_nals, stats.media_frames_without_nal) == (3, 1)
    assert [s.outcome for s in stats.media_first_records] == [
        "keyframe",
        "frame",
        "no_nal",
        "waiting_keyframe",
    ]


@pytest.mark.real_param_settle
async def test_trigger_frame_plays_on_a_short_lived_session_and_closes_it(
    station: FakeStation,
) -> None:
    station.recording_frames = 200  # still playing when the frames are in
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        pinned = probe.getsockname()[1]
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        local_port=pinned,  # held by this session: the short-lived one binds its own
    )
    try:
        await session.async_get_params()
        frame = await session.async_trigger_frame("/zx/clip.zxvideo", 1, trailing_frames=2)
        assert station.conn_inits == 2
        await wait_until(lambda: not station.streaming)  # its CLOSE stopped the playback
        assert (station.client_closes, station.sessions) == (1, 1)
        started = time.monotonic()
        await session.async_get_params(expect_channels=(0,))  # never flooded
        elapsed = time.monotonic() - started
        with pytest.raises(ValueError, match="trailing_frames"):
            await session.async_trigger_frame("/zx/clip.zxvideo", 1, trailing_frames=-1)
        stats = session.stats()
    finally:
        await session.async_close()
    assert frame == MEDIA_KEYFRAME + MEDIA_RECORDING_PFRAME * 2
    assert elapsed < session_module.MEDIA_DRAIN_GAP
    assert (stats.connects, stats.media_opens, stats.trigger_frame_sessions) == (1, 0, 1)
    assert next(o for o in station.received if o["cmd"] == 1025)["mChannel"] == 1


async def test_trigger_frame_selects_nth_keyframe_or_last_of_short_clip(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Select the actual numbered GOP, keep its P-frames, and stop early."""
    send = station.send_video

    def tagged(body: bytes, *, keyframe: bool, counter: int = 0, **kw: Any) -> None:
        send(
            body + bytes([counter]) if keyframe else body,
            keyframe=keyframe,
            counter=counter,
            **kw,
        )

    monkeypatch.setattr(station, "send_video", tagged)
    station.recording_frames = MEDIA_GOP * 20
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params()
        with pytest.raises(ValueError, match="keyframe_number"):
            await session.async_trigger_frame("/zx/clip.zxvideo", 1, keyframe_number=0)

        first = await session.async_trigger_frame("/zx/clip.zxvideo", 1)
        assert first == MEDIA_KEYFRAME + bytes([1])
        assert station.media_frames_sent <= MEDIA_GOP  # stopped before the next keyframe
        selected = await session.async_trigger_frame(
            "/zx/clip.zxvideo", 1, keyframe_number=2, trailing_frames=MEDIA_GOP * 2
        )
        assert selected == (
            MEDIA_KEYFRAME + bytes([MEDIA_GOP + 1]) + MEDIA_RECORDING_PFRAME * (MEDIA_GOP - 1)
        )
        assert station.media_frames_sent < station.recording_frames

        station.recording_frames = MEDIA_GOP * 3  # keyframes at counters 1, 5, 9
        fallback = await session.async_trigger_frame(
            "/zx/short.zxvideo", 1, keyframe_number=9, trailing_frames=2
        )
        assert fallback == (
            MEDIA_KEYFRAME + bytes([MEDIA_GOP * 2 + 1]) + MEDIA_RECORDING_PFRAME * 2
        )
    finally:
        await session.async_close()
    assert all(req["cmd"] != 1003 for req in station.received)


async def test_trigger_frames_take_one_short_lived_session_at_a_time_and_always_close_it(
    station: FakeStation,
) -> None:
    session = make_session(station, Provider(station))
    most = 0

    async def sample() -> None:
        nonlocal most
        while True:
            most = max(most, station.sessions)
            await asyncio.sleep(0.001)

    try:
        await session.async_get_params()
        sampler = asyncio.create_task(sample())
        both = await asyncio.gather(
            session.async_trigger_frame("/zx/a.zxvideo", 0),
            session.async_trigger_frame("/zx/b.zxvideo", 0),
        )
        station.media_reply_code = -104
        with pytest.raises(CommandRejectedError):
            await session.async_trigger_frame("/zx/c.zxvideo", 0)
        sampler.cancel()
    finally:
        await session.async_close()
    assert list(both) == [MEDIA_KEYFRAME, MEDIA_KEYFRAME]
    assert most == 2  # this session and one short-lived one
    await wait_until(lambda: station.client_closes == 4)  # three short-lived, then this one


async def test_fetch_still_out_of_lock_allows_concurrent_arm(station: FakeStation) -> None:
    station.reply_to_settings = True
    station.images["/zx/delayed.jpg"] = b"bytes"
    station.image_reply_delay["/zx/delayed.jpg"] = 1.5
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params()
        fetch = asyncio.create_task(session.async_fetch_still("/zx/delayed.jpg", timeout=5.0))
        await asyncio.sleep(0.1)
        await session.async_set_guard_mode(GuardMode.HOME)
        assert not fetch.done()
        assert (await fetch).data == b"bytes"
    finally:
        await session.async_close()


async def test_history_query_out_of_lock_allows_concurrent_arm(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.reply_to_settings = True
    session = make_session(station, Provider(station))
    send = session._send_secure

    def drop_history(plaintext: bytes, **kwargs: Any) -> int:
        return 1 if b"start_id" in plaintext else send(plaintext, **kwargs)

    monkeypatch.setattr(session, "_send_secure", drop_history)
    try:
        await session.async_get_params()
        query = asyncio.create_task(session.async_history_record(2026091600042, timeout=1.5))
        await asyncio.sleep(0.1)
        await session.async_set_guard_mode(GuardMode.HOME)
        assert not query.done()
        with pytest.raises(DeviceTimeoutError):
            await query
    finally:
        await session.async_close()


def _history_sends(
    session: StationSession, monkeypatch: pytest.MonkeyPatch, fate: list[str]
) -> list[bytes]:
    """Route history queries by ``fate`` in order ("drop", "late", then "pass" for the
    rest); return every history query sent."""
    send = session._send_secure
    sent: list[bytes] = []

    def route(plaintext: bytes, **kwargs: Any) -> int:
        if b"start_id" not in plaintext:
            return send(plaintext, **kwargs)
        sent.append(plaintext)
        how = fate[len(sent) - 1] if len(sent) <= len(fate) else "pass"
        if how == "drop":
            return 1
        if how == "late":
            asyncio.get_running_loop().call_later(0.4, lambda: send(plaintext, **kwargs))
            return 1
        return send(plaintext, **kwargs)

    monkeypatch.setattr(session, "_send_secure", route)
    return sent


async def test_an_unanswered_history_page_is_asked_once_more(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.rows = [_history_row("20260916", n) for n in range(1, 4)]
    session = make_session(station, Provider(station))
    sent = _history_sends(session, monkeypatch, ["drop"])
    try:
        history = await session.async_list_history("20260916", timeout=0.3)
    finally:
        await session.async_close()
    assert [r.record_id % 100_000 for r in history] == [3, 2, 1]
    assert len(sent) == 2
    assert len(station.history_queries) == 1  # the second query's answer is the one used


async def test_a_late_answer_to_the_first_history_query_answers_the_second(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.rows = [_history_row("20260916", 7)]
    session = make_session(station, Provider(station))
    sent = _history_sends(session, monkeypatch, ["late", "drop"])
    try:
        history = await session.async_list_history("20260916", timeout=0.3)
    finally:
        await session.async_close()
    assert [r.record_id % 100_000 for r in history] == [7]
    assert len(sent) == 2


async def test_a_history_page_unanswered_twice_times_out_after_the_default(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The per-query default is read at call time by every history path; a single-row
    lookup and a reference lookup are not resent."""
    monkeypatch.setattr(session_mod, "HISTORY_QUERY_TIMEOUT", 0.2)
    session = make_session(station, Provider(station))
    sent = _history_sends(session, monkeypatch, ["drop"] * 4)
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.async_list_history("20260916")
        assert len(sent) == 2
        with pytest.raises(DeviceTimeoutError):
            await session.async_history_record(2026091600042)
        assert len(sent) == 3
        ref = RecordingRef(date(2026, 9, 16), 2026091600042, SYNTHETIC.camera_sn)
        with pytest.raises(DeviceTimeoutError):
            await asyncio.wait_for(session.async_find_history_record(ref), 5.0)
        assert len(sent) == 4
    finally:
        await session.async_close()


async def test_request_rejects_resend_with_send_only_under_lock(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    with pytest.raises(ValueError, match="resent"):
        await session._request(
            lambda: None,
            lambda _: None,
            timeout=1.0,
            label="test",
            send_only_under_lock=True,
            resend_after=0.5,
        )


async def test_concurrent_still_fetches(station: FakeStation) -> None:
    station.images["/zx/1.jpg"] = b"bytes1"
    station.images["/zx/2.jpg"] = b"bytes2"
    station.image_reply_delay["/zx/1.jpg"] = 0.5
    session = make_session(station, Provider(station))
    try:
        results = await asyncio.gather(
            session.async_fetch_still("/zx/1.jpg"), session.async_fetch_still("/zx/2.jpg")
        )
        assert results[0].data == b"bytes1"
        assert results[1].data == b"bytes2"
    finally:
        await session.async_close()


async def test_fetch_still_of_unknown_path(station: FakeStation) -> None:
    station.images["/zx/known.jpg"] = b"\xff\xd8known\xff\xd9"
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.async_fetch_still("/zx/unknown.jpg", timeout=0.1)

        assert "/zx/unknown.jpg" in station.image_requests

        known = await session.async_fetch_still("/zx/known.jpg")
        assert known.data == b"\xff\xd8known\xff\xd9"
    finally:
        await session.async_close()


async def test_media_commands_carry_channel_in_subheader(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = make_session(station, Provider(station))
    sent: list[bytes] = []
    send_drw = PPPPTransport.send_drw

    def record(self: PPPPTransport, channel: int, frame: bytes) -> int:
        sent.append(frame)
        return send_drw(self, channel, frame)

    monkeypatch.setattr(PPPPTransport, "send_drw", record)

    try:
        async with await session.async_open_live(1):
            pass
        async with await session.async_open_recording("/zx/clip.zxvideo", 2):
            pass
    finally:
        await session.async_close()

    cmds = [
        f
        for f in sent
        if len(f) >= 8 and struct.unpack_from("<H", f, 4)[0] == FrameType.CMD_TRANSFER
    ]

    # live open (channel byte, live flag), its stop (channel byte), recording open (neither)
    assert [(f[12], f[14]) for f in cmds] == [(1, 0x0A), (1, 0), (0, 0)]


async def test_live_stream_aborts_on_wrong_camera_frames(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    start_media = FakeStation._start_media

    def stream_channel_0(
        self: FakeStation, key_hex: str, *, live: bool, camera: int, download: bool = False
    ) -> None:
        start_media(self, key_hex, live=live, camera=0, download=download)

    monkeypatch.setattr(FakeStation, "_start_media", stream_channel_0)

    session = make_session(station, Provider(station))
    try:
        async with await session.async_open_live(1) as stream:
            with pytest.raises(ProtocolError, match="not the requested channel"):
                async for _ in stream:
                    pass
            assert stream.other_camera_frames >= 25

        monkeypatch.undo()
        async with await session.async_open_live(0) as again:
            assert (await anext(again)).is_keyframe

    finally:
        await session.async_close()


async def test_live_stream_ignores_a_few_wrong_camera_frames(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    stream_media = FakeStation._stream

    async def other_camera_first(
        self: FakeStation,
        public: Any,
        count: int | None,
        pframe: bytes,
        camera: int,
        **kwargs: Any,
    ) -> None:
        for _ in range(10):
            self.send_video(pframe, keyframe=False, camera=1 - camera)
        await stream_media(self, public, count, pframe, camera, **kwargs)

    monkeypatch.setattr(FakeStation, "_stream", other_camera_first)

    session = make_session(station, Provider(station))
    try:
        async with await session.async_open_live(1) as stream:
            assert (await anext(stream)).is_keyframe
            assert stream.other_camera_frames == 10
    finally:
        await session.async_close()


async def test_a_standalone_device_streams_whatever_channel_its_frames_name(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A standalone camera tags its live video with a channel other than its own (1 for
    channel 0): the app checks the tag only on a HomeBase, so the stream plays."""
    start_media = FakeStation._start_media

    def tagged_1(self: FakeStation, key_hex: str, *, live: bool, camera: int) -> None:
        start_media(self, key_hex, live=live, camera=1)

    monkeypatch.setattr(FakeStation, "_start_media", tagged_1)

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.serial = "T8442P2000054321"
    station.static_key = static_key("T8442P2000054321", station.did)
    session = StationSession(
        "T8442P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        assert not session.tags_live_camera
        async with await session.async_open_live(0) as stream:
            assert (await anext(stream)).is_keyframe
            assert stream.other_camera_frames == 0
    finally:
        await session.async_close()


async def test_recording_open_ignores_wrong_camera_frames(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    start_media = FakeStation._start_media

    def stream_channel_0(
        self: FakeStation, key_hex: str, *, live: bool, camera: int, download: bool = False
    ) -> None:
        start_media(self, key_hex, live=live, camera=0, download=download)

    monkeypatch.setattr(FakeStation, "_start_media", stream_channel_0)
    session = make_session(station, Provider(station))
    try:
        async with await session.async_open_recording("/zx/clip.zxvideo", 1) as stream:
            assert (await anext(stream)).is_keyframe
            assert stream.other_camera_frames == 0
    finally:
        await session.async_close()


async def test_a_session_loads_the_key_of_the_cipher_the_station_names() -> None:
    station = FakeStation(cipher_id=98)
    await station.start()
    calls: list[tuple[bool, int | None]] = []
    step = 1
    bad_hex = FakeStation().ecc_private_key_hex

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        calls.append((refresh, cipher_id))
        if cipher_id == 98:
            if step >= 3:
                return P2PCredentials(SYNTHETIC.account_id, "user", bad_hex, cipher_id=98)
            return P2PCredentials(
                SYNTHETIC.account_id, "user", station.ecc_private_key_hex, cipher_id=98
            )
        return P2PCredentials(SYNTHETIC.account_id, "user", bad_hex, cipher_id=40)

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_get_params()
        assert calls == [(False, 98)]  # asked after CONN_INIT: never for a guessed id
        assert session._p2p._key_refresh.retry_blocked_for() == 0
        calls.clear()

        # a reconnect
        step = 2
        session._teardown("reconnect")
        await session.async_get_params()
        assert calls == [(False, 98)]
        calls.clear()

        # a wrong key for cipher 98 triggers one refresh call with cipher_id=98
        step = 3
        session._teardown("reconnect")
        with pytest.raises(KeyRejectedError):
            await session.async_get_params()
        assert calls == [(False, 98), (True, 98)]

    finally:
        await session.async_close()
        station.stop()


async def test_a_cloud_error_for_the_named_cipher_ends_the_attempt() -> None:
    station = FakeStation(cipher_id=98)
    await station.start()
    calls: list[int | None] = []
    error = CipherUnavailableError(
        "no key", cipher_id=98, owner_source="member.admin_user_id", retry_after=60.0
    )

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        calls.append(cipher_id)
        raise error

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        with pytest.raises(CipherUnavailableError) as info:
            await session.async_connect()
        assert info.value is error
        assert (station.conn_inits, calls) == (1, [98])
        assert not session.connected
        assert session._p2p._transport is None
        assert session._p2p._key_refresh.retry_blocked_for() == 0  # not a rejected key
    finally:
        await session.async_close()
        station.stop()


@pytest.mark.real_param_settle
async def test_a_standalone_block_is_filed_under_the_station_and_its_channel(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG")
    station = FakeStation(receipt_len=STANDALONE_RECEIPT_LEN, params={48: {1224: "1", 1101: "51"}})
    await station.start()

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        block_aliases={48: (255, 0)},
        expect_channels={0},
    )
    try:
        t0 = time.monotonic()
        dump = await session.async_get_params()
        assert time.monotonic() - t0 < 1.0  # well under PARAM_SETTLE + timeout
        assert dump.devices[255] == {1224: "1", 1101: "51"}
        assert dump.devices[0] == {1224: "1", 1101: "51"}
        assert dump.guard_mode == GuardMode.HOME
        assert not any("failed GCM authentication" in r.message for r in caplog.records)

        caplog.clear()
        # a pushed change of 1101 emits ParamChanged for 255 and 0, but ONE debug line
        events: list[ParamChanged] = []
        session.subscribe(lambda ev: events.append(ev) if isinstance(ev, ParamChanged) else None)
        station.params[48][1101] = "52"
        station.send_param_dump()
        await asyncio.sleep(0.1)
        assert len(events) == 2
        assert {e.channel for e in events} == {0, 255}
        debug_lines = [r.message for r in caplog.records if "param ch" in r.message]
        assert len(debug_lines) == 1

    finally:
        await session.async_close()
        station.stop()


async def test_a_standalone_block_under_an_unknown_label_is_the_devices_own() -> None:
    # A T8442 labels its one block 1000, not its cloud device type 46.
    station = FakeStation(receipt_len=STANDALONE_RECEIPT_LEN, params={1000: {1101: "64"}})
    await station.start()

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        block_aliases={46: (255, 0)},
        expect_channels={0},
    )
    try:
        dump = await session.async_get_params(timeout=2.0)
        assert dump.devices[255] == dump.devices[0] == {1101: "64"}
        assert dump.relabelled == {1000}
    finally:
        await session.async_close()
        station.stop()


@contextlib.asynccontextmanager
async def _own_station(
    station: FakeStation, **options: Any
) -> AsyncIterator[tuple[StationSession, list[ParamChanged]]]:
    """A session with a device that is its own station (cloud type 46, channel 0)."""
    await station.start()
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        **{"block_aliases": {46: (255, 0)}, "expect_channels": {0}, **options},
    )
    events: list[ParamChanged] = []
    session.subscribe(lambda ev: events.append(ev) if isinstance(ev, ParamChanged) else None)
    try:
        yield session, events
    finally:
        await session.async_close()
        station.stop()


@pytest.mark.real_param_settle
@pytest.mark.parametrize("labels", [(0, 1000), (1000, 0)])
async def test_an_own_stations_blocks_in_one_object_without_255_complete_a_read(
    labels: tuple[int, int],
) -> None:
    """A T8360 answers with one object labelled 0 and 1000: both are its own, the last
    entry of an id wins, and a repeated dump changes nothing."""
    first, last = labels
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={first: {1101: "64", 1142: "-50"}, last: {1101: "65", 1013: "1"}},
        own_labels=labels,
    )
    async with _own_station(station) as (session, events):
        started = time.monotonic()
        dump = await session.async_get_params(timeout=2.0)
        assert time.monotonic() - started < 1.0  # no settle
        values = {1101: "65", 1142: "-50", 1013: "1"}
        assert dump.devices == {255: values, 0: values}
        await session.async_get_params(timeout=2.0)
        assert events == []
        assert {dev for dev, _ in session.params} == {255, 0}


async def test_values_after_an_own_stations_read_land_where_the_read_put_them() -> None:
    """A notify on either label, a write's value and the next dump keep one value."""
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={0: {1101: "64"}, 1000: {1013: "1"}},
        own_labels=(0, 1000),
    )
    async with _own_station(station) as (session, _):
        await session.async_get_params(timeout=2.0)
        for channel, pid, value in ((0, 1101, "63"), (232, 1013, "0")):  # 1000 & 0xFF
            station.send_json(
                FrameType.NOTIFY_PAYLOAD,
                {"cmd": pid, "payload": {"type": "updateCameraInfo", "value": value}},
                device_channel=channel,
            )
            await wait_until(lambda pid=pid, value=value: session.params.get((0, pid)) == value)
            assert session.params[(255, pid)] == value
        session.apply_local_params(0, {1013: "1"})
        assert session.params[(255, 1013)] == session.params[(0, 1013)] == "1"
        station.params[1000][1013] = "2"
        dump = await session.async_get_params(timeout=2.0)
        assert dump.devices[255] == dump.devices[0] == {1101: "64", 1013: "2"}
        assert {dev for dev, _ in session.params} == {255, 0}


async def test_an_own_stations_255_block_in_a_frame_of_its_own_wins_every_time() -> None:
    """Blocks 0 and 255 with different values, one frame each: 255 keeps the station's
    value and 0 the device's, over repeated reads without a change."""
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={0: {1101: "64", 1142: "-50"}, 255: {1101: "9", 1224: "1"}},
        sub_blocks_after=0.01,  # the 255 frame first
    )
    async with _own_station(station) as (session, events):
        dump = await session.async_get_params(timeout=2.0)
        assert dump.devices[255] == {1101: "9", 1224: "1", 1142: "-50"}
        assert dump.devices[0] == {1101: "64", 1224: "1", 1142: "-50"}
        events.clear()
        station.sub_blocks_after = None  # the 0 frame first
        await session.async_get_params(timeout=2.0)
        await asyncio.sleep(0.05)
        assert events == []
        assert (session.params[(255, 1101)], session.params[(0, 1101)]) == ("9", "64")
        completed: list[float] = []
        session.add_dump_listener(lambda: completed.append(time.monotonic()))
        station.sub_blocks_after = 0.02
        station.send_param_dump()  # pushed: complete with the device's own block, once
        await wait_until(lambda: completed)
        await asyncio.sleep(0.1)
        assert len(completed) == 1


async def test_a_new_link_forgets_an_own_stations_255_block() -> None:
    """A device that stops labelling 255 (another firmware) is followed after a reconnect."""
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN, params={255: {1101: "9"}}, own_labels=(255,)
    )
    async with _own_station(station) as (session, _):
        await session.async_get_params(timeout=2.0)
        session._teardown("reconnect")
        station.params, station.own_labels = {0: {1101: "8"}}, (0,)
        dump = await session.async_get_params(timeout=2.0)
        assert dump.devices == {255: {1101: "8"}, 0: {1101: "8"}}


@pytest.mark.parametrize("own_label", [6, 255])
async def test_a_paired_device_on_an_own_stations_channel_keeps_its_block(own_label: int) -> None:
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={0: {1101: "64"}, own_label: {1224: "1"}},
        own_labels=(0, own_label),
    )
    async with _own_station(station, paired_channels={0, 255}) as (session, _):
        assert session.paired_channels == {0}  # 255 is the station's, whatever the list says
        dump = await session.async_get_params(timeout=2.0)
        assert dump.devices == {0: {1101: "64"}, 255: {1224: "1"}}
        session.paired_channels = ()  # unpaired: the channel is the station's own again
        dump = await session.async_get_params(timeout=2.0)
        assert dump.devices[0] == {1101: "64", 1224: "1"}


async def test_a_paired_devices_lone_frame_is_not_an_own_stations() -> None:
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN, params={3: {1101: "64"}, 255: {1224: "1"}}
    )
    async with _own_station(station, expect_channels={0}) as (session, _):
        assert session.paired_channels == frozenset()
        session.expect_channels = {0, 3}
        assert session.paired_channels == {3}
        await session.async_get_params(timeout=2.0)
        assert session.params == {
            (3, 1101): "64",
            (255, 1224): "1",
            (0, 1224): "1",
        }


async def test_a_hub_never_takes_an_unlisted_channels_frame_for_its_own() -> None:
    station = FakeStation(params={255: {1101: "9"}, 5: {1101: "64"}})
    async with _own_station(station, block_aliases=None) as (session, _):
        await session.async_get_params(timeout=2.0)
        await wait_until(lambda: (5, 1101) in session.params)
        assert session.params == {(255, 1101): "9", (5, 1101): "64"}


async def test_a_changed_list_of_paired_devices_forgets_the_labels_of_the_ids() -> None:
    """An id a frame of a not yet listed device brought follows the 255 value once the list
    names that device; the same list again changes nothing."""
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN, params={255: {1101: "9"}, 5: {1101: "64"}}
    )
    async with _own_station(station) as (session, _):
        await session.async_get_params(timeout=2.0)
        assert session.params[(0, 1101)] == "64"
        session.expect_channels = {0, 5}
        session.paired_channels = {5}
        await session.async_get_params(timeout=2.0)
        assert (session.params[(5, 1101)], session.params[(0, 1101)]) == ("64", "9")


async def test_the_same_list_keeps_the_labels_of_the_ids() -> None:
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={255: {1101: "9"}, 0: {1101: "64"}},
        own_labels=(255, 0),
    )
    async with _own_station(station) as (session, _):
        await session.async_get_params(timeout=2.0)
        session.paired_channels = ()
        station.own_labels = ()
        station.params = {0: {1101: "65"}}
        station.send_param_dump()
        await wait_until(lambda: session.params[(0, 1101)] == "65")
        assert session.params[(255, 1101)] == "9"


async def test_the_cloud_type_label_is_no_unknown_label(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    station = FakeStation(receipt_len=STANDALONE_RECEIPT_LEN, params={46: {1101: "64"}})
    async with _own_station(station) as (session, _):
        await session.async_get_params(timeout=2.0)
    assert "filed as the device's own" not in caplog.text


async def test_on_demand_session_closes_idle_and_reconnects(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transport_module, "KEEPALIVE_INTERVAL", 0.05)
    monkeypatch.setattr(session_module, "_IDLE_CHECK_EVERY", 0.05)
    provider = Provider(station)
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
        idle_close=0.1,
    )
    events: list[Any] = []
    session.subscribe(events.append)
    try:
        await session.async_start()  # on-demand: starts the idle watcher, connects nothing
        idle_at_start = session.connected
        await session.async_get_params()  # a read connects and announces
        after_read = session.connected
        await asyncio.sleep(0.3)
        after_idle = session.connected
        assert (idle_at_start, after_read, after_idle) == (False, True, False)
        down = [e for e in events if isinstance(e, ConnectionChanged) and not e.connected]
        assert down
        assert down[-1].cause is DisconnectCause.IDLE
        await session.async_get_params()  # reconnects on demand
        assert session.connected
    finally:
        await session.async_close()


async def test_an_on_demand_op_longer_than_the_idle_close_keeps_the_link(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A command that runs longer than ``idle_close`` counts as use until it ends: the idle
    check right after it leaves the link up."""
    monkeypatch.setattr(transport_module, "KEEPALIVE_INTERVAL", 0.05)
    monkeypatch.setattr(session_module, "_IDLE_CHECK_EVERY", 0.05)
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.8)  # the read holds the lock 0.8 s
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
        idle_close=0.5,
    )
    try:
        await session.async_start()
        started = asyncio.get_running_loop().time()
        await session.async_get_params()  # no channels expected: waits out the settle
        assert asyncio.get_running_loop().time() - started >= 0.8
        await asyncio.sleep(0.15)  # three idle checks
        assert session.connected
        await wait_until(lambda: not session.connected)  # and it closes once idle
    finally:
        await session.async_close()


async def test_note_guard_mode_on_demand(station: FakeStation) -> None:
    provider = Provider(station)
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
        block_aliases={48: (255, 0)},
    )
    session._param_state._params[(255, 1224)] = "0"
    session._param_state._param_at[(255, 1224)] = 10.0
    session.note_guard_mode(GuardMode.HOME)
    assert session._param_state._params[(255, 1224)] == "1"
    assert session._param_state._param_at[(255, 1224)] > 10.0


@pytest.mark.parametrize("device_channel", [0, 255, 7])
async def test_a_standalone_devices_notify_is_its_own(device_channel: int) -> None:
    """A standalone device's notify is filed on its own blocks (255 and its channel),
    on whichever channel the frame names."""
    station = FakeStation(receipt_len=STANDALONE_RECEIPT_LEN, params={46: {1101: "64"}})
    await station.start()

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        block_aliases={46: (255, 0)},
        expect_channels={0},
    )
    try:
        await session.async_get_params(timeout=2.0)
        station.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 1101, "payload": {"type": "updateCameraInfo", "value": "63"}},
            device_channel=device_channel,
        )
        await wait_until(lambda: session.params.get((0, 1101)) == "63")
    finally:
        await session.async_close()
        station.stop()
    assert session.params[(255, 1101)] == "63"
    assert {dev for dev, pid in session.params if pid == 1101} == {0, 255}


async def test_a_notify_about_a_standalone_devices_paired_device_is_that_devices() -> None:
    """On a standalone device with a paired device, a notify on the paired device's
    channel is that device's; one on the standalone device's channel stays its own."""
    station = FakeStation(
        receipt_len=STANDALONE_RECEIPT_LEN, params={46: {1101: "64"}, 1: {1101: "90"}}
    )
    await station.start()

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        block_aliases={46: (255, 0)},
        expect_channels={0, 1},
    )

    def battery(value: str, device_channel: int) -> None:
        station.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 1101, "payload": {"type": "updateCameraInfo", "value": value}},
            device_channel=device_channel,
        )

    try:
        await session.async_get_params(timeout=2.0)
        battery("63", 1)
        await wait_until(lambda: session.params.get((1, 1101)) == "63")
        battery("62", 0)
        await wait_until(lambda: session.params.get((0, 1101)) == "62")
    finally:
        await session.async_close()
        station.stop()
    assert session.params[(255, 1101)] == "62"
    assert session.params[(1, 1101)] == "63"


def _status_list(dev_type: int, door: str) -> dict[str, Any]:
    """A sensor's 1829 status list as a HomeBase 3 sends it: string values, each item
    naming its device."""
    items = [(1101, "100"), (1601, "0"), (1141, "-61"), (1243, "2"), (61016, "0"), (1550, door)]
    return {
        "cmd": 1829,
        "payload": {
            "params": [
                {"dev_type": dev_type, "param_type": pid, "param_value": value}
                for pid, value in items
            ]
        },
    }


async def test_a_status_item_naming_another_device_is_logged_once(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """A status list is filed on the subheader's channel; items whose ``dev_type``
    differs from it are logged once per notify kind."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    station.params[19] = {1550: "0", 1101: "100"}
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params(expect_channels={0, 19})
        station.send_json(FrameType.NOTIFY_PAYLOAD, _status_list(19, "1"), device_channel=19)
        await wait_until(lambda: session.params.get((19, 1550)) == "1")
        for door in ("0", "1"):
            station.send_json(FrameType.NOTIFY_PAYLOAD, _status_list(21, door), device_channel=19)
            await wait_until(lambda door=door: session.params.get((19, 1550)) == door)
    finally:
        await session.async_close()
    assert session.params[(19, 1550)] == "1"
    assert not any(pid == 1550 for ch, pid in session.params if ch == 21)
    logged = _messages(caplog, "items name dev_type")
    assert logged == [
        f"{session._log_name}: parameter notify 1829 ch19: items name dev_type 21, subheader ch19"
    ]


async def test_ingest_cloud_params_block_aliases_and_events(station: FakeStation) -> None:
    provider = Provider(station)
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        block_aliases={48: (255, 0)},
    )
    count = session.ingest_cloud_params(48, [(1101, "87", 10.0), (1224, "1", 10.0)])
    assert count == 2
    assert session.params[(255, 1224)] == "1"
    assert session.params[(0, 1101)] == "87"

    session._param_state._param_at[(255, 1224)] = 20.0
    count_old = session.ingest_cloud_params(48, [(1224, "0", 15.0)])
    assert count_old == 0
    assert session.params[(255, 1224)] == "1"

    count_new = session.ingest_cloud_params(48, [(1224, "2", 30.0)])
    assert count_new == 1


@pytest.mark.parametrize(
    ("aliases", "channel", "blocks"),
    [
        ({}, 1, (1,)),  # a paired device's block
        ({48: (255, 0)}, 0, (255, 0)),  # a standalone device: every alias of its block
    ],
)
async def test_apply_local_params_merges_written_values_as_a_dump(
    station: FakeStation, aliases: dict[int, tuple[int, ...]], channel: int, blocks: tuple[int, ...]
) -> None:
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        block_aliases=aliases,
    )
    for block in blocks:
        session._param_state._params[(block, 1246)] = "1"
    events: list[Event] = []
    session.subscribe(events.append)
    dumps: list[None] = []
    session.add_dump_listener(lambda: dumps.append(None))

    session.apply_local_params(channel, {1246: "2"})

    assert all(session.params[(block, 1246)] == "2" for block in blocks)
    changed = [e for e in events if isinstance(e, ParamChanged)]
    assert [(e.channel, e.param_id, e.old, e.new) for e in changed] == [
        (block, 1246, "1", "2") for block in blocks
    ]
    assert dumps == [None]


async def test_station_goes_silent_on_demand_is_idle_vs_closed(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transport_module, "SILENCE_TIMEOUT", 0.5)
    monkeypatch.setattr(transport_module, "KEEPALIVE_INTERVAL", 0.1)
    provider = Provider(station)
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
    )
    events: list[Any] = []
    session.subscribe(events.append)
    try:
        await session.async_start()
        await session.async_get_params()  # connects and announces
        after_read = session.connected
        station.stop()
        await asyncio.sleep(0.9)
        assert (after_read, session.connected) == (True, False)
        down = [e for e in events if isinstance(e, ConnectionChanged) and not e.connected]
        assert down
        assert down[-1].cause is DisconnectCause.IDLE
    finally:
        await session.async_close()


async def test_session_standalone_property(station: FakeStation) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    assert not session.standalone

    session2 = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    assert session2.standalone


async def test_session_run_recipe_query_preset(station: FakeStation) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.preset_points = [{"index": 1, "enable": 1, "zoom": 1, "isdefault": 0}]
    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        reply = await session.async_run_recipe(query_preset_positions(), channel=0)
        assert reply.outcome == CommandOutcome.APPLIED
        assert reply.payload == {"points": station.preset_points}
    finally:
        await session.async_close()


async def test_session_run_recipe_goto_preset(station: FakeStation) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        reply = await session.async_run_recipe(goto_preset(2), channel=0)
        assert reply.outcome == CommandOutcome.DELIVERED
        assert station.preset_gotos == [2]
    finally:
        await session.async_close()


async def test_session_run_recipe_unsupported(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    orig_send_receipt = station.send_receipt

    def drop_or_change_receipt(
        ftype: int, code: int, *, dev_type: int | None = None, delay: float = 0.0
    ) -> None:
        if ftype == FrameType.DOORBELL_PAYLOAD and code == 0:
            code = -108
        orig_send_receipt(ftype, code, dev_type=dev_type, delay=delay)

    monkeypatch.setattr(station, "send_receipt", drop_or_change_receipt)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        with pytest.raises(CommandUnsupportedError):
            await session.async_run_recipe(goto_preset(2), channel=0)
    finally:
        await session.async_close()


async def test_session_run_recipe_timeout(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    orig_send_json = station.send_json

    def drop_notify(msg_type: int, obj: dict[str, Any], cipher: int = 2, channel: int = 0) -> None:
        if msg_type == FrameType.NOTIFY_PAYLOAD and obj.get("cmd") == 6034:
            return
        orig_send_json(msg_type, obj, cipher=cipher, channel=channel)

    monkeypatch.setattr(station, "send_json", drop_notify)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        with pytest.raises(DeviceTimeoutError):
            await session.async_run_recipe(query_preset_positions(), channel=0, timeout=0.1)
    finally:
        await session.async_close()


async def test_session_live_standalone_sends_doorbell_payload(station: FakeStation) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        await asyncio.sleep(0.05)
        assert len(station.doorbell_payloads) == 1
        assert station.doorbell_payloads[0].get("commandType") == 1000
        assert "encryptkey" in station.doorbell_payloads[0].get("data", {})

        await stream.aclose()
        await asyncio.sleep(0.05)
        assert station.bare_stops == 1
    finally:
        await session.async_close()


async def test_session_live_homebase_sends_1003(station: FakeStation) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        await asyncio.sleep(0.05)
        assert len(station.doorbell_payloads) == 0
        cmds = [obj.get("cmd") for obj in station.received]
        assert 1003 in cmds

        await stream.aclose()
        await asyncio.sleep(0.05)
        assert station.bare_stops == 0
    finally:
        await session.async_close()


async def test_session_live_standalone_pings(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "MEDIA_PING_INTERVAL", 0.05)

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        await asyncio.sleep(0.15)
        assert station.pings >= 2

        pings_before_close = station.pings
        await stream.aclose()
        await asyncio.sleep(0.15)
        assert station.pings == pings_before_close
    finally:
        await session.async_close()


async def test_session_live_homebase_no_pings(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "MEDIA_PING_INTERVAL", 0.05)

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        await asyncio.sleep(0.15)
        assert station.pings == 0
        await stream.aclose()
    finally:
        await session.async_close()


async def test_session_live_ends_early(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "MEDIA_PING_INTERVAL", 9999)
    station.live_ends_unpinged_after = 0.05
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_IDLE_TIMEOUT", 0.1)

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)

        async def drain() -> list[Any]:
            return [frame async for frame in stream]

        # The default idle timeout is the one patched on p2p.session.
        frames = await asyncio.wait_for(drain(), 3.0)
        assert len(frames) < 30
    finally:
        await session.async_close()


async def test_session_live_keeps_delivering_with_pings(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "MEDIA_PING_INTERVAL", 0.02)
    station.live_ends_unpinged_after = 0.05
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_IDLE_TIMEOUT", 0.1)

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    session = StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)

        async def fetch_one() -> Any:
            async for frame in stream:
                return frame
            return None

        frame = await asyncio.wait_for(fetch_one(), timeout=0.3)
        assert frame is not None
        await stream.aclose()
    finally:
        await session.async_close()


@pytest.mark.parametrize("clear_replies", [False, True])
async def test_async_list_history_dates(station: FakeStation, clear_replies: bool) -> None:
    station.clear_replies = clear_replies
    station.history_date_items = [
        {"days": "20260918", "count": 1},
        {"days": "20260914", "count": 1},
        {"days": "20260916", "count": 2},
        {"days": "20260914", "count": 1},
        {"days": "20260915", "count": 0},
    ]
    session = make_session(station, Provider(station))
    try:
        assert await session.async_list_history_dates(date(2026, 9, 14), date(2026, 9, 18)) == [
            date(2026, 9, 14),
            date(2026, 9, 16),
            date(2026, 9, 18),
        ]
        assert len(station.history_date_queries) == 1
        query = station.history_date_queries[0]
        assert query["transaction"].isdigit()
        assert query == {
            "cmd": 10008,
            "table": "history_record_info",
            "payload": {"start_date": "20260914", "end_date": "20260918"},
            "transaction": query["transaction"],
        }
    finally:
        await session.async_close()


async def test_history_dates_same_day_and_empty(station: FakeStation) -> None:
    day = date(2026, 9, 16)
    station.history_date_items = [{"days": "20260916", "count": 1}]
    session = make_session(station, Provider(station))
    try:
        assert await session.async_list_history_dates(day, day) == [day]
        station.history_date_items = []
        assert await session.async_list_history_dates(day, day) == []
        assert len(station.history_date_queries) == 2
    finally:
        await session.async_close()


def _answer_history_dates_with(
    monkeypatch: pytest.MonkeyPatch, station: FakeStation, **fields: Any
) -> None:
    """The fake answers each 10008 query with ``fields`` besides its verb and transaction."""

    def answer(inner: dict[str, Any]) -> None:
        station.history_date_queries.append(inner)
        reply = {"cmd": 10008, "mIntRet": 0, "transaction": inner["transaction"], **fields}
        station._send_reply(FrameType.DB_SYNC, reply)

    monkeypatch.setattr(station, "_answer_history_dates", answer)


@pytest.mark.parametrize(
    "empty",
    [{"data": "[]"}, {"data": ""}, {"data": None}, {}],
    ids=["string", "blank", "null", "missing"],
)
async def test_history_dates_without_rows_are_an_empty_list(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, empty: dict[str, Any]
) -> None:
    _answer_history_dates_with(monkeypatch, station, **empty)
    session = make_session(station, Provider(station))
    try:
        assert await session.async_list_history_dates(date(2026, 8, 1), date(2026, 8, 31)) == []
        assert len(station.history_date_queries) == 1
    finally:
        await session.async_close()


async def test_history_dates_in_a_string_are_read(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    _answer_history_dates_with(monkeypatch, station, data='[{"days": "20260816", "count": 1}]')
    session = make_session(station, Provider(station))
    try:
        assert await session.async_list_history_dates(date(2026, 8, 1), date(2026, 8, 31)) == [
            date(2026, 8, 16)
        ]
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"data": {}}, "data list"),
        ({"data": "["}, "invalid JSON"),
        ({"data": [], "mIntRet": "x"}, "return code"),
        ({"mIntRet": None}, "return code"),
    ],
    ids=["object", "broken-string", "return-code", "no-return-code"],
)
async def test_history_dates_malformed_reply_raises(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, fields: dict[str, Any], message: str
) -> None:
    _answer_history_dates_with(monkeypatch, station, **fields)
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(ProtocolError, match=message):
            await session.async_list_history_dates(date(2026, 8, 1), date(2026, 8, 31))
    finally:
        await session.async_close()


async def test_history_dates_reversed_range_sends_nothing(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(ValueError, match="start_date"):
            await session.async_list_history_dates(date(2026, 9, 18), date(2026, 9, 14))
        assert not session.connected
        assert not station.history_date_queries
    finally:
        await session.async_close()


@pytest.mark.parametrize("echo", ["numeric", "missing", "null"])
async def test_history_dates_review_transaction_echo(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, echo: str
) -> None:
    def answer(inner: dict[str, Any]) -> None:
        station.history_date_queries.append(inner)
        reply: dict[str, Any] = {
            "cmd": 10008,
            "table": "history_record_info",
            "mIntRet": 0,
            "count": 1,
            "data": [{"days": "20260916", "count": 1}],
        }
        if echo == "numeric":
            reply["transaction"] = int(inner["transaction"])
        elif echo == "null":
            reply["transaction"] = None
        station._send_reply(FrameType.DB_SYNC, reply)

    monkeypatch.setattr(station, "_answer_history_dates", answer)
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    session = make_session(station, Provider(station))
    try:
        assert await session.async_list_history_dates(
            date(2026, 9, 14), date(2026, 9, 18), timeout=2.0
        ) == [date(2026, 9, 16)]
        assert len(station.history_date_queries) == 1
    finally:
        await session.async_close()


@pytest.mark.parametrize("answer_to_first", [False, True], ids=["latest", "earlier"])
async def test_history_dates_review_resends(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, answer_to_first: bool
) -> None:
    def answer(inner: dict[str, Any]) -> None:
        station.history_date_queries.append(inner)
        if len(station.history_date_queries) < 3:
            return
        transaction = (
            station.history_date_queries[0]["transaction"]
            if answer_to_first
            else inner["transaction"]
        )
        station._send_reply(
            FrameType.DB_SYNC,
            {
                "cmd": 10008,
                "table": "history_record_info",
                "transaction": transaction,
                "mIntRet": 0,
                "count": 1,
                "data": [{"days": "20260916", "count": 1}],
            },
        )

    monkeypatch.setattr(station, "_answer_history_dates", answer)
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    session = make_session(station, Provider(station))
    try:
        assert await session.async_list_history_dates(
            date(2026, 9, 14), date(2026, 9, 18), timeout=2.0
        ) == [date(2026, 9, 16)]
        assert len(station.history_date_queries) == 3
        assert len({query["transaction"] for query in station.history_date_queries}) == 3
    finally:
        await session.async_close()


async def test_history_dates_review_persistent_timeout(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.history_dates_answer = False
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with pytest.raises(DeviceTimeoutError):
            await session.async_list_history_dates(
                date(2026, 9, 14), date(2026, 9, 18), timeout=0.5
            )
        assert len(station.history_date_queries) > 1
    finally:
        await session.async_close()


async def test_history_dates_ignores_unrelated_replies(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.history_date_items = [{"days": "20260916", "count": 1}]
    answer = station._answer_history_dates

    def with_unrelated_replies(inner: dict[str, Any]) -> None:
        unrelated = {
            "mIntRet": 0,
            "count": 1,
            "data": [{"days": "20260914", "count": 1}],
        }
        station._send_reply(
            FrameType.DB_SYNC,
            {**unrelated, "cmd": 10008, "transaction": "stale"},
        )
        station._send_reply(
            FrameType.DB_SYNC,
            {**unrelated, "cmd": 10013, "transaction": inner["transaction"]},
        )
        answer(inner)

    monkeypatch.setattr(station, "_answer_history_dates", with_unrelated_replies)
    session = make_session(station, Provider(station))
    try:
        assert await session.async_list_history_dates(date(2026, 9, 14), date(2026, 9, 18)) == [
            date(2026, 9, 16)
        ]
        assert len(station.history_date_queries) == 1
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    "item",
    [
        {"days": "20260230", "count": 1},
        {"days": "20260913", "count": 1},
        {"days": "2026-09-16", "count": 1},
        {"days": "20260916", "count": "invalid"},
        {"days": "20260916", "count": -1},
    ],
)
async def test_history_dates_rejects_invalid_items(
    station: FakeStation, item: dict[str, Any]
) -> None:
    station.history_date_items = [item]
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(ProtocolError, match="history date"):
            await session.async_list_history_dates(date(2026, 9, 14), date(2026, 9, 18))
    finally:
        await session.async_close()


async def test_history_dates_rejection_raises_its_code(station: FakeStation) -> None:
    station.history_dates_reply_code = -104
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(AccountRejectedError) as rejected:
            await session.async_list_history_dates(date(2026, 9, 14), date(2026, 9, 18))
        assert rejected.value.code == -104
        assert len(station.history_date_queries) == 1
    finally:
        await session.async_close()


async def test_history_dates_timeout(station: FakeStation) -> None:
    station.history_dates_answer = False
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with pytest.raises(DeviceTimeoutError):
            await session.async_list_history_dates(
                date(2026, 9, 14), date(2026, 9, 18), timeout=0.3
            )
        assert len(station.history_date_queries) == 1
    finally:
        await session.async_close()


async def test_async_event_summary_returns_counts_and_path(station: FakeStation) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    station.event_summaries = {
        SYNTHETIC.camera_sn: {
            "event_count": 11,
            "crop_hb3_path": path,
            "crop_cloud_path": "",
        }
    }
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        summary = await session.async_event_summary(SYNTHETIC.camera_sn)
        assert summary == EventSummary(event_count=11, newest_still=path)

        summary_empty = await session.async_event_summary("T8160P2000000000")
        assert summary_empty == EventSummary(0, None)
    finally:
        await session.async_close()


@pytest.mark.parametrize("sensor_id", [0, "synthetic-sensor"])
async def test_async_event_summaries_returns_all_items_in_one_query(
    station: FakeStation, sensor_id: int | str
) -> None:
    sensor_sn = "T8910" + SYNTHETIC.camera_sn[5:]
    path = "/zx/synthetic_snapshot.jpg"
    station.event_summaries = {
        SYNTHETIC.station_sn: {"event_count": 0, "crop_hb3_path": ""},
        SYNTHETIC.camera_sn: {"event_count": "11", "crop_hb3_path": path},
        sensor_sn: {"event_count": 3},
    }
    station.event_summary_sensor_ids = {sensor_sn: sensor_id}
    session = make_session(station, Provider(station))
    try:
        summaries = await session.async_event_summaries()
        assert summaries == (
            session_module.DeviceEventSummary(SYNTHETIC.station_sn, None, 0, None),
            session_module.DeviceEventSummary(SYNTHETIC.camera_sn, None, 11, path),
            session_module.DeviceEventSummary(sensor_sn, sensor_id, 3, None),
        )
        assert station.event_count_queries == 1
        queries = [command["payload"] for command in station.received if command.get("cmd") == 1306]
        assert len(queries) == 1
        assert set(queries[0]) == {"cmd", "table", "transaction"}
        assert queries[0]["cmd"] == 10013
        assert queries[0]["table"] == "history_record_info"
        with pytest.raises(FrozenInstanceError):
            summaries[0].event_count = 99  # type: ignore[misc]
        assert await session.async_event_summary(SYNTHETIC.camera_sn) == EventSummary(11, path)
        assert station.event_count_queries == 2
    finally:
        await session.async_close()


@pytest.mark.parametrize("legacy", [True, False], ids=["legacy", "station_wide"])
async def test_event_summary_empty_data_is_not_ready(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, legacy: bool
) -> None:
    station.event_summaries = {SYNTHETIC.camera_sn: {"event_count": 3}}
    station.event_count_empty = 2
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    session = make_session(station, Provider(station))
    try:
        if legacy:
            assert await session.async_event_summary(SYNTHETIC.camera_sn) == EventSummary(3, None)
        else:
            assert await session.async_event_summaries() == (
                session_module.DeviceEventSummary(SYNTHETIC.camera_sn, None, 3, None),
            )
        assert station.event_count_queries == 3
    finally:
        await session.async_close()


@pytest.mark.parametrize("legacy", [True, False], ids=["legacy", "station_wide"])
async def test_event_summary_persistent_empty_data_times_out(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, legacy: bool
) -> None:
    # A station whose database never becomes ready, not a device with zero rows.
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    session = make_session(station, Provider(station))
    try:
        request = (
            session.async_event_summary(SYNTHETIC.camera_sn, timeout=0.5)
            if legacy
            else session.async_event_summaries(timeout=0.5)
        )
        with pytest.raises(DeviceTimeoutError, match=r"^no event count answer within 0\.5s$"):
            await request
        assert station.event_count_queries > 1
    finally:
        await session.async_close()


@pytest.mark.parametrize("legacy", [True, False], ids=["legacy", "station_wide"])
async def test_event_summary_removed_storage_raises(station: FakeStation, legacy: bool) -> None:
    station.event_count_reply_code = -1008
    session = make_session(station, Provider(station))
    try:
        request = (
            session.async_event_summary(SYNTHETIC.camera_sn)
            if legacy
            else session.async_event_summaries()
        )
        with pytest.raises(CommandRejectedError, match="storage was removed") as rejected:
            await request
        assert rejected.value.code == -1008
        assert station.event_count_queries == 1
    finally:
        await session.async_close()


async def test_async_event_summaries_rejects_invalid_count(station: FakeStation) -> None:
    station.event_summaries = {SYNTHETIC.camera_sn: {"event_count": "invalid"}}
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(ProtocolError, match="invalid event_count"):
            await session.async_event_summaries()
    finally:
        await session.async_close()


def _event_count_review_replies(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    *replies: dict[str, Any],
) -> None:
    """Reply with each supplied response, then repeat the last one."""

    def answer(inner: dict[str, Any]) -> None:
        reply = replies[min(station.event_count_queries, len(replies) - 1)]
        station.event_count_queries += 1
        station._send_reply(
            FrameType.DB_SYNC,
            {
                "cmd": 10013,
                "transaction": inner.get("transaction"),
                "mIntRet": 0,
                **reply,
            },
        )

    monkeypatch.setattr(station, "_answer_event_count", answer)


@pytest.mark.parametrize(
    "empty",
    [
        pytest.param({"data": "[]"}, id="string-empty-list"),
        pytest.param({"data": None}, id="null-data"),
        pytest.param({}, id="missing-data"),
    ],
)
async def test_event_summaries_review_empty_response(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    empty: dict[str, Any],
) -> None:
    _event_count_review_replies(
        station,
        monkeypatch,
        empty,
        {"data": [{"device_sn": SYNTHETIC.camera_sn, "payload": {"event_count": 3}}]},
    )
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    session = make_session(station, Provider(station))
    try:
        assert await session.async_event_summaries(timeout=2.0) == (
            session_module.DeviceEventSummary(SYNTHETIC.camera_sn, None, 3, None),
        )
        assert station.event_count_queries == 2
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({}, id="missing-count"),
        pytest.param({"event_count": None}, id="null-count"),
    ],
)
async def test_event_summaries_review_missing_count(
    station: FakeStation, payload: dict[str, Any]
) -> None:
    station.event_summaries = {
        SYNTHETIC.station_sn: payload,
        SYNTHETIC.camera_sn: {"event_count": 11},
    }
    session = make_session(station, Provider(station))
    try:
        assert await session.async_event_summaries() == (
            session_module.DeviceEventSummary(SYNTHETIC.station_sn, None, 0, None),
            session_module.DeviceEventSummary(SYNTHETIC.camera_sn, None, 11, None),
        )
        assert station.event_count_queries == 1
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        pytest.param(
            {"mIntRet": "invalid"},
            "invalid return code",
            id="invalid-return-code",
        ),
        pytest.param(
            {"data": [{"device_sn": SYNTHETIC.camera_sn}]},
            "invalid item",
            id="missing-payload",
        ),
        pytest.param(
            {"data": [{"payload": {"event_count": -1}}]},
            "invalid event_count",
            id="negative-count",
        ),
        pytest.param(
            {"data": [{"device_sn": 123, "payload": {"event_count": 1}}]},
            "invalid device_sn",
            id="invalid-device-sn",
        ),
        pytest.param(
            {"data": [{"sensor_id": True, "payload": {"event_count": 1}}]},
            "invalid sensor_id",
            id="boolean-sensor-id",
        ),
        pytest.param(
            {"data": [{"sensor_id": [], "payload": {"event_count": 1}}]},
            "invalid sensor_id",
            id="invalid-sensor-id",
        ),
    ],
)
async def test_event_summaries_review_invalid_reply(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    reply: dict[str, Any],
    message: str,
) -> None:
    _event_count_review_replies(station, monkeypatch, reply)
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(ProtocolError, match=message):
            await session.async_event_summaries()
    finally:
        await session.async_close()


async def test_event_summaries_review_invalid_still_path(
    station: FakeStation,
) -> None:
    station.event_summaries = {
        SYNTHETIC.camera_sn: {"event_count": 3, "crop_hb3_path": 123},
    }
    session = make_session(station, Provider(station))
    try:
        assert await session.async_event_summaries() == (
            session_module.DeviceEventSummary(SYNTHETIC.camera_sn, None, 3, None),
        )
    finally:
        await session.async_close()


async def test_event_summaries_review_two_unnamed_items(
    station: FakeStation,
) -> None:
    station.event_count_unnamed = True
    station.event_summaries = {
        SYNTHETIC.station_sn: {"event_count": 4},
        SYNTHETIC.camera_sn: {"event_count": 11},
    }
    session = make_session(station, Provider(station))
    try:
        assert await session.async_event_summaries() == (
            session_module.DeviceEventSummary(None, None, 4, None),
            session_module.DeviceEventSummary(None, None, 11, None),
        )
        assert await session.async_event_summary(SYNTHETIC.camera_sn) == EventSummary(0, None)
    finally:
        await session.async_close()


async def test_event_summaries_review_first_sensor_item(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _event_count_review_replies(
        station,
        monkeypatch,
        {
            "data": [
                {
                    "device_sn": SYNTHETIC.camera_sn,
                    "sensor_id": 1,
                    "payload": {"event_count": 4},
                },
                {
                    "device_sn": SYNTHETIC.camera_sn,
                    "sensor_id": 2,
                    "payload": {"event_count": 11},
                },
            ],
        },
    )
    session = make_session(station, Provider(station))
    try:
        assert await session.async_event_summaries() == (
            session_module.DeviceEventSummary(SYNTHETIC.camera_sn, 1, 4, None),
            session_module.DeviceEventSummary(SYNTHETIC.camera_sn, 2, 11, None),
        )
        assert await session.async_event_summary(SYNTHETIC.camera_sn) == EventSummary(4, None)
    finally:
        await session.async_close()


async def test_async_event_summaries_ignores_other_database_reply(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.event_summaries = {SYNTHETIC.camera_sn: {"event_count": 3}}
    answer = station._answer_event_count

    def answer_with_unrelated_reply(inner: dict[str, Any]) -> None:
        station._send_reply(
            FrameType.DB_SYNC,
            {
                "cmd": 10011,
                "transaction": inner.get("transaction"),
                "mIntRet": 0,
                "data": [{"device_sn": SYNTHETIC.camera_sn, "payload": {"event_count": 99}}],
            },
        )
        answer(inner)

    monkeypatch.setattr(station, "_answer_event_count", answer_with_unrelated_reply)
    session = make_session(station, Provider(station))
    try:
        assert await session.async_event_summaries() == (
            session_module.DeviceEventSummary(SYNTHETIC.camera_sn, None, 3, None),
        )
        assert station.event_count_queries == 1
    finally:
        await session.async_close()


async def test_async_event_summary_rejection_raises_its_code(station: FakeStation) -> None:
    station.event_count_reply_code = -104
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(AccountRejectedError) as rejected:
            await session.async_event_summary(SYNTHETIC.camera_sn, timeout=2.0)
    finally:
        await session.async_close()
    assert rejected.value.code == -104
    assert str(rejected.value).endswith("INVALID_ACCOUNT")


async def test_async_event_summary_unnamed_single_item(station: FakeStation) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    station.event_summaries = {
        SYNTHETIC.camera_sn: {
            "event_count": 11,
            "crop_hb3_path": path,
            "crop_cloud_path": "",
        }
    }
    station.event_count_unnamed = True
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        summary = await session.async_event_summary(SYNTHETIC.camera_sn)
        assert summary == EventSummary(event_count=11, newest_still=path)
        assert await session.async_event_summaries() == (
            session_module.DeviceEventSummary(None, None, 11, path),
        )
    finally:
        await session.async_close()


async def test_async_event_summary_resends_and_timeouts(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    station.event_summaries = {
        SYNTHETIC.camera_sn: {
            "event_count": 11,
            "crop_hb3_path": path,
            "crop_cloud_path": "",
        }
    }
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    station.event_count_ignored = 2
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        summary = await session.async_event_summary(SYNTHETIC.camera_sn)
        assert summary == EventSummary(event_count=11, newest_still=path)
        assert station.event_count_queries == 3

        station.event_count_queries = 0
        station.event_count_ignored = 100
        with pytest.raises(DeviceTimeoutError, match=r"^no event count answer within 0\.5s$"):
            await session.async_event_summary(SYNTHETIC.camera_sn, timeout=0.5)
    finally:
        await session.async_close()


async def test_async_event_summary_and_fetch_still_accept_clear_replies(
    station: FakeStation,
) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    station.event_summaries = {
        SYNTHETIC.camera_sn: {
            "event_count": 11,
            "crop_hb3_path": path,
            "crop_cloud_path": "",
        }
    }
    image = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"
    wrapped = v1_still(image, SYNTHETIC.camera_sn, did=SYNTHETIC.did)
    station.images[path] = wrapped
    station.clear_replies = True
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        summary = await session.async_event_summary(SYNTHETIC.camera_sn)
        assert summary == EventSummary(event_count=11, newest_still=path)

        still = await session.async_fetch_still(path)
        assert still.path == path
        assert still.data == image
        assert still.format == StillFormat.V1
        assert still.is_image is True
    finally:
        await session.async_close()


@pytest.mark.parametrize(("build", "fmt"), [(v1_still, StillFormat.V1), (v2_still, StillFormat.V2)])
async def test_async_fetch_still_decodes_v1_and_v2(
    station: FakeStation, build: Callable[..., bytes], fmt: StillFormat
) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    image = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"
    wrapped = build(image, SYNTHETIC.camera_sn, did=SYNTHETIC.did)
    station.images[path] = wrapped
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        assert session.did == Did.parse(SYNTHETIC.did)
        still = await session.async_fetch_still(path)
        assert still.path == path
        assert still.data == image
        assert still.format == fmt
        assert still.is_image is True
        assert session.stats().stills_by_format[fmt.value] == 1
    finally:
        await session.async_close()


async def test_async_fetch_still_with_wrong_did_undecoded(station: FakeStation) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    image = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"
    wrapped = v1_still(image, SYNTHETIC.camera_sn, did="EUPRAMA-654321-ZZZZZ")
    station.images[path] = wrapped
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        still = await session.async_fetch_still(path)
        assert still.path == path
        assert still.data == wrapped
        assert still.format == StillFormat.V1
        assert still.is_image is False
    finally:
        await session.async_close()


async def test_async_run_recipe_set_default_preset_waits_for_receipt_only(
    station: FakeStation,
) -> None:
    provider = Provider(station)
    session = make_session(station, provider)
    await session.async_connect()

    reply = await session.async_run_recipe(set_default_preset(1), timeout=1.0)
    assert reply.outcome == session_module.CommandOutcome.DELIVERED
    assert station.default_preset_sets == [(1, 0)]
    await session.async_close()


async def test_async_run_recipe_serialises_set_default_preset_params_as_dict(
    station: FakeStation,
) -> None:
    provider = Provider(station)
    session = make_session(station, provider)
    await session.async_connect()

    await session.async_run_recipe(set_default_preset(2), timeout=1.0)
    assert station.default_preset_sets == [(2, 0)]
    await session.async_close()


async def test_on_demand_session_reconnects_when_probably_asleep(station: FakeStation) -> None:
    provider = Provider(station)
    session = session_module.StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
    )
    await session.async_connect()
    searches = station.searches

    session._last_used = time.monotonic() - (session_module.ON_DEMAND_ASLEEP_AFTER + 1)

    await session.async_connect()
    assert station.searches == searches + 1
    assert session.connected
    await session.async_close()


async def test_fresh_on_demand_session_is_not_torn_down(station: FakeStation) -> None:
    provider = Provider(station)
    session = session_module.StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
    )
    await session.async_connect()
    searches = station.searches

    await session.async_connect()
    assert station.searches == searches
    assert session.connected
    await session.async_close()


async def _unanswered_still(session: StationSession) -> None:
    with pytest.raises(DeviceTimeoutError):
        await session.async_fetch_still("/zx/missing.jpg", timeout=0.5)


async def _unconfirmed_siren(session: StationSession) -> None:
    outcome = await session.async_send_alarm(
        CMD_SET_DEVS_TONE_FILE, {"channel": 0, "time_out": 5}, channel=0, on=True
    )
    assert outcome is CommandOutcome.DELIVERED


@pytest.mark.parametrize(
    "operation", [_unanswered_still, _unconfirmed_siren], ids=["still", "siren-confirm"]
)
async def test_an_unanswered_request_leaves_the_asleep_clock_at_its_send(
    monkeypatch: pytest.MonkeyPatch,
    station: FakeStation,
    operation: Callable[[StationSession], Any],
) -> None:
    """A wait outside the command lock that ends without its answer (a still, an alarm frame)
    is no use of the link: the next operation finds an on-demand station probably asleep and
    remakes the link with a wake."""
    monkeypatch.setattr(session_module, "ON_DEMAND_ASLEEP_AFTER", 0.3)
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.05)  # the frame wait runs after it
    monkeypatch.setattr(session_module, "TONE_CONFIRM_TIMEOUT", 0.5)
    session = make_session(station, Provider(station), on_demand=True)
    await session.async_connect()
    await operation(session)
    assert session._probably_asleep()
    searches = station.searches
    await session.async_connect()
    assert station.searches == searches + 1  # remade with a wake
    await session.async_close()


async def test_probably_asleep_is_false_while_media_stream_is_open(station: FakeStation) -> None:
    provider = Provider(station)
    session = session_module.StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
    )
    await session.async_connect()

    session._last_used = time.monotonic() - (session_module.ON_DEMAND_ASLEEP_AFTER + 1)
    assert session._probably_asleep() is True

    session._media_slot.stream = cast("MediaStream", object())
    assert session._probably_asleep() is False

    session._media_slot.stream = None
    await session.async_close()


@pytest.mark.parametrize("rsa", [False, True], ids=["gcm", "rsa"])
async def test_async_get_sd_info_returns_and_keeps_storage(station: FakeStation, rsa: bool) -> None:
    """The answer is the command's data: kept as storage, never counted as a result."""
    session = make_rsa_session(station) if rsa else make_session(station, Provider(station))
    station.sd_info = (4, 8000, 2000)
    try:
        info = await session.async_get_sd_info()
        assert session.stats().receipts_by_code == {}
        assert info.disk is None
        assert info.external is None
        assert info.emmc is not None
        assert info.emmc.used_percent == 75.0
        assert session.storage == info
    finally:
        await session.async_close()


async def test_async_get_sd_info_groups_the_status_with_the_grouping_passed(
    station: FakeStation,
) -> None:
    """The kept and announced record carry the caller's grouping, not the library's."""
    session = make_session(station, Provider(station))
    station.sd_info = (0, 8000, 2000)
    changes: list[StorageChanged] = []
    session.subscribe(lambda e: changes.append(e) if isinstance(e, StorageChanged) else None)
    try:
        info = await session.async_get_sd_info(group=lambda status: status + 7)
        assert info.emmc is not None
        assert (info.emmc.work_status, info.emmc.status_group) == (0, 7)
        assert session.storage == info
        assert changes == [StorageChanged(station_sn=SYNTHETIC.station_sn, storage=info)]
    finally:
        await session.async_close()


async def test_async_get_sd_info_emits_storage_changed(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    station.sd_info = (0, 8000, 2000)
    changes: list[StorageChanged] = []
    session.subscribe(lambda e: changes.append(e) if isinstance(e, StorageChanged) else None)
    try:
        info = await session.async_get_sd_info()
        assert changes == [StorageChanged(station_sn=SYNTHETIC.station_sn, storage=info)]
    finally:
        await session.async_close()


async def test_async_get_sd_info_raises_timeout_on_no_answer(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    station.sd_info = None
    try:
        with pytest.raises(DeviceTimeoutError, match=r"^no SDINFO_EX answer within 0\.3s$"):
            await session.async_get_sd_info(timeout=0.3)
    finally:
        await session.async_close()


async def test_a_resent_sd_info_query_names_the_whole_wait(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "SD_INFO_RESEND", 0.2)
    station.sd_info = None
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with pytest.raises(DeviceTimeoutError, match=r"^no SDINFO_EX answer within 0\.5s$"):
            await session.async_get_sd_info(timeout=0.5)
        assert station.sd_info_queries >= 2
    finally:
        await session.async_close()


async def test_an_unanswered_sd_info_query_stops_resending_at_its_timeout(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resent every SD_INFO_RESEND until SD_INFO_TIMEOUT: queries at 0, 0.2 and 0.4 s,
    none after the deadline and no wait past it."""
    monkeypatch.setattr(session_module, "SD_INFO_RESEND", 0.2)
    monkeypatch.setattr(session_module, "SD_INFO_TIMEOUT", 0.55)
    station.sd_info = None
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        started = time.monotonic()
        with pytest.raises(DeviceTimeoutError, match=r"^no SDINFO_EX answer within 0\.55s$"):
            await session.async_get_sd_info()
        elapsed = time.monotonic() - started
        assert station.sd_info_queries == 3
        assert elapsed < 0.55 + 0.15  # no further resend period
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    "answer", [(4, 0, 0), (0, 0, 0), (22, 8000, 3000)], ids=["no-card", "zero", "corrupted"]
)
async def test_an_sd_info_answer_that_is_not_usable_ends_the_query_at_once(
    station: FakeStation, answer: tuple[int, int, int]
) -> None:
    """Any 12-byte answer is the result: no resend, no wait for the timeout."""
    station.sd_info = answer
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        started = time.monotonic()
        info = await session.async_get_sd_info(timeout=10.0)
        elapsed = time.monotonic() - started
        assert elapsed < session_module.SD_INFO_RESEND / 2
        assert station.sd_info_queries == 1
        assert info.emmc is not None
        assert info.emmc.work_status == answer[0]
        assert info.emmc.usable is False
        assert session.storage == info
    finally:
        await session.async_close()


async def test_a_short_sd_info_frame_is_not_an_answer(station: FakeStation) -> None:
    station.sd_info = (0, 7140)
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.async_get_sd_info(timeout=0.3)
        assert session.storage is None
    finally:
        await session.async_close()


async def test_a_session_key_that_is_not_printable_runs_the_gcm_session(
    station: FakeStation,
) -> None:
    """Version 8 with 32 session-key bytes outside printable ASCII: the handshake takes
    them as the GCM key, and commands and the parameter dump run under it."""
    station.session_key = bytes(range(0xE0, 0x100))
    station.reply_to_settings = True
    session = make_session(station, Provider(station))
    try:
        dump = await session.async_get_params()
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}
        )
        stats = session.stats()
    finally:
        await session.async_close()
    assert not session.rsa_session
    assert dump.station == station.params[STATION_CHANNEL]
    assert outcome is CommandOutcome.APPLIED
    assert [o["cmd"] for o in station.received] == [1277]
    assert stats.handshake_failures == 0
    assert stats.conn_init_version == 8


class RsaProvider:
    """Credentials of a station answering the RSA CONN_INIT: its RSA key, or none.

    ``bad_key`` serves an unparsable ``private_key`` (the cloud lowercases the base64
    on some accounts); ``cached_rsa_key`` False serves none until a refresh (a cache
    that predates the RSA key); ``cooldown`` refuses a refresh as the cloud client's
    cooldown does; ``calls`` records each ``refresh`` flag asked, ``options`` the other
    keywords of each call.
    """

    def __init__(
        self,
        station: FakeStation,
        *,
        rsa_key: bool = True,
        bad_key: bool = False,
        cached_rsa_key: bool = True,
        cooldown: bool = False,
    ) -> None:
        self.station = station
        self.rsa_key = rsa_key
        self.bad_key = bad_key
        self.cached_rsa_key = cached_rsa_key
        self.cooldown = cooldown
        self.calls: list[bool] = []
        self.options: list[dict[str, bool]] = []

    async def __call__(
        self, *, refresh: bool, cipher_id: int | None = None, **options: bool
    ) -> P2PCredentials:
        self.calls.append(refresh)
        self.options.append(options)
        if refresh and self.cooldown:
            raise RefreshCooldownError("cipher refresh on cooldown", retry_after=60.0)
        if not self.rsa_key or not (refresh or self.cached_rsa_key):
            rsa_key = None
        elif self.bad_key:
            rsa_key = self.station.rsa_private_key_pem.lower()  # lowercased = unparsable
        else:
            rsa_key = self.station.rsa_private_key_pem
        named = self.station.cipher_id if cipher_id is None else cipher_id
        return P2PCredentials(
            SYNTHETIC.account_id, "user", "", cipher_id=named, rsa_private_key=rsa_key
        )


def make_rsa_session(
    station: FakeStation, provider: CredentialProvider | None = None, **kwargs: Any
) -> StationSession:
    """A session to ``station`` answering the RSA CONN_INIT (version 1)."""
    station.conn_init_version = 1
    return StationSession(
        SYNTHETIC.station_sn,
        provider or RsaProvider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        **kwargs,
    )


@pytest.mark.parametrize("encryption", [0, 1])
async def test_an_rsa_conn_init_runs_the_session_under_its_aes_key(
    station: FakeStation, encryption: int
) -> None:
    """Version 1: the RSA-wrapped 16-character key, then every frame AES-128-ECB under it.

    The reply is read clear (encryption type 0) or ECB under the static key (1); the
    fake decodes a client frame under the session key only when it is tagged type 2.
    """
    station.conn_init_version = 1
    station.conn_init_encryption = encryption
    station.reply_to_settings = True
    session = StationSession(
        SYNTHETIC.station_sn, RsaProvider(station), host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_connect()
        assert session.rsa_session
        dump = await session.async_get_params()
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}
        )
        stats = session.stats()
    finally:
        await session.async_close()
    assert dump.station == station.params[STATION_CHANNEL]
    assert outcome is CommandOutcome.APPLIED
    assert [o["cmd"] for o in station.received] == [1277]
    assert stats.receipts_by_code == {"0": 2}  # the query's and the command's, in clear
    assert (stats.dropped_undecodable, stats.ecb_state_refused) == (0, 0)
    assert (stats.conn_init_version, stats.cipher_id) == (1, station.cipher_id)


async def test_an_rsa_sessions_receipt_result_is_bound_by_its_slot_not_its_channel(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On an RSA session a ``receipt_result`` request takes the result of its own send
    whatever channel the frame's byte 2 names (a GCM session would skip it)."""
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.5)
    station.receipt_channel = STATION_HEADER_CHANNEL
    session = make_rsa_session(station)
    try:
        async with asyncio.timeout(3):
            outcome = await session.async_send_command(
                1826, channel=3, timeout=0.5, receipt_result=True
            )
        assert session.rsa_session
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.DELIVERED


@pytest.mark.parametrize("command_channel", [0, -1])
async def test_a_receipt_result_to_the_station_takes_the_receipt_naming_its_header_channel(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, command_channel: int
) -> None:
    """On a GCM session a ``receipt_result`` request to the station itself goes out on
    the session's command channel (-1 as 255) and takes the receipt naming that channel;
    with the receipts naming another channel it has none."""
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.3)
    session = make_session(station, Provider(station), command_channel=command_channel)
    try:
        async with asyncio.timeout(3):
            outcome = await session.async_send_command(1826, timeout=0.3, receipt_result=True)
            station.receipt_channel = 3
            with pytest.raises(CommandNotAppliedError, match="without the station's receipt"):
                await session.async_send_command(1826, timeout=0.3, receipt_result=True)
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.DELIVERED
    assert [ch for t, ch in station.received_frame_headers if t == FrameType.CMD_TRANSFER] == [
        command_channel & 0xFF
    ] * 2


@pytest.mark.parametrize("tag", [FrameCipher.ECB, FrameCipher.GCM, 0x05])
async def test_an_rsa_session_takes_clear_state_but_authenticates_no_clear_push(
    station: FakeStation, tag: int
) -> None:
    """On an RSA session a clear parameter dump under the ECB tag is taken; under another
    tag it names no key and is not decoded. A clear push is never authenticated."""
    session = make_rsa_session(station)
    events: list[Event] = []
    session.subscribe(events.append)
    clear = bytes([tag, 0, 0xFF, FRAME_PLAIN, 0, 0])
    dump = {"params": [{"dev_type": 255, "param_type": 1224, "param_value": "63"}]}
    inner = {"msg_type": 18, "event_type": 3104, "device_sn": SYNTHETIC.camera_sn, "channel": 0}
    push = {"cmd": 2037, "payload": json.dumps(inner)}
    try:
        await session.async_get_params()
        for ftype, body in ((FrameType.PARAM_NOTIFY, dump), (FrameType.NOTIFY_PAYLOAD, push)):
            station.send_frame(
                ftype, json.dumps(body).encode(), cipher=0, channel=1, subheader=clear
            )
        station.push_camera_event()  # under the session key, after the clear frames
        await wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))
    finally:
        await session.async_close()
    taken = tag == FrameCipher.ECB
    assert (session.params.get((STATION_CHANNEL, 1224)) == "63") is taken
    assert ("clear" in session.stats().state_frames_by_encryption) is taken
    assert session.ecb_state_refused == 0
    pushes = [e for e in events if isinstance(e, SecurityEvent)]
    assert not any(e.authenticated for e in pushes if e.event_type == 3104)
    assert all(e.frame_cipher is FrameCipher.ECB for e in pushes)


async def test_a_push_under_the_rsa_session_key_is_authenticated(station: FakeStation) -> None:
    session = make_rsa_session(station)
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_connect()
        station.push_camera_event()
        await wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))
    finally:
        await session.async_close()
    push = next(e for e in events if isinstance(e, SecurityEvent))
    assert (push.frame_cipher, push.session_ecb, push.authenticated) == (
        FrameCipher.ECB,
        True,
        True,
    )


def state_station(station: FakeStation, encryption: str) -> FakeStation:
    """``station`` as an RSA station that sends its state (parameter dump, guard-mode
    report, alarm frames) under ``encryption``: ``"clear"``, ``"type1"`` (the fixed
    static key) or ``"type2"`` (its session key)."""
    if encryption == "clear":
        station.station_encryption = FRAME_PLAIN
    elif encryption == "type1":
        station.params_cipher = station.state_cipher = FrameCipher.ECB
    return station


_RSA_TYPES = {"clear": FRAME_PLAIN, "type1": FRAME_STATIC_ECB, "type2": FRAME_SESSION_ECB}
"""The encryption type (subheader byte 3) of each :func:`state_station` encryption."""


def _messages(caplog: pytest.LogCaptureFixture, text: str) -> list[str]:
    return [r.getMessage() for r in caplog.records if text in r.getMessage()]


@pytest.mark.parametrize(
    ("encryption", "logged_as"),
    [("clear", "in clear"), ("type1", "under the fixed key"), ("type2", None)],
)
async def test_an_rsa_session_takes_state_under_any_encryption(
    station: FakeStation,
    encryption: str,
    logged_as: str | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A parameter dump, a guard-mode report and an alarm frame are taken in clear and
    under either key; only the session key authenticates them. Unauthenticated state is
    logged at INFO once per frame type. A frame that does not decode is dropped."""
    caplog.set_level(logging.INFO, logger=session_module.__name__)
    state_station(station, encryption).params[255][1224] = "63"
    session = make_rsa_session(station)
    cipher = station.state_cipher
    undecodable = bytes([FrameCipher.ECB, 0, 0xFF, _RSA_TYPES[encryption], 0, 0])
    try:
        dump = await session.async_get_params()
        for _ in range(2):
            station.send_alarm_mode(GuardMode.HOME, cipher=cipher)
            station.send_alarm_frame(FrameType.LIGHT_NOTIFY, 1, channel=1, cipher=cipher)
        station.send_frame(FrameType.PARAM_NOTIFY, b"\x01" * 33, cipher=0, subheader=undecodable)
        light = bytes([FrameCipher.ECB, 0, 3, _RSA_TYPES[encryption], 0, 0])
        station.send_frame(
            FrameType.LIGHT_NOTIFY, b"\x01" * 3, cipher=0, channel=2, subheader=light
        )
        await wait_until(lambda: session.stats().dropped_undecodable == 2)
        stats = session.stats()
    finally:
        await session.async_close()
    assert dump.station == station.params[STATION_CHANNEL]
    assert (session.guard_mode, session.params[(1, 1400)]) == (GuardMode.HOME, "1")
    assert (3, 1400) not in session.params
    assert stats.state_frames_by_encryption == {encryption: len(station.params) + 4}
    assert (stats.state_authenticated, stats.ecb_state_refused) == (logged_as is None, 0)
    logged = _messages(caplog, "(unauthenticated), taken as the eufy app does")
    expected = (
        []
        if logged_as is None
        else [
            f"{session._log_name}: station state 0x{t:04x} arrived {logged_as} "
            "(unauthenticated), taken as the eufy app does"
            for t in (0x044F, 0x047F, 0x0578)
        ]
    )
    assert sorted(logged) == sorted(expected)


async def test_an_rsa_session_reads_another_encryption_type_under_the_static_key(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """An ECB-tagged state frame of an unknown encryption type decodes under the static
    key, unauthenticated; a GCM-tagged one names no key an RSA session holds."""
    caplog.set_level(logging.INFO, logger=session_module.__name__)
    session = make_rsa_session(station)
    light = ecb_encrypt(station.static_key, struct.pack("<I", 1) + bytes(12))
    try:
        await session.async_get_params()
        for tag, channel in ((FrameCipher.GCM, 3), (FrameCipher.ECB, 2)):
            station.send_frame(
                FrameType.LIGHT_NOTIFY,
                light,
                cipher=0,
                channel=2,
                subheader=bytes([tag, 0, channel, 3, 0, 0]),
            )
        await wait_until(lambda: (2, 1400) in session.params)
        stats = session.stats()
    finally:
        await session.async_close()
    assert (3, 1400) not in session.params
    assert stats.state_frames_by_encryption["other"] == 1
    assert stats.state_authenticated is True  # the dump came under the session key
    assert _messages(caplog, "0x0578 arrived under an unknown encryption type")


@pytest.mark.parametrize("current", [False, True], ids=["change", "already-in-mode"])
@pytest.mark.parametrize("encryption", ["clear", "type1"])
async def test_unauthenticated_state_confirms_an_arm_and_a_disarm(
    station: FakeStation,
    encryption: str,
    current: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A mode report, or a read-back, in clear or under the fixed key confirms an arm
    and a disarm, as the eufy app takes it."""
    monkeypatch.setattr(session_module, "MODE_REPORT_GRACE", 0.2)
    state_station(station, encryption)
    if current:
        station.guard_mode = GuardMode.HOME  # silent: the read-back confirms it
        station.params[255][1224] = "1"
    session = make_rsa_session(station)
    try:
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=1.0)
        disarmed = await session.async_set_guard_mode(GuardMode.DISARMED, timeout=1.0)
        stats = session.stats()
    finally:
        await session.async_close()
    assert (armed, disarmed) == (GuardMode.HOME, GuardMode.DISARMED)
    assert station.guard_mode == session.guard_mode == GuardMode.DISARMED
    assert set(stats.state_frames_by_encryption) == {encryption}
    assert stats.state_authenticated is False


@pytest.mark.parametrize("encryption", ["clear", "type1"])
async def test_an_unauthenticated_tone_frame_confirms_a_siren(
    station: FakeStation, encryption: str
) -> None:
    state_station(station, encryption).tone_frames = True
    session = make_rsa_session(station)
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        outcome = await session.async_set_tone_file(30, timeout=0.5)
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.APPLIED
    assert [e.alarming for e in events if isinstance(e, AlarmChanged)] == [True]


def _rsa_frame(
    station: FakeStation, encryption: int, body: bytes, *, ftype: int = FrameType.CMD_TRANSFER
) -> Frame:
    """A frame of an RSA session: ``body`` under ``encryption``, its block-aligned prefix
    only (0 clear, 1 the static key, 2 the session key)."""
    keys = {FRAME_STATIC_ECB: station.static_key, FRAME_SESSION_ECB: RSA_SESSION_KEY}
    key = keys.get(encryption)
    aligned = len(body) // 16 * 16
    wire = body if key is None else ecb_encrypt(key, body[:aligned]) + body[aligned:]
    return Frame(
        type=ftype, subheader=bytes([FrameCipher.ECB, 0, 0, encryption, 1, 0]), payload=wire
    )


def _result_frame(encryption: int, payload: bytes, *, ftype: int = FrameType.CMD_TRANSFER) -> Frame:
    """An RSA station's channel-0 reply as sent: ``payload`` as is, ``encryption`` in
    subheader byte 3."""
    return Frame(
        type=ftype, subheader=bytes([FrameCipher.ECB, 0, 0, encryption, 1, 0]), payload=payload
    )


def _sent(session: StationSession, ftype: int, *, ago: float = 0.0) -> None:
    """Mark a send of ``ftype`` awaiting its result, ``ago`` seconds back."""
    due = time.monotonic() - ago + session_module.RSA_RESULT_WINDOW
    session._p2p._result_slot += 1
    session._p2p._results_due.setdefault(ftype, []).append((due, session._p2p._result_slot))


_NOT_HANDLED = struct.pack("<i", RECEIPT_NOT_HANDLED)
_NOISE = bytes(range(1, 129))
"""128 bytes that are not zero: the data area a T8414 sends after the code."""


@pytest.mark.parametrize(
    ("encryption", "tail", "code"),
    [
        (FRAME_PLAIN, bytes(128), 0),
        (FRAME_PLAIN, _NOISE, 0),
        (FRAME_STATIC_ECB, b'{"cmd":1350}' + bytes(116), -1),
        (FRAME_STATIC_ECB, ecb_encrypt(bytes(range(16)), bytes(128)), 0),
        (FRAME_SESSION_ECB, ecb_encrypt(RSA_SESSION_KEY, bytes(128)), 5),
        (FRAME_PLAIN, bytes(32), RECEIPT_NOT_HANDLED),  # a T8170's 36 bytes
        (FRAME_STATIC_ECB, b"", -1),  # the code alone
        (3, _NOISE, 7),  # an encryption type that names no key
    ],
    ids=["zero", "noise", "json-tail", "fixed-key-tail", "session-key-tail", "36", "4", "type-3"],
)
async def test_an_rsa_session_reads_a_result_in_clear_as_the_app_does(
    station: FakeStation, encryption: int, tail: bytes, code: int
) -> None:
    """The reply to a send is its code in clear at payload[0:4], whatever the encryption
    type and the bytes after it; never JSON, never undecodable."""
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        _sent(session, FrameType.CMD_TRANSFER)
        inbound = Inbound(0, _result_frame(encryption, struct.pack("<i", code) + tail), session)
        assert inbound.receipt() == code
        assert inbound.json() is None
        assert session.stats().dropped_undecodable == 0
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    ("channel", "ftype", "length", "ago"),
    [
        (1, FrameType.CMD_TRANSFER, 132, 0.0),  # not the request channel
        (0, FrameType.DOORBELL_PAYLOAD, 132, 0.0),  # a type not sent
        (0, FrameType.CMD_TRANSFER, 132, session_module.RSA_RESULT_WINDOW + 1.0),  # too late
    ],
    ids=["channel-1", "other-type", "expired"],
)
async def test_an_rsa_session_reads_no_result_from_another_frame(
    station: FakeStation, channel: int, ftype: int, length: int, ago: float
) -> None:
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        _sent(session, FrameType.CMD_TRANSFER, ago=ago)
        frame = _result_frame(FRAME_PLAIN, bytes(length), ftype=ftype)
        assert Inbound(channel, frame, session).receipt() is None
    finally:
        await session.async_close()


async def test_an_rsa_reply_too_long_for_a_result_leaves_the_send_its_own(
    station: FakeStation,
) -> None:
    """A channel-0 frame of a sent type longer than 132 bytes is no result and does not
    take the send's slot: the send's real result after it still answers it."""
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        _sent(session, FrameType.CMD_TRANSFER)
        slot = session._p2p._result_slot
        long = _result_frame(FRAME_PLAIN, bytes(RECEIPT_LEN + 1))
        assert Inbound(0, long, session).receipt() is None
        result = Inbound(0, _result_frame(FRAME_PLAIN, _NOT_HANDLED + bytes(32)), session)
        assert (result.receipt(), result.result_slot()) == (RECEIPT_NOT_HANDLED, slot)
    finally:
        await session.async_close()


async def test_a_new_connection_forgets_the_sends_awaiting_results(
    station: FakeStation,
) -> None:
    session = make_rsa_session(station)
    try:
        _sent(session, FrameType.CMD_TRANSFER)  # left from an earlier connection
        await session.async_connect()
        frame = _result_frame(FRAME_PLAIN, bytes(132))
        assert Inbound(0, frame, session).receipt() is None
    finally:
        await session.async_close()


async def test_an_rsa_send_takes_one_result_and_leaves_notifies_alone(
    station: FakeStation,
) -> None:
    """Each send takes the first reply of its type; the next frame of that type, with no
    send waiting, is decoded as JSON like any other frame."""
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        _sent(session, FrameType.CMD_TRANSFER)
        first = _result_frame(FRAME_STATIC_ECB, struct.pack("<i", 0) + _NOISE)
        assert Inbound(0, first, session).receipt() == 0
        notify = _rsa_frame(station, FRAME_STATIC_ECB, b'{"cmd":1350,"code":0}'.ljust(32))
        inbound = Inbound(0, notify, session)
        assert inbound.receipt() is None
        assert inbound.json() == {"cmd": 1350, "code": 0}
    finally:
        await session.async_close()


async def test_an_rsa_session_forgets_only_the_send_given_up(station: FakeStation) -> None:
    """A send whose result is no longer awaited leaves the queue of its frame type: the
    next results go to the sends before and after it, and other types keep theirs."""
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        for _ in range(3):
            _sent(session, FrameType.CMD_TRANSFER)
        _sent(session, FrameType.STOP_REALTIME_MEDIA)
        first, given_up, last, other = range(
            session._p2p._result_slot - 3, session._p2p._result_slot + 1
        )
        session._forget_result_due(FrameType.CMD_TRANSFER, given_up)
        results = [
            Inbound(0, _result_frame(FRAME_PLAIN, bytes(4), ftype=ftype), session).result_slot()
            for ftype in (
                FrameType.CMD_TRANSFER,
                FrameType.CMD_TRANSFER,
                FrameType.STOP_REALTIME_MEDIA,
            )
        ]
        assert results == [first, last, other]
    finally:
        await session.async_close()


async def test_a_gcm_session_keeps_its_receipt_rule(station: FakeStation) -> None:
    """A GCM session takes only a GCM-tagged channel-0 frame of up to 132 bytes as a
    receipt, its code the clear int32 whatever the bytes after it."""
    station.conn_init_version = CONN_INIT_ECC_VERSION
    gcm = make_session(station, Provider(station))
    try:
        await gcm.async_connect()
        for encryption in (FRAME_PLAIN, FRAME_STATIC_ECB):
            frame = _rsa_frame(station, encryption, bytes(132))
            assert Inbound(0, frame, gcm).receipt() is None
            assert gcm._decode_json(frame) is None
        assert gcm.stats().dropped_undecodable == 2  # decoded as ECB, not skipped as receipts
        receipt = Frame(
            type=FrameType.CMD_TRANSFER,
            subheader=bytes([FrameCipher.GCM, 0, 0, 0, 1, 0]),
            payload=bytes(132),
        )
        noisy = Frame(type=receipt.type, subheader=receipt.subheader, payload=bytes(4) + _NOISE)
        assert Inbound(0, receipt, gcm).receipt() == 0
        assert Inbound(0, noisy, gcm).receipt() == 0
        assert Inbound(2, noisy, gcm).receipt() is None
    finally:
        await gcm.async_close()


@pytest.mark.parametrize("encryption", [FRAME_PLAIN, FRAME_STATIC_ECB, FRAME_SESSION_ECB])
async def test_an_rsa_session_reads_playback_end_under_any_encryption(
    station: FakeStation, encryption: int
) -> None:
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        frame = _rsa_frame(
            station, encryption, struct.pack("<I", 2) + bytes(12), ftype=FrameType.RECORD_PLAY_CTRL
        )
        stream, dispatch = _started_recording(session)
        dispatch(frame)
        assert stream.closed
    finally:
        await session.async_close()


@pytest.mark.parametrize("encryption", [FRAME_PLAIN, FRAME_STATIC_ECB, FRAME_SESSION_ECB])
@pytest.mark.parametrize("tail", [None, _NOISE], ids=["zero-area", "noise"])
async def test_an_rsa_session_takes_command_results_in_clear(
    station: FakeStation,
    encryption: int,
    tail: bytes | None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Results with the code in clear confirm, refuse and count whatever the encryption
    type and tail; none is counted undecodable. One DEBUG line per result."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    station.answer_encryption = encryption
    station.answer_tail = tail
    station.reply_to_settings = True
    station.refused_commands = {1276: -1}
    session = make_rsa_session(station)
    try:
        await session.async_get_params()
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}
        )
        with pytest.raises(CommandRejectedError) as err:
            await session.async_send_command(1276, channel=0, payload={}, timeout=1.0)
        reply = await session.async_run_recipe(goto_preset(2), timeout=1.0)
        await session.async_send_string_command(1215, "JST-9|1.1307", channel=0, timeout=1.0)
        written = await session.async_send_json_frame(
            1256, lambda account: json.dumps({"account_id": account}).encode(), timeout=1.0
        )
        stats = session.stats()
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.APPLIED
    assert err.value.code == -1
    assert reply.outcome is CommandOutcome.DELIVERED  # the 1700 recipe's result
    assert station.preset_gotos == [2]
    assert written
    assert station.params[0][1215] == "JST-9|1.1307"
    assert stats.receipts_by_code == {"0": 5, "-1": 1}
    assert stats.dropped_undecodable == 0
    label = "zero" if tail is None and encryption == FRAME_PLAIN else "nonzero"
    lines = _messages(caplog, "result 0x06a4")
    assert lines == [
        f"{session._log_name}: result 0x06a4 ch0 enc{encryption} len 132: code 0 TAKEN, tail {label}"
    ]
    assert _messages(caplog, f"rx frame 0x06a4 ch0 v1 enc{encryption} (132 bytes)")


def _standalone_gcm_session(station: FakeStation, *, length: int, noise: bool) -> StationSession:
    """A GCM session to ``station`` as a standalone camera whose receipts are ``length``
    bytes, the bytes after the code filled (``noise``) or zero."""

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    station.serial = "T8170P2000054321"
    station.static_key = static_key("T8170P2000054321", station.did)
    station.receipt_len = length
    station.answer_tail = _NOISE[: length - 4] if noise else None
    return StationSession(
        "T8170P2000054321", provider, host="127.0.0.1", port=station.discovery_port
    )


@pytest.mark.parametrize("length", [STANDALONE_RECEIPT_LEN, RECEIPT_LEN])
@pytest.mark.parametrize("noise", [False, True], ids=["zero-area", "noise"])
async def test_a_gcm_session_takes_receipts_whatever_their_data_area(
    station: FakeStation,
    length: int,
    noise: bool,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A GCM receipt's code answers its command whether or not the bytes after the code
    are zero, as the eufy app reads every channel-0 result: two pan/tilt steps in a row,
    a busy refusal and the parameter query each take their receipt, none is counted
    undecodable, and each 1700 receipt gets one DEBUG line naming its tail."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    session = _standalone_gcm_session(station, length=length, noise=noise)
    try:
        await session.async_get_params()
        first = await session.async_run_recipe(pan_tilt(PanTilt.LEFT), timeout=1.0)
        second = await session.async_run_recipe(pan_tilt(PanTilt.LEFT), timeout=1.0)
        monkeypatch.setattr(station, "doorbell_receipt_code", lambda: 1)
        with pytest.raises(CommandRejectedError) as err:
            await session.async_run_recipe(pan_tilt(PanTilt.UP), timeout=1.0)
        stats = session.stats()
    finally:
        await session.async_close()
    assert (first.outcome, second.outcome) == (CommandOutcome.DELIVERED,) * 2
    assert station.pan_tilts == [PanTilt.LEFT, PanTilt.LEFT]
    assert err.value.code == 1
    # the query's, two steps, the busy refusal and its one resend's
    assert stats.receipts_by_code == {"0": 3, "1": 2}
    assert stats.dropped_undecodable == 0
    label = "nonzero" if noise else "zero"
    name = session._log_name
    busy = f"{name}: result 0x06a4 ch0 enc0 len {length}: code 1 {RECEIPT_CODES.get(1, '')}, "
    assert _messages(caplog, "result 0x06a4") == [
        f"{name}: result 0x06a4 ch0 enc0 len {length}: code 0 TAKEN, tail {label}",
        f"{name}: result 0x06a4 ch0 enc0 len {length}: code 0 TAKEN, tail {label}",
        f"{busy}tail {label}",
        f"{busy}tail {label}",
    ]


async def test_a_receipt_sized_notify_off_the_request_channel_is_decrypted(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """Only a channel-0 frame is a receipt: a GCM notify on channel 2 whose body has a
    receipt's length is decrypted and answers its request."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    point: dict[str, Any] = {"index": 1, "enable": 1, "pad": ""}
    notify = {"cmd": 6034, "payload": {"points": [point]}}
    # the fake seals JSON + 2 NULs behind a 28-byte GCM header
    point["pad"] = "x" * (RECEIPT_LEN - 28 - 2 - len(json.dumps(notify)))
    station.preset_points = [point]
    session = _standalone_gcm_session(station, length=RECEIPT_LEN, noise=True)
    try:
        await session.async_start()
        reply = await session.async_run_recipe(query_preset_positions(), timeout=1.0)
    finally:
        await session.async_close()
    assert reply.outcome is CommandOutcome.APPLIED
    assert reply.payload == {"points": [point]}
    assert _messages(caplog, f"rx frame 0x0547 ch2 v8 enc8 ({RECEIPT_LEN} bytes)")


@pytest.mark.parametrize("length", RESULT_LENGTHS)
@pytest.mark.parametrize("cipher", ["gcm", "rsa"])
async def test_a_command_takes_a_result_of_any_length_the_app_reads(
    station: FakeStation, cipher: str, length: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On either session cipher a channel-0 result of up to 132 bytes answers its 1700
    recipe with its code (code 0x1FF here): a body shorter than the code carries its low
    bytes, the rest 0, so an empty one is 0 and a 1-byte one 0xFF; a longer body answers
    nothing and the recipe times out."""
    if cipher == "gcm":
        session = _standalone_gcm_session(station, length=RECEIPT_LEN, noise=True)
    else:
        station.answer_encryption = FRAME_PLAIN
        session = make_rsa_session(station)
    station.receipt_len = length
    station.answer_tail = (_NOISE + _NOISE)[: length - 4] if length > 4 else None
    monkeypatch.setattr(station, "doorbell_receipt_code", lambda: 0x1FF)
    expected = {0: 0, 1: 0xFF}.get(length, 0x1FF)
    try:
        await session.async_connect()
        if length > RECEIPT_LEN:
            with pytest.raises(DeviceTimeoutError):
                await session.async_run_recipe(goto_preset(2), timeout=0.3)
        elif expected == 0:
            reply = await session.async_run_recipe(goto_preset(2), timeout=1.0)
            assert reply.outcome is CommandOutcome.DELIVERED
        else:
            with pytest.raises(CommandRejectedError) as err:
                await session.async_run_recipe(goto_preset(2), timeout=1.0)
            assert err.value.code == expected
        stats = session.stats()
    finally:
        await session.async_close()
    if expected != 0:  # the 1700 result, counted by its code once, or not at all
        assert stats.receipts_by_code.get(str(expected), 0) == (length <= RECEIPT_LEN)


_BUSY_PATHS: dict[str, tuple[Callable[[FakeStation, int], None], Any, Any]] = {
    # path → (make the station answer ``code``, send once, count what the station got)
    "recipe": (
        lambda st, code: setattr(st, "doorbell_receipt_code", lambda: code),
        lambda s: s.async_run_recipe(goto_preset(2), timeout=1.0),
        lambda st: len(st.doorbell_payloads),
    ),
    "notify-recipe": (
        lambda st, code: st.refused_commands.update({9999: code}),
        lambda s: s.async_run_recipe(
            Recipe(
                identifier="probe",
                cmd=RecipeCommand.SET_PAYLOAD,
                sub_cmd=9999,
                notify_cmd=9999,
                result_from=ResultFrom.NOTIFY,
            ),
            timeout=1.0,
        ),
        lambda st: sum(o.get("cmd") == 9999 for o in st.received),
    ),
    "command": (
        lambda st, code: st.refused_commands.update({1214: code}),
        lambda s: s.async_send_command(1214, payload={"value": 1}, timeout=1.0),
        lambda st: sum(o.get("cmd") == 1214 for o in st.received),
    ),
    "arm": (
        lambda st, code: st.refused_commands.update({1224: code}),
        lambda s: s.async_set_guard_mode(GuardMode.HOME, timeout=1.0),
        lambda st: sum(o.get("cmd") == 1224 for o in st.received),
    ),
    "arm-scalar": (
        lambda st, code: st.refused_scalars.update({1224: code}),
        lambda s: s.async_set_guard_mode(GuardMode.HOME, timeout=1.0, scalar=True),
        lambda st: sum(t == 1224 for t, _, _ in st.ecb_received),
    ),
    "scalar": (
        lambda st, code: st.refused_scalars.update({1400: code}),
        lambda s: s.async_send_ecb_scalar(1400, 1, channel=0, timeout=1.0),
        lambda st: sum(t == 1400 for t, _, _ in st.ecb_received),
    ),
    "string": (
        lambda st, code: st.refused_commands.update({1215: code}),
        lambda s: s.async_send_string_command(1215, "JST-9|1.1307", channel=0, timeout=1.0),
        lambda st: len(st.string_commands_received),
    ),
    "json-frame": (
        lambda st, code: setattr(st, "config_receipt_code", code),
        lambda s: s.async_send_json_frame(
            1256, lambda account: json.dumps({"account_id": account}).encode(), timeout=1.0
        ),
        lambda st: len(st.config_frames_received),
    ),
}


@pytest.mark.parametrize("path", list(_BUSY_PATHS))
@pytest.mark.parametrize(("code", "sends"), [(1, 2), (20, 2), (21, 1), (-1, 1)])
async def test_a_busy_result_is_sent_once_more_on_every_command_path(
    station: FakeStation, path: str, code: int, sends: int
) -> None:
    """A channel-0 result of 1 to 20 sends the command once more at once, as the eufy app
    resends such a request, and the second answer is final; any other code ends it."""
    answer, send, count = _BUSY_PATHS[path]
    answer(station, code)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with pytest.raises(CommandRejectedError) as err:
            await send(session)
    finally:
        await session.async_close()
    assert (err.value.code, err.value.from_result) == (code, True)
    assert err.value.__context__ is None  # the caller sees the final answer alone
    assert count(station) == sends


class _BusyOnce(dict[int, int]):
    """A refusal table whose every entry answers its command once."""

    def get(self, key: int, default: int | None = None) -> int | None:  # type: ignore[override]
        return self.pop(key) if key in self else default


def _busy_first_doorbell(st: FakeStation) -> None:
    answers = iter([1])
    st.doorbell_receipt_code = lambda: next(answers, 0)  # type: ignore[method-assign]


def _busy_first_config(st: FakeStation) -> None:
    real = st._on_config_frame
    answers = iter([1])

    def once(ftype: int, obj: dict[str, Any], plain: bytes) -> None:
        st.config_receipt_code = next(answers, 0)
        real(ftype, obj, plain)

    st._on_config_frame = once  # type: ignore[method-assign]


def _busy_first_notify(st: FakeStation) -> None:
    st.refused_commands = _BusyOnce({9999: 1})
    st.reply_to_settings = True  # the notify that answers the recipe


def _notify_write(value: int) -> Recipe:
    return Recipe(
        identifier="probe",
        cmd=RecipeCommand.SET_PAYLOAD,
        sub_cmd=9999,
        params={"channel": 0, "value": value},
        notify_cmd=9999,
        result_from=ResultFrom.NOTIFY,
    )


def _json_value(plain: bytes) -> Any:
    return json.loads(plain.split(b"\0")[0])["value"]


def _config_body(value: int) -> Callable[[str], bytes]:
    return lambda account: json.dumps({"account_id": account, "value": value}).encode()


_ORDER_PATHS: dict[str, tuple[int, Callable[[FakeStation], None], Any, Any, Any]] = {
    # path → (busy frame type, answer the first send busy, write v, sent values, stored)
    "recipe": (
        FrameType.DOORBELL_PAYLOAD,
        _busy_first_doorbell,
        lambda s, v: s.async_run_recipe(goto_preset(v), timeout=1.0),
        lambda st: [o["data"]["value"] for o in st.doorbell_payloads],
        lambda st: st.preset_gotos[-1],
    ),
    "notify-recipe": (
        FrameType.CMD_TRANSFER,
        _busy_first_notify,
        lambda s, v: s.async_run_recipe(_notify_write(v), timeout=1.0),
        lambda st: [o["payload"]["value"] for o in st.received if o.get("cmd") == 9999],
        lambda st: int(st.params[0][9999]),
    ),
    "command": (
        FrameType.CMD_TRANSFER,
        lambda st: setattr(st, "refused_commands", _BusyOnce({1214: 1})),
        lambda s, v: s.async_send_command(1214, payload={"channel": 0, "value": v}, timeout=1.0),
        lambda st: [o["payload"]["value"] for o in st.received if o.get("cmd") == 1214],
        lambda st: int(st.params[0][1214]),
    ),
    "arm": (
        FrameType.CMD_TRANSFER,
        lambda st: setattr(st, "refused_commands", _BusyOnce({1224: 1})),
        lambda s, v: s.async_set_guard_mode(GuardMode(v), timeout=1.0),
        lambda st: [o["payload"]["mode_type"] for o in st.received if o.get("cmd") == 1224],
        lambda st: st.guard_mode,
    ),
    "arm-scalar": (
        CMD_SET_ARMING,
        lambda st: setattr(st, "refused_scalars", _BusyOnce({1224: 1})),
        lambda s, v: s.async_set_guard_mode(GuardMode(v), timeout=1.0, scalar=True),
        lambda st: [v for t, _, v in st.ecb_received if t == 1224],
        lambda st: st.guard_mode,
    ),
    "scalar": (
        1400,
        lambda st: setattr(st, "refused_scalars", _BusyOnce({1400: 1})),
        lambda s, v: s.async_send_ecb_scalar(1400, v, channel=0, timeout=1.0),
        lambda st: [v for t, _, v in st.ecb_received if t == 1400],
        lambda st: int(st.params[0][1400]),
    ),
    "string": (
        1215,
        lambda st: setattr(st, "refused_commands", _BusyOnce({1215: 1})),
        lambda s, v: s.async_send_string_command(1215, str(v), channel=0, timeout=1.0),
        lambda st: [int(v) for _, _, v in st.string_commands_received],
        lambda st: int(st.params[0][1215]),
    ),
    "json-frame": (
        1256,
        _busy_first_config,
        lambda s, v: s.async_send_json_frame(1256, _config_body(v), timeout=1.0),
        lambda st: [_json_value(b) for t, b in st.config_frames_received if t == 1256],
        lambda st: _json_value(base64.b64decode(st.stored_config[1256])),
    ),
}


@pytest.mark.parametrize("path", list(_ORDER_PATHS))
async def test_a_busy_resend_goes_out_before_a_queued_write(
    station: FakeStation, path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The busy resend is sent before a write queued behind it, as the eufy app keeps a
    request queued until its final answer: two writes of one setting, the first answered
    busy once, reach the station as the first, its resend, the second, and the second's
    value stays."""
    busy_type, busy_first, write, sent, stored = _ORDER_PATHS[path]
    first, second = (GuardMode.HOME, GuardMode.AWAY) if path.startswith("arm") else (50, 60)
    busy_first(station)
    real_send = station.send_frame

    def slow_busy(ftype: int, payload: bytes, **kwargs: Any) -> None:
        if ftype == busy_type and payload[:4] == struct.pack("<i", 1):
            # the busy answer comes once the second write is queued
            asyncio.get_running_loop().call_later(0.3, lambda: real_send(ftype, payload, **kwargs))
            return
        real_send(ftype, payload, **kwargs)

    monkeypatch.setattr(station, "send_frame", slow_busy)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        older = asyncio.create_task(write(session, first))
        await asyncio.sleep(0.05)
        newer = asyncio.create_task(write(session, second))
        await asyncio.gather(older, newer)
    finally:
        await session.async_close()
    assert sent(station) == [first, first, second]
    assert stored(station) == second


async def test_a_busy_resent_alarm_leaves_no_frame_waiter(station: FakeStation) -> None:
    """An alarm command answered busy once watches its alarm frame once, and nothing of
    that watch is left once it returns."""
    station.refused_commands = _BusyOnce({CMD_SET_DEVS_TONE_FILE: 1})
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        outcome = await session.async_send_alarm(
            CMD_SET_DEVS_TONE_FILE, {"channel": 0, "time_out": 5}, channel=0, on=True, timeout=0.3
        )
        waiters = (list(session._siren_waiters), list(session._tone_waiters))
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.DELIVERED
    assert sum(o.get("cmd") == CMD_SET_DEVS_TONE_FILE for o in station.received) == 2
    assert waiters == ([], [])


async def test_a_busy_result_after_the_apps_window_is_final(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The resend goes out only within 10 s of the command's start, as in the app."""
    monkeypatch.setattr(session_core, "RESULT_RESEND_WINDOW", 0.0)
    station.refused_scalars[1400] = 1
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with pytest.raises(CommandRejectedError):
            await session.async_send_ecb_scalar(1400, 1, channel=0, timeout=1.0)
    finally:
        await session.async_close()
    assert [t for t, _, _ in station.ecb_received] == [1400]


async def test_a_busy_results_window_counts_the_wait_for_the_command_lock(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The resend window runs from the call, the time queued for the command lock included,
    as the eufy app counts it from the request's creation."""
    monkeypatch.setattr(session_core, "RESULT_RESEND_WINDOW", 0.3)
    station.refused_commands = _BusyOnce({1214: 1})
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        async with session._op("held"):
            command = asyncio.create_task(
                session.async_send_command(1214, payload={"value": 1}, timeout=1.0)
            )
            await asyncio.sleep(0.4)
        with pytest.raises(CommandRejectedError) as rejected:
            await command
    finally:
        await session.async_close()
    assert rejected.value.code == 1
    assert sum(o.get("cmd") == 1214 for o in station.received) == 1


_REPLY_PATHS: dict[int, Callable[[StationSession], Any]] = {
    1214: lambda s: s.async_send_command(1214, payload={"value": 1}, timeout=1.0),
    # a schedule arm is decided by its reply, not by the mode report
    1224: lambda s: s.async_set_guard_mode(GuardMode.SCHEDULE, timeout=1.0),
}


@pytest.mark.parametrize("command", list(_REPLY_PATHS), ids=["command", "arm"])
async def test_a_busy_code_in_a_reply_body_is_not_resent(
    station: FakeStation, command: int
) -> None:
    """Only the command's channel-0 result is resent on; a code in its 0x0547 reply is
    the reply's, as the app's request client sees it."""
    station.reply_to_settings = True
    station.reply_codes[command] = 1
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with pytest.raises(CommandRejectedError) as err:
            await _REPLY_PATHS[command](session)
    finally:
        await session.async_close()
    assert (err.value.code, err.value.from_result) == (1, False)
    assert sum(o.get("cmd") == command for o in station.received) == 1


async def test_a_mode_report_naming_another_mode_is_not_resent(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A guard-mode report naming another mode than the one asked (Home, 1, inside the
    busy range) is the station's state, not the arm's result: raised, never resent."""
    station.arm_result_delay = 0.3  # the report comes first
    report = station.send_alarm_mode
    monkeypatch.setattr(station, "send_alarm_mode", lambda mode, **kw: report(GuardMode.HOME, **kw))
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        with pytest.raises(CommandRejectedError) as err:
            await session.async_set_guard_mode(GuardMode.DISARMED, timeout=1.0)
    finally:
        await session.async_close()
    assert (err.value.code, err.value.from_result) == (GuardMode.HOME, False)
    assert sum(o.get("cmd") == 1224 for o in station.received) == 1


async def test_a_resent_schedule_arm_reads_its_own_answer(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slot's mode report during the busy first send does not cut the resend's wait
    short: the resend waits for its own result, with no read-back."""
    monkeypatch.setattr(session_module, "MODE_REPORT_GRACE", 0.2)
    station.params[255] |= {1224: "0", 1151: "0"}
    station.refused_commands = _BusyOnce({1224: 1})
    station.arm_result_delay = 0.1
    real_send = station.send_frame

    def slow_busy(ftype: int, payload: bytes, **kwargs: Any) -> None:
        if ftype == FrameType.CMD_TRANSFER and payload[:4] == struct.pack("<i", 1):
            # a slot's report first, then the busy answer
            station.send_alarm_mode(GuardMode.HOME)
            asyncio.get_running_loop().call_later(0.5, lambda: real_send(ftype, payload, **kwargs))
            return
        real_send(ftype, payload, **kwargs)

    monkeypatch.setattr(station, "send_frame", slow_busy)
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params()
        queries = station.param_queries
        armed = await session.async_set_guard_mode(GuardMode.SCHEDULE, timeout=3.0)
    finally:
        await session.async_close()
    assert armed is GuardMode.SCHEDULE
    assert sum(o.get("cmd") == 1224 for o in station.received) == 2
    assert station.param_queries == queries


@pytest.mark.parametrize("late", [True, False], ids=["late-reply", "lost-reply"])
async def test_a_step_after_an_unanswered_one_takes_the_next_receipt_at_once(
    station: FakeStation, late: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Receipts carry no command id: after a step that got no receipt in time, the next
    step takes the next 1700 receipt at once, the first step's late one or its own, as
    the eufy app takes the first channel-0 frame of the sent type. Nothing is held back
    for the given-up step, so a lost receipt never costs the next step its timeout."""
    send_receipt = station.send_receipt
    held: list[int] = []

    def hold_first(
        ftype: int, code: int, *, dev_type: int | None = None, delay: float = 0.0
    ) -> None:
        if ftype == FrameType.DOORBELL_PAYLOAD and not station.pan_tilts:
            held.append(code)  # the first step's receipt: withheld
            return
        if ftype == FrameType.DOORBELL_PAYLOAD and late and held:
            send_receipt(ftype, held.pop(), dev_type=dev_type)
        send_receipt(ftype, code, dev_type=dev_type, delay=delay)

    monkeypatch.setattr(station, "send_receipt", hold_first)
    session = _standalone_gcm_session(station, length=STANDALONE_RECEIPT_LEN, noise=True)
    try:
        await session.async_start()
        with pytest.raises(DeviceTimeoutError):
            await session.async_run_recipe(pan_tilt(PanTilt.LEFT), timeout=0.3)
        started = time.monotonic()
        async with asyncio.timeout(2.0):
            reply = await session.async_run_recipe(pan_tilt(PanTilt.RIGHT), timeout=5.0)
        took = time.monotonic() - started
    finally:
        await session.async_close()
    assert reply.outcome is CommandOutcome.DELIVERED
    assert took < 1.0
    assert held == ([] if late else [0])  # a lost receipt stays lost


@pytest.mark.parametrize(
    ("code", "kind"),
    [(-1, CommandRejectedError), (5, CommandRejectedError), (-104, AccountRejectedError)],
)
async def test_a_refused_recipe_raises_the_result_code(
    station: FakeStation,
    code: int,
    kind: type[CommandRejectedError],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    station.answer_encryption = FRAME_STATIC_ECB
    station.answer_tail = _NOISE
    monkeypatch.setattr(station, "doorbell_receipt_code", lambda: code)
    session = make_rsa_session(station)
    try:
        with pytest.raises(CommandRejectedError) as err:
            await session.async_run_recipe(goto_preset(2), timeout=1.0)
    finally:
        await session.async_close()
    assert type(err.value) is kind
    assert (err.value.code, station.preset_gotos) == (code, [])


@pytest.mark.parametrize("current", [False, True], ids=["change", "already-in-mode"])
async def test_a_result_and_report_confirm_an_arm(
    station: FakeStation, current: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A zero result (code in clear, a noise tail) answers the arm, whether the station
    changes its mode or is in it already: never resent, nothing read back."""
    monkeypatch.setattr(session_module, "COMMAND_RESEND_AFTER", 0.1)
    monkeypatch.setattr(session_module, "MODE_REPORT_GRACE", 0.2)
    state_station(station, "type1").answer_encryption = FRAME_STATIC_ECB
    station.answer_tail = _NOISE
    if current:
        station.guard_mode = GuardMode.HOME
        station.params[255][1224] = "1"
    session = make_rsa_session(station)
    try:
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=1.0)
        stats = session.stats()
    finally:
        await session.async_close()
    assert armed == station.guard_mode == GuardMode.HOME
    assert [o["cmd"] for o in station.received] == [1224]  # answered: never resent
    assert stats.receipts_by_code == {"0": 1}  # the arm's
    assert stats.dropped_undecodable == 0


def standalone_camera(station: FakeStation) -> FakeStation:
    """``station`` as a standalone camera on an RSA session that reports its mode in no
    dump and sends no mode report: a 132-byte result with a noise tail answers an arm."""
    state_station(station, "type1").answer_encryption = FRAME_STATIC_ECB
    station.answer_tail = _NOISE
    station.mode_reports = False
    station.mode_in_dump = False
    return station


async def test_a_zero_result_applies_an_arm_without_a_mode_report(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The arm's own result code 0 is final: the mode is filed as this library's write
    and returned at once, with no resend, no read-back and no report to wait for."""
    monkeypatch.setattr(session_module, "COMMAND_RESEND_AFTER", 0.1)
    standalone_camera(station)
    session = make_rsa_session(station)
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params()
        queries = station.param_queries
        started = time.monotonic()
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0)
        took = time.monotonic() - started
    finally:
        await session.async_close()
    assert armed is GuardMode.HOME
    assert took < 1.0
    assert [o["cmd"] for o in station.received] == [1224]
    assert station.param_queries == queries
    assert (session.guard_mode, session.active_mode) == (GuardMode.HOME, GuardMode.HOME)
    key = (STATION_CHANNEL, 1224)
    assert session.params[key] == "1"
    assert session.param_origins[key] is ParamOrigin.LOCAL_WRITE
    assert _modes(events)[-1] == (GuardMode.HOME, GuardMode.HOME)


async def test_a_schedule_arm_waits_past_the_slots_report_for_its_result(
    station: FakeStation,
) -> None:
    """The slot's mode report answers no arm to Schedule: the result that follows it
    confirms the selection, without a read-back."""
    station.params[255] |= {1224: "0", 1151: "0"}
    station.schedule_mode = GuardMode.HOME
    station.arm_result_delay = 0.3
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params()
        queries = station.param_queries
        armed = await session.async_set_guard_mode(GuardMode.SCHEDULE, timeout=3.0)
    finally:
        await session.async_close()
    assert armed is GuardMode.SCHEDULE
    assert station.param_queries == queries


async def test_a_zero_result_to_schedule_keeps_the_mode_in_force(station: FakeStation) -> None:
    standalone_camera(station)
    session = make_rsa_session(station)
    try:
        await session.async_get_params()
        await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0)
        armed = await session.async_set_guard_mode(GuardMode.SCHEDULE, timeout=3.0)
    finally:
        await session.async_close()
    assert armed is GuardMode.SCHEDULE
    assert (session.guard_mode, session.active_mode) == (GuardMode.SCHEDULE, GuardMode.HOME)
    assert session.params[(STATION_CHANNEL, 1224)] == "2"


async def test_a_mode_report_after_an_applied_arm_still_moves_the_mode(
    station: FakeStation,
) -> None:
    """A report that follows (a change made elsewhere) wins over the filed arm, also in
    the parameters a station whose dump lacks the mode reads."""
    standalone_camera(station)
    session = make_rsa_session(station)
    try:
        await session.async_get_params()
        await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0)
        station.send_alarm_mode(GuardMode.AWAY, cipher=FrameCipher.ECB)
        await wait_until(lambda: session.guard_mode == GuardMode.AWAY)
    finally:
        await session.async_close()
    assert session.active_mode is GuardMode.AWAY
    assert session.params[(STATION_CHANNEL, 1224)] == "0"
    assert session.params[(STATION_CHANNEL, 1151)] == "0"


async def test_a_mode_report_files_no_parameter_a_dump_carries(station: FakeStation) -> None:
    """A station whose dump carries the mode keeps the dump's values until the next dump."""
    station.params[255] |= {1224: "1", 1151: "1"}
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params()
        station.send_alarm_mode(GuardMode.AWAY)
        await wait_until(lambda: session.guard_mode == GuardMode.AWAY)
    finally:
        await session.async_close()
    assert session.params[(STATION_CHANNEL, 1224)] == "1"
    assert (STATION_CHANNEL, 1224) not in session.param_origins


@pytest.mark.parametrize("rsa", [False, True], ids=["gcm", "rsa"])
async def test_an_arm_as_the_station_scalar(station: FakeStation, rsa: bool) -> None:
    """The scalar form: frame type 1224, ``[u32 mode][char[128] account]`` on channel 255,
    no payload object; the camera refuses the payload form with -103."""
    station.refused_commands = {1224: -103}
    station.mode_reports = False
    station.mode_in_dump = False
    session = make_rsa_session(station) if rsa else make_session(station, Provider(station))
    try:
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0, scalar=True)
        disarmed = await session.async_set_guard_mode(GuardMode.DISARMED, timeout=3.0, scalar=True)
        with pytest.raises(CommandUnsupportedError) as refused:
            await session.async_set_guard_mode(GuardMode.AWAY, timeout=3.0)
        # An RSA session sends every command under its own key, the scalar included.
        encryption = session._keys.session_encryption if rsa else FRAME_STATIC_ECB
    finally:
        await session.async_close()
    assert (armed, disarmed) == (GuardMode.HOME, GuardMode.DISARMED)
    assert station.ecb_received == [(1224, 255, 1), (1224, 255, 63)]
    assert station.ecb_encryptions == [encryption, encryption]
    assert station.guard_mode == GuardMode.DISARMED
    assert [o["cmd"] for o in station.received] == [1224]  # only the refused payload form
    assert (refused.value.command, refused.value.code) == (1224, -103)
    assert session.guard_mode is GuardMode.DISARMED


def test_a_scalar_result_needs_its_type_and_the_apps_length(station: FakeStation) -> None:
    """Read as every channel-0 result: a body shorter than the code is its low bytes, one
    longer than 132 bytes no result."""
    session = make_session(station, Provider(station))
    replies = [
        Frame(1224, b"", b"\x05\x00\x00"),
        Frame(1224, b"", struct.pack("<i", -103)),
        Frame(1224, b"", struct.pack("<i", -103) + bytes(129)),  # longer than any result
        Frame(1225, b"", struct.pack("<i", 0)),  # another command's
    ]
    codes = [_scalar_result(Inbound(0, frame, session), 1224) for frame in replies]
    assert codes == [5, -103, None, None]


def test_a_scalar_result_is_read_on_the_request_channel_only(station: FakeStation) -> None:
    """The light frame 1400 on the notify channel (2), under the static key, is no result."""
    session = make_session(station, Provider(station))
    state = Frame(
        FrameType.LIGHT_NOTIFY,
        bytes([FrameCipher.ECB, 0, 1, FRAME_STATIC_ECB, 0, 0]),
        ecb_encrypt(station.static_key, struct.pack("<I", 0)),
    )
    result = Frame(FrameType.LIGHT_NOTIFY, b"", struct.pack("<i", 0) + bytes(128))
    assert len(state.payload) == 16
    assert _scalar_result(Inbound(2, state, session), 1400) is None
    assert _scalar_result(Inbound(2, result, session), 1400) is None
    assert _scalar_result(Inbound(0, result, session), 1400) == 0


async def test_a_scalar_arm_refused_raises_its_code(station: FakeStation) -> None:
    station.refused_scalars = {1224: -104}
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(CommandRejectedError) as err:
            await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0, scalar=True)
    finally:
        await session.async_close()
    assert type(err.value) is AccountRejectedError
    assert (err.value.command, err.value.code) == (1224, -104)
    assert session.guard_mode != GuardMode.HOME


async def test_a_scalar_setting_refused_as_invalid_is_unsupported(station: FakeStation) -> None:
    station.refused_scalars = {1214: -103}
    session = make_session(station, Provider(station))
    try:
        with pytest.raises(CommandUnsupportedError) as err:
            await session.async_send_ecb_scalar(1214, 1, channel=0, timeout=3.0)
    finally:
        await session.async_close()
    assert (err.value.command, err.value.code) == (1214, -103)


@pytest.mark.parametrize("shape", ["gcm", "gcm-live", "rsa"])
async def test_an_ecb_light_write_takes_its_result_not_the_light_frame_before_it(
    station: FakeStation, shape: str
) -> None:
    """A HomeBase 3 sends the light frame (1400, notify channel, static key) before the
    result of an ECB 1400 write: the write succeeds on result 0 and still raises a real
    non-zero code. ``gcm-live``: the result in the live shape (132 bytes, in clear)."""
    station.scalar_state_frames = True
    station.scalar_result_live_shape = shape == "gcm-live"
    rsa = shape == "rsa"
    session = make_rsa_session(station) if rsa else make_session(station, Provider(station))
    frames: list[AlarmFrame] = []
    session.add_alarm_listener(frames.append)
    try:
        await session.async_send_ecb_scalar(1400, 1, channel=1, timeout=3.0)
        station.refused_scalars = {1400: -1}
        with pytest.raises(CommandRejectedError) as err:
            await session.async_send_ecb_scalar(1400, 0, channel=1, timeout=3.0)
        stats = session.stats()
    finally:
        await session.async_close()
    assert [(f.param_id, f.channel, f.values) for f in frames] == [(1400, 1, (0,))] * 2
    assert station.ecb_received == [(1400, 1, 1), (1400, 1, 0)]
    assert (type(err.value), err.value.command, err.value.code) == (CommandRejectedError, 1400, -1)
    assert stats.dropped_undecodable == 0


@pytest.mark.parametrize(
    ("ftype", "values"),
    [
        (FrameType.ALARM_TONE_NOTIFY, (3, 30)),
        (FrameType.SIREN_NOTIFY, (25, 30)),
        (FrameType.ALARM_DELAY_NOTIFY, (6, 30)),
        (FrameType.LIGHT_NOTIFY, (1,)),
    ],
)
async def test_an_alarm_typed_frame_on_the_request_channel_is_not_state(
    station: FakeStation, ftype: int, values: tuple[int, ...]
) -> None:
    """A tone, siren, delay or light frame on DRW channel 0 is a command's result: no alarm
    listener call, no parameter, no alarm or delay event. The same frame on channel 2 is."""
    events: list[object] = []
    session = make_session(station, Provider(station))
    session.subscribe(events.append)
    frames: list[AlarmFrame] = []
    session.add_alarm_listener(frames.append)
    try:
        await session.async_connect()
        station.send_alarm_frame(ftype, *values, channel=3, cipher=FrameCipher.ECB, drw_channel=0)
        station.send_alarm_frame(ftype, *values, channel=4, cipher=FrameCipher.ECB)
        await wait_until(lambda: len(frames) >= 1)
        await asyncio.sleep(0.05)
    finally:
        await session.async_close()
    assert [(f.param_id, f.channel, f.values) for f in frames] == [(ftype, 4, values)]
    assert (3, ftype) not in session.params
    assert not [e for e in events if getattr(e, "channel", None) == 3]


async def test_a_1224_frame_on_the_notify_channel_does_not_settle_a_scalar_arm(
    station: FakeStation,
) -> None:
    """A frame of type 1224 on DRW channel 2 ahead of the arm's channel-0 result is not the
    arm's result, even when it reads as a refusal."""
    station.refused_commands = {1224: -103}
    station.mode_reports = False
    station.mode_in_dump = False

    def refusal_on_channel_2(command: int, _channel: int) -> None:
        station.send_frame(
            command,
            struct.pack("<i", -104) + bytes(128),
            cipher=FrameCipher.ECB,
            channel=2,
            subheader=bytes([FrameCipher.ECB, 0, 0xFF, FRAME_PLAIN, 0, 0]),
        )

    station.scalar_prelude = refusal_on_channel_2
    session = make_session(station, Provider(station))
    try:
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=3.0, scalar=True)
    finally:
        await session.async_close()
    assert armed is GuardMode.HOME
    assert station.ecb_received == [(1224, 255, 1)]


@pytest.mark.parametrize(
    ("code", "error"),
    [
        (RECEIPT_NOT_HANDLED, CommandUnsupportedError),
        (-103, CommandUnsupportedError),
        (-104, AccountRejectedError),
        (-1, CommandRejectedError),
    ],
)
async def test_a_result_refusing_an_arm_raises_its_code(
    station: FakeStation, code: int, error: type[CommandRejectedError]
) -> None:
    station.answer_encryption = FRAME_STATIC_ECB
    station.answer_tail = _NOISE
    station.refused_commands = {1224: code}
    session = make_rsa_session(station)
    try:
        with pytest.raises(error) as err:
            await session.async_set_guard_mode(GuardMode.HOME, timeout=5.0)
    finally:
        await session.async_close()
    assert type(err.value) is error
    assert (err.value.command, err.value.code) == (1224, code)


async def test_an_rsa_arm_takes_only_the_result_after_those_owed_before_it(
    station: FakeStation,
) -> None:
    """A result owed to an earlier send, arriving after the arm's, is that send's: the
    arm takes the next one."""
    standalone_camera(station)
    station.arm_result_delay = 0.3
    session = make_rsa_session(station)
    try:
        await session.async_get_params()
        before = dict(session.stats().receipts_by_code)
        _sent(session, FrameType.CMD_TRANSFER)  # an earlier request, its result owed
        arm = asyncio.ensure_future(session.async_set_guard_mode(GuardMode.HOME, timeout=3.0))
        await wait_until(lambda: [o["cmd"] for o in station.received] == [1224])
        station.send_receipt(FrameType.CMD_TRANSFER, -1)  # the earlier request's result
        armed = await arm
        after = session.stats().receipts_by_code
    finally:
        await session.async_close()
    assert armed is GuardMode.HOME
    assert after == before | {"-1": 1, "0": before.get("0", 0) + 1}


DOORBELL_SN = "T8200P2000054321"
"""A synthetic serial of a model outside the app's static-key fallback list."""


@pytest.mark.parametrize(
    "case",
    [
        (SYNTHETIC.station_sn, 42, "intact", None, FRAME_SESSION_ECB),
        (SYNTHETIC.station_sn, 0, "absent", None, FRAME_STATIC_ECB),
        (DOORBELL_SN, 0, "absent", FRAME_PLAIN, FRAME_PLAIN),
        (SYNTHETIC.station_sn, 42, "unparsable", None, FRAME_STATIC_ECB),
        (DOORBELL_SN, 42, "unparsable", None, FRAME_PLAIN),
    ],
    ids=[
        "static-key-wrapped",
        "no-cipher-homebase",
        "no-cipher-clear",
        "unparsable-key-homebase",
        "unparsable-key-clear",
    ],
)
async def test_a_static_key_rsa_session_takes_the_station_state_unauthenticated(
    station: FakeStation,
    case: tuple[str, int, str, int | None, int],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An RSA session whose key is the static key takes the station's state under the
    static key or in clear and authenticates no push; only clear state is logged. It sends type 2 after a wrapped
    key; with no session key (no cipher named, or a cipher key that does not parse),
    type 1 to a HomeBase-family model, clear to any other."""
    monkeypatch.setattr(session_module, "MODE_REPORT_GRACE", 0.2)
    caplog.set_level(logging.INFO, logger=session_module.__name__)
    serial, cipher_id, rsa_key, station_encryption, sent = case
    station.serial = serial
    station.static_key = static_key(serial, station.did)
    station.static_key_session = True
    station.cipher_id = cipher_id
    station.station_encryption = station_encryption
    station.answer_encryption = FRAME_STATIC_ECB
    station.reply_to_settings = True
    own = dict(station.params[STATION_CHANNEL])  # before the arm changes it
    session = StationSession(
        serial,
        RsaProvider(station, rsa_key=rsa_key != "absent", bad_key=rsa_key == "unparsable"),
        host="127.0.0.1",
        port=station.discovery_port,
    )
    station.conn_init_version = 1
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_connect()
        dump = await session.async_get_params()
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}
        )
        station.push_camera_event()
        await wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))
        armed = await session.async_set_guard_mode(GuardMode.HOME, timeout=1.0)
        stats = session.stats()
        assert session.rsa_session
    finally:
        await session.async_close()
    assert stats.static_key_session
    assert armed == GuardMode.HOME  # its state confirms an arm
    assert stats.state_authenticated is False
    logged = _messages(caplog, "(unauthenticated), taken as the eufy app does")
    assert bool(logged) == (station_encryption == FRAME_PLAIN)
    assert all("arrived in clear" in line for line in logged)
    assert dump.station == own
    assert outcome is CommandOutcome.APPLIED
    assert station.client_encryptions == {sent}
    assert (stats.ecb_state_refused, stats.cipher_id) == (0, cipher_id)
    push = next(e for e in events if isinstance(e, SecurityEvent))
    assert (push.session_ecb, push.authenticated) == (False, False)


@pytest.mark.parametrize("cooldown", [False, True], ids=["refetched", "refetch_on_cooldown"])
@pytest.mark.parametrize("expired", [False, True], ids=["within", "after_cooldown"])
async def test_an_rsa_conn_init_without_an_rsa_key_runs_under_the_static_key(
    station: FakeStation,
    cooldown: bool,
    expired: bool,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Credentials without the RSA key (the cloud serves none for the named cipher) are
    re-fetched once on the same link; still without it, or with the re-fetch on
    cooldown, the session runs under the static key, as the eufy app does: one
    CONN_INIT, no handshake failure, no error, no stale-key latch. A reconnect within
    ``FORCED_REFRESH_COOLDOWN`` skips the re-fetch, one after it asks again; the
    fallback is logged once."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    if expired:
        monkeypatch.setattr(link_module, "FORCED_REFRESH_COOLDOWN", 0.0)
    station.cipher_id = 1
    station.static_key_session = True
    provider = RsaProvider(station, rsa_key=False, cooldown=cooldown)
    latch = MemoryKeyRefreshLatch()
    session = make_rsa_session(station, provider, key_refresh=latch)
    try:
        for connects in (1, 2, 3):
            await session.async_connect()
            assert session.static_key_session
            assert station.conn_inits == connects
            session._teardown("test reconnect")
        assert session.stats().handshake_failures == 0
    finally:
        await session.async_close()
    assert provider.calls == ([False, True] * 3 if expired else [False, True, False, False])
    assert all(o == {"keys_optional": True} for o in provider.options)
    assert latch.retry_blocked_for() == 0.0
    infos = [
        r
        for r in caplog.records
        if r.levelno == logging.INFO and "serves no RSA key for cipher 1" in r.getMessage()
    ]
    assert len(infos) == 1
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


async def test_a_keyless_rsa_cipher_skips_the_refetch_for_that_cipher_only(
    station: FakeStation,
) -> None:
    """The skipped re-fetch is per cipher: a reconnect naming another cipher asks again."""
    station.cipher_id = 1
    station.static_key_session = True
    provider = RsaProvider(station, rsa_key=False)
    session = make_rsa_session(station, provider)
    try:
        await session.async_connect()
        session._teardown("test reconnect")
        station.cipher_id = 2
        await session.async_connect()
        assert session.static_key_session
        assert session.stats().cipher_id == 2
    finally:
        await session.async_close()
    assert provider.calls == [False, True, False, True]


async def test_an_ecies_conn_init_without_an_ecc_key_keeps_a_refetch_cooldown(
    station: FakeStation,
) -> None:
    """Version 8 with no ``ecc_private_key`` and the re-fetch on cooldown: the cooldown
    error, not a session."""

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        if refresh:
            raise RefreshCooldownError("cipher refresh on cooldown", retry_after=60.0)
        return P2PCredentials(SYNTHETIC.account_id, "user", "")

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        with pytest.raises(RefreshCooldownError):
            await session.async_connect()
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    ("version", "options"), [(None, {}), (8, {}), (1, {"keys_optional": True})]
)
async def test_credentials_are_keys_optional_only_after_an_rsa_conn_init(
    station: FakeStation, version: int | None, options: dict[str, bool]
) -> None:
    """Before any CONN_INIT, and after an ECIES one, the provider must serve the keys and
    is asked without the keyword (a provider that lacks it keeps working)."""
    provider = RsaProvider(station)
    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    session._p2p._conn_init_version = version
    try:
        await session._p2p._load_credentials(refresh=False)
    finally:
        await session.async_close()
    assert provider.options == [options]


@pytest.mark.parametrize("latched", [False, True], ids=["free", "latch_set"])
async def test_an_rsa_key_missing_from_the_cache_is_fetched_once(
    station: FakeStation, latched: bool
) -> None:
    """The RSA key is re-fetched on the same link (one CONN_INIT, no handshake failure),
    also while the stale-key latch is set: a missing key is no rejected one."""
    latch = MemoryKeyRefreshLatch()
    if latched:
        await latch.async_refreshed()
    provider = RsaProvider(station, cached_rsa_key=False)
    session = make_rsa_session(station, provider, key_refresh=latch)
    try:
        await session.async_connect()
        assert session.rsa_session
        assert not session.static_key_session
        assert (station.conn_inits, session.stats().handshake_failures) == (1, 0)
    finally:
        await session.async_close()
    assert provider.calls == [False, True]


async def test_a_refetched_rsa_key_that_does_not_parse_leaves_the_static_key(
    station: FakeStation,
) -> None:
    """A rejected key is re-fetched once; a re-fetched key that does not parse leaves
    the session under the static key, neither KeyRejectedError nor CipherUnusableError."""
    other = FakeStation().rsa_private_key_pem  # a valid key that unwraps noise
    calls: list[bool] = []

    async def provider(
        *, refresh: bool, cipher_id: int | None = None, keys_optional: bool = False
    ) -> P2PCredentials:
        calls.append(refresh)
        key = station.rsa_private_key_pem.lower() if refresh else other
        return P2PCredentials(SYNTHETIC.account_id, "user", "", rsa_private_key=key)

    session = make_rsa_session(station, provider)
    try:
        await session.async_connect()
        assert session.static_key_session
    finally:
        await session.async_close()
    assert calls == [False, True]


async def test_a_cipher_still_mismatching_after_a_refresh_fails_without_the_latch(
    station: FakeStation,
) -> None:
    """Credentials of another cipher than CONN_INIT names, even after one refresh: a
    handshake error naming both ciphers, and no stale-key latch (no key was rejected)."""
    calls: list[tuple[bool, int | None]] = []

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        calls.append((refresh, cipher_id))
        key = station.ecc_private_key_hex
        return P2PCredentials(SYNTHETIC.account_id, "user", key, cipher_id=station.cipher_id + 1)

    latch = MemoryKeyRefreshLatch()
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
    )
    try:
        with pytest.raises(
            HandshakeError, match=f"names cipher {station.cipher_id}, the key"
        ) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert not isinstance(err.value, KeyRejectedError)
    assert latch.retry_blocked_for() == 0
    cipher = station.cipher_id
    assert calls == [(False, cipher), (True, cipher)]


async def test_an_ecies_conn_init_without_an_ecc_key_is_unusable(station: FakeStation) -> None:
    """Version 8 with no ``ecc_private_key`` held, even after one refresh: unusable."""
    calls: list[bool] = []

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        calls.append(refresh)
        return P2PCredentials(SYNTHETIC.account_id, "user", "")

    latch = MemoryKeyRefreshLatch()
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
    )
    try:
        with pytest.raises(CipherUnusableError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert (err.value.reason, err.value.cipher_id) == ("no_ecc_key", station.cipher_id)
    assert calls == [False, True]
    assert latch.retry_blocked_for() == 0.0


async def test_an_rsa_key_that_does_not_parse_leaves_the_static_key_unfetched(
    station: FakeStation,
) -> None:
    """A key that cannot be parsed is not re-fetched (the cloud serves the same bytes)
    and sets no stale-key latch; like the app, the session runs under the static key,
    and a reconnect does the same."""
    station.conn_init_version = 1
    provider = RsaProvider(station, bad_key=True)
    latch = MemoryKeyRefreshLatch()
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
    )
    try:
        await session.async_connect()
        assert session.static_key_session
        assert provider.calls == [False]  # read once after CONN_INIT, never re-fetched
        assert latch.retry_blocked_for() == 0.0  # and no latch was set

        session._teardown("test reconnect")
        await session.async_connect()
        assert session.static_key_session
        assert provider.calls[0] is False
        assert True not in provider.calls
        assert latch.retry_blocked_for() == 0.0
    finally:
        await session.async_close()


# HomeBase 2 / local-events recording regression tests: real PPPP sessions with FakeStation.
LOCAL_STATION_SN = SYNTHETIC.homebase2_station_sn
LOCAL_RECORDING_PATH = "/media/mmcblk0p1/Camera05/20310203112233.dat"


@pytest.mark.parametrize("download", [False, True])
async def test_native_local_events_recording_decodes_with_account_cipher(
    download: bool,
) -> None:
    fake = FakeStation(serial=LOCAL_STATION_SN)
    await fake.start()
    session = StationSession(
        LOCAL_STATION_SN, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        stream = await session.async_open_recording(
            LOCAL_RECORDING_PATH, 5, download=download, idle_timeout=1.0
        )
        frames = [frame async for frame in stream]
        assert len(_video(frames)) == fake.recording_frames
        assert fake.native_recording_requests == [
            (1024 if download else 1025, 5, LOCAL_RECORDING_PATH)
        ]
        assert MediaKind.AUDIO in {frame.kind for frame in frames}
        assert fake.media_keys_offered == [MediaKeyType.ECC]
    finally:
        await session.async_close()
        fake.stop()


async def test_native_dat_trigger_frame_uses_local_recording_protocol() -> None:
    """Trigger-frame extraction from a .dat recording must use native 1025."""
    fake = FakeStation(serial=LOCAL_STATION_SN)
    fake.recording_frames = 6
    await fake.start()
    session = StationSession(
        LOCAL_STATION_SN, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        await session.async_connect()
        picture = await session.async_trigger_frame(LOCAL_RECORDING_PATH, 5)
        assert picture == MEDIA_KEYFRAME
        # Selecting the second keyframe uses the same native .dat playback.
        second = await session.async_trigger_frame(LOCAL_RECORDING_PATH, 5, keyframe_number=2)
        assert second == MEDIA_KEYFRAME
        assert fake.native_recording_requests == [
            (1025, 5, LOCAL_RECORDING_PATH),
            (1025, 5, LOCAL_RECORDING_PATH),
        ]
    finally:
        await session.async_close()
        fake.stop()


@pytest.mark.parametrize("serial", [SYNTHETIC.station_sn, LOCAL_STATION_SN])
@pytest.mark.parametrize("path", ["/zx/../clip.zxvideo", "/media/../clip.dat"])
async def test_recording_open_refuses_invalid_path_before_connect(serial: str, path: str) -> None:
    """All station families validate a recording path before sending anything."""
    fake = FakeStation(serial=serial)
    session = StationSession(serial, Provider(fake), host="127.0.0.1", port=1)
    with pytest.raises(UnsupportedError, match="not a validated station recording path"):
        await session.async_open_recording(path, 5)
    assert fake.sessions == 0


async def test_a_10011_station_refuses_native_dat_before_connect() -> None:
    fake = FakeStation(serial=SYNTHETIC.station_sn)
    session = StationSession(fake.serial, Provider(fake), host="127.0.0.1", port=1)
    with pytest.raises(UnsupportedError, match=r"cannot play a native \.dat"):
        await session.async_open_recording(LOCAL_RECORDING_PATH, 5)
    assert fake.sessions == 0


async def test_native_local_events_wrong_account_cipher_cannot_decrypt_media() -> None:
    """The media must use the owner cipher, not a generated per-open ECC key."""
    fake = FakeStation(serial=LOCAL_STATION_SN)
    await fake.start()
    session = StationSession(
        LOCAL_STATION_SN, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        await session.async_connect()
        # A valid handshake took place with the real owner cipher. A wrong key
        # for just the *media decoder* must not decode the wrapped AES key.
        assert isinstance(session._creds, P2PCredentials)
        session._creds = replace(session._creds, ecc_private_key=FakeStation().ecc_private_key_hex)
        stream = await session.async_open_recording(
            LOCAL_RECORDING_PATH, 5, first_frame_timeout=0.4
        )
        with pytest.raises(ProtocolError, match="no keyframe decoded"):
            await anext(stream)
        assert fake.native_recording_requests == [(1025, 5, LOCAL_RECORDING_PATH)]
    finally:
        await session.async_close()
        fake.stop()


@pytest.mark.parametrize(
    ("local", "expected"),
    [(True, 20), (False, 50)],
)
async def test_history_page_size_defaults_by_database_verb(local: bool, expected: int) -> None:
    fake = FakeStation(serial=LOCAL_STATION_SN if local else SYNTHETIC.station_sn)
    await fake.start()
    session = StationSession(
        fake.serial, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        await session.async_list_history("20261025")
        assert fake.history_queries[0]["count"] == expected
    finally:
        await session.async_close()
        fake.stop()


@pytest.mark.parametrize(
    "serial",
    [
        LOCAL_STATION_SN,
        "T8021" + SYNTHETIC.station_sn[5:],
        "T8410" + SYNTHETIC.station_sn[5:],
        SYNTHETIC.station_sn,
    ],
)
async def test_a_device_s_history_uses_the_station_s_filter_policy(serial: str) -> None:
    """HomeBase 2 filters by device; other stations keep their station-wide queries."""
    native = serial == LOCAL_STATION_SN
    fake = FakeStation(serial=serial, local_events_device_query="filter" if native else "none")
    day = 20261025 * HISTORY_RECORD_COUNTER
    stamp = "2026-10-25 12:00"  # hygiene: ok
    fake.rows = [
        {"record_id": day + n, "device_sn": sn, "start_time": f"{stamp}:{n:02d}"}
        for n, sn in ((3, "T8160P2000099999"), (2, SYNTHETIC.camera_sn), (1, "T8160P2000099999"))
    ]
    await fake.start()
    session = StationSession(
        fake.serial, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        rows = await session.async_list_history(
            "20261025", page_size=50, device_sn=SYNTHETIC.camera_sn
        )
        assert [r.record_id for r in rows] == [day + 2]
        assert fake.history_queries[0]["count"] == 50
        expected = [{"device_sn": SYNTHETIC.camera_sn}] if native else None
        assert all(q.get("device_info") == expected for q in fake.history_queries)
    finally:
        await session.async_close()
        fake.stop()


#: Every catalogued sensor model (the kind whose list the app's sensor screens ask by name).
_SENSOR_MODELS = sorted(code for code, m in MODELS.items() if m.kind is DeviceKind.SENSOR)
assert _SENSOR_MODELS


@pytest.mark.parametrize(
    ("answer", "queries", "kept"),
    [("ignore", 2, [2, 1]), ("filter", 1, [2, 1]), ("none", 1, [])],
)
async def test_a_sensor_s_history_on_a_10017_station_names_the_sensor(
    answer: Literal["ignore", "filter", "none"], queries: int, kept: list[int]
) -> None:
    """A sensor's list names the sensor in each 10017 query (``device_info``), as the
    eufy app's sensor screens ask, and still keeps only the sensor's rows of the answer:
    a station that ignores the field pages every device's rows, one that filters answers
    the sensor's in one page, and one that answers nothing gives no rows."""
    fake = FakeStation(serial=LOCAL_STATION_SN, local_events_device_query=answer)
    sensor = _SENSOR_MODELS[0] + SYNTHETIC.camera_sn[5:]
    day = 20261025 * HISTORY_RECORD_COUNTER
    stamp = "2026-10-25 12:"  # hygiene: ok
    fake.rows = [
        {
            "record_id": day + 30 + n,
            "device_sn": SYNTHETIC.camera_sn,
            "start_time": f"{stamp}{n:02d}:30",
        }
        for n in range(25)
    ] + [
        {"record_id": day + n, "device_sn": sensor, "start_time": f"{stamp}00:{n:02d}"}
        for n in (2, 1)
    ]
    await fake.start()
    session = StationSession(
        fake.serial, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        rows = await session.async_list_history("20261025", device_sn=sensor)
    finally:
        await session.async_close()
        fake.stop()
    assert [r.record_id - day for r in rows] == kept
    assert len(fake.history_queries) == queries
    assert all(q["device_info"] == [{"device_sn": sensor}] for q in fake.history_queries)


async def test_a_sensor_s_rows_are_asked_per_day_and_their_refs_find_them() -> None:
    """A sensor's list over two days asks each day apart (``start_date`` to the next day),
    newest day first; each row's ref names the day it was listed under, and finding it by
    that ref gives the same row back."""
    fake = FakeStation(serial=LOCAL_STATION_SN, local_events_device_query="filter")
    sensor = _SENSOR_MODELS[0] + SYNTHETIC.camera_sn[5:]
    day = 20261025 * HISTORY_RECORD_COUNTER
    fake.rows = [
        {
            "record_id": day + 1,
            "device_sn": sensor,
            "start_time": "2026-10-25 08:00:00",  # hygiene: ok
        },
        {
            "record_id": day - HISTORY_RECORD_COUNTER + 1,
            "device_sn": sensor,
            "start_time": "2026-10-24 09:00:00",  # hygiene: ok
        },
    ]
    await fake.start()
    session = StationSession(
        fake.serial, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        listed = await session.async_list_history_by_day("20261024", "20261025", device_sn=sensor)
        assert [(q["start_date"], q["end_date"]) for q in fake.history_queries] == [
            ("20261025", "20261026"),
            ("20261024", "20261025"),
        ]
        assert [(d, row.start_time) for d, row in listed] == [
            (date(2026, 10, 25), "2026-10-25 08:00:00"),  # hygiene: ok
            (date(2026, 10, 24), "2026-10-24 09:00:00"),  # hygiene: ok
        ]
        for d, row in listed:
            ref = decode_ref(row.ref, station_sn=LOCAL_STATION_SN, device_sns=[sensor])
            assert ref.day == d
            found = await session.async_find_history_record(ref)
            assert (found.record_id, found.ref) == (row.record_id, row.ref)
    finally:
        await session.async_close()
        fake.stop()


async def test_native_recording_rejects_unparsable_cipher_before_wire_send() -> None:
    fake = FakeStation(serial=LOCAL_STATION_SN)
    await fake.start()
    session = StationSession(
        LOCAL_STATION_SN, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        await session.async_connect()
        assert isinstance(session._creds, P2PCredentials)
        session._creds = replace(session._creds, ecc_private_key="not hex")
        with pytest.raises(CipherUnusableError):
            await session.async_open_recording(LOCAL_RECORDING_PATH, 5)
        assert not fake.native_recording_requests
    finally:
        await session.async_close()
        fake.stop()


@pytest.mark.parametrize("serial", [SYNTHETIC.station_sn, LOCAL_STATION_SN])
@pytest.mark.parametrize("download", [False, True])
async def test_station_family_selects_recording_route_even_for_zxvideo(
    serial: str, download: bool
) -> None:
    """10017 stations use native 1025/1024 even for .zxvideo paths."""
    fake = FakeStation(serial=serial)
    await fake.start()
    session = StationSession(serial, Provider(fake), host="127.0.0.1", port=fake.discovery_port)
    try:
        stream = await session.async_open_recording(
            "/zx/test.zxvideo", 5, download=download, idle_timeout=1.0
        )
        async with stream:
            frames = [frame async for frame in stream]
        assert _video(frames)
        if serial == LOCAL_STATION_SN:
            assert fake.native_recording_requests == [
                (1024 if download else 1025, 5, "/zx/test.zxvideo")
            ]
        else:
            assert not fake.native_recording_requests
    finally:
        await session.async_close()
        fake.stop()


# ── the command result wait ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("frame_type", "wait"),
    [
        (1001, 35.0),
        (1003, 35.0),
        (1054, 35.0),
        (1060, 35.0),
        (1000, 20.0),
        (1002, 20.0),
        (1004, 20.0),
        (1053, 20.0),
        (1055, 20.0),
        (1059, 20.0),
        (1061, 20.0),
        (FrameType.DEVICE_PING, 20.0),
        (FrameType.CMD_TRANSFER, 20.0),
        (FrameType.DOORBELL_PAYLOAD, 20.0),
    ],
)
def test_a_frame_waits_the_apps_result_wait_for_its_type(frame_type: int, wait: float) -> None:
    """At the real constants: 35 s for the four long-wait types, 20 s for every other one
    (their neighbours included); the RSA result window is the longest wait."""
    assert session_module.result_timeout(frame_type) == wait
    assert {1001, 1003, 1054, 1060} == session_module.LONG_RESULT_COMMANDS
    assert (
        session_module.COMMAND_TIMEOUT,
        session_module.RSA_RESULT_WINDOW,
        session_module.REQUEST_TIMEOUT,
    ) == (6.0, 35.0, 30.0)


_LIVE_OPEN = Recipe(identifier="open", cmd=1003, params={"cryptoKey": "k"})
_LIVE_STOP = Recipe(identifier="stop", cmd=1004)
_NOTIFY_QUERY = Recipe(
    identifier="query", cmd=RecipeCommand.SET_PAYLOAD, sub_cmd=1234, result_from=ResultFrom.NOTIFY
)
# a long-wait sub-command inside a frame of another type waits that frame type's wait
_NOTIFY_1003 = replace(_NOTIFY_QUERY, sub_cmd=1003)
_DOORBELL_1003 = Recipe(identifier="sub", cmd=RecipeCommand.DOORBELL_PAYLOAD, sub_cmd=1003)
_DOORBELL_1001 = Recipe(identifier="sub", cmd=RecipeCommand.DOORBELL_PAYLOAD, sub_cmd=1001)


@pytest.mark.parametrize(
    ("call", "wait"),
    [
        (lambda s: s.async_run_recipe(pan_tilt(PanTilt.LEFT)), 20.0),
        (lambda s: s.async_run_recipe(_LIVE_STOP), 20.0),
        (lambda s: s.async_run_recipe(_LIVE_OPEN), 35.0),
        (lambda s: s.async_run_recipe(_NOTIFY_QUERY), 20.0),
        (lambda s: s.async_run_recipe(_NOTIFY_1003), 20.0),
        (lambda s: s.async_run_recipe(_DOORBELL_1003), 20.0),
        (lambda s: s.async_run_recipe(_DOORBELL_1001), 20.0),
        (lambda s: s.async_send_ecb_scalar(1250, 0), 20.0),
        (lambda s: s.async_send_string_command(1202, "x"), 20.0),
        (lambda s: s.async_send_string_command(1060, "x"), 35.0),
        (lambda s: s.async_send_json_frame(1271, lambda _owner: b"{}"), 20.0),
        (lambda s: s.async_send_json_frame(1001, lambda _owner: b"{}"), 35.0),
    ],
    ids=[
        "recipe-1700",
        "recipe-1004",
        "recipe-1003",
        "notify-command",
        "notify-command-1003",
        "recipe-1700-1003",
        "recipe-1700-1001",
        "scalar",
        "string",
        "string-1060",
        "json-frame",
        "json-frame-1001",
    ],
)
async def test_each_command_path_waits_its_frame_types_result_wait(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    call: Callable[[StationSession], Any],
    wait: float,
) -> None:
    """Without a ``timeout``, every command path waits the app's result wait of the frame
    type it sends (the wait is recorded, then cut short so the test does not sit it out)."""
    session = make_session(station, Provider(station))
    waits: list[float] = []
    request = session._request

    async def recorded(*args: Any, timeout: float, answer_by: float = 0.0, **kwargs: Any) -> object:
        waits.append(timeout)
        return await request(*args, timeout=0.05, **kwargs)

    try:
        await session.async_connect()
        monkeypatch.setattr(session, "_request", recorded)
        with contextlib.suppress(EufySecurityError):
            await call(session)
    finally:
        await session.async_close()
    assert waits[:1] == [wait]


async def test_a_receipt_after_the_command_timeout_answers_its_own_step(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step whose receipt comes later than the command timeout but inside the result
    wait takes it as its own, and the next step takes its own receipt at once: a late
    receipt does not answer the next command."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.1)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 2.0)
    send_receipt = station.send_receipt
    delays = [0.5]

    def late_first(
        ftype: int, code: int, *, dev_type: int | None = None, delay: float = 0.0
    ) -> None:
        if ftype == FrameType.DOORBELL_PAYLOAD and delays:
            delay = delays.pop()
        send_receipt(ftype, code, dev_type=dev_type, delay=delay)

    monkeypatch.setattr(station, "send_receipt", late_first)
    session = _standalone_gcm_session(station, length=STANDALONE_RECEIPT_LEN, noise=True)
    try:
        await session.async_start()
        async with asyncio.timeout(3.0):
            started = time.monotonic()
            first = await session.async_run_recipe(pan_tilt(PanTilt.LEFT))
            between = time.monotonic()
            second = await session.async_run_recipe(pan_tilt(PanTilt.RIGHT))
            took = time.monotonic() - between
        stats = session.stats()
    finally:
        await session.async_close()
    assert (first.outcome, second.outcome) == (CommandOutcome.DELIVERED,) * 2
    assert between - started >= 0.45
    assert took < 0.4
    assert station.pan_tilts == [int(PanTilt.LEFT), int(PanTilt.RIGHT)]
    assert stats.receipts_by_code.get("0", 0) >= 2


async def test_a_late_receipt_without_an_ack_is_awaited_within_the_result_wait(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither a receipt nor an ACK by the command's ``timeout``: the command still waits
    for its receipt up to the result wait, and the late -108 is its own."""
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 3.0)
    station.unhandled_commands.add(1107)
    station.rejection_delay = 1.0
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        monkeypatch.setattr(session._link, "acked", lambda *_args, **_kwargs: False)
        async with asyncio.timeout(3.0):
            with pytest.raises(CommandUnsupportedError) as rejected:
                await session.async_send_command(1107, timeout=0.5)
    finally:
        await session.async_close()
    assert (rejected.value.command, rejected.value.code) == (1107, -108)


async def test_a_command_without_a_receipt_or_an_ack_names_its_result_wait(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A command left without a receipt and an ACK raises after its result wait, and the
    error names that wait, not the shorter reply wait."""
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.6)
    station.unanswered_commands.add(1277)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        monkeypatch.setattr(session._link, "acked", lambda *_args, **_kwargs: False)
        with pytest.raises(DeviceTimeoutError, match=r"^no reply from the station within 1s$"):
            await session.async_send_command(1277, payload={"value": 1}, timeout=0.2)
    finally:
        await session.async_close()


async def test_a_command_object_recipe_without_a_reply_is_delivered_after_the_command_timeout(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 1350 recipe answered by its receipt alone waits the command timeout for a reply,
    not the result wait: the receipt came, so the wait for a reply ends at the timeout."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.2)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 5.0)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        started = time.monotonic()
        async with asyncio.timeout(3.0):
            reply = await session.async_run_recipe(set_default_preset(2))
        took = time.monotonic() - started
    finally:
        await session.async_close()
    assert reply.outcome is CommandOutcome.DELIVERED
    assert took < 1.0


async def test_a_command_objects_receipt_wait_is_its_frame_types(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 0x0546 command object naming a long-wait command (1003) waits for its receipt as a
    1350 frame does, not as a bare 1003."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.1)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.3)
    monkeypatch.setattr(session_module, "LONG_COMMAND_RESULT_TIMEOUT", 3.0)
    station.unanswered_commands.add(1003)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        started = time.monotonic()
        outcome = await session.async_send_command(1003, payload={"key": "k"})
        took = time.monotonic() - started
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.DELIVERED  # acknowledged, never receipted
    assert 0.25 <= took < 1.5


async def test_a_receipt_after_the_reply_wait_ends_the_receipt_wait(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A receipt 0 that comes after the command's reply wait ends the wait for it at once:
    ``DELIVERED`` then, not at the end of the result wait."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.2)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 5.0)
    send_receipt = station.send_receipt

    def late(ftype: int, code: int, *, dev_type: int | None = None, delay: float = 0.0) -> None:
        send_receipt(ftype, code, dev_type=dev_type, delay=0.5)

    monkeypatch.setattr(station, "send_receipt", late)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        started = time.monotonic()
        async with asyncio.timeout(4.0):
            outcome = await session.async_send_command(1214, payload={"channel": 0, "value": 1})
        took = time.monotonic() - started
    finally:
        await session.async_close()
    assert outcome is CommandOutcome.DELIVERED
    assert 0.45 <= took < 1.5


def _late_notify(station: FakeStation, delay: float | None, *, receipt: bool = True) -> None:
    """Answer the probe command (9999) or a preset read (6034) with its receipt at once (or
    none) and its notify ``delay`` seconds later (``None``: never)."""
    if not receipt:
        station.unanswered_commands.add(9999)
        return
    real = station.send_json

    def later(ftype: int, obj: dict[str, Any], *args: Any, **kwargs: Any) -> None:
        if obj.get("cmd") not in (9999, 6034):
            real(ftype, obj, *args, **kwargs)
        elif delay is not None:
            asyncio.get_running_loop().call_later(delay, lambda: real(ftype, obj, *args, **kwargs))

    station.send_json = later  # type: ignore[method-assign]
    station.reply_to_settings = True


@pytest.mark.parametrize(
    "case",
    [
        # the notify after the result wait, inside the request's timeout: taken
        (_notify_write(1), 0.6, True, True, (0.55, 1.0)),
        # the same for a 1700 recipe answered by a 1351
        (query_preset_positions(), 0.6, True, True, (0.55, 1.0)),
        # none: the request ends at its timeout from the call
        (_notify_write(1), None, True, False, (0.95, 1.4)),
        # the handler's own timeout replaces the default
        (replace(_notify_write(1), timeout=0.5), None, True, False, (0.45, 0.9)),
        # no channel-0 result: the request ends at the result wait
        (_notify_write(1), 0.6, False, False, (0.25, 0.6)),
    ],
    ids=["notify-late", "recipe-1700-notify-late", "notify-none", "handler-timeout", "no-result"],
)
async def test_a_notify_answered_command_waits_for_its_notify_until_the_request_timeout(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    case: tuple[Recipe, float | None, bool, bool, tuple[float, float]],
) -> None:
    """A command answered by a notify waits for its channel-0 result up to the result wait
    from the send, then for the notify until the request's timeout from the call (the
    handler's, else ``REQUEST_TIMEOUT``), as the eufy app does."""
    recipe, delay, receipt, answered, ends = case
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.3)
    monkeypatch.setattr(session_module, "REQUEST_TIMEOUT", 1.0)
    _late_notify(station, delay, receipt=receipt)
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        started = time.monotonic()
        if answered:
            reply = await session.async_run_recipe(recipe)
            assert reply.outcome is CommandOutcome.APPLIED
        else:
            with pytest.raises(DeviceTimeoutError) as err:
                await session.async_run_recipe(recipe)
            if receipt and recipe.timeout is None:  # the message names the whole wait
                assert "within 1s" in str(err.value)
        took = time.monotonic() - started
    finally:
        await session.async_close()
    assert ends[0] <= took < ends[1]


async def test_a_queued_notify_command_waits_for_its_notify_until_its_result_waits_end(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A notify-answered command queued behind another until its request's timeout has
    nearly run out waits for the notify until its result wait's end from the send, the
    later of the two."""
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.6)
    monkeypatch.setattr(session_module, "REQUEST_TIMEOUT", 0.8)
    _late_notify(station, 0.4)  # at ~1.0 s from the call: after 0.8, before ~1.2
    session = make_session(station, Provider(station))
    try:
        await session.async_connect()
        async with session._op("held"):
            query = asyncio.create_task(session.async_run_recipe(_notify_write(1)))
            await asyncio.sleep(0.6)
        reply = await query
    finally:
        await session.async_close()
    assert reply.outcome is CommandOutcome.APPLIED


@pytest.mark.parametrize("late", [True, False], ids=["result-after-6s", "receipt-then-nothing"])
async def test_an_arm_waits_for_its_result_as_every_command_and_its_reply_after_a_receipt(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, late: bool
) -> None:
    """The arm's receipt and reply that come after ``COMMAND_TIMEOUT`` but inside the result
    wait answer it (no read-back); after a receipt 0 at once, the reply or report is
    waited for ``COMMAND_TIMEOUT`` from the send, then the mode is read back."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.2)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 3.0)
    station.mode_reports = False
    if late:
        station.arm_result_delay = 0.5  # the receipt and the reply
    else:
        station.reply_codes[1224] = 0
        send_json = station.send_json
        monkeypatch.setattr(  # no reply: only the receipt answers
            station,
            "send_json",
            lambda ftype, obj, **kw: (
                None if obj.get("cmd") == 1224 else send_json(ftype, obj, **kw)
            ),
        )
    session = make_session(station, Provider(station))
    try:
        await session.async_get_params()
        queries = station.param_queries
        started = time.monotonic()
        async with asyncio.timeout(2.5):
            armed = await session.async_set_guard_mode(GuardMode.HOME)
        took = time.monotonic() - started
    finally:
        await session.async_close()
    assert armed is GuardMode.HOME
    if late:
        assert 0.45 <= took < 1.5
        assert station.param_queries == queries  # the result answered it
    else:
        assert took < 1.5
        assert station.param_queries == queries + 1  # read back after the window


async def test_an_arm_leaves_no_receipt_wait_pending(station: FakeStation) -> None:
    """Every wait the arm starts for its receipt ends with the arm, also when no receipt
    wakes it (an RSA session's result answers it): no task is left pending."""
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        before = asyncio.all_tasks()
        assert await session.async_set_guard_mode(GuardMode.HOME) is GuardMode.HOME
        await asyncio.sleep(0)  # a cancelled task ends on the next loop turn
        left = [
            task
            for task in asyncio.all_tasks() - before
            if getattr(task.get_coro(), "__qualname__", "") == "Event.wait"
        ]
    finally:
        await session.async_close()
    assert left == []


async def test_ecb_scalar_before_send_hook(station: FakeStation) -> None:
    session = make_session(station, Provider(station))
    called = False

    def before_send() -> None:
        nonlocal called
        assert session._op_lock.locked()
        assert not station.ecb_received
        called = True

    try:
        await session.async_send_ecb_scalar(1250, 30, channel=0, before_send=before_send)
        assert called
        assert station.ecb_received == [(1250, 0, 30)]
    finally:
        await session.async_close()


async def test_ecb_scalar_before_send_hook_can_refuse(
    station: FakeStation,
) -> None:
    session = make_session(station, Provider(station))

    def before_send() -> None:
        raise UnsupportedError("pre-send refusal")

    try:
        with pytest.raises(UnsupportedError, match="pre-send refusal"):
            await session.async_send_ecb_scalar(1250, 30, channel=0, before_send=before_send)
        assert not station.ecb_received
    finally:
        await session.async_close()


async def test_ecb_scalar_before_send_hook_runs_once_on_retry(
    station: FakeStation,
) -> None:
    """A busy-result resend retains the original pre-send boundary."""
    station.refused_scalars = _BusyOnce({1400: 1})
    session = make_session(station, Provider(station))
    calls = 0

    def before_send() -> None:
        nonlocal calls
        assert session._op_lock.locked()
        assert not station.ecb_received
        calls += 1

    try:
        await session.async_send_ecb_scalar(
            1400, 50, channel=0, timeout=1.0, before_send=before_send
        )
        assert calls == 1
        assert station.ecb_received == [
            (1400, 0, 50),
            (1400, 0, 50),
        ]
    finally:
        await session.async_close()


async def test_audio_a_live_view_drops_is_counted_apart(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """Audio the app plays nothing of, a record cut short, and one behind a full queue."""
    _, stream, rsa_key = _rsa_stream(station)
    _start_live(stream, rsa_key)
    ignored = bytes([0, 0, 0, 0, 10, 0])
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session.media_stream"):
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO), 0, ignored)
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO)[:-1], 0, _PLAIN_AUDIO)
        stream._release_held()
        stream._frames.extend([stream._frames[0]] * media_stream_module.MEDIA_QUEUE_FRAMES)
        stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO), 0, _PLAIN_AUDIO)
        await stream.aclose()
    assert caplog.messages[-1].endswith("; audio: 3 dropped")
    assert not [m for m in caplog.messages if " audio is " in m]
