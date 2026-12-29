"""The WebRTC session to ICE up, against the loopback fake station."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import gc
import importlib.util
import json
import logging
import random
import struct
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest

from eufy_home_security._logging import LogThrottle, redact_serial
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommunicationError,
    DeviceTimeoutError,
    MissingDependencyError,
    ProtocolError,
    SignalingError,
    UnsupportedError,
)
from eufy_home_security.rtc import _ikcp
from eufy_home_security.rtc import client as client_mod
from eufy_home_security.rtc import data_channel as data_channel_mod
from eufy_home_security.rtc import failover as failover_mod
from eufy_home_security.rtc import ice as ice_mod
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.client import SignalingClient
from eufy_home_security.rtc.codec import BodyType, CallBody, CallKind, Header, MessageType
from eufy_home_security.rtc.config import KCP_TYPE_MULTI, KCP_TYPE_SINGLE, ServerInfo
from eufy_home_security.rtc.crypto import RtcSignalingCrypto
from eufy_home_security.rtc.data_channel import (
    HEARTBEAT_INTERVAL,
    DataMsgType,
    KcpDataChannel,
    encode_kcp_prefix,
)
from eufy_home_security.rtc.ice import (
    IceAgent,
    IceLinkCounts,
    IceTransport,
    candidate_type,
    require_aioice,
)
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.rtc.session import (
    FLAG_QUIC,
    AttemptEnd,
    CallAnswer,
    ConnectStep,
    DataTransport,
    FileCandidates,
    LinkEnd,
    Restart,
    RtcAttempt,
    RtcLinkRecord,
    RtcSession,
    RtcSessionStats,
    candidate_resend_delay,
    client_flag,
    reconnect_delay,
    restart_delay,
    restart_plan,
    select_transport,
)
from eufy_home_security.rtc.signaling import login_retry_delays
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import (
    CONTACT,
    DEVICE_CANDIDATE,
    DEVICE_INFO,
    STATION_HEARTBEAT,
    FakeRtcServer,
    PipeIce,
    rtc_config,
)
from tests.loopback import needs_second_loopback

from .test__tasks import converts_its_cancel
from .turn_stand_in import TurnStandIn


@pytest.fixture
async def fake() -> AsyncIterator[FakeRtcServer]:
    server = await FakeRtcServer().start()
    yield server
    await server.close()
    assert server.of_type(MessageType.HANGUP) == []  # a private call ends locally
    assert server.refused == []


@pytest.fixture
async def handler_errors() -> list[dict[str, Any]]:
    """What reaches the loop's exception handler during the test."""
    seen: list[dict[str, Any]] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    return seen


@pytest.fixture
async def make_session(
    fake: FakeRtcServer, handler_errors: list[dict[str, Any]]
) -> AsyncIterator[Callable[..., RtcSession]]:
    made: list[RtcSession] = []

    def make(**kwargs: Any) -> RtcSession:
        config = kwargs.pop("config", rtc_config())
        kwargs.setdefault("ice_factory", fake.ice_factory)
        session = RtcSession(config, signaling_port=fake.port, **kwargs)
        made.append(session)
        return session

    yield make
    for session in made:
        await session.close()
    await asyncio.sleep(0)
    asyncio.get_running_loop().set_exception_handler(None)
    assert handler_errors == []


@pytest.fixture
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reconnect waits shortened."""
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.01)


OWN = ("RtcSession.", "SignalingClient.", "KcpDataChannel.", "IceTransport.")


def own_tasks(fake: FakeRtcServer) -> set[asyncio.Task[Any]]:
    """Tasks of the session's code still running (the fake's and the test's excluded)."""
    tasks = set()
    for task in asyncio.all_tasks():
        coro: Any = task.get_coro()
        frame = getattr(coro, "cr_frame", None)
        owner = frame.f_locals.get("self") if frame is not None else None
        if any(owner is channel for channel in fake.device_channels):
            continue
        if not task.done() and getattr(coro, "__qualname__", "").startswith(OWN):
            tasks.add(task)
    return tasks


def ended_locally(server: FakeRtcServer) -> bool:
    """A private CALL reached ``server`` and each one has ended: its socket closed (a
    private call sends no HANGUP)."""
    return bool(_calls(server)) and server.open_call_ports() == []


class SlowToStop(PipeIce):
    """An in-memory ICE connection whose cancelled connect takes ``stop_time`` to end."""

    stop_time = 0.05

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        try:
            await super().connect(remote_ufrag=remote_ufrag, remote_pwd=remote_pwd)
        except asyncio.CancelledError:
            await asyncio.sleep(self.stop_time)
            raise


def slow_to_stop(fake: FakeRtcServer, stop_time: float = 0.05) -> Callable[[], PipeIce]:
    def factory() -> PipeIce:
        pipe = fake.ice_factory()
        pipe.__class__ = SlowToStop
        pipe.stop_time = stop_time  # type: ignore[attr-defined]
        return pipe

    return factory


def close_after_the_next_loss(
    monkeypatch: pytest.MonkeyPatch, session: RtcSession, ticks: int
) -> list[asyncio.Task[None]]:
    """The consumer's close(), ``ticks`` loop turns after the next loss of an attempt."""
    closing: list[asyncio.Task[None]] = []
    real_lose = session_mod._Attempt.lose

    def lose(attempt: Any, exc: Exception) -> None:
        real_lose(attempt, exc)

        async def later() -> None:
            for _ in range(ticks):
                await asyncio.sleep(0)
            await session.close()

        if not closing:
            closing.append(asyncio.get_running_loop().create_task(later()))

    monkeypatch.setattr(session_mod._Attempt, "lose", lose)
    return closing


def run_loops() -> list[asyncio.Task[Any]]:
    return [
        t
        for t in asyncio.all_tasks()
        if not t.done() and getattr(t.get_coro(), "__qualname__", "") == "RtcSession._run_loop"
    ]


async def until(check: Callable[[], object], timeout: float = 3.0) -> None:
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.01)


needs_aioice = pytest.mark.skipif(
    importlib.util.find_spec("aioice") is None, reason="needs the rtc extra"
)


@pytest.fixture
def real_ice(monkeypatch: pytest.MonkeyPatch) -> None:
    """aioice on 127.0.0.1 only, its STUN retries every 20 ms; ICE up to 0.3 s."""
    aioice = require_aioice()
    monkeypatch.setattr(aioice.ice, "get_host_addresses", lambda **_kw: ["127.0.0.1"])
    monkeypatch.setattr(aioice.stun, "RETRY_RTO", 0.02)
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 0.3)


def ice_checks() -> list[asyncio.Task[Any]]:
    return [
        t
        for t in asyncio.all_tasks()
        if not t.done() and getattr(t.get_coro(), "__qualname__", "").startswith("Connection.")
    ]


async def settled(errors: list[dict[str, Any]]) -> None:
    """Let the timers of anything left running fire, then collect garbage."""
    await asyncio.sleep(0.3)
    gc.collect()
    await asyncio.sleep(0)
    assert ice_checks() == []
    assert errors == []


# ── pure decisions ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("flag", "caps", "chosen"),
    [
        (3, 3, DataTransport.QUIC),
        (1, 3, DataTransport.KCP),
        (3, 1, DataTransport.KCP),
        (2, 2, DataTransport.QUIC),
        (3, None, DataTransport.KCP),
        (0, 3, DataTransport.KCP),
    ],
)
def test_quic_needs_bit_1_on_both_sides(flag: int, caps: int | None, chosen: DataTransport) -> None:
    assert select_transport(flag, caps) is chosen


def test_the_client_flag_carries_the_framing_bit_and_never_quic() -> None:
    assert client_flag(KCP_TYPE_MULTI) == 1
    assert client_flag(KCP_TYPE_SINGLE) == 0


def test_the_reconnect_wait_follows_the_app_then_backs_off() -> None:
    assert [reconnect_delay(n) for n in range(1, 10)] == [1.5, 1.5, 1.5, 3, 6, 12, 24, 48, 64]
    assert reconnect_delay(40) == 64


def test_the_reconnect_constants_are_the_apps() -> None:
    assert (session_mod.LOSS_DELAY, session_mod.REINIT_DELAY) == (1.0, 0.5)
    assert session_mod.ICE_TIMEOUT == 20.0


class _Largest:
    """An rng whose random choices are the largest allowed."""

    def randint(self, _low: int, high: int) -> int:
        return high


def test_the_first_start_bound_covers_a_slow_but_working_connect() -> None:
    """DISCOVER, the wait of each of the login's two requests, gathering, the
    answer, ICE and the station's first message."""
    first_login_wait = login_retry_delays(_Largest())[0]  # type: ignore[arg-type]
    steps = (
        sum(client_mod.DISCOVER_WAITS)
        + 2 * first_login_wait
        + ice_mod.AIOICE_GATHER_TIMEOUT
        + session_mod.ANSWER_TIMEOUT
        + session_mod.ICE_TIMEOUT
        + data_channel_mod.FIRST_MESSAGE_TIMEOUT
    )
    assert steps == 153.0
    assert steps + 20 < session_mod.START_TIMEOUT == 180.0


def test_candidates_are_resent_on_the_apps_schedule() -> None:
    waits = {
        kind: [
            candidate_resend_delay(f"candidate:1 1 udp 1 192.0.2.1 7 typ {kind}", n)
            for n in range(1, 10)
        ]
        for kind in ("host", "srflx", "relay")
    }
    assert waits == {
        "host": [0.3] * 4 + [0.6] * 3 + [2.0] * 2,
        "srflx": [0.5] * 4 + [1.0] + [3.0] * 4,
        "relay": [0.8] * 3 + [2.0] + [4.0] * 5,
    }


RAW_INFO = base64.b64encode(DEVICE_INFO.encode()).decode()


def _pb_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        low, value = value & 0x7F, value >> 7
        out.append(low | (0x80 if value else 0))
        if not value:
            return bytes(out)


def pbsdp(caps: int | None, *, sdp_field: int = 3) -> str:
    """A base64 ``pbsdp`` message whose field ``sdp_field`` (the session description)
    carries its field 16 = ``caps`` (left out for None) next to an ICE username."""
    inner = b"\x32\x04abcd"  # field 6, the ufrag
    if caps is not None:
        inner += _pb_varint(16 << 3) + _pb_varint(caps)
    unit = b"\x08\x01" + _pb_varint(sdp_field << 3 | 2) + _pb_varint(len(inner)) + inner
    return base64.b64encode(unit).decode()


#: The client's own ``sdp_info``, whose key and IV no answer here repeats.
OFFER = SdpInfo.generate("o" * 16, "n" * 12)
OWN_KEY, OWN_IV = OFFER.content_key, OFFER.content_iv


def parse(payload: dict[str, Any]) -> CallAnswer:
    """``payload`` as the answer to a CALL that carried :data:`OFFER`."""
    return CallAnswer.parse(payload, offer=OFFER)


def test_the_answer_reads_sdp_info_and_the_json_transport_caps() -> None:
    answer = parse({"sdp_info": RAW_INFO, "transport_caps": 3})
    assert (answer.sdp_info, answer.transport_caps, answer.pbsdp) == (DEVICE_INFO, 3, False)
    plain = parse({"sdp_info": RAW_INFO, "transport_caps": True})
    assert (plain.transport_caps, plain.pbsdp) == (None, False)


@pytest.mark.parametrize(
    ("pb", "json_caps", "caps"),
    [
        (pbsdp(3), 1, 3),  # pbsdp says QUIC, the JSON key KCP: pbsdp wins
        (pbsdp(1), 3, 1),  # and the reverse
        (pbsdp(2), None, 2),
        (pbsdp(None), 3, 0),  # field 3 without sub-field 16
        (pbsdp(3, sdp_field=2), 3, 0),  # no field 3
        ("!!not base64", 3, 0),  # undecodable: KCP, never the JSON key
        (base64.b64encode(b"\xff\xff").decode(), 3, 0),  # base64 of no protobuf
    ],
)
def test_a_pbsdp_answer_gives_the_transport_caps(pb: str, json_caps: int | None, caps: int) -> None:
    payload: dict[str, Any] = {"sdp_info": RAW_INFO, "pbsdp": pb}
    if json_caps is not None:
        payload["transport_caps"] = json_caps
    answer = parse(payload)
    assert (answer.transport_caps, answer.pbsdp) == (caps, True)
    assert (answer.call_key, answer.call_iv) == (OWN_KEY, OWN_IV)


@pytest.mark.parametrize("pb", ["", None, 5])
def test_without_a_pbsdp_text_the_json_transport_caps_count(pb: object) -> None:
    answer = parse({"sdp_info": RAW_INFO, "pbsdp": pb, "transport_caps": 3})
    assert (answer.transport_caps, answer.pbsdp) == (3, False)


def test_a_pbsdp_declaring_quic_picks_quic_for_a_client_that_offers_it() -> None:
    answer = parse({"sdp_info": RAW_INFO, "pbsdp": pbsdp(3), "transport_caps": 1})
    assert select_transport(FLAG_QUIC | 1, answer.transport_caps) is DataTransport.QUIC


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"sdp_info": ""},
        {"sdp_info": 5},
        {"sdp_info": "!!"},
        {"sdp_info": "AAAA"},
        {"sdp_info": "\u00e9AAAA"},  # not ASCII: base64 refuses it with a ValueError
        {"sdp_info": "\ud800AAAA"},  # a lone surrogate: no text the client can read
    ],
)
def test_an_answer_without_a_readable_sdp_info_is_refused(payload: dict[str, Any]) -> None:
    with pytest.raises(ProtocolError):
        parse(payload)


CRYPTO_KEY = "q" * 16
CRYPTO_IV = "r" * 12
SDP_KEY, SDP_IV = DEVICE_INFO.content_key, DEVICE_INFO.content_iv
#: A JSON text with a lone surrogate (``"\ud800kkk..."``): no UTF-8 text.
NO_UTF8 = "\ud800" + "k" * 16


@pytest.mark.parametrize("field", ["crypto_key", "crypto_iv"])
def test_an_answer_whose_crypto_key_or_iv_is_no_utf_8_text_is_refused(field: str) -> None:
    """A ``crypto_key`` / ``crypto_iv`` text that does not encode as UTF-8 (a lone
    surrogate) fails the whole answer, as the eufy app's JSON parser fails it."""
    with pytest.raises(ProtocolError, match=f"{field} is no UTF-8 text"):
        parse({"sdp_info": RAW_INFO, field: NO_UTF8})


def test_a_device_info_line_is_throttled_per_station_and_call_kind(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A device INFO on the data call and one on a live call of the same station each log
    their own line; a second INFO on the same call kind within 5 minutes logs none."""
    monkeypatch.setattr(session_mod, "_INFO_THROTTLE", LogThrottle())
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.session")
    for call in ("data call", "live call", "data call"):
        session_mod.note_info_fields(set(), {"sdp": "v=0"}, log_name="north", call=call)
    lines = [r.getMessage() for r in caplog.records if "device INFO" in r.getMessage()]
    assert lines == [
        f"north: RTC device INFO on the {call} carried sdp (the call keeps its key)"
        for call in ("data call", "live call")
    ]


@pytest.mark.parametrize(
    ("extra", "fields", "used"),
    [
        ({}, (None, None), (OWN_KEY, OWN_IV)),
        ({"crypto_key": "", "crypto_iv": ""}, ("", ""), (OWN_KEY, OWN_IV)),
        (
            {"crypto_key": CRYPTO_KEY, "crypto_iv": CRYPTO_IV},
            (CRYPTO_KEY, CRYPTO_IV),
            (CRYPTO_KEY, CRYPTO_IV),
        ),
        ({"crypto_key": CRYPTO_KEY}, (CRYPTO_KEY, None), (CRYPTO_KEY, OWN_IV)),
        ({"crypto_key": CRYPTO_KEY, "crypto_iv": ""}, (CRYPTO_KEY, ""), (CRYPTO_KEY, OWN_IV)),
        ({"crypto_iv": CRYPTO_IV}, (None, CRYPTO_IV), (OWN_KEY, CRYPTO_IV)),
        ({"crypto_key": "", "crypto_iv": CRYPTO_IV}, ("", CRYPTO_IV), (OWN_KEY, CRYPTO_IV)),
        ({"crypto_key": 10**16, "crypto_iv": ["r"]}, (None, None), (OWN_KEY, OWN_IV)),
        ({"crypto_key": {"k": CRYPTO_KEY}, "crypto_iv": True}, (None, None), (OWN_KEY, OWN_IV)),
    ],
    ids=[
        "absent",
        "empty",
        "both",
        "key-only",
        "key-empty-iv",
        "iv-only",
        "empty-key-iv",
        "numbers",
        "objects",
    ],
)
def test_a_non_empty_crypto_key_and_iv_each_replace_the_clients_own(
    extra: dict[str, Any], fields: tuple[str | None, str | None], used: tuple[str, str]
) -> None:
    """The call's key and IV: the answer's ``crypto_key`` / ``crypto_iv`` when a non-empty
    text, each on its own, else those of the client's CALL, never the answer's
    ``sdp_info``'s; any other JSON value counts as absent."""
    answer = parse({"sdp_info": RAW_INFO, **extra})
    assert (answer.crypto_key, answer.crypto_iv) == fields
    assert (answer.call_key, answer.call_iv) == used
    assert answer.sdp_info == DEVICE_INFO  # the sdp_info itself stays as sent
    shown = repr(answer)
    assert not [v for v in (OWN_KEY, OWN_IV, SDP_KEY, SDP_IV, CRYPTO_KEY, CRYPTO_IV) if v in shown]


@pytest.mark.parametrize(
    ("key", "iv", "states"),
    [
        (None, None, ("absent", "absent")),
        ("", "", ("empty", "empty")),
        (SDP_KEY, SDP_IV, ("same", "same")),
        (CRYPTO_KEY, CRYPTO_IV, ("differs", "differs")),
        (CRYPTO_KEY, None, ("differs", "absent")),
        (None, CRYPTO_IV, ("absent", "differs")),
        ("", SDP_IV, ("empty", "same")),
    ],
)
async def test_the_stats_say_how_the_answer_carried_crypto_key_and_iv(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    caplog: pytest.LogCaptureFixture,
    *,
    key: str | None,
    iv: str | None,
    states: tuple[str, str],
) -> None:
    """The debug log names the same states; neither holds a key."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.session")
    fake.crypto_key, fake.crypto_iv = key, iv
    fake.echo_key = fake.echo_iv = False  # the answer's sdp_info carries SDP_KEY and SDP_IV
    session = make_session()
    assert (session.stats().answer_crypto_key, session.stats().answer_crypto_iv) == (None, None)
    await session.start()
    stats = session.stats()
    assert (stats.answer_crypto_key, stats.answer_crypto_iv) == states
    assert CRYPTO_KEY not in json.dumps(dataclasses.asdict(stats))  # no key bytes
    assert f"RTC answer: crypto_key {states[0]}, crypto_iv {states[1]}" in caplog.text
    assert not [
        secret for secret in (CRYPTO_KEY, CRYPTO_IV, SDP_KEY, SDP_IV) if secret in caplog.text
    ]


@pytest.mark.parametrize("echo_key", [True, False])
@pytest.mark.parametrize("echo_iv", [True, False])
async def test_the_stats_say_whether_the_answers_sdp_info_repeats_the_clients_key_and_iv(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    caplog: pytest.LogCaptureFixture,
    *,
    echo_key: bool,
    echo_iv: bool,
) -> None:
    """The key and the IV each on its own; the debug log names the same words, and neither
    holds a key."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.session")
    fake.echo_key, fake.echo_iv = echo_key, echo_iv
    session = make_session()
    assert (session.stats().answer_sdp_key, session.stats().answer_sdp_iv) == (None, None)
    await session.start()
    stats = session.stats()
    key, iv = ("repeated" if echo else "differs" for echo in (echo_key, echo_iv))
    assert (stats.answer_sdp_key, stats.answer_sdp_iv) == (key, iv)
    assert f"crypto_iv absent, sdp_info key {key}, sdp_info iv {iv}" in caplog.text
    assert fake.call_info is not None
    shown = caplog.text + json.dumps(dataclasses.asdict(stats))
    secrets = (fake.call_info.content_key, fake.call_info.content_iv, SDP_KEY, SDP_IV)
    assert not [secret for secret in secrets if secret in shown]


async def test_a_crypto_key_shorter_than_16_bytes_is_the_calls_key(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """A short ``crypto_key`` is still the call's key (zero-padded to 16 bytes for the
    commands): the connect comes up, the client's own key is not used."""
    fake.crypto_key = "short"
    session = make_session()
    await session.start()
    stats = session.stats()
    assert (stats.answer_crypto_key, stats.last_error) == ("differs", None)
    assert session.connected
    assert session._attempt is not None
    assert session._attempt.answer is not None
    assert session._attempt.answer.call_key == "short"


@pytest.mark.parametrize(
    ("key", "used", "state"),
    [
        ("ab\x00" + CRYPTO_KEY, "ab", "differs"),
        ("\x00" + CRYPTO_KEY, OWN_KEY, "empty"),
        (SDP_KEY + "\x00x", SDP_KEY, "same"),
    ],
    ids=["cut", "nul-first", "same-up-to-nul"],
)
def test_a_crypto_key_is_read_up_to_its_first_nul(key: str, used: str, state: str) -> None:
    """``crypto_key`` / ``crypto_iv`` are C strings: a NUL ends them, and one that is empty
    up to it counts as empty (the client's own value stays)."""
    answer = parse({"sdp_info": RAW_INFO, "crypto_key": key, "crypto_iv": key})
    assert answer.call_key == used
    assert answer.call_iv == (OWN_IV if state == "empty" else used)
    assert answer.secret_states[0] == state


async def test_a_call_key_empty_up_to_its_first_nul_keeps_the_call(
    make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no command key at all (a client key empty up to its first NUL and no
    ``crypto_key``) the call still connects, as in the eufy app: only a sealed command is
    refused (see the link and data-call tests)."""
    monkeypatch.setattr(RtcSignalingCrypto, "new_media_secret", lambda _self, n: "\x00" * n)
    session = make_session()
    await session.start()
    assert session.connected
    assert "ice" in session.stats().last_steps
    assert session.stats().last_error is None


async def test_the_stats_name_the_answer_fields_a_device_info_carried(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A device INFO on the data call that carries ``sdp`` / ``crypto_key`` / ``crypto_iv``
    is named in the stats (no values) and logged at DEBUG once; the call keeps its key."""
    monkeypatch.setattr(session_mod, "_INFO_THROTTLE", LogThrottle())
    session = make_session()
    await session.start()
    assert session.stats().device_info_fields == ()
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.session")
    for _ in range(2):
        fake.send_info({"sdp": "v=0", "crypto_key": CRYPTO_KEY, "crypto_iv": 7})
    await until(lambda: session.stats().device_info_fields != ())
    assert session.stats().device_info_fields == ("crypto_key", "sdp")  # 7 is no text
    fake.send_info({"crypto_iv": CRYPTO_IV})
    await until(lambda: len(session.stats().device_info_fields) == 3)
    stats = session.stats()
    assert stats.device_info_fields == ("crypto_iv", "crypto_key", "sdp")
    assert CRYPTO_KEY not in json.dumps(dataclasses.asdict(stats))
    lines = [r for r in caplog.records if "device INFO" in r.getMessage()]
    assert len(lines) == 1
    assert CRYPTO_KEY not in lines[0].getMessage()
    assert session._attempt is not None
    assert session._attempt.answer is not None
    assert fake.call_info is not None
    assert session._attempt.answer.call_key == fake.call_info.content_key  # none from an INFO


@pytest.mark.parametrize("reply", ["unavailable", "silent"])
async def test_the_stats_keep_the_newest_answers_key_states_over_connects_without_one(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    quick: None,
    monkeypatch: pytest.MonkeyPatch,
    reply: str,
) -> None:
    """Reconnects the station refuses or leaves unanswered do not clear what its last
    answer carried; the next answer replaces all of it."""
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 0.05)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.05)
    fake.crypto_key, fake.crypto_iv = CRYPTO_KEY, CRYPTO_IV
    fake.echo_iv = False
    session = make_session()

    def carried() -> tuple[tuple[str | None, ...], tuple[str, ...]]:
        stats = session.stats()
        return (
            stats.answer_crypto_key,
            stats.answer_crypto_iv,
            stats.answer_sdp_key,
            stats.answer_sdp_iv,
        ), stats.device_info_fields

    first = (("differs", "differs", "repeated", "differs"), ("sdp",))

    await session.start()
    fake.send_info({"sdp": "v=0"})
    await until(lambda: carried() == first)

    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 0.1)
    fake.call_reply = reply
    fake.hang_up()
    await until(lambda: session.stats().connect_attempts >= 4, 10)  # two had no answer
    assert session.stats().last_steps[-1:] != ("data_channel",)
    assert carried() == first

    fake.crypto_key, fake.crypto_iv = None, ""
    fake.echo_key, fake.echo_iv = False, True
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 5.0)
    fake.call_reply = "answer"
    await until(lambda: session.connected, 10)
    assert carried() == (("absent", "empty", "differs", "repeated"), ())


async def test_a_crypto_key_that_is_no_text_reads_as_absent_in_the_stats(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.answer_extra = {"crypto_key": 1234567890123456, "crypto_iv": None}
    session = make_session()
    await session.start()
    assert (session.stats().answer_crypto_key, session.stats().answer_crypto_iv) == (
        "absent",
        "absent",
    )


# ── connect ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("echo", [True, False], ids=["repeated", "its-own"])
async def test_ice_connects_with_the_credentials_of_the_answer(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], echo: bool
) -> None:
    """An answer whose ICE credentials repeat the client's own (a HomeBase 3's) and one that
    names others both connect."""
    if not echo:  # repeated is the fake's default
        fake.echo_ice = False
    session = make_session()
    await session.start()
    assert session.answer is not None
    assert fake.call_info is not None
    named = fake.call_info if echo else DEVICE_INFO
    info = session.answer.sdp_info
    assert (info.ice_ufrag, info.ice_pwd) == (named.ice_ufrag, named.ice_pwd)


async def test_start_brings_the_data_channel_up(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    servers: list[ServerInfo] = []
    session = make_session(on_server_info=servers.append)
    await session.start()
    assert [s.ip for s in servers] == ["127.0.0.1"]
    assert session.connected
    assert session.link_generation == 1
    assert session.answer is not None
    assert session.answer.sdp_info == fake.answer_info
    assert session.answer.offer == fake.call_info
    assert session.contact_id == CONTACT
    # the CALL's sdp_info: kcp_type 2 framing bit for this station, no QUIC bit
    assert fake.call_info is not None
    assert fake.call_info.data_channel
    # candidates both ways, each acknowledged
    assert fake.client_candidates[0]["file_candidate"].startswith("a=candidate:")
    assert fake.client_candidates[0]["file_candidate_num"] == 0
    await until(lambda: 0 in fake.device_acks)
    # the data channel runs over the connected ICE, framing as the device answered
    channel = session.data_channel
    assert channel is not None
    await channel.send_message(b"ping", msg_type=DataMsgType.HEARTBEAT)
    async with asyncio.timeout(3):
        assert (await channel.recv_message()).payload == STATION_HEARTBEAT
        echo = await channel.recv_message()
    assert (echo.payload, echo.msg_type) == (b"ping", DataMsgType.HEARTBEAT)


async def test_the_device_candidate_reaches_ice_once(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    pipes: list[PipeIce] = []

    def factory() -> PipeIce:
        pipes.append(fake.ice_factory())
        return pipes[-1]

    fake.ack_candidates = True
    session = make_session(ice_factory=factory)
    await session.start()
    await until(lambda: 0 in fake.device_acks)
    acks = len(fake.of_type(MessageType.INFO))
    fake.send_candidate(0)  # a re-send whose acknowledgement was lost
    await until(lambda: len(fake.of_type(MessageType.INFO)) >= acks + 2)  # 200 and the ack
    assert pipes[0].remote_candidates == [DEVICE_CANDIDATE]


async def test_the_stations_200_that_repeats_a_candidate_is_its_acknowledgement_only(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """The client's own candidate never becomes a remote one (ICE would connect the client
    to itself), and the station's candidate of the same number still counts."""
    pipe = fake.ice_factory()
    pipe.lines = [f"candidate:{n} 1 udp 1 127.0.0.1 {n} typ srflx" for n in (1, 2)]
    session = make_session(ice_factory=lambda: pipe)
    await session.start()
    assert session._attempt is not None
    exchange = session._attempt.exchange
    await until(lambda: 0 in fake.device_acks and len(fake.client_candidates) >= 2)
    second = "a=candidate:9 1 udp 1 127.0.0.1 9 typ host"
    fake.send_candidate(1, second)
    await until(lambda: 1 in fake.device_acks)
    assert pipe.remote_candidates == [DEVICE_CANDIDATE, second]
    assert exchange.remote_types == {"host": 2}
    assert exchange.acked == {0, 1}


async def test_only_a_200_that_repeats_the_candidate_acknowledges_it(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """Neither the 200 to the client's own ``file_candidate_ack`` (it carries the number of
    a station candidate) nor a response with another code counts."""
    fake.ack_candidates = False
    session = make_session()
    await session.start()
    assert session._attempt is not None
    exchange = session._attempt.exchange
    await until(lambda: 0 in fake.device_acks)  # the client's ack, answered with its echo
    header = Header(message_type=MessageType.INFO, packet_id=1, serial="", is_response=True)
    own = {"file_candidate": exchange.lines[0], "file_candidate_num": 0}
    for code in (0, 404):
        exchange.take_response(dataclasses.replace(header, code=code), own)
    for number in (-1, len(exchange.lines), False, "0", None):
        exchange.take_response(
            dataclasses.replace(header, code=200), {**own, "file_candidate_num": number}
        )
    await until(lambda: len(fake.client_candidates) >= 3)
    assert exchange.acked == set()


@pytest.mark.parametrize("echo", [True, False])
async def test_unacknowledged_candidates_are_sent_again_until_acked(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], echo: bool
) -> None:
    """The acknowledgement is the 200 that repeats the candidate or an INFO of its own."""
    fake.echo_infos = echo
    fake.ack_candidates = False
    session = make_session()
    await session.start()
    await until(lambda: len(fake.client_candidates) >= 3)
    fake.ack_candidates = True
    await until(lambda: len(fake.client_candidates) >= 4)
    count = len(fake.client_candidates)
    await asyncio.sleep(0.7)
    assert len(fake.client_candidates) == count


async def test_repeated_answers_still_connect(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.answer_repeats = 3
    session = make_session()
    await session.start()
    assert session.connected
    await until(lambda: len(fake.of_type(MessageType.ACK)) == 3)


# ── the login before a CALL ──────────────────────────────────────────────────


def login_bodies(server: FakeRtcServer) -> list[int]:
    """The body type of each LOGIN ``server`` received, in order."""
    return [r.header.body_type for r in server.of_type(MessageType.LOGIN)]


#: The two requests of one login with the key exchange.
KEY_EXCHANGE_LOGIN = [BodyType.NONE, BodyType.KEY_EXCHANGE]


async def test_a_start_after_a_failed_one_logs_in_with_the_key_exchange(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """At the server of the last login, without a DISCOVER; the CALL is answered."""
    fake.call_reply = "declined"
    session = make_session()
    with pytest.raises(CallRefusedError):
        await session.start()
    fake.received.clear()
    fake.call_reply = "answer"
    await session.start()
    assert session.connected
    assert login_bodies(fake) == KEY_EXCHANGE_LOGIN
    assert session.stats().last_steps[:3] == ("login", "call", "answer")
    assert MessageType.DISCOVER not in fake.kinds()


@pytest.mark.parametrize(
    ("script", "discovers"), [("unavailable", True), ("declined", False), ("trying", False)]
)
async def test_only_a_refusal_without_a_100_makes_the_next_start_discover(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    monkeypatch: pytest.MonkeyPatch,
    script: str,
    discovers: bool,
) -> None:
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 0.3)
    fake.call_reply = script
    session = make_session()
    with pytest.raises((CallRefusedError, DeviceTimeoutError)):
        await session.start()
    fake.received.clear()
    fake.call_reply = "answer"
    await session.start()
    assert (MessageType.DISCOVER in fake.kinds()) is discovers


async def test_a_reconnect_refused_without_a_100_keeps_the_login_server(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    session = make_session()
    await session.start()
    fake.call_reply = "busy"
    fake.hang_up()
    await until(lambda: ends(session)[-1] == ([486], AttemptEnd.REFUSED_BY_SERVER))
    await session.close()
    fake.received.clear()
    fake.call_reply = "answer"
    await session.start()
    assert MessageType.DISCOVER not in fake.kinds()


@needs_second_loopback
async def test_a_start_after_a_failover_logs_in_where_the_last_login_succeeded(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
) -> None:
    fake.call_reply = "silent"
    session = make_session(ice_factory=second.ice_factory)
    await session.start()
    await session.close()
    fake.received.clear()
    second.received.clear()
    await session.start()
    assert session.connected
    assert fake.received == []
    assert login_bodies(second) == KEY_EXCHANGE_LOGIN


async def test_a_sign_in_that_failed_is_followed_by_a_discover(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A server that no longer answers a LOGIN is not tried again without asking the
    signaling host, also when the start's own bound ended the wait."""
    session = make_session()
    await session.start()
    await session.close()
    monkeypatch.setattr(session_mod, "START_TIMEOUT", 0.2)
    fake.drop_logins = 1
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    assert session.stats().last_steps == ("login",)
    monkeypatch.setattr(session_mod, "START_TIMEOUT", 10.0)
    await session.start()
    assert session.stats().last_steps[:2] == ("discover", "login")


async def test_on_step_names_each_connect_step_as_it_begins(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    steps: list[tuple[ConnectStep, Any]] = []
    session = make_session(on_step=lambda step, call: steps.append((step, call)))
    await session.start()
    assert [step for step, _ in steps] == [
        ConnectStep.DISCOVER,
        ConnectStep.LOGIN,
        ConnectStep.CALL,
        ConnectStep.ANSWER,
        ConnectStep.ICE,
        ConnectStep.DATA_CHANNEL,
    ]
    assert [call for _, call in steps[:3]] == [None, None, None]
    call = steps[3][1]
    assert call is not None
    assert all(c is call for _, c in steps[3:])
    assert call.answer is not None
    assert "sdp_info" in call.answer


async def test_on_step_ends_at_the_step_that_failed(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.call_reply = "busy"
    steps: list[ConnectStep] = []
    session = make_session(on_step=lambda step, _call: steps.append(step))
    with pytest.raises(CallRefusedError):
        await session.start()
    assert steps == [ConnectStep.DISCOVER, ConnectStep.LOGIN, ConnectStep.CALL]


async def test_a_raising_step_callback_is_logged_and_the_session_connects(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(_step: ConnectStep, _call: object) -> None:
        raise RuntimeError("observer failed")

    session = make_session(on_step=broken)
    await session.start()
    assert session.connected
    assert any(
        r.name == session_mod.__name__ and "callback failed" in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.parametrize(
    ("script", "error"), [("busy", CallRefusedError), ("hangup", CallRefusedError)]
)
async def test_a_refused_call_fails_start_with_nothing_left(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    script: str,
    error: type[Exception],
) -> None:
    fake.call_reply = script
    session = make_session()
    with pytest.raises(error):
        await session.start()
    assert not session.connected
    assert own_tasks(fake) == set()


async def test_a_refused_login_fails_start(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.refuse_login = True
    session = make_session()
    with pytest.raises(SignalingError) as caught:
        await session.start()
    assert caught.value.code == 401


async def test_ice_that_never_connects_times_out_and_ends_the_call_locally(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The failed call ends as the eufy app ends one (its socket closes, no HANGUP), and
    the next start's call is answered."""
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 0.2)
    fake.ice_connects = False
    session = make_session()
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    await until(lambda: ended_locally(fake))
    assert own_tasks(fake) == set()
    fake.ice_connects = True
    await session.start()
    assert session.connected
    assert _calls(fake) == 2
    assert fake.of_type(MessageType.HANGUP) == []


async def test_ice_with_wrong_credentials_fails(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    class Lying(PipeIce):
        async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
            await super().connect(remote_ufrag="other", remote_pwd=remote_pwd)

    def factory() -> PipeIce:
        pipe = Lying(fake)
        pipe.peer = PipeIce()
        pipe.peer.peer = pipe
        return pipe

    session = make_session(ice_factory=factory)
    with pytest.raises(CommunicationError):
        await session.start()
    assert own_tasks(fake) == set()


async def test_a_device_choosing_quic_is_refused_when_the_client_offered_it(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.transport_caps = 3
    monkeypatch.setattr(session_mod, "client_flag", lambda _kcp_type: 3)
    session = make_session()
    with pytest.raises(UnsupportedError):
        await session.start()
    await until(lambda: ended_locally(fake))
    assert fake.of_type(MessageType.HANGUP) == []


async def test_a_device_offering_quic_gets_kcp_from_this_client(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.transport_caps = 3
    session = make_session()
    await session.start()
    assert session.answer is not None
    assert session.answer.transport_caps == 3
    assert session.data_channel is not None


async def test_a_single_kcp_station_sends_no_framing_bit(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session(config=rtc_config(sdk_version="6.1.2"))
    await session.start()
    assert fake.call_info is not None
    assert not fake.call_info.data_channel


async def test_the_framing_follows_the_devices_answer(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """The device answers byte 2 = 0: bare KCP segments both ways, whatever the client sent."""
    fake.device_info = dataclasses.replace(DEVICE_INFO, data_channel=False)
    session = make_session()
    await session.start()
    assert fake.call_info is not None
    assert fake.call_info.data_channel  # the client asked for the prefix
    channel = session.data_channel
    assert channel is not None
    await channel.send_message(b"bare")
    async with asyncio.timeout(3):
        assert (await channel.recv_message()).payload == STATION_HEARTBEAT
        assert (await channel.recv_message()).payload == b"bare"


async def test_candidate_resends_stop_at_their_bound(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "CANDIDATE_RESENDS", 2)
    monkeypatch.setattr(session_mod, "candidate_resend_delay", lambda _line, _n: 0.02)
    fake.ack_candidates = False
    session = make_session()
    await session.start()
    await asyncio.sleep(0.3)
    assert len(fake.client_candidates) == 3  # the first send and two resends


async def test_acks_of_numbers_the_client_never_sent_do_not_stop_its_resends(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "candidate_resend_delay", lambda _line, _n: 0.05)
    fake.ack_candidates = False
    session = make_session()
    await session.start()
    await until(lambda: fake.client_candidates)
    assert session._attempt is not None
    own = len(session._attempt.exchange.lines)
    for foreign in (5, 6, -1, own):  # ``own``: one past the client's last number
        fake.send_info({"file_candidate_ack": foreign})
    sent = len(fake.client_candidates)
    await until(lambda: len(fake.client_candidates) >= sent + 2)
    assert session._attempt is not None
    assert session._attempt.exchange.acked == set()  # foreign numbers are not kept


async def test_device_candidates_are_capped_per_connection(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    pipes: list[PipeIce] = []

    def factory() -> PipeIce:
        pipes.append(fake.ice_factory())
        return pipes[-1]

    session = make_session(ice_factory=factory)
    await session.start()
    limit = session_mod.MAX_DEVICE_CANDIDATES
    for number in range(1, limit + 5):
        fake.send_candidate(number, f"a=candidate:{number} 1 udp 1 127.0.0.1 {number} typ host")
    await until(lambda: set(range(1, limit + 5)) <= fake.device_acks)  # every one acknowledged
    assert len(pipes[0].remote_candidates) == limit


async def test_an_acknowledged_candidate_is_not_sent_again(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "candidate_resend_delay", lambda _line, _n: 0.05)
    fake.ack_only = {0}
    two = ["candidate:1 1 udp 1 127.0.0.1 7 typ host", "candidate:2 1 udp 1 127.0.0.1 8 typ host"]

    def factory() -> PipeIce:
        pipe = fake.ice_factory()
        pipe.lines = two
        return pipe

    session = make_session(ice_factory=factory)
    await session.start()
    await asyncio.sleep(0.4)
    numbers = [c["file_candidate_num"] for c in fake.client_candidates]
    assert numbers.count(0) == 1
    assert numbers.count(1) > 2


@needs_aioice
async def test_real_ice_that_times_out_leaves_nothing_running(
    real_ice: None, handler_errors: list[dict[str, Any]]
) -> None:
    """The device's candidate never answers the checks."""
    server = await FakeRtcServer(turn=None).start()
    session = RtcSession(rtc_config(), signaling_port=server.port)
    try:
        with pytest.raises(DeviceTimeoutError):
            await session.start()
        assert ice_checks() == []
        await settled(handler_errors)
        assert server.refused == []
    finally:
        await session.close()
        await server.close()
        asyncio.get_running_loop().set_exception_handler(None)


@needs_aioice
async def test_close_during_real_ice_checks_leaves_nothing_running(
    real_ice: None, handler_errors: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 30.0)
    server = await FakeRtcServer(turn=None).start()
    session = RtcSession(rtc_config(), signaling_port=server.port)
    before = set(ice_checks())
    start = asyncio.create_task(session.start())
    try:
        await until(lambda: set(ice_checks()) - before)  # this session's checks run
        await session.close()
        with pytest.raises(CommunicationError):
            await start
        await settled(handler_errors)
        assert server.refused == []
    finally:
        await session.close()
        await server.close()
        asyncio.get_running_loop().set_exception_handler(None)


# ── the relay candidate only when no direct path answers ─────────────────────

HOLD = 0.1


@pytest.fixture
async def turn(
    real_ice: None, fake: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[TurnStandIn]:
    """The call's TURN server; the client's ICE is real, the station's answers no check."""
    monkeypatch.setattr(ice_mod, "RELAY_HOLD", HOLD)
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 0.6)
    server = await TurnStandIn(delay=0.1).start()
    fake.turn = server.record
    yield server
    await until(lambda: not server.open)
    server.close()


def sent_candidates(fake: FakeRtcServer) -> list[tuple[int, str, float]]:
    """``(number, type, when)`` of every candidate the client sent."""
    return [
        (r.payload["file_candidate_num"], candidate_type(r.payload["file_candidate"]), r.at)
        for r in fake.of_type(MessageType.INFO)
        if r.payload is not None and "file_candidate" in r.payload and not r.header.is_response
    ]


@needs_aioice
async def test_the_relay_goes_out_under_the_next_number_after_the_hold(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], turn: TurnStandIn
) -> None:
    """The hosts once the relay is allocated, the relay after the hold, each once when
    acknowledged; the record counts what is out so far."""
    session = make_session(ice_factory=IceTransport)
    start = asyncio.create_task(session.start())
    await until(lambda: fake.client_candidates)
    stats = session.stats()
    assert (stats.local_candidates, stats.last_steps[-1]) == ({"host": 1}, "ice")
    with pytest.raises(DeviceTimeoutError):
        await start
    (host, relay) = sent_candidates(fake)
    assert (host[:2], relay[:2]) == ((0, "host"), (1, "relay"))
    assert turn.allocated_at is not None
    assert turn.allocated_at < host[2]
    assert relay[2] - host[2] > HOLD - 0.02
    assert session.stats().local_candidates == {"host": 1, "relay": 1}


@needs_aioice
async def test_a_lost_relay_candidate_is_sent_again_on_a_schedule_of_its_own(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    turn: TurnStandIn,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its waits start with it, and it does not bring the host candidate back."""
    monkeypatch.setattr(
        session_mod, "candidate_resend_delay", lambda _line, n: 0.01 if n < 6 else 9.0
    )
    monkeypatch.setattr(fake, "_trickle", lambda *_args: asyncio.sleep(0))
    fake.ack_candidates = False
    session = make_session(ice_factory=IceTransport)
    start = asyncio.create_task(session.start())
    await until(lambda: len(fake.client_candidates) == 6)  # the host's waits are used up
    fake.ack_candidates, fake.ack_only = True, {0}
    with pytest.raises(DeviceTimeoutError):
        await start
    kinds = [kind for _number, kind, _at in sent_candidates(fake)]
    assert kinds == ["host"] * 6 + ["relay"] * 6


@needs_aioice
async def test_a_data_channel_comes_up_over_the_relay_when_the_direct_path_is_blocked(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    turn: TurnStandIn,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 5.0)

    class RelayedIce(PeerIce):
        hosts_known = False

        async def gather(self, **kwargs: Any) -> list[str]:
            lines = await super().gather(**kwargs)
            take_check = self.device.request_received

            def request_received(message: Any, addr: Any, protocol: Any) -> None:
                if addr in turn.made:
                    take_check(message, addr, protocol)

            self.device.request_received = request_received
            return lines

    ice = RelayedIce()
    session = make_session(ice_factory=lambda: ice)
    await session.start()
    link = session.stats().last_attempts[-1].link
    assert link is not None
    assert link.pair == ("relay", "host")
    assert session.stats().local_candidates == {"host": 1, "relay": 1}
    assert turn.open == 1
    await session.close()
    await ice.device_leaves()
    assert turn.open == 0


async def test_an_ice_connection_without_the_hold_sends_every_candidate_at_once(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    ice = PipeIce(fake)
    ice.lines = [*ice.lines, "candidate:2 1 udp 1 203.0.113.9 5 typ relay"]
    inner = fake.ice_factory()
    ice.peer, inner.peer = inner.peer, None
    assert ice.peer is not None
    ice.peer.peer = ice
    session = make_session(ice_factory=lambda: ice)
    await session.start()
    assert [c[:2] for c in sent_candidates(fake)] == [(0, "host"), (1, "relay")]


async def test_an_exchange_numbers_new_candidates_after_the_old_ones() -> None:
    """A candidate offered again keeps its number and sends nothing; a new one goes out
    alone."""
    sent: list[Any] = []
    signaling = cast("Any", SimpleNamespace(send_info=lambda _call, info: sent.append(info)))
    exchange, call = FileCandidates(), client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange.offer(signaling, call, ["candidate:a", "candidate:b"])
    exchange.offer(signaling, call, ["candidate:b"])
    assert [i["file_candidate_num"] for i in sent] == [0, 1]
    exchange.offer(signaling, call, ["candidate:c", "candidate:a"])
    assert exchange.lines == ["candidate:a", "candidate:b", "candidate:c"]
    assert [i["file_candidate_num"] for i in sent] == [0, 1, 2]


async def test_each_candidate_goes_out_again_at_its_own_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A relay candidate waits longer than a host one, and each stops at its own bound."""
    monkeypatch.setattr(session_mod, "CANDIDATE_RESENDS", 3)
    monkeypatch.setattr(
        session_mod, "candidate_resend_delay", lambda line, _n: 0.02 if "host" in line else 0.1
    )
    sent: list[int] = []
    signaling = cast(
        "Any",
        SimpleNamespace(send_info=lambda _call, info: sent.append(info["file_candidate_num"])),
    )
    call = client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange = FileCandidates()
    exchange.offer(signaling, call, ["a typ relay", "a typ host"])
    relay = asyncio.create_task(exchange.relay(signaling, call, cast("Any", None), "station"))
    await until(lambda: len(sent) == 8)
    assert sent == [0, 1, 1, 1, 1, 0, 0, 0]
    assert exchange._wait is not None
    assert exchange._wait.when() is None
    call.end()
    await relay


async def test_a_candidate_whose_sends_fail_keeps_its_waits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "candidate_resend_delay", lambda _line, _n: 0.05)
    tries: list[object] = []

    def send_info(_call: object, info: object) -> None:
        tries.append(info)
        raise SignalingError("not logged in")

    signaling = cast("Any", SimpleNamespace(send_info=send_info))
    call = client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange = FileCandidates()
    with pytest.raises(SignalingError):
        exchange.offer(signaling, call, ["candidate:a"])
    relay = asyncio.create_task(exchange.relay(signaling, call, cast("Any", None), "station"))
    await asyncio.sleep(0.12)
    call.end()
    await relay
    assert 2 <= len(tries) <= 3


async def test_a_new_candidate_is_sent_again_after_the_first_wait() -> None:
    """An exchange that waits without a bound gets the schedule's first wait."""
    signaling = cast("Any", SimpleNamespace(send_info=lambda _call, _info: None))
    call = client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange = FileCandidates()
    relay = asyncio.create_task(exchange.relay(signaling, call, cast("Any", None), "station"))
    await asyncio.sleep(0)  # it waits for an event
    assert exchange._wait is not None
    assert exchange._wait.when() is None
    begin = asyncio.get_running_loop().time()
    exchange.offer(signaling, call, ["candidate:a"])
    due = exchange._wait.when()
    call.end()
    await relay
    assert due is not None
    assert 0 <= due - begin - session_mod.candidate_resend_delay("candidate:a", 1) < 0.1


async def test_a_new_candidate_whose_first_send_fails_is_sent_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "candidate_resend_delay", lambda _line, _n: 0.01)
    sent: list[int] = []
    errors: list[Exception] = [SignalingError("not logged in")]

    def send_info(_call: object, info: dict[str, Any]) -> None:
        if errors:
            raise errors.pop()
        sent.append(info["file_candidate_num"])

    signaling = cast("Any", SimpleNamespace(send_info=send_info))
    call = client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange = FileCandidates()
    relay = asyncio.create_task(exchange.relay(signaling, call, cast("Any", None), "station"))
    await asyncio.sleep(0)  # it waits for an event
    with pytest.raises(SignalingError):
        exchange.offer(signaling, call, ["candidate:a"])
    await until(lambda: sent)
    call.end()
    await relay
    assert sent[0] == 0


async def test_a_candidate_offered_as_a_resend_falls_due_does_not_break_the_exchange(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The wait has run out, but the exchange has not resumed yet."""
    monkeypatch.setattr(session_mod, "candidate_resend_delay", lambda _line, _n: 0.01)
    sent: list[int] = []
    signaling = cast(
        "Any",
        SimpleNamespace(send_info=lambda _call, info: sent.append(info["file_candidate_num"])),
    )
    call = client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange = FileCandidates()
    exchange.offer(signaling, call, ["candidate:a"])
    relay = asyncio.create_task(exchange.relay(signaling, call, cast("Any", None), "station"))
    await asyncio.sleep(0)
    failed: list[Exception] = []

    def offer() -> None:
        assert exchange._wait is not None
        assert exchange._wait.expired()
        try:
            exchange.offer(signaling, call, ["candidate:b"])
        except RuntimeError as exc:
            failed.append(exc)

    time.sleep(0.02)  # noqa: ASYNC251 - both timers fire in one turn of the loop
    asyncio.get_running_loop().call_later(0, offer)
    await until(lambda: sent.count(1) >= 2)
    call.end()
    await relay
    assert failed == []


async def test_a_candidate_offered_after_the_call_ended_is_not_sent() -> None:
    sent: list[Any] = []
    signaling = cast("Any", SimpleNamespace(send_info=lambda _call, info: sent.append(info)))
    call = client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange = FileCandidates()
    relay = asyncio.create_task(exchange.relay(signaling, call, cast("Any", None), "station"))
    await asyncio.sleep(0)  # it waits for an event
    call.end()
    await relay
    exchange.offer(signaling, call, ["candidate:a"])
    assert sent == []


async def test_a_first_start_against_a_dead_server_gives_up_at_its_bound(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The LOGIN waits alone would take minutes; start gives up at START_TIMEOUT."""
    monkeypatch.setattr(session_mod, "START_TIMEOUT", 0.3)
    fake.drop_logins = 99
    session = make_session()
    with pytest.raises(DeviceTimeoutError):
        async with asyncio.timeout(3):
            await session.start()
    assert own_tasks(fake) == set()
    assert not session.connected
    assert ends(session) == [([], "timed_out")]
    assert session.stats().last_error == "DeviceTimeoutError"
    fake.drop_logins = 0
    monkeypatch.setattr(session_mod, "START_TIMEOUT", 5.0)
    await session.start()  # nothing of the given-up start is left in the way
    assert session.connected


async def test_start_without_the_extra_raises_before_any_socket(
    fake: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> None:
        raise MissingDependencyError("the WebRTC transport", extra="rtc")

    monkeypatch.setattr(session_mod, "require_aioice", missing)
    session = RtcSession(rtc_config(), signaling_port=fake.port)
    with pytest.raises(MissingDependencyError):
        await session.start()
    assert fake.received == []


async def test_a_second_start_returns_at_once(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    await session.start()
    await session.start()
    assert session.link_generation == 1
    assert len(fake.of_type(MessageType.CALL)) == 1


# ── loss and reconnect ───────────────────────────────────────────────────────


async def test_a_hang_up_calls_again_on_the_same_login(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], quick: None
) -> None:
    session = make_session()
    await session.start()
    fake.received.clear()
    fake.hang_up()
    await until(lambda: session.link_generation == 2 and session.connected)
    assert isinstance(session.last_error, SignalingError)
    assert fake.of_type(MessageType.LOGIN) == []
    assert MessageType.DISCOVER not in fake.kinds()
    assert _calls(fake) == 1
    assert len(fake.open_call_ports()) == 1  # the hung-up call's socket closed


async def test_a_broken_data_channel_reconnects(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], quick: None
) -> None:
    session = make_session()
    await session.start()
    await fake.break_link()
    await until(lambda: session.link_generation == 2 and session.connected)
    assert isinstance(session.last_error, CommunicationError)


async def test_heartbeats_keep_an_idle_session_up(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A station that ends a data channel its client leaves silent (a HomeBase 3) keeps an
    idle session's; nothing but heartbeats reaches it."""
    monkeypatch.setattr(session_mod, "HEARTBEAT_INTERVAL", 0.05, raising=False)
    fake.idle_close = 0.4
    causes: list[Exception | None] = []
    session = make_session(on_connection=causes.append)
    await session.start()
    await asyncio.sleep(1.0)
    assert session.connected
    assert causes == [None]
    assert session.link_generation == 1
    assert len(fake.heartbeats) > 5
    assert fake.device_received == []


@pytest.mark.usefixtures("quick")
async def test_a_station_ends_a_session_whose_heartbeats_are_too_rare(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the fake's ``idle_close``: the first heartbeat alone does not hold the
    channel; the loss is an ordinary one and the session connects again."""
    monkeypatch.setattr(session_mod, "HEARTBEAT_INTERVAL", 60.0, raising=False)
    fake.idle_close = 0.2
    causes: list[Exception | None] = []
    session = make_session(on_connection=causes.append)
    await session.start()
    await until(lambda: session.link_generation == 2)
    assert str(causes[1]) == "RTC ICE connection closed"
    assert causes[2] is None


async def test_a_peer_that_stops_acknowledging_reconnects(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    quick: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_ikcp, "IKCP_DEADLINK", 2)
    pipes: list[PipeIce] = []

    def factory() -> PipeIce:
        pipes.append(fake.ice_factory())
        return pipes[-1]

    session = make_session(ice_factory=factory)
    await session.start()
    channel = session.data_channel
    assert channel is not None
    pipes[0].drop_outbound = True
    await channel.send_message(b"lost")
    await until(lambda: session.link_generation == 2 and session.connected, timeout=10)
    assert isinstance(session.last_error, CommunicationError)


async def test_a_signaling_socket_error_while_connecting_fails_start_at_once(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """The answer would be waited for up to ANSWER_TIMEOUT; the socket error ends it."""
    fake.call_reply = "silent"
    session = make_session()
    clients: list[Any] = []
    build = session._signaling

    def keep(lost: Callable[[Exception], None]) -> Any:
        clients.append(build(lost))
        return clients[-1]

    session._signaling = keep  # type: ignore[method-assign]
    start = asyncio.create_task(session.start())
    await until(lambda: fake.of_type(MessageType.CALL))
    clients[0]._main.error_received(ConnectionRefusedError("gone"))
    with pytest.raises(CommunicationError) as caught:
        async with asyncio.timeout(2):
            await start
    assert isinstance(caught.value.__cause__, ConnectionRefusedError)
    assert own_tasks(fake) == set()


async def test_a_hang_up_during_ice_fails_start_at_once(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.ice_connects = False
    session = make_session()
    start = asyncio.create_task(session.start())
    await until(lambda: fake.client_candidates)
    fake.hang_up()
    with pytest.raises(SignalingError):
        async with asyncio.timeout(2):
            await start
    assert own_tasks(fake) == set()


async def test_a_signaling_socket_error_reconnects(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], quick: None
) -> None:
    session = make_session()
    await session.start()
    endpoint = session._attempt.signaling._main  # type: ignore[union-attr]
    assert endpoint is not None
    endpoint.error_received(ConnectionRefusedError("gone"))
    await until(lambda: session.link_generation == 2 and session.connected)
    assert isinstance(session.last_error, ConnectionRefusedError)
    assert login_bodies(fake) == KEY_EXCHANGE_LOGIN * 2
    assert session.stats().answer_codes == {"100": 2, "200": 2}  # no CALL refused


async def test_failed_reconnects_retry_and_warn_once(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    quick: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(session_mod, "reconnect_delay", lambda _n: 0.01)
    session = make_session()
    await session.start()
    fake.refuse_login = True
    endpoint = session._attempt.signaling._main  # type: ignore[union-attr]
    assert endpoint is not None
    endpoint.error_received(ConnectionRefusedError("gone"))
    await until(lambda: len(fake.of_type(MessageType.LOGIN)) >= 8)
    assert not session.connected
    fake.refuse_login = False
    await until(lambda: session.connected and session.link_generation == 2)
    warnings = [
        r for r in caplog.records if r.name == session_mod.__name__ and r.levelno == logging.WARNING
    ]
    assert len(warnings) == 1
    assert "RTC reconnect failed" in warnings[0].getMessage()


async def test_a_lost_session_waits_before_it_closes(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.3)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.01)
    session = make_session()
    await session.start()
    endpoint = session._attempt.signaling._main  # type: ignore[union-attr]
    assert endpoint is not None
    endpoint.error_received(ConnectionRefusedError("gone"))
    await until(lambda: not session.connected)
    await asyncio.sleep(0.1)
    assert fake.open_call_ports() != []  # still within the wait
    await until(lambda: ended_locally(fake))


# ── close and cancel ─────────────────────────────────────────────────────────


async def test_close_stops_everything(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    await session.start()
    await session.close()
    assert not session.connected
    assert session.data_channel is None
    assert own_tasks(fake) == set()
    await until(lambda: ended_locally(fake))
    assert fake.of_type(MessageType.HANGUP) == []
    await session.close()


async def test_close_during_connect_fails_start(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.call_reply = "silent"
    session = make_session()
    start = asyncio.ensure_future(session.start())
    await until(lambda: fake.of_type(MessageType.CALL))
    await session.close()
    with pytest.raises(CommunicationError):
        await start
    assert own_tasks(fake) == set()


async def test_a_start_queued_behind_a_close_does_not_run(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.call_reply = "silent"
    session = make_session()
    first = asyncio.ensure_future(session.start())
    await until(lambda: fake.of_type(MessageType.CALL))
    second = asyncio.ensure_future(session.start())
    await asyncio.sleep(0)
    await session.close()
    for task in (first, second):
        with pytest.raises(CommunicationError):
            await task
    assert own_tasks(fake) == set()


STEPS = {
    "discover": MessageType.DISCOVER,
    "login": MessageType.LOGIN,
    "call": MessageType.CALL,
}


@pytest.mark.parametrize("step", [*STEPS, "ice"])
async def test_a_cancelled_start_leaves_nothing_running(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], step: str
) -> None:
    if step == "discover":
        fake.transport.close()  # type: ignore[union-attr]
    elif step == "login":
        fake.drop_logins = 99
    elif step == "call":
        fake.call_reply = "silent"
    else:
        fake.ice_connects = False
    session = make_session()
    start = asyncio.ensure_future(session.start())
    if step in ("login", "call"):
        await until(lambda: fake.of_type(STEPS[step]))
    elif step == "ice":
        await until(lambda: fake.client_candidates)
    else:
        await asyncio.sleep(0.05)
    start.cancel()
    with pytest.raises(asyncio.CancelledError):
        await start
    assert own_tasks(fake) == set()
    assert not session.connected
    if step in ("call", "ice"):
        await until(lambda: ended_locally(fake))
    assert fake.of_type(MessageType.HANGUP) == []


async def test_a_cancelled_close_still_finishes(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    await session.start()
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0):
            await session.close()
    await until(lambda: not own_tasks(fake))
    await until(lambda: ended_locally(fake))


async def test_a_failing_consumer_callback_is_logged_and_the_session_runs(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(_record: object) -> None:
        raise RuntimeError("cache full")

    session = make_session(on_server_info=broken, on_connection=broken)
    await session.start()
    assert session.connected
    failures = [
        r
        for r in caplog.records
        if r.name == session_mod.__name__ and "callback failed" in r.getMessage()
    ]
    assert [r.levelno for r in failures] == [logging.WARNING]


async def test_a_start_right_after_a_cancelled_close_runs_once(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    await session.start()
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0):
            await session.close()
    await session.start()
    assert session.connected
    runs = [t for t in asyncio.all_tasks() if "_run_loop" in repr(t.get_coro())]
    assert len(runs) == 1


async def test_a_closed_session_starts_again(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    await session.start()
    await session.close()
    await session.start()
    assert session.connected
    assert session.link_generation == 2


async def test_a_reconnect_waits_after_closing_the_lost_link(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.4)
    session = make_session()
    await session.start()
    logins = len(fake.of_type(MessageType.LOGIN))
    await fake.break_link()
    await until(lambda: ended_locally(fake))
    await asyncio.sleep(0.2)
    assert len(fake.of_type(MessageType.LOGIN)) == logins  # still within the wait
    await until(lambda: session.link_generation == 2)


async def test_a_second_cancel_during_cleanup_still_closes_everything(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """A loop shutdown cancels the run again while it closes the link."""
    session = make_session()
    await session.start()
    run = session._run
    assert run is not None
    run.cancel()
    await asyncio.sleep(0)
    run.cancel()
    await asyncio.wait({run})
    assert own_tasks(fake) == set()


async def test_a_start_cancelled_twice_cleans_up_and_starts_again(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """The second cancel lands while start waits for the cancelled connect to close."""
    fake.ice_connects = False
    session = make_session()
    start = asyncio.create_task(session.start())
    await until(lambda: fake.client_candidates)
    start.cancel()
    await asyncio.sleep(0)
    start.cancel()
    with pytest.raises(asyncio.CancelledError):
        await start
    assert own_tasks(fake) == set()
    assert session._run is None
    fake.ice_connects = True
    async with asyncio.timeout(3):
        await session.start()
    assert session.connected


async def test_a_run_cancelled_twice_while_connecting_leaves_nothing(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """The second cancel lands while the run waits for its cancelled connect steps."""
    fake.ice_connects = False
    session = make_session(ice_factory=slow_to_stop(fake))
    start = asyncio.create_task(session.start())
    await until(lambda: fake.client_candidates)
    run = session._run
    assert run is not None
    run.cancel()
    await asyncio.sleep(0)
    run.cancel()
    with pytest.raises(CommunicationError):
        await start
    assert own_tasks(fake) == set()


@pytest.mark.parametrize("ticks", [1, 2, 3])
async def test_close_right_after_a_loss_during_a_reconnect_ends_the_session(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    quick: None,
    monkeypatch: pytest.MonkeyPatch,
    ticks: int,
) -> None:
    """The close lands while the reconnect's cancelled steps wind down after the loss."""
    session = make_session(ice_factory=slow_to_stop(fake))
    await session.start()
    fake.ice_connects = False
    sent = len(fake.client_candidates)
    await fake.break_link()
    await until(lambda: len(fake.client_candidates) > sent)  # the reconnect is in ICE
    closing = close_after_the_next_loss(monkeypatch, session, ticks)
    fake.hang_up()
    await until(lambda: closing)
    async with asyncio.timeout(2):
        await closing[0]
    assert run_loops() == []
    assert own_tasks(fake) == set()


@needs_aioice
@pytest.mark.parametrize("ticks", [1, 4])
async def test_close_right_after_a_loss_during_a_real_ice_reconnect_ends_the_session(
    real_ice: None,
    handler_errors: list[dict[str, Any]],
    quick: None,
    monkeypatch: pytest.MonkeyPatch,
    ticks: int,
) -> None:
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 30.0)
    server = await FakeRtcServer(turn=None).start()
    made: list[IceAgent] = []

    def factory() -> IceAgent:
        made.append(server.ice_factory() if not made else IceTransport())
        return made[-1]

    session = RtcSession(rtc_config(), signaling_port=server.port, ice_factory=factory)
    try:
        await session.start()
        await server.break_link()
        await until(lambda: len(made) == 2 and ice_checks())  # the reconnect's checks run
        closing = close_after_the_next_loss(monkeypatch, session, ticks)
        server.hang_up()
        await until(lambda: closing)
        async with asyncio.timeout(2):
            await closing[0]
        assert run_loops() == []
        await settled(handler_errors)
        assert server.refused == []
    finally:
        await session.close()
        await server.close()
        asyncio.get_running_loop().set_exception_handler(None)


async def test_a_cancel_during_the_cleanup_after_start_timeout_is_raised(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """START_TIMEOUT fired; the caller's cancel during the cleanup wins over the timeout."""
    monkeypatch.setattr(session_mod, "START_TIMEOUT", 0.2)
    fake.ice_connects = False
    session = make_session(ice_factory=slow_to_stop(fake, stop_time=0.6))
    start = asyncio.create_task(session.start())
    await asyncio.sleep(0.4)  # the bound fired; the cleanup waits for the ICE stand-in
    assert not start.done()
    start.cancel()
    with pytest.raises(asyncio.CancelledError):
        await start
    assert own_tasks(fake) == set()


async def test_close_during_a_reconnect_wait_stops_it(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 5.0)
    session = make_session()
    await session.start()
    fake.hang_up()
    await until(lambda: not session.connected)
    async with asyncio.timeout(1):
        await session.close()
    assert own_tasks(fake) == set()
    calls = len(fake.of_type(MessageType.CALL))
    await asyncio.sleep(0.1)
    assert len(fake.of_type(MessageType.CALL)) == calls


async def test_a_cancel_during_finish_reads_an_inner_task_s_own_error() -> None:
    """A cancel delivered while waiting for a task that then fails leaves no unread error."""
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    try:
        release = asyncio.Event()

        async def fails_on_its_way_out() -> None:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await release.wait()
                raise RuntimeError("cleanup failed") from None

        inner = asyncio.create_task(fails_on_its_way_out())
        await asyncio.sleep(0)
        inner.cancel()
        outer = asyncio.create_task(session_mod._finish(inner))
        await asyncio.sleep(0)
        outer.cancel()
        await asyncio.sleep(0)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await outer
        del inner
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert seen == []


async def test_on_connection_reports_each_connection_and_loss(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.05)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.05)
    seen: list[tuple[Exception | None, bool, int]] = []
    holder: list[RtcSession] = []

    def on_connection(cause: Exception | None) -> None:
        session = holder[0]
        seen.append((cause, session.connected, session.link_generation))

    session = make_session(on_connection=on_connection)
    holder.append(session)
    await session.start()
    assert seen == [(None, True, 1)]

    await fake.break_link()
    async with asyncio.timeout(5):
        while len(seen) < 3:
            await asyncio.sleep(0.01)

    lost, back = seen[1], seen[2]
    assert isinstance(lost[0], CommunicationError)
    assert (lost[1], lost[2]) == (False, 1)  # reported while down, before the reconnect
    assert back == (None, True, 2)
    await session.close()
    assert len(seen) == 3  # a close reports nothing


# ── connect record ───────────────────────────────────────────────────────────


async def test_stats_record_a_connect_that_came_up(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    assert session.stats() == RtcSessionStats()
    await session.start()
    await until(lambda: session.stats().remote_candidates)
    stats = session.stats()
    assert (stats.connect_attempts, stats.connects) == (1, 1)
    assert stats.last_steps == ("discover", "login", "call", "answer", "ice", "data_channel")
    assert stats.answer_codes == {"100": 1, "200": 1}
    assert stats.local_candidates == {"host": 1}
    assert stats.remote_candidates == {"host": 1}
    assert stats.relay_offered is True
    assert stats.selected_pair == ("host", "host")
    assert stats.seconds_to_connect is not None
    assert stats.seconds_to_connect >= 0
    assert (stats.last_error, stats.last_error_code) == (None, None)


@pytest.mark.parametrize(("script", "code"), [("unavailable", 480), ("busy", 486)])
async def test_stats_record_a_refused_call_by_its_code(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], script: str, code: int
) -> None:
    fake.call_reply = script
    session = make_session()
    for _ in range(2):
        with pytest.raises(CallRefusedError):
            await session.start()
    stats = session.stats()
    assert (stats.connect_attempts, stats.connects) == (2, 0)
    assert stats.last_steps == ("discover", "login", "call")
    assert stats.answer_codes == {str(code): 2}
    assert (stats.last_error, stats.last_error_code) == ("CallRefusedError", code)
    assert stats.seconds_to_connect is None


async def test_stats_record_ice_that_never_connects(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 0.3)
    fake.ice_connects = False
    session = make_session()
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    stats = session.stats()
    assert stats.last_steps == ("discover", "login", "call", "answer", "ice")
    assert stats.answer_codes == {"100": 1, "200": 1}
    assert stats.local_candidates == {"host": 1}
    assert stats.remote_candidates == {"host": 1}
    assert stats.selected_pair is None
    assert (stats.last_error, stats.last_error_code) == ("DeviceTimeoutError", None)


async def test_stats_time_to_connect_is_a_duration(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    await session.start()
    seconds = session.stats().seconds_to_connect
    assert seconds is not None
    assert 0 <= seconds < 30


async def test_stats_a_refused_call_offers_no_relay_reading(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.call_reply = "unavailable"
    session = make_session()
    with pytest.raises(CallRefusedError):
        await session.start()
    assert session.stats().relay_offered is None


async def test_stats_without_a_relay_say_so(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.turn = None
    session = make_session()
    await session.start()
    assert session.stats().relay_offered is False


async def test_stats_hold_no_address_serial_or_identifier(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    await session.start()
    await until(lambda: session.stats().remote_candidates)
    text = json.dumps(dataclasses.asdict(session.stats()))
    for secret in ("127.0.0.1", SYNTHETIC.station_sn, CONTACT, fake.sessions[CONTACT]):
        assert secret not in text


@pytest.mark.parametrize(
    ("codes", "accepted"), [([100], True), ([200], True), ([480], False), ([], False)]
)
def test_a_call_counts_as_accepted_on_the_servers_100_or_the_devices_200(
    codes: list[int], accepted: bool
) -> None:
    assert session_mod._accepted(cast(Any, SimpleNamespace(codes=codes))) is accepted


def test_answer_codes_past_the_bound_count_as_other() -> None:
    codes: Counter[str] = Counter({str(c): 1 for c in range(session_mod.MAX_ANSWER_CODES - 1)})
    call = SimpleNamespace(codes=[900, 901, 0])
    session_mod._count_codes(codes, [cast(Any, call)])
    assert len(codes) == session_mod.MAX_ANSWER_CODES + 1
    assert (codes["900"], codes["other"], codes["0"]) == (1, 1, 2)


def ends(session: RtcSession) -> list[tuple[list[int], str]]:
    """The answer codes and the end of each attempt the stats keep, oldest first."""
    return [([c for c, _ in a.answers], a.end) for a in session.stats().last_attempts]


@pytest.mark.parametrize(
    ("script", "codes", "end"),
    [
        ("unavailable", [480], AttemptEnd.REFUSED_BY_SERVER),
        ("declined", [100, 480], AttemptEnd.REFUSED_BY_STATION),
        ("trying", [100], AttemptEnd.STATION_SILENT),
        ("silent", [], AttemptEnd.NO_ANSWER),
        ("hangup", [100], AttemptEnd.HUNG_UP),
    ],
)
async def test_stats_say_how_an_unanswered_attempt_ended(  # noqa: PLR0917
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    monkeypatch: pytest.MonkeyPatch,
    script: str,
    codes: list[int],
    end: AttemptEnd,
) -> None:
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 0.3)
    fake.call_reply = script
    session = make_session()
    with pytest.raises((CallRefusedError, DeviceTimeoutError)):
        await session.start()
    assert ends(session) == [(codes, end)]
    [attempt] = session.stats().last_attempts
    assert attempt.trying_first is (codes[:1] == [100])


async def test_stats_age_each_attempt_from_its_begin(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """On the clock of ``SessionStats.last_connects``, so that both lists order together."""
    now = 5000.0
    clock = SimpleNamespace(monotonic=lambda: now, time=time.time)
    monkeypatch.setattr(session_mod, "time", clock)
    fake.call_reply = "unavailable"
    session = make_session()
    with pytest.raises(CallRefusedError):
        await session.start()
    now += 70.9
    fake.call_reply = "answer"
    await session.start()
    now += 30.0
    assert [a.age_s for a in session.stats().last_attempts] == [100, 30]


async def test_stats_time_each_answer_from_its_call(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The login before the CALL does not count."""
    real = SignalingClient.login

    async def slow(self: SignalingClient) -> None:
        await asyncio.sleep(0.5)
        await real(self)

    answer = fake._call

    def later(*args: Any) -> None:
        asyncio.get_running_loop().call_later(0.1, answer, *args)

    monkeypatch.setattr(SignalingClient, "login", slow)
    monkeypatch.setattr(fake, "_call", later)
    session = make_session()
    await session.start()
    [attempt] = session.stats().last_attempts
    assert [code for code, _ in attempt.answers] == [100, 200]
    assert all(80 <= ms < 450 for _, ms in attempt.answers)


async def test_stats_follow_an_attempt_from_its_connect_to_its_loss(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    seen: list[str] = []
    session: RtcSession = make_session(
        on_step=lambda _step, _call: seen.append(ends(session)[-1][1])
    )
    await session.start()
    assert set(seen) == {AttemptEnd.CONNECTING}
    assert ends(session) == [([100, 200], AttemptEnd.UP)]
    fake.hang_up()
    await until(lambda: session.link_generation == 2 and session.connected)
    await session.close()
    assert ends(session) == [([100, 200], AttemptEnd.LOST), ([100, 200], AttemptEnd.CLOSED)]


async def test_stats_name_a_sign_in_that_failed_and_an_answered_call_that_did_not_connect(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 0.1)
    session = make_session()
    fake.refuse_login = True
    with pytest.raises(SignalingError):
        await session.start()
    fake.refuse_login = False
    fake.ice_connects = False
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    assert ends(session) == [
        ([], AttemptEnd.SIGNALING_FAILED),
        ([100, 200], AttemptEnd.NOT_CONNECTED),
    ]


@pytest.mark.parametrize(
    ("error", "codes", "end"),
    [
        (asyncio.CancelledError(), [100], AttemptEnd.CLOSED),
        (DeviceTimeoutError("LOGIN"), None, AttemptEnd.SIGNALING_FAILED),
        (CommunicationError("socket"), [100], AttemptEnd.SIGNALING_FAILED),
    ],
)
def test_a_cancel_a_silent_login_and_a_socket_error_are_not_the_stations_silence(
    error: BaseException, codes: list[int] | None, end: AttemptEnd
) -> None:
    assert session_mod.connect_end(error, codes) is end


async def test_stats_call_a_cancelled_start_closed(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.drop_logins = 1
    session = make_session()
    start = asyncio.create_task(session.start())
    await until(lambda: fake.of_type(MessageType.LOGIN))
    start.cancel()
    with pytest.raises(asyncio.CancelledError):
        await start
    assert ends(session) == [([], AttemptEnd.CLOSED)]


async def test_stats_keep_the_last_ten_attempts(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    session = make_session()
    fake.call_reply = "busy"
    for _ in range(session_mod.MAX_ATTEMPTS + 1):
        with pytest.raises(CallRefusedError):
            await session.start()
    fake.call_reply = "answer"
    await session.start()
    kept = ends(session)
    assert len(kept) == session_mod.MAX_ATTEMPTS == 10
    assert kept[-2:] == [([486], AttemptEnd.REFUSED_BY_SERVER), ([100, 200], AttemptEnd.UP)]


async def test_stats_bound_the_answers_of_an_attempt(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.answer_repeats = 20
    session = make_session()
    await session.start()
    await until(lambda: session.stats().answer_codes.get("200") == 20)
    assert len(session.stats().last_attempts[-1].answers) == session_mod.MAX_ATTEMPT_ANSWERS


async def test_stats_hold_no_link_record_before_ice_connected(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 0.1)
    fake.ice_connects = False
    session = make_session()
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    assert [a.link for a in session.stats().last_attempts] == [None]


class CountingIce(PipeIce):
    """An in-memory ICE connection with the counts a test sets."""

    counts: Any = None

    def link_counts(self) -> Any:
        if isinstance(self.counts, Exception):
            raise self.counts
        return self.counts


def counting(fake: FakeRtcServer, counts: Any) -> Callable[[], PipeIce]:
    def factory() -> PipeIce:
        pipe = fake.ice_factory()
        pipe.__class__ = CountingIce
        pipe.counts = counts  # type: ignore[attr-defined]
        return pipe

    return factory


async def test_a_link_record_is_current_while_up_and_kept_as_it_ended(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Its times count back from the snapshot while the link is up, then from its end."""
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)
    now = 5000.0
    clock = SimpleNamespace(monotonic=lambda: now, time=time.time)
    monkeypatch.setattr(session_mod, "time", clock)
    counts = IceLinkCounts(
        checks_sent=4,
        checks_answered=3,
        answered_at=5010.5,
        packets=70,
        packet_at=5019.0,
        pair=("host", "srflx"),
        own_address=False,
    )
    session = make_session(ice_factory=counting(fake, counts))
    await session.start()
    now += 20.9
    record = RtcLinkRecord(
        up_s=20,
        checks_sent=4,
        checks_answered=3,
        since_answer_s=10,
        packets=70,
        since_packet_s=1,
        pair=("host", "srflx"),
        own_address=False,
        messages={"heartbeat": 1},
    )
    assert [a.link for a in session.stats().last_attempts] == [record]
    now += 1.0
    await session.close()
    now += 500.0
    [attempt] = session.stats().last_attempts
    ended = dataclasses.replace(record, up_s=21, since_answer_s=11, since_packet_s=2)
    assert (attempt.end, attempt.link, attempt.age_s) == (AttemptEnd.CLOSED, ended, 521)
    lines = [r for r in caplog.records if "RTC link ended" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in lines] == [
        (
            logging.DEBUG,
            f"{redact_serial(SYNTHETIC.station_sn)}: RTC link ended (closed): up_s=21, "
            "ended_by=None, checks_sent=4, checks_answered=3, since_answer_s=11, packets=70, "
            "since_packet_s=2, pair=host/srflx, own_address=False, messages={'heartbeat': 1}, "
            "refused=0",
        )
    ]


@pytest.mark.parametrize("counts", [None, RuntimeError("192.0.2.1")])
async def test_an_ice_connection_without_counts_leaves_those_numbers_out(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], counts: Any
) -> None:
    session = make_session(ice_factory=counting(fake, counts))
    await session.start()
    record = RtcLinkRecord(up_s=0, pair=("host", "host"), messages={"heartbeat": 1})
    assert session.stats().last_attempts[-1].link == record
    await session.close()
    assert session.stats().last_attempts[-1].link == record


@pytest.mark.parametrize(
    ("cause", "by"),
    [
        ("hang_up", LinkEnd.HUNG_UP),
        ("break_link", LinkEnd.ICE),
        ("kcp", LinkEnd.KCP),
        ("signaling", LinkEnd.SIGNALING),
        ("consent", LinkEnd.CONSENT),
    ],
)
async def test_a_lost_link_says_what_ended_it(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    monkeypatch: pytest.MonkeyPatch,
    cause: str,
    by: LinkEnd,
) -> None:
    """From the moment the loss is reported, and after the link was closed."""
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 5.0)
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 5.0)
    seen: list[RtcAttempt] = []

    def report(exc: Exception | None) -> None:
        if exc is not None:
            seen.append(session.stats().last_attempts[-1])

    counts = IceLinkCounts(consent_lost=cause == "consent")
    session: RtcSession = make_session(ice_factory=counting(fake, counts), on_connection=report)
    await session.start()
    attempt = session._attempt
    assert attempt is not None
    assert attempt.channel is not None
    if cause == "hang_up":
        fake.hang_up()
    elif cause == "kcp":
        attempt.channel._kcp.state = 0xFFFFFFFF
    elif cause == "signaling":
        attempt.signaling._on_lost(SignalingError("socket"))  # type: ignore[misc]
    else:
        await fake.break_link()
    await until(lambda: seen)
    await session.close()
    for kept in (seen[0], session.stats().last_attempts[-1]):
        assert kept.link is not None
        assert (kept.end, kept.link.ended_by) == (AttemptEnd.LOST, by)


async def test_a_lost_links_times_end_at_the_loss_not_at_the_later_close(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a signaling loss the session waits before it closes the link."""
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 5.0)
    now = 5000.0
    clock = SimpleNamespace(monotonic=lambda: now, time=time.time)
    monkeypatch.setattr(session_mod, "time", clock)
    counts = IceLinkCounts(checks_sent=2, checks_answered=1, answered_at=5006.0)
    session = make_session(ice_factory=counting(fake, counts))
    await session.start()
    attempt = session._attempt
    assert attempt is not None
    now += 10.0
    attempt.signaling._on_lost(SignalingError("socket"))  # type: ignore[misc]
    await until(lambda: not session.connected)
    now += 3.0
    later = dataclasses.replace(counts, packets=1, packet_at=now)
    attempt.ice.counts = later  # type: ignore[union-attr]
    record = RtcLinkRecord(
        up_s=10,
        ended_by=LinkEnd.SIGNALING,
        checks_sent=2,
        checks_answered=1,
        since_answer_s=4,
        packets=1,
        since_packet_s=0,
        pair=("host", "host"),
        messages={"heartbeat": 1},
    )
    assert session.stats().last_attempts[-1].link == record
    await session.close()
    assert session.stats().last_attempts[-1].link == record


async def test_a_link_record_counts_the_stations_messages(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    """By type and also after the link closed, with the datagrams on a stream nobody runs."""
    fake.heartbeat_every = None
    fake.unasked = [(DataMsgType.NOTIFY, b"n"), (DataMsgType.HEARTBEAT, b"h"), (77, b"?")] * 2
    session = make_session()
    await session.start()
    channel = session.data_channel
    assert channel is not None
    await until(lambda: sum(channel.counts().messages.values()) == 6)
    channel._feed(encode_kcp_prefix(struct.pack("<IBBHIIII", 9, 81, 0, 128, 0, 0, 0, 0), conv=9))
    expected = ({"notify": 2, "heartbeat": 2, "other": 2}, 1)
    link = session.stats().last_attempts[-1].link
    assert link is not None
    assert (link.messages, link.refused) == expected
    await session.close()
    link = session.stats().last_attempts[-1].link
    assert link is not None
    assert (link.messages, link.refused) == expected


async def test_a_station_that_never_speaks_is_called_again(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The start fails, its record tells the silent link; the running session calls again."""
    monkeypatch.setattr(data_channel_mod, "FIRST_MESSAGE_TIMEOUT", 0.3)
    fake.heartbeat_every = None
    session = make_session()
    with pytest.raises(CommunicationError):
        await session.start()
    [attempt] = session.stats().last_attempts
    assert attempt.link is not None
    assert (attempt.end, attempt.link.ended_by) == (AttemptEnd.NOT_CONNECTED, LinkEnd.SILENT)
    assert attempt.link.messages == {}


async def test_a_start_on_a_silent_station_says_so(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(data_channel_mod, "FIRST_MESSAGE_TIMEOUT", 0.3)
    fake.heartbeat_every = None
    with pytest.raises(CommunicationError, match="no message from the station within"):
        await make_session().start()


async def test_a_signaling_loss_before_the_first_message_names_the_signaling(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.heartbeat_every = None
    session = make_session()
    start = asyncio.create_task(session.start())
    await until(lambda: bool(fake.device_channels))
    session._newest.signaling._on_lost(OSError("gone"))  # type: ignore[union-attr,misc]
    with pytest.raises(CommunicationError):
        await start
    [attempt] = session.stats().last_attempts
    assert attempt.link is not None
    assert (attempt.end, attempt.link.ended_by) == (AttemptEnd.NOT_CONNECTED, LinkEnd.SIGNALING)


async def test_a_close_before_the_first_message_is_no_loss(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    fake.heartbeat_every = None
    session = make_session()
    start = asyncio.create_task(session.start())
    await until(lambda: bool(fake.device_channels))
    await session.close()
    with contextlib.suppress(CommunicationError, asyncio.CancelledError):
        await start
    [attempt] = session.stats().last_attempts
    assert attempt.link is not None
    assert (attempt.end, attempt.link.ended_by) == (AttemptEnd.CLOSED, None)


async def test_a_station_that_falls_silent_is_called_again(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(data_channel_mod, "SILENT_AFTER", 0.9)
    session = make_session()
    await session.start()
    await asyncio.sleep(1.3)  # acknowledgements of the heartbeat alone keep the link
    assert (session.connected, session.link_generation) == (True, 1)
    calls = len(fake.call_kinds())
    device = fake.device_channels[0]
    device._transport.drop_outbound = True  # type: ignore[attr-defined]
    await until(lambda: session.link_generation == 2)
    assert len(fake.call_kinds()) == calls + 1
    lost = session.stats().last_attempts[0]
    assert lost.link is not None
    assert (lost.end, lost.link.ended_by) == (AttemptEnd.LOST, LinkEnd.SILENT)


async def test_no_address_reaches_an_attempts_record_or_its_log_line(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], caplog: pytest.LogCaptureFixture
) -> None:
    """The candidates of both sides, their types, the pair and the error text hold one."""
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)
    address, port = "198.51.100.77", 45678
    line = f"candidate:1 1 udp 1 {address} {port} typ {address}"

    def factory() -> PipeIce:
        pipe = fake.ice_factory()
        pipe.lines = [line]
        pipe.selected_pair = lambda: (address, f"{address}:{port}")  # type: ignore[method-assign]
        return pipe

    session = make_session(ice_factory=factory)
    await session.start()
    fake.send_candidate(1, f"a={line}")
    await until(lambda: session.stats().remote_candidates.get("other"))
    assert session._attempt is not None
    texts = [repr(session.stats()), json.dumps(dataclasses.asdict(session.stats()))]
    session._attempt.lose(CommunicationError(f"{address}:{port} went away"))
    await until(lambda: session.stats().last_attempts[0].end is AttemptEnd.LOST)
    await session.close()
    texts += [repr(session.stats()), json.dumps(dataclasses.asdict(session.stats()))]
    texts += [r.getMessage() for r in caplog.records if "RTC link ended" in r.getMessage()]
    assert len(texts) >= 5
    assert not [text for text in texts if address in text or str(port) in text]


# ── a link's record over real ICE ────────────────────────────────────────────

#: How much faster than real time aioice's consent checks and the record's clock run below.
SPEED = 20


class PeerIce(IceTransport):
    """The client's ICE connection with a device's aioice connection opposite it, which has
    the credentials the fake server's answer repeats."""

    hosts_known = True
    """Whether the device knows the client's host addresses, and so can use the direct path."""

    def __init__(self) -> None:
        super().__init__()
        self.device: Any = None
        self.answering: asyncio.Task[None] | None = None
        self.channel: KcpDataChannel | None = None

    async def gather(self, *, local_ufrag: str, local_pwd: str, turn: Any) -> list[str]:
        lines = await super().gather(local_ufrag=local_ufrag, local_pwd=local_pwd, turn=turn)
        aioice = require_aioice()
        device = self.device = aioice.Connection(
            ice_controlling=True,
            use_ipv6=False,
            local_username=local_ufrag,
            local_password=local_pwd,
        )
        device.remote_username, device.remote_password = local_ufrag, local_pwd
        await device.gather_candidates()
        for line in lines if self.hosts_known else ():
            await device.add_remote_candidate(aioice.Candidate.from_sdp(line.split(":", 1)[1]))
        for candidate in device.local_candidates:
            self.add_remote_candidate(f"candidate:{candidate.to_sdp()}")
        self.answering = asyncio.create_task(device.connect())
        return lines

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        await super().connect(remote_ufrag=remote_ufrag, remote_pwd=remote_pwd)
        assert self.answering is not None
        await self.answering
        self.channel = KcpDataChannel(self.device)
        self.channel.send_nowait(STATION_HEARTBEAT, msg_type=DataMsgType.HEARTBEAT)

    async def device_leaves(self) -> None:
        assert self.channel is not None
        await self.channel.close()


class SelfIce(IceTransport):
    """An ICE connection that is given its own candidates as the station's."""

    async def gather(self, *, local_ufrag: str, local_pwd: str, turn: Any) -> list[str]:
        lines = await super().gather(local_ufrag=local_ufrag, local_pwd=local_pwd, turn=turn)
        for line in lines:
            self.add_remote_candidate(line)
        return lines


@pytest.fixture
def fast_consent(real_ice: None, fake: FakeRtcServer, monkeypatch: pytest.MonkeyPatch) -> None:
    """aioice's consent checks, the heartbeat and the record's clock :data:`SPEED` times
    faster; an answer to a check may take 50 ms. No relay, no reconnect."""
    aioice = require_aioice()
    clock = SimpleNamespace(monotonic=lambda: time.monotonic() * SPEED, time=time.time)
    monkeypatch.setattr(aioice.ice, "CONSENT_INTERVAL", aioice.ice.CONSENT_INTERVAL / SPEED)
    monkeypatch.setattr(aioice.stun, "RETRY_RTO", 0.05)
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 1.0)
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 5.0)
    monkeypatch.setattr(session_mod, "HEARTBEAT_INTERVAL", HEARTBEAT_INTERVAL / SPEED)
    monkeypatch.setattr(session_mod, "time", clock)
    monkeypatch.setattr(ice_mod, "time", clock)
    monkeypatch.setattr(ice_mod, "COUNT_INTERVAL", ice_mod.COUNT_INTERVAL / SPEED)
    fake.turn = None


async def ended_link(session: RtcSession) -> tuple[AttemptEnd, RtcLinkRecord]:
    """The newest connect's end and link record once the link is down."""
    await until(lambda: not session.connected, timeout=6)
    attempt = session.stats().last_attempts[-1]
    assert attempt.link is not None
    return attempt.end, attempt.link


@needs_aioice
@pytest.mark.parametrize("station", ["stays", "leaves", "never_answers", "answers_no_check"])
async def test_a_link_record_tells_what_the_station_did(
    make_session: Callable[..., RtcSession], fast_consent: None, station: str
) -> None:
    ice = PeerIce()
    session = make_session(ice_factory=lambda: ice)
    await session.start()
    try:
        if station == "answers_no_check":
            ice.device.request_received = lambda *_args: None
        elif station != "never_answers":
            await asyncio.sleep(15 / SPEED)
        if station == "stays":
            await session.close()
        elif station != "answers_no_check":
            await ice.device_leaves()
        end, link = await ended_link(session)
    finally:
        await session.close()
        await ice.device_leaves()
    assert (link.pair, link.own_address) == (("host", "host"), False)
    sent, answered, packets = link.checks_sent, link.checks_answered, link.packets
    answer_s, packet_s = link.since_answer_s, link.since_packet_s
    assert sent is not None
    assert answered is not None
    assert packets is not None
    if station == "stays":
        assert (end, link.ended_by) == (AttemptEnd.CLOSED, None)
        assert link.up_s >= 14
        assert sent >= answered >= 1
        assert answer_s is not None
        assert answer_s < link.up_s
        assert packets >= 5
        assert packet_s is not None
        assert packet_s <= 10
        return
    assert (end, link.ended_by) == (AttemptEnd.LOST, LinkEnd.CONSENT)
    assert link.up_s >= 24
    if station == "leaves":
        assert answered >= 1
        assert sent >= answered + 6
        assert answer_s is not None
        assert 24 <= answer_s < link.up_s
        assert packets >= 5
        assert packet_s is not None
        assert 20 <= packet_s < link.up_s
        return
    assert (sent, answered, answer_s) == (6, 0, None)
    if station == "never_answers":
        assert packets <= 3
    else:
        assert packets >= 20
        assert packet_s is not None
        assert packet_s <= 10


@needs_second_loopback
@needs_aioice
async def test_a_link_record_tells_a_link_to_ourselves(
    make_session: Callable[..., RtcSession], fast_consent: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three own addresses and a path with a delay: most connects end at ourselves."""
    aioice = require_aioice()
    hosts = ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
    monkeypatch.setattr(aioice.ice, "get_host_addresses", lambda **_kw: hosts)
    send = aioice.ice.StunProtocol.send_stun
    rng = random.Random(1)

    def later(self: Any, message: Any, addr: Any) -> None:
        def sent() -> None:
            if not self.transport.is_closing():
                send(self, message, addr)

        asyncio.get_running_loop().call_later(rng.uniform(0, 0.02), sent)

    monkeypatch.setattr(aioice.ice.StunProtocol, "send_stun", later)
    session = make_session(ice_factory=SelfIce)
    for _ in range(12):
        with contextlib.suppress(DeviceTimeoutError):
            await session.start()
            break
    end, link = await ended_link(session)
    assert (end, link.ended_by) == (AttemptEnd.LOST, LinkEnd.CONSENT)
    assert link.own_address is True
    assert link.packets


# ── signaling-server failover ─────────────────────────────────────────────────

SECOND = "127.0.0.2"


@pytest.fixture
def fast_failover(monkeypatch: pytest.MonkeyPatch) -> None:
    """The failover waits shortened, the longest one equal to the CALL window as in
    production."""
    monkeypatch.setattr(servers_mod, "NOREPLY_WAITS", (0.2, 0.3, 0.4))
    monkeypatch.setattr(servers_mod, "CALL_WINDOW", 0.4)
    monkeypatch.setattr(servers_mod, "ALIVE_WINDOW", 0.1)
    monkeypatch.setattr(servers_mod, "SWITCH_GAP", 0.1)


@pytest.fixture
async def second(fake: FakeRtcServer) -> AsyncIterator[FakeRtcServer]:
    """A second signaling server on another loopback address, named as a backup."""
    server = await FakeRtcServer().start(SECOND, fake.port)
    fake.saddrs = [SECOND]
    yield server
    await server.close()
    assert server.refused == []
    assert server.of_type(MessageType.HANGUP) == []


def _calls(server: FakeRtcServer) -> int:
    """How many CALLs ``server`` got, copies left out."""
    return len(server.placed_calls())


@needs_second_loopback
async def test_a_call_without_a_100_moves_to_the_next_server(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
) -> None:
    fake.call_reply = "silent"
    session = make_session(ice_factory=second.ice_factory)
    await session.start()
    assert session.connected
    assert (_calls(fake), _calls(second)) == (1, 1)
    await until(lambda: ended_locally(fake))  # the abandoned call, on its own server
    assert fake.of_type(MessageType.HANGUP) == []
    assert second.of_type(MessageType.LOGIN)  # a login of its own on the next server
    stats = session.stats()
    assert stats.last_steps == (
        "discover",
        "login",
        "call",
        "login",
        "call",
        "answer",
        "ice",
        "data_channel",
    )
    assert (stats.servers_known, stats.servers_tried, stats.servers_failed) == (2, 2, 1)
    assert session._servers.rounds == 0  # the second server's 100 starts the waits over


@needs_second_loopback
async def test_when_every_server_stays_silent_the_call_times_out(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 2.0)
    fake.call_reply = second.call_reply = "silent"
    session = make_session(ice_factory=second.ice_factory)
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    assert _calls(fake) >= 2  # back to the first once both failed
    assert _calls(second) >= 1
    stats = session.stats()
    assert (stats.servers_known, stats.servers_failed) == (2, 2)


async def test_a_single_server_keeps_its_login_and_gets_each_call_in_turn(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 1.0)
    fake.call_reply = "silent"
    session = make_session()
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    assert _calls(fake) == 3  # one per 0.4 s window within the 1 s bound
    assert login_bodies(fake) == KEY_EXCHANGE_LOGIN
    assert fake.of_type(MessageType.HANGUP) == []
    stats = session.stats()
    assert (stats.servers_known, stats.servers_tried, stats.servers_failed) == (1, 1, 1)
    assert session._servers.rounds >= 2


@needs_second_loopback
async def test_a_call_answered_in_time_stays_on_its_server(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
) -> None:
    session = make_session()
    await session.start()
    assert (_calls(fake), _calls(second)) == (1, 0)
    assert session.stats().servers_failed == 0


@needs_second_loopback
async def test_every_silent_server_ends_at_the_answer_bound_with_the_rounds_kept(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 2.0)
    fake.call_reply = second.call_reply = "silent"
    session = make_session(ice_factory=second.ice_factory)
    loop = asyncio.get_running_loop()
    began = loop.time()
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    assert loop.time() - began < 2.5  # one bound from the first CALL, not per switch
    assert session._servers.rounds >= 3  # no 100 came: the waits do not start over
    assert session._servers.switches >= 3  # the longest wait still switches


@needs_second_loopback
async def test_a_dead_backup_login_keeps_the_answer_bound(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 2.0)
    monkeypatch.setattr(client_mod, "login_retry_delays", lambda _rng: [1.5, 1.5, 1.5, 1.5])
    fake.call_reply = "silent"
    second.drop_logins = 100
    session = make_session(ice_factory=second.ice_factory)
    loop = asyncio.get_running_loop()
    began = loop.time()
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    assert loop.time() - began < 3.0
    assert session.stats().servers_tried == 1  # an unanswered login proves nothing


@needs_second_loopback
async def test_a_refused_switch_login_counts_no_server_tried(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
) -> None:
    fake.call_reply = "silent"
    second.refuse_login = True
    session = make_session(ice_factory=second.ice_factory)
    with pytest.raises(SignalingError):
        await session.start()
    assert second.of_type(MessageType.LOGIN)
    assert session.stats().servers_tried == 1


@needs_second_loopback
async def test_a_switch_drops_the_old_servers_login_while_it_logs_in(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_mod, "login_retry_delays", lambda _rng: [5.0])
    fake.call_reply = "silent"
    second.drop_logins = 100
    session = make_session(ice_factory=second.ice_factory)
    task = asyncio.get_running_loop().create_task(session.start())
    await until(lambda: bool(second.of_type(MessageType.LOGIN)))
    attempt = session._newest
    assert attempt is not None
    assert not attempt.signaling.logged_in  # the first server's key and contact are gone
    await session.close()
    with pytest.raises(CommunicationError):
        await task


@needs_second_loopback
async def test_a_lone_server_discovers_again_after_the_failure_streak(
    fake: FakeRtcServer,
    second: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    fast_failover: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 5.0)
    monkeypatch.setattr(servers_mod, "REDISCOVER_STREAK", 0.4)
    fake.saddrs = []  # the DISCOVER answer names one server and no backups
    fake.server_addr = SECOND
    second.call_reply = "silent"
    session = make_session()
    task = asyncio.get_running_loop().create_task(session.start())
    await until(lambda: _calls(second) == 1)
    fake.server_addr = "self"  # the next DISCOVER names the signaling host itself
    fake.saddrs = ["192.0.2.9"]  # and a backup, which the pool takes too
    async with asyncio.timeout(5):
        await task
    assert session.connected
    discovers = [r for r in fake.of_type(MessageType.DISCOVER) if not r.header.is_response]
    assert len(discovers) == 2
    # the lone server gets a CALL per window until the streak is long enough
    assert (_calls(second), _calls(fake)) == (2, 1)
    await until(lambda: ended_locally(second))
    assert second.of_type(MessageType.HANGUP) == []
    stats = session.stats()
    assert stats.last_steps == (
        "discover",
        "login",
        "call",
        "call",
        "discover",
        "login",
        "call",
        "answer",
        "ice",
        "data_channel",
    )
    assert (stats.servers_known, stats.servers_tried, stats.servers_failed) == (3, 2, 1)


# ── restart of the data call ─────────────────────────────────────────────────


def test_a_call_restarts_two_check_ticks_later() -> None:
    assert (session_mod.CHECK_TICK, session_mod.RESTART_DELAY) == (0.2, 0.4)
    assert servers_mod.CALL_WINDOW == 20.0


@pytest.mark.parametrize(
    ("exc", "kept", "plan"),
    [
        (CallRefusedError("unavailable", code=480), True, Restart.RELOGIN),
        (CallRefusedError("busy", code=486), True, Restart.CALL),
        (CallRefusedError("hung up"), True, Restart.CALL),
        (DeviceTimeoutError("no answer"), True, Restart.CALL),
        (CommunicationError("data channel closed"), True, Restart.CALL),
        (UnsupportedError("QUIC"), True, Restart.BACKOFF),
        (ProtocolError("no sdp_info"), True, Restart.BACKOFF),
        (CallRefusedError("unavailable", code=480), False, Restart.BACKOFF),
        (DeviceTimeoutError("no LOGIN answer"), False, Restart.BACKOFF),
    ],
)
def test_the_restart_plan_follows_the_failure(exc: Exception, kept: bool, plan: Restart) -> None:
    assert restart_plan(exc, login_kept=kept) is plan


@pytest.mark.parametrize(
    ("exc", "sent", "now", "wait"),
    [
        (CallRefusedError("busy", code=486), 100.0, 101.0, 19.0),
        (CallRefusedError("busy", code=486), 100.0, 119.9, 0.4),
        (CallRefusedError("other", code=503), 100.0, 105.0, 15.0),
        (CallRefusedError("busy", code=486), None, 101.0, 0.4),
        (CallRefusedError("unavailable", code=480), 100.0, 101.0, 0.4),
        (CallRefusedError("hung up"), 100.0, 101.0, 0.4),
        (DeviceTimeoutError("no answer"), 100.0, 101.0, 0.4),
    ],
)
def test_a_refused_call_is_given_up_at_its_connect_window(
    exc: Exception, sent: float | None, now: float, wait: float
) -> None:
    assert restart_delay(exc, sent=sent, now=now) == pytest.approx(wait)


async def test_a_lost_call_calls_again_on_the_same_login_after_the_restart_delay(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.3)
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 5.0)  # only a signaling loss waits these
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 5.0)
    losses: list[float] = []
    loop = asyncio.get_running_loop()

    def lost(cause: Exception | None) -> None:
        if cause is not None:
            losses.append(loop.time())

    session = make_session(on_connection=lost)
    await session.start()
    fake.received.clear()
    await fake.break_link()
    await until(lambda: session.link_generation == 2 and session.connected)
    calls = [r for r in fake.of_type(MessageType.CALL) if not r.header.is_response]
    assert len(calls) == 1
    assert calls[0].at - losses[0] >= 0.3 - 0.02
    assert fake.of_type(MessageType.LOGIN) == []
    assert MessageType.DISCOVER not in fake.kinds()
    assert len(fake.open_call_ports()) == 1  # the lost call's socket closed


async def test_a_480_logs_in_again_before_the_next_call_at_the_apps_pace(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 0.6)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.4)
    session = make_session()
    await session.start()
    fake.received.clear()
    fake.call_reply = "unavailable"
    fake.hang_up()
    await until(lambda: _calls(fake) >= 3, timeout=5)
    fake.call_reply = "answer"
    await until(lambda: session.connected and session.link_generation == 2, timeout=5)
    requests = [
        r
        for r in fake.received
        if r.header.message_type in (MessageType.CALL, MessageType.LOGIN)
        and not r.header.is_response
    ]
    kinds = [MessageType(r.header.message_type).name for r in requests]
    # every refused CALL is followed by a login before the next CALL
    assert kinds[:7] == ["CALL", "LOGIN", "LOGIN", "CALL", "LOGIN", "LOGIN", "CALL"]
    refused_second, reset = requests[3], requests[4]
    assert reset.at - refused_second.at >= 0.4 - 0.02  # the re-login was too soon: reset
    assert reset.addr[1] != requests[1].addr[1]  # on a new socket
    assert requests[1].addr[1] == requests[2].addr[1]  # the first re-login on the same one
    assert MessageType.DISCOVER not in fake.kinds()
    assert session.stats().answer_codes["480"] >= 2
    failed = [
        r
        for r in caplog.records
        if r.name == session_mod.__name__ and "RTC reconnect failed" in r.getMessage()
    ]
    assert len(failed) >= 2
    assert [r.levelno for r in failed if r.levelno >= logging.WARNING] == [logging.WARNING]


async def test_a_failing_login_after_a_480_is_the_last_error_and_warns_with_the_reconnects(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 0.6)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.05)
    monkeypatch.setattr(session_mod, "reconnect_delay", lambda _n: 0.05)
    session = make_session()
    await session.start()
    fake.call_reply = "unavailable"
    fake.refuse_login = True
    fake.hang_up()

    def failed() -> list[logging.LogRecord]:
        return [
            r
            for r in caplog.records
            if r.name == session_mod.__name__ and " failed: " in r.getMessage()
        ]

    await until(lambda: len(failed()) >= 5, timeout=5)
    whats = [r.getMessage().split(" failed: ")[0].split(": RTC ")[1] for r in failed()]
    # the 480, the re-login, its one reset, then sign-ins at the back-off
    assert whats[:3] == ["reconnect", "re-login after a 480", "signaling reset"]
    assert set(whats[3:]) == {"reconnect"}
    error = session.last_error
    assert isinstance(error, (SignalingError, DeviceTimeoutError))
    assert not isinstance(error, CallRefusedError)  # the refused login, not the 480
    warnings = [
        r for r in caplog.records if r.name == session_mod.__name__ and r.levelno >= logging.WARNING
    ]
    assert len(warnings) == 1  # the 480's, then the logins share its 5 minutes
    assert "RTC reconnect failed" in warnings[0].getMessage()
    session._warned = LogThrottle(0.25)  # the 5 minutes pass
    caplog.clear()
    await until(lambda: len(failed()) >= 6, timeout=5)
    assert {r.levelno for r in failed()} == {logging.WARNING, logging.DEBUG}


async def test_a_relogin_that_cannot_open_a_new_socket_signs_in_again(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "reconnect_delay", lambda _n: 0.01)
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 0.6)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.05)
    session = make_session()
    await session.start()
    opens = 0
    calls_at_failure = -1
    real_open = client_mod.SignalingClient.open

    async def open_once_failing(self: client_mod.SignalingClient) -> None:
        nonlocal opens, calls_at_failure
        opens += 1
        if opens == 1:
            calls_at_failure = _calls(fake)
            raise OSError("no socket")
        await real_open(self)

    monkeypatch.setattr(client_mod.SignalingClient, "open", open_once_failing)
    fake.call_reply = "unavailable"
    fake.hang_up()
    await until(lambda: opens >= 1, timeout=5)
    fake.call_reply = "answer"
    await until(lambda: session.connected and session.link_generation == 2, timeout=5)
    # the first data call, then two refused restarts: re-login on the socket, then the reset
    assert calls_at_failure == 3
    assert opens == 2  # the reset without a socket, then the second one on a new client
    # the first connect, two refused calls, the taken one: no CALL on the unopened client
    assert session.stats().connect_attempts == 4
    assert len(fake.open_call_ports()) == 1
    failed = "RTC re-login after a 480 failed: no socket"
    assert any(failed in r.getMessage() for r in caplog.records)


async def test_restarts_leave_the_sign_in_back_off_at_its_first_step(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 0.1)
    steps: list[int] = []

    def delay(n: int) -> float:
        steps.append(n)
        return 0.01

    monkeypatch.setattr(session_mod, "reconnect_delay", delay)
    session = make_session()
    await session.start()
    fake.call_reply = "silent"
    fake.hang_up()
    await until(lambda: _calls(fake) >= 4)  # three unanswered restarts
    fake.call_reply = "answer"
    endpoint = session._newest.signaling._main  # type: ignore[union-attr]
    assert endpoint is not None
    endpoint.error_received(ConnectionRefusedError("gone"))
    await until(lambda: session.connected and session.link_generation == 2)
    assert steps == [1]


async def test_a_busy_call_is_called_again_at_the_end_of_its_connect_window(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "CALL_WINDOW", 0.5)
    session = make_session()
    await session.start()
    fake.received.clear()
    fake.call_reply = "busy"
    fake.hang_up()
    await until(lambda: _calls(fake) >= 2, timeout=5)
    calls = [r for r in fake.of_type(MessageType.CALL) if not r.header.is_response]
    assert calls[1].at - calls[0].at >= 0.5 - 0.02  # the 486'd CALL's window, not the tick


async def test_a_socket_error_while_a_restart_calls_takes_the_back_off(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "reconnect_delay", lambda _n: 0.3)
    session = make_session()
    await session.start()
    fake.call_reply = "silent"
    fake.hang_up()
    await until(lambda: _calls(fake) == 2)  # the restart's CALL, unanswered
    fake.received.clear()
    fake.call_reply = "answer"
    endpoint = session._newest.signaling._main  # type: ignore[union-attr]
    assert endpoint is not None
    failed = asyncio.get_running_loop().time()
    endpoint.error_received(ConnectionRefusedError("gone"))
    await until(lambda: session.connected and session.link_generation == 2)
    logins = fake.of_type(MessageType.LOGIN)
    assert logins  # a sign-in on a new client, after the back-off
    assert logins[0].at - failed >= 0.3 - 0.02


async def test_a_signaling_loss_while_a_restart_waits_signs_in_again(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.3)
    session = make_session()
    await session.start()
    kept = session._attempt.signaling  # type: ignore[union-attr]
    await fake.break_link()
    await until(lambda: not session.connected)
    fake.received.clear()
    assert kept._main is not None
    kept._main.error_received(ConnectionRefusedError("gone"))  # within the restart wait
    await until(lambda: session.connected and session.link_generation == 2)
    assert fake.of_type(MessageType.LOGIN)
    assert session._attempt is not None
    assert session._attempt.signaling is not kept


async def test_no_call_after_close_while_a_restart_waits(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.3)
    session = make_session()
    await session.start()
    fake.received.clear()
    await fake.break_link()
    await until(lambda: not session.connected)
    await session.close()
    await asyncio.sleep(0.4)
    assert _calls(fake) == 0
    assert own_tasks(fake) == set()
    assert fake.open_call_ports() == []


async def test_no_call_after_close_while_a_relogin_waits(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 5.0)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.3)
    session = make_session()
    await session.start()
    fake.call_reply = "unavailable"
    fake.hang_up()
    await until(lambda: _calls(fake) >= 3)  # the second 480 waits for the reset
    calls = _calls(fake)
    await session.close()
    await asyncio.sleep(0.4)
    assert _calls(fake) == calls
    assert own_tasks(fake) == set()


@pytest.mark.parametrize(
    ("on_cancel", "code"),
    [(False, 480), (False, 486), (True, 480), (True, 486)],
    ids=[
        "before-the-run-resumes-480",
        "before-the-run-resumes-486",
        "on-cancel-480",
        "on-cancel-486",
    ],
)
async def test_a_refusal_that_lands_while_close_cancels_the_restart_is_read(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    handler_errors: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    *,
    on_cancel: bool,
    code: int,
) -> None:
    """The connect steps of a restart end with a refusal after close() cancelled the run
    that waits on them (before the run resumed, or as the run cancels the steps): the
    refusal is read, nothing reaches the loop's exception handler."""
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    session = make_session()
    await session.start()
    closing: list[asyncio.Task[None]] = []
    refusal = CallRefusedError(f"RTC call refused with code {code}", code=code)

    async def refused_as_close_lands(_attempt: Any) -> None:
        closing.append(asyncio.create_task(session.close()))
        if on_cancel:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                raise refusal from None
        await asyncio.sleep(0)  # close() cancels the run's wait for these steps
        raise refusal

    monkeypatch.setattr(session, "_connect", refused_as_close_lands)
    fake.hang_up()
    await until(lambda: bool(closing))
    async with asyncio.timeout(5):
        await closing[0]
    assert not session.connected
    gc.collect()
    await asyncio.sleep(0)
    assert handler_errors == []
    assert own_tasks(fake) == set()


@pytest.mark.parametrize("site", ["drop-client", "close-attempt"])
async def test_a_close_that_fails_is_logged_at_debug_not_left_unread(
    handler_errors: list[dict[str, Any]],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    site: str,
) -> None:
    """A signaling client's or a call's close that fails is not raised; its error is read
    and logged at DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)

    async def failing_close(*_args: Any) -> None:
        await asyncio.sleep(0)
        raise SignalingError("close failed")

    try:
        if site == "drop-client":
            login = session_mod._Login()
            login.client = cast(Any, SimpleNamespace(close=failing_close))
            await session_mod._drop_client(login)
            assert login.client is None
        else:
            session = RtcSession(rtc_config())
            monkeypatch.setattr(session, "_close_parts", failing_close)
            await session._close_attempt(cast(Any, None), keep_login=False)
        gc.collect()
        await asyncio.sleep(0)
    finally:
        asyncio.get_running_loop().set_exception_handler(None)
    assert handler_errors == []
    lines = [r for r in caplog.records if "close failed" in r.getMessage()]
    assert [r.levelno for r in lines] == [logging.DEBUG]
    assert (
        lines[0]
        .getMessage()
        .startswith(
            "closing the RTC signaling client failed"
            if site == "drop-client"
            else f"{redact_serial(rtc_config().station_sn)}: closing the RTC call failed"
        )
    )


async def test_a_restart_places_one_call_at_a_time(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 0.2)
    session = make_session()
    await session.start()
    fake.received.clear()
    fake.call_reply = "silent"
    fake.hang_up()
    most = 0
    async with asyncio.timeout(3):
        while _calls(fake) < 4:
            most = max(most, len(fake.open_call_ports()))
            await asyncio.sleep(0.005)
    assert most == 1
    assert fake.of_type(MessageType.LOGIN) == []


def _reaped(caplog: pytest.LogCaptureFixture, what: str) -> list[tuple[int, str]]:
    return [(r.levelno, r.getMessage()) for r in caplog.records if what in r.getMessage()]


@pytest.mark.parametrize("site", ["close", "start-timeout", "start-cancelled", "close-parts"])
async def test_a_task_that_fails_on_its_cancel_at_close_is_read(
    handler_errors: list[dict[str, Any]],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    site: str,
) -> None:
    """The run (cancelled by close(), start()'s timeout or a cancel of start()) or a
    connection task (cancelled by the connection's close) turns its cancel into an error:
    the error is read and logged at DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)
    session = RtcSession(rtc_config(), ice_factory=lambda: cast(Any, None))
    name = redact_serial(rtc_config().station_sn)

    async def run_loop(first: asyncio.Future[None]) -> None:
        if site == "close":
            first.set_result(None)
        await converts_its_cancel()

    monkeypatch.setattr(session, "_run_loop", run_loop)
    monkeypatch.setattr(session_mod, "START_TIMEOUT", 0.05)
    try:
        if site == "close":
            await session.start()
            await session.close()
            what = f"{name}: running the RTC session failed"
        elif site == "start-timeout":
            with pytest.raises(DeviceTimeoutError):
                await session.start()
            what = f"{name}: running the RTC session failed"
        elif site == "start-cancelled":
            starter = asyncio.get_running_loop().create_task(session.start())
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            starter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await starter
            what = f"{name}: running the RTC session failed"
        else:
            signaling = cast(Any, SimpleNamespace(close=None))
            attempt = session_mod._Attempt(
                signaling, asyncio.get_running_loop().create_future(), session_mod._Login()
            )
            RtcSession._spawn(attempt, converts_its_cancel())
            await asyncio.sleep(0)
            await session._close_parts(attempt, keep_login=True)
            assert attempt.tasks == set()
            what = f"{name}: an RTC connection task failed"
        gc.collect()
        await asyncio.sleep(0)
    finally:
        asyncio.get_running_loop().set_exception_handler(None)
    assert handler_errors == []
    assert _reaped(caplog, what) == [
        (logging.DEBUG, f"{what}: ValueError('cancel turned into an error')")
    ]


@pytest.mark.parametrize("ending", ["error", "return"])
async def test_a_run_that_ends_before_it_connected_fails_the_start(
    handler_errors: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch, ending: str
) -> None:
    """The run ends without a connection: start() raises with the run's error as the
    cause, so nothing reaches the loop's exception handler, and a later start runs again."""
    session = RtcSession(rtc_config(), ice_factory=lambda: cast(Any, None))
    boom = ValueError("run failed")

    async def run_loop(_first: asyncio.Future[None]) -> None:
        await asyncio.sleep(0)
        if ending == "error":
            raise boom

    monkeypatch.setattr(session, "_run_loop", run_loop)
    try:
        with pytest.raises(CommunicationError, match="closed while it connected") as caught:
            await session.start()
        assert caught.value.__cause__ is (boom if ending == "error" else None)
        assert session._run is None
        del caught
        gc.collect()
        await asyncio.sleep(0)
    finally:
        asyncio.get_running_loop().set_exception_handler(None)
    assert handler_errors == []


# ── a CALL without the station's answer ──────────────────────────────────────


async def test_a_lost_call_connects_on_a_copy(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], quick_copies: None
) -> None:
    fake.lose_calls = 10
    session = make_session()
    await session.start()
    [attempt] = session.stats().last_attempts
    assert (attempt.calls, attempt.end) == (1, AttemptEnd.UP)
    assert attempt.copies >= 10
    assert [code for code, _ in attempt.answers[:2]] == [100, 200]  # ten more 100s left out
    assert attempt.answers[1][1] > 300
    assert session.stats().answer_codes["100"] >= 11
    assert len(fake._pipes) == 2  # one ICE connection, both its ends


async def test_a_silent_station_gets_a_new_call_and_no_new_login(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    quick_copies: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(servers_mod, "CALL_WINDOW", 0.3)
    fake.ignore_calls = 1
    session = make_session()
    await session.start()

    def every_copy_answered() -> bool:
        now = session.stats()
        return now.answer_codes.get("100") == now.last_attempts[0].copies + 2

    await until(every_copy_answered)
    stats = session.stats()
    [attempt] = stats.last_attempts
    assert (attempt.calls, attempt.end) == (2, AttemptEnd.UP)
    assert attempt.copies >= 3
    assert [code for code, _ in attempt.answers[:2]] == [100, 200]  # the newest CALL's
    assert stats.answer_codes["100"] == attempt.copies + 2  # every CALL's
    assert stats.last_steps[2:5] == ("call", "call", "answer")
    first, second = fake.placed_calls()
    assert CallBody.decode(first.body).uuid != CallBody.decode(second.body).uuid
    assert CallBody.decode(first.body).contact_id == CallBody.decode(second.body).contact_id
    assert 0.28 <= second.at - first.at < 0.6
    assert login_bodies(fake) == KEY_EXCHANGE_LOGIN
    assert stats.servers_failed == 0
    assert len(fake.open_call_ports()) == 1  # the abandoned CALL's socket is closed
    await session.close()
    assert session.stats().answer_codes == stats.answer_codes


async def test_a_station_silent_for_good_fails_the_start_at_the_answer_bound(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    quick_copies: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(servers_mod, "CALL_WINDOW", 0.2)
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 0.5)
    fake.ignore_calls = 100
    session = make_session()
    with pytest.raises(DeviceTimeoutError):
        await session.start()
    [attempt] = session.stats().last_attempts
    assert (attempt.calls, attempt.end) == (3, AttemptEnd.STATION_SILENT)
    await until(lambda: ended_locally(fake))
    assert own_tasks(fake) == set()


async def test_closing_between_two_copies_leaves_nothing_running(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], quick_copies: None
) -> None:
    fake.ignore_calls = 1
    session = make_session()
    start = asyncio.get_running_loop().create_task(session.start())
    await until(lambda: len(fake.of_type(MessageType.CALL)) >= 3)
    await session.close()
    with pytest.raises(CommunicationError):
        await start
    await asyncio.sleep(0.02)  # what was on its way arrives
    sent = len(fake.of_type(MessageType.CALL))
    await asyncio.sleep(0.15)
    assert len(fake.of_type(MessageType.CALL)) == sent
    assert ended_locally(fake)
    assert own_tasks(fake) == set()


async def test_a_refused_second_call_is_followed_a_window_after_it_not_after_the_first(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CALL placed anew for a silent station is refused with 486: the next connect waits
    out that CALL's window."""
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "CALL_WINDOW", 0.4)
    monkeypatch.setattr(servers_mod, "CALL_WINDOW", 0.4)
    session = make_session()
    await session.start()
    fake.received.clear()
    fake.call_reply = "trying"
    fake.hang_up()
    await until(lambda: _calls(fake) == 1)
    fake.call_reply = "busy"
    await until(lambda: _calls(fake) >= 3, timeout=5)
    first, second, third = fake.placed_calls()[:3]
    assert second.at - first.at >= 0.38
    assert third.at - second.at >= 0.38


# ── a station that stays silent ──────────────────────────────────────────────


def test_a_silent_station_is_called_less_often_from_the_third_connect_on() -> None:
    delays = [session_mod.silence_delay(n) for n in range(1, 10)]
    assert delays == [0.4, 0.4, 3, 6, 12, 24, 48, 64, 64]


@pytest.mark.parametrize(
    ("end", "count"),
    [
        (AttemptEnd.STATION_SILENT, 6),
        (AttemptEnd.NO_ANSWER, 5),
        (AttemptEnd.SIGNALING_FAILED, 5),
        (AttemptEnd.REFUSED_BY_STATION, 0),
        (AttemptEnd.REFUSED_BY_SERVER, 0),
        (AttemptEnd.HUNG_UP, 0),
        (AttemptEnd.NOT_CONNECTED, 0),
    ],
)
def test_only_an_answer_about_the_station_ends_its_silence(end: AttemptEnd, count: int) -> None:
    assert session_mod.silent_connects(5, end) == count


@pytest.mark.parametrize(
    ("link_end", "count"), [(LinkEnd.SILENT, 6), (LinkEnd.CONSENT, 0), (LinkEnd.HUNG_UP, 0)]
)
def test_only_a_link_that_ended_silent_counts_as_silence(link_end: LinkEnd, count: int) -> None:
    assert session_mod.silent_connects(5, AttemptEnd.NOT_CONNECTED, link_end) == count


@pytest.fixture
def pauses(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Connects that give up after 0.1 s and restart at once; the failures each wait of the
    back-off was asked for. A wait takes 0.05 s."""
    monkeypatch.setattr(session_mod, "RESTART_DELAY", 0.01)
    monkeypatch.setattr(session_mod, "ANSWER_TIMEOUT", 0.1)
    monkeypatch.setattr(session_mod, "CALL_WINDOW", 0.05)
    asked: list[int] = []

    def delay(failures: int) -> float:
        asked.append(failures)
        return 0.05

    monkeypatch.setattr(session_mod, "reconnect_delay", delay)
    return asked


def answer_in_turn(fake: FakeRtcServer, monkeypatch: pytest.MonkeyPatch, *scripts: str) -> None:
    """``fake`` answers its next CALLs by ``scripts``, one each, then as usual."""
    real, before = FakeRtcServer._call.__get__(fake), _calls(fake)

    def call(*args: Any) -> None:
        index = _calls(fake) - before - 1
        fake.call_reply = scripts[index] if index < len(scripts) else "answer"
        real(*args)

    monkeypatch.setattr(fake, "_call", call)


async def test_a_session_pauses_before_it_calls_a_silent_station_again(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    pauses: list[int],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """On the kept login. A connection ends the count: the next silence starts at once."""
    caplog.set_level(logging.DEBUG, logger=session_mod.__name__)
    session = make_session()
    await session.start()
    logins = len(fake.of_type(MessageType.LOGIN))
    for generation in (2, 3):
        pauses.clear()
        answer_in_turn(fake, monkeypatch, *["trying"] * 5)
        fake.hang_up()
        async with asyncio.timeout(3):
            while not (session.connected and session.link_generation == generation):
                await asyncio.sleep(0.01)
        assert pauses == [4, 5, 6]
    assert len(fake.of_type(MessageType.LOGIN)) == logins
    assert "RTC station silent on 3 connects in a row, calling again in 0.05 s" in caplog.text


@pytest.mark.parametrize(
    ("scripts", "asked"),
    [
        (["trying", "trying", "busy", "trying"], []),
        (["trying", "trying", "unavailable", "trying"], []),
        (["trying", "trying", "hangup", "trying"], []),
        (["trying", "trying", "silent", "trying"], [4]),
        (["trying", "trying", "trying", "silent", "trying"], [4, 5]),
    ],
)
async def test_what_ends_the_count_of_silent_connects(  # noqa: PLR0917
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    pauses: list[int],
    monkeypatch: pytest.MonkeyPatch,
    scripts: list[str],
    asked: list[int],
) -> None:
    """An error code or a hang-up does. A CALL without a 100 says nothing about the station:
    it neither pauses nor resets."""
    session = make_session()
    await session.start()
    answer_in_turn(fake, monkeypatch, *scripts)
    fake.hang_up()
    await until(lambda: session.link_generation == 2 and session.connected)
    assert pauses == asked


async def test_links_without_a_message_count_as_silent_connects(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    pauses: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A station that answers and connects but never speaks is called less often too."""
    session = make_session()
    await session.start()
    monkeypatch.setattr(data_channel_mod, "FIRST_MESSAGE_TIMEOUT", 0.1)
    fake.heartbeat_every = None
    fake.hang_up()
    await until(lambda: len(pauses) >= 3)
    fake.heartbeat_every = 2.0
    await until(lambda: session.link_generation == 2 and session.connected)
    assert pauses[:3] == [4, 5, 6]


async def test_a_login_that_lapsed_in_a_pause_is_renewed(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    pauses: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The server refuses the CALL after the pause with 480: a login, then the next CALL."""
    monkeypatch.setattr(session_mod, "reconnect_delay", lambda _n: 0.4)
    session = make_session()
    await session.start()
    client = session._attempt.signaling  # type: ignore[union-attr]
    fake.received.clear()
    answer_in_turn(fake, monkeypatch, "trying", "trying", "trying", "unavailable")
    fake.hang_up()
    await until(lambda: session.link_generation == 2 and session.connected)
    _, _, silent, refused, answered = fake.placed_calls()
    assert refused.at - silent.at >= 0.45
    assert fake.of_type(MessageType.MESSAGE) == []
    logins = fake.of_type(MessageType.LOGIN)
    assert len(logins) == 2
    assert refused.at < logins[0].at < logins[1].at < answered.at
    assert session._attempt.signaling is client  # type: ignore[union-attr]


async def test_close_ends_a_pause_at_once(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    pauses: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = make_session()
    await session.start()
    waiting = asyncio.Event()

    def delay(_failures: int) -> float:
        waiting.set()
        return 30.0

    monkeypatch.setattr(session_mod, "reconnect_delay", delay)
    fake.call_reply = "trying"
    fake.hang_up()
    async with asyncio.timeout(3):
        await waiting.wait()
        calls = _calls(fake)
        await session.close()
    assert _calls(fake) == calls
    assert own_tasks(fake) == set()


async def test_a_socket_lost_during_a_pause_leads_to_a_new_login(
    fake: FakeRtcServer,
    make_session: Callable[..., RtcSession],
    pauses: list[int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No CALL on the dead client. A sign-in that fails then starts the back-off at its first
    step, whatever the pause was."""
    session = make_session()
    await session.start()
    client = session._attempt.signaling  # type: ignore[union-attr]
    answer_in_turn(fake, monkeypatch, "trying", "trying", "trying")
    fake.hang_up()
    await until(lambda: pauses == [4])
    calls = _calls(fake)
    fake.refuse_login = True
    assert client._main is not None
    client._main.error_received(ConnectionRefusedError("gone"))
    await until(lambda: len(pauses) >= 2)
    assert _calls(fake) == calls
    fake.refuse_login = False
    await until(lambda: session.link_generation == 2 and session.connected)
    assert pauses[:2] == [4, 1]
    assert session._attempt.signaling is not client  # type: ignore[union-attr]


async def test_the_first_of_two_causes_names_the_end_of_a_link(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The signaling socket fails after ICE did, before the session saw either."""
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 5.0)
    session = make_session()
    await session.start()
    attempt = session._attempt
    assert attempt is not None
    attempt.lose(CommunicationError("RTC ICE connection closed"))
    attempt.signaling._on_lost(SignalingError("socket"))  # type: ignore[misc]
    await until(lambda: not session.connected)
    link = session.stats().last_attempts[-1].link
    assert link is not None
    assert link.ended_by is LinkEnd.ICE


async def test_a_new_candidate_whose_first_send_fails_has_waits_of_its_own(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    waits: list[tuple[str, int]] = []

    def delay(line: str, count: int) -> float:
        waits.append((line, count))
        return 9.0 if line == "candidate:a" and count == 5 else 0.01

    monkeypatch.setattr(session_mod, "candidate_resend_delay", delay)
    errors: list[Exception] = []

    def send_info(_call: object, _info: dict[str, Any]) -> None:
        if errors:
            raise errors.pop()

    signaling = cast("Any", SimpleNamespace(send_info=send_info))
    call = client_mod.Call(CallKind.PRIV1, 0, "", 1, 1, True)
    exchange = FileCandidates()
    exchange.offer(signaling, call, ["candidate:a"])
    relay = asyncio.create_task(exchange.relay(signaling, call, cast("Any", None), "station"))
    await until(lambda: ("candidate:a", 5) in waits)  # a long wait
    waits.clear()
    errors.append(SignalingError("not logged in"))
    with pytest.raises(SignalingError):
        exchange.offer(signaling, call, ["candidate:b"])
    await until(lambda: len(waits) >= 3)
    call.end()
    await relay
    assert waits[:3] == [("candidate:b", 1), ("candidate:b", 2), ("candidate:b", 3)]


async def test_a_data_call_reports_its_connect_and_its_end(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession]
) -> None:
    def states() -> list[Any]:
        return [(r.payload or {}).get("c_s") for r in fake.of_type(MessageType.REPORT)]

    session = make_session()
    await session.start()
    await until(lambda: len(states()) == 2)
    assert states() == [2, 2]
    await session.close()
    await until(lambda: len(states()) == 4)
    assert states() == [2, 2, 3, 3]


async def test_a_link_without_a_message_of_the_station_reports_its_connect_too(
    fake: FakeRtcServer, make_session: Callable[..., RtcSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(data_channel_mod, "FIRST_MESSAGE_TIMEOUT", 0.2)
    fake.heartbeat_every = None
    with pytest.raises(CommunicationError):
        await make_session().start()
    await until(lambda: len(fake.of_type(MessageType.REPORT)) == 4)
    states = [(r.payload or {}).get("c_s") for r in fake.of_type(MessageType.REPORT)]
    assert states == [2, 2, 3, 3]
