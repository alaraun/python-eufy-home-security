"""Lock and unlock over the MQTT broker (``EufySecurity.use_mqtt`` / ``async_lock`` /
``async_unlock`` / ``lock_control``) against the loopback broker and a fake Wi-Fi lock."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import gc
import json
import logging
import secrets
import time
from collections.abc import Callable, Iterator
from types import MappingProxyType
from typing import Any

import pytest

from eufy_home_security import MqttConnectionChanged
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.lock_routes import LockForm
from eufy_home_security.devices.locks import (
    CODE_STATES,
    LockBattery,
    LockReading,
    LockState,
    LockStateSource,
    state_of_code,
)
from eufy_home_security.devices.online import OnlineReading, OnlineSource
from eufy_home_security.devices.types import MODELS
from eufy_home_security.events import (
    Event,
    EventBus,
    EventSource,
    LockBatteryChanged,
    LockStateChanged,
    SecurityEvent,
)
from eufy_home_security.exceptions import (
    CommandRejectedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    GuestAccessError,
    LockNotMovedError,
    MqttAccountRequiredError,
    UnsupportedError,
)
from eufy_home_security.lock_commands import cm2, control, frames
from eufy_home_security.lock_commands.actions import LockAction, serial_iv
from eufy_home_security.lock_commands.control import NOT_SELECTED_FOR_MQTT, LockPath
from eufy_home_security.lock_commands.mqtt_trans import encode_trans
from eufy_home_security.models import ValueSource
from eufy_home_security.mqtt import locks as mqtt_locks_module
from eufy_home_security.mqtt.account import EufyMqttAccount
from eufy_home_security.mqtt.envelope import MqttMessage, parse_message, response_topic
from eufy_home_security.mqtt.locks import MqttLocks, mqtt_lock_control
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.station import Station
from eufy_home_security.station.base import ParamReport
from eufy_home_security.station.locks import LOCK_REPORT_SLACK_SECONDS, ListedLocks
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeStation,
    build_eufy_security,
    warm_store,
)
from eufy_home_security.testing.mqtt import FakeMqttBroker, FakeMqttLock, MqttTestPki

from .conftest import LOCK2_SN, LOCK_SN, OWNER, SHORT_USER, AccountUser, Rig, answer, lock, until

pytestmark = pytest.mark.usefixtures("short_waits")


@pytest.fixture
def wifi_lock(rig: Rig) -> Iterator[FakeMqttLock]:
    fake = FakeMqttLock(
        broker=rig.broker, serial=LOCK_SN, product_code="T85D0", owner_user_id=OWNER
    )
    fake.attach()
    yield fake
    assert fake.refused == []  # every command this client sent was the app's lock message


async def _served(rig: Rig, device: CloudDevice | None = None) -> EufyMqttAccount:
    device = device or lock()
    rig.eufy.listed_devices = MappingProxyType({device.device_sn: device})
    account = EufyMqttAccount(rig.eufy.cloud, port=rig.broker.port, server_ca_pem=rig.pki.ca_pem)
    await account.async_start([device])
    await account.async_wait_connected(5)
    await rig.broker.wait_for(
        lambda: any(t.endswith("/res") for _, t, _ in rig.broker.subscriptions)
    )
    rig.eufy.use_mqtt(account)
    return account


def _listed_lock_commands(
    account: object,
    device: CloudDevice | None = None,
    bus: EventBus | None = None,
    states: ListedLocks | None = None,
    heard: Callable[[str], None] = lambda _serial: None,
) -> MqttLocks:
    """Lock commands over a stand-in ``account`` for ``device`` (default :func:`lock`),
    a lock no station serves, its state kept by ``states`` (default a
    :class:`ListedLocks` on ``bus``)."""
    device = device or lock()
    states = states or ListedLocks(bus or EventBus(), lambda: [device])
    return MqttLocks(
        account,  # type: ignore[arg-type]
        user=AccountUser(),
        states=lambda serial: states if states.serves(serial) else None,
        devices=lambda serial: device if serial == device.device_sn else None,
        heard=heard,
    )


def _events(rig: Rig) -> list[Event]:
    seen: list[Event] = []
    rig.eufy.subscribe(seen.append)
    return seen


async def test_a_lock_over_mqtt_is_confirmed_by_its_status_report(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    account = await _served(rig)
    events = _events(rig)
    try:
        assert rig.eufy.lock_control(LOCK_SN).path is LockPath.MQTT
        assert await rig.eufy.async_lock(LOCK_SN) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert [a for a, _ in wifi_lock.received] == [LockAction.LOCK]
    assert wifi_lock.users == [(OWNER, SHORT_USER)]  # the member record's ids, as the app sends
    changes = [(e.state, e.source, e.station_sn) for e in events if isinstance(e, LockStateChanged)]
    assert changes == [
        (LockState.LOCKING, LockStateSource.COMMAND, None),  # the lock took it
        (LockState.LOCKED, LockStateSource.LOCK, None),
    ]
    sent = json.loads(rig.broker.published[-1].payload)
    assert (sent["head"]["cmd"], sent["head"]["cmd_status"]) == (9, 2)


@pytest.mark.parametrize(
    ("nick_name", "sender"),
    [("Kim R", "Kim R"), (None, SYNTHETIC.email.split("@")[0])],
)
async def test_an_mqtt_lock_command_names_the_accounts_nickname(
    rig: Rig, wifi_lock: FakeMqttLock, nick_name: str | None, sender: str
) -> None:
    """The sender entry is the login's nickname, the e-mail's local part without one."""
    assert nick_name != SYNTHETIC.email.split("@")[0]
    account = await _served(rig)
    try:
        assert await rig.eufy.async_lock(LOCK_SN) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert wifi_lock.names == [sender]


async def test_the_locks_status_report_gives_its_battery_level(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    account = await _served(rig)
    events = _events(rig)

    def levels() -> list[int]:
        return [e.level for e in events if isinstance(e, LockBatteryChanged)]

    try:
        assert rig.eufy.lock_battery(LOCK_SN) is None
        wifi_lock.battery = 64
        await wifi_lock.async_report(4)
        await until(lambda: levels() == [64])
        assert rig.eufy.lock_battery(LOCK_SN) == LockBattery(level=64, source=LockStateSource.LOCK)
        wifi_lock.battery = 63
        assert await rig.eufy.async_unlock(LOCK_SN) is LockState.UNLOCKED
        await until(lambda: levels() == [64, 63])
        wifi_lock.battery = 0
        await wifi_lock.async_report(4)
        await until(lambda: rig.eufy.lock_state(LOCK_SN) == _reading(LockState.LOCKED, "4"))
        assert levels() == [64, 63]
    finally:
        await account.async_stop()


async def test_a_refusing_status_report_names_no_battery_level(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    account = await _served(rig)
    wifi_lock.status_code = 5
    try:
        with pytest.raises(CommandRejectedError):
            await rig.eufy.async_lock(LOCK_SN)
        assert rig.eufy.lock_battery(LOCK_SN) is None
    finally:
        await account.async_stop()


def _reading(state: LockState, raw: str) -> LockReading:
    return LockReading(state=state, source=LockStateSource.LOCK, raw=raw)


# The app's lock message for LOCK_SN, key user OWNER, nickname "Synthetic Nick", short id
# 0a1b, lock, at 1700000000 with time noise 37 and no stored sequence number.
VECTOR_LOCK_PAYLOAD = (
    "ff096a00030002402382e1b314449c8ef5fa3d2baf4ddb7cbafaadfdae585ec3"
    "e4b58f0a8bea3d00023e85c99da8a998707256f1b54f13b087e62ed1af5c2516"
    "c6408cb76620f0a7bfa21343541e8862b33b5f0a17d2e6a8c4b9ac6c37700805"
    "a0679bed507d3a0588de"
)
VECTOR_TRANS_JSON = (
    '{"cmd":1940,"mChannel":0,"mValue3":0,"payload":{"apiCommand":6018,'
    f'"lock_payload":"{VECTOR_LOCK_PAYLOAD}","seq_num":1700000001,"time":1700000037}}}}'
)


async def test_an_mqtt_lock_command_is_the_apps_message_byte_for_byte(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(secrets, "randbelow", lambda _bound: 37)
    device = lock()
    account = await _served(rig, device)
    locks = MqttLocks(
        account,
        user=AccountUser(),
        states=rig.eufy._lock_states,
        devices=rig.eufy.listed_devices.get,
        clock=lambda: 1700000000.0,
    )
    try:
        state = await locks.async_command(
            device, LockAction.LOCK, control=mqtt_lock_control(device), timeout=5
        )
    finally:
        locks.close()
        await account.async_stop()
    assert state is LockState.LOCKED
    trans = base64.b64encode(VECTOR_TRANS_JSON.encode()).decode()
    sent = json.loads(rig.broker.published[-1].payload)
    assert sent["payload"] == (
        f'{{"account_id":"{OWNER}","device_sn":"{LOCK_SN}","trans":"{trans}"}}'
    )


Edit = Callable[[dict[str, Any]], dict[str, Any]]


def _same(obj: dict[str, Any]) -> dict[str, Any]:
    return obj


@pytest.mark.parametrize(
    "member",
    [
        {"member_user_id": "89abcdef0123456789abcdef0123456789abcdef"},
        {"member_type": 2},
        {"admin_user_id": None},
    ],
    ids=["record-names-another-account", "member-type-2", "no-admin-id"],
)
async def test_an_mqtt_lock_command_is_keyed_by_the_accounts_own_id_otherwise(
    rig: Rig, member: dict[str, Any]
) -> None:
    """The member record's ``admin_user_id`` keys and names the command only when the record
    names this account, holds one and its type is not 2; otherwise the account's own user id
    does, in the frame, its key and the message's ``account_id``."""
    record = {"admin_user_id": OWNER, "member_type": 1, "short_user_id": SHORT_USER}
    record |= {"member_user_id": SYNTHETIC.account_id} | member
    device = CloudDevice.from_api(
        {"device_sn": LOCK_SN, "device_type": 0, "device_new_pn": "T85D0", "member": record}
    )
    fake = FakeMqttLock(
        broker=rig.broker,
        serial=LOCK_SN,
        product_code="T85D0",
        owner_user_id=SYNTHETIC.account_id,
    )
    fake.attach()
    account = await _served(rig, device)
    try:
        assert await rig.eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert fake.refused == []
    assert fake.users == [(SYNTHETIC.account_id, SHORT_USER)]


async def test_use_mqtt_before_the_login_takes_the_user_id_of_the_later_login(
    pki: MqttTestPki, short_waits: None
) -> None:
    """The account's user id and name are read per command, not when ``use_mqtt`` is
    called: a client given its MQTT account before its login commands after it."""
    cloud = FakeCloud(mqtt_answer=pki.register_answer(), nick_name="Kim R")
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    broker = FakeMqttBroker(pki)
    await broker.async_start()
    fake = FakeMqttLock(broker=broker, serial=LOCK_SN, product_code="T85D0", owner_user_id=OWNER)
    fake.attach()
    device = lock()
    eufy.listed_devices = MappingProxyType({device.device_sn: device})
    account = EufyMqttAccount(eufy.cloud, port=broker.port, server_ca_pem=pki.ca_pem)
    try:
        assert eufy.cloud.user_id is None
        eufy.use_mqtt(account)
        await eufy.async_login()
        await account.async_start([device])
        await account.async_wait_connected(5)
        await broker.wait_for(lambda: any(t.endswith("/res") for _, t, _ in broker.subscriptions))
        assert await eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
        await broker.async_stop()
        await eufy.async_close()
    assert fake.refused == []
    assert (fake.users, fake.names) == ([(OWNER, SHORT_USER)], ["Kim R"])


@pytest.mark.parametrize("user_id", ["", None])
async def test_an_mqtt_lock_command_needs_the_accounts_user_id(
    rig: Rig, wifi_lock: FakeMqttLock, user_id: str | None
) -> None:
    device = lock()
    account = await _served(rig, device)
    locks = MqttLocks(
        account,
        user=AccountUser(user_id),
        states=rig.eufy._lock_states,
        devices=rig.eufy.listed_devices.get,
    )
    try:
        with pytest.raises(UnsupportedError, match="cloud user id"):
            await locks.async_command(
                device, LockAction.LOCK, control=mqtt_lock_control(device), timeout=5
            )
    finally:
        locks.close()
        await account.async_stop()
    assert wifi_lock.received == []


def _a_form(
    *, inner: Edit = _same, outer: Edit = _same, version: int = cm2.FRAME_VERSION, slave_id: int = 0
) -> str:
    """The app's lock trans for LOCK_SN keyed by OWNER; ``inner`` / ``outer`` edit the payload
    objects, ``version`` / ``slave_id`` set the frame's bytes."""
    request = cm2.build_on_off_request(
        LOCK_SN,
        LockAction.LOCK,
        cm2.Cm2User(OWNER, "Synthetic Nick", SHORT_USER),
        seq_num=1700000001,
        time_value=1700000037,
        timestamp=1700000000,
    )
    payload = dict(request.payload)
    body = frames.parse_cm2_frame(bytes.fromhex(str(payload["lock_payload"]))).body
    payload["lock_payload"] = frames.cm2_frame(
        body,
        command=cm2.COMMAND_ON_OFF,
        function_type=cm2.FUNCTION_TYPE,
        version=version,
        encrypted=True,
        slave_id=slave_id,
    ).hex()
    obj = outer({"cmd": 1940, "mChannel": 0, "mValue3": 0, "payload": inner(payload)})
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()


def _b_order(inner: dict[str, Any]) -> dict[str, Any]:
    return {k: inner[k] for k in ("lock_payload", "seq_num", "apiCommand", "time")}


@pytest.mark.parametrize(
    ("form", "publish", "accepted"),
    [
        ({}, {}, True),
        ({"inner": _b_order}, {}, False),
        ({"inner": lambda p: p | {"apiCommand": 1940}}, {}, False),
        ({"inner": lambda p: p | {"time": f"{p['time']:08x}"}}, {}, False),
        ({"inner": lambda p: p | {"version": "1"}}, {}, False),
        ({"outer": lambda p: {"cmd": 1940, "account_id": "", **p}}, {}, False),
        ({"version": 2}, {}, False),
        ({"slave_id": 1}, {}, False),
        ({}, {"extra_fields": True}, False),
        ({}, {"account_id": SYNTHETIC.account_id}, False),
        ({}, {"need_ack": True}, False),
    ],
    ids=[
        "app-form",
        "inner-key-order",
        "api-command",
        "time-as-text",
        "version-key",
        "outer-account-id",
        "frame-version",
        "frame-slave-id",
        "envelope-extra-fields",
        "envelope-account",
        "head-asks-ack",
    ],
)
async def test_the_fake_lock_takes_only_the_apps_lock_message(
    rig: Rig, form: dict[str, Any], publish: dict[str, Any], accepted: bool
) -> None:
    fake = FakeMqttLock(
        broker=rig.broker, serial=LOCK_SN, product_code="T85D0", owner_user_id=OWNER
    )
    fake.attach()
    account = await _served(rig)
    options: dict[str, Any] = {"account_id": OWNER, "extra_fields": False} | publish
    try:
        await account.async_publish(LOCK_SN, _a_form(**form), **options)
        await rig.broker.wait_for(lambda: bool(fake.received or fake.refused))
    finally:
        await account.async_stop()
    assert (len(fake.received), len(fake.refused)) == ((1, 0) if accepted else (0, 1))


async def test_an_unlock_over_mqtt_skips_an_answer_to_another_request(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    wifi_lock.mismatch_first = True
    wifi_lock.answer_code = 1  # the stale answer accepts, the lock's own refuses
    account = await _served(rig)
    try:
        with pytest.raises(CommandRejectedError) as raised:
            await rig.eufy.async_unlock(LOCK_SN, timeout=5)
    finally:
        await account.async_stop()
    assert raised.value.code == 1
    assert [a for a, _ in wifi_lock.received] == [LockAction.UNLOCK]


async def test_a_status_report_with_an_error_code_fails_the_mqtt_command(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    wifi_lock.status_code = 2
    account = await _served(rig)
    events = _events(rig)
    try:
        async with asyncio.timeout(5):  # at the report, not after the state wait
            with pytest.raises(CommandRejectedError) as raised:
                await rig.eufy.async_lock(LOCK_SN)
    finally:
        await account.async_stop()
    assert (raised.value.command, raised.value.code) == (1940, 2)
    # It sets no state: locking from the take, unknown at the refusal (nothing reported).
    changes = [(e.state, e.source) for e in events if isinstance(e, LockStateChanged)]
    assert changes == [
        (LockState.LOCKING, LockStateSource.COMMAND),
        (LockState.UNKNOWN, LockStateSource.COMMAND),
    ]
    assert rig.eufy.lock_state(LOCK_SN) == LockReading(
        state=LockState.UNKNOWN, source=LockStateSource.COMMAND
    )


EARLIER = 0x6553F100
"""The time value of a command before the test's own."""


class _ToldLock:
    """The Wi-Fi lock's words as the test sends them: it only records a command. Before the
    first one they are about an earlier command."""

    def __init__(self, fake: FakeMqttLock, monkeypatch: pytest.MonkeyPatch) -> None:
        self._fake = fake
        self.asked: list[tuple[dict[str, Any], bytes, bytes, int]] = []

        async def record(_self: FakeMqttLock, *command: Any) -> None:
            self.asked.append(command[:4])

        monkeypatch.setattr(FakeMqttLock, "_answer", record)

    async def _say(self, command: int, plain: bytes) -> None:
        earlier = ({"msg_seq": 0}, cm2.time_key(OWNER, EARLIER), serial_iv(LOCK_SN), EARLIER)
        head, key, iv, time_value = self.asked[-1] if self.asked else earlier
        message = self._fake._message(
            head,
            sealed_key=key,
            iv=iv,
            command=command,
            plain=plain,
            time_text=f"{time_value:08x}",
        )
        await self._fake.broker.send(response_topic("T85D0", LOCK_SN), message)

    async def status(self, state: int, code: int = 0) -> None:
        await self._say(cm2.STATUS_COMMAND, bytes([code, 0xA1, 1, 90, 0xA2, 1, state]))

    async def answer(self, code: int = 0) -> None:
        await self._say(cm2.COMMAND_ON_OFF, bytes([code, 0]))


@pytest.fixture
def told(wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch) -> _ToldLock:
    return _ToldLock(wifi_lock, monkeypatch)


async def _sent(rig: Rig, told: _ToldLock, timeout: float | None = 5) -> asyncio.Task[LockState]:
    """A lock command that went out to the lock, which said nothing about it yet."""
    task = asyncio.create_task(rig.eufy.async_lock(LOCK_SN, timeout=timeout))
    await until(lambda: bool(told.asked))
    return task


def _shows(rig: Rig, state: LockState) -> bool:
    reading = rig.eufy.lock_state(LOCK_SN)
    return reading is not None and reading.state is state


def _status_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    lines = [r.getMessage() for r in caplog.records if r.name == mqtt_locks_module.__name__]
    return [line.partition(": ")[2] for line in lines if "the lock reported state" in line]


@pytest.mark.parametrize("first", ["status", "answer"])
@pytest.mark.parametrize("answer_code", [1, 48], ids=["refused", "already-unlocked"])
@pytest.mark.parametrize("status_code", [0, 9], ids=["state", "code"])
async def test_an_mqtt_command_the_lock_refused_is_refused_whatever_it_reported(
    rig: Rig, told: _ToldLock, status_code: int, answer_code: int, first: str
) -> None:
    """The door is open and a late status report says locked, or names a code: the lock's own
    answer is the command's error, in either order, also while the broker's acknowledgement
    is still out."""
    rig.broker.puback_delay = 0.2
    account = await _served(rig)
    try:
        locking = await _sent(rig, told)
        if first == "status":
            await told.status(4, status_code)
            await told.answer(answer_code)
        else:
            await told.answer(answer_code)
            await told.status(4, status_code)
        with pytest.raises(CommandRejectedError) as raised:
            await locking
    finally:
        await account.async_stop()
    assert raised.value.code == answer_code


@pytest.mark.parametrize("acknowledged", [True, False])
async def test_a_status_report_before_the_answer_confirms_once_the_mqtt_lock_accepts(
    rig: Rig, told: _ToldLock, caplog: pytest.LogCaptureFixture, acknowledged: bool
) -> None:
    """Reported, then accepted: confirmed at the answer, without the state wait, also when the
    broker acknowledges nothing. The report sets the reading at once."""
    caplog.set_level(logging.DEBUG, logger=mqtt_locks_module.__name__)
    rig.broker.publish_acks = acknowledged
    account = await _served(rig)
    try:
        locking = await _sent(rig, told, timeout=None)
        await told.status(4)
        await until(lambda: _shows(rig, LockState.LOCKED))
        await asyncio.sleep(0.05)
        assert not locking.done()
        await told.answer()
        async with asyncio.timeout(3):
            assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()
    assert _status_lines(caplog) == [
        "the lock reported state 4 (code 0), before it accepted the command that waits"
    ]


async def test_a_status_report_after_the_mqtt_answer_counts_without_an_acknowledgement(
    rig: Rig, told: _ToldLock
) -> None:
    """The lock accepted as its answer came in, whatever the broker still owes."""
    rig.broker.publish_acks = False
    account = await _served(rig)
    try:
        locking = await _sent(rig, told, timeout=None)
        await told.answer()
        await told.status(4)
        async with asyncio.timeout(3):
            assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()


@pytest.mark.parametrize(
    ("reports", "code"), [([(4, 0), (4, 9)], 9), ([(4, 9), (4, 0)], None)], ids=["code", "state"]
)
async def test_the_last_status_report_before_the_mqtt_answer_counts(
    rig: Rig, told: _ToldLock, reports: list[tuple[int, int]], code: int | None
) -> None:
    account = await _served(rig)
    try:
        locking = await _sent(rig, told)
        for report in reports:
            await told.status(*report)
        await told.answer()
        if code is None:
            assert await locking is LockState.LOCKED
        else:
            with pytest.raises(CommandRejectedError) as raised:
                await locking
            assert raised.value.code == code
    finally:
        await account.async_stop()


async def test_an_mqtt_status_report_the_lock_has_since_contradicted_confirms_nothing(
    rig: Rig, told: _ToldLock
) -> None:
    account = await _served(rig)
    try:
        locking = await _sent(rig, told)
        await told.status(4)
        await told.status(3)
        await told.answer()
        await until(lambda: _shows(rig, LockState.LOCKING))
        await asyncio.sleep(0.05)
        assert not locking.done()
        await told.status(4)
        assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()


async def test_a_reported_state_and_no_mqtt_answer_is_a_timeout(
    rig: Rig,
    told: _ToldLock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A locked report the lock may have sent before the command: without its answer neither
    the report nor the silence after it confirms. A later report is about no command."""
    caplog.set_level(logging.DEBUG, logger=mqtt_locks_module.__name__)
    monkeypatch.setattr(mqtt_locks_module, "LOCK_ANSWER_TIMEOUT", 0.5)
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.1)
    account = await _served(rig)
    try:
        locking = await _sent(rig, told, timeout=None)
        await told.status(4)
        with pytest.raises(DeviceTimeoutError, match="no MQTT answer"):
            await locking
        assert _shows(rig, LockState.LOCKED)
        await told.status(3)
        await until(lambda: _shows(rig, LockState.UNLOCKED))
        assert _status_lines(caplog)[1:] == ["the lock reported state 3 (code 0)"]
    finally:
        await account.async_stop()


@pytest.mark.parametrize("status_code", [0, 9], ids=["state", "code"])
async def test_a_status_report_before_the_publish_decides_no_mqtt_command(
    rig: Rig,
    told: _ToldLock,
    wifi_lock: FakeMqttLock,
    caplog: pytest.LogCaptureFixture,
    status_code: int,
) -> None:
    """It comes while the command waits for the broker connection: the command still goes out
    and the lock's own words after it count."""
    caplog.set_level(logging.DEBUG, logger=mqtt_locks_module.__name__)
    account = await _served(rig)
    connected = account.client_for(LOCK_SN)._connected
    try:
        connected.clear()
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN, timeout=5))
        await asyncio.sleep(0.01)
        await told.status(4, status_code)
        await until(lambda: bool(_status_lines(caplog)))
        assert _status_lines(caplog) == [f"the lock reported state 4 (code {status_code})"]
        assert not locking.done()
        assert wifi_lock.received == []
        connected.set()
        await until(lambda: bool(told.asked))
        await told.answer()
        await until(lambda: _shows(rig, LockState.LOCKING))
        await told.status(4)
        assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()


@pytest.mark.parametrize("code", [49, 0, 1], ids=["already-locked", "accepted", "refused"])
async def test_an_answer_from_before_the_publish_decides_no_mqtt_command(
    rig: Rig, told: _ToldLock, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    """A late answer to an earlier command that had the same time value, then the lock reports
    that it opened, then the command goes out."""
    monkeypatch.setattr(cm2, "lock_time", lambda _now, _low: EARLIER)
    account = await _served(rig)
    connected = account.client_for(LOCK_SN)._connected
    try:
        connected.clear()
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN, timeout=5))
        await asyncio.sleep(0.01)
        await told.answer(code)
        await told.status(3)
        await until(lambda: _shows(rig, LockState.UNLOCKED))
        connected.set()
        await until(lambda: bool(told.asked))
        await asyncio.sleep(0.05)
        assert _shows(rig, LockState.UNLOCKED)
        assert not locking.done()
        await told.answer()
        await told.status(4)
        assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()


@pytest.mark.parametrize("early", [None, (4, 9)], ids=["answer-first", "code-before"])
async def test_an_mqtt_lock_opened_right_after_its_already_locked_answer_reads_open(
    rig: Rig, told: _ToldLock, early: tuple[int, int] | None
) -> None:
    """The answer confirms the command; the status report right behind it is the newer word."""
    rig.broker.puback_delay = 0.2
    account = await _served(rig)
    try:
        locking = await _sent(rig, told)
        if early is not None:
            await told.status(*early)
        await told.answer(49)
        await told.status(3)
        assert await locking is LockState.LOCKED
        await until(lambda: _shows(rig, LockState.UNLOCKED))
        await asyncio.sleep(0.3)
        assert _shows(rig, LockState.UNLOCKED)
    finally:
        await account.async_stop()


class _StateThenFailure:
    """An MQTT account whose request ends in an error in the turn the lock's state
    arrives."""

    def __init__(self) -> None:
        self.locks: MqttLocks | None = None

    def serves(self, _device_sn: str) -> bool:
        return True

    def add_listener(self, _callback: object) -> Callable[[], None]:
        return lambda: None

    async def async_request(
        self, device_sn: str, *_: object, on_send: Callable[[], None], **__: object
    ) -> None:
        assert self.locks is not None
        on_send()
        self.locks._waiting[device_sn].state.set_result(LockState.LOCKED)
        raise DeviceTimeoutError("no MQTT answer", device_sn=device_sn)


async def test_a_request_error_beside_the_state_is_retrieved() -> None:
    """The state decides when it is in; the request's error beside it is retrieved, so
    the loop reports no unretrieved exception."""
    seen: list[dict[str, object]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, context: seen.append(context))
    try:
        account = _StateThenFailure()
        locks = _listed_lock_commands(account)
        account.locks = locks
        device = lock()
        control = mqtt_lock_control(device)
        state = await locks.async_command(device, LockAction.LOCK, control=control, timeout=5)
        for _ in range(3):
            await asyncio.sleep(0)
        gc.collect()
    finally:
        loop.set_exception_handler(None)
    assert state is LockState.LOCKED
    assert seen == []


class _Recording:
    """An MQTT account that records each request's waits and its listener, and answers the
    request with the broker's publish timeout."""

    def __init__(self) -> None:
        self.waits: list[tuple[object, object]] = []
        self.listener: Callable[[MqttMessage], None] | None = None

    def serves(self, _device_sn: str) -> bool:
        return True

    def add_listener(self, callback: Callable[[MqttMessage], None]) -> Callable[[], None]:
        self.listener = callback
        return lambda: None

    async def async_request(self, device_sn: str, *_: object, **options: object) -> None:
        self.waits.append((options.get("publish_timeout"), options.get("timeout")))
        raise DeviceTimeoutError("MQTT publish not acknowledged", device_sn=device_sn)


@pytest.mark.parametrize(
    ("timeout", "waits"),
    [(None, (15.0, 20.0)), (75.0, (15.0, 20.0)), (5.0, (5.0, 5.0))],
)
async def test_an_mqtt_lock_command_keeps_the_apps_waits_within_its_bound(
    timeout: float | None, waits: tuple[float, float]
) -> None:
    """The publish has 15 s and the answer 20 s from the broker's acknowledgement, the
    app's waits, each cut to what is left of a ``timeout`` (which caps the call); the
    request's error says which one ran out."""
    account = _Recording()
    locks = _listed_lock_commands(account)
    device = lock()
    with pytest.raises(DeviceTimeoutError) as raised:
        await locks.async_command(
            device, LockAction.LOCK, control=mqtt_lock_control(device), timeout=timeout
        )
    assert str(raised.value) == "MQTT publish not acknowledged"
    ((publish_wait, answer_wait),) = account.waits
    assert publish_wait == pytest.approx(waits[0], abs=0.5)
    assert answer_wait == pytest.approx(waits[1], abs=0.5)


class _Silent:
    """An MQTT account whose request never ends."""

    def serves(self, _device_sn: str) -> bool:
        return True

    def add_listener(self, _callback: object) -> Callable[[], None]:
        return lambda: None

    async def async_request(self, *_: object, **__: object) -> None:
        await asyncio.Event().wait()


async def test_an_mqtt_lock_commands_bound_caps_the_waits_together() -> None:
    """The publish and answer waits run one after the other; the call's ``timeout`` ends
    them both."""
    locks = _listed_lock_commands(_Silent())
    device = lock()
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(DeviceTimeoutError, match=r"no answer within 0\.3 s"):
        await locks.async_command(
            device, LockAction.LOCK, control=mqtt_lock_control(device), timeout=0.3
        )
    assert loop.time() - started < 2


async def test_a_silent_mqtt_lock_ends_at_the_answer_wait_within_a_longer_bound(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mqtt_locks_module, "LOCK_ANSWER_TIMEOUT", 0.3)
    wifi_lock.answer = False
    account = await _served(rig)
    loop = asyncio.get_running_loop()
    try:
        started = loop.time()
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match=r"within 0\.3 s"):
                await rig.eufy.async_lock(LOCK_SN, timeout=75)
        assert loop.time() - started < 3
    finally:
        await account.async_stop()


async def test_a_lock_message_naming_no_text_serial_is_skipped() -> None:
    account = _Recording()
    locks = _listed_lock_commands(account)
    trans = encode_trans(1940, {"dev_sn": [LOCK_SN], "lock_payload": "ff", "time": "00"})
    assert account.listener is not None
    account.listener(parse_message(f"cmd/eufy_security/T85D0/{LOCK_SN}/res", answer({}, trans)))
    states = locks._states_of(LOCK_SN)
    assert states is not None
    assert states.reading(LOCK_SN) is None


@pytest.mark.parametrize(
    ("answer_cmd", "dev_sn", "confirmed"),
    [
        (8, None, True),
        (8, "", True),
        (9, None, False),
        (8, LOCK2_SN, False),
    ],
    ids=["device-message", "no-dev-sn-names-the-topics-lock", "not-a-device-message", "other-lock"],
)
async def test_an_mqtt_lock_reads_only_its_own_device_messages(
    rig: Rig, wifi_lock: FakeMqttLock, answer_cmd: int, dev_sn: str | None, confirmed: bool
) -> None:
    """Answers and status reports count only in a device message (``cmd`` 8) whose through
    data names the lock (``dev_sn``; the topic's lock when it names none)."""
    wifi_lock.answer_cmd, wifi_lock.answer_dev_sn = answer_cmd, dev_sn
    account = await _served(rig)
    events = _events(rig)
    try:
        if confirmed:
            assert await rig.eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
        else:
            with pytest.raises(DeviceTimeoutError, match="no answer"):
                await rig.eufy.async_lock(LOCK_SN, timeout=1)
    finally:
        await account.async_stop()
    assert bool([e for e in events if isinstance(e, LockStateChanged)]) is confirmed


async def test_no_status_report_over_mqtt_times_out(rig: Rig, wifi_lock: FakeMqttLock) -> None:
    wifi_lock.report = False
    account = await _served(rig)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN, timeout=1)
    finally:
        await account.async_stop()


async def test_a_silent_mqtt_lock_times_out_within_the_given_timeout(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    wifi_lock.answer = False
    account = await _served(rig)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match="no answer"):
                await rig.eufy.async_lock(LOCK_SN, timeout=0.5)
    finally:
        await account.async_stop()


async def _reads(rig: Rig, wifi_lock: FakeMqttLock, code: int) -> None:
    """The lock reports ``code`` by itself and the client reads it."""
    await wifi_lock.async_report(code)
    await until(lambda: rig.eufy.lock_state(LOCK_SN) is not None)


async def test_an_mqtt_lock_that_reads_locked_still_gets_the_lock_command(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """Opened by hand with no report of it: the reading says locked, the command goes out
    and the lock's report confirms it."""
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, 4)
        wifi_lock.state_code = 3
        assert await rig.eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert [a for a, _ in wifi_lock.received] == [LockAction.LOCK]
    assert wifi_lock.state_code == 4


@pytest.mark.parametrize(
    ("action", "code", "before"),
    [(LockAction.LOCK, 49, 3), (LockAction.UNLOCK, 48, 4)],
)
async def test_an_mqtt_locks_already_there_answer_is_its_state(
    rig: Rig, wifi_lock: FakeMqttLock, action: LockAction, code: int, before: int
) -> None:
    state = LockState.LOCKED if action is LockAction.LOCK else LockState.UNLOCKED
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, before)
        events = _events(rig)
        wifi_lock.answer_code = code
        command = rig.eufy.async_lock if action is LockAction.LOCK else rig.eufy.async_unlock
        async with asyncio.timeout(5):
            assert await command(LOCK_SN) is state
    finally:
        await account.async_stop()
    changes = [(e.state, e.source) for e in events if isinstance(e, LockStateChanged)]
    assert changes == [(state, LockStateSource.LOCK)]


@pytest.mark.parametrize(
    ("action", "code", "before"),
    [(LockAction.LOCK, 48, 4), (LockAction.UNLOCK, 49, 3), (LockAction.LOCK, 1, 4)],
)
async def test_a_refusing_mqtt_answer_raises_whatever_the_reading(
    rig: Rig, wifi_lock: FakeMqttLock, action: LockAction, code: int, before: int
) -> None:
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, before)
        reading = rig.eufy.lock_state(LOCK_SN)
        wifi_lock.answer_code = code
        command = rig.eufy.async_lock if action is LockAction.LOCK else rig.eufy.async_unlock
        with pytest.raises(CommandRejectedError) as raised:
            await command(LOCK_SN, timeout=5)
        assert rig.eufy.lock_state(LOCK_SN) == reading
    finally:
        await account.async_stop()
    assert raised.value.code == code


async def test_an_accepted_mqtt_command_without_a_report_ends_as_the_standing_reading(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The whole state wait passed with no other state: the locked reading stands. A wait
    the caller's timeout cut confirms nothing."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 1.0)
    account = await _served(rig)
    loop = asyncio.get_running_loop()
    try:
        await _reads(rig, wifi_lock, 4)
        wifi_lock.report = False
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN, timeout=0.8)
        started = loop.time()
        async with asyncio.timeout(5):
            assert await rig.eufy.async_lock(LOCK_SN) is LockState.LOCKED
        assert loop.time() - started >= 1.0
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]
    finally:
        await account.async_stop()


async def test_a_refused_unlock_and_another_locks_connection_leave_the_reading_standing(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock refused an unlock (it did not move), and only another lock's connection
    dropped during the next command's wait: the locked reading stands."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.5)
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, 4)
        wifi_lock.report = False
        wifi_lock.answer_code = 1
        with pytest.raises(CommandRejectedError):
            await rig.eufy.async_unlock(LOCK_SN)
        wifi_lock.answer_code = 0
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN))
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        )
        account._connection_changed(False, (LOCK2_SN,))
        account._connection_changed(True, (LOCK_SN,))
        assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()


async def test_silence_on_a_lost_mqtt_connection_confirms_nothing(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The broker connection dropped and came back while the lock's report was awaited: a
    report may have been missed, so the locked reading does not stand."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 1.0)
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, 4)
        wifi_lock.report = False
        listeners = len(account._connection_listeners)
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN))
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        )
        rig.broker.drop_connections()
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await locking
        assert len(account._connection_listeners) == listeners
    finally:
        await account.async_stop()


def _list_copy(rig: Rig, value: str, at: float | None) -> None:
    """A fetched device list whose copy of the lock's state is ``value``, uploaded ``at``."""
    copy = {"param_type": 6000, "param_value": value} | ({} if at is None else {"update_time": at})
    device = rig.eufy.listed_devices[LOCK_SN]
    device = dataclasses.replace(device, raw={**device.raw, "params": [copy]})
    rig.eufy.listed_devices = MappingProxyType({LOCK_SN: device})
    rig.eufy._listed_locks.refresh()


@pytest.mark.parametrize("answers", [True, False], ids=["taken", "unanswered"])
@pytest.mark.parametrize("dated", [True, False], ids=["older", "undated"])
@pytest.mark.parametrize("value", ["4", "5"], ids=["asked", "fault"])
async def test_a_list_copy_from_before_an_mqtt_command_does_not_end_it(
    rig: Rig,
    wifi_lock: FakeMqttLock,
    monkeypatch: pytest.MonkeyPatch,
    *,
    answers: bool,
    dated: bool,
    value: str,
) -> None:
    """A device list fetched while the command waits, for the lock's answer or its state,
    holds a state from before the command (or of no known time): it neither confirms nor
    fails it, nor stands for the report that never came."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_ANSWER_TIMEOUT", 0.5)
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.5)
    wifi_lock.report = False
    wifi_lock.answer = answers
    account = await _served(rig)
    try:
        before = time.time() - 1
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN))
        await until(lambda: bool(wifi_lock.received))
        if answers:
            await until(lambda: rig.eufy.lock_state(LOCK_SN) is not None)
        _list_copy(rig, value, before if dated else None)
        if answers:
            assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        with pytest.raises(
            DeviceTimeoutError, match="locked state" if answers else "no MQTT answer"
        ):
            await locking
    finally:
        await account.async_stop()


async def test_a_list_copy_from_after_an_mqtt_command_confirms_it(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    wifi_lock.report = False
    account = await _served(rig)
    try:
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN))
        await until(lambda: rig.eufy.lock_state(LOCK_SN) is not None)
        _list_copy(rig, "4", time.time() + 1)
        async with asyncio.timeout(5):
            assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()


async def test_a_repeated_list_copy_newer_than_a_push_does_not_end_a_later_command(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """The copy repeats the last parameter value (locked) from after an unlocked push, both
    from before the command."""
    account = await _served(rig)
    wifi_lock.report = False
    try:
        now = time.time()
        _list_copy(rig, "4", now - 60)
        rig.eufy._deliver(_push(258, int((now - 40) * 1000)))
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN, timeout=0.8))
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        )
        _list_copy(rig, "4", now - 20)
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await locking
        # The failed command still holds the lock's move: an old copy does not end that either.
        _list_copy(rig, "3", now - 10)
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        _list_copy(rig, "4", time.time() + 1)
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]
    finally:
        await account.async_stop()


def _copied(at: float) -> CloudDevice:
    copy = {"param_type": 6000, "param_value": "4", "update_time": at}
    return dataclasses.replace(lock(), raw={**lock().raw, "params": [copy]})


def test_a_list_copy_after_a_finished_command_is_an_ordinary_report() -> None:
    now = 1_700_000_000
    devices = [lock()]
    states = ListedLocks(EventBus(), lambda: devices, now_ms=lambda: now * 1000)
    states.watch(LOCK_SN, lambda _reading: None)()  # sent, and ended
    devices[:] = [_copied(now - 10)]
    states.refresh()
    assert states.reading(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]
    assert not states.unsettled(LOCK_SN)


@pytest.mark.parametrize("source", ["copy", "report"])
async def test_an_mqtt_reading_that_may_be_old_does_not_stand_for_a_missing_report(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    """The device list's copy (the kept state of a warm start too), or the lock's report
    from before its broker connection dropped, confirms no command the lock took without a
    report. The lock's next report does stand."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    account = await _served(rig)
    try:
        if source == "copy":
            _list_copy(rig, "4", time.time() - 600)
        else:
            await _reads(rig, wifi_lock, 4)
            account._connection_changed(False, (LOCK_SN,))
            account._connection_changed(True, (LOCK_SN,))
        wifi_lock.report = False
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN)
        await wifi_lock.async_report(4)
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).source is LockStateSource.LOCK  # type: ignore[union-attr]
        )
        await asyncio.sleep(0.02)
        assert await rig.eufy.async_lock(LOCK_SN) is LockState.LOCKED
    finally:
        await account.async_stop()


@pytest.mark.parametrize("how", ["detached", "served-elsewhere"])
async def test_a_broker_connection_that_ended_unwatched_puts_its_reports_in_the_past(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The connection ended after ``use_mqtt(None)``, or while another account served the
    lock: on the next one the lock's earlier report confirms no silent command."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    account = await _served(rig)
    await _reads(rig, wifi_lock, 4)
    if how == "detached":
        rig.eufy.use_mqtt(None)
        await account.async_stop()
    else:
        with monkeypatch.context() as patched:
            patched.setattr(rig.eufy, "_served_elsewhere", lambda _device: True)
            await account.async_stop()
    account = await _served(rig)
    wifi_lock.report = False
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN)
    finally:
        await account.async_stop()


@pytest.mark.parametrize(
    ("source", "event", "stands"),
    [
        ("dump", "station-down", False),
        ("dump", "station-back", False),
        ("dump", "broker-back", True),
        ("report", "station-back", True),
        ("already", "station-back", True),
        ("report", "broker-back", False),
        ("report", "station-down, broker-back", False),
    ],
)
async def test_an_mqtt_lock_behind_a_station_stands_by_the_connection_its_report_came_on(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, source: str, event: str, stands: bool
) -> None:
    """A silent lock with two sources: its station's dump stands while that station's
    connection is the same, the lock's own report while the broker's is."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    fake_station = FakeStation()
    fake_station.serial = VIDEO_LOCK_SN
    fake_station.static_key = static_key(VIDEO_LOCK_SN, fake_station.did)
    if source == "dump":
        for block in (fake_station.params[0], fake_station.params[255]):
            block |= {6000: "4"}
    await fake_station.start()
    device = dataclasses.replace(
        lock(VIDEO_LOCK_SN, "T8531"), station_sn=VIDEO_LOCK_SN, p2p_did=SYNTHETIC.did
    )
    fake = FakeMqttLock(
        broker=rig.broker, serial=VIDEO_LOCK_SN, product_code="T8531", owner_user_id=OWNER
    )
    fake.attach()
    station = Station(device, _station_session(fake_station, VIDEO_LOCK_SN))
    rig.eufy.stations[VIDEO_LOCK_SN] = station
    account = await _served(rig, device)
    try:
        await station.session.async_connect()
        if source == "dump":
            await station.async_update()
        elif source == "already":
            fake.answer_code = 49
            assert await rig.eufy.async_lock(VIDEO_LOCK_SN) is LockState.LOCKED
            fake.answer_code = 0
        else:
            await fake.async_report(4)
        await until(lambda: rig.eufy.lock_state(VIDEO_LOCK_SN) is not None)
        if "broker-back" in event:
            account._connection_changed(False, (VIDEO_LOCK_SN,))
            account._connection_changed(True, (VIDEO_LOCK_SN,))
        if "station" in event:
            fake_station.send_close()
            await until(lambda: not station.session.connected)
        if event == "station-back":
            await station.session.async_connect()
        fake.report = False
        if stands:
            assert await rig.eufy.async_lock(VIDEO_LOCK_SN) is LockState.LOCKED
        else:
            with pytest.raises(DeviceTimeoutError, match="locked state"):
                await rig.eufy.async_lock(VIDEO_LOCK_SN)
    finally:
        await account.async_stop()
        rig.eufy.stations.pop(VIDEO_LOCK_SN)
        await station.async_close()
        fake_station.stop()


@pytest.mark.parametrize("broker", ["up", "dropped"])
async def test_a_new_links_first_dump_confirms_an_mqtt_lock_last_heard_over_the_broker(
    rig: Rig, broker: str
) -> None:
    """The station said locked on its earlier link, the lock then unlocked over the broker. The
    command moves it, its own report is lost, and the station's dump on a new link says so."""
    fake_station = FakeStation()
    fake_station.serial = VIDEO_LOCK_SN
    fake_station.static_key = static_key(VIDEO_LOCK_SN, fake_station.did)
    for block in (fake_station.params[0], fake_station.params[255]):
        block |= {6000: "4"}
    await fake_station.start()
    device = dataclasses.replace(
        lock(VIDEO_LOCK_SN, "T8531"), station_sn=VIDEO_LOCK_SN, p2p_did=SYNTHETIC.did
    )
    fake = FakeMqttLock(
        broker=rig.broker, serial=VIDEO_LOCK_SN, product_code="T8531", owner_user_id=OWNER
    )
    fake.attach()
    station = Station(device, _station_session(fake_station, VIDEO_LOCK_SN))
    rig.eufy.stations[VIDEO_LOCK_SN] = station
    account = await _served(rig, device)
    try:
        await station.async_update()
        await fake.async_report(3)
        await until(lambda: _is(rig, LockState.UNLOCKED))
        fake_station.send_close()
        await until(lambda: not station.session.connected)
        if broker == "dropped":
            account._connection_changed(False, (VIDEO_LOCK_SN,))
            account._connection_changed(True, (VIDEO_LOCK_SN,))
        fake.report = False
        locking = asyncio.create_task(rig.eufy.async_lock(VIDEO_LOCK_SN))
        await until(lambda: _is(rig, LockState.LOCKING))
        await station.async_update()
        assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()
        rig.eufy.stations.pop(VIDEO_LOCK_SN)
        await station.async_close()
        fake_station.stop()


async def test_a_dump_while_a_command_waits_for_the_broker_does_not_end_it(rig: Rig) -> None:
    """The broker connection is still coming up when the command is called, and the station's
    first dump says locked while the door is open: the command goes out and moves the lock."""
    fake_station = FakeStation()
    fake_station.params[1] = {1912: "4"}
    await fake_station.start()
    device = dataclasses.replace(lock(), station_sn=SYNTHETIC.station_sn, channel=1)
    hub = CloudDevice(
        device_sn=SYNTHETIC.station_sn,
        device_type=0,
        name="Base",
        station_sn=SYNTHETIC.station_sn,
        p2p_did=SYNTHETIC.did,
    )
    fake = FakeMqttLock(
        broker=rig.broker, serial=LOCK_SN, product_code="T85D0", owner_user_id=OWNER
    )
    fake.attach()
    station = Station(
        hub, _station_session(fake_station, SYNTHETIC.station_sn), sub_devices=[device]
    )
    rig.eufy.stations[SYNTHETIC.station_sn] = station
    account = await _served(rig, device)
    connected = account.client_for(LOCK_SN)._connected
    try:
        connected.clear()
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN))
        await asyncio.sleep(0.01)
        await station.async_update()
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]
        await asyncio.sleep(0.02)
        assert not locking.done()
        assert fake.received == []
        connected.set()
        assert await locking is LockState.LOCKED
        assert len(fake.received) == 1
    finally:
        await account.async_stop()
        rig.eufy.stations.pop(SYNTHETIC.station_sn)
        await station.async_close()
        fake_station.stop()


async def test_a_command_that_never_went_out_leaves_the_mqtt_reading_as_it_was(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, 3)
        account.client_for(LOCK_SN)._connected.clear()
        with pytest.raises(DeviceTimeoutError):
            await rig.eufy.async_lock(LOCK_SN, timeout=0.05)
        assert wifi_lock.received == []
        assert not rig.eufy._listed_locks.unsettled(LOCK_SN)
    finally:
        await account.async_stop()


def _is(rig: Rig, state: LockState) -> bool:
    reading = rig.eufy.lock_state(VIDEO_LOCK_SN)
    return reading is not None and reading.state is state


async def test_a_push_from_before_an_mqtt_command_does_not_end_it(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    account = await _served(rig)
    wifi_lock.answer = False
    try:
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN, timeout=0.5))
        await until(lambda: bool(wifi_lock.received))
        rig.eufy._deliver(_push(262, int((time.time() - 20) * 1000)))
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]
        with pytest.raises(DeviceTimeoutError, match="answer"):
            await locking
    finally:
        await account.async_stop()


@pytest.mark.parametrize("links", [(1, 2, 2), (-1, -1, 2)], ids=["read-again", "read-while-down"])
def test_a_station_value_belongs_to_the_link_it_was_first_read_on(
    links: tuple[int, int, int],
) -> None:
    """A held value read again on a new link, or first read with the station down, is not that
    link's: the link's first dump after the send confirms the command, though it repeats it."""
    now = 1_700_000_000

    class Reported(ListedLocks):
        at, link = now, links[0]

        def _link(self) -> int:
            return self.link

        def _report(self, device: CloudDevice, param_id: int) -> ParamReport | None:
            return ParamReport("4", ValueSource.P2P, self.at)

    states = Reported(EventBus(), lambda: [lock()], now_ms=lambda: (now + 10) * 1000)
    states.refresh()
    states.link = links[1]
    states.refresh()
    assert states.on_push(_push(258, (now + 5) * 1000))
    seen: list[LockState] = []
    states.watch(LOCK_SN, lambda reading: seen.append(reading.state))
    states.at, states.link = now + 11, links[2]
    states.refresh()
    assert seen == [LockState.LOCKED]


@pytest.mark.parametrize("source", [ValueSource.P2P, ValueSource.NOTIFY])
@pytest.mark.parametrize(("seconds", "ends"), [(-10, False), (0, True)])
def test_a_stations_own_report_ends_a_command_only_from_its_send_on(
    source: ValueSource, seconds: int, ends: bool
) -> None:
    now = 1_700_000_000
    reports: list[ParamReport] = []

    class Reported(ListedLocks):
        def _report(self, device: CloudDevice, param_id: int) -> ParamReport | None:
            return next(iter(reports), None)

    states = Reported(EventBus(), lambda: [lock()], now_ms=lambda: now * 1000)
    seen: list[LockState] = []
    states.watch(LOCK_SN, lambda reading: seen.append(reading.state))
    reports.append(ParamReport("4", source, now + seconds))
    states.refresh()
    assert seen == ([LockState.LOCKED] if ends else [])
    assert states.unsettled(LOCK_SN) is not ends


@pytest.mark.parametrize(("value", "stands"), [("4", True), ("3", False)])
async def test_an_old_list_copy_only_unsettles_a_reading_it_contradicts(
    rig: Rig,
    wifi_lock: FakeMqttLock,
    monkeypatch: pytest.MonkeyPatch,
    value: str,
    *,
    stands: bool,
) -> None:
    """The lock read locked and accepts without a report. A copy fetched meanwhile, newer
    than that reading and older than the command: locked leaves the reading standing,
    unlocked puts it in doubt."""
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.5)
    account = await _served(rig)
    wifi_lock.report = False
    try:
        now = time.time()
        rig.eufy._deliver(_push(262, int((now - 40) * 1000)))
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN))
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        )
        _list_copy(rig, value, now - 20)
        if stands:
            assert await locking is LockState.LOCKED
        else:
            with pytest.raises(DeviceTimeoutError, match="locked state"):
                await locking
    finally:
        await account.async_stop()


async def test_a_silent_mqtt_lock_is_a_timeout_whatever_the_reading(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, 4)
        wifi_lock.answer = False
        with pytest.raises(DeviceTimeoutError, match="no answer"):
            await rig.eufy.async_lock(LOCK_SN, timeout=0.5)
    finally:
        await account.async_stop()


async def test_an_unconfirmed_mqtt_unlock_leaves_the_locked_reading_in_doubt(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mqtt_locks_module, "LOCK_CONFIRM_TIMEOUT", 0.3)
    monkeypatch.setattr(control, "LOCK_CONFIRM_TIMEOUT", 0.3)
    account = await _served(rig)
    try:
        await _reads(rig, wifi_lock, 4)
        wifi_lock.report = False
        with pytest.raises(DeviceTimeoutError, match="unlocked state"):
            await rig.eufy.async_unlock(LOCK_SN)
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]
        )
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN)
    finally:
        await account.async_stop()


async def test_a_second_mqtt_command_while_one_waits_is_busy(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    wifi_lock.report = False
    account = await _served(rig)
    try:
        first = asyncio.create_task(rig.eufy.async_lock(LOCK_SN, timeout=5))
        async with asyncio.timeout(5):
            while not wifi_lock.received:
                await asyncio.sleep(0.01)
            with pytest.raises(DeviceBusyError):
                await rig.eufy.async_unlock(LOCK_SN)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    finally:
        await account.async_stop()
    assert len(wifi_lock.received) == 1


async def test_an_mqtt_lock_without_a_member_record_is_refused(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    device = CloudDevice.from_api(
        {"device_sn": LOCK_SN, "device_type": 0, "device_new_pn": "T85D0"}
    )
    account = await _served(rig, device)
    try:
        with pytest.raises(UnsupportedError, match="member"):
            await rig.eufy.async_lock(LOCK_SN)
    finally:
        await account.async_stop()
    assert wifi_lock.received == []


async def test_a_fault_state_over_mqtt_raises_lock_not_moved(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    wifi_lock.move_to = 5
    account = await _served(rig)
    try:
        with pytest.raises(LockNotMovedError):
            await rig.eufy.async_lock(LOCK_SN, timeout=5)
    finally:
        await account.async_stop()


async def test_an_mqtt_lock_without_an_account_is_refused(rig: Rig) -> None:
    rig.eufy.listed_devices = MappingProxyType({LOCK_SN: lock()})
    with pytest.raises(MqttAccountRequiredError):
        await rig.eufy.async_lock(LOCK_SN)
    assert rig.broker.published == []


async def test_a_guest_of_an_mqtt_lock_is_refused(rig: Rig, wifi_lock: FakeMqttLock) -> None:
    guest = dataclasses.replace(lock(), member_type=0)
    account = await _served(rig, guest)
    try:
        assert rig.eufy.lock_control(LOCK_SN).guest
        with pytest.raises(GuestAccessError):
            await rig.eufy.async_lock(LOCK_SN)
    finally:
        await account.async_stop()
    assert wifi_lock.received == []


async def test_a_device_not_listed_is_refused(rig: Rig) -> None:
    with pytest.raises(UnsupportedError, match="device list"):
        rig.eufy.lock_control(LOCK_SN)


# ── which MQTT locks are writable: the account's own selection ───────────────

F2_SN = "T85F2P2000054324"
T8506_VARIANT_SN = "T85060" + "8" + "000054325"


def _typed(serial: str, pn: str, device_type: int) -> CloudDevice:
    return dataclasses.replace(lock(serial, pn), device_type=device_type)


async def test_a_lock_only_the_lock_connector_selects_is_served_and_writable(rig: Rig) -> None:
    """T85F2's data declares no MQTT support; the app's lock connector selects it by its
    device type, so the account connects it and its commands go out."""
    fake = FakeMqttLock(broker=rig.broker, serial=F2_SN, product_code="T85F2", owner_user_id=OWNER)
    fake.attach()
    account = await _served(rig, _typed(F2_SN, "T85F2", 229))
    try:
        control = rig.eufy.lock_control(F2_SN)
        assert (control.path, control.writable) == (LockPath.MQTT, True)
        assert account.client_for(F2_SN) is not None
        assert await rig.eufy.async_lock(F2_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert len(fake.received) == 1
    assert fake.refused == []


async def test_an_mqtt_lock_no_connector_selects_is_not_writable_and_sends_nothing(
    rig: Rig,
) -> None:
    """The T8506 serial variant takes MQTT commands, but neither MQTT connector of the app
    selects it: the account would run no connection for it, so it is not writable."""
    variant = _typed(T8506_VARIANT_SN, "T8506", 184)
    rig.eufy.listed_devices = MappingProxyType({T8506_VARIANT_SN: variant})
    account = EufyMqttAccount(rig.eufy.cloud, port=rig.broker.port, server_ca_pem=rig.pki.ca_pem)
    await account.async_start([variant])
    rig.eufy.use_mqtt(account)
    try:
        assert account.clients == {}  # the account's own selection leaves it out
        control = rig.eufy.lock_control(T8506_VARIANT_SN)
        assert control.form is LockForm.MQTT
        assert not control.writable
        assert control.reason == NOT_SELECTED_FOR_MQTT
        with pytest.raises(UnsupportedError, match="no MQTT connection of the eufy app"):
            await rig.eufy.async_lock(T8506_VARIANT_SN)
    finally:
        await account.async_stop()
    assert rig.broker.published == []


@pytest.mark.parametrize("account_state", ["not started", "stopped"])
async def test_a_writable_mqtt_lock_without_its_connection_is_a_communication_error(
    rig: Rig, account_state: str
) -> None:
    """``lock_control`` does not follow the account's connection: a lock the account serves
    stays writable before its start, during it and after a stop or a failed start, and a
    command then fails as a connection problem, sending nothing."""
    rig.eufy.listed_devices = MappingProxyType({LOCK_SN: lock()})
    account = EufyMqttAccount(rig.eufy.cloud, port=rig.broker.port, server_ca_pem=rig.pki.ca_pem)
    if account_state == "stopped":
        await account.async_start([lock()])
        await account.async_stop()
    rig.eufy.use_mqtt(account)
    rig.eufy._listed_locks.on_report(LOCK_SN, 4)  # a reading of the asked state is no answer
    assert rig.eufy.lock_control(LOCK_SN).writable
    with pytest.raises(CommunicationError, match="no MQTT connection") as caught:
        await rig.eufy.async_lock(LOCK_SN)
    assert not isinstance(caught.value, UnsupportedError)
    assert caught.value.device_sn == LOCK_SN
    assert rig.broker.published == []


# ── one merged reading per lock ───────────────────────────────────────────────


def _push(event_type: int, at_ms: int, serial: str = LOCK_SN) -> SecurityEvent:
    return SecurityEvent(
        source=EventSource.CLOUD, device_sn=serial, event_type=event_type, event_time_ms=at_ms
    )


async def test_a_status_report_before_any_command_is_the_locks_reading(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """A lock's own status report over MQTT is read with no command of this client
    pending, into the lock's one merged reading."""
    account = await _served(rig)
    try:
        await wifi_lock.async_report(4)
        await until(lambda: rig.eufy.lock_state(LOCK_SN) is not None)
    finally:
        await account.async_stop()
    reading = rig.eufy.lock_state(LOCK_SN)
    assert reading is not None
    assert (reading.state, reading.source, reading.raw) == (
        LockState.LOCKED,
        LockStateSource.LOCK,
        "4",
    )


async def test_a_lock_command_is_sent_when_a_newer_push_says_otherwise_than_mqtt(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """MQTT said locked; a newer push says unlocked (by hand): the merged reading is
    unlocked and a lock command is sent, not answered from the MQTT report."""
    account = await _served(rig)
    try:
        assert await rig.eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
        wifi_lock.state_code = 3  # moved by hand; only the push says so
        rig.eufy._deliver(_push(258, int(time.time() * 1000) + 1))
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
        assert await rig.eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert [a for a, _ in wifi_lock.received] == [LockAction.LOCK, LockAction.LOCK]


async def test_a_push_older_than_the_mqtt_report_keeps_the_mqtt_reading(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """The newest report wins: a push dated before the lock's MQTT report by more than the
    slack is dropped."""
    account = await _served(rig)
    try:
        before = int(time.time() * 1000) - LOCK_REPORT_SLACK_SECONDS * 1000 - 1
        assert await rig.eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
        rig.eufy._deliver(_push(258, before))
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]
    finally:
        await account.async_stop()


def test_a_push_inside_the_slack_before_an_mqtt_report_is_taken_as_unsettled() -> None:
    """The lock's MQTT report is dated by its arrival, a push by its event time on the
    lock's or the cloud's clock. Unlocked 1.5 s after a locked report, on a clock 2 s
    behind, the push is dated before the report: it is taken, the order of the two
    unknown."""
    now = 1_700_000_000_000
    states = ListedLocks(EventBus(), lambda: [lock()], now_ms=lambda: now)
    states.on_report(LOCK_SN, 4)
    assert states.on_push(_push(258, now + 1_500 - 2_000)) is True
    assert states.reading(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
    assert states.unsettled(LOCK_SN)
    assert not states.stands(LOCK_SN, LockState.UNLOCKED)


def test_a_second_push_of_the_same_state_before_an_mqtt_report_keeps_the_order_unknown(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Two unlock pushes dated before a locked MQTT report (inside the slack) may both
    predate it: the second one does not settle the reading.
    The unknown order is logged once per lock (throttled)."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.station.locks")
    now = 1_700_000_000_000
    states = ListedLocks(EventBus(), lambda: [lock()], now_ms=lambda: now)
    states.on_report(LOCK_SN, 4)
    assert states.on_push(_push(258, now - 500)) is True
    assert states.on_push(_push(258, now - 400)) is True
    assert states.reading(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
    assert states.unsettled(LOCK_SN)
    unknown = [r.getMessage() for r in caplog.records if "order unknown" in r.getMessage()]
    assert unknown == [
        f"T85D0***4321: lock push (unlocked) dated {now - 500} ms, last report (lock: locked) "
        f"dated {now} ms: order unknown"
    ]


async def test_each_lock_logs_its_own_unknown_order(caplog: pytest.LogCaptureFixture) -> None:
    """The unknown-order line is throttled per lock: a second lock still gets its own."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.station.locks")
    now = 1_700_000_000_000
    devices = [lock(), lock(LOCK2_SN, "T85L0")]
    states = ListedLocks(EventBus(), lambda: devices, now_ms=lambda: now)
    for device in devices:
        states.on_report(device.device_sn, 4)
        assert states.on_push(_push(258, now - 500, device.device_sn)) is True
    unknown = [r.getMessage() for r in caplog.records if "order unknown" in r.getMessage()]
    assert [line.split(":")[0] for line in unknown] == ["T85D0***4321", "T85L0***4322"]


# ── a report that may be older never locks an open reading ────────────────────

_T0 = 1_700_000_000
"""The time of the reading (epoch s)."""
_SLACK = LOCK_REPORT_SLACK_SECONDS


class _Listed:
    """A :class:`ListedLocks` for one lock, its clock at ``_T0`` + 60 s, whose reports are
    dated in seconds from ``_T0``."""

    def __init__(self) -> None:
        self.events: list[Event] = []
        bus = EventBus()
        bus.subscribe(self.events.append)
        self._devices = [lock()]
        self._now = float(_T0)
        self.states = ListedLocks(bus, lambda: self._devices, now_ms=lambda: int(self._now * 1000))

    def report(self, code: int, at: float = 0) -> None:
        self._now = _T0 + at
        self.states.on_report(LOCK_SN, code)
        self._now = _T0 + 60

    def push(self, event_type: int, at: float = 0) -> bool:
        self._now = _T0 + 60
        return self.states.on_push(_push(event_type, int((_T0 + at) * 1000)))

    def copy(self, code: int, at: float | None) -> None:
        self._now = _T0 + 60
        copy = {"param_type": 6000, "param_value": str(code)}
        copy |= {} if at is None else {"update_time": _T0 + at}
        self._devices[:] = [dataclasses.replace(lock(), raw={**lock().raw, "params": [copy]})]
        self.states.refresh()

    @property
    def read(self) -> tuple[LockState, LockStateSource]:
        reading = self.states.reading(LOCK_SN)
        assert reading is not None
        return reading.state, reading.source


@pytest.mark.parametrize("code", [4, 7, 9], ids=["locked", "locking", "privacy"])
@pytest.mark.parametrize("age", [0, 1, _SLACK], ids=["same-time", "just-before", "slack"])
@pytest.mark.parametrize("event_type", [258, 517, 516], ids=["unlocked", "jammed", "offline"])
def test_an_older_list_copy_does_not_lock_an_open_reading(
    event_type: int, age: int, code: int
) -> None:
    """The cloud still holds the state from before the unlock: the push's reading stays, in
    doubt, without an event, also when the same copy is listed again; a copy uploaded later
    is taken."""
    listed = _Listed()
    listed.copy(3, -600)
    assert listed.push(event_type)
    kept, events = listed.read, len(listed.events)
    for _ in range(2):
        listed.copy(code, -age)
        assert listed.read == kept
        assert kept[1] is LockStateSource.PUSH
        assert listed.states.unsettled(LOCK_SN)
    assert len(listed.events) == events
    listed.copy(code, 1)
    assert listed.read == (CODE_STATES[code], LockStateSource.CLOUD)
    assert not listed.states.unsettled(LOCK_SN)


@pytest.mark.parametrize("code", [0, 2, 3, 5, 6, 8, 99])
def test_an_older_list_copy_locks_no_state_but_a_closed_one(code: int) -> None:
    listed = _Listed()
    listed.report(code)
    listed.copy(4, -5)
    assert listed.read == (state_of_code(code), LockStateSource.LOCK)
    assert listed.states.unsettled(LOCK_SN)


def test_an_older_list_copy_does_not_lock_an_unlocked_status_report(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.station.locks")
    listed = _Listed()
    listed.report(3)
    listed.copy(4, -5)
    listed.copy(4, -4)
    assert listed.read == (LockState.UNLOCKED, LockStateSource.LOCK)
    assert not listed.states.stands(LOCK_SN, LockState.UNLOCKED)
    at = _T0 * 1000
    assert [r.getMessage() for r in caplog.records] == [
        f"T85D0***4321: lock list copy (locked) dated {at - 5000} ms, last report "
        f"(lock: unlocked) dated {at} ms: order unknown"
    ]


def test_a_list_copy_far_older_than_the_reading_leaves_no_doubt() -> None:
    listed = _Listed()
    assert listed.push(258)
    listed.copy(4, -_SLACK - 1)
    assert listed.read == (LockState.UNLOCKED, LockStateSource.PUSH)
    assert listed.states.stands(LOCK_SN, LockState.UNLOCKED)


def test_an_older_list_copy_of_the_same_state_leaves_the_reading_standing() -> None:
    listed = _Listed()
    assert listed.push(258)
    listed.copy(3, -1)
    assert listed.read == (LockState.UNLOCKED, LockStateSource.PUSH)
    assert listed.states.stands(LOCK_SN, LockState.UNLOCKED)


@pytest.mark.parametrize("held", [4, 7, 9], ids=["locked", "locking", "privacy"])
@pytest.mark.parametrize(
    "code", [3, 5, 6, 8, 99], ids=["unlocked", "bolt", "unlocking", "passage", "unknown"]
)
def test_an_older_list_copy_opens_a_closed_reading(held: int, code: int) -> None:
    """On another clock the copy may be the newer one: an open door is not shown locked."""
    listed = _Listed()
    listed.report(held)
    listed.copy(code, -_SLACK)
    assert listed.read == (state_of_code(code), LockStateSource.CLOUD)


@pytest.mark.parametrize("code", [3, 4], ids=["unlocked", "locked"])
def test_a_list_copy_kept_out_is_the_value_the_next_one_is_compared_with(code: int) -> None:
    """The reading is a copy (unlocked); an older list with another value is kept out. That
    value is news once it is uploaded again, and so is the first one after a lock push."""
    listed = _Listed()
    listed.copy(3, 0)
    for _ in range(2):
        listed.copy(4, -5)
        assert listed.read[0] is LockState.UNLOCKED
    assert len(listed.events) == 1
    if code == 3:
        assert listed.push(262, 20)
    listed.copy(code, 10)
    assert listed.read == (CODE_STATES[code], LockStateSource.CLOUD)


def test_an_older_list_copy_of_a_closed_state_replaces_a_closed_reading() -> None:
    listed = _Listed()
    assert listed.push(262)
    listed.copy(7, -2)
    assert listed.read == (LockState.LOCKING, LockStateSource.CLOUD)


def test_a_list_copy_uploaded_again_with_the_same_state_is_no_news() -> None:
    listed = _Listed()
    listed.copy(4, 0)
    listed.copy(4, 10)
    assert len(listed.events) == 1


def test_a_newer_list_copy_of_an_open_state_replaces_an_open_reading() -> None:
    listed = _Listed()
    assert listed.push(258)
    listed.copy(8, 5)
    assert listed.read == (LockState.PASSAGE_MODE, LockStateSource.CLOUD)


def test_an_older_list_copy_of_an_open_state_does_not_let_the_next_one_lock() -> None:
    """Two lists from before the unlock push: unlocking, then locked. The first one does
    not date the reading back for the second."""
    listed = _Listed()
    assert listed.push(258)
    listed.copy(6, -10)
    listed.copy(4, -8)
    assert listed.read == (LockState.UNLOCKED, LockStateSource.PUSH)


@pytest.mark.parametrize("listed_first", [False, True], ids=["new-copy", "same-copy"])
@pytest.mark.parametrize("event_type", [258, 517], ids=["unlocked", "jammed"])
def test_a_push_about_a_reported_unlock_does_not_let_an_older_copy_lock(
    event_type: int, *, listed_first: bool
) -> None:
    """The lock reported unlocked itself; the push taken after it is dated earlier, on
    another clock. A copy dated between the two is still older than the report, whether it
    was listed before the push or comes after it."""
    listed = _Listed()
    listed.report(3)
    if listed_first:
        listed.copy(4, -5)
    assert listed.push(event_type, -10)
    listed.copy(4, -5)
    assert listed.read[1] is LockStateSource.PUSH
    assert listed.states.unsettled(LOCK_SN)


def test_a_list_copy_newer_than_an_unlock_push_locks_when_the_last_report_was_locked() -> None:
    """Only an open report holds a copy back: here the lock's report and the copy both say
    locked, and the unlock push dates from before both."""
    listed = _Listed()
    listed.report(4)
    assert listed.push(258, -10)
    listed.copy(3, -20)
    listed.copy(4, -5)
    assert listed.read == (LockState.LOCKED, LockStateSource.CLOUD)


def test_a_later_list_with_the_same_upload_second_is_taken() -> None:
    """Upload times are whole seconds: unlocked, then locked within one."""
    listed = _Listed()
    listed.copy(3, 0)
    listed.copy(4, 0)
    assert listed.read == (LockState.LOCKED, LockStateSource.CLOUD)


def test_an_older_list_copy_kept_out_does_not_confirm_a_waiting_lock_command() -> None:
    """Somebody unlocked the door after the lock command went out: the copy of the moment
    before does not confirm the command."""
    listed = _Listed()
    seen: list[LockState] = []
    listed.report(3, -20)
    listed._now = _T0 - 10
    listed.states.watch(LOCK_SN, lambda reading: seen.append(reading.state))
    assert listed.push(258)
    listed.copy(4, -5)
    assert seen == [LockState.UNLOCKED]


@pytest.mark.parametrize("source", ["report", "copy"])
@pytest.mark.parametrize("age", [0, 1, _SLACK], ids=["same-time", "just-before", "slack"])
def test_a_lock_push_that_may_be_older_does_not_lock_an_unlocked_report(
    source: str, age: int
) -> None:
    """A lock push delivered late, after the lock reported unlocked: the report stays, in
    doubt, without an event; a push dated after the report is taken."""
    listed = _Listed()
    if source == "report":
        listed.report(3)
    else:
        listed.copy(3, 0)
    kept, events = listed.read, len(listed.events)
    assert listed.push(262, -age) is False
    assert listed.read == kept
    assert len(listed.events) == events
    assert listed.states.unsettled(LOCK_SN)
    assert listed.push(258, -age - 1) is False  # older than the lock push
    assert listed.states.unsettled(LOCK_SN)
    assert listed.push(262, 0.001) is True
    assert listed.read == (LockState.LOCKED, LockStateSource.PUSH)
    assert not listed.states.unsettled(LOCK_SN)


def test_a_lock_push_after_an_unlock_push_locks_when_the_last_report_was_closing() -> None:
    """Both pushes date from before the report (locking), on one clock: the later one wins."""
    listed = _Listed()
    listed.report(7)
    assert listed.push(258, -10)
    assert listed.push(262, -5)
    assert listed.read == (LockState.LOCKED, LockStateSource.PUSH)
    assert listed.states.unsettled(LOCK_SN)


def test_a_jam_push_that_may_be_older_is_taken_over_an_unlocked_report() -> None:
    listed = _Listed()
    listed.report(3)
    assert listed.push(517, -5)
    assert listed.read == (LockState.JAMMED, LockStateSource.PUSH)


def test_a_kept_push_does_not_date_the_report_it_lost_to() -> None:
    """A station value or copy is ordered against the report that stayed, not the push."""
    listed = _Listed()
    listed.report(3)
    assert listed.push(262, -5) is False
    listed.copy(3, -2)  # the report's own value, from before it
    assert listed.read == (LockState.UNLOCKED, LockStateSource.LOCK)


def test_of_two_reports_in_one_millisecond_the_later_taken_is_the_last() -> None:
    """Two reports of the lock dated the same millisecond: the one taken later is the last
    report a push is ordered against, so a push of its state dated before it is settled."""
    now = 1_700_000_000_000
    states = ListedLocks(EventBus(), lambda: [lock()], now_ms=lambda: now)
    states.on_report(LOCK_SN, 4)
    states.on_report(LOCK_SN, 3)  # the same millisecond, taken later
    assert states.on_push(_push(257, now - 500)) is True
    assert states.stands(LOCK_SN, LockState.UNLOCKED)


@pytest.mark.parametrize(
    ("offset_ms", "ends"),
    [(-3_000, False), (1, False), (60_000, True)],
    ids=["unsettled", "before-the-send", "after-the-send"],
)
async def test_only_a_settled_push_from_after_the_send_ends_an_mqtt_commands_wait(
    rig: Rig, wifi_lock: FakeMqttLock, offset_ms: int, ends: bool
) -> None:
    """An unlock the lock took waits for its state: a push of that state dated before the
    lock's last report (the order of the two unknown), or after it and before the send, does
    not end the wait, the lock's own report does; a push dated after the send ends it."""
    account = await _served(rig)
    try:
        await wifi_lock.async_report(4)
        await until(lambda: rig.eufy.lock_state(LOCK_SN) is not None)
        reported = rig.eufy.lock_state(LOCK_SN).observed_at  # type: ignore[union-attr]
        assert reported is not None
        wifi_lock.report = False
        await asyncio.sleep(0.01)  # the send is later than a push dated 1 ms after the report
        unlocking = asyncio.create_task(rig.eufy.async_unlock(LOCK_SN, timeout=5))
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).state is LockState.UNLOCKING  # type: ignore[union-attr]
        )
        rig.eufy._deliver(_push(257, int(reported * 1000) + offset_ms))
        await asyncio.sleep(0.1)
        assert unlocking.done() is ends
        if not ends:
            assert rig.eufy.lock_state(LOCK_SN).state is LockState.UNLOCKING  # type: ignore[union-attr]
            await wifi_lock.async_report(3)
        async with asyncio.timeout(5):
            assert await unlocking is LockState.UNLOCKED
    finally:
        await account.async_stop()


@pytest.mark.parametrize("keep", [False, True], ids=["call-ended", "hold-expired"])
async def test_a_move_ending_with_nothing_reported_reads_what_its_event_says(
    monkeypatch: pytest.MonkeyPatch, keep: bool
) -> None:
    """A command's move ends on a lock with no report before it: the lock reads unknown
    (source ``command``), the reading its last ``LockStateChanged`` names."""
    monkeypatch.setattr(control, "LOCK_CONFIRM_TIMEOUT", 0.05)
    bus = EventBus()
    seen: list[Event] = []
    bus.subscribe(seen.append)
    device = lock()
    states = ListedLocks(bus, lambda: [device])
    taken = states.begin_move(LOCK_SN, LockAction.LOCK)
    states.end_move(LOCK_SN, taken_at=taken, keep=keep)
    await until(lambda: len(seen) == 2)
    changes = [e for e in seen if isinstance(e, LockStateChanged)]
    assert [(e.state, e.source) for e in changes] == [
        (LockState.LOCKING, LockStateSource.COMMAND),
        (LockState.UNKNOWN, LockStateSource.COMMAND),
    ]
    assert states.reading(LOCK_SN) == LockReading(
        state=LockState.UNKNOWN, source=LockStateSource.COMMAND
    )
    assert changes[-1].observed_at is None


async def test_each_report_taken_emits_one_event_and_sets_the_public_reading(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """``EufySecurity.lock_state`` is the merged reading; each report it takes emits one
    ``LockStateChanged`` (``changed`` False when the state repeats), a report it drops
    none."""
    account = await _served(rig)
    events = _events(rig)

    def states() -> int:
        return sum(isinstance(e, LockStateChanged) for e in events)

    try:
        await wifi_lock.async_report(4)
        await until(lambda: states() == 1)
        first = rig.eufy.lock_state(LOCK_SN)
        await wifi_lock.async_report(4)
        await until(lambda: states() == 2)
        again = rig.eufy.lock_state(LOCK_SN)
        rig.eufy._deliver(_push(258, int(time.time() * 1000) - 60_000))  # older: dropped
    finally:
        await account.async_stop()
    changes = [e for e in events if isinstance(e, LockStateChanged)]
    assert [(e.state, e.source, e.changed) for e in changes] == [
        (LockState.LOCKED, LockStateSource.LOCK, True),
        (LockState.LOCKED, LockStateSource.LOCK, False),
    ]
    assert first is not None
    assert again is not None
    assert first.observed_at is not None
    assert again.observed_at is not None
    assert again.observed_at >= first.observed_at
    assert changes[1].observed_at == again.observed_at
    assert rig.eufy.lock_state(LOCK_SN) == again
    with pytest.raises(UnsupportedError, match="device list"):
        rig.eufy.lock_state(LOCK2_SN)


async def test_a_cancelled_mqtt_command_the_lock_took_keeps_it_moving_and_the_next_is_sent(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """Over MQTT as on the station path: an unlock the lock took (its answer accepted it)
    whose call is cancelled keeps the lock unlocking; a lock command is then sent
    although the last report is locked."""
    account = await _served(rig)
    try:
        await wifi_lock.async_report(4)
        await until(lambda: rig.eufy.lock_state(LOCK_SN) is not None)
        wifi_lock.report = False
        unlocking = asyncio.create_task(rig.eufy.async_unlock(LOCK_SN))
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).state is LockState.UNLOCKING  # type: ignore[union-attr]
        )
        unlocking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await unlocking
        held = rig.eufy.lock_state(LOCK_SN)
        assert held is not None
        assert (held.state, held.source) == (LockState.UNLOCKING, LockStateSource.COMMAND)
        wifi_lock.report = True
        assert await rig.eufy.async_lock(LOCK_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert [a for a, _ in wifi_lock.received] == [LockAction.UNLOCK, LockAction.LOCK]


async def test_a_timed_out_mqtt_command_keeps_it_moving_until_the_locks_next_report(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    wifi_lock.report = False
    account = await _served(rig)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN, timeout=0.5)
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        await wifi_lock.async_report(4)
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).source is LockStateSource.LOCK  # type: ignore[union-attr]
        )
    finally:
        await account.async_stop()
    assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]


async def test_a_held_mqtt_move_ends_at_the_opposite_state_report(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    """A timed-out lock command's hold ends at the lock's next report even when that
    report is not the asked state."""
    wifi_lock.report = False
    account = await _served(rig)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN, timeout=0.5)
        assert rig.eufy.lock_state(LOCK_SN).state is LockState.LOCKING  # type: ignore[union-attr]
        await wifi_lock.async_report(3)
        await until(
            lambda: rig.eufy.lock_state(LOCK_SN).source is LockStateSource.LOCK  # type: ignore[union-attr]
        )
    finally:
        await account.async_stop()
    assert rig.eufy.lock_state(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]


async def test_a_held_mqtt_move_ends_at_a_jammed_push(rig: Rig, wifi_lock: FakeMqttLock) -> None:
    wifi_lock.report = False
    account = await _served(rig)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await rig.eufy.async_lock(LOCK_SN, timeout=0.5)
        rig.eufy._deliver(_push(517, int(time.time() * 1000)))
        reading = rig.eufy.lock_state(LOCK_SN)
    finally:
        await account.async_stop()
    assert reading is not None
    assert (reading.state, reading.source) == (LockState.JAMMED, LockStateSource.PUSH)


VIDEO_LOCK_SN = "T8531P2000054323"


async def test_a_lock_that_is_its_own_station_merges_mqtt_and_station_reports(
    rig: Rig,
) -> None:
    """A video lock that is its own station takes commands over MQTT: its MQTT status
    report and its station's dump feed one reading, so a dump after the MQTT report that
    says unlocked (the value the station held before) makes a lock command send."""
    fake_station = FakeStation()
    fake_station.serial = VIDEO_LOCK_SN
    fake_station.static_key = static_key(VIDEO_LOCK_SN, fake_station.did)
    for block in (fake_station.params[0], fake_station.params[255]):
        block |= {6000: "3"}
    await fake_station.start()
    device = dataclasses.replace(
        lock(VIDEO_LOCK_SN, "T8531"), station_sn=VIDEO_LOCK_SN, p2p_did=SYNTHETIC.did
    )
    fake = FakeMqttLock(
        broker=rig.broker, serial=VIDEO_LOCK_SN, product_code="T8531", owner_user_id=OWNER
    )
    fake.attach()
    station = Station(device, _station_session(fake_station, VIDEO_LOCK_SN))
    rig.eufy.stations[VIDEO_LOCK_SN] = station
    account = await _served(rig, device)
    try:
        await station.async_update()
        assert station.lock_state(VIDEO_LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
        assert await rig.eufy.async_lock(VIDEO_LOCK_SN, timeout=5) is LockState.LOCKED
        assert station.lock_state(VIDEO_LOCK_SN).source is LockStateSource.LOCK  # type: ignore[union-attr]
        await station.async_update()  # the station still holds "3": unlocked by hand since
        assert station.lock_state(VIDEO_LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
        assert await rig.eufy.async_lock(VIDEO_LOCK_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
        rig.eufy.stations.pop(VIDEO_LOCK_SN)
        await station.async_close()
        fake_station.stop()
    assert [a for a, _ in fake.received] == [LockAction.LOCK, LockAction.LOCK]
    assert fake.refused == []


def _station_session(fake: FakeStation, serial: str) -> StationSession:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "Nick", fake.ecc_private_key_hex)

    return StationSession(serial, credentials, host="127.0.0.1", port=fake.discovery_port)


async def test_use_mqtt_reports_each_change_of_the_accounts_connection(rig: Rig) -> None:
    """After ``use_mqtt`` the client's stream carries an ``MqttConnectionChanged`` per change
    of the account's connection (none for the state it already had); after ``use_mqtt(None)``
    none."""
    seen = _events(rig)
    account = await _served(rig)

    def changes() -> list[MqttConnectionChanged]:
        return [e for e in seen if isinstance(e, MqttConnectionChanged)]

    assert changes() == []
    rig.broker.drop_connections()
    await until(lambda: len(changes()) == 2)
    assert changes() == [
        MqttConnectionChanged(connected=False, device_sns=(LOCK_SN,)),
        MqttConnectionChanged(connected=True, device_sns=(LOCK_SN,)),
    ]
    rig.eufy.use_mqtt(None)
    await account.async_stop()
    await asyncio.sleep(0.05)
    assert len(changes()) == 2


SKIPPED_STATION_LOCK_SN = "T8532P2000054323"


async def test_a_lock_whose_own_station_is_skipped_is_locked_over_mqtt(rig: Rig) -> None:
    """A T8532 on its own from firmware 2.0.0.0 whose station the client skips (no WebRTC
    link) is locked over the broker after a discovery, as any other MQTT lock."""
    rig.cloud.devices = [
        {
            "device_sn": SKIPPED_STATION_LOCK_SN,
            "device_type": MODELS["T8532"].cloud_device_type,
            "device_new_pn": "T8532",
            "parent_sn": SKIPPED_STATION_LOCK_SN,
            "p2p_did": SYNTHETIC.did,
            "main_sw_version": "2.0.0.0",
            "member": {
                "admin_user_id": OWNER,
                "member_type": 1,
                "member_user_id": SYNTHETIC.account_id,
                "short_user_id": SHORT_USER,
            },
        }
    ]
    await rig.eufy.async_discover(refresh=True)
    assert [s.reason for s in rig.eufy.skipped_devices] == ["webrtc_only"]
    fake = FakeMqttLock(
        broker=rig.broker,
        serial=SKIPPED_STATION_LOCK_SN,
        product_code="T8532",
        owner_user_id=OWNER,
    )
    fake.attach()
    device = rig.eufy.listed_devices[SKIPPED_STATION_LOCK_SN]
    account = EufyMqttAccount(rig.eufy.cloud, port=rig.broker.port, server_ca_pem=rig.pki.ca_pem)
    await account.async_start([device])
    try:
        await account.async_wait_connected(5)
        await rig.broker.wait_for(
            lambda: any(t.endswith("/res") for _, t, _ in rig.broker.subscriptions)
        )
        rig.eufy.use_mqtt(account)
        served = {u.device.device_sn: u.served_by for u in rig.eufy.unserved_devices}
        assert served == {SKIPPED_STATION_LOCK_SN: "mqtt"}
        assert await rig.eufy.async_lock(SKIPPED_STATION_LOCK_SN, timeout=5) is LockState.LOCKED
    finally:
        await account.async_stop()
    assert fake.refused == []
    assert [a for a, _ in fake.received] == [LockAction.LOCK]


@pytest.mark.parametrize(
    ("trans", "retained", "expected"),
    [
        (encode_trans(1940, {"dev_sn": LOCK_SN, "lock_payload": "ff", "time": "00"}), False, True),
        (encode_trans(1940, {"dev_sn": LOCK_SN, "lock_payload": "ff", "time": "00"}), True, False),
        (encode_trans(1919, {"result": 0}), False, True),
        (encode_trans(1919, {"result": 0}), True, False),
        (encode_trans(2705, {"dev_sn": LOCK_SN, "result": -1}), False, True),
        (encode_trans(2706, {"result": 0}), False, False),
        ("no lock message", False, False),
    ],
    ids=[
        "unreadable-report",
        "retained",
        "notification-setting",
        "retained-setting",
        "radar-setting",
        "another-command",
        "no-lock-message",
    ],
)
async def test_each_message_a_lock_sends_is_a_sign_of_life(
    trans: str, retained: bool, expected: bool
) -> None:
    """An answer to a setting too, whatever it says; one the broker kept from earlier is none."""
    account = _Recording()
    heard: list[str] = []
    _listed_lock_commands(account, heard=heard.append)
    assert account.listener is not None
    topic = f"cmd/eufy_security/T85D0/{LOCK_SN}/res"
    account.listener(parse_message(topic, answer({}, trans), retained=retained))
    assert heard == ([LOCK_SN] if expected else [])


async def test_a_lock_is_heard_after_the_state_and_battery_its_report_names(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A report ends an outage with its own values, not those from before it."""
    account = await _served(rig)
    held: list[tuple[LockState | None, int | None]] = []

    def heard(serial: str, _source: OnlineSource) -> None:
        state, battery = rig.eufy.lock_state(serial), rig.eufy.lock_battery(serial)
        held.append((state.state if state else None, battery.level if battery else None))

    monkeypatch.setattr(rig.eufy._lock_online, "heard", heard)
    try:
        wifi_lock.battery = 20
        await wifi_lock.async_report(4)
        await until(lambda: len(held) == 1)
        wifi_lock.battery = 90
        await wifi_lock.async_report(3)
        await until(lambda: len(held) == 2)
    finally:
        await account.async_stop()
    assert held == [(LockState.LOCKED, 20), (LockState.UNLOCKED, 90)]


async def test_a_lock_is_heard_also_when_taking_its_report_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("report")

    monkeypatch.setattr(cm2, "parse_status_report", fail)
    account = _Recording()
    heard: list[str] = []
    _listed_lock_commands(account, heard=heard.append)
    assert account.listener is not None
    trans = encode_trans(1940, {"dev_sn": LOCK_SN})
    message = parse_message(f"cmd/eufy_security/T85D0/{LOCK_SN}/res", answer({}, trans))
    with pytest.raises(RuntimeError, match="report"):
        account.listener(message)
    assert heard == [LOCK_SN]


@pytest.mark.parametrize(("command", "read"), [(1940, True), (1919, False)])
async def test_only_a_1940_message_is_read_as_a_status_report(
    caplog: pytest.LogCaptureFixture, command: int, read: bool
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.mqtt.locks")
    account = _Recording()
    _listed_lock_commands(account)
    trans = encode_trans(command, {"dev_sn": LOCK_SN, "lock_payload": "ff", "time": "00"})
    assert account.listener is not None
    account.listener(parse_message(f"cmd/eufy_security/T85D0/{LOCK_SN}/res", answer({}, trans)))
    assert ("unreadable status report" in caplog.text) is read


async def test_a_command_the_lock_answers_makes_it_read_online(
    rig: Rig, wifi_lock: FakeMqttLock
) -> None:
    account = await _served(rig)
    try:
        assert rig.eufy.device_online(LOCK_SN) is None
        await rig.eufy.async_lock(LOCK_SN)
    finally:
        await account.async_stop()
    reading = rig.eufy.device_online(LOCK_SN)
    assert reading == OnlineReading(online=True, source=OnlineSource.MQTT, observed_at=0)


class _Unasked:
    """An account that serves the lock and must not be asked to send."""

    def add_listener(self, _listener: object) -> Callable[[], None]:
        return lambda: None

    def serves(self, _serial: str) -> bool:
        return True

    async def async_request(self, *_: object, **__: object) -> None:
        pytest.fail("nothing may be sent")


@pytest.mark.parametrize(
    ("record", "user", "words"),
    [
        ({"short_user_id": "0x0a"}, AccountUser(), "short user id is not hex"),
        ({"owner_user_id": None, "raw": {}}, AccountUser(user_id="abcde"), "12 or more"),
        ({}, AccountUser(display_name="n" * 300), "account's name is 300 bytes"),
    ],
)
async def test_an_mqtt_command_the_cloud_records_give_no_data_for_is_refused_unsent(
    record: dict[str, Any], user: AccountUser, words: str
) -> None:
    device = dataclasses.replace(lock(), **record)
    locks = _listed_lock_commands(_Unasked(), device)
    locks._user = user
    with pytest.raises(UnsupportedError, match=words) as raised:
        await locks.async_command(
            device, LockAction.LOCK, control=mqtt_lock_control(device), timeout=5
        )
    assert raised.value.device_sn == LOCK_SN
    assert LOCK_SN not in str(raised.value)


def test_a_lock_push_far_older_than_an_unlocked_report_leaves_no_doubt() -> None:
    listed = _Listed()
    listed.report(3)
    assert listed.push(262, -_SLACK - 1) is False
    assert listed.states.stands(LOCK_SN, LockState.UNLOCKED)


def test_an_older_list_copy_of_the_same_state_does_not_settle_the_reading() -> None:
    """Two older lists: locked, then the reading's own state. The first one's doubt stays."""
    listed = _Listed()
    assert listed.push(258)
    listed.copy(4, -5)
    listed.copy(3, -2)
    assert listed.read == (LockState.UNLOCKED, LockStateSource.PUSH)
    assert listed.states.unsettled(LOCK_SN)


def test_a_stations_report_of_a_value_kept_out_before_is_news(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The lock's clock runs ahead of this host's: its unlock push is dated after the notify
    that says it was locked since. A copy of that value kept out before does not make the
    notify a repeat."""
    listed = _Listed()
    listed.copy(3, -600)
    assert listed.push(258, 20)
    listed.copy(4, -5)
    notify = ParamReport("4", ValueSource.NOTIFY, _T0 + 5)
    monkeypatch.setattr(listed.states, "_report", lambda _device, _param: notify)
    listed.states.refresh()
    assert listed.read == (LockState.LOCKED, LockStateSource.NOTIFY)


def test_a_value_taken_since_is_a_repeat_again_after_it_was_kept_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The station says locked, which is news. An unlock push follows, then the station repeats
    that value with a date before the push: the open lock does not read locked from it."""
    listed = _Listed()
    listed.copy(3, -600)
    assert listed.push(258, 20)
    listed.copy(4, -5)
    notify = ParamReport("4", ValueSource.NOTIFY, _T0 + 5)
    monkeypatch.setattr(listed.states, "_report", lambda _device, _param: notify)
    listed.states.refresh()
    assert listed.read == (LockState.LOCKED, LockStateSource.NOTIFY)
    assert listed.push(258, 25)
    notify = ParamReport("4", ValueSource.NOTIFY, _T0 + 6)
    listed.states.refresh()
    assert listed.read == (LockState.UNLOCKED, LockStateSource.PUSH)


def test_the_locks_own_report_ends_the_mark_of_a_value_kept_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    listed = _Listed()
    listed.copy(3, -600)
    assert listed.push(258, -1)
    listed.copy(4, -5)
    listed.report(3)
    assert listed.push(262, 20)
    notify = ParamReport("3", ValueSource.NOTIFY, _T0 + 5)
    monkeypatch.setattr(listed.states, "_report", lambda _device, _param: notify)
    listed.states.refresh()
    assert listed.read == (LockState.LOCKED, LockStateSource.PUSH)


def test_a_push_taken_ends_the_mark_of_a_value_kept_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second unlock push follows the copy kept out, dated after the station's locked value:
    that value is a repeat, and the open lock does not read locked from it."""
    listed = _Listed()
    listed.copy(3, -600)
    assert listed.push(258)
    listed.copy(4, -5)
    assert listed.push(258, 20)
    notify = ParamReport("4", ValueSource.NOTIFY, _T0 + 6)
    monkeypatch.setattr(listed.states, "_report", lambda _device, _param: notify)
    listed.states.refresh()
    assert listed.read == (LockState.UNLOCKED, LockStateSource.PUSH)


async def test_two_mqtt_locks_commanded_at_once_each_wait_for_their_own_words(
    rig: Rig, wifi_lock: FakeMqttLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One lock refuses by its status report while the other has not answered yet: the
    refusal is the first one's alone, and the other's later answer still counts."""
    other = FakeMqttLock(
        broker=rig.broker, serial=LOCK2_SN, product_code="T85L0", owner_user_id=OWNER
    )
    other.attach()
    other.status_code = 9
    wifi_lock.answer_code, wifi_lock.report = 49, False  # its answer is its only word
    devices = [lock(), lock(LOCK2_SN, "T85L0")]
    rig.eufy.listed_devices = MappingProxyType({d.device_sn: d for d in devices})
    account = EufyMqttAccount(rig.eufy.cloud, port=rig.broker.port, server_ca_pem=rig.pki.ca_pem)
    await account.async_start(devices)
    await account.async_wait_connected(5)
    await rig.broker.wait_for(
        lambda: (
            {t for _, t, _ in rig.broker.subscriptions}
            >= {response_topic("T85D0", LOCK_SN), response_topic("T85L0", LOCK2_SN)}
        )
    )
    rig.eufy.use_mqtt(account)
    answer_now = FakeMqttLock._answer
    held: list[tuple[Any, ...]] = []

    async def hold(self: FakeMqttLock, *command: Any) -> None:
        if self is wifi_lock:
            held.append(command)
        else:
            await answer_now(self, *command)

    monkeypatch.setattr(FakeMqttLock, "_answer", hold)
    try:
        locking = asyncio.create_task(rig.eufy.async_lock(LOCK_SN, timeout=3))
        await until(lambda: bool(held))
        with pytest.raises(CommandRejectedError) as raised:
            await rig.eufy.async_lock(LOCK2_SN, timeout=2)
        assert raised.value.code == 9
        assert not locking.done()
        await answer_now(wifi_lock, *held[0])
        assert await locking is LockState.LOCKED
    finally:
        await account.async_stop()
    assert other.refused == []


async def test_the_first_refusing_status_report_is_the_commands_error() -> None:
    """A second one before the command's task resumes changes nothing and raises nothing."""
    state: asyncio.Future[LockState] = asyncio.get_running_loop().create_future()
    waiting = control.StateWait(LOCK_SN, state=state)
    waiting.on_status(9, accepted=True)
    waiting.on_status(8, accepted=True)
    with pytest.raises(CommandRejectedError) as raised:
        await state
    assert raised.value.code == 9
