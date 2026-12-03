"""A 1350 recipe answered by a 1351 notify (``StationSession.async_run_recipe``), against the
fake station's quick-response doorbell; and the ECB 1706 play the station result decides."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator

import pytest

from eufy_home_security.devices.quick_response import PLAY_COMMAND, list_recipe
from eufy_home_security.devices.recipes import Recipe, RecipeCommand, ResultFrom
from eufy_home_security.exceptions import (
    AccountRejectedError,
    CommandRejectedError,
    CommandUnsupportedError,
    DeviceTimeoutError,
)
from eufy_home_security.p2p.session import CommandOutcome, P2PCredentials, StationSession
from eufy_home_security.testing import SYNTHETIC, FakeQuickResponses, FakeStation
from eufy_home_security.testing.station import request_params

VOICES = [{"voice_id": 1, "voice_name": "Hello", "voice_path": "/v/1.aac"}]


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.quick_responses[1] = FakeQuickResponses(channel=1, voice_list=VOICES)
    await station.start()
    yield station
    station.stop()


@pytest.fixture
async def session(fake: FakeStation) -> AsyncIterator[StationSession]:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    link = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=fake.discovery_port
    )
    yield link
    await link.async_close()
    assert not fake.quick_response_refused


async def test_the_notify_answers_the_query_with_its_payload(
    fake: FakeStation, session: StationSession
) -> None:
    reply = await session.async_run_recipe(list_recipe(), channel=1)
    assert (reply.outcome, reply.payload) == (CommandOutcome.APPLIED, {"voice_list": VOICES})
    sent = fake.received[-1]
    assert (sent["cmd"], sent["mChannel"], request_params(sent)) == (6237, 1, {})
    assert fake.received_header_channels[-1] == 1
    assert fake.quick_responses[1].queries == 1


async def test_a_notify_of_another_command_does_not_answer_it(
    fake: FakeStation, session: StationSession
) -> None:
    fake.quick_responses[1].prelude = [{"cmd": 6034, "payload": {"points": []}}]
    reply = await session.async_run_recipe(list_recipe(), channel=1)
    assert reply.payload == {"voice_list": VOICES}


async def test_another_devices_answer_does_not_answer_it(
    fake: FakeStation, session: StationSession, caplog: pytest.LogCaptureFixture
) -> None:
    """A list notify naming another channel (another doorbell's late answer) is skipped."""
    other = {"cmd": 6237, "mChannel": 2, "payload": {"voice_list": [{"voice_id": 99}]}}
    fake.quick_responses[1].prelude = [other]
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session"):
        reply = await session.async_run_recipe(list_recipe(), channel=1)
    assert reply.payload == {"voice_list": VOICES}
    assert "skipped a notify for channel 2 (asked 1)" in caplog.text


@pytest.mark.parametrize("named", [None, "2", False], ids=["absent", "text", "flag"])
async def test_an_answer_naming_no_integer_channel_answers_it(
    fake: FakeStation, session: StationSession, named: object
) -> None:
    """Only an integer ``mChannel`` can name another device's answer."""
    fake.quick_responses[1].answer_channel = named  # type: ignore[assignment]
    reply = await session.async_run_recipe(list_recipe(), channel=1)
    assert reply.payload == {"voice_list": VOICES}


@pytest.mark.parametrize("named", ["own", 255, None])
async def test_a_device_without_a_channel_takes_its_answer_by_either_name(
    fake: FakeStation, session: StationSession, named: int | str | None
) -> None:
    """A station named by command channel -1 (255 in the header) takes an answer naming
    -1, 255 or no channel."""
    fake.quick_responses[-1] = FakeQuickResponses(channel=-1, voice_list=VOICES)
    fake.quick_responses[-1].answer_channel = named  # type: ignore[assignment]
    session.command_channel = -1
    reply = await session.async_run_recipe(list_recipe(), channel=255)
    assert reply.payload == {"voice_list": VOICES}
    assert (fake.received[-1]["mChannel"], fake.received_header_channels[-1]) == (-1, 255)


async def test_a_receipt_of_another_frame_type_does_not_settle_it(
    fake: FakeStation, session: StationSession
) -> None:
    """Only the 1350 command's own receipt counts; a refusing receipt of another frame
    type (a 1700) during the wait is not the query's."""
    fake.quick_responses[1].prelude_receipts = [(1700, -5)]
    reply = await session.async_run_recipe(list_recipe(), channel=1)
    assert reply.payload == {"voice_list": VOICES}


@pytest.mark.parametrize("payload", [[1, 2], "x", None])
async def test_a_payload_that_is_no_object_answers_with_no_data(
    fake: FakeStation, session: StationSession, payload: object
) -> None:
    """The first answer (sent ahead of the fake's own) carries a ``payload`` that is no
    object: the reply holds no data, never the raw value."""
    fake.quick_responses[1].prelude = [{"cmd": 6237, "mChannel": 1, "payload": payload}]
    reply = await session.async_run_recipe(list_recipe(), channel=1)
    assert (reply.outcome, reply.payload) == (CommandOutcome.APPLIED, {})


async def test_the_wait_holds_the_command_lock(fake: FakeStation, session: StationSession) -> None:
    """A second query waits until the first one's answer (or timeout): receipts carry no
    request id, so only one query is in flight."""
    fake.quick_responses[2] = FakeQuickResponses(channel=2, voice_list=[])
    fake.quick_responses[1].answer_list = False
    first = asyncio.create_task(session.async_run_recipe(list_recipe(), channel=1, timeout=0.8))
    async with asyncio.timeout(5):
        while fake.quick_responses[1].queries == 0:
            await asyncio.sleep(0.01)
    second = asyncio.create_task(session.async_run_recipe(list_recipe(), channel=2))
    await asyncio.sleep(0.4)
    assert fake.quick_responses[2].queries == 0
    with pytest.raises(DeviceTimeoutError):
        await first
    assert (await second).payload == {"voice_list": []}


@pytest.mark.parametrize(
    ("code", "error"),
    [
        (-108, CommandUnsupportedError),
        (-104, AccountRejectedError),
        (-5, CommandRejectedError),
    ],
)
async def test_a_refusing_receipt_raises_its_error(
    fake: FakeStation, session: StationSession, code: int, error: type[Exception]
) -> None:
    fake.quick_responses[1].list_receipt_code = code
    with pytest.raises(CommandRejectedError) as raised:
        await session.async_run_recipe(list_recipe(), channel=1, timeout=2.0)
    assert (type(raised.value), raised.value.code) == (error, code)


async def test_no_notify_is_a_timeout(fake: FakeStation, session: StationSession) -> None:
    """The caller's ``timeout`` bounds the wait (the default would be seconds longer)."""
    fake.quick_responses[1].answer_list = False
    await session.async_connect()
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(DeviceTimeoutError):
        await session.async_run_recipe(list_recipe(), channel=1, timeout=0.3)
    assert loop.time() - started < 2.0


async def test_the_station_itself_is_named_by_the_command_channel(
    fake: FakeStation, session: StationSession
) -> None:
    fake.quick_responses[7] = FakeQuickResponses(channel=7, voice_list=[])
    session.command_channel = 7
    reply = await session.async_run_recipe(list_recipe(), channel=255)
    assert reply.payload == {"voice_list": []}
    assert (fake.received[-1]["mChannel"], fake.received_header_channels[-1]) == (7, 7)


async def test_a_1350_recipe_answered_by_its_receipt_keeps_the_command_path(
    fake: FakeStation, session: StationSession
) -> None:
    """Only a notify-answered 1350 recipe waits for a notify; any other still returns on the
    command's own result."""
    recipe = Recipe(identifier="x", cmd=RecipeCommand.SET_PAYLOAD, sub_cmd=6203, params={})
    assert recipe.result_from is ResultFrom.CALLBACK
    fake.reply_to_settings = True
    reply = await session.async_run_recipe(recipe, channel=1)
    assert (reply.outcome, reply.payload) == (CommandOutcome.APPLIED, None)


async def test_a_play_is_taken_on_result_code_0(fake: FakeStation, session: StationSession) -> None:
    await session.async_send_ecb_scalar(PLAY_COMMAND, 5, channel=1)
    assert fake.quick_responses[1].plays == [5]
    assert fake.ecb_received[-1] == (PLAY_COMMAND, 1, 5)


@pytest.mark.parametrize(
    ("code", "error"),
    [(-103, CommandUnsupportedError), (-104, AccountRejectedError), (-110, CommandRejectedError)],
)
async def test_a_play_result_other_than_0_raises(
    fake: FakeStation, session: StationSession, code: int, error: type[Exception]
) -> None:
    fake.quick_responses[1].play_code = code
    with pytest.raises(CommandRejectedError) as raised:
        await session.async_send_ecb_scalar(PLAY_COMMAND, 5, channel=1)
    assert (type(raised.value), raised.value.code) == (error, code)
