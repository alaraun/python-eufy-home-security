"""The fake station's quick-response doorbell refuses every form the eufy app does not send."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest

from eufy_home_security.devices.quick_response import PLAY_COMMAND, list_recipe
from eufy_home_security.devices.recipes import Recipe, RecipeCommand
from eufy_home_security.exceptions import DeviceTimeoutError, EufySecurityError
from eufy_home_security.p2p.messages import device_msg
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.testing import SYNTHETIC, FakeQuickResponses, FakeStation


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.quick_responses[1] = FakeQuickResponses(channel=1)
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


async def _command(
    fake: FakeStation, session: StationSession, command: int, payload: object, *, header: int
) -> None:
    """Send a 1350 command naming channel 1 in its body under subheader channel ``header``;
    wait for the fake's refusal."""
    await session.async_connect()
    body = device_msg(SYNTHETIC.account_id, command, payload, channel=1)  # type: ignore[arg-type]
    session._send_secure(body, dev_type=header)
    async with asyncio.timeout(3):
        while not fake.quick_response_refused:
            await asyncio.sleep(0.02)


async def _refused(fake: FakeStation, send: object, match: str) -> None:
    with pytest.raises((DeviceTimeoutError, EufySecurityError)):
        await send  # type: ignore[misc]
    _assert_refused(fake, match)


def _assert_refused(fake: FakeStation, match: str) -> None:
    assert len(fake.quick_response_refused) == 1
    assert match in fake.quick_response_refused[0]
    assert fake.quick_responses[1].queries == 0
    assert fake.quick_responses[1].plays == []
    fake.quick_response_refused.clear()


async def test_a_list_query_with_data_is_refused(
    fake: FakeStation, session: StationSession
) -> None:
    await _command(fake, session, 6237, {"value": 0, "transaction": "1"}, header=1)
    _assert_refused(fake, "with data")


@pytest.mark.parametrize("payload", [{}, {"transaction": "t1"}], ids=["none", "not-digits"])
async def test_a_list_query_without_the_apps_transaction_is_refused(
    fake: FakeStation, session: StationSession, payload: dict[str, str]
) -> None:
    """The app's list query carries its time-stamp ``transaction`` in the payload."""
    await _command(fake, session, 6237, payload, header=1)
    _assert_refused(fake, "with data")


async def test_a_list_query_under_another_header_channel_is_refused(
    fake: FakeStation, session: StationSession
) -> None:
    await _command(fake, session, 6237, {}, header=0)
    _assert_refused(fake, "a list query to channel 1 under header channel 0")


async def test_a_list_query_to_a_channel_without_responses_is_refused(
    fake: FakeStation, session: StationSession
) -> None:
    fake.quick_responses[2] = fake.quick_responses.pop(1)
    await _command(fake, session, 6237, {}, header=1)
    fake.quick_responses[1] = fake.quick_responses.pop(2)
    _assert_refused(fake, "cmd 6237 to channel 1, which has no quick responses")


async def test_the_apps_list_query_is_answered(fake: FakeStation, session: StationSession) -> None:
    reply = await session.async_run_recipe(list_recipe(), channel=1)
    assert reply.payload == {"voice_list": []}
    assert not fake.quick_response_refused


async def test_a_play_as_a_1350_command_is_refused(
    fake: FakeStation, session: StationSession
) -> None:
    await _command(fake, session, PLAY_COMMAND, {"voiceId": 1}, header=1)
    _assert_refused(fake, "sent as a 1350 command")


async def test_a_play_in_the_1700_wrapper_is_refused(
    fake: FakeStation, session: StationSession
) -> None:
    recipe = Recipe(
        identifier="x", cmd=RecipeCommand.DOORBELL_PAYLOAD, sub_cmd=1004, params={"voiceID": 1}
    )
    await _refused(fake, session.async_run_recipe(recipe, channel=1, timeout=0.3), "1700 wrapper")


async def test_a_play_to_a_channel_without_responses_is_refused(
    fake: FakeStation, session: StationSession
) -> None:
    send = session.async_send_ecb_scalar(PLAY_COMMAND, 1, channel=2, timeout=0.3)
    await _refused(fake, send, "a play to channel 2")
