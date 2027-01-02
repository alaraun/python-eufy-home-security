"""``eufy-security lock-settings SN``: what the device list names for a lock."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Any

import pytest

from eufy_home_security.cli import commands
from eufy_home_security.cli.commands import Context
from eufy_home_security.cli.config import UsageError, parse_args
from eufy_home_security.client import EufySecurity
from eufy_home_security.exceptions import CommunicationError, UnsupportedError
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store

LOCK_SN, CAMERA_SN = "T8520P2000000001", "T8170P2000000001"
VALUES = {6500: "1", 6600: "90", 6601: "172d", 6505: "1", 6503: "0"}

type Run = Callable[..., Coroutine[Any, Any, int]]


@pytest.fixture
def cloud() -> FakeCloud:
    listed = [
        {"param_type": k, "param_value": v, "update_time": 1_700_000_000} for k, v in VALUES.items()
    ]
    return FakeCloud(
        devices=[
            {"device_sn": sn, "device_type": 0, "device_name": "Door", "parent_sn": sn}
            | {"device_new_pn": sn[:5], "params": listed}
            for sn in (LOCK_SN, CAMERA_SN)
        ]
    )


@pytest.fixture
def run(cloud: FakeCloud, monkeypatch: pytest.MonkeyPatch) -> Run:
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)

    async def open_account(ctx: Context, *, station_sn: str | None = None) -> EufySecurity:
        return build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)

    monkeypatch.setattr(commands, "open_account", open_account)

    async def run(*argv: str) -> int:
        args = parse_args(["lock-settings", *argv])
        async with Context(args, env={}) as ctx:
            return await commands.COMMANDS[args.command](ctx)

    return run


async def test_the_settings_of_a_fresh_list_are_shown(
    run: Run, cloud: FakeCloud, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await run(f" {LOCK_SN.lower()}") == 0
    rows = dict(line.split(maxsplit=1) for line in capsys.readouterr().out.splitlines())
    assert rows.pop("last").startswith("upload       ")
    assert {name: value for name, value in rows.items() if value != "-"} == {
        "auto_lock": "on",
        "auto_lock_seconds": "90 s",
        "auto_lock_schedule_start": "23:45",
        "wrong_try_protection": "off",
        "volume": "low",
    }
    assert len(rows) == 13
    assert "devices" in cloud.calls


async def test_a_list_the_cloud_did_not_answer_is_said_to_be_cached(
    run: Run, cloud: FakeCloud, capsys: pytest.CaptureFixture[str]
) -> None:
    await run(LOCK_SN)
    assert "cached" not in capsys.readouterr().out
    cloud.call_errors = [CommunicationError("no route")] * 5
    assert await run(LOCK_SN) == 0
    out = capsys.readouterr().out
    assert "90 s" in out
    assert "From the cached device list" in out


async def test_a_device_without_lock_settings_is_refused(run: Run) -> None:
    with pytest.raises(UsageError, match="names no lock settings"):
        await run(CAMERA_SN)
    with pytest.raises(UnsupportedError, match="not in the device list"):
        await run("T8520P2000000009")
