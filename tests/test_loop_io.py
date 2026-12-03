"""The model-data guard of :mod:`tests.loop_io`: cold inside, warm again after."""

from __future__ import annotations

import pytest

from eufy_home_security.devices import capabilities, model_settings
from eufy_home_security.devices.capabilities import profile_for_serial
from eufy_home_security.testing import SYNTHETIC
from tests.loop_io import model_data_on_loop


async def test_the_guard_records_a_read_on_the_loop_and_puts_the_warm_caches_back() -> None:
    """Inside the guard nothing loaded earlier hides a read, so grading a model on the loop
    opens its file; after it the caches loaded before are back, and nothing is read again."""
    warm = profile_for_serial(SYNTHETIC.camera_sn, "T8160C")
    loader = model_settings._load
    with model_data_on_loop() as reads:
        assert not capabilities._GENERATED_PROFILES
        assert model_settings._load is not loader
        profile_for_serial(SYNTHETIC.camera_sn, "T8160C")
    assert "models/T8160C.json" in reads.on_loop
    assert model_settings._load is loader
    with model_data_on_loop() as again:
        pass
    assert again.on_loop == []
    assert profile_for_serial(SYNTHETIC.camera_sn, "T8160C") is warm


def test_a_block_that_raises_still_gets_the_warm_caches_back() -> None:
    """The guard restores the caches and profiles loaded before it when its block raises."""
    warm = profile_for_serial(SYNTHETIC.camera_sn, "T8160C")
    loader = model_settings._load

    def grade_then_fail() -> None:
        with model_data_on_loop():
            profile_for_serial(SYNTHETIC.camera_sn, "T8160C")
            raise RuntimeError("block failed")

    with pytest.raises(RuntimeError, match="block failed"):
        grade_then_fail()
    assert model_settings._load is loader
    assert profile_for_serial(SYNTHETIC.camera_sn, "T8160C") is warm


def test_a_warm_cache_called_inside_the_guard_fails_it() -> None:
    """A reference the guard does not swap would hide a read: calling it fails the block."""
    held = model_settings.bundled_codes
    with pytest.raises(AssertionError, match="warm model cache"), model_data_on_loop():
        held()
