"""A doorbell's MiniBase Chimes: which chimes a doorbell lists, their state, and the list a
change of one chime writes, as the eufy app's chime screen builds it."""

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices import _chime_data, chimes
from eufy_home_security.devices.chimes import (
    CHIME_TONES,
    VOLUME_MIN,
    MiniBaseChime,
    association_blocked,
    association_limit,
    chime_devices,
    chime_product,
    chimes_from,
    default_volume,
    handler_entry,
    merged_chimes,
    screen_entries,
    stored_chimes,
)
from eufy_home_security.devices.model_settings import CHIME_SETTING, bundled_codes, settings_of
from eufy_home_security.devices.support import Support

DOORBELL = "T8213P0000000000"
OTHER_DOORBELL = "T8215P0000000000"
MINI = "T8023P0000000011"  # a MiniBase Chime
MINI_2 = "T8023P0000000012"
MINI_9 = "T8023P000000009"  # numeric order puts it before MINI
WIFI = "T8026P0000000013"  # a Wi-Fi Doorbell Chime 2: written to its repeater first
SMALL = "T8028P0000000014"


def _device(
    serial: str, name: str = "Hall", *, mac: str | None = "02000000a001", **raw: Any
) -> CloudDevice:
    fields = {"device_sn": serial, **({} if mac is None else {"wifi_mac": mac}), **raw}
    return CloudDevice(device_sn=serial, device_type=0, name=name, raw=fields)


def _entry(serial: str, **members: Any) -> dict[str, Any]:
    entry = {
        "chime_mac": "02000000a001",
        "chime_sn": serial,
        "enable": 1,
        "volume": 13,
        "voice_type": 3,
        "is_play": 1,
        "trigger_type": 1,
    }
    return {**entry, **members}


# ── generated rules ──────────────────────────────────────────────────────────


def test_the_tones_are_the_app_s_ringtone_list() -> None:
    assert dict(CHIME_TONES) == {
        0: "Default", 1: "Silent", 2: "Beacon", 3: "Chord", 4: "Christmas",
        5: "Circuit", 6: "Clock", 7: "Ding", 8: "Hillside", 9: "Presto",
    }  # fmt: skip


def test_each_chime_product_has_its_volume_range_and_route() -> None:
    """A chime is matched by its serial's product prefix, as the app matches it."""
    assert VOLUME_MIN == 1
    mini = chime_product(MINI)
    assert mini is not None
    assert (mini.code, mini.volume_max, mini.repeater) == ("T8023", 26, False)
    wifi = chime_product(WIFI)
    assert wifi is not None
    assert (wifi.code, wifi.volume_max, wifi.repeater) == ("T8026", 100, True)
    assert chime_product(DOORBELL) is None


@pytest.mark.parametrize(("maximum", "default"), [(26, 13), (100, 50), (25, 13), (1, 1)])
def test_the_default_volume_is_half_the_range_rounded_up(maximum: int, default: int) -> None:
    assert default_volume(maximum) == default


def test_the_doorbells_are_the_models_that_declare_the_chime_list() -> None:
    """Every bundled model whose file has the chime setting has a generated doorbell rule,
    and every rule names such a model."""
    with_setting = {code for code in bundled_codes() if CHIME_SETTING in settings_of(code)}
    assert with_setting == set(_chime_data.DOORBELLS)
    assert association_limit("T8217") == 7
    assert association_limit("T8213") is None
    assert association_limit("T8160") is None


# ── which chimes a doorbell lists ────────────────────────────────────────────


def test_a_doorbell_lists_the_chimes_the_account_owns_by_serial() -> None:
    shared = _device(MINI_2, member={"member_type": 1}, admin_user_id="other")
    shared = dataclasses.replace(shared, member_type=1)
    devices = [
        _device(MINI_9),
        _device(DOORBELL, "Door"),
        shared,
        _device(MINI),
        _device(WIFI),
    ]
    assert [d.device_sn for d in chime_devices(DOORBELL, devices)] == [MINI_9, MINI, WIFI]


def test_a_t8215_leaves_out_the_chimes_its_screen_hides() -> None:
    devices = [_device(MINI), _device(SMALL), _device(WIFI)]
    assert [d.device_sn for d in chime_devices(OTHER_DOORBELL, devices)] == [MINI, WIFI]
    assert [d.device_sn for d in chime_devices(DOORBELL, devices)] == [MINI, WIFI, SMALL]


# ── the stored list and the screen's entries ─────────────────────────────────


def test_the_stored_list_keeps_object_entries_only() -> None:
    assert stored_chimes({"chimes": [_entry(MINI), None, 3, "x"]}) == [_entry(MINI)]
    assert stored_chimes({"chimes": "x"}) == []
    assert stored_chimes({}) == []
    assert stored_chimes(None) == []


def test_a_chime_without_a_stored_entry_starts_from_the_app_s_defaults() -> None:
    entries = screen_entries([], [_device(MINI, mac="02000000a0ff"), _device(WIFI, mac=None)])
    assert entries == [
        {
            "chime_mac": "02000000a0ff", "chime_sn": MINI, "enable": 0, "volume": 13,
            "voice_type": 0, "is_play": 0, "trigger_type": 1,
        },
        {
            "chime_mac": "", "chime_sn": WIFI, "enable": 0, "volume": 50,
            "voice_type": 0, "is_play": 0, "trigger_type": 1,
        },
    ]  # fmt: skip
    assert list(entries[0]) == list(handler_entry(entries[0]))


@pytest.mark.parametrize(
    ("stored", "shown"),
    [(40, 26), (0, 1), ("20", 20), (None, 13), ("x", 13)],
)
def test_a_stored_volume_is_kept_within_the_chime_s_range(stored: object, shown: int) -> None:
    (entry,) = screen_entries([_entry(MINI, volume=stored)], [_device(MINI)])
    assert entry["volume"] == shown


def test_a_stored_entry_without_a_mac_takes_the_chime_s() -> None:
    (entry,) = screen_entries([_entry(MINI, chime_mac="")], [_device(MINI, mac="02000000a0ee")])
    assert entry["chime_mac"] == "02000000a0ee"


# ── the handler's form of an entry ───────────────────────────────────────────


@pytest.mark.parametrize(
    ("entry", "sent"),
    [
        (_entry(MINI), _entry(MINI)),
        (
            {"chime_sn": MINI, "enable": True, "volume": "20", "voice_type": "3", "is_play": "1"},
            {"chime_sn": MINI, "enable": 1, "volume": 20, "voice_type": 3, "is_play": 1, "trigger_type": 1},
        ),
        (
            {"chime_mac": None, "chime_sn": MINI, "enable": "true", "volume": 7.0, "voice_type": " 9 ",
             "is_play": 2, "trigger_type": 0, "extra": 5},
            {"chime_mac": None, "chime_sn": MINI, "enable": 1, "volume": 7, "voice_type": 9, "is_play": 0,
             "trigger_type": 1},
        ),
        (
            {"chime_sn": MINI, "enable": "yes", "volume": 7.5, "voice_type": True, "is_play": False},
            {"chime_sn": MINI, "enable": 0, "volume": 13, "voice_type": None, "is_play": 0, "trigger_type": 1},
        ),
        (
            {"enable": 1.0, "volume": "", "voice_type": [4], "is_play": None},
            {"enable": 1, "volume": 13, "voice_type": 4, "is_play": 0, "trigger_type": 1},
        ),
        (
            {"volume": "-3", "voice_type": [1, 2], "is_play": "0"},
            {"enable": 0, "volume": -3, "voice_type": None, "is_play": 0, "trigger_type": 1},
        ),
        (
            {"volume": {"a": 1}, "voice_type": "0x5", "enable": 0},
            {"enable": 0, "volume": 13, "voice_type": None, "is_play": 0, "trigger_type": 1},
        ),
    ],
)  # fmt: skip
def test_an_entry_is_sent_as_the_doorbell_s_handler_builds_it(
    entry: dict[str, Any], sent: dict[str, Any]
) -> None:
    """Switches as 0/1, numbers as integers (volume 13 when unreadable), trigger 1, the
    handler's member order, other members dropped; a missing serial or MAC stays missing."""
    out = handler_entry(entry)
    assert out == sent
    assert list(out) == list(sent)


# ── a change of one chime ────────────────────────────────────────────────────


def test_a_change_updates_its_chime_and_quiets_the_others() -> None:
    """The changed chime takes the change; every other chime's ``is_play`` is 0; a stored
    chime the doorbell does not list is kept, before the listed ones."""
    gone = _entry("T8023P0000000099", voice_type=5, is_play=1)
    stored = [_entry(MINI_2, voice_type="4"), gone, _entry(MINI, is_play=0)]
    entries = screen_entries(stored, [_device(MINI), _device(MINI_2)])
    merged = merged_chimes(stored, entries, MINI, {"voice_type": 7, "is_play": 1})
    assert merged == [
        {**gone, "is_play": 0},
        _entry(MINI, voice_type=7, is_play=1),
        _entry(MINI_2, voice_type=4, is_play=0),
    ]


def test_a_change_normalises_every_entry() -> None:
    stored = [_entry("T8023P0000000099", enable=True, volume="9", extra=1)]
    merged = merged_chimes(stored, [], MINI, {"voice_type": 1})
    assert merged == [_entry("T8023P0000000099", volume=9, is_play=0)]


# ── the association limit ────────────────────────────────────────────────────


def _enabled(count: int) -> list[dict[str, Any]]:
    return [_entry(f"T8023P00000001{i:02d}") for i in range(count)]


@pytest.mark.parametrize(
    ("entries", "limit", "blocked"),
    [
        (_enabled(2), 2, True),
        (_enabled(1), 2, False),
        (_enabled(3), 2, True),
        (_enabled(2), None, False),
        (_enabled(2), 0, False),
        ([*_enabled(2), _entry(MINI, enable="1")], 2, True),
        ([*_enabled(1), _entry(MINI, enable=1)], 1, False),
        ([_entry(MINI_2, enable=True), _entry(MINI_9, enable=True)], 2, False),
    ],
)
def test_enabling_past_the_doorbell_s_limit_is_blocked(
    entries: list[dict[str, Any]], limit: int | None, blocked: bool
) -> None:
    """Enabled entries (``enable`` the number 1, not ``True``) are counted; a chime already enabled is never
    blocked; no limit or a limit of 0 blocks nothing."""
    assert association_blocked(entries, MINI, limit) is blocked


# ── descriptors ──────────────────────────────────────────────────────────────


def test_each_listed_chime_has_one_descriptor() -> None:
    stored = {"chimes": [_entry(MINI, voice_type=9, volume=30, enable=0)]}
    devices = [_device(MINI, "Hall"), _device(WIFI, "Attic"), _device(DOORBELL, "Door")]
    hall, attic = chimes_from(DOORBELL, devices, stored)
    assert hall == MiniBaseChime(
        doorbell_sn=DOORBELL, chime_sn=MINI, product_code="T8023", name="Hall",
        enabled=False, tone=9, volume=26, volume_min=1, volume_max=26, stored=True,
        writable=True,
    )  # fmt: skip
    assert (attic.stored, attic.enabled, attic.tone, attic.volume) == (False, False, 0, 50)
    assert (attic.volume_max, attic.writable) == (100, False)
    assert hall.tones is CHIME_TONES
    assert hall.tone_label == "Presto"
    assert hall.evidence.support is Support.DECLARED


def test_a_chime_s_state_is_unknown_before_the_doorbell_reports_its_list() -> None:
    (chime,) = chimes_from(DOORBELL, [_device(MINI)], None)
    assert (chime.enabled, chime.tone, chime.volume, chime.stored) == (None, None, None, False)
    assert chime.tone_label is None


@pytest.mark.parametrize("voice_type", [10, -1, "x", None])
def test_a_tone_outside_the_choices_reads_as_unknown(voice_type: object) -> None:
    (chime,) = chimes_from(
        DOORBELL, [_device(MINI)], {"chimes": [_entry(MINI, voice_type=voice_type)]}
    )
    assert chime.tone is None


def test_a_descriptor_names_no_serial_or_mac_in_its_repr() -> None:
    (chime,) = chimes_from(DOORBELL, [_device(MINI, mac="02000000a0dd")], None)
    text = repr(chime)
    assert MINI not in text
    assert DOORBELL not in text
    assert "02000000a0dd" not in text
    assert not hasattr(chime, "chime_mac")


def test_the_module_states_no_per_model_rule() -> None:
    """The chime products, tones and limits come from the generated table only."""
    source = chimes.__file__
    with open(source, encoding="utf-8") as handle:
        text = handle.read()
    for code in ("T8023", "T8024", "T8026", "T8028", "T8215", "T8217", "Presto"):
        assert code not in text
