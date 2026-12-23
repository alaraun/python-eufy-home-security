import base64
import json
from collections.abc import Iterator

import pytest

from eufy_home_security._logging import set_secret_logging
from eufy_home_security.devices.model_settings import BatteryRead
from eufy_home_security.devices.param_info import param_info
from eufy_home_security.devices.settings import Scope
from eufy_home_security.models import PARAM_DEVICE_NAME, PARAM_WIFI_MAC, STATION_CHANNEL


@pytest.fixture
def _secrets_restored() -> Iterator[None]:
    set_secret_logging(False)
    yield
    set_secret_logging(False)


@pytest.mark.parametrize(
    (
        "param_id",
        "channel",
        "scope",
        "old",
        "new",
        "expected_change",
        "expected_desc",
        "expected_desc_val",
    ),
    [
        # a mode-table delay, with its unit
        (
            1167,
            0,
            Scope.CAMERA,
            10,
            15,
            "alarm_delay_away (Alarm (entry) delay after this device triggers, Away mode): 10 s → 15 s",
            "alarm_delay_away (Alarm (entry) delay after this device triggers, Away mode)",
            "alarm_delay_away (Alarm (entry) delay after this device triggers, Away mode) = 15 s",
        ),
        # '|' join for unknown kind
        (
            1239,
            0,
            None,
            1,
            2,
            "camera_action_away|doorbell_action_away|sensor_action_away (What this camera does when it triggers in Away mode): +camera_siren -record (1 → 2)",
            "camera_action_away|doorbell_action_away|sensor_action_away (What this camera does when it triggers in Away mode)",
            "camera_action_away|doorbell_action_away|sensor_action_away (What this camera does when it triggers in Away mode) = camera_siren",
        ),
        # single key with Scope.CAMERA
        (
            1239,
            0,
            Scope.CAMERA,
            1,
            2,
            "camera_action_away (What this camera does when it triggers in Away mode): +camera_siren -record (1 → 2)",
            "camera_action_away (What this camera does when it triggers in Away mode)",
            "camera_action_away (What this camera does when it triggers in Away mode) = camera_siren",
        ),
        # guard_mode
        (
            1224,
            255,
            None,
            0,
            1,
            "guard_mode (selected guard mode): away → home",
            "guard_mode (selected guard mode)",
            "guard_mode (selected guard mode) = home",
        ),
        (
            1224,
            255,
            None,
            0,
            63,
            "guard_mode (selected guard mode): away → disarmed",
            "guard_mode (selected guard mode)",
            "guard_mode (selected guard mode) = disarmed",
        ),
        # battery, without the device's battery reads: no unit
        (
            1101,
            0,
            None,
            50,
            60,
            "battery (battery value): 50 → 60",
            "battery (battery value)",
            "battery (battery value) = 60",
        ),
        # online with an offline code
        (
            1131,
            0,
            None,
            1,
            0,
            "online (online status): online → offline",
            "online (online status)",
            "online (online status) = offline",
        ),
        (
            1131,
            0,
            None,
            1,
            2,
            "online (online status): online → offline (code 2)",
            "online (online status)",
            "online (online status) = offline (code 2)",
        ),
        # an id outside the mode tables and device state: the app's name only
        (
            1210,
            0,
            Scope.CAMERA,
            3,
            4,
            "SET_PIRSENSITIVITY? (the app's name, meaning unknown)",
            "SET_PIRSENSITIVITY? (the app's name, meaning unknown)",
            "SET_PIRSENSITIVITY? (the app's name, meaning unknown)",
        ),
        # app-name-only id
        (
            900,
            0,
            None,
            1,
            2,
            "START_REC_BROADCASE? (the app's name, meaning unknown)",
            "START_REC_BROADCASE? (the app's name, meaning unknown)",
            "START_REC_BROADCASE? (the app's name, meaning unknown)",
        ),
        # unknown id
        (999999, 0, None, 1, 2, "unknown", "unknown", "unknown"),
    ],
)
def test_param_info_formatting(  # noqa: PLR0917
    param_id: int,
    channel: int,
    scope: Scope | None,
    old: int,
    new: int,
    expected_change: str,
    expected_desc: str,
    expected_desc_val: str,
) -> None:
    info = param_info(param_id, channel, scope)
    assert info.change(old, new) == expected_change
    assert info.describe() == expected_desc
    assert info.describe(new) == expected_desc_val


@pytest.mark.usefixtures("_secrets_restored")
def test_param_info_identifying() -> None:
    info = param_info(PARAM_DEVICE_NAME, 0)
    assert info.identifying is True
    assert info.change("OldName", "NewName") == "device_name (device name): ******* → *******"
    assert info.describe("NewName") == "device_name (device name) = *******"
    assert info.raw("NewName") == "'*******'"

    set_secret_logging(True)
    assert info.change("OldName", "NewName") == "device_name (device name): OldName → NewName"
    assert info.describe("NewName") == "device_name (device name) = NewName"
    assert info.raw("NewName") == "'NewName'"


def test_the_station_wifi_mac_is_shown_redacted() -> None:
    info = param_info(PARAM_WIFI_MAC, STATION_CHANNEL)
    assert info.raw("02005E001234") == "'***1234'"
    assert info.describe("02005E001234") == "wifi_mac (station Wi-Fi MAC address) = ***1234"


@pytest.mark.usefixtures("_secrets_restored")
def test_a_json_value_is_shown_with_its_identifying_fields_masked() -> None:
    """A value holding a JSON object (an access point's name and address) is logged with
    its identifying fields redacted, in full only with secret logging on."""
    value = json.dumps(
        {
            "mode": 2,
            "ap_mode": 1,
            "ap_info": {"ssid": "Example-Net", "ip_addr": "192.0.2.10"},
            "ap_ssid": "Example-Net-2",
            "ap_ip": "192.0.2.11",
            "apMac": "02:00:00:00:00:01",
            "router-addr": "Example Street 1",
            "APMac": "02:00:00:00:00:02",
            "wifi_bssid": "02:00:00:00:00:03",
            "wan_ipv4": "192.0.2.12",
            "macaddr": "02:00:00:00:00:04",
            "_": "kept",
        }
    )
    info = param_info(60012, 0)
    shown = info.raw(value)
    for private in ("Example-Net", "192.0.2.1", "02:00:00:00:00:0", "Example Street"):
        assert private not in shown
    assert '"mode": 2' in shown
    assert '"ap_mode": 1' in shown
    assert '"_": "kept"' in shown
    assert info.raw("7") == "'7'"
    set_secret_logging(True)
    assert "Example-Net" in info.raw(value)


@pytest.mark.usefixtures("_secrets_restored")
def test_a_base64_json_value_is_shown_with_its_location_masked() -> None:
    """A stored light object (base64 of its JSON text) is logged decoded, its location
    members redacted; in full only with secret logging on."""
    value = base64.b64encode(
        json.dumps({"enable": 1, "latitude": 59.4372, "longtitude": 24.7536}).encode()
    ).decode()
    info = param_info(1422, 0)
    shown = info.raw(value)
    assert "59.4372" not in shown
    assert "24.7536" not in shown
    assert '"enable": 1' in shown
    assert info.raw("QUJD") == "'QUJD'"  # base64, but of no JSON
    set_secret_logging(True)
    assert value in info.raw(value)


def test_an_own_stations_action_mask_names_only_the_bits_it_offers() -> None:
    """The other bits mean something else than on a paired camera: shown raw."""
    own = param_info(1225, 0, Scope.CAMERA, own_station=True)
    assert own.value("13") == "notification, record (+0x4)"
    assert own.change("9", "7").endswith(": -notification (9 → 7)")
    assert param_info(1225, 0, Scope.CAMERA).value("13") == "notification, record, station_alarm"


def test_sub_device_settings_never_match_the_station_channel() -> None:
    assert param_info(1167, 0).label == "alarm_delay_away"
    assert param_info(1167, STATION_CHANNEL).label == "ALARM_DELAY_AWAY?"


@pytest.mark.parametrize(
    ("param_id", "channel", "label"),
    [(1134, 0, "upgrading"), (1133, STATION_CHANNEL, "hub_upgrading"), (1103, 0, "camera_info")],
)
def test_a_param_the_library_reports_elsewhere_is_named_by_its_field(
    param_id: int, channel: int, label: str
) -> None:
    assert param_info(param_id, channel).label == label


def test_a_station_param_outside_the_mode_tables_has_the_apps_name() -> None:
    assert param_info(1235, STATION_CHANNEL).label == "SET_HUB_SPK_VOLUME?"


def test_a_parameter_the_device_reads_its_battery_level_from_is_a_level_in_percent() -> None:
    """Through the read's levels: a value it reads as no level is shown raw."""
    info = param_info(1101, 0, battery=(BatteryRead(6001), BatteryRead(1101, {"0": None})))
    assert info.change("50", "60") == "battery (battery level): 50 % → 60 %"
    assert info.describe("0") == "battery (battery level) = 0 (no level)"
    assert param_info(1101, 0, battery=(BatteryRead(6001),)).describe("50") == (
        "battery (battery value) = 50"
    )


def test_a_battery_level_log_line_goes_through_the_level_map_and_any_read_param() -> None:
    """A raw value the map reads as another level, and a level read from another param."""
    reads = (BatteryRead(6001), BatteryRead(1101, {"150": 100}))
    assert param_info(1101, 0, battery=reads).describe("150") == "battery (battery level) = 100 %"
    assert param_info(6001, 0, battery=reads).describe("40") == "battery (battery level) = 40 %"
