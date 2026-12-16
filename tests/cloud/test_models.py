"""CloudDevice.from_api and the cache allowlist."""

from __future__ import annotations

import json

import pytest

from eufy_home_security.cloud.models import (
    CACHED_DEVICE_FIELDS,
    CACHED_MEMBER_FIELDS,
    CipherRecord,
    CloudDevice,
    CloudFace,
    CloudHouse,
    CloudParam,
    FirmwareUpdate,
    LoginCaptcha,
    RsaKeyCheck,
    UserIdSource,
    device_cache_entry,
    parse_faces,
    security_device_entry,
)
from eufy_home_security.devices import types
from eufy_home_security.devices._model_names_data import MODEL_NAMES
from eufy_home_security.exceptions import CloudApiError, EmptyResponseError, ProtocolError
from eufy_home_security.testing import SYNTHETIC, FakeStation, security_device, security_station


def test_from_api_lifts_the_owner_id_out_of_member() -> None:
    device = CloudDevice.from_api(
        {
            "device_sn": "T8030P2000012345",
            "device_type": 18,
            "device_name": "HomeBase",
            "device_channel": 0,
            "p2p_did": "EUPRAMA-123456-ABCDE",
            "local_ip": "192.0.2.10",
            "member": {"admin_user_id": "owner-id", "member_user_id": "mine", "member_type": 1},
            "main_sw_version": "1.2.3",
        }
    )
    assert device.owner_user_id == "owner-id"
    assert device.member_type == 1
    assert device.is_station
    assert device.has_member_relation
    assert device.channel == 0  # a real slot, not falsy-tested away


def test_from_api_marks_a_sub_device_and_tolerates_missing_fields() -> None:
    device = CloudDevice.from_api(
        {"device_sn": "T8160CAM", "device_type": 3, "parent_sn": "T8030HB"}
    )
    assert not device.is_station
    assert device.station_sn == "T8030HB"
    assert device.owner_user_id is None
    assert not device.has_member_relation
    assert device.name == ""


def test_from_api_keeps_raw_readonly() -> None:
    device = CloudDevice.from_api({"device_sn": "x", "device_type": 1, "extra": {"k": "v"}})
    assert device.raw["extra"] == {"k": "v"}


def test_a_device_without_p2p_identity_is_not_a_station() -> None:
    """A robot vacuum on the same account is its own parent but has no p2p_did."""
    vacuum = CloudDevice.from_api({"device_sn": "ebcfe0000000000e8n7", "device_type": 0})
    assert not vacuum.is_station
    standalone = CloudDevice.from_api(
        {"device_sn": "T8400P2000000001", "device_type": 30, "p2p_did": "EUPRAMA-123456-ABCDE"}
    )
    assert standalone.is_station


def test_model_of_a_catalogued_camera() -> None:
    camera = CloudDevice.from_api(
        {"device_sn": "t8160P2000067890", "device_type": 19, "parent_sn": "T8030P2000012345"}
    )
    assert camera.model is not None
    assert camera.model.model == "T8160"
    assert camera.model_id == "T8160"
    assert camera.model_name == "eufyCam 3"


@pytest.mark.parametrize(
    ("serial", "new_pn", "name"),
    [
        ("T814XZ5ZZZZZZZZZ", None, "eufyCam C36"),
        ("T8124ZZZZZZZZZZZ", None, "SoloCam S40"),
    ],
)
def test_model_name_is_the_apps_name_for_the_unit(
    serial: str, new_pn: str | None, name: str
) -> None:
    entry = {"device_sn": serial, "device_type": 0}
    if new_pn is not None:
        entry["device_new_pn"] = new_pn
    assert CloudDevice.from_api(entry).model_name == name


def test_model_name_takes_the_cloud_product_codes_row(monkeypatch: pytest.MonkeyPatch) -> None:
    names = dict(MODEL_NAMES)
    names["T8124R"] = ("Product R", (), "T8124R")
    monkeypatch.setattr(types, "MODEL_NAMES", names)
    entry = {"device_sn": "T8124ZZZZZZZZZZZ", "device_type": 0, "device_new_pn": "T8124R"}
    assert CloudDevice.from_api(entry).model_name == "Product R"
    del entry["device_new_pn"]
    assert CloudDevice.from_api(entry).model_name == "SoloCam S40"


@pytest.mark.parametrize(
    ("serial", "new_pn", "code"),
    [
        ("T8160P2000067890", "t8160c", "T8160C"),  # the cloud's code, canonical
        ("T8160P2000067890", None, "T8160"),  # else the serial's model
        ("T8410P5000000001", " ", "T8410C"),  # a code that is none: the serial's rule
        ("T9998P2000000001", None, None),  # neither names one
    ],
)
def test_product_code_is_the_cloud_code_else_the_serials(
    serial: str, new_pn: str | None, code: str | None
) -> None:
    entry: dict[str, object] = {"device_sn": serial, "device_type": 0, "device_new_pn": new_pn}
    assert CloudDevice.from_api(entry).product_code == code


def test_model_of_an_uncatalogued_device_keeps_the_prefix() -> None:
    device = CloudDevice.from_api({"device_sn": "T9998P2000000001", "device_type": 30})
    assert device.model is None
    assert device.model_id == "T9998"
    assert device.model_name is None


def test_model_id_is_none_without_a_full_prefix() -> None:
    device = CloudDevice.from_api({"device_sn": "T80", "device_type": 0})
    assert (device.model, device.model_id, device.model_name) == (None, None, None)


def test_repr_redacts_identifiers() -> None:
    device = CloudDevice.from_api(
        {
            "device_sn": "T8030P2000012345",
            "device_type": 18,
            "p2p_did": "EUPRAMA-123456-ABCDE",
            "local_ip": "192.0.2.10",
            "member": {"admin_user_id": "0123456789abcdef0123456789abcdef01234567"},
        }
    )
    text = repr(device)
    for secret in ("T8030P2000012345", "EUPRAMA-123456-ABCDE", "192.0.2.10", "0123456789abcdef01"):
        assert secret not in text
    assert "T8030***2345" in text


_ME = "me-user"
_ADMIN = "owner-user"
S = UserIdSource


@pytest.mark.parametrize(
    ("member", "own", "expected"),
    [
        (None, _ME, (_ME, S.NO_MEMBER)),
        ({}, _ME, (_ME, S.NO_MEMBER)),
        ({"member_type": 1, "member_user_id": _ME}, _ME, (_ME, S.NO_ADMIN)),
        ({"admin_user_id": "", "member_type": 1, "member_user_id": _ME}, _ME, (_ME, S.NO_ADMIN)),
        (
            {"admin_user_id": _ADMIN, "member_type": 1, "member_user_id": _ME},
            _ME,
            (_ADMIN, S.ADMIN),
        ),
        ({"admin_user_id": _ADMIN, "member_user_id": _ME}, _ME, (_ADMIN, S.ADMIN)),  # no type
        ({"admin_user_id": " ", "member_type": 1, "member_user_id": _ME}, _ME, (" ", S.ADMIN)),
        ({"admin_user_id": _ADMIN, "member_type": 2, "member_user_id": _ME}, _ME, (_ME, S.OWN_KEY)),
        (
            {"admin_user_id": _ADMIN, "member_type": "2", "member_user_id": _ME},
            _ME,
            (_ME, S.OWN_KEY),
        ),
        ({"admin_user_id": _ADMIN, "member_type": 1}, _ME, (_ME, S.OTHER_ACCOUNT)),
        (
            {"admin_user_id": _ADMIN, "member_type": 1, "member_user_id": "x"},
            _ME,
            (_ME, S.OTHER_ACCOUNT),
        ),
        (
            {"admin_user_id": _ADMIN, "member_type": 1, "member_user_id": f" {_ME}"},
            _ME,
            (_ME, S.OTHER_ACCOUNT),
        ),
        (
            {"admin_user_id": _ADMIN, "member_type": 1},
            None,
            (None, S.OTHER_ACCOUNT),
        ),  # before a login
        (
            {"admin_user_id": _ADMIN, "member_type": 1, "member_user_id": ""},
            "",
            ("", S.OTHER_ACCOUNT),
        ),
    ],
    ids=[
        "no-member",
        "empty-member",
        "admin-missing",
        "admin-empty",
        "admin",
        "no-type",
        "admin-whitespace",
        "member-type-2",
        "member-type-2-quoted",
        "member-user-missing",
        "member-user-other",
        "member-user-unstripped",
        "no-own-id",
        "empty-own-id",
    ],
)
def test_the_user_id_follows_the_apps_member_rule(
    member: dict[str, object] | None,
    own: str | None,
    expected: tuple[str | None, UserIdSource],
) -> None:
    data: dict[str, object] = {"device_sn": SYNTHETIC.station_sn, "device_type": 18}
    if member is not None:
        data["member"] = member
    device = CloudDevice.from_api(data)
    assert device.user_id_choice(own) == expected
    assert device.station_user_id(own) == expected[0]


def test_account_is_owner_without_a_member_relation_or_as_member_type_2() -> None:
    base = {"device_sn": "T8030P2000012345", "device_type": 18, "p2p_did": "EUPRAMA-123456-ABCDE"}
    assert CloudDevice.from_api(base).account_is_owner
    owner = {"admin_user_id": "me", "member_type": 2}
    assert CloudDevice.from_api({**base, "member": owner}).account_is_owner
    for member_type in (0, 1):
        shared = {"admin_user_id": "owner-id", "member_type": member_type}
        assert not CloudDevice.from_api({**base, "member": shared}).account_is_owner


def test_redacted_dict_is_json_safe_and_carries_no_identifier() -> None:
    owner = "0123456789abcdef0123456789abcdef01234567"
    station = CloudDevice.from_api(
        {
            "device_sn": "T8030P2000012345",
            "device_type": 18,
            "device_name": "HomeBase",
            "p2p_did": "EUPRAMA-123456-ABCDE",
            "local_ip": "192.0.2.10",
            "member": {"admin_user_id": owner, "member_type": 1},
            "main_sw_version": "3.8.7.4",
            "cloud_region": "us",
        }
    )
    camera = CloudDevice.from_api(
        {
            "device_sn": "T8160P2000067890",
            "device_type": 7,
            "device_name": "Front",
            "parent_sn": "T8030P2000012345",
            "device_channel": 0,
        }
    )
    dumped = json.dumps([station.as_redacted_dict(), camera.as_redacted_dict()], sort_keys=True)
    for secret in (
        "T8030P2000012345",
        "T8160P2000067890",
        "EUPRAMA-123456-ABCDE",
        "192.0.2.10",
        owner,
        "123456",
        "2.10",
    ):
        assert secret not in dumped
    assert station.as_redacted_dict() == {
        "device_sn": "T8030***2345",
        "station_sn": None,
        "device_type": 18,
        "name": "HomeBase",
        "channel": None,
        "is_station": True,
        "member_type": 1,
        "account_is_owner": False,
        "main_sw_version": "3.8.7.4",
        "sec_sw_version": None,
        "region": "us",
        "source": "house",
        "has_p2p_did": True,
        "has_local_ip": True,
        "has_owner_user_id": True,
        "model_id": "T8030",
        "model_name": "HomeBase 3",
    }
    assert camera.as_redacted_dict()["station_sn"] == "T8030***2345"
    assert camera.as_redacted_dict()["channel"] == 0


def test_only_an_own_parent_station_is_standalone() -> None:
    # True for own-parent devices with a DID
    assert (
        CloudDevice(
            device_sn="T8170X",
            station_sn="T8170X",
            p2p_did="TST-123",
            device_type=48,
            channel=0,
            name="standalone",
        ).is_standalone
        is True
    )

    # False for hub (parent_sn None)
    assert (
        CloudDevice(
            device_sn="T8030X",
            station_sn=None,
            p2p_did="TST-456",
            device_type=0,
            channel=None,
            name="hub",
        ).is_standalone
        is False
    )

    # False for paired camera
    assert (
        CloudDevice(
            device_sn="T8111X",
            station_sn="T8030X",
            p2p_did="TST-789",
            device_type=1,
            channel=0,
            name="paired",
        ).is_standalone
        is False
    )

    # False for an own-parent device without a DID
    assert (
        CloudDevice(
            device_sn="T8999X",
            station_sn="T8999X",
            p2p_did=None,
            device_type=48,
            channel=0,
            name="no did",
        ).is_standalone
        is False
    )


def test_cloud_params_parses_params() -> None:
    device = CloudDevice.from_api(
        {
            "device_sn": "T8030P2000012345",
            "device_type": 18,
            "params": [
                {"param_type": 100, "param_value": 1, "update_time": 1600000000},
                {"param_type": "101", "param_value": "value", "update_time": 1600000001},
                {"param_type": 102, "param_value": True, "update_time": 1600000002},
                {"param_type": 103, "param_value": None, "update_time": 1600000003},
                {"param_type": 104, "param_value": {}, "update_time": 1600000004},
                {"param_type": 105, "param_value": "no-time"},
                {"param_type": 106, "param_value": "bool-time", "update_time": False},
                {"param_value": "no-type", "update_time": 1600000005},
                "not-a-mapping",
            ],
        }
    )
    assert device.cloud_params == (
        CloudParam(param_id=100, value="1", updated_at=1600000000.0),
        CloudParam(param_id=101, value="value", updated_at=1600000001.0),
        CloudParam(param_id=105, value="no-time", updated_at=None),
        CloudParam(param_id=106, value="bool-time", updated_at=None),
    )


def test_cloud_params_no_params_key() -> None:
    device = CloudDevice.from_api({"device_sn": "T8030P2000012345", "device_type": 18})
    assert device.cloud_params == ()


# A get_devs_list entry: everything CloudDevice reads, plus the kind of thing it never
# does (the member's contact details, radio MACs, MQTT/WebRTC details, cover images).
_FULL_ENTRY = {
    "cloud_region": "eu",
    "cloud_source": "security",
    "device_sn": "T8170P2000012345",
    "device_type": 48,
    "device_name": "SoloCam",
    "parent_sn": "T8170P2000012345",
    "device_channel": 0,
    "p2p_did": "EUPRAMA-123456-ABCDE",
    "local_ip": "192.0.2.10",
    "main_sw_version": "1.2.3",
    "sec_sw_version": "4.5.6",
    "app_conn": "EBGCEBGCEBGC",
    "device_new_pn": "T8170",
    "time_zone": "UTC0|1.1",
    "bind_time": 1700000000,
    "category": "eufy_care",
    "member": {
        "admin_user_id": "owner-id",
        "member_type": 2,
        "member_user_id": "member-id",
        "short_user_id": "0a1b",
        "email": "owner@example.com",
        "nick_name": "Owner",
        "mobile": "+000000",
        "avatar": "https://cdn.example/avatar.png",
    },
    "params": [
        {"param_type": 1101, "param_value": "87", "update_time": 1600000000, "status": 1},
    ],
    "wifi_mac": "00:00:5E:00:53:01",
    "bt_mac": "00:00:5E:00:53:02",
    "p2p_conn": "EBGCEBGC",
    "p2p_license": "ABCDEF",
    "signaling_servers": ["https://192.0.2.1", "sig.example.com"],
    "webrtc_sdk_version": "1.2.3",
    "mqtt_info": {"host": "mqtt.example"},
    "cover_path": "https://cdn.example/cover.jpg",
}


def test_device_cache_entry_keeps_exactly_what_the_model_reads() -> None:
    slim = device_cache_entry(_FULL_ENTRY, keep_params=True)
    assert set(slim) == {*CACHED_DEVICE_FIELDS, "member", "params"}
    assert (slim["p2p_license"], slim["webrtc_sdk_version"]) == ("ABCDEF", "1.2.3")
    assert slim["signaling_servers"] == ["https://192.0.2.1", "sig.example.com"]
    assert set(slim["member"]) == set(CACHED_MEMBER_FIELDS)
    assert slim["params"] == [{"param_type": 1101, "param_value": "87", "update_time": 1600000000}]
    text = json.dumps(slim)
    for gone in ("owner@example.com", "Owner", "+000000", "avatar", "00:00:5E", "mqtt", "cover"):
        assert gone not in text
    # Nothing the model reads is lost: fields and derived properties agree.
    full, cached = CloudDevice.from_api(_FULL_ENTRY), CloudDevice.from_api(slim)
    assert full == cached
    for prop in (
        "is_station",
        "is_standalone",
        "has_member_relation",
        "account_is_owner",
        "cloud_params",
        "time_zone",
        "rendezvous_servers",
        "model_id",
        "model_name",
        "bind_time",
        "category",
    ):
        assert getattr(full, prop) == getattr(cached, prop), prop
    assert (cached.bind_time, cached.category) == (1700000000, "eufy_care")
    assert cached.raw["app_conn"] == _FULL_ENTRY["app_conn"]
    assert cached.raw["device_new_pn"] == _FULL_ENTRY["device_new_pn"]
    assert cached.region == "eu"


@pytest.mark.parametrize(
    ("entry", "bind_time", "category"),
    [
        ({}, 0, "eufy_security"),
        ({"bind_time": "1700000001", "category": ""}, 1700000001, ""),
        ({"bind_time": None, "category": None}, 0, "eufy_security"),
        ({"bind_time": "soon", "category": "eufy_pet"}, 0, "eufy_pet"),
    ],
)
def test_bind_time_and_category_default_as_the_app_reads_them(
    entry: dict[str, object], bind_time: int, category: str
) -> None:
    device = CloudDevice.from_api({"device_sn": "T85D0P2000054321", "device_type": 202, **entry})
    assert (device.bind_time, device.category) == (bind_time, category)


def test_device_cache_entry_drops_the_params_snapshot_unless_asked() -> None:
    slim = device_cache_entry(_FULL_ENTRY, keep_params=False)
    assert "params" not in slim
    assert CloudDevice.from_api(slim).cloud_params == ()
    # An empty or missing member is not stored either; malformed ones are skipped.
    assert "member" not in device_cache_entry(
        {"device_sn": "T8030X", "member": {}}, keep_params=False
    )
    assert device_cache_entry(
        {"device_sn": "T8170X", "member": "nope", "params": ["x", {"param_type": 1}]},
        keep_params=True,
    ) == {"device_sn": "T8170X", "params": [{"param_type": 1}]}


def test_firmware_update_from_api_up_to_date_is_none() -> None:
    # The OTA "already newest" answer: an error object, not a version with a package.
    reason = {"reason": "error: code = 20004 reason =  message = "}
    assert FirmwareUpdate.from_api(SYNTHETIC.station_sn, reason) is None
    assert FirmwareUpdate.from_api(SYNTHETIC.station_sn, {"rom_version_name": "3.9.0.0"}) is None


@pytest.mark.parametrize(
    ("data", "error", "code"),
    [
        ({"reason": "error: code = 20001 reason = busy message = "}, CloudApiError, 20001),
        ({"reason": "error"}, CloudApiError, 0),
        (None, EmptyResponseError, 0),
        ([], EmptyResponseError, 0),
        ({"rom_version_name": "3.9.0.0", "full_package": {}}, EmptyResponseError, 0),
        ({"full_package": {"file_path": "https://cdn.example/fw.bin"}}, EmptyResponseError, 0),
        ({"rom_version_name": "3.9.0.0", "full_package": "x"}, EmptyResponseError, 0),
    ],
)
def test_firmware_update_from_api_raises_for_an_answer_that_is_no_verdict(
    data: object, error: type[CloudApiError], code: int
) -> None:
    # Only 20004 or a version without a package means "up to date"; anything else is an error.
    with pytest.raises(error) as caught:
        FirmwareUpdate.from_api(SYNTHETIC.station_sn, data)
    assert caught.value.code == code


def test_firmware_update_from_api_parses_the_package() -> None:
    update = FirmwareUpdate.from_api(
        "T8030P2000012345",
        {
            "rom_version_name": "3.9.0.0",
            "rom_version": 700,
            "up_forced": True,
            "full_package": {
                "file_path": "https://cdn.eufylife.com/fw/x.bin",
                "file_md5": "abc",
                "file_size": 42,
            },
        },
    )
    assert update is not None
    assert update.version_name == "3.9.0.0"
    assert update.download_url == "https://cdn.eufylife.com/fw/x.bin"
    assert update.size_bytes == 42
    assert update.forced is True


def test_a_security_station_entry_reads_like_a_house_list_station() -> None:
    entry = security_station()
    device = CloudDevice.from_api(security_device_entry(entry, station=True))
    assert (device.device_sn, device.name, device.station_sn, device.source) == (
        SYNTHETIC.station_sn,
        "Home Base",
        None,
        "security",
    )
    assert device.is_station
    assert not device.is_standalone
    assert device.raw["main_hw_version"] == "P1"
    # The cache keeps the source, so a security-listed device stays tagged.
    cached = CloudDevice.from_api(device_cache_entry(device.raw, keep_params=False))
    assert cached.source == "security"


def test_a_security_device_entry_names_its_station_as_parent() -> None:
    device = CloudDevice.from_api(security_device_entry(security_device(), station=False))
    assert (device.device_sn, device.station_sn, device.channel) == (
        SYNTHETIC.camera_sn,
        SYNTHETIC.station_sn,
        0,
    )
    standalone = security_device_entry(
        {"device_sn": "T8170P2000012345", "station_sn": "T8170P2000012345", "p2p_did": "X"},
        station=False,
    )
    assert CloudDevice.from_api(standalone).is_standalone


def test_a_security_station_entry_keeps_its_own_device_sn_and_parent() -> None:
    entry = security_device_entry(
        {"device_sn": "T8170P2000012345", "station_sn": "T8030P2000012345",
         "parent_sn": "T8170P2000012345", "device_name": "Cam", "station_name": "Base"},
        station=True,
    )  # fmt: skip
    assert (entry["device_sn"], entry["parent_sn"], entry["device_name"]) == (
        "T8170P2000012345",
        "T8170P2000012345",
        "Cam",
    )


def test_a_house_list_entry_is_the_house_source() -> None:
    assert CloudDevice.from_api({"device_sn": SYNTHETIC.station_sn}).source == "house"


def test_cloud_house_from_api() -> None:
    house = CloudHouse.from_api(
        {"house_id": "h1", "house_name": "Home", "admin_user_id": "owner", "member_type": "2",
         "is_default": True}
    )  # fmt: skip
    assert (house.house_id, house.name, house.owner_user_id, house.member_type) == (
        "h1",
        "Home",
        "owner",
        2,
    )
    assert house.is_default
    assert not CloudHouse.from_api({"house_id": "h2", "is_default": 0}).is_default


def test_cipher_record_states_without_the_key() -> None:
    pem = FakeStation(SYNTHETIC.station_sn).rsa_private_key_pem
    intact = CipherRecord.from_api(
        {"cipher_id": 98, "ecc_private_key": "ab" * 32, "private_key": pem}
    )
    lowered = CipherRecord.from_api({"cipher_id": "40", "private_key": pem.lower()})
    assert intact is not None
    assert lowered is not None
    assert intact.ecc_state == "usable"
    assert intact.check_rsa() == RsaKeyCheck(state="usable", case="mixed", bits=1024)
    assert lowered.cipher_id == 40
    assert lowered.ecc_state == "absent"
    check = lowered.check_rsa()
    assert (check.state, check.case, check.bits) == ("unusable", "lower", None)
    assert check.reason == "rsa_unparsable"
    assert pem not in repr(intact)
    assert "ab" * 32 not in repr(intact)


def test_cipher_record_rejects_malformed_entries() -> None:
    assert CipherRecord.from_api({"ecc_private_key": "ab" * 32}) is None
    assert CipherRecord.from_api("40") is None
    short = CipherRecord.from_api({"cipher_id": 1, "ecc_private_key": "abcd", "private_key": " "})
    assert short is not None
    assert short.ecc_state == "unusable"
    assert short.check_rsa().state == "absent"
    assert CipherRecord(cipher_id=2, ecc_private_key="zz" * 32).ecc_state == "unusable"


@pytest.mark.parametrize(
    ("item", "face"),
    [
        (
            {"ai_face_id": "17", "face_url": " https://h.example/f.jpg ", "is_stranger": 0},
            CloudFace(face_id=17, face_url="https://h.example/f.jpg", stranger=False),
        ),
        ({"ai_face_id": 17}, CloudFace(face_id=17)),
        ({"ai_face_id": 0, "face_url": "https://h.example/f.jpg"}, None),
        ({"face_url": "https://h.example/f.jpg"}, None),
        ("not a record", None),
    ],
)
def test_a_face_record_needs_a_positive_face_id(item: object, face: CloudFace | None) -> None:
    assert CloudFace.from_api(item) == face


def test_a_face_record_never_shows_its_url() -> None:
    face = CloudFace(face_id=17, face_url="https://h.example/f.jpg?sig=secret")
    assert "sig=secret" not in repr(face)
    assert "has_url=True" in repr(face)


def test_a_login_captcha_never_shows_its_id_or_picture() -> None:
    captcha = LoginCaptcha(captcha_id="cap-123", captcha_image="data:,aGVsbG8=", region="eu")
    assert "cap-123" not in repr(captcha)
    assert "aGVsbG8" not in repr(captcha)
    assert "region='eu'" in repr(captcha)


def test_face_records_are_a_list_or_nothing() -> None:
    assert parse_faces(None, "p") == []
    assert parse_faces([{"ai_face_id": 3}, {}], "p") == [CloudFace(face_id=3)]
    with pytest.raises(ProtocolError):
        parse_faces({"ai_face_id": 3}, "p")


def test_member_short_and_own_user_ids_are_read_and_cached() -> None:
    device = CloudDevice.from_api(_FULL_ENTRY)
    assert (device.short_user_id, device.member_user_id) == ("0a1b", "member-id")
    cached = CloudDevice.from_api(device_cache_entry(_FULL_ENTRY, keep_params=False))
    assert (cached.short_user_id, cached.member_user_id) == ("0a1b", "member-id")
    bare = CloudDevice.from_api({"device_sn": "T8502P2000000001", "device_type": 52})
    assert (bare.short_user_id, bare.member_user_id) == (None, None)
    assert "0a1b" not in repr(device)
    assert "member-id" not in repr(device)
