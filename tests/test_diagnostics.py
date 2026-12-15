"""The account report: every list, merged per device, cipher state without keys; the
client's login-free pending-invitations read."""

from __future__ import annotations

import json
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from eufy_home_security import EufySecurity, redact_serial
from eufy_home_security.cloud import const
from eufy_home_security.cloud.api import _SessionExpiredError
from eufy_home_security.cloud.models import CAMERA_INFO_PARAM, CipherRecord, CloudDevice
from eufy_home_security.diagnostics import (
    HOUSE,
    INVITES,
    SECURITY_DEVICES,
    SECURITY_STATIONS,
    AccountReport,
    _owner_id,
    async_account_report,
    house_source,
)
from eufy_home_security.exceptions import (
    CloudApiError,
    NoCachedSessionError,
    RateLimitedError,
    SessionReplacedError,
)
from eufy_home_security.p2p import crypto
from eufy_home_security.storage import MemoryStore
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeStation,
    build_eufy_security,
    camera_device,
    security_device,
    security_station,
    station_device,
    warm_store,
)

# A HomeBase 2 and its camera that only the security realm lists, owned by another
# account; synthetic serials.
_HB2_SN = "T8010P2000054321"
_HB2_CAMERA_SN = "T8114P2000054321"
_OTHER_OWNER = "fedcba9876543210fedcba9876543210fedcba98"
_ECC = "ab" * 32


def _cloud() -> FakeCloud:
    pem = FakeStation(SYNTHETIC.station_sn).rsa_private_key_pem
    return FakeCloud(
        devices=[station_device(), camera_device()],
        owner_ids={SYNTHETIC.station_sn: SYNTHETIC.account_id, _HB2_SN: _OTHER_OWNER},
        houses=[{"house_id": "house-1", "admin_user_id": _OTHER_OWNER, "member_type": 1}],
        house_devices={"house-1": [security_device(_HB2_CAMERA_SN, station_sn=_HB2_SN)]},
        house_invites=[
            {"id": 4, "house_id": "house-2", "house_name": "Cottage", "action_user_nick": "Kim"}
        ],
        security_stations=[
            security_station(_HB2_SN, did="EUPRAMA-654321-ABCDE", params={CAMERA_INFO_PARAM: "5"})
        ],
        security_devices=[
            security_device(_HB2_CAMERA_SN, station_sn=_HB2_SN),
            {**camera_device(), "main_hw_version": "H2", "device_model": "T8160"},
        ],
        cipher_records={
            40: {"ecc_private_key": _ECC, "private_key": pem.lower()},
            98: {"ecc_private_key": _ECC, "private_key": pem},
            13: {"private_key": pem.lower()},
        },
        cipher_ids_held=set(),
    )


def _client(cloud: FakeCloud, store: MemoryStore | None = None) -> EufySecurity:
    store = store or warm_store(email=SYNTHETIC.email, cloud=cloud)
    return build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)


_RSA_FIELDS = ("rsa", "rsa_case", "rsa_bits", "rsa_reason")


def _rsa_check(cloud: FakeCloud, cipher_id: int) -> dict[str, Any]:
    """The report's RSA fields for ``cipher_id``: :meth:`CipherRecord.check_rsa` of its keys."""
    record = CipherRecord.from_api({"cipher_id": cipher_id, **cloud.cipher_records[cipher_id]})
    assert record is not None
    check = record.check_rsa()
    return dict(zip(_RSA_FIELDS, (check.state, check.case, check.bits, check.reason), strict=True))


def _by_serial(report: dict[str, Any], serial: str) -> dict[str, Any]:
    devices: list[dict[str, Any]] = report["devices"]
    (device,) = (d for d in devices if d["device_sn"] == redact_serial(serial))
    return device


async def test_every_list_is_asked_and_merged_per_device() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    report = (await eufy.async_account_report()).as_dict()

    assert report["regions"] == ["eu", "us"]
    assert report["regions_without_session"] == []
    assert report["stopped"] is None
    eu = {(r["source"], r["entries"]) for r in report["listings"] if r["region"] == "eu"}
    assert eu == {
        (HOUSE, 2),
        ("houses", 1),
        (INVITES, 1),
        (SECURITY_STATIONS, 1),
        (SECURITY_DEVICES, 2),
    }
    assert report["invites"] == [
        {
            "region": "eu",
            "kind": "house",
            "device_sn": None,
            "product_code": None,
            "created_at": None,
            "needs_code": False,
        }
    ]
    assert report["houses"] == [
        {
            "region": "eu",
            "index": 1,
            "is_default": False,
            "member_type": 1,
            "account_is_owner": False,
            "devices": 1,
            "error": None,
        }
    ]

    camera = _by_serial(report, SYNTHETIC.camera_sn)
    assert camera["listed_by"] == [HOUSE, SECURITY_DEVICES]
    assert camera["main_hw_version"] == "H2"  # only the security list carries it
    assert camera["connect_type"] == "HB3"
    assert camera["model_support"] is not None

    hb2 = _by_serial(report, _HB2_SN)
    assert hb2["listed_by"] == [SECURITY_STATIONS]
    assert hb2["is_station"]
    assert hb2["camera_info"] == 5
    assert hb2["param_ids"] == [CAMERA_INFO_PARAM]
    assert (hb2["main_sw_version"], hb2["main_hw_version"]) == ("2.1.6.9h", "P1")
    assert hb2["owner"] == "owner 1"
    assert hb2["cloud_model"] is None
    assert camera["cloud_model"] == "T8160"
    assert not hb2["account_is_owner"]
    hb2_camera = _by_serial(report, _HB2_CAMERA_SN)
    assert hb2_camera["listed_by"] == [house_source(1), SECURITY_DEVICES]
    assert hb2_camera["connect_type"] == "HB2"
    assert hb2_camera["station_sn"] == "T8010***4321"


async def test_one_cipher_sweep_per_owner_reports_key_state_only() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    await eufy.cache.async_load()
    eufy.cache.set_station_cipher_id(SYNTHETIC.station_sn, 40)
    cloud.calls.clear()
    cloud.cipher_ids_requested.clear()

    report = (await eufy.async_account_report()).as_dict()

    sweeps = [c for c in cloud.calls if c.startswith("cipher:")]
    assert sweeps == ["cipher:T8030***2345", "cipher:T8010***4321"]
    assert cloud.cipher_ids_requested == list(const.CIPHER_ID_SWEEP) * 2
    own, other = report["ciphers"]
    assert (own["owner"], own["station_sn"], own["region"]) == ("own", "T8030***2345", "eu")
    assert other["owner"] == "owner 1"
    table = {c["cipher_id"]: c for c in own["ciphers"]}
    assert set(table) == {13, 40, 98}
    assert table[40] == {
        "cipher_id": 40,
        "ecc": "usable",
        **_rsa_check(cloud, 40),
        "named_by": ["T8030***2345"],
        "opens_rejected_reply_of": [],
    }
    for cipher_id, row in table.items():
        assert {k: row[k] for k in _RSA_FIELDS} == _rsa_check(cloud, cipher_id)
    assert table[13]["ecc"] == "absent"
    assert _by_serial(report, SYNTHETIC.station_sn)["named_cipher_id"] == 40


def _wrapped_to_77() -> tuple[FakeCloud, str, crypto.ConnInit]:
    """The cloud with record 77 among others, 77's key, and a CONN_INIT reply that names
    cipher 42 and wraps its session key to 77's key."""
    key77 = ec.generate_private_key(ec.SECP256R1())
    hex77 = f"{key77.private_numbers().private_value:064x}"
    cloud = _cloud()
    cloud.cipher_records[42] = {"ecc_private_key": "cd" * 32}
    cloud.cipher_records[77] = {"ecc_private_key": hex77}
    cloud.cipher_records[55] = {"ecc_private_key": "not hex"}  # skipped, not fatal
    blob = crypto.ecies_encrypt(SYNTHETIC.session_key, key77.public_key())
    return cloud, hex77, crypto.ConnInit(crypto.CONN_INIT_ECC_VERSION, 42, blob + bytes(11))


def _opens_by_table(report: AccountReport) -> list[dict[int, tuple[str, ...]]]:
    return [{c.cipher_id: c.opens_rejected_reply_of for c in t.ciphers} for t in report.ciphers]


async def test_the_sweep_names_the_record_whose_key_opens_a_rejected_reply() -> None:
    """A station's rejected CONN_INIT reply, named 42 and wrapped to record 77's key: the
    owner's sweep names 77 for that station by id, with no request beyond the sweep."""
    cloud, hex77, reply = _wrapped_to_77()
    eufy = _client(cloud)
    await eufy.cache.async_load()
    eufy.cache.set_station_account_id(SYNTHETIC.station_sn, SYNTHETIC.account_id)
    cloud.calls.clear()
    cloud.cipher_ids_requested.clear()

    report = await async_account_report(
        eufy.cloud, eufy.cache, rejected_replies={SYNTHETIC.station_sn: reply}
    )

    assert cloud.cipher_ids_requested == list(const.CIPHER_ID_SWEEP) * 2
    own, other = _opens_by_table(report)
    assert own == {13: (), 40: (), 42: (), 55: (), 77: ("T8030***2345",), 98: ()}
    assert set(other.values()) == {()}  # another owner's table: not that station's
    dumped = json.dumps(report.as_dict()) + repr(report)
    for form in (hex77, hex77[:16], hex77[-16:], reply.body.hex()[:32], SYNTHETIC.station_sn):
        assert form not in dumped


async def test_a_station_without_a_cached_owner_is_checked_against_every_table() -> None:
    cloud, _hex77, reply = _wrapped_to_77()
    eufy = _client(cloud)
    await eufy.cache.async_load()
    eufy.cache.station(SYNTHETIC.station_sn).pop("account_id", None)
    assert eufy.cache.station_account_id(SYNTHETIC.station_sn) is None

    report = await async_account_report(
        eufy.cloud, eufy.cache, rejected_replies={SYNTHETIC.station_sn: reply}
    )

    tables = _opens_by_table(report)
    assert len(tables) == 2
    for table in tables:
        assert table[77] == ("T8030***2345",)


async def test_a_malformed_rejected_reply_does_not_end_the_check() -> None:
    cloud, _hex77, reply = _wrapped_to_77()
    eufy = _client(cloud)
    await eufy.cache.async_load()
    eufy.cache.set_station_account_id(SYNTHETIC.station_sn, SYNTHETIC.account_id)
    eufy.cache.set_station_account_id(_HB2_SN, SYNTHETIC.account_id)
    short = crypto.ConnInit(crypto.CONN_INIT_ECC_VERSION, 42, bytes(crypto.CONN_INIT_ECIES_LEN - 1))

    report = await async_account_report(
        eufy.cloud,
        eufy.cache,
        rejected_replies={_HB2_SN: short, SYNTHETIC.station_sn: reply},
    )

    own, _other = _opens_by_table(report)
    assert own[77] == ("T8030***2345",)
    assert set(own.values()) == {(), ("T8030***2345",)}


async def test_the_report_is_json_safe_and_secret_free() -> None:
    cloud = _cloud()
    cloud.device_invites = [
        {"id": 3, "device_sn": SYNTHETIC.camera_sn, "product_code": "T8160",
         "action_user_nick": "Robin", "action_user_email": "robin@example.invalid"},
    ]  # fmt: skip
    eufy = _client(cloud)
    await eufy.cache.async_load()
    token = eufy.cache.cloud_session("eu")["auth_token"]
    dumped = json.dumps((await eufy.async_account_report()).as_dict())
    pem = cloud.cipher_records[98]["private_key"]
    for secret in (
        SYNTHETIC.email,
        token,
        "Robin",
        "robin@",
        SYNTHETIC.station_sn,
        SYNTHETIC.camera_sn,
        _HB2_SN,
        _HB2_CAMERA_SN,
        SYNTHETIC.account_id,
        _OTHER_OWNER,
        SYNTHETIC.did,
        SYNTHETIC.station_ip,
        "house-1",
        "house-2",
        "Cottage",
        "Kim",
        "Home Base",
        _ECC,
        pem.splitlines()[1],
        pem.lower().splitlines()[1],
    ):
        assert secret not in dumped


async def test_pending_invites_are_read_without_a_login() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    cloud.calls.clear()
    (invite,) = await eufy.async_pending_invites()
    assert (invite.kind, invite.region, invite.house_name, invite.inviter) == (
        "house",
        "eu",
        "Cottage",
        "Kim",
    )
    assert "login" not in cloud.calls
    assert {c.split("@")[0] for c in cloud.calls} == {"house_invites", "device_invites"}

    cold = FakeCloud()
    assert await _client(cold, MemoryStore()).async_pending_invites() == []
    assert cold.calls == []


async def test_the_login_country_and_its_home_region_login_are_reported() -> None:
    cloud = _cloud()
    cloud.client_country = "DE"
    cloud.country_regions = {"DE": "eu"}
    eufy = _client(cloud)  # warmed with the country known: one login, "DE", on eu
    report = (await eufy.async_account_report(ciphers=False)).as_dict()
    assert (report["login_country"], report["country_source"], report["home_region"]) == (
        "DE",
        const.COUNTRY_SOURCE_IP,
        "eu",
    )
    assert report["client_country"] == "DE"
    assert report["logins"] == [
        {"region": "eu", "ab": "DE", "last_login_code": "DE", "error": None},
    ]
    assert (report["regions"], report["regions_without_session"]) == (["eu"], [])


async def test_without_a_session_nothing_is_sent() -> None:
    cloud = _cloud()
    eufy = _client(cloud, MemoryStore())
    report = await eufy.async_account_report()
    assert report.regions == ()
    assert report.regions_without_session == const.REGIONS
    assert report.devices == ()
    assert cloud.calls == []


async def test_a_throttle_stops_every_later_request() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    cloud.call_errors = [RateLimitedError("throttled", retry_after=60.0, code=26145)]
    cloud.calls.clear()
    report = await eufy.async_account_report()
    assert report.stopped is not None
    assert report.stopped.startswith(RateLimitedError.__name__)
    assert cloud.calls == ["client_country"]
    assert report.client_country is None
    assert report.listings
    assert all(r.error is not None and r.error.startswith("not asked") for r in report.listings)
    assert report.ciphers == ()


async def test_ciphers_off_sends_no_sweep() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    cloud.calls.clear()
    report = await eufy.async_account_report(ciphers=False)
    assert report.ciphers == ()
    assert not any(c.startswith("cipher:") for c in cloud.calls)


async def test_served_is_known_only_after_a_discovery() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    before = await eufy.async_account_report(ciphers=False)
    assert {d.served for d in before.devices} == {None}
    await eufy.async_discover()
    after = {d.device_sn: d.served for d in (await eufy.async_account_report()).devices}
    await eufy.async_close()
    assert after["T8030***2345"] is True
    assert after["T8160***7890"] is True
    assert after["T8010***4321"] is False


def _expired() -> _SessionExpiredError:
    return _SessionExpiredError("cloud session expired (code 26006)", code=26006)


async def test_an_expired_region_session_leaves_the_other_regions_asked() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    cloud.calls.clear()
    # Every eu request: client country, last login code, the device, house, invitation
    # (the first of two) and both security lists.
    cloud.call_errors = [_expired() for _ in range(7)]
    report = await eufy.async_account_report()
    assert report.stopped is None
    eu = [r for r in report.listings if r.region == "eu"]
    assert eu
    assert all(r.error and r.error.startswith(NoCachedSessionError.__name__) for r in eu)
    assert all(r.error is None for r in report.listings if r.region == "us")
    assert "login" not in cloud.calls
    assert "security_devices@us" in cloud.calls


async def test_a_failed_list_is_recorded_and_the_next_lists_are_asked() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    cloud.calls.clear()
    message = f"no list for {SYNTHETIC.station_sn} of {SYNTHETIC.email} ({SYNTHETIC.account_id})"
    cloud.call_errors = [
        CloudApiError(12345, "x"),
        CloudApiError(12345, "x"),
        CloudApiError(12345, message),
    ]
    report = await eufy.async_account_report(ciphers=False)
    assert report.stopped is None
    (devices,) = (r for r in report.listings if (r.region, r.source) == ("eu", HOUSE))
    assert devices.error is not None
    assert devices.error.startswith(CloudApiError.__name__)
    for private in (SYNTHETIC.station_sn, SYNTHETIC.email, SYNTHETIC.account_id):
        assert private not in devices.error
    assert redact_serial(SYNTHETIC.station_sn) in devices.error
    (houses,) = (r for r in report.listings if (r.region, r.source) == ("eu", "houses"))
    assert (houses.entries, houses.error) == (1, None)


async def test_a_session_another_client_took_over_stops_the_report() -> None:
    cloud = _cloud()
    eufy = _client(cloud)
    cloud.calls.clear()
    cloud.call_errors = [SessionReplacedError("cloud session ended (code 26084)", code=26084)]
    report = await eufy.async_account_report()
    assert report.stopped is not None
    assert report.stopped.startswith(SessionReplacedError.__name__)
    assert cloud.calls == ["client_country"]
    assert all(r.error is not None and r.error.startswith("not asked") for r in report.listings)


_OWN = "own-user"
_ADMIN = "owner-user"
_SHARED = {"admin_user_id": _ADMIN, "member_type": 1, "member_user_id": _OWN}
_OWN_KEY = {**_SHARED, "member_type": 2}
_SHARED_2 = {**_SHARED, "admin_user_id": "second-owner"}


def _entry(member: dict[str, Any] | None) -> CloudDevice:
    data: dict[str, Any] = {"device_sn": SYNTHETIC.station_sn, "device_type": 18}
    if member is not None:
        data["member"] = member
    return CloudDevice.from_api(data)


@pytest.mark.parametrize(
    ("members", "expected"),
    [
        ([], None),
        ([None], _OWN),
        ([_SHARED], _ADMIN),
        ([None, _SHARED], _ADMIN),
        ([_SHARED, None], _ADMIN),
        ([_SHARED, {}], _ADMIN),
        ([_OWN_KEY, None], _OWN),
        ([_SHARED, _SHARED_2], _ADMIN),
    ],
    ids=[
        "none",
        "own",
        "shared",
        "own-then-shared",
        "shared-then-own",
        "shared-then-empty",
        "own-key",
        "two-owners",
    ],
)
def test_the_report_sweeps_the_table_of_the_first_entry_naming_another_owner(
    members: list[dict[str, Any] | None], expected: str | None
) -> None:
    assert _owner_id([_entry(m) for m in members], _OWN) == expected
