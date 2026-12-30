"""Typed views of what the eufy cloud returns."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final, Literal

from .._logging import redact, redact_serial
from ..devices.command_types import APK_COMMAND_TYPES
from ..devices.model_settings import product_code_of
from ..devices.types import DeviceModel, model_for_serial, product_name, serial_prefix
from ..exceptions import CipherUnusableError, CloudApiError, EmptyResponseError, ProtocolError
from .const import CATEGORY, OTA_NO_UPGRADE_CODE, OTA_ROM_PATH

type DeviceSource = Literal["house", "security"]
type KeyState = Literal["absent", "usable", "unusable"]
type KeyCase = Literal["mixed", "lower", "upper"]


def _str_or_none(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


_OTA_REASON_CODE: Final = re.compile(r"code = (-?\d+)")
"""The embedded code of an OTA error object: ``"error: code = 20004 reason = …"``."""


def _ota_reason_code(reason: str) -> int | None:
    """The ``code`` embedded in an OTA error object's ``reason`` text."""
    match = _OTA_REASON_CODE.search(reason)
    return int(match.group(1)) if match else None


CAMERA_INFO_PARAM: Final = next(k for k, v in APK_COMMAND_TYPES.items() if v == "CAMERA_INFO")
"""The parameter whose value the app reads as the device's ability (bit 0x80: a version-8
CONN_INIT and an ECC media key); a hint only, the CONN_INIT version byte decides the
session."""


MEMBER_TYPE_OWN_KEY: Final = 2
"""``member.member_type`` of a record under which the account names its own user id."""


class UserIdSource(StrEnum):
    """Why :meth:`CloudDevice.user_id_choice` took the id it did (log text)."""

    ADMIN = "member.admin_user_id"
    NO_MEMBER = "own user id (no member relation)"
    NO_ADMIN = "own user id (member record without admin_user_id)"
    OWN_KEY = "own user id (member_type 2)"
    OTHER_ACCOUNT = "own user id (member record not naming this account)"


def _as_sent(value: object) -> str:
    """A member record's id field as text, unstripped; ``""`` when absent."""
    return "" if value is None else str(value)


def _int_or_none(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value))
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class CloudParam:
    """One entry of a device's ``params`` snapshot in the cloud device list.

    The device (or its hub) uploads a parameter when it changes; ``updated_at`` is that
    upload's epoch seconds (``update_time``), None when the entry has none.
    """

    param_id: int
    value: str
    updated_at: float | None


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class FirmwareUpdate:
    """A firmware version the cloud OTA offers for a device (``get_rom_version``).

    Built only when an update is available: :meth:`from_api` returns None for a device
    already on the newest published firmware. ``download_url`` is the image on eufy's
    CDN (``full_package.file_path``); ``md5`` and ``size_bytes`` describe that file.
    """

    device_sn: str
    version_name: str
    """``rom_version_name`` — the offered version, e.g. ``3.8.7.4``."""
    rom_version: int | None = None
    download_url: str
    md5: str | None = None
    size_bytes: int | None = None
    forced: bool = False
    """The device or app forces this update (``force_upgrade`` / ``up_forced``)."""
    notes: str | None = None
    """``introduction`` — release notes, when the cloud sends them."""

    def __repr__(self) -> str:
        """Serial redacted (a firmware update lands in logs and HA diagnostics)."""
        return (
            f"FirmwareUpdate(device_sn={redact_serial(self.device_sn)!r}, "
            f"version_name={self.version_name!r}, size_bytes={self.size_bytes}, "
            f"forced={self.forced}, has_url={bool(self.download_url)})"
        )

    @classmethod
    def from_api(cls, device_sn: str, data: object) -> FirmwareUpdate | None:
        """Parse a ``get_rom_version`` ``data`` payload; None when up to date.

        Up to date: the error object with embedded ``code`` 20004, or a version entry
        without a ``full_package``. An available update carries a downloadable
        ``full_package.file_path`` and a ``rom_version_name``.

        Raises :class:`~.exceptions.CloudApiError` for an error object with another
        code, and :class:`~.exceptions.EmptyResponseError` for a payload that is no
        object or an offered package without its URL or version.
        """
        if not isinstance(data, Mapping):
            raise EmptyResponseError(0, "no firmware answer", endpoint=OTA_ROM_PATH)
        reason = data.get("reason")
        if isinstance(reason, str) and "full_package" not in data:
            code = _ota_reason_code(reason)
            if code == OTA_NO_UPGRADE_CODE:
                return None
            raise CloudApiError(code or 0, reason, endpoint=OTA_ROM_PATH)
        package = data.get("full_package")
        if package is None:
            return None
        url = _str_or_none(package.get("file_path")) if isinstance(package, Mapping) else None
        version = _str_or_none(data.get("rom_version_name"))
        if not isinstance(package, Mapping) or url is None or version is None:
            raise EmptyResponseError(
                0, "firmware package without its URL or version", endpoint=OTA_ROM_PATH
            )
        return cls(
            device_sn=device_sn,
            version_name=version,
            rom_version=_int_or_none(data.get("rom_version")),
            download_url=url,
            md5=_str_or_none(package.get("file_md5")),
            size_bytes=_int_or_none(package.get("file_size")),
            forced=bool(data.get("force_upgrade")) or bool(data.get("up_forced")),
            notes=_str_or_none(data.get("introduction")),
        )


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class CloudFace:
    """One face record of ``aiassis/get_faces_by_ids``: the cloud's crop of a face the
    station's AI matched, by its AI face id.

    ``face_url`` is where the picture is fetched
    (:meth:`~.api.EufyCloudApi.async_fetch_picture`); it is a link to a person's face,
    so it is never logged or shown by ``repr``. The record's face feature vector is not
    lifted.
    """

    face_id: int
    """``ai_face_id``: the id a push names in hex (``SecurityEvent.face_id``)."""
    face_url: str | None = None
    stranger: bool | None = None
    """``is_stranger``: the face matched no familiar person."""
    created_at: int | None = None
    """``create_time``, epoch seconds."""
    status: int | None = None

    def __repr__(self) -> str:
        return (
            f"CloudFace(has_url={self.face_url is not None}, stranger={self.stranger}, "
            f"created_at={self.created_at}, status={self.status})"
        )

    @classmethod
    def from_api(cls, item: object) -> CloudFace | None:
        """One ``data`` entry, or None when it is no object or names no positive
        ``ai_face_id``."""
        if not isinstance(item, Mapping):
            return None
        face_id = _int_or_none(item.get("ai_face_id"))
        if face_id is None or face_id <= 0:
            return None
        stranger = _int_or_none(item.get("is_stranger"))
        return cls(
            face_id=face_id,
            face_url=_str_or_none(item.get("face_url")),
            stranger=None if stranger is None else bool(stranger),
            created_at=_int_or_none(item.get("create_time")),
            status=_int_or_none(item.get("status")),
        )


def parse_faces(data: object, path: str) -> list[CloudFace]:
    """``get_faces_by_ids``' ``data`` as face records, in the cloud's order; an absent
    ``data`` is no record. Entries that are no face record are skipped.

    Raises :class:`~.exceptions.ProtocolError` when ``data`` is not a list.
    """
    if data is None:
        return []
    if not isinstance(data, list):
        raise ProtocolError(f"cloud response to {path} is not a list of faces")
    faces = (CloudFace.from_api(item) for item in data)
    return [face for face in faces if face is not None]


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class CloudDevice:
    """One entry of ``app/house/get_devs_list``.

    ``owner_user_id`` is ``member.admin_user_id``: the station owner's cloud id,
    which every P2P command must carry and under which the station's cipher is
    fetched. It is *not* the logged-in user's id whenever the account is a shared
    member of someone else's house.
    """

    device_sn: str
    device_type: int
    name: str
    station_sn: str | None = None
    """``parent_sn``: the station this device is paired to."""
    channel: int | None = None
    """``device_channel``: the station slot, the ``channel`` on every event."""
    p2p_did: str | None = None
    local_ip: str | None = None
    owner_user_id: str | None = None
    member_type: int | None = None
    """``member.member_type``: 0 guest, 1 admin, 2 owner. A guest gets no lock control
    (:func:`~..lock_commands.control.is_guest`)."""
    member_user_id: str | None = None
    """``member.member_user_id``: the account the member record names."""
    short_user_id: str | None = None
    """``member.short_user_id``: the member's short id on a smart lock (hex text)."""
    main_sw_version: str | None = None
    sec_sw_version: str | None = None
    region: str | None = None
    """The login scope whose device list holds this device: a cloud region (``eu``,
    ``us``) or an extra country's ``<region>:<country>`` (:func:`~.const.scope`); every
    cloud call about it goes to that scope's session. None for an entry the library did
    not list."""
    source: DeviceSource = "house"
    """The list that named the device: ``"house"`` (``app/house/get_devs_list``, what the
    library serves) or ``"security"`` (the security realm's lists, see
    :func:`security_device_entry`)."""
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def __repr__(self) -> str:
        """Identifiers redacted: a device repr lands in logs and HA diagnostics."""
        return (
            f"CloudDevice(device_sn={redact_serial(self.device_sn)!r}, "
            f"device_type={self.device_type}, name={redact(self.name)!r}, "
            f"station_sn={redact_serial(self.station_sn)!r}, channel={self.channel}, "
            f"p2p_did={redact(self.p2p_did)!r}, local_ip={redact(self.local_ip)!r}, "
            f"owner_user_id={redact(self.owner_user_id)!r}, member_type={self.member_type}, "
            f"region={self.region!r}, source={self.source!r})"
        )

    def as_redacted_dict(self) -> dict[str, Any]:
        """The device for diagnostics: JSON-safe, with every identifier left out.

        Serials go through :func:`redact_serial`; the P2P DID, the IP and the owner's
        user id are reported only as present or not, and the raw cloud entry is left
        out entirely.
        """
        return {
            "device_sn": redact_serial(self.device_sn),
            "station_sn": None if self.station_sn is None else redact_serial(self.station_sn),
            "device_type": self.device_type,
            "name": self.name,
            "channel": self.channel,
            "is_station": self.is_station,
            "member_type": self.member_type,
            "account_is_owner": self.account_is_owner,
            "main_sw_version": self.main_sw_version,
            "sec_sw_version": self.sec_sw_version,
            "region": self.region,
            "source": self.source,
            "has_p2p_did": self.p2p_did is not None,
            "has_local_ip": self.local_ip is not None,
            "has_owner_user_id": self.owner_user_id is not None,
            "model_id": self.model_id,
            "model_name": self.model_name,
        }

    @property
    def firmware_versions(self) -> tuple[str | None, str | None]:
        """The main and second firmware the record lists (``main_sw_version``,
        ``sec_sw_version``): what :class:`~..events.DevicesChanged` ``firmware`` compares."""
        return self.main_sw_version, self.sec_sw_version

    @property
    def model(self) -> DeviceModel | None:
        """The catalogued model of this device's serial; ``None`` when the catalog does
        not know the prefix (:data:`~..devices.types.MODELS`)."""
        return model_for_serial(self.device_sn)

    @property
    def model_id(self) -> str | None:
        """The serial's 5-character model prefix (``"T8160"``), catalogued or not; HA's
        ``DeviceInfo`` ``model_id``. ``None`` only for a serial shorter than a prefix."""
        return serial_prefix(self.device_sn)

    @property
    def product_code(self) -> str | None:
        """The device's product code (:func:`~..devices.model_settings.product_code_of`):
        the cloud's ``device_new_pn``, else the product its serial names; the code that keys
        its settings file, handler data and capability grades. ``None`` when neither names
        one."""
        return product_code_of(self.raw.get("device_new_pn"), self.device_sn)

    @property
    def model_name(self) -> str | None:
        """This unit's product name (``"eufyCam 3"``), by its product code and serial
        (:func:`~..devices.types.product_name`): the product's own name table, as the eufy
        app shows it; else, as the library's choice, the newest table naming it; else the
        name derived from the app's model constant. HA's ``DeviceInfo`` ``model``.
        ``None`` for a model none of these name."""
        return product_name(self.device_sn, self.product_code)

    @property
    def is_station(self) -> bool:
        """True for a device that is its own station (a HomeBase, a standalone camera).

        The account's device list also carries non-security products (a robot
        vacuum, say) that are their own parent but have no P2P identity; only a
        device with a ``p2p_did`` can be spoken to as a station.
        """
        own_parent = self.station_sn is None or self.station_sn == self.device_sn
        return own_parent and bool(self.p2p_did)

    @property
    def cloud_params(self) -> tuple[CloudParam, ...]:
        """The cloud's snapshot of this device's parameters; ``()`` when the entry carries
        none (the cache keeps it only for stations and devices reached on demand).

        An entry without an integer ``param_type`` or with a value that is neither a
        string nor an integer is skipped.
        """
        raw = self.raw.get("params")
        if not isinstance(raw, list):
            return ()
        params = []
        for entry in raw:
            if not isinstance(entry, Mapping):
                continue
            param_id = _int_or_none(entry.get("param_type"))
            value = entry.get("param_value")
            if isinstance(value, int) and not isinstance(value, bool):
                value = str(value)
            if param_id is None or not isinstance(value, str):
                continue
            updated = entry.get("update_time")
            updated_at = (
                float(updated)
                if isinstance(updated, (int, float)) and not isinstance(updated, bool)
                else None
            )
            params.append(CloudParam(param_id, value, updated_at))
        return tuple(params)

    @property
    def time_zone(self) -> str | None:
        """A station entry's ``time_zone``: the device time zone in the form parameter
        1215 takes (:func:`~..devices.timezones.decode_zone`); None when absent or empty.

        A HomeBase never reports 1215 over P2P: this is where its time zone is read."""
        value = self.raw.get("time_zone")
        return value.strip() or None if isinstance(value, str) else None

    @property
    def camera_info(self) -> int | None:
        """The :data:`CAMERA_INFO_PARAM` value of :attr:`cloud_params` as an integer;
        None when absent or not a number. The app offers an ECC media key from 128
        (:func:`~..p2p.media.media_key_type_for`)."""
        value = next((p.value for p in self.cloud_params if p.param_id == CAMERA_INFO_PARAM), None)
        return None if value is None else _int_or_none(value)

    @property
    def rendezvous_servers(self) -> tuple[str, ...]:
        """This station's PPPP rendezvous hosts, decoded from ``app_conn`` (see
        :func:`~..p2p.pppp.decode_init_string`); ``()`` when absent or malformed.

        A battery station is woken by sending these servers a ``P2P_REQ_DSK`` (see
        :class:`~..p2p.session.StationSession`)."""
        from ..p2p.pppp import decode_init_string  # noqa: PLC0415 - avoids a cloud→p2p import cycle

        encoded = self.raw.get("app_conn")
        if not isinstance(encoded, str) or not encoded:
            return ()
        try:
            return tuple(decode_init_string(encoded))
        except ProtocolError:
            return ()

    @property
    def bind_time(self) -> int:
        """``bind_time``: when the device was paired (epoch s); 0 when absent or no number,
        as the eufy app reads it. It tells a re-paired device from its earlier pairing."""
        return _int_or_none(self.raw.get("bind_time")) or 0

    @property
    def category(self) -> str:
        """``category``: the app family the device belongs to (``eufy_security``,
        ``eufy_care``, ``eufy_life`` …); :data:`~.const.CATEGORY` when the entry has none,
        as the eufy app reads it."""
        value = self.raw.get("category")
        return value if isinstance(value, str) else CATEGORY

    @property
    def is_standalone(self) -> bool:
        """True for a device that is its own station and also the device itself (a
        standalone camera), as opposed to a hub.

        The cloud tells them apart by ``parent_sn``: a T8170 standalone camera names its
        own serial, a HomeBase 3 leaves it empty. A standalone device labels its
        parameters with its ``device_type`` or other numbers, not only the station's 255
        (:class:`~..p2p.params.OwnBlocks`).
        """
        return self.is_station and self.station_sn == self.device_sn

    @property
    def has_member_relation(self) -> bool:
        """Whether the entry carries a ``member`` object at all."""
        member = self.raw.get("member")
        return isinstance(member, Mapping) and bool(member)

    def user_id_choice(self, own_user_id: str | None) -> tuple[str | None, UserIdSource]:
        """The user id the account names for this device, and why, by the eufy app's rule.

        The member record's ``admin_user_id`` (the owner's id) when the record names this
        account (``member_user_id`` equals ``own_user_id``), holds an ``admin_user_id`` and
        its ``member_type`` is not 2; ``own_user_id`` otherwise. The record's values are
        compared as the cloud sent them: an ``admin_user_id`` that is missing or ``""``
        holds none, any other text (whitespace only included) is one. One rule for P2P
        commands, the cipher fetch, the account report and lock commands.
        """
        member = self.raw.get("member")
        if not self.has_member_relation or not isinstance(member, Mapping):
            return own_user_id, UserIdSource.NO_MEMBER
        admin = _as_sent(member.get("admin_user_id"))
        if not admin:
            return own_user_id, UserIdSource.NO_ADMIN
        if _int_or_none(member.get("member_type")) == MEMBER_TYPE_OWN_KEY:
            return own_user_id, UserIdSource.OWN_KEY
        if not own_user_id or _as_sent(member.get("member_user_id")) != own_user_id:
            return own_user_id, UserIdSource.OTHER_ACCOUNT
        return admin, UserIdSource.ADMIN

    def station_user_id(self, own_user_id: str | None) -> str | None:
        """The user id :meth:`user_id_choice` picks."""
        return self.user_id_choice(own_user_id)[0]

    @property
    def mac_address(self) -> str | None:
        """The device list's ``wifi_mac`` (a chime's MAC, which its doorbell's chime list
        names); None when the entry has none. Private: keep it out of logs and states."""
        mac = self.raw.get("wifi_mac")
        return mac if isinstance(mac, str) else None

    @property
    def account_is_owner(self) -> bool:
        """Whether the logged-in account owns this device rather than being shared it.

        The owner's entry carries no member relation, or ``member_type`` 2; a shared
        member's entry names the owner in ``admin_user_id``.
        """
        return not self.has_member_relation or self.member_type == 2

    @classmethod
    def from_api(cls, data: Mapping[str, Any]) -> CloudDevice:
        """Build from one raw device dict; unknown or malformed fields become None."""
        member = data.get("member")
        member = member if isinstance(member, Mapping) else {}
        return cls(
            device_sn=_str_or_none(data.get("device_sn")) or "",
            device_type=_int_or_none(data.get("device_type")) or 0,
            name=_str_or_none(data.get("device_name")) or "",
            station_sn=_str_or_none(data.get("parent_sn")),
            channel=_int_or_none(data.get("device_channel")),
            p2p_did=_str_or_none(data.get("p2p_did")),
            local_ip=_str_or_none(data.get("local_ip")),
            owner_user_id=_str_or_none(member.get("admin_user_id")),
            member_type=_int_or_none(member.get("member_type")),
            member_user_id=_str_or_none(member.get("member_user_id")),
            short_user_id=_str_or_none(member.get("short_user_id")),
            main_sw_version=_str_or_none(data.get("main_sw_version")),
            sec_sw_version=_str_or_none(data.get("sec_sw_version")),
            region=_str_or_none(data.get(REGION_KEY)),
            source="security" if data.get(SOURCE_KEY) == "security" else "house",
            raw=MappingProxyType(dict(data)),
        )


#: The key the library adds to each ``get_devs_list`` entry: the login scope that listed it.
REGION_KEY: Final = "cloud_region"

#: The key :func:`security_device_entry` adds: the list that named the device.
SOURCE_KEY: Final = "cloud_source"


def security_device_entry(data: Mapping[str, Any], *, station: bool) -> dict[str, Any]:
    """A security-realm list entry in the house list's shape, tagged ``"security"``.

    ``station`` marks a ``get_hub_list`` entry, else a ``get_devs_list`` one. A station entry may
    name itself only in ``station_sn`` and has no parent unless it carries ``parent_sn``; a device
    entry names its station in ``station_sn``, which becomes ``parent_sn``. The name is
    ``device_name``, else ``station_name``. Every other field is kept as it is, so
    :meth:`CloudDevice.from_api` and :func:`device_cache_entry` read the result like a house-list
    entry. Seen on one account: a station entry has ``station_sn`` and no ``device_sn``.
    """
    entry = dict(data)
    serial = _str_or_none(data.get("device_sn"))
    if serial is None and station:
        serial = _str_or_none(data.get("station_sn"))
    entry["device_sn"] = serial or ""
    name = _str_or_none(data.get("device_name")) or _str_or_none(data.get("station_name"))
    if name is not None:
        entry["device_name"] = name
    parent = _str_or_none(data.get("parent_sn"))
    if parent is None and not station:
        parent = _str_or_none(data.get("station_sn"))
    entry.pop("parent_sn", None)
    if parent is not None:
        entry["parent_sn"] = parent
    entry[SOURCE_KEY] = "security"
    return entry


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class CloudHouse:
    """One entry of ``app/house/get_house_list`` (``house_infos``): a home of the account.

    ``owner_user_id`` is the house's ``admin_user_id``; ``member_type`` this account's
    role in it (0 guest, 1 admin, 2 owner).
    """

    house_id: str
    name: str
    owner_user_id: str | None = None
    member_type: int | None = None
    is_default: bool = False
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def __repr__(self) -> str:
        """Identifiers redacted: a house repr lands in logs."""
        return (
            f"CloudHouse(house_id={redact(self.house_id)!r}, name={redact(self.name)!r}, "
            f"owner_user_id={redact(self.owner_user_id)!r}, member_type={self.member_type}, "
            f"is_default={self.is_default})"
        )

    @classmethod
    def from_api(cls, data: Mapping[str, Any]) -> CloudHouse:
        """Build from one raw ``house_infos`` entry; malformed fields become None."""
        return cls(
            house_id=_str_or_none(data.get("house_id")) or "",
            name=_str_or_none(data.get("house_name")) or "",
            owner_user_id=_str_or_none(data.get("admin_user_id")),
            member_type=_int_or_none(data.get("member_type")),
            is_default=_int_or_none(data.get("is_default")) == 1 or data.get("is_default") is True,
            raw=MappingProxyType(dict(data)),
        )


InviteKind = Literal["house", "device"]
"""What an invitation shares: a whole home, or single devices."""


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class CloudInvite:
    """An invitation sent to the account that it has not accepted yet.

    A ``"house"`` invitation (``get_house_invite_records``) shares a home: ``house_id``
    and ``house_name`` name it. A ``"device"`` invitation (``get_invites``) shares one
    device and its sub-devices: ``device_sn`` and ``product_code`` name it. ``inviter``
    is the inviting account's nickname or e-mail address; ``created_at`` epoch seconds.
    A device invitation also names the owner's cloud user id (``owner_user_id``), its
    ``category`` and the shared sub-devices (``sub_sns``), which its accept sends back.
    ``encrypted_data`` is set when the inviter protected the invitation with a code
    (:attr:`needs_code`); a device invitation without its own takes the one of another
    pending invitation from the same owner, as the eufy app does. The account sees the
    shared devices only after it accepts (:meth:`EufyCloudApi.async_accept_invite`); an
    accepted invitation leaves both lists. ``(region, kind, invite_id)`` identifies an
    invitation across listings. Names and ids are private: log the repr, put
    :meth:`as_redacted_dict` in diagnostics.
    """

    kind: InviteKind
    region: str
    invite_id: int | None = None
    house_id: str | None = None
    house_name: str = ""
    device_sn: str | None = None
    product_code: str | None = None
    inviter: str = ""
    created_at: int | None = None
    owner_user_id: str | None = None
    category: str | None = None
    sub_sns: str = ""
    encrypted_data: str = field(default="", repr=False, compare=False)
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def needs_code(self) -> bool:
        """Whether accepting needs the code the inviter shared."""
        return bool(self.encrypted_data)

    def __repr__(self) -> str:
        """Identifiers redacted: an invitation repr lands in logs."""
        return (
            f"CloudInvite(kind={self.kind!r}, region={self.region!r}, "
            f"house_id={redact(self.house_id)!r}, device_sn={redact_serial(self.device_sn)!r}, "
            f"product_code={self.product_code!r}, created_at={self.created_at}, "
            f"needs_code={self.needs_code})"
        )

    @classmethod
    def from_house_api(cls, data: Mapping[str, Any], *, region: str) -> CloudInvite:
        """Build from one ``house_invite_records`` entry; malformed fields become None."""
        return cls(
            kind="house",
            region=region,
            invite_id=_int_or_none(data.get("id")),
            house_id=_str_or_none(data.get("house_id")),
            house_name=_str_or_none(data.get("house_name")) or "",
            inviter=_str_or_none(data.get("action_user_nick")) or "",
            encrypted_data=_str_or_none(data.get("encrypted_data")) or "",
            raw=MappingProxyType(dict(data)),
        )

    @classmethod
    def from_device_api(cls, data: Mapping[str, Any], *, region: str) -> CloudInvite:
        """Build from one ``get_invites`` ``invites`` entry; malformed fields become None."""
        inviter = _str_or_none(data.get("action_user_nick")) or _str_or_none(
            data.get("action_user_email")
        )
        return cls(
            kind="device",
            region=region,
            invite_id=_int_or_none(data.get("id")),
            device_sn=_str_or_none(data.get("device_sn")),
            product_code=_str_or_none(data.get("product_code")),
            inviter=inviter or "",
            created_at=_int_or_none(data.get("create_time")),
            owner_user_id=_str_or_none(data.get("user_id")),
            category=_str_or_none(data.get("category")),
            sub_sns=_str_or_none(data.get("sub_sns")) or "",
            encrypted_data=_str_or_none(data.get("encrypted_data")) or "",
            raw=MappingProxyType(dict(data)),
        )

    def as_redacted_dict(self) -> dict[str, Any]:
        """The invitation without names or ids (the serial redacted), for diagnostics."""
        return {
            "kind": self.kind,
            "region": self.region,
            "device_sn": redact_serial(self.device_sn) if self.device_sn else None,
            "product_code": self.product_code,
            "created_at": self.created_at,
            "needs_code": self.needs_code,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class CountryTrial:
    """What eufy lists for the login countries of
    :meth:`~eufy_home_security.EufySecurity.async_try_countries`, against what the client
    lists now."""

    countries: tuple[str, ...]
    """The codes to pass as ``country``, the login country first."""
    added: tuple[CloudDevice, ...]
    """The devices that come."""
    removed: tuple[CloudDevice, ...]
    """The devices that go: no country tried lists them."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ScopeCoverage:
    """The login scopes (a region, or an extra country's ``<region>:<country>``) one read
    covered, each in one field, in login-scope order."""

    answered: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    not_asked: tuple[str, ...] = ()
    refused: tuple[str, ...] = ()
    suspended: tuple[str, ...] = ()

    @property
    def complete(self) -> bool:
        """Whether every login scope answered except the refused and suspended ones, which
        no login or device list asks until a rescan."""
        return not self.failed and not self.not_asked


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceListScopes(ScopeCoverage):
    """The login scopes a fetched device list covers
    (:attr:`~eufy_home_security.EufySecurity.device_list_scopes`).

    ``answered``: the list has the scope's answer. ``failed``: asked without a login, and the
    cloud no longer accepts its session; also the scope of a country not asked for any more
    whose list failed. ``not_asked``: no usable session, and the fetch was not to log in there.
    ``refused``: the cloud refused its login
    (:meth:`~.api.EufyCloudApi.refused_regions`). ``suspended``: its last device list was
    empty, so it has no device in this one. A changed country that is not in use yet
    (:attr:`~.status.CloudStatus.countries_waiting`) is in ``refused`` when eufy refused it,
    else in ``not_asked`` (by its code while its cluster is not known): the list has none of
    its devices.
    """

    @property
    def left_out(self) -> tuple[str, ...]:
        """The scopes without a new answer whose devices, if any, are in the list as the
        scope listed them last."""
        return (*self.failed, *self.not_asked, *self.refused)


@dataclass(frozen=True, slots=True, kw_only=True)
class PendingInvites(ScopeCoverage):
    """One read of the invitations the account has not accepted, and the login scopes it
    covered (:meth:`~eufy_home_security.EufySecurity.async_read_pending_invites`).

    Every login scope (a region, or an extra country's ``<region>:<country>``) is in one of
    ``answered`` (its invitations are in ``invites``), ``failed`` (asked; the request
    failed), ``not_asked`` (no session held or cached: the read logs in nowhere),
    ``refused`` (the cloud refused its login, :meth:`~.api.EufyCloudApi.refused_regions`,
    and it holds no session) and ``suspended`` (its last device list was empty, it holds no
    session, and no login or device list asks it until a rescan, as
    :meth:`~.api.EufyCloudApi.regions_to_list` leaves it out; with ``scan_regions`` it is
    ``not_asked``), each in login-scope order. An extra country whose home region is not
    known yet has no login scope.
    """

    invites: tuple[CloudInvite, ...] = ()

    def covers(self, regions: Iterable[str]) -> bool:
        """Whether the read is :attr:`complete` and none of ``regions`` (an earlier read's
        :attr:`CloudInvite.region` values) is refused or suspended; a region in none of
        the lists is no longer a login scope and has nothing to read. ``TypeError`` for
        a bare ``str``."""
        if isinstance(regions, str):
            raise TypeError("covers() takes an iterable of regions, not a str")
        unread = {*self.refused, *self.suspended}
        return self.complete and unread.isdisjoint(regions)


_ECC_KEY_BYTES: Final = 32


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginCaptcha:
    """A new picture for a pending captcha challenge
    (:meth:`~.api.EufyCloudApi.async_new_captcha`), named as on
    :class:`~..exceptions.LoginChallengeError`: answer it with ``captcha_id`` and the
    characters ``captcha_image`` (a data URI) shows; ``region`` is the login scope it
    belongs to."""

    captcha_id: str = field(repr=False)
    captcha_image: str = field(repr=False)
    region: str


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginCountry:
    """The country the account logs in with, as the app does: the login's ``ab`` and the
    ``country`` header of every request.

    ``source`` is :data:`~.const.COUNTRY_SOURCE_OPTION` (passed by the caller) or
    :data:`~.const.COUNTRY_SOURCE_IP` (the host's IP country). ``home_region`` is the
    cluster ``estimate_domain`` names for the country, None while that lookup has not
    answered.
    """

    code: str
    source: str
    home_region: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class RsaKeyCheck:
    """Whether a cipher's RSA ``private_key`` parses, without the key itself.

    ``case`` is the letter case of the base64 body (armour lines excluded): a key the
    cloud lowercased reads ``"lower"`` and does not parse. ``bits`` is the key size of a
    usable key; ``reason`` the :class:`~..exceptions.CipherUnusableError` reason of an
    unusable one.
    """

    state: KeyState
    case: KeyCase | None = None
    bits: int | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class CipherRecord:
    """One entry of a ``get_ciphers`` answer: a cipher id's keys under one owner.

    ``ecc_private_key`` (hex P-256 scalar) unwraps a version-8 CONN_INIT,
    ``rsa_private_key`` (base64 DER, PEM armour optional) a legacy one; see
    docs/protocol/session-crypto.md.
    """

    cipher_id: int
    ecc_private_key: str | None = None
    rsa_private_key: str | None = None

    def __repr__(self) -> str:
        """Key states only: a record repr lands in logs."""
        return (
            f"CipherRecord(cipher_id={self.cipher_id}, ecc={self.ecc_state}, "
            f"rsa={'absent' if not self.rsa_private_key else 'held'})"
        )

    @classmethod
    def from_api(cls, data: object) -> CipherRecord | None:
        """Build from one ``get_ciphers`` entry; None without an integer ``cipher_id``."""
        if not isinstance(data, Mapping):
            return None
        cipher_id = _int_or_none(data.get("cipher_id"))
        if cipher_id is None:
            return None
        return cls(
            cipher_id=cipher_id,
            ecc_private_key=_key_or_none(data.get("ecc_private_key")),
            rsa_private_key=_key_or_none(data.get("private_key")),
        )

    @property
    def ecc_state(self) -> KeyState:
        """``"usable"`` for 32 bytes of hex, ``"absent"`` for none, else ``"unusable"``."""
        key = self.ecc_private_key
        if not key:
            return "absent"
        try:
            return "usable" if len(bytes.fromhex(key)) == _ECC_KEY_BYTES else "unusable"
        except ValueError:
            return "unusable"

    def check_rsa(self) -> RsaKeyCheck:
        """Parse the RSA key and report its state; the key itself is not returned."""
        from ..p2p.crypto import load_rsa_private_key  # noqa: PLC0415 - import cycle

        text = self.rsa_private_key
        if not text:
            return RsaKeyCheck(state="absent")
        body = "".join(line for line in text.splitlines() if "-----" not in line)
        upper = any(c.isupper() for c in body)
        lower = any(c.islower() for c in body)
        case: KeyCase | None = (
            "mixed" if upper and lower else "upper" if upper else "lower" if lower else None
        )
        try:
            key = load_rsa_private_key(text)
        except CipherUnusableError as err:
            return RsaKeyCheck(state="unusable", case=case, reason=err.reason)
        return RsaKeyCheck(state="usable", case=case, bits=key.key_size)


def _key_or_none(value: object) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


# What of a ``get_devs_list`` entry is worth persisting: exactly what CloudDevice reads
# (:meth:`CloudDevice.from_api` and its properties), the product code and a WebRTC
# station's signaling inputs in ``raw``. The rest of an entry — the member's e-mail, phone
# and avatar, MAC addresses, MQTT details, firmware build times, cover images … — is
# personal or never read, and is four-fifths of the bytes.
CACHED_DEVICE_FIELDS: Final = (
    "device_sn",
    "device_type",
    "device_name",
    "parent_sn",
    "device_channel",
    "p2p_did",
    "local_ip",
    "main_sw_version",
    "sec_sw_version",
    "app_conn",  # rendezvous_servers: how a battery station is woken
    "device_new_pn",  # the product code that keys a model's settings
    "time_zone",  # a station's time zone setting
    "bind_time",  # the MQTT device set's key
    "category",  # which app family (and MQTT selection) the device belongs to
    "p2p_license",  # with the next two: a WebRTC station's signaling inputs
    "signaling_servers",
    "webrtc_sdk_version",
    REGION_KEY,
    SOURCE_KEY,
)
CACHED_MEMBER_FIELDS: Final = ("admin_user_id", "member_type", "member_user_id", "short_user_id")
CACHED_PARAM_FIELDS: Final = ("param_type", "param_value", "update_time")


def device_cache_entry(data: Mapping[str, Any], *, keep_params: bool) -> dict[str, Any]:
    """``data`` (one ``get_devs_list`` entry) reduced to what the cache keeps.

    :meth:`CloudDevice.from_api` of the result equals that of ``data`` in every
    field and property. ``params`` (the cloud's parameter snapshot) is kept only with
    ``keep_params`` — for a station, whose settings the P2P dump lacks read from it, and
    a device reached on demand, whose state comes from it between sessions — and then
    reduced to what :attr:`CloudDevice.cloud_params` reads.
    """
    entry = {key: data[key] for key in CACHED_DEVICE_FIELDS if key in data}
    member = data.get("member")
    if isinstance(member, Mapping) and member:
        entry["member"] = {key: member[key] for key in CACHED_MEMBER_FIELDS if key in member}
    params = data.get("params")
    if keep_params and isinstance(params, list):
        entry["params"] = [
            {key: param[key] for key in CACHED_PARAM_FIELDS if key in param}
            for param in params
            if isinstance(param, Mapping)
        ]
    return entry


#: The fields of a certificate answer the client keeps (and caches); the rest (the public key,
#: the broker's CA, the PKCS#12 copy) is never read.
_MQTT_CERTIFICATE_FIELDS: Final = (
    "user_id",
    "app_name",
    "endpoint_addr",
    "certificate_pem",
    "private_key",
    "thing_name",
    "certificate_id",
)
_MQTT_CERTIFICATE_REQUIRED: Final = _MQTT_CERTIFICATE_FIELDS[:5]


def _nonblank(value: object) -> str | None:
    """``value`` as it is when it is text that is not blank (a PEM keeps its newlines)."""
    return value if isinstance(value, str) and value.strip() else None


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class MqttCertificate:
    """The account's MQTT client certificate (``app/mqtt/register/iot``).

    ``endpoint`` is the broker host (TLS on port 8883); ``certificate_pem`` and ``private_key``
    are the client's PEM pair. The repr redacts every identifier and leaves the PEMs out.
    """

    user_id: str
    app_name: str
    endpoint: str
    certificate_pem: str
    private_key: str
    thing_name: str | None = None
    certificate_id: str | None = None

    def __repr__(self) -> str:
        return (
            f"MqttCertificate(user_id={redact(self.user_id)!r}, app_name={self.app_name!r}, "
            f"endpoint={redact(self.endpoint)!r}, thing_name={redact(self.thing_name)!r}, "
            f"certificate_id={redact(self.certificate_id)!r})"
        )

    def client_id(self, openudid: str) -> str:
        """The MQTT client id the app builds, ``android-<app_name>-<user_id>-<openudid>``;
        ``openudid`` is this install's own id, never a phone's (the broker drops the older
        session of a client id that connects twice)."""
        return f"android-{self.app_name}-{self.user_id}-{openudid}"

    @classmethod
    def from_api(cls, data: object) -> MqttCertificate:
        """The certificate of an answer's ``data`` (or a cached entry); :class:`ProtocolError`
        when it is no object or lacks a non-empty user id, app name, endpoint, certificate or
        private key."""
        if not isinstance(data, Mapping):
            raise ProtocolError("MQTT certificate answer is not an object")
        values = {key: _nonblank(data.get(key)) for key in _MQTT_CERTIFICATE_FIELDS}
        missing = [key for key in _MQTT_CERTIFICATE_REQUIRED if values[key] is None]
        if missing:
            raise ProtocolError(f"MQTT certificate answer lacks {', '.join(missing)}")
        return cls(
            user_id=str(values["user_id"]),
            app_name=str(values["app_name"]),
            endpoint=str(values["endpoint_addr"]),
            certificate_pem=str(values["certificate_pem"]),
            private_key=str(values["private_key"]),
            thing_name=values["thing_name"],
            certificate_id=values["certificate_id"],
        )

    def as_cache(self) -> dict[str, str]:
        """The cached form, in the answer's field names; :meth:`from_api` reads it back."""
        values = {
            "user_id": self.user_id,
            "app_name": self.app_name,
            "endpoint_addr": self.endpoint,
            "certificate_pem": self.certificate_pem,
            "private_key": self.private_key,
            "thing_name": self.thing_name,
            "certificate_id": self.certificate_id,
        }
        return {key: value for key, value in values.items() if value is not None}
