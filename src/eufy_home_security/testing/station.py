"""A fake HomeBase speaking PPPP/XZYH on loopback (a supported test double).

It implements the station side of every exchange the session uses, with synthetic
keys, so the real transport and session run end to end without hardware:
discovery (answered from a separate "session" socket, like the real station),
the ECIES CONN_INIT handshake (or the RSA one, :attr:`FakeStation.conn_init_version`),
parameter dumps, arming, legacy ECB scalars, image
and database requests, the storage record (asked for or pushed with
:meth:`FakeStation.send_storage`), mode-table writes (``SET_ALL_ACTION``, 1255),
mode-list and schedule writes (1256, 1254), unsolicited camera pushes, and media streams (live and recordings) with the
RSA-wrapped keyframe cipher, plus native 10017-family ECB recording opens
whose media is wrapped to the owner account ECC key.

Where the real station is awkward, the fake is too: a guard-mode report is GCM (a
u64-LE mode under the session key), every command gets a receipt of
:attr:`FakeStation.receipt_len` bytes (-108 for one it does not handle, 1051
included), nothing but the session's CLOSE stops a recording that is playing, and a
new open does not cancel it either: its frames keep arriving.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import struct
from collections.abc import Callable, Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar, Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..cloud.const import CIPHER_ID_P2P
from ..devices.capabilities import Capability, profile_for_serial
from ..devices.quick_response import LIST_SUB_COMMAND, PLAY_COMMAND
from ..devices.recipes import (
    BARE_OPEN_KEY_LEN,
    MAX_PRESET_SLOTS,
    ConnectType,
    SubCommand,
    connect_type,
)
from ..devices.support import Support
from ..devices.types import model_for_serial
from ..models import STATION_CHANNEL, GuardMode
from ..p2p.alarm import ALARM_FRAME_VALUES
from ..p2p.crypto import (
    CONN_INIT_ECC_VERSION,
    CONN_INIT_RSA_BLOB_LEN,
    FRAME_PLAIN,
    FRAME_SESSION_ECB,
    FRAME_STATIC_ECB,
    GCM_AAD,
    ecb_decrypt,
    ecb_encrypt,
    ecies_encrypt,
    gcm_decrypt_command,
)
from ..p2p.did import Did, static_key
from ..p2p.media import (
    AUDIO_HEADER_LEN,
    PLAYBACK_ENDED,
    V1_ENCRYPTED_LEN,
    V2_ENCRYPTED_LEN,
    VIDEO_CODEC_HEVC,
    VIDEO_HEADER_LEN,
    MediaKeyType,
    StillFormat,
    VideoVariant,
    pic_check_code,
    v2_still_key,
)
from ..p2p.messages import (
    CHANNEL_VALUE_CMDS,
    CMD_DOWNLOAD_VIDEO,
    CMD_RECORD_VIEW,
    CMD_SET_DEVS_TONE_FILE,
    CMD_SET_TONE_FILE,
    DB_QUERY_HISTORY,
    ECB_CHANNEL_VALUE_CMDS,
    HISTORY_RECORD_COUNTER,
    HISTORY_RECORD_ID_MIN,
    JSON_TEXT_CMDS,
    P2P_ERROR_CODES,
    PARAM_QUERY_ALL,
    RECEIPT_LEN,
    RECEIPT_NOT_HANDLED,
    RECEIPT_TAKEN,
    RESULT_INVALID_ACCOUNT,
    STRING_CMDS,
    decode_json_payload,
    decode_string_command_body,
    history_query_verb,
    string_command_number,
)
from ..p2p.mode_actions import (
    CMD_SET_ALL_ACTION,
    MODE_TABLE_PARAMS,
    ModeTableField,
    applied_params,
)
from ..p2p.pppp import (
    MsgType,
    decode_drw,
    decode_packet,
    encode_drw,
    encode_drw_ack,
    encode_packet,
)
from ..p2p.station_config_codecs import (
    CMD_CUSTOM_MODES,
    CMD_SCHEDULE,
    PARAM_TRACKING_CAMERAS,
    PARAM_TRACKING_GROUPS,
    Schedule,
    ScheduleSlot,
)
from ..p2p.storage_info import CMD_SD_INFO
from ..p2p.xzyh import Frame, FrameCipher, FrameType, StreamDecoder, encode_frame
from .locks import LOCK_COMMANDS, FakeLock
from .quick_response import FakeQuickResponses
from .station_config import mode_list_params, schedule_params
from .synthetic import SYNTHETIC

SESSION_KEY = SYNTHETIC.session_key
RSA_SESSION_KEY = SYNTHETIC.session_key[:16]
"""The 16-character AES-128 key an RSA CONN_INIT carries."""
_CONFIG_FRAMES = (CMD_CUSTOM_MODES, CMD_SCHEDULE)
"""JSON documents written as a frame of their own type (the mode list, the schedule)."""
_JSON_FRAMES = JSON_TEXT_CMDS - {CMD_SET_ALL_ACTION, *_CONFIG_FRAMES, FrameType.CMD_TRANSFER}
"""Settings JSON-text frames the fake records and takes (snooze, a light schedule)."""
_SESSION_FRAME_TYPES = frozenset(
    {
        FrameType.PARAM_NOTIFY,
        CMD_SET_ALL_ACTION,
        *_CONFIG_FRAMES,
        *(STRING_CMDS - {CMD_RECORD_VIEW}),
        *_JSON_FRAMES,
        FrameType.DOORBELL_PAYLOAD,
        FrameType.START_REALTIME_MEDIA,
        FrameType.STOP_REALTIME_MEDIA,
        CMD_SD_INFO,
        FrameType.CMD_TRANSFER,
    }
)
"""Frame types a GCM session carries; on an RSA session the same go ECB under its key."""
CHUNK = 180  # split outbound frames so reassembly is exercised
RULE_SIREN_TYPE = 53
"""The event type of a siren an automation sounds (:attr:`FakeStation.rule_sirens`)."""
_ALARM_TEST_STARTS = (1826,)
_ALARM_TEST_STOPS = (1871, 61017)
"""An accessory's alarm test start and stop commands (:attr:`FakeStation.alarm_test_end`)."""

# Clear HEVC: an Annex-B start code + VPS NAL header, > 257 bytes so it has a clear tail.
MEDIA_KEYFRAME = b"\x00\x00\x00\x01\x40\x01" + bytes((i * 7) & 0xFF for i in range(394))
# Clear HEVC P-frames: a start code + a TRAIL_R NAL header, then the slice.
MEDIA_PFRAME = b"\x00\x00\x00\x01\x02\x01" + b"P-FRAME!" * 30
MEDIA_RECORDING_PFRAME = b"\x00\x00\x00\x01\x02\x01" + b"R-FRAME!" * 30
# Clear H.264: an SPS (nal_ref_idc 1), a PPS and an IDR slice, > 257 bytes; a P slice.
MEDIA_H264_KEYFRAME = (
    b"\x00\x00\x00\x01\x27\x4d\x00\x28"
    + b"\x00\x00\x00\x01\x28\xee\x3c\x80"
    + b"\x00\x00\x00\x01\x25"
    + bytes((i * 5) & 0x7F for i in range(380))
)
MEDIA_H264_PFRAME = b"\x00\x00\x00\x01\x21\x9a" + b"H-FRAME!" * 30
MEDIA_SWITCHED_SIZE = (960, 1080)
"""The picture size of a recording's frames after :attr:`FakeStation.recording_codec_switch`."""
MEDIA_AUDIO = b"\xff\xf1AAC-FRAME"
MEDIA_GOP = 4  # a keyframe every this many video frames
MEDIA_INTERVAL = 0.005
MEDIA_WIDTH = 3840
MEDIA_HEIGHT = 2160
MEDIA_FRAME_MS = 40  # the stream clock advances this much per video frame
MEDIA_CLOCK_START = 1_000_000  # free-running: a real station's clock is never near 0


def media_keyframe(
    public: rsa.RSAPublicKey, aes_key: bytes, clear: bytes = MEDIA_KEYFRAME
) -> bytes:
    """A keyframe body as the station sends it: RSA-wrapped key, marker, ECB prefix, tail."""
    enc = Cipher(algorithms.AES(aes_key), modes.ECB()).encryptor()  # noqa: S305 (protocol)
    prefix = enc.update(clear[:128]) + enc.finalize()
    return public.encrypt(aes_key, padding.PKCS1v15()) + b"\x00" + prefix + clear[128:]


def media_keyframe_parts(
    public: rsa.RSAPublicKey,
    aes_key: bytes,
    parts: int,
    clear: bytes = MEDIA_KEYFRAME,
    *,
    wrapped: bytes | None = None,
) -> list[bytes]:
    """A keyframe split into ``parts`` record bodies as a HomeBase 2 camera sends a large
    one: each part carries the same RSA-wrapped key and marker, then its own first 128
    bytes under AES-128-ECB and its clear rest. ``wrapped`` reuses a stream's wrap of
    ``aes_key`` (a stream sends one wrap for all its keyframes)."""
    if wrapped is None:
        wrapped = public.encrypt(aes_key, padding.PKCS1v15())
    size = -(-len(clear) // parts)
    bodies = []
    for start in range(0, len(clear), size):
        chunk = clear[start : start + size]
        enc = Cipher(algorithms.AES(aes_key), modes.ECB()).encryptor()  # noqa: S305 (protocol)
        bodies.append(wrapped + b"\x00" + enc.update(chunk[:128]) + enc.finalize() + chunk[128:])
    return bodies


def frame_parts(body: bytes, parts: int) -> list[bytes]:
    """A clear frame split into ``parts`` record bodies, as a HomeBase 2 camera sends a
    large P-frame: the first starts with the frame's start code, the rest continue it."""
    size = -(-len(body) // parts)
    return [body[start : start + size] for start in range(0, len(body), size)]


def video_record(
    body: bytes,
    *,
    keyframe: bool,
    codec: int = VIDEO_CODEC_HEVC,
    counter: int = 0,
    width: int = MEDIA_WIDTH,
    height: int = MEDIA_HEIGHT,
    timestamp_ms: int = 0,
) -> bytes:
    """A VIDEO_FRAME payload: the 22-byte media header, then ``body``.

    The header is ``[u32le datalen][u8 keyframe][u8 codec][u32le counter][u16le width]
    [u16le height][u32le timestamp_ms][4 bytes]``, as a real camera sends it.
    """
    return (
        struct.pack("<I", len(body))
        + bytes([int(keyframe), codec])
        + struct.pack("<IHHI", counter, width, height, timestamp_ms)
        + bytes(4)
    ) + body


def audio_record(
    body: bytes, *, counter: int = 0, timestamp_ms: int = 0, stream_type: int = 0
) -> bytes:
    """An AUDIO_FRAME payload: the 16-byte media header, then ``body``.

    The header is ``[u32le datalen][u8 0][u8 stream_type][u16le counter][u32le
    timestamp_ms][4 bytes]``; the stream type is 0 for AAC-LC, 7 for AAC-ELD.
    """
    return (
        struct.pack("<I", len(body))
        + struct.pack("<BBHI", 0, stream_type, counter, timestamp_ms)
        + bytes(4)
    ) + body


@dataclass(frozen=True, slots=True)
class EccMediaKey:
    """An ECC stream's AES-256 key and its ECIES wrap to the client's offered key."""

    key: bytes
    wrapped: bytes

    @classmethod
    def for_offer(cls, public_hex: str) -> EccMediaKey:
        """A fresh stream key wrapped to the 128-hex-char ``X ‖ Y`` key of an ECC offer."""
        point = b"\x04" + bytes.fromhex(public_hex)
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        key = os.urandom(32)
        return cls(key, ecies_encrypt(key, public))

    def seal(self, clear: bytes) -> tuple[bytes, bytes]:
        """``(tag ‖ iv, ciphertext)`` of ``clear`` under AES-256-GCM, AAD ``GCM_AAD``."""
        iv = os.urandom(12)
        sealed = AESGCM(self.key).encrypt(iv, clear, GCM_AAD)
        return sealed[-16:] + iv, sealed[:-16]


def ecc_video_record(clear_record: bytes, media_key: EccMediaKey) -> bytes:
    """A clear :func:`video_record` as an ECC record: its 22-byte header, the wrapped key,
    the GCM tag and IV, then the body's ciphertext."""
    tag_iv, ciphertext = media_key.seal(clear_record[VIDEO_HEADER_LEN:])
    return clear_record[:VIDEO_HEADER_LEN] + media_key.wrapped + tag_iv + ciphertext


def ecc_audio_record(clear_record: bytes, media_key: EccMediaKey) -> bytes:
    """A clear :func:`audio_record` as an ECC record: its 16-byte header, the GCM tag and
    IV, then the body's ciphertext."""
    tag_iv, ciphertext = media_key.seal(clear_record[AUDIO_HEADER_LEN:])
    return clear_record[:AUDIO_HEADER_LEN] + tag_iv + ciphertext


@dataclass(frozen=True, slots=True)
class E2EMediaKey:
    """An end-to-end encrypted recording's key string (47 characters) and its wrap for an
    owner's cloud cipher: RSA PKCS#1 v1.5 to the cipher's public key, then one byte."""

    secret: bytes
    wrapped: bytes

    @classmethod
    def for_cipher(cls, public: rsa.RSAPublicKey, secret: bytes | None = None) -> E2EMediaKey:
        """``secret`` (default: 47 random letters) wrapped to a cloud cipher's key."""
        if secret is None:
            secret = base64.b32encode(os.urandom(30)).rstrip(b"=")[:47]
        return cls(secret, public.encrypt(secret, padding.PKCS1v15()) + b"\x00")

    def seal(self, clear: bytes) -> bytes:
        """``tag ‖ ciphertext`` of ``clear`` under AES-256-GCM: the key is the secret's
        first 32 bytes, the 16-byte IV its last 16, AAD ``GCM_AAD``."""
        sealed = AESGCM(self.secret[:32]).encrypt(self.secret[31:47], clear, GCM_AAD)
        return sealed[-16:] + sealed[:-16]


def e2e_video_record(clear_record: bytes, media_key: E2EMediaKey) -> bytes:
    """A clear :func:`video_record` as an end-to-end encrypted record: its 22-byte header
    (``datalen`` counting tag and ciphertext), the wrapped key, then tag and ciphertext."""
    body = media_key.seal(clear_record[VIDEO_HEADER_LEN:])
    header = struct.pack("<I", len(body)) + clear_record[4:VIDEO_HEADER_LEN]
    return header + media_key.wrapped + body


def e2e_audio_record(clear_record: bytes, media_key: E2EMediaKey) -> bytes:
    """A clear :func:`audio_record` as an end-to-end encrypted record: its 16-byte header
    (``datalen`` counting tag and ciphertext), then tag and ciphertext."""
    body = media_key.seal(clear_record[AUDIO_HEADER_LEN:])
    return struct.pack("<I", len(body)) + clear_record[4:AUDIO_HEADER_LEN] + body


def v1_still(
    image: bytes,
    serial: str = SYNTHETIC.camera_sn,
    *,
    did: str = SYNTHETIC.did,
    code: str = "0123456789",
) -> bytes:
    """``image`` (a JPEG of at least 256 bytes) as a V1 ``eufysecurity`` still of
    ``serial`` (16 characters), as a T8170 stores it; the session decodes it with ``did``."""
    if len(image) < V1_ENCRYPTED_LEN or len(serial) != 16 or len(code) != 10:
        raise ValueError("a V1 still needs a 256-byte image, a 16-char serial, a 10-char code")
    key = pic_check_code(serial, did, code)[:16].encode()
    header = f"{StillFormat.V1.value}:{serial}:{code}:".encode()
    return header + ecb_encrypt(key, image[:V1_ENCRYPTED_LEN]) + image[V1_ENCRYPTED_LEN:]


def v2_still(
    image: bytes,
    serial: str = SYNTHETIC.camera_sn,
    *,
    did: str = SYNTHETIC.did,
    code: str = "0123456789",
) -> bytes:
    """``image`` (at least 256 bytes) as a V2 ``v2_eufysecurity`` still of ``serial``
    (16 characters), decodable with ``did``. The header's separators are ``:``; the
    decoder does not read them."""
    if len(image) < V2_ENCRYPTED_LEN or len(serial) != 16 or len(code) != 10:
        raise ValueError("a V2 still needs a 256-byte image, a 16-char serial, a 10-char code")
    nonce = os.urandom(12)
    sealed = AESGCM(v2_still_key(serial, did, code)).encrypt(
        nonce, image[:V2_ENCRYPTED_LEN], GCM_AAD
    )
    ciphertext, tag = sealed[:-16], sealed[-16:]
    header = f"{StillFormat.V2.value}:{serial}:{code}:".encode() + nonce + b":" + tag + b":"
    return header + ciphertext + image[V2_ENCRYPTED_LEN:]


SYNTHETIC_SD_INFO: tuple[int, int, int] = (0, 32000, 16000)
"""The ``SDINFO_EX`` answer of a garage-door camera left at its default ``sd_info``:
status normal, 32000 MB, half of it free."""


def _garage_camera(serial: str, product_code: str | None) -> bool:
    """Whether the device ``serial`` of ``product_code`` has garage doors (graded
    :attr:`~..devices.capabilities.Capability.GARAGE_DOOR`)."""
    profile = profile_for_serial(serial, product_code)
    return profile is not None and profile.support(Capability.GARAGE_DOOR) is not Support.UNKNOWN


def synthetic_hub_storage() -> dict[str, Any]:
    """A HomeBase 2 ``55000`` reply without its ``cmd``, with synthetic figures (MB): a
    16 GB eMMC 4000 MB used and a 1 TB disk 250000 MB used."""
    return {
        "hdd_exist": 1,
        "emmc_status": 0,
        "usb_status": 0,
        "payload": {
            "emmc_total": 16000.0,
            "emmc_free": 12000.0,
            "hdd_total": 1000000.0,
            "hdd_free": 750000.0,
        },
    }


def synthetic_storage_body(*, label: str = SYNTHETIC.disk_label) -> dict[str, Any]:
    """A storage record ``body`` (``1307`` / ``11001``) with synthetic figures (MiB).

    The shape of a HomeBase 3 with an internal 256 GB SSD and no external disk. The
    app would show "used" (4000 + 9000 + 1500) / 1024 = 14.16 GB of 238475 / 1024 =
    232.89 GB.
    """
    return {
        "body_version": 2,
        "storage_days": 30,
        "storage_events": 120,
        "con_video_hours": 0,
        "format_transaction": "",
        "format_errcode": 0,
        "hdd_info": {
            "serial_number": SYNTHETIC.disk_serial,
            "disk_path": "/dev/sda",
            "disk_size": 256000,
            "system_size": 4000,
            "disk_used": 2100,
            "video_used": 1500,
            "video_size": 220000,
            "cur_temperate": 38,
            "parted_status": 1,
            "work_status": 0,
            "hdd_label": label,
            "health": 0,
            "device_module": "ExampleSSD256GB",
            "hdd_type": 1,
            "disk_size_1024": 238475,
            "system_size_data": 9000,
        },
        "move_disk_info": {
            "disk_path": "",
            "disk_size": 0,
            "disk_used": 0,
            "part_layout_arr": [],
            "data": [],
        },
        "emmc_info": {
            "disk_nominal": 15974,
            "disk_size": 16000,
            "system_size": 5000,
            "disk_used": 3000,
            "data_used_percent": 25,
            "swap_size": 2048,
            "video_size": 10000,
            "video_used": 100,
            "data_partition_size": 12000,
            "eol_percent": 2,
            "work_status": 0,
            "health": 0,
        },
    }


def synthetic_disk_list_body(*, label: str = SYNTHETIC.disk_label) -> dict[str, Any]:
    """A disk-list reply ``body`` (``1307`` / ``11020``) with synthetic figures in bytes:
    a 16000 MiB eMMC and the internal SSD of :func:`synthetic_storage_body` (labelled
    250 GB, the record's nominal 256000; the same used figure, 14.16 GiB)."""
    mib = 1 << 20
    return {
        "disks": [
            {
                "dev_name": "mmcblk0",
                "dev_path": "/dev/mmcblk0",
                "type": "EMMC",
                "capacity_1024": 16000 * mib,
                "capacity_1000": 16_000_000_000,
                "used_size": 3000 * mib,
                "available_size": 13000 * mib,
                "sys_data_size": 5000 * mib,
                "video_data_size": 100 * mib,
                "health": "normal",
                "status": "normal",
            },
            {
                "dev_name": "sda",
                "dev_path": "/dev/sda",
                "serial": SYNTHETIC.disk_serial,
                "model": "ExampleSSD256GB",
                "vendor": "Example",
                "type": "SSD",
                "bus_type": "sata",
                "slot_id": 1,
                "capacity_1024": 238475 * mib,
                "capacity_1000": 250_000_000_000,
                "used_size": 14500 * mib,
                "available_size": 223975 * mib,
                "sys_data_size": 13000 * mib,
                "video_data_size": 1500 * mib,
                "temperature": 38,
                "label": label,
                "health": "normal",
                "status": "normal",
                "fs_type": "ext4",
            },
        ]
    }


def _record_id(row: dict[str, Any]) -> int | None:
    value = row.get("record_id")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _cursor_time(row: dict[str, Any]) -> str:
    """A row's ``start_time`` as the 10017 cursor renders it (separators stripped)."""
    return str(row.get("start_time", "")).replace("-", "").replace(" ", "").replace(":", "")


def _record_day(row: dict[str, Any]) -> str | None:
    """``YYYYMMDD`` of a date-prefixed ``record_id`` (``YYYYMMDD`` + a 5-digit counter)."""
    record_id = _record_id(row)
    return (
        str(record_id // HISTORY_RECORD_COUNTER)
        if record_id is not None and record_id >= HISTORY_RECORD_ID_MIN
        else None
    )


@dataclass(frozen=True, slots=True)
class _RunningRecording:
    """A recording :meth:`FakeStation.add_detection_recording` added: listed from
    ``listed_at`` on, its end growing with the clock until ``seconds`` after its start."""

    row: dict[str, Any]
    started_at: datetime
    seconds: float
    listed_at: datetime

    def listed(self, now: datetime) -> dict[str, Any] | None:
        if now < self.listed_at:
            return None
        end = min(now, self.started_at + timedelta(seconds=self.seconds))
        return {**self.row, "end_time": end.strftime(_ROW_TIME)}


_ROW_TIME = "%Y-%m-%d %H:%M:%S"


def _local_event_day(row: dict[str, Any]) -> str | None:
    """``YYYYMMDD`` a 10017 query lists ``row`` under: its ``record_id``'s day, else its
    ``start_time``'s; None (every day) without either."""
    return _record_day(row) or (_cursor_time(row)[:8] or None)


#: Subheader ``(media version, encrypted flag)`` of a keyframe and of a P-frame per
#: :class:`VideoVariant`, as the app's receiver reads them (a HomeBase 3: RSA_PREFIX);
#: E2E records carry :attr:`FakeStation.e2e_media_version` and ``e2e_key_id``.
_VIDEO_SUBHEADER_FLAGS: dict[VideoVariant, tuple[tuple[int, int], tuple[int, int]]] = {
    VideoVariant.RSA_PREFIX: ((1, 1), (1, 0)),
    VideoVariant.RSA_V3: ((3, 1), (3, 0)),
    VideoVariant.PLAIN: ((0, 0), (0, 0)),
    VideoVariant.ECC: ((8, 1), (8, 0)),
}
_AUDIO_MEDIA_VERSION = 2
"""A HomeBase 3's audio subheader byte 0."""
_ECC_MEDIA_VERSION = 8
"""Subheader byte 0 of an ECC stream's records."""
_MEDIA_SESSION_ID = 0x0A
"""Subheader byte 4 of media frames: the session id the live open carried."""
_TALKBACK_FRAMES = frozenset({FrameType.START_TALKBACK, FrameType.STOP_TALKBACK})
"""Frame types of a talkback start and stop to a camera behind a hub."""
_TALKBACK_COMMAND_TYPES = frozenset(
    {SubCommand.SUB_CMD_START_INTERCOM, SubCommand.SUB_CMD_STOP_INTERCOM}
)
"""1700 ``commandType`` values of a talkback start and stop to a standalone camera."""
_TALKBACK_STOPS = frozenset({FrameType.STOP_TALKBACK, SubCommand.SUB_CMD_STOP_INTERCOM})
"""The stop among :data:`_TALKBACK_FRAMES` and :data:`_TALKBACK_COMMAND_TYPES`."""


def _media_subheader(camera: int, version: int = 0, encrypted: int = 0) -> bytes:
    """A media frame's subheader: media version (byte 0), the camera's channel (byte 2),
    the encrypted flag (byte 3), the session id (byte 4)."""
    return bytes([version, 0, camera, encrypted, _MEDIA_SESSION_ID, 0])


def _gcm_broadcast(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, plaintext, GCM_AAD)
    return sealed[-16:] + nonce + sealed[:-16]


def _ecb_unpadded(body: bytes, *lengths: int) -> bytes:
    """``body`` cut to the first of ``lengths`` it is zero-padded from to whole AES blocks
    (an ECB body), else ``body`` as is."""
    for length in lengths:
        pad = -length % 16
        if pad and len(body) == length + pad and not any(body[length:]):
            return body[:length]
    return body


_LEGACY_PLAY = 1004
"""The ``commandType`` of a quick response in the 1700 wrapper, a form the eufy app's
current path does not send (refused like every other)."""


@dataclass
class FakeStation:
    """One fake HomeBase; ``await start()`` binds it on loopback, ``stop()`` silences it."""

    serial: str = SYNTHETIC.station_sn
    product_code: str | None = None
    """The product code the station's device-list entry names (``device_new_pn``), which
    grades its model (a garage camera's default :attr:`sd_info`); None: its serial's."""
    did: Did = field(default_factory=lambda: Did.parse(SYNTHETIC.did))
    account_id: str = SYNTHETIC.account_id
    ecc_private_key: ec.EllipticCurvePrivateKey = field(
        default_factory=lambda: ec.generate_private_key(ec.SECP256R1())
    )
    guard_mode: int = 0
    schedule_mode: int = 1
    """The mode a schedule slot puts in force while Schedule (2) is selected."""
    ignore_searches: int = 0
    answers_punch: bool = False
    """Answer a client's first ``PUNCH_PKT`` on the session port with the station's own
    ``PUNCH_PKT``, as a station answers a rendezvous punch; the session port is
    :attr:`session_port`."""
    reply_to_settings: bool = False
    tone_frames: bool = False
    """Answer SET_TONE_FILE (1201) with an alarm-tone frame on the station's channel, as a
    HomeBase 3 does (it sends no result): ``[3, seconds]`` on, ``[16, 0]`` stopped."""
    siren_frames: bool = False
    """Answer SET_DEVS_TONE_FILE (1202) with a device-siren frame on the payload's channel
    (no result): ``[type, seconds]`` on, ``[0, 0]`` off."""
    motion_test_channels: set[int] = field(default_factory=set)
    """Sensor channels that answer walk-test actions with work-mode notifications."""
    alarm_test_end: float | None = None
    """Seconds after an accessory's alarm test start (1826) before the station reports the
    test ended, a device-siren frame ``[0, 0]`` on the request's channel, as a HomeBase 2
    reports a T8970's test (about 6 s); None: no frame. A start while one runs restarts
    the wait, and a stop (1871, 61017) of a running test sends the frame at once."""
    rule_sirens: tuple[int, ...] = ()
    """Channels of siren accessories a station rule sounds with the station's alarm (an
    automation): under :attr:`tone_frames`, each SET_TONE_FILE start is followed by a
    device-siren frame ``[53, 0]`` on each channel and each stop by ``[0, 0]``, after the
    alarm-tone frame, as a HomeBase 2 reports such a siren."""
    reply_codes: dict[int, int] = field(default_factory=dict)
    """Command → the non-zero ``code`` its 0x0547 reply carries under :attr:`reply_to_settings`
    (the command is then still recorded, as a station that rejects it after reading it);
    for the arm (1224), the code of its result reply."""
    params: dict[int, dict[int, str]] = field(
        default_factory=lambda: {
            0: {1101: "87", 1142: "-52", 1217: "Front"},
            255: {1216: "Home Base", 7013: "3.8.7.4"},
        }
    )
    images: dict[str, bytes] = field(default_factory=dict)
    """Still bytes by path. A 1308 for a path not here gets no reply (the real station's
    answer to an unknown path is unmeasured), so the fetch times out."""
    image_reply_delay: dict[str, float] = field(default_factory=dict)
    """Seconds to wait before answering a 1308 for that path (a late reply)."""
    image_reply_file: dict[str, str | None] = field(default_factory=dict)
    """The ``file`` a 1308 reply for that path carries (None: no ``file``); default the path."""
    image_requests: list[str] = field(default_factory=list)
    """The path of every 1308 received, answered or not."""
    rows: list[dict[str, Any]] = field(default_factory=list)
    """History rows as the station lists them (``history_record_info``)."""
    running_recordings: list[_RunningRecording] = field(default_factory=list)
    """Recordings that run on the host's clock (:meth:`add_detection_recording`), listed
    after :attr:`rows`."""
    history_side_tables: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    """Other tables the station appends to every history page (AI crops, the person
    library), by ``table_name``."""
    history_queries: list[dict[str, Any]] = field(default_factory=list)
    """The inner ``payload`` of every history (10011 or 10017) query received."""
    history_ignored: int = 0
    """History queries (10011 or 10017) left unanswered before the next one is answered,
    as a busy station leaves one (they are recorded in :attr:`history_queries`)."""
    local_events_up_to_cursor: bool = False
    """A 10017 page lists the rows up to its ``start_time`` cursor, not only those
    before it (which reading the station follows is unobserved on hardware)."""
    local_events_device_query: Literal["ignore", "filter", "none"] = "ignore"
    """How a 10017 page answers a query whose ``device_info`` names devices (the library
    names a sensor's, as the eufy app's sensor screens do): ``"ignore"`` lists every
    device's rows, ``"filter"`` only the named devices' rows (as a HomeBase 2 answers,
    verification log), ``"none"`` no rows at all."""
    history_date_items: list[dict[str, Any]] = field(default_factory=list)
    """The activity items of a 10008 calendar reply, in the station's order."""
    history_date_queries: list[dict[str, Any]] = field(default_factory=list)
    """The calendar requests received by this station."""
    history_dates_reply_code: int = 0
    """The calendar reply's mIntRet (non-zero: no items)."""
    history_dates_answer: bool = True
    """Whether the station answers a calendar request."""
    event_summaries: dict[str, dict[str, Any]] = field(default_factory=dict)
    """The event-count (10013) item ``payload`` by device serial, as the T8170 answers:
    ``{"event_count": 11, "crop_hb3_path": "…_snapshot.jpg", "crop_cloud_path": ""}``."""
    event_count_ignored: int = 0
    """Event-count queries dropped before one is answered (a T8170 woken moments ago)."""
    event_count_empty: int = 0
    """Initial event-count queries answered with an empty list (database not ready)."""
    event_summary_sensor_ids: dict[str, int | str] = field(default_factory=dict)
    """Optional top-level sensor identifiers in the event-count items, by device serial."""
    event_count_unnamed: bool = False
    """Name no device in the event-count items (``"device_sn": ""``), as a T8170 sometimes does."""
    event_count_queries: int = 0
    """Event-count (10013) queries received, answered or not."""
    event_count_reply_code: int = 0
    """``mIntRet`` of the event-count reply (non-zero: no items)."""
    clear_replies: bool = False
    """Send database and still replies as clear JSON under the ECB tag, as a T8170 does."""
    storage: dict[str, Any] = field(default_factory=synthetic_storage_body)
    """The storage record ``body`` a ``1307`` / ``11001`` is answered with."""
    hub_storage: dict[str, Any] | None = None
    """The ``55000`` reply (without ``cmd``, see :func:`synthetic_hub_storage`) a
    HomeBase 2 storage query is answered with; None: no answer."""
    sd_info: tuple[int, ...] | None = None
    """``(status, total, free)`` a ``SDINFO_EX`` (``1144``) is answered with, each an
    ``int32`` (fewer values: a short body); None: the model's default, a garage-door
    camera's :data:`SYNTHETIC_SD_INFO`, no answer from any other model (the frame is
    ignored)."""
    sd_info_queries: int = 0
    """``SDINFO_EX`` frames received."""
    disk_list: dict[str, Any] | None = field(default_factory=synthetic_disk_list_body)
    """The ``body`` a disk-list query (``1307`` / ``11020``) is answered with, in the
    app's reply shape (``payload: {cmd, code, body, transaction}``); None: no answer."""
    disk_list_code: int = 0
    """``code`` of the disk-list reply (non-zero: the body is left out)."""
    storage_reply_code: int = 0
    """``mIntRet`` of the storage reply (non-zero: the body is left out)."""
    storage_reply_cipher: int = FrameCipher.ECB
    """The cipher of the answer to a storage query: ECB, as the live station answered
    on a fresh session (a pushed record, :meth:`send_storage`, is GCM by default). On a
    WebRTC fake an ECB body goes in clear inside the link's seal."""
    received: list[dict[str, Any]] = field(default_factory=list)
    received_header_channels: list[int] = field(default_factory=list)
    """The subheader channel (byte 2) of each command in :attr:`received`, in step."""
    received_frame_headers: list[tuple[int, int]] = field(default_factory=list)
    """Every client frame under the session's cipher as ``(frame type, subheader channel)``,
    in arrival order."""
    ecb_received: list[tuple[int, int, int]] = field(default_factory=list)
    ecb_encryptions: list[int] = field(default_factory=list)
    """The encryption type (subheader byte 3) of each scalar in :attr:`ecb_received`."""
    mode_tables_received: list[dict[str, Any]] = field(default_factory=list)
    """Every 1255 mode-table body, in arrival order (whatever its account id)."""
    string_commands_received: list[tuple[int, int, str]] = field(default_factory=list)
    """Every string command (:data:`~..p2p.messages.STRING_CMDS`) as ``(command, channel,
    value)``, in arrival order; the value is stored as the param of that channel."""
    string_numbers: list[int] = field(default_factory=list)
    """The number (first word) of each string command, in step with the list above."""
    string_dev_types: list[int] = field(default_factory=list)
    """The subheader channel (byte 2) of each string command, in step."""
    json_frames_received: list[tuple[int, int, bytes]] = field(default_factory=list)
    """Every other JSON-text frame (:data:`~..p2p.messages.JSON_TEXT_CMDS`) as ``(command,
    subheader channel, body)``, in arrival order; each is answered with receipt 0."""
    ecb_bodies: list[bytes] = field(default_factory=list)
    """The decrypted body of each scalar in :attr:`ecb_received`, in step."""
    mode_table_receipt_code: int = 0
    """The code a 1255 receipt carries; non-zero leaves the parameters untouched."""
    signed_actions: bool = False
    """Report an action mask a 1255 write sets as a signed byte where it has bit 128 and
    fits a byte (137 as -119), as a HomeBase 2 reports one."""
    cloud_only_params: set[int] = field(default_factory=set)
    """Parameters of :attr:`params` the dump leaves out, as a camera on its own can leave out
    its per-mode actions: only the cloud's copy has them (:meth:`.FakeCloud.upload_params`).
    A write still sets them in :attr:`params`."""
    own_channel: int = 0
    """The ``device_channel`` of a device that is its own station: a 1255 entry for it lands
    in the fake's one block, labelled with the cloud device type (:meth:`_own_label`)."""
    own_labels: tuple[int, ...] = ()
    """The labels of a device that is its own station, sent in one object in this order
    ahead of the other blocks of :attr:`params` (a T8360: ``(0, 1000)``, no 255). Its guard
    mode is kept under the last one. Empty: one object per block."""
    mode_table_store: dict[int, int] | None = None
    """``mode_id`` → the station param a pro-alarm station keeps that mode's table in
    (61301 Away, 61300 Home, …). With it a 1255 is stored as the base64 of its body in
    :attr:`stored_config` (and in :attr:`params` where the station block already carries
    the param) instead of being applied to the per-device params."""
    config_frames_received: list[tuple[int, bytes]] = field(default_factory=list)
    """Every mode-list (1256) and schedule (1254) body as ``(frame type, body bytes)``,
    in arrival order (whatever its account id)."""
    stored_config: dict[int, str] = field(default_factory=dict)
    """What the station holds for 1256 and 1254 after a write: the base64 of the body. A
    HomeBase 3's dump does not carry them, so the dump shows a write only where
    :attr:`params` already carries the param."""
    config_receipt_code: int | None = 0
    """The code a 1256 / 1254 receipt carries (non-zero applies nothing); None sends no
    receipt, applying the write."""
    drop_first_drw: bool = False
    apply_settings: bool = True
    object_params: set[int] = field(default_factory=set)
    """Parameters a 1350 write sets as a JSON object (a radar zone, 2705): with
    :attr:`apply_settings`, the device on ``mChannel`` reports the written object's
    compact JSON text for them."""
    ecb_apply_late: bool = False
    """Take an ECB scalar setting without answering it, and apply it only when the next
    parameter dump is asked for, as a T8160 does with a 1246 write: it applies it
    after the session has raised "acknowledged … but never acted on it"."""
    recording_frames: int = 6
    native_recording_requests: list[tuple[int, int, str]] = field(default_factory=list)
    """Successfully decoded native requests: (command, channel, station storage path)."""
    media_reply_code: int | None = None
    live_open_receipt_code: int = RECEIPT_TAKEN
    """The receipt a live open (1003) gets; non-zero streams nothing, as a HomeBase that
    cannot wake the camera (-204, about 12 s after the open, with ``live_open_receipt_delay``)."""
    live_open_receipt_delay: float = 0.0
    max_sessions: int | None = None
    """Sessions the station holds at most (a HomeBase 3: 9, a T8170: 4); a session
    punched past it makes the station CLOSE the longest-open other one. None: no limit."""
    send_ready: bool = True
    session_key: bytes = SESSION_KEY
    """The GCM session key a version-8 CONN_INIT carries: 32 bytes, printable on a
    HomeBase 3, not necessarily on other stations."""
    cipher_id: int = CIPHER_ID_P2P
    """The cipher CONN_INIT names (a HomeBase 3: 40; a T8170: 98). The fake unwraps with
    one key whatever the id; the cloud fake serves that key under any id."""
    receipt_len: int = RECEIPT_LEN
    """A receipt's body length (a T8170: ``STANDALONE_RECEIPT_LEN``); below 4, the code's
    first bytes."""
    receipt_channel: int | None = None
    """Subheader byte 2 of the receipts :meth:`send_receipt` sends without its own
    ``dev_type``; None: the last request's subheader channel, as a HomeBase echoes it."""
    conn_init_version: int = CONN_INIT_ECC_VERSION
    """The CONN_INIT reply's version (subheader byte 0). 8: the ECIES handshake and a GCM
    session. Any other (1, as a T8410): the RSA handshake, then every frame either way is
    AES-128-ECB under :data:`RSA_SESSION_KEY` (encryption type 2), receipts in clear."""
    conn_init_encryption: int = FRAME_PLAIN
    """The RSA CONN_INIT's encryption type (subheader byte 3): 0 clear, the 133 bytes the
    app reads as is; otherwise ECB under the static key, padded to 144."""
    conn_init_payload: bytes | None = None
    """The CONN_INIT reply's payload sent as is when set (cipher id included), under
    :attr:`conn_init_version` and :attr:`conn_init_encryption`; the session that follows is
    served as :attr:`conn_init_version` and :attr:`static_key_session` say."""
    static_key_session: bool = False
    """An RSA station whose session key is its static key: with :attr:`cipher_id` 0 its
    CONN_INIT carries no wrapped key (a T8200), otherwise it wraps the static key (a
    T84A1). Its sealed frames go out under encryption type 1."""
    station_encryption: int | None = None
    """Encryption type of an RSA station's sealed frames when set (0: clear); else 1 on a
    static-key session, 2 otherwise."""
    answer_encryption: int | None = None
    """Encryption type (subheader byte 3) of an RSA station's command receipts and ECB
    scalar results when set; else receipts 0 and results as :attr:`station_encryption`.
    The code stays clear at ``payload[0:4]``; the zero bytes after it go under the key
    the type names (1 the static key, 2 the session's key; whole blocks only)."""
    answer_tail: bytes | None = None
    """The bytes after a result code when set: an RSA station's, whatever the encryption
    type (a T8414 sends 128 that are not zero), and a GCM station's receipt (a camera
    that fills its data area)."""
    answer_conn_init: bool = True
    answer_params: bool = True
    params_cipher: int = FrameCipher.GCM
    """The cipher the parameter dump answers under (ECB: under the static key, encryption
    type 1 on an RSA session)."""
    state_cipher: int = FrameCipher.GCM
    """The cipher of the guard-mode report and alarm-tone frame a command makes the station
    send (ECB: under the static key, encryption type 1 on an RSA session)."""
    sub_blocks_after: float | None = None
    """Send the sub-device blocks this many seconds AFTER the station block (None: before)."""
    dump_extra: dict[str, Any] = field(default_factory=dict)
    """Further top-level keys of the station block's dump object (``db_bypass_str``, say)."""
    unhandled_commands: set[int] = field(default_factory=lambda: {1051})
    """Commands answered with receipt -108 and nothing else, as the real station answers
    ``DOWNLOAD_CANCEL`` (1051) and the ``GET_*`` commands."""
    refused_commands: dict[int, int] = field(default_factory=dict)
    """Command (a command object's, or a string command's frame type) → the non-zero
    receipt code it is answered with, applying nothing."""
    refused_scalars: dict[int, int] = field(default_factory=dict)
    """ECB scalar command → the non-zero result code it is answered with, applying nothing."""
    scalar_state_frames: bool = False
    """Before the result of an ECB scalar whose command is an alarm frame type (the light,
    1400), send that frame on the notify channel under the static key, its values all 0,
    as a HomeBase 3 does."""
    scalar_prelude: Callable[[int, int], None] | None = None
    """Called with ``(command, channel)`` right before the station answers an ECB scalar,
    to put other frames ahead of the result."""
    scalar_result_live_shape: bool = False
    """Answer an ECB scalar on a GCM session as a HomeBase 3 does: 132 bytes, encryption
    type 0, the code in clear followed by 128 zero bytes (default: 16 bytes)."""
    unanswered_commands: set[int] = field(default_factory=set)
    """Commands only acknowledged: no receipt, no reply, nothing applied (the transport
    ACK alone)."""
    mode_reports: bool = True
    """Send the guard-mode report (0x047F) after an arm changes the mode in force (a
    standalone T8414-class camera sends none)."""
    mode_in_dump: bool = True
    """Carry the guard mode (1224, 1151) in the parameter dump (a standalone T8414-class
    camera's dump lacks it)."""
    rejection_delay: float = 0.0
    """Seconds before a -108 receipt (the real station: 11 to 17 s)."""
    arm_result_delay: float = 0.0
    """Seconds an arm's receipt and result (0x0547 naming 1224, code 0) come after its
    mode report."""
    relayed_channels: set[int] = field(default_factory=set)
    """Channels of paired Wi-Fi cameras (a T8170) the station passes a 1350 command on to
    only when the subheader names the channel; under another subheader channel the
    command gets receipt -108 after :attr:`rejection_delay` and nothing else, as a
    HomeBase 3 answers a header-0 picture zoom (6203) for its T8170."""
    playback_end_delay: float | None = 0.05
    """Seconds after a playback's (1025) last frame before its end-of-playback frame (the
    real station: about 0.5 s); None sends none."""
    download_end_delay: float | None = 0.05
    """Seconds after a download's (1024) last frame before its end-of-download frame
    (0x0518 ``DOWNLOAD_FINISH``, empty); None sends none. A download gets no
    end-of-playback frame."""
    download_finish_early: int = 0
    """Send a download's end-of-download frame this many frames before its last one, the
    rest following it (frames still in flight when the end frame arrives)."""
    recording_pause: tuple[int, float] | None = None
    """``(frames, seconds)``: a recording pauses this long after that many frames, then
    sends the rest (a station stalling mid-download)."""
    recording_pause_in_frame: bool = False
    """The :attr:`recording_pause` falls between the first and the second record of the
    next frame (:attr:`pframe_parts`, :attr:`keyframe_parts`), not before it."""
    recording_stops_after: int | None = None
    """A recording stops after this many frames and sends no end frame (a station giving
    up mid-transfer)."""
    recording_codec_switch: int | None = None
    """A recording's video goes on in H.264 at :data:`MEDIA_SWITCHED_SIZE` from this many
    frames on (the next keyframe starts it), its records still labelled HEVC. Recordings of
    an S4 (T8172) were seen to change from HEVC to H.264 midway (stream sizes seen:
    2688x3040 HEVC, 960x1080 H.264)."""
    playback_end_cipher: int = FrameCipher.GCM
    """The end-of-playback frame's form: GCM-tagged with the clear 5-byte body, or
    :attr:`FrameCipher.ECB` for one block under the static key (encryption type 1), as a
    HomeBase 3 sends it (see :meth:`send_playback_end`)."""
    preset_points: list[dict[str, Any]] = field(
        default_factory=lambda: [
            {"index": i, "enable": int(i < 3), "zoom": 1, "isdefault": int(i == 0)}
            for i in range(10)
        ]
    )
    """A pan/tilt camera's slots, answered to a 6034 query (1700 wrapper) in a 1351 notify."""
    garage_moves: bool = False
    """Answer a door command (1700 / 7500) as a garage-door camera: apply its ``type`` to
    the door-state bits (param 7500 of the subheader's channel), then report them in a
    7500 notify after :attr:`garage_report_delay` seconds. False: receipt only, the
    command dropped."""
    garage_report_delay: float = 0.0
    locks: dict[int, FakeLock] = field(default_factory=dict)
    """Smart locks by channel: each answers the 1350 lock commands sent to its channel
    (:class:`~.locks.FakeLock`)."""
    quick_responses: dict[int, FakeQuickResponses] = field(default_factory=dict)
    """Doorbells with quick responses by channel: each answers the list query and the play
    sent to its channel in the eufy app's forms (:class:`~.quick_response.FakeQuickResponses`)."""
    quick_response_refused: list[str] = field(default_factory=list)
    """Why each quick-response request in a form the eufy app does not send was refused
    (nothing answered); a test that sends only the app's forms leaves it empty."""
    live_ends_unpinged_after: float | None = None
    """End a live stream when no 1139 ping arrived for this many seconds (a T8170: about
    10 s); None streams until stopped."""
    live_pause: tuple[int, float] | None = None
    """``(frames, seconds)``: a live stream pauses this long after that many frames, then
    goes on (a device's quiet gap)."""
    stop_receipt_delay: float | None = 0.0
    """Seconds before a live stop's (1004) receipt, bare or in a command object; None
    sends none. The device is still stopping until the receipt goes out."""
    live_open_lost_while_stopping: bool = False
    """A standalone live open (1700/1000) that arrives while a stop's receipt is pending
    gets its receipt after that one and streams nothing (a device still stopping)."""
    device_ping_every: float | None = None
    """Send each session a 1152 device ping (8 zero bytes on the notify channel) this often
    (seconds), the first with its CONN_INIT answer, as a T8420 does about every 25 s; None
    sends none."""
    device_ping_close_after: int = 3
    """CLOSE a session at its next ping once this many pings in a row went unanswered (no
    client 1152 since), as a T8420 does after three."""
    device_ping_reply_code: int | None = 0
    """The result code sent for the client's 1152 answer; None takes it without a result."""
    live_keyframe_sizes: list[tuple[int, int]] = field(default_factory=list)
    """``(width, height)`` of a live stream's n-th keyframe, the frames after it keeping
    its size; past the list its last entry. Empty: every frame is 3840x2160. A T8170's
    climb is 1280x720, then 1920x1080, then 2880x1616."""
    preset_pictures: dict[int, bytes] = field(default_factory=dict)
    """The JPEG each slot answers a 6097 read with; a slot with none answers an empty
    string, as the real camera does for an empty slot."""
    video_variant: VideoVariant = VideoVariant.RSA_PREFIX
    """How video records are protected (subheader bytes 0 and 3): RSA_PREFIX wraps the
    stream key into every keyframe, as a HomeBase 3; RSA_V3 and PLAIN send clear
    keyframes; ECC and E2E records are sent as their subheader names them, the body
    undecodable."""
    keyframe_flag: bool = True
    """Set the keyframe flag (header byte 4) on keyframes; False leaves it 0, so only
    the first NAL unit tells a keyframe."""
    keyframe_parts: int = 1
    """Send each RSA keyframe in this many records (:func:`media_keyframe_parts`)."""
    pframe_parts: int = 1
    """Send each P-frame in this many records (:func:`frame_parts`)."""
    audio_media_version: int = _AUDIO_MEDIA_VERSION
    """Audio subheader byte 0 (0: audio the app does not play)."""
    audio_stream_type: int = 0
    """Audio header byte 5 of a live or recorded stream: 0 AAC-LC, 7 AAC-ELD (the body
    stays :data:`MEDIA_AUDIO`)."""
    talkback_start_code: int | None = 0
    """The receipt code a talkback start (1005, or 1700 with ``commandType`` 1001) gets;
    None sends none."""
    talkback_stop_code: int | None = 0
    """The receipt code a talkback stop (1006, or 1700 with ``commandType`` 1002) gets;
    None sends none."""
    ecc_offer_ignored: bool = False
    """Answer an ECC key offer with :attr:`video_variant` records wrapped to a throwaway
    key, as a station without ECC media would; otherwise an ECC offer gets ECC records."""
    e2e_cipher_key: rsa.RSAPrivateKey | None = None
    """With :attr:`video_variant` E2E: seal video and audio for this owner cloud cipher's
    key (:class:`E2EMediaKey`); None sends the bodies clear (undecodable)."""
    e2e_media_version: int = 4
    """Subheader byte 0 of end-to-end encrypted records."""
    e2e_key_id: int = 2
    """Subheader byte 3 of end-to-end encrypted records: the key id (2-9 with version 4,
    or version 5: a cloud cipher; 10 or more with version 4: the user's PIN key)."""

    def __post_init__(self) -> None:
        self.static_key = static_key(self.serial, self.did)
        self._rsa_cipher_key: rsa.RSAPrivateKey | None = None
        self._peers: dict[tuple[str, int], _Peer] = {}
        self._alarm_test_ends: dict[int, asyncio.TimerHandle] = {}
        self.alarm_test_ended: list[int] = []
        """Channels whose alarm test the station reported ended, in order."""
        self._discovery: asyncio.DatagramTransport | None = None
        self._session: asyncio.DatagramTransport | None = None
        self.discovery_port = 0
        self.searches = 0
        self.conn_inits = 0
        self.client_closes = 0
        """Sessions a client ended with a PPPP CLOSE."""
        self.station_closes = 0
        """Sessions the station CLOSEd because :attr:`max_sessions` was exceeded."""
        self.max_live_cameras = 0
        """The most sessions that streamed live at the same time."""
        self.media_frames_sent = 0
        self.talkback_commands: list[tuple[int, int, bytes]] = []
        """``(frame type, camera channel, body)`` of every talkback start and stop received
        (1005 and 1006, or 1700 with ``commandType`` 1001 and 1002), in arrival order."""
        self.talkback_audio: list[tuple[int, bytes]] = []
        """``(camera channel, payload)`` of every AUDIO_FRAME a client sent."""
        self.param_queries = 0
        self._request_channel = 0
        self.opened_while_streaming: list[bool] = []
        """Per media open: whether an earlier stream was still sending to that session."""
        self.live_opens: list[int] = []
        """Per live open (1003): the camera channel it named in its subheader."""
        self._late_writes: list[tuple[int, int, int]] = []
        self._mode_in_force: str | None = None  # 1151 of a station whose dump lacks it
        """ECB writes taken under :attr:`ecb_apply_late`, applied at the next dump."""
        self.doorbell_payloads: list[dict[str, Any]] = []
        """Every 1700 body received (``{"commandType", "data"}``), in arrival order."""
        self.doorbell_subheaders: list[bytes] = []
        """The subheader of each 1700 frame in :attr:`doorbell_payloads`, in step."""
        self.preset_gotos: list[int] = []
        """The slot of every go-to-preset (1700 / 6035) received."""
        self.gotos_while_streaming: list[bool] = []
        """Per go-to-preset, in step with :attr:`preset_gotos`: whether a live stream of
        the channel it named was sending to that session when it arrived."""
        self.preset_queries_while_streaming: list[bool] = []
        """Per preset-slot query (1700 / 6034): whether a live stream of the channel it
        named was sending to that session when it arrived."""
        self.pan_tilts: list[int] = []
        """The ``rotate_type`` of every pan/tilt step (1700 / 6030) received."""
        self.preset_stores: list[int] = []
        """The slot of every preset store (1700 / 6032) received, applied or not."""
        self.preset_deletes: list[int] = []
        """The slot of every preset delete (1700 / 6033) received."""
        self.preset_picture_requests: list[int] = []
        """The slot of every preset-picture read (1700 / 6097) received."""
        self.default_preset_sets: list[tuple[int, int]] = []
        """Each default-preset write (1350 / 6242) received, as (index, settingstate)."""
        self.zoom_writes: list[float] = []
        """The ``dstZoom`` of every picture-zoom write (1350 / 6203) received."""
        self.bare_live_opens: list[tuple[bytes, bytes]] = []
        """Each bare 1003 live open received, as (subheader, decrypted body) unchanged."""
        self.bare_stops = 0
        """Bare 1004 stops received (a standalone device's live stop)."""
        self.bare_stop_frames: list[tuple[int, bytes]] = []
        """Each bare 1004 received, as (subheader channel, body)."""
        self.media_keys_offered: list[MediaKeyType] = []
        """The key type each media open offered (by its ``key`` length)."""
        self.live_open_payloads: list[dict[str, Any]] = []
        """The ``payload`` object of every 1003 received through a command object."""
        self.live_open_commands: list[dict[str, Any]] = []
        """Every 1003 command object received, without its ``payload``."""
        self.recording_commands: list[dict[str, Any]] = []
        """Every recording open (1024 / 1025) command object received, without its ``payload``."""
        self.stop_commands: list[dict[str, Any]] = []
        """Every 1004 stop received through a command object, without its ``payload``."""
        self.pings = 0
        """App 1139 pings received (empty 0x0473 frames)."""
        self.client_encryptions: set[int] = set()
        """Encryption types of the client's frames an RSA session took under its key."""
        self._last_ping = 0.0
        self.stop_receipts_sent = 0
        """Live stop (1004) receipts sent."""
        self.opens_while_stopping = 0
        """Live opens lost because a stop's receipt was pending
        (:attr:`live_open_lost_while_stopping`)."""
        self._stopping = False
        self._after_stop: list[Callable[[], None]] = []
        self.device_pings_sent = 0
        """1152 device pings sent (:attr:`device_ping_every`), every session together."""
        self.device_ping_replies = 0
        """The client's 1152 answers taken."""
        self.device_ping_closes = 0
        """Sessions CLOSEd for unanswered device pings (:attr:`device_ping_close_after`)."""

    @property
    def ecc_private_key_hex(self) -> str:
        return f"{self.ecc_private_key.private_numbers().private_value:064x}"

    @property
    def rsa_session(self) -> bool:
        """Whether this station answers with the RSA CONN_INIT (:attr:`conn_init_version`)."""
        return self.conn_init_version != CONN_INIT_ECC_VERSION

    @property
    def rsa_key(self) -> bytes:
        """An RSA session's AES-128 key: the static key or :data:`RSA_SESSION_KEY`."""
        return self.static_key if self.static_key_session else RSA_SESSION_KEY

    @property
    def _sealed_encryption(self) -> int:
        if self.station_encryption is not None:
            return self.station_encryption
        return FRAME_STATIC_ECB if self.static_key_session else FRAME_SESSION_ECB

    def _result_body(self, code: int, length: int, encryption: int) -> bytes:
        """An RSA station's command result: ``int32le code`` in clear, then
        :attr:`answer_tail` or ``length - 4`` zero bytes under ``encryption``'s key
        (whole blocks; the rest clear)."""
        tail = self.answer_tail
        if tail is None:
            tail = bytes(max(length - 4, 0))
            if encryption != FRAME_PLAIN:
                key = self.static_key if encryption == FRAME_STATIC_ECB else self.rsa_key
                aligned = len(tail) // 16 * 16
                tail = ecb_encrypt(key, tail[:aligned]) + tail[aligned:]
        return struct.pack("<i", code) + tail

    def _rsa_seal(self, plain: bytes) -> bytes:
        if self._sealed_encryption == FRAME_PLAIN:
            return plain
        return ecb_encrypt(self.rsa_key, plain)

    @property
    def _session_encryptions(self) -> frozenset[int]:
        """Encryption types of client frames an RSA session takes: 2, and on a
        static-key session 1 and 0 (clear) too."""
        if self.static_key_session:
            return frozenset({FRAME_SESSION_ECB, FRAME_STATIC_ECB, FRAME_PLAIN})
        return frozenset({FRAME_SESSION_ECB})

    @property
    def rsa_cipher_key(self) -> rsa.RSAPrivateKey:
        """The RSA-1024 key of the cipher an RSA CONN_INIT names (made on first use)."""
        if self._rsa_cipher_key is None:
            # The size the station's 128-byte CONN_INIT block fixes.
            self._rsa_cipher_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=1024,  # noqa: S505
            )
        return self._rsa_cipher_key

    @property
    def rsa_private_key_pem(self) -> str:
        """:attr:`rsa_cipher_key` as the cloud serves ``private_key``: PKCS#8 PEM."""
        return self.rsa_cipher_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()

    # ── sockets ──────────────────────────────────────────────────────────────

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        outer = self

        class _Discovery(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: tuple[str | int, int]) -> None:
                outer._on_discovery(data, (str(addr[0]), int(addr[1])))

        class _Session(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: tuple[str | int, int]) -> None:
                outer._on_session(data, (str(addr[0]), int(addr[1])))

        self._discovery, _ = await loop.create_datagram_endpoint(
            _Discovery, local_addr=("127.0.0.1", 0)
        )
        self._session, _ = await loop.create_datagram_endpoint(
            _Session, local_addr=("127.0.0.1", 0)
        )
        self.discovery_port = self._discovery.get_extra_info("sockname")[1]

    @property
    def session_port(self) -> int:
        """The loopback UDP port sessions run on (and punches arrive at); 0 before
        :meth:`start`."""
        return 0 if self._session is None else int(self._session.get_extra_info("sockname")[1])

    def stop(self) -> None:
        self._stop_media()
        for pending in self._alarm_test_ends.values():
            pending.cancel()
        self._alarm_test_ends.clear()
        for peer in self._peers.values():
            peer.stop_device_pings()
        for t in (self._discovery, self._session):
            if t is not None:
                t.close()

    def reset_session(self) -> None:
        """Forget every client session (without telling the clients)."""
        for peer in list(self._peers.values()):
            self._drop(peer)

    @property
    def sessions(self) -> int:
        """Client sessions currently open on the station."""
        return len(self._peers)

    @property
    def live_cameras(self) -> list[int]:
        """The camera channel of each session streaming live now, one entry per session."""
        return [
            p.live_camera
            for p in self._peers.values()
            if p.live_streaming and p.live_camera is not None
        ]

    # ── inbound ──────────────────────────────────────────────────────────────

    def _on_discovery(self, data: bytes, addr: tuple[str, int]) -> None:
        msg, _ = decode_packet(data)
        if msg != MsgType.LAN_SEARCH:
            return
        self.searches += 1
        if self.ignore_searches > 0:
            self.ignore_searches -= 1
            return
        # As the firmware: a search is answered from the session socket and leaves the
        # other sessions alone (a LAN probe, a second client). A search from a port that
        # already holds a session is that client starting over.
        if (peer := self._peers.get(addr)) is not None:
            self._drop(peer)
        if self._session is not None:
            self._session.sendto(encode_packet(MsgType.PUNCH_PKT, self.did.to_struct()), addr)

    def _on_session(self, data: bytes, addr: tuple[str, int]) -> None:
        msg, payload = decode_packet(data)
        peer = self._peers.get(addr)
        if peer is None:
            if msg != MsgType.PUNCH_PKT:
                return  # not a session's traffic
            # A client punching back opens a session; the others stay open up to
            # max_sessions, as on the real station.
            peer = self._peers[addr] = _Peer(addr)
            if self.answers_punch and self._session is not None:
                self._session.sendto(encode_packet(MsgType.PUNCH_PKT, self.did.to_struct()), addr)
            if self.max_sessions is not None and len(self._peers) > self.max_sessions:
                self.station_closes += 1
                victim = next(iter(self._peers.values()))
                self._sendto(victim, encode_packet(MsgType.CLOSE))
                self._drop(victim)
        token = _CURRENT_PEER.set(peer)
        try:
            self._on_peer_packet(peer, msg, payload)
        finally:
            _CURRENT_PEER.reset(token)

    def _on_peer_packet(self, peer: _Peer, msg: int, payload: bytes) -> None:
        if msg == MsgType.PUNCH_PKT:
            if self.send_ready:
                self._send(encode_packet(MsgType.P2P_RDY))
        elif msg == MsgType.ALIVE:
            self._send(encode_packet(MsgType.ALIVE_ACK))
        elif msg == MsgType.CLOSE:
            self.client_closes += 1
            self._drop(peer)
        elif msg == MsgType.DRW:
            if self.drop_first_drw:
                self.drop_first_drw = False
                return
            chunk = decode_drw(payload)
            self._send(encode_drw_ack(chunk.channel, [chunk.index]))
            decoder = peer.decoders.setdefault(chunk.channel, StreamDecoder())
            for frame in decoder.feed(chunk.index, chunk.data):
                self._on_frame(frame.type, frame.subheader, frame.payload)

    def _on_frame(self, ftype: int, subheader: bytes, payload: bytes) -> None:
        if ftype == FrameType.AUDIO_FRAME:
            self.talkback_audio.append((subheader[2], payload))
            return
        if ftype == FrameType.DEV_STATUS and not payload:
            self.pings += 1
            self._last_ping = asyncio.get_running_loop().time()
            return
        if ftype == FrameType.CONN_INIT:
            self.conn_inits += 1
            if self.answer_conn_init:
                self._answer_conn_init()
                self._start_device_pings()
        elif subheader[0] == FrameCipher.GCM and not self.rsa_session:
            self._on_session_frame(ftype, subheader, gcm_decrypt_command(self.session_key, payload))
        elif (
            self.rsa_session
            and subheader[0] == FrameCipher.ECB
            and subheader[3] in self._session_encryptions
        ):
            self.client_encryptions.add(subheader[3])
            plain = payload if subheader[3] == FRAME_PLAIN else ecb_decrypt(self.rsa_key, payload)
            if ftype in _SESSION_FRAME_TYPES:
                self._on_session_frame(ftype, subheader, plain)
            elif not self._on_talkback(ftype, subheader, plain):
                self._on_ecb(ftype, subheader, plain)
        elif subheader[0] == FrameCipher.ECB:
            body = ecb_decrypt(self.static_key, payload)
            self._on_ecb(ftype, subheader, body)

    def _answer_conn_init(self) -> None:
        """The CONN_INIT reply: ECIES (version 8, ECB under the static key, encryption
        type 1, as a HomeBase 3 sends it) or RSA (any other version)."""
        cipher_id = struct.pack("<I", self.cipher_id)
        if self.conn_init_payload is not None:
            body = self.conn_init_payload
            subheader = bytes([self.conn_init_version, 0, 0xFF, self.conn_init_encryption, 0, 0])
        elif not self.rsa_session:
            blob = ecies_encrypt(self.session_key, self.ecc_private_key.public_key())
            body = ecb_encrypt(self.static_key, cipher_id + blob)
            subheader = bytes([CONN_INIT_ECC_VERSION, 0, 0xFF, FRAME_STATIC_ECB, 0, 0])
        else:
            if self.static_key_session and self.cipher_id == 0:
                body = cipher_id + bytes(CONN_INIT_RSA_BLOB_LEN)  # no key: 132 bytes
            else:
                public = self.rsa_cipher_key.public_key()
                body = cipher_id + public.encrypt(self.rsa_key, padding.PKCS1v15()) + b"\x00"
            if self.conn_init_encryption != FRAME_PLAIN:
                body = ecb_encrypt(self.static_key, body)
            subheader = bytes([self.conn_init_version, 0, 0xFF, self.conn_init_encryption, 0, 0])
        self.send_frame(
            FrameType.CONN_INIT, body, cipher=subheader[0], channel=2, subheader=subheader
        )

    def _start_device_pings(self) -> None:
        """Start pinging the session being handled (:attr:`device_ping_every`)."""
        peer = _CURRENT_PEER.get()
        if self.device_ping_every is None or peer is None:
            return
        peer.stop_device_pings()
        peer.pings_unanswered = 0
        peer.pinger = asyncio.get_running_loop().create_task(
            self._ping_device(peer, self.device_ping_every)
        )

    async def _ping_device(self, peer: _Peer, every: float) -> None:
        """Send ``peer`` a 1152 every ``every`` seconds; CLOSE it once
        :attr:`device_ping_close_after` pings in a row went unanswered."""
        while True:
            if peer.pings_unanswered >= self.device_ping_close_after:
                self.device_ping_closes += 1
                peer.pinger = None
                self.send_close()
                return
            peer.pings_unanswered += 1
            self.device_pings_sent += 1
            self.send_frame(
                FrameType.DEVICE_PING,
                bytes(8),
                cipher=FrameCipher.ECB,
                channel=2,
                subheader=bytes([FrameCipher.ECB, 0, 0, FRAME_PLAIN, 0, 0]),
            )
            await asyncio.sleep(every)

    _PARAM_QUERY: ClassVar[bytes] = PARAM_QUERY_ALL
    """The parameter query's body on this station's link."""

    def _on_session_frame(self, ftype: int, subheader: bytes, plain: bytes) -> None:  # noqa: C901
        """A client frame under the session's cipher (GCM, or an RSA session's ECB)."""
        self.received_frame_headers.append((ftype, subheader[2]))
        self._request_channel = subheader[2]
        if self._on_talkback(ftype, subheader, plain):
            return
        if ftype == FrameType.PARAM_NOTIFY and plain.startswith(self._PARAM_QUERY):
            self.param_queries += 1
            for channel, command, value in self._late_writes:
                self.params.setdefault(channel, {})[command] = str(value)
            self._late_writes.clear()
            if not self.answer_params:
                return  # a deaf session: the link and handshake still work
            # As the real station: a receipt (code 0) on the request channel first,
            # then the dump on channel 2.
            self.send_receipt(FrameType.PARAM_NOTIFY, RECEIPT_TAKEN)
            self.send_param_dump(cipher=self.params_cipher)
        elif ftype == CMD_SET_ALL_ACTION:
            obj = decode_json_payload(plain)
            if obj is None:
                return
            self.mode_tables_received.append(obj)
            self._on_mode_table(obj, plain)
        elif ftype in _CONFIG_FRAMES:
            obj = decode_json_payload(plain)
            if obj is None:
                return
            self.config_frames_received.append((ftype, plain))
            self._on_config_frame(ftype, obj, plain)
        elif ftype in STRING_CMDS:
            self.string_dev_types.append(subheader[2])
            self._on_string_command(ftype, plain)
        elif ftype in _JSON_FRAMES:
            self.json_frames_received.append((ftype, subheader[2], plain))
            if ftype not in self.unanswered_commands:
                self.send_receipt(ftype, RECEIPT_TAKEN)
        elif ftype == FrameType.DOORBELL_PAYLOAD:
            obj = decode_json_payload(plain)
            if obj is None:
                return
            self.doorbell_payloads.append(obj)
            self.doorbell_subheaders.append(bytes(subheader))
            data = obj.get("data")
            kind = obj.get("commandType")
            if kind in (LIST_SUB_COMMAND, PLAY_COMMAND) or (
                kind == _LEGACY_PLAY and isinstance(data, dict) and "voiceID" in data
            ):
                self.quick_response_refused.append(
                    f"a quick response sent in the 1700 wrapper: {obj!r}"
                )
                return
            if kind == 1000 and self._stopping and self.live_open_lost_while_stopping:
                self.opens_while_stopping += 1
                self._after_stop.append(
                    lambda: self.send_receipt(FrameType.DOORBELL_PAYLOAD, RECEIPT_TAKEN)
                )
                return
            code = self.doorbell_receipt_code()
            self.send_receipt(FrameType.DOORBELL_PAYLOAD, code)
            if code == RECEIPT_TAKEN:
                self._on_doorbell_payload(obj, subheader)
        elif ftype == FrameType.START_REALTIME_MEDIA:
            self._on_bare_live_open(bytes(subheader), bytes(plain))
        elif ftype == FrameType.STOP_REALTIME_MEDIA:
            self.bare_stops += 1
            self.bare_stop_frames.append((subheader[2], plain))
            self._stop_receipt(FrameType.STOP_REALTIME_MEDIA)
            self._stop_live()
        elif ftype == CMD_SD_INFO:
            # The local-medium query: answer with a frame of the same type on
            # channel 0, three int32 (status, total, free), GCM-tagged but clear.
            self.sd_info_queries += 1
            answer = self.sd_info
            if answer is None and _garage_camera(self.serial, self.product_code):
                answer = SYNTHETIC_SD_INFO
            if answer is not None:
                body = struct.pack(f"<{len(answer)}i", *answer)
                subheader = bytes([FrameCipher.GCM, 0, 0, 0, 1, 0])
                self.send_frame(
                    CMD_SD_INFO, body, cipher=FrameCipher.GCM, channel=0, subheader=subheader
                )
        elif ftype == FrameType.CMD_TRANSFER:
            obj = decode_json_payload(plain)
            if obj is None:
                return  # not a JSON command: the real station ignores it too
            self.received.append(obj)
            self.received_header_channels.append(subheader[2])
            if obj.get("cmd") in (LIST_SUB_COMMAND, PLAY_COMMAND):
                self._on_quick_response_list(obj, subheader)
                return
            target = obj.get("mChannel")
            if obj.get("cmd") in self.unhandled_commands or (
                target in self.relayed_channels and subheader[2] != target
            ):
                self.send_receipt(
                    FrameType.CMD_TRANSFER, RECEIPT_NOT_HANDLED, delay=self.rejection_delay
                )
                return
            if (refused := self.refused_commands.get(obj.get("cmd", -1))) is not None:
                self.send_receipt(FrameType.CMD_TRANSFER, refused)
                return
            if obj.get("cmd") in self.unanswered_commands:
                return
            if obj.get("cmd") == 1003 and self.live_open_receipt_code != RECEIPT_TAKEN:
                # As a HomeBase that cannot wake the camera: no queue receipt, one
                # failure receipt later, no stream.
                self.live_opens.append(subheader[2])
                self.send_receipt(
                    FrameType.CMD_TRANSFER,
                    self.live_open_receipt_code,
                    delay=self.live_open_receipt_delay,
                )
                return
            # Assumed for a foreign account_id too: the receipt is the queue's, and
            # whether the real station sends one then is not known.
            if obj.get("cmd") == 1004:
                self._stop_receipt(FrameType.CMD_TRANSFER)
            else:
                delay = self.arm_result_delay if obj.get("cmd") == 1224 else 0.0
                self.send_receipt(FrameType.CMD_TRANSFER, RECEIPT_TAKEN, delay=delay)
            self._on_command(obj, subheader)

    def _move_garage_door(self, kind: int, channel: int) -> None:
        """Apply door command ``kind`` (0/1 close/open door 1, 2/3 door 2, 4/5 operate) to
        the channel's door-state bits and schedule their notify (no ``mChannel``, as a
        standalone garage camera's)."""
        block = self.params.setdefault(channel, {})
        bits = int(block.get(7500, "0"))
        door = 1 if kind in (0, 1, 4) else 2
        open_bit, closed_bit, unknown_bit = (1, 2, 16) if door == 1 else (4, 8, 32)
        opens = kind in (1, 3) or (kind in (4, 5) and not bits & open_bit)
        bits &= ~(open_bit | closed_bit | unknown_bit)
        bits |= open_bit if opens else closed_bit
        block[7500] = str(bits)
        notify = {"cmd": 7500, "payload": {"door_id": door, "type": bits, "notify_tag": "t"}}
        asyncio.get_running_loop().call_later(
            self.garage_report_delay, self.send_json, FrameType.NOTIFY_PAYLOAD, notify
        )

    def _on_bare_live_open(self, subheader: bytes, plain: bytes) -> None:
        """A bare 1003 live open: the channel (u32le), then a 256-character key and a NUL,
        or the channel alone, which is taken and streams nothing (no key to protect the
        stream for). An ECB body's zero padding is dropped first; any other body gets a
        -108 receipt."""
        plain = _ecb_unpadded(plain, 4 + BARE_OPEN_KEY_LEN + 1, 4)
        self.bare_live_opens.append((subheader, plain))
        self.live_opens.append(subheader[2])
        if len(plain) == 4:
            self.send_receipt(FrameType.START_REALTIME_MEDIA, RECEIPT_TAKEN)
            return
        if len(plain) != 4 + BARE_OPEN_KEY_LEN + 1 or plain[-1] != 0:
            self.send_receipt(FrameType.START_REALTIME_MEDIA, RECEIPT_NOT_HANDLED)
            return
        if self.live_open_receipt_code != RECEIPT_TAKEN:
            self.send_receipt(
                FrameType.START_REALTIME_MEDIA,
                self.live_open_receipt_code,
                delay=self.live_open_receipt_delay,
            )
            return
        self.send_receipt(FrameType.START_REALTIME_MEDIA, RECEIPT_TAKEN)
        key_hex = plain[4:-1].decode("ascii", errors="replace")
        self._start_media(key_hex, live=True, camera=subheader[2])

    def _streaming_to(self, channel: int) -> bool:
        """Whether a live stream of ``channel`` is sending to the current session."""
        peer = _CURRENT_PEER.get()
        return peer is not None and peer.live_streaming and peer.live_camera == channel

    def doorbell_receipt_code(self) -> int:
        """The code a 1700 receipt carries; override to reject one. A camera that is
        still moving answers 1 (busy), and a rejected command is never acted on."""
        return RECEIPT_TAKEN

    def _on_doorbell_payload(self, obj: dict[str, Any], subheader: bytes) -> None:
        """A standalone device's 1700 wrapper: live open, preset query, go-to and edits."""
        command, data = obj.get("commandType"), obj.get("data") or {}
        if command == 1000:
            self.live_opens.append(subheader[2])
            self._start_media(data["encryptkey"], live=True, camera=subheader[2])
        elif command == 7500:
            if self.garage_moves:
                self._move_garage_door(int(data["type"]), subheader[2])
        elif command == 6034:
            self.preset_queries_while_streaming.append(self._streaming_to(subheader[2]))
            self.send_json(
                FrameType.NOTIFY_PAYLOAD,
                {"cmd": 6034, "payload": {"points": self.preset_points}},
                channel=2,
            )
        elif command == 6035:
            self.preset_gotos.append(data["value"])
            self.gotos_while_streaming.append(self._streaming_to(subheader[2]))
        elif command == 6030:
            self.pan_tilts.append(int(data["rotate_type"]))
        elif command == 6032:
            index = int(data["value"])
            self.preset_stores.append(index)
            in_use = [p for p in self.preset_points if p.get("enable")]
            # the real camera receipts a store it cannot make: at most 5 slots
            if len(in_use) < MAX_PRESET_SLOTS or any(p["index"] == index for p in in_use):
                for point in self.preset_points:
                    if point.get("index") == index:
                        point["enable"] = 1
        elif command == 6033:
            index = int(data["value"])
            self.preset_deletes.append(index)
            for point in self.preset_points:
                if point.get("index") == index:
                    point["enable"] = 0
                    point["isdefault"] = 0
        elif command == 6097:
            index = int(data["value"])
            self.preset_picture_requests.append(index)
            picture = self.preset_pictures.get(index, b"")
            self.send_json(
                FrameType.NOTIFY_PAYLOAD,
                {
                    "cmd": 6097,
                    "payload": {
                        "index": index,
                        # an empty slot answers an empty string, not an error
                        "data": base64.urlsafe_b64encode(picture).decode().rstrip("="),
                    },
                },
                channel=2,
            )
        elif self.apply_settings and data and isinstance(command, int):
            # A setting recipe (a recorded wire template): the value of its
            # first value-carrying field lands on the subheader's channel under the
            # command type, so a parameter dump reads it back.
            value = data.get("value", next(iter(data.values())))
            self.params.setdefault(subheader[2], {})[command] = str(value)

    def _own_label(self) -> int | None:
        """The label of a standalone device's own dump block (the last of
        :attr:`own_labels`, else its cloud device type when the fake holds it); None for a
        hub."""
        if self.own_labels:
            return self.own_labels[-1]
        model = model_for_serial(self.serial)
        if model is None or connect_type(self.serial, self.serial) is not ConnectType.SINGLE:
            return None
        label = model.cloud_device_type
        return label if label in self.params else None

    def _own_blocks(self) -> list[int]:
        """The dump blocks that carry the station's own parameters (its guard mode).

        A HomeBase labels its own block 255. A standalone device labels its own block
        with its cloud device type (48 for a T8170), so an arm lands there too; 255 is
        written only when the fake holds it, or when there is no other block.
        """
        own = self._own_label()
        blocks: list[int] = [] if own is None else [own]
        if STATION_CHANNEL in self.params or not blocks:
            blocks.append(STATION_CHANNEL)
        for block in blocks:
            self.params.setdefault(block, {})
        return blocks

    def _arm(self, mode: int) -> bool:
        """Select ``mode``; False (nothing sent) when it is the mode already selected, as
        the real station is silent then. The report carries the mode in force, never 2."""
        if mode == self.guard_mode:
            return False
        self.guard_mode = mode
        active = self.schedule_mode if mode == 2 else mode
        before = self._mode_in_force
        if self.mode_in_dump:
            blocks = self._own_blocks()
            before = self.params[blocks[0]].get(1151)
            for block in blocks:
                self.params[block][1224] = str(mode)
                self.params[block][1151] = str(active)
        self._mode_in_force = str(active)
        if str(active) != before and self.mode_reports:
            self.send_alarm_mode(active, cipher=self.state_cipher)  # channel 2
        return True

    def _on_command(self, obj: dict[str, Any], subheader: bytes) -> None:  # noqa: C901
        if obj.get("account_id") != self.account_id:
            return  # the real station drops these without a word
        cmd = obj["cmd"]
        if cmd in LOCK_COMMANDS and (lock := self.locks.get(obj.get("mChannel", -1))) is not None:
            lock.on_command(self, cmd, obj)
            return
        if cmd == 1613:
            channel = obj.get("mChannel")
            if (
                channel in self.motion_test_channels
                and channel == subheader[2]
                and obj.get("mValue3") == 0
                and isinstance(payload := obj.get("payload"), dict)
                and set(payload) == {"channel", "transaction"}
                and payload["channel"] == channel
                and isinstance(payload["transaction"], str)
                and payload["transaction"].isdigit()
            ):
                self.send_json(
                    FrameType.NOTIFY_PAYLOAD,
                    {"cmd": 1612, "payload": {"workmode": 1}},
                    device_channel=channel,
                )
        elif cmd == 1224:
            if self._arm(obj["payload"]["mode_type"]):
                result = {"cmd": 1224, "code": self.reply_codes.get(1224, 0)}
                asyncio.get_running_loop().call_later(
                    self.arm_result_delay, self.send_json, FrameType.NOTIFY_PAYLOAD, result
                )
        elif cmd == 1308:
            path = obj["payload"][0]["file"]
            self.image_requests.append(path)
            if path not in self.images:
                return
            content = base64.urlsafe_b64encode(self.images[path]).decode().rstrip("=")
            reply: dict[str, Any] = {"content": content}
            if (file := self.image_reply_file.get(path, path)) is not None:
                reply["file"] = file
            delay = self.image_reply_delay.get(path, 0.0)
            if delay > 0:
                asyncio.get_running_loop().call_later(
                    delay, self._send_reply, FrameType.MEDIA_DOWNLOAD, reply
                )
            else:
                self._send_reply(FrameType.MEDIA_DOWNLOAD, reply)
        elif cmd == 6242:
            payload = obj.get("payload") or {}
            index, state = int(payload.get("index", 0)), int(payload.get("settingstate", 0))
            self.default_preset_sets.append((index, state))
            for point in self.preset_points:
                point["isdefault"] = int(point.get("index") == index)
        elif cmd == 6203:
            payload = obj.get("payload") or {}
            self.zoom_writes.append(float(payload.get("dstZoom", 0)))
            # the real camera echoes the write's fields, ECB on channel 2
            self.send_json(
                FrameType.NOTIFY_PAYLOAD,
                {"cmd": 6203, "mChannel": subheader[2], "payload": payload},
                channel=2,
                cipher=FrameCipher.ECB,
            )
        elif cmd == 1307:
            inner = obj.get("payload") or {}
            if inner.get("cmd") == 11001:
                self.send_storage(cipher=self.storage_reply_cipher)
            elif inner.get("cmd") == 11020 and self.disk_list is not None:
                listed: dict[str, Any] = {"cmd": 11020, "code": self.disk_list_code}
                if self.disk_list_code == 0:
                    listed["body"] = self.disk_list
                listed["transaction"] = inner.get("transaction")
                self.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1307, "payload": listed})
        elif cmd == 55000:
            if self.hub_storage is not None:
                self.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 55000, **self.hub_storage})
        elif cmd in (1003, 1024, 1025):
            if self.media_reply_code is not None:
                self.send_json(
                    FrameType.NOTIFY_PAYLOAD, {"cmd": cmd, "code": self.media_reply_code}
                )
                return
            peer = _CURRENT_PEER.get()
            self.opened_while_streaming.append(peer is not None and peer.streaming)
            # As the real station: the live camera is the subheader's channel byte, and a
            # recording's frames carry the channel the request names.
            camera = subheader[2] if cmd == 1003 else obj.get("mChannel", 0)
            if cmd == 1003:
                self.live_opens.append(camera)
                self.live_open_payloads.append(dict(obj["payload"]))
                self.live_open_commands.append({k: v for k, v in obj.items() if k != "payload"})
            else:
                self.recording_commands.append({k: v for k, v in obj.items() if k != "payload"})
            self._start_media(
                obj["payload"]["key"], live=cmd == 1003, camera=camera, download=cmd == 1024
            )
        elif cmd == 1004:
            self.stop_commands.append({k: v for k, v in obj.items() if k != "payload"})
            self._stop_live()
        elif cmd == 1306:
            inner = obj.get("payload") or {}
            if inner.get("cmd") == 10011:
                self._answer_history(inner)
            elif inner.get("cmd") == 10017:
                self._answer_local_events(inner)
            elif inner.get("cmd") == 10008:
                self._answer_history_dates(inner)
            elif inner.get("cmd") == 10013:
                self._answer_event_count(inner)
            else:
                self.send_json(FrameType.DB_SYNC, {"cmd": 1306, "data": json.dumps(self.rows)})
        elif cmd in (PARAM_TRACKING_CAMERAS, PARAM_TRACKING_GROUPS):
            # A list write (``param_list``): stored as the base64 of its compact JSON.
            payload = obj.get("payload")
            if self.apply_settings and isinstance(payload, list):
                text = json.dumps(payload, separators=(",", ":"))
                own = self.params.setdefault(STATION_CHANNEL, {})
                own[cmd] = base64.b64encode(text.encode()).decode("ascii")
            if self.reply_to_settings:
                self.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": cmd, "code": 0})
        else:
            payload = obj.get("payload")
            if self.apply_settings and isinstance(payload, dict) and "channel" in payload:
                value = next(v for k, v in payload.items() if k != "channel")
                reported = self.params.setdefault(payload["channel"], {})
                reported[cmd] = _stored_report(reported.get(cmd), payload, str(value))
            elif self.apply_settings and cmd in self.object_params and isinstance(payload, dict):
                text = json.dumps(request_params(obj), separators=(",", ":"))
                self.params.setdefault(obj.get("mChannel", subheader[2]), {})[cmd] = text
            if self.reply_to_settings:
                code = self.reply_codes.get(cmd, 0)
                self.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": cmd, "code": code})
            if cmd == CMD_SET_TONE_FILE and self.tone_frames and isinstance(payload, dict):
                seconds = int(payload.get("time_out", 0))
                start = (3, seconds) if seconds else (16, 0)
                self.send_alarm_frame(
                    FrameType.ALARM_TONE_NOTIFY, *start, channel=255, cipher=self.state_cipher
                )
                for siren in self.rule_sirens:
                    self.send_alarm_frame(
                        FrameType.SIREN_NOTIFY,
                        *((RULE_SIREN_TYPE, 0) if seconds else (0, 0)),
                        channel=siren,
                        cipher=self.state_cipher,
                    )
            if cmd in (*_ALARM_TEST_STARTS, *_ALARM_TEST_STOPS) and self.alarm_test_end is not None:
                end = self.alarm_test_end if cmd in _ALARM_TEST_STARTS else None
                self._alarm_test(int(obj.get("mChannel", subheader[2])), end)
            if cmd == CMD_SET_DEVS_TONE_FILE and self.siren_frames and isinstance(payload, dict):
                seconds = int(payload.get("time_out", 0))
                values = (int(payload.get("type", 0)), seconds) if seconds else (0, 0)
                self.send_alarm_frame(
                    FrameType.SIREN_NOTIFY,
                    *values,
                    channel=int(payload.get("channel", 0)),
                    cipher=self.state_cipher,
                )

    def _alarm_test(self, channel: int, end: float | None) -> None:
        """(Re)start the alarm test on ``channel`` to end in ``end`` seconds, or stop it
        (None; :attr:`alarm_test_end`)."""
        pending = self._alarm_test_ends.pop(channel, None)
        if pending is not None:
            pending.cancel()
        if end is not None:
            self._alarm_test_ends[channel] = asyncio.get_running_loop().call_later(
                end, self._end_alarm_test, channel
            )
        elif pending is not None:
            self._end_alarm_test(channel)

    def _end_alarm_test(self, channel: int) -> None:
        self._alarm_test_ends.pop(channel, None)
        self.alarm_test_ended.append(channel)
        self.send_alarm_frame(
            FrameType.SIREN_NOTIFY, 0, 0, channel=channel, cipher=self.state_cipher
        )

    def add_detection_recording(
        self,
        device_sn: str,
        started_at: datetime,
        seconds: float,
        *,
        record_id: int | None = None,
        listed_after: float = 0.0,
        camera_dir: int = 0,
    ) -> int:
        """A recording of ``device_sn`` that starts at ``started_at`` (aware) and runs
        ``seconds`` on the host's clock; returns its ``record_id``.

        The history lists it from ``listed_after`` seconds after its start on, with its
        end time growing with the clock until it is done (a running row), in the
        station's own shapes: on a HomeBase 3 (history verb 10011) a day-prefixed id and
        a ``/zx/…/….zxvideo`` path with a thumbnail, elsewhere (10017, a HomeBase 2) a
        plain id and a ``/media/mmcblk0p1/CameraNN/<stamp>.dat`` path. Times are written
        in the host's zone, as a station keeps local time. The growing end time is the
        fake's assumption: how a station writes a running row's ``end_time`` is not
        measured.
        """
        local = started_at.astimezone().replace(microsecond=0)
        stamp = local.strftime("%Y%m%d%H%M%S")
        number = len(self.running_recordings) + 90001
        directory = f"Camera{camera_dir:02d}"
        row: dict[str, Any] = {
            "device_sn": device_sn,
            "station_sn": self.serial,
            "start_time": local.strftime(_ROW_TIME),
            "frame_num": max(1, round(seconds * 15)),
        }
        if history_query_verb(self.serial) == DB_QUERY_HISTORY:
            folder = f"/zx/hdd_data0/{directory}/{stamp[:6]}/{stamp}"
            row["record_id"] = (
                record_id
                if record_id is not None
                else int(stamp[:8]) * HISTORY_RECORD_COUNTER + number % HISTORY_RECORD_COUNTER
            )
            row["storage_path"] = f"{folder}/{stamp}.zxvideo"
            row["thumb_path"] = f"{folder}/snapshort.jpg"
        else:
            row["record_id"] = record_id if record_id is not None else number
            row["storage_path"] = f"/media/mmcblk0p1/{directory}/{stamp}.dat"
        self.running_recordings.append(
            _RunningRecording(row, local, seconds, local + timedelta(seconds=listed_after))
        )
        return int(row["record_id"])

    def _history_rows(self) -> list[dict[str, Any]]:
        """:attr:`rows`, then every running recording listed by now."""
        now = datetime.now().astimezone()
        running = (recording.listed(now) for recording in self.running_recordings)
        return [*self.rows, *(row for row in running if row is not None)]

    def _answer_history(self, inner: dict[str, Any]) -> None:
        """A history page (10011), shaped and cut like the real station's.

        As observed live: a query returns rows of its ``start_date`` day only (a row
        without a date-prefixed ``record_id`` matches any day), newest first, at most
        ``count`` of them, from ``start_id`` down (that row included) when it is not 0.
        Rows nest under ``data[*].payload`` next to :attr:`history_side_tables`, and
        the reply names the inner verb, echoes the ``transaction`` and gives the page's
        newest and oldest ``record_id``.
        """
        query = inner.get("payload") or {}
        self.history_queries.append(dict(query))
        if self._history_unanswered():
            return
        day = str(query.get("start_date", ""))
        start_id = int(query.get("start_id") or 0)
        rows = sorted(
            (row for row in self._history_rows() if _record_day(row) in (None, day)),
            key=lambda row: _record_id(row) or 0,
            reverse=True,
        )
        if start_id:
            rows = [row for row in rows if (_record_id(row) or 0) <= start_id]
        page = rows[: int(query.get("count") or 30)]
        ids = [_record_id(row) or 0 for row in page]
        tables = [("history_record_info", page), *self.history_side_tables.items()]
        self.send_json(
            FrameType.DB_SYNC,
            {
                "cmd": 10011,
                "data": [{"payload": rows_, "table_name": name} for name, rows_ in tables],
                "start_id": ids[0] if ids else 0,
                "end_id": ids[-1] if ids else 0,
                "mIntRet": 0,
                "msg": "SUCCESSFUL",
                "table": "history_record_info",
                "transaction": inner.get("transaction"),
            },
        )

    def _answer_local_events(self, inner: dict[str, Any]) -> None:
        """A history page under the app's verb for a station other than the HomeBase 3
        family (10017), as declared from the app: rows of the ``start_date`` day (by
        their ``start_time`` when the ``record_id`` carries no day, as on a HomeBase 2),
        newest first, at most ``count``, older than the ``start_time`` cursor
        (``YYYYMMDDHHMMSS``; or up to it, :attr:`local_events_up_to_cursor`) when it
        is not ``"0"`` (a query naming devices in ``device_info`` is answered as
        :attr:`local_events_device_query` says). The reply is shaped like a 10011 page
        naming the verb, the shape a HomeBase 2 answers in (verification log)."""
        query = inner.get("payload") or {}
        self.history_queries.append(dict(query))
        if self._history_unanswered():
            return
        day = str(query.get("start_date", ""))
        cursor = str(query.get("start_time") or "0")
        devices = query.get("device_info")
        named = {d.get("device_sn") for d in devices or () if isinstance(d, dict)}
        answer = self.local_events_device_query if named else "ignore"
        rows = sorted(
            (
                row
                for row in self._history_rows()
                if _local_event_day(row) in (None, day)
                and answer != "none"
                and (answer == "ignore" or row.get("device_sn") in named)
            ),
            key=lambda row: _record_id(row) or 0,
            reverse=True,
        )
        if cursor != "0":
            up_to = self.local_events_up_to_cursor
            rows = [
                row
                for row in rows
                if _cursor_time(row) < cursor or (up_to and _cursor_time(row) == cursor)
            ]
        page = rows[: int(query.get("count") or 20)]
        tables = [("history_record_info", page), *self.history_side_tables.items()]
        self.send_json(
            FrameType.DB_SYNC,
            {
                "cmd": 10017,
                "data": [{"payload": rows_, "table_name": name} for name, rows_ in tables],
                "mIntRet": 0,
                "msg": "SUCCESSFUL",
                "table": "history_record_info",
                "transaction": inner.get("transaction"),
            },
        )

    def _history_unanswered(self) -> bool:
        """Whether this history query is left unanswered (:attr:`history_ignored`)."""
        if self.history_ignored <= 0:
            return False
        self.history_ignored -= 1
        return True

    def _answer_history_dates(self, inner: dict[str, Any]) -> None:
        """The 10008 calendar reply, with the requested transaction echoed."""
        self.history_date_queries.append(inner)
        if not self.history_dates_answer:
            return
        code = self.history_dates_reply_code
        items = self.history_date_items if code == 0 else []
        self._send_reply(
            FrameType.DB_SYNC,
            {
                "cmd": 10008,
                "table": "history_record_info",
                "transaction": inner.get("transaction"),
                "mIntRet": code,
                "msg": P2P_ERROR_CODES.get(code, ""),
                "count": len(items),
                "data": items,
            },
        )

    def _answer_event_count(self, inner: dict[str, Any]) -> None:
        """An event-count reply (10013): one item per device of :attr:`event_summaries`,
        shaped like the T8170's; the first :attr:`event_count_ignored` queries get none."""
        self.event_count_queries += 1
        if self.event_count_queries <= self.event_count_ignored:
            return
        code = self.event_count_reply_code
        items: list[dict[str, Any]] = []
        if code == 0 and self.event_count_queries > self.event_count_empty:
            for sn, payload in self.event_summaries.items():
                item: dict[str, Any] = {
                    "device_sn": "" if self.event_count_unnamed else sn,
                    "payload": dict(payload),
                }
                if sn in self.event_summary_sensor_ids:
                    item["sensor_id"] = self.event_summary_sensor_ids[sn]
                items.append(item)
        self._send_reply(
            FrameType.DB_SYNC,
            {
                "data": items,
                "transaction": inner.get("transaction"),
                "table": "history_record_info",
                "cmd": 10013,
                "mIntRet": code,
                "version": "1.3.0.1",
                "msg": P2P_ERROR_CODES.get(code, ""),
            },
        )

    def _send_reply(self, ftype: int, obj: dict[str, Any]) -> None:
        """A database or still reply: GCM, or clear JSON under the ECB tag with
        :attr:`clear_replies`."""
        if self.clear_replies:
            self.send_frame(ftype, json.dumps(obj).encode(), cipher=FrameCipher.ECB, channel=1)
        else:
            self.send_json(ftype, obj)

    def _on_mode_table(self, obj: dict[str, Any], plain: bytes) -> None:
        """As the live station: a receipt of the request's own type on channel 0 (no
        0x0547), and the table applied — each listed device's action, each count-down's
        delay into the channels it lists, every other value left as it was; or, with
        :attr:`mode_table_store`, the body stored in the mode's param. A device that is its
        own station is taken to do the same with its own entry (not seen on hardware)."""
        if obj.get("account_id") != self.account_id:
            return  # the real station drops these without a word
        code = self.mode_table_receipt_code
        if code == 0 and self.apply_settings and self.mode_table_store is not None:
            param = self.mode_table_store.get(obj.get("mode_id", -1))
            if param is not None:
                stored = base64.b64encode(plain).decode("ascii")
                self.stored_config[param] = stored
                own = self.params.setdefault(STATION_CHANNEL, {})
                if param in own:
                    own[param] = stored
        elif code == 0 and self.apply_settings:
            own_label = self._own_label()
            relabel = {} if own_label is None else {self.own_channel: own_label}
            for channel, values in applied_params(obj).items():
                label = relabel.get(channel, channel)
                block = self.params.setdefault(label, {})
                block.update(
                    {param: self._reported(param, value) for param, value in values.items()}
                )
        self.send_receipt(CMD_SET_ALL_ACTION, code)

    def _reported(self, param: int, value: int) -> str:
        """``value`` as the station reports a 1255 write's ``param`` (:attr:`signed_actions`)."""
        action = MODE_TABLE_PARAMS.get(param, (None, None))[1] is ModeTableField.ACTION
        if self.signed_actions and action and 128 <= value < 256:
            value -= 256
        return str(value)

    def _on_config_frame(self, ftype: int, obj: dict[str, Any], plain: bytes) -> None:
        """As the app's mode-list and schedule writes are answered: a receipt of the
        request's type on channel 0 and the body stored as sent, base64."""
        if obj.get("account_id") != self.account_id:
            return  # dropped without a word, as a foreign 1255
        code = self.config_receipt_code
        if code in (0, None) and self.apply_settings:
            stored = base64.b64encode(plain).decode("ascii")
            self.stored_config[ftype] = stored
            own = self.params.setdefault(STATION_CHANNEL, {})
            if ftype in own:
                own[ftype] = stored
        if code is not None:
            self.send_receipt(ftype, code)

    def _on_string_command(self, ftype: int, plain: bytes) -> None:
        """As a T8170: a string command (1215) of the owner is stored verbatim on the
        channel its body names and answered with receipt 0; another account's gets
        -104 and changes nothing."""
        try:
            channel, value, account = decode_string_command_body(plain)
        except (ValueError, UnicodeDecodeError):
            self.send_receipt(ftype, RESULT_INVALID_ACCOUNT)
            return
        self.string_commands_received.append((ftype, channel, value))
        self.string_numbers.append(string_command_number(plain))
        code = 0 if account == self.account_id else RESULT_INVALID_ACCOUNT
        code = self.refused_commands.get(ftype, code)
        if code == 0 and self.apply_settings:
            self.params.setdefault(channel, {})[ftype] = value
        self.send_receipt(ftype, code)

    def _on_quick_response_list(self, obj: dict[str, Any], subheader: bytes) -> None:
        """A 1350 quick-response request: the list query in the eufy app's form gets a
        receipt and the doorbell's list in a 1351 notify; any other form is refused."""
        target = obj.get("mChannel")
        doorbell = self.quick_responses.get(target) if isinstance(target, int) else None
        if doorbell is None:
            self.quick_response_refused.append(
                f"cmd {obj.get('cmd')} to channel {target!r}, which has no quick responses"
            )
            return
        problem = None
        if obj.get("cmd") != LIST_SUB_COMMAND:
            problem = "a quick-response play sent as a 1350 command"
        elif obj.get("account_id") != self.account_id:
            problem = "a list query of another account"
        elif subheader[2] != doorbell.channel & 0xFF:
            problem = f"a list query to channel {target} under header channel {subheader[2]}"
        elif request_params(obj) != {} or not str(obj["payload"].get("transaction", "")).isdigit():
            problem = f"a list query with data {obj.get('payload')!r}"
        if problem is not None:
            self.quick_response_refused.append(problem)
            return
        doorbell.queries += 1
        for ftype, code in doorbell.prelude_receipts:
            self.send_receipt(ftype, code)
        self.send_receipt(FrameType.CMD_TRANSFER, doorbell.list_receipt_code)
        if doorbell.list_receipt_code != RECEIPT_TAKEN or not doorbell.answer_list:
            return
        header = doorbell.channel & 0xFF
        for extra in doorbell.prelude:
            self.send_json(FrameType.NOTIFY_PAYLOAD, extra, device_channel=header)
        answer: dict[str, Any] = {"cmd": LIST_SUB_COMMAND}
        named = doorbell.answer_channel
        if named is not None:
            answer["mChannel"] = doorbell.channel if named == "own" else named
        answer["payload"] = {"voice_list": doorbell.voice_list}
        self.send_json(FrameType.NOTIFY_PAYLOAD, answer, device_channel=header)

    def _on_quick_response_play(
        self, channel: int, body: bytes, value: int, code: int
    ) -> int | None:
        """An ECB 1706 play: the result code to answer with (the doorbell's, after the
        account check), or None when refused: a channel without quick responses, or a
        body naming another channel than the header."""
        doorbell = self.quick_responses.get(channel)
        named = struct.unpack_from("<I", body, 0)[0]
        if doorbell is None:
            self.quick_response_refused.append(f"a play to channel {channel}, which has none")
            return None
        if named != channel:
            self.quick_response_refused.append(
                f"a play naming channel {named} under header channel {channel}"
            )
            return None
        doorbell.plays.append(value)
        return doorbell.play_code if code == 0 else code

    @staticmethod
    def _talkback_command(ftype: int, plain: bytes) -> int | None:
        """The talkback command a client frame carries (1005, 1006, or the 1700
        ``commandType`` 1001 or 1002); None for any other frame."""
        if ftype != FrameType.DOORBELL_PAYLOAD:
            return ftype if ftype in _TALKBACK_FRAMES else None
        obj = decode_json_payload(plain)
        command = None if obj is None else obj.get("commandType")
        return command if isinstance(command, int) and command in _TALKBACK_COMMAND_TYPES else None

    def _on_talkback(self, ftype: int, subheader: bytes, plain: bytes) -> bool:
        """Record and answer a talkback start or stop on its camera's channel; False for
        any other frame."""
        command = self._talkback_command(ftype, plain)
        if command is None:
            return False
        camera = subheader[2]
        self.talkback_commands.append((ftype, camera, bytes(plain)))
        code = self.talkback_stop_code if command in _TALKBACK_STOPS else self.talkback_start_code
        if code is not None:
            self.send_receipt(ftype, code, dev_type=camera)
        return True

    def _on_ecb(self, ftype: int, subheader: bytes, body: bytes) -> None:
        if ftype in (CMD_DOWNLOAD_VIDEO, CMD_RECORD_VIEW):
            # Native 10017-station media: five zero bytes then two 128-byte strings.
            # The static-key ECB frame carries NO per-open media key. The station
            # wraps its stream key to the existing owner account's ECC public key.
            if len(body) < 261 or body[:5] != bytes(5):
                return
            try:
                path = body[5:133].split(b"\0", 1)[0].decode("ascii")
                owner = body[133:261].split(b"\0", 1)[0].decode("ascii")
            except UnicodeDecodeError:
                return
            if owner != self.account_id:
                return
            self.native_recording_requests.append((ftype, subheader[2], path))
            numbers = self.ecc_private_key.public_key().public_numbers()
            self._start_media(
                f"{numbers.x:064x}{numbers.y:064x}",
                live=False,
                camera=subheader[2],
                download=ftype == CMD_DOWNLOAD_VIDEO,
            )
            return
        channel = subheader[2]
        # [channel][value][account]; a channel-value command carries no account
        offset = 4 if ftype in ECB_CHANNEL_VALUE_CMDS or ftype in CHANNEL_VALUE_CMDS else 0
        value = struct.unpack_from("<I", body, offset)[0]
        account = body[offset + 4 : offset + 132].split(b"\x00", 1)[0].decode()
        self.ecb_received.append((ftype, channel, value))
        self.ecb_bodies.append(bytes(body))
        self.ecb_encryptions.append(subheader[3])
        code = (
            0
            if ftype in CHANNEL_VALUE_CMDS or account == self.account_id
            else RESULT_INVALID_ACCOUNT
        )
        code = self.refused_scalars.get(ftype, code)
        if ftype == PLAY_COMMAND:
            answer = self._on_quick_response_play(channel, body, value, code)
            if answer is None:
                return
            code = answer
        elif ftype == FrameType.DEVICE_PING:
            self.device_ping_replies += 1
            if (peer := _CURRENT_PEER.get()) is not None:
                peer.pings_unanswered = 0
            if self.device_ping_reply_code is None:
                return
            code = code or self.device_ping_reply_code
        elif self.ecb_apply_late and code == 0:
            self._late_writes.append((channel, ftype, value))
            return  # taken, never answered: the session reports it as not acted on
        if code == 0 and ftype == 1610 and channel in self.motion_test_channels:
            if value == 0:
                self.send_json(
                    FrameType.NOTIFY_PAYLOAD,
                    {"cmd": 1612, "payload": {"workmode": 0}},
                    device_channel=channel,
                )
        elif code == 0 and ftype == 1224:
            self._arm(value)
        elif code == 0 and self.apply_settings and ftype != FrameType.DEVICE_PING:
            self.params.setdefault(channel, {})[ftype] = str(value)
        result = struct.pack("<i", code) + b"\x00" * 12
        if self.scalar_state_frames and (count := ALARM_FRAME_VALUES.get(ftype)) is not None:
            self.send_alarm_frame(ftype, *[0] * count, channel=channel, cipher=FrameCipher.ECB)
        if self.scalar_prelude is not None:
            self.scalar_prelude(ftype, channel)
        if self.rsa_session:  # tagged like every frame, the code in clear
            encryption = self.answer_encryption
            if encryption is None:
                encryption = self._sealed_encryption
            subheader = bytes([FrameCipher.ECB, 0, 0xFF, encryption, 0, 0])
            result = self._result_body(code, len(result), encryption)
            self.send_frame(ftype, result, cipher=FrameCipher.ECB, subheader=subheader)
        elif self.scalar_result_live_shape:
            subheader = bytes([FrameCipher.ECB, 0, channel, FRAME_PLAIN, 0, 0])
            result = struct.pack("<i", code) + bytes(128)
            self.send_frame(ftype, result, cipher=FrameCipher.ECB, subheader=subheader)
        else:
            self.send_frame(ftype, result, cipher=FrameCipher.ECB)

    # ── media ────────────────────────────────────────────────────────────────

    @property
    def streaming(self) -> bool:
        """Whether any stream (live or recording) is still sending frames, to any session."""
        return any(peer.streaming for peer in self._peers.values())

    def _start_media(
        self, key_hex: str, *, live: bool, camera: int, download: bool = False
    ) -> None:
        peer = _CURRENT_PEER.get()
        if peer is None:
            return
        ecc: EccMediaKey | None = None
        if len(key_hex) == 2 * 64:
            self.media_keys_offered.append(MediaKeyType.ECC)
            if self.ecc_offer_ignored:
                public = rsa.generate_private_key(65537, 1024).public_key()  # noqa: S505
            else:
                ecc = EccMediaKey.for_offer(key_hex)
                public = None
        else:
            self.media_keys_offered.append(MediaKeyType.RSA)
            public = rsa.RSAPublicNumbers(65537, int(key_hex, 16)).public_key()
        loop = asyncio.get_running_loop()
        if live:
            peer.stop_live()
            peer.live = loop.create_task(self._stream(public, None, MEDIA_PFRAME, camera, ecc=ecc))
            peer.live_camera = camera
            self.max_live_cameras = max(self.max_live_cameras, len(self.live_cameras))
        else:
            task = loop.create_task(
                self._stream(
                    public,
                    self.recording_frames,
                    MEDIA_RECORDING_PFRAME,
                    camera,
                    ecc=ecc,
                    download=download,
                )
            )
            peer.recordings.add(task)
            task.add_done_callback(peer.recordings.discard)

    def _stop_receipt(self, ftype: int) -> None:
        """A live stop's receipt after :attr:`stop_receipt_delay`; the device is stopping
        until it goes out (for ever when the delay is None)."""
        self._stopping = True
        if self.stop_receipt_delay is None:
            return

        def done() -> None:
            self.stop_receipts_sent += 1
            self.send_receipt(ftype, RECEIPT_TAKEN)
            self._stopping = False
            pending, self._after_stop = self._after_stop, []
            for action in pending:
                action()

        asyncio.get_running_loop().call_later(self.stop_receipt_delay, done)

    def _stop_live(self) -> None:
        if (peer := _CURRENT_PEER.get()) is not None:
            peer.stop_live()

    def _stop_media(self) -> None:
        for peer in self._peers.values():
            peer.stop_media()

    async def _stream(
        self,
        public: rsa.RSAPublicKey | None,
        count: int | None,
        pframe: bytes,
        camera: int,
        *,
        ecc: EccMediaKey | None = None,
        download: bool = False,
    ) -> None:
        # ``public`` None: an ECC stream, every record sealed with ``ecc``.
        e2e = (
            E2EMediaKey.for_cipher(self.e2e_cipher_key.public_key())
            if self.video_variant is VideoVariant.E2E and self.e2e_cipher_key is not None
            else None
        )
        stream_key = os.urandom(16)  # one AES key per stream
        keyframes = (
            media_keyframe_parts(public, stream_key, self.keyframe_parts)
            if public is not None and self.video_variant is VideoVariant.RSA_PREFIX
            else [MEDIA_KEYFRAME]
        )
        # Joined mid-GOP, like a real stream: a P-frame comes before the first keyframe.
        clock = MEDIA_CLOCK_START
        self.send_video(pframe, keyframe=False, camera=camera, timestamp_ms=clock, ecc=ecc, e2e=e2e)
        sent = 0
        loop = asyncio.get_running_loop()
        self._last_ping = max(self._last_ping, loop.time())
        sizes = self.live_keyframe_sizes if count is None else []
        size = (MEDIA_WIDTH, MEDIA_HEIGHT)
        finish_at = None if count is None else max(0, count - self.download_finish_early)
        while count is None or sent < count:
            if download and sent == finish_at and self.download_end_delay is not None:
                self.send_download_finish()  # ahead of frames still to come
            if count is not None and sent == self.recording_stops_after:
                return  # as a station giving up: no more frames, no end frame
            pause = (
                self.recording_pause[1]
                if count is not None and self.recording_pause and sent == self.recording_pause[0]
                else None
            )
            if pause is not None and not self.recording_pause_in_frame:
                await asyncio.sleep(pause)
            if count is None and self.live_pause and sent == self.live_pause[0]:
                await asyncio.sleep(self.live_pause[1])
            if (
                count is None
                and self.live_ends_unpinged_after is not None
                and loop.time() - self._last_ping > self.live_ends_unpinged_after
            ):
                return  # as a T8170: an unpinged live stream just stops
            is_key = sent % MEDIA_GOP == 0
            if is_key and sizes:
                size = sizes[min(sent // MEDIA_GOP, len(sizes) - 1)]
            switch = self.recording_codec_switch
            if count is not None and switch is not None and sent == switch:
                size, pframe = MEDIA_SWITCHED_SIZE, MEDIA_H264_PFRAME
                keyframes = (
                    media_keyframe_parts(
                        public,
                        stream_key,
                        self.keyframe_parts,
                        MEDIA_H264_KEYFRAME,
                        wrapped=keyframes[0][: public.key_size // 8],
                    )
                    if public is not None and self.video_variant is VideoVariant.RSA_PREFIX
                    else [MEDIA_H264_KEYFRAME]
                )
            clock += MEDIA_FRAME_MS
            parts = keyframes if is_key else frame_parts(pframe, self.pframe_parts)
            for n, body in enumerate(parts):
                if n == 1 and pause is not None and self.recording_pause_in_frame:
                    await asyncio.sleep(pause)
                self.send_video(
                    body,
                    keyframe=is_key,
                    camera=camera,
                    counter=sent + 1,
                    timestamp_ms=clock,
                    width=size[0],
                    height=size[1],
                    ecc=ecc,
                    e2e=e2e,
                )
            audio = audio_record(
                MEDIA_AUDIO,
                counter=sent + 1,
                timestamp_ms=clock,
                stream_type=self.audio_stream_type,
            )
            if e2e is not None:
                audio_subheader = _media_subheader(camera, self.e2e_media_version, self.e2e_key_id)
                audio = e2e_audio_record(audio, e2e)
            else:
                audio_subheader = _media_subheader(
                    camera, self.audio_media_version if ecc is None else _ECC_MEDIA_VERSION
                )
                audio = audio if ecc is None else ecc_audio_record(audio, ecc)
            self.send_frame(
                FrameType.AUDIO_FRAME, audio, cipher=0, channel=1, subheader=audio_subheader
            )
            sent += 1
            self.media_frames_sent = sent
            await asyncio.sleep(MEDIA_INTERVAL)
        if download:
            if self.download_end_delay is not None and finish_at == count:
                await asyncio.sleep(self.download_end_delay)
                self.send_download_finish()
        elif self.playback_end_delay is not None:
            await asyncio.sleep(self.playback_end_delay)
            self.send_playback_end()

    def send_download_finish(self) -> None:
        """The frames a station sends after a 1024 download, on DRW channel 2: ``0x0517``
        (one 16-byte block under the static key, not read by the client), then the
        end-of-download frame ``DOWNLOAD_FINISH`` (0x0518), empty, ECB-tagged with
        encryption type 0."""
        self.send_frame(
            0x0517,
            self._static_ecb(bytes(16)),
            cipher=FrameCipher.ECB,
            channel=2,
            subheader=bytes([FrameCipher.ECB, 0, 0xFF, FRAME_STATIC_ECB, 0, 0]),
        )
        self.send_frame(
            FrameType.DOWNLOAD_FINISH,
            b"",
            cipher=FrameCipher.ECB,
            channel=2,
            subheader=bytes([FrameCipher.ECB, 0, 0xFF, FRAME_PLAIN, 0, 0]),
        )

    def send_playback_end(self, value: int = PLAYBACK_ENDED, *, cipher: int | None = None) -> None:
        """Send :meth:`playback_end_frame` on DRW channel 2, as the live station."""
        frame = self.playback_end_frame(value, cipher=cipher)
        self.send_frame(
            frame.type,
            frame.payload,
            cipher=frame.subheader[0],
            channel=2,
            subheader=frame.subheader,
        )

    def playback_end_frame(
        self, value: int = PLAYBACK_ENDED, *, cipher: int | None = None
    ) -> Frame:
        """The end-of-playback frame: ``RECORD_PLAY_CTRL`` (0x0402) carrying ``value``, in
        the form ``cipher`` names (default :attr:`playback_end_cipher`): GCM-tagged with the
        clear body ``value 00 00 00 00``, or that body zero-padded to one AES block under the
        static key (cipher tag 01, encryption type 1)."""
        body = struct.pack("<IB", value, 0)
        cipher = self.playback_end_cipher if cipher is None else cipher
        if cipher == FrameCipher.ECB:
            body = self._static_ecb(body.ljust(16, b"\0"))
            subheader = bytes([cipher, 0, 0xFF, FRAME_STATIC_ECB, 0, 0])
        else:
            subheader = bytes([cipher, 0, 0xFF, cipher, 0, 0])
        return Frame(type=FrameType.RECORD_PLAY_CTRL, subheader=subheader, payload=body)

    def send_video(
        self,
        body: bytes,
        *,
        keyframe: bool,
        camera: int = 0,
        counter: int = 0,
        timestamp_ms: int = 0,
        width: int = MEDIA_WIDTH,
        height: int = MEDIA_HEIGHT,
        ecc: EccMediaKey | None = None,
        e2e: E2EMediaKey | None = None,
    ) -> None:
        """A video record of the camera on channel ``camera`` (subheader byte 2), tagged
        per :attr:`video_variant`, sealed as an ECC record with ``ecc`` or as an
        end-to-end encrypted one with ``e2e``."""
        if e2e is not None:
            ecc = None  # an end-to-end encrypted recording is sealed for its own key
        variant = self.video_variant if ecc is None else VideoVariant.ECC
        if variant is VideoVariant.E2E:
            version, encrypted = self.e2e_media_version, self.e2e_key_id
        else:
            key_flags, p_flags = _VIDEO_SUBHEADER_FLAGS[variant]
            version, encrypted = key_flags if keyframe else p_flags
        record = video_record(
            body,
            keyframe=keyframe and self.keyframe_flag,
            counter=counter,
            timestamp_ms=timestamp_ms,
            width=width,
            height=height,
        )
        if e2e is not None:
            record = e2e_video_record(record, e2e)
        self.send_frame(
            FrameType.VIDEO_FRAME,
            record if ecc is None else ecc_video_record(record, ecc),
            cipher=0,
            channel=1,
            subheader=_media_subheader(camera, version, encrypted),
        )

    # ── outbound ─────────────────────────────────────────────────────────────

    def send_param_dump(self, *, cipher: int = FrameCipher.GCM) -> None:
        def send_block(*labels: int) -> None:
            params = [
                {"dev_type": dev_type, "param_type": pid, "param_value": value}
                for dev_type in labels
                for pid, value in self.params.get(dev_type, {}).items()
                if pid not in self.cloud_only_params
            ]
            body = {"params": params, "main_sw_version": "3.8.7.4"}
            if STATION_CHANNEL in labels:
                body.update(self.dump_extra)
            self.send_json(FrameType.PARAM_NOTIFY, body, cipher=cipher)

        if self.own_labels:
            send_block(*self.own_labels)
        rest = self.params.keys() - set(self.own_labels)
        subs = [d for d in sorted(rest) if d != 255]
        # A standalone device can have no 255 block: its one block is labelled its device type.
        own = [255] if 255 in rest else []
        if self.sub_blocks_after is None:
            for dev_type in [*subs, *own]:  # station block last
                send_block(dev_type)
            return
        for dev_type in own:
            send_block(dev_type)
        loop = asyncio.get_running_loop()
        for dev_type in subs:
            loop.call_later(self.sub_blocks_after, send_block, dev_type)

    def push_camera_event(
        self,
        event_type: int = 3102,
        *,
        cipher: int = FrameCipher.GCM,
        unique_id: str | None = None,
        session_id: str | None = None,
        trigger_time: int = 1_700_000_000_000,
    ) -> None:
        """An unsolicited camera event (cmd 2037) from the synthetic camera, under ``cipher``.

        ``unique_id`` and ``session_id`` go into the payload when given (a HomeBase 3 sends
        a doorbell press under its recording's ``unique_id`` with the press's own
        ``session_id``); ``trigger_time`` is the event time in epoch ms.
        """
        inner: dict[str, Any] = {
            "msg_type": 18,
            "event_type": event_type,
            "device_sn": SYNTHETIC.camera_sn,
            "channel": 0,
            "name": "Front",
            "trigger_time": trigger_time,
            "rec_content": [
                {
                    "device_sn": SYNTHETIC.camera_sn,
                    "thumb_path": "/zx/thumb.jpg",
                    "storage_path": "/zx/clip.zxvideo",
                    "station_sn": self.serial,
                    "account": self.account_id,
                }
            ],
        }
        if unique_id is not None:
            inner["unique_id"] = unique_id
        if session_id is not None:
            inner["session_id"] = session_id
        self.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 2037, "payload": json.dumps(inner)}, cipher=cipher
        )

    def send_storage(self, *, cipher: int = FrameCipher.GCM) -> None:
        """The storage record, as the answer to a query or pushed unasked (0x0547)."""
        payload: dict[str, Any] = {
            "cmd": 11001,
            "version": 0,
            "mIntRet": self.storage_reply_code,
            "msg": "",
            "old_storage_label": "",
            "cur_storage_label": "",
        }
        if self.storage_reply_code == 0:
            payload["body"] = self.storage
        self.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1307, "payload": payload}, cipher=cipher)

    def send_json(
        self,
        ftype: int,
        obj: dict[str, Any],
        channel: int = 1,
        *,
        cipher: int = FrameCipher.GCM,
        device_channel: int = STATION_CHANNEL,
    ) -> None:
        """A JSON frame on DRW ``channel``, about ``device_channel`` (subheader byte 2)."""
        plain = json.dumps(obj).encode() + b"\x00\x00"
        body = self._static_ecb(plain) if cipher == FrameCipher.ECB else self._seal(plain)
        subheader = bytes([cipher, 0, device_channel, cipher, 0, 0])
        self.send_frame(
            ftype, body, cipher=cipher, channel=channel, subheader=subheader, sealed=True
        )

    def send_zoom_report(self, zoom: float) -> None:
        """The camera's own zoom report (after a go-to or a live open): 6203 ``dstZoom``."""
        self.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 6203, "payload": {"dstZoom": zoom}},
            channel=2,
            cipher=FrameCipher.ECB,
        )

    def send_receipt(
        self, ftype: int, code: int, *, dev_type: int | None = None, delay: float = 0.0
    ) -> None:
        """A command receipt on channel 0: the request's frame type, ``int32le code`` +
        :attr:`answer_tail` or zeros, GCM-tagged clear (an RSA session: :meth:`_result_body` under
        :attr:`answer_encryption`, clear by default). Subheader byte 2 is ``dev_type``,
        else :attr:`receipt_channel`, else the last request's subheader channel, as a
        HomeBase 3 echoes it."""
        if dev_type is None:
            dev_type = (
                self._request_channel if self.receipt_channel is None else self.receipt_channel
            )
        tail = bytes(max(self.receipt_len - 4, 0)) if self.answer_tail is None else self.answer_tail
        body = struct.pack("<i", code) + tail
        cipher, encryption = FrameCipher.GCM, FRAME_PLAIN
        if self.rsa_session:
            if self.answer_encryption is not None:
                cipher, encryption = FrameCipher.ECB, self.answer_encryption
            body = self._result_body(code, self.receipt_len, encryption)
        body = body[: self.receipt_len]  # a shorter receipt: the code's first bytes
        subheader = bytes([cipher, 0, dev_type, encryption, 1, 0])
        if delay > 0:
            asyncio.get_running_loop().call_later(
                delay, lambda: self.send_frame(ftype, body, cipher=cipher, subheader=subheader)
            )
        else:
            self.send_frame(ftype, body, cipher=cipher, subheader=subheader)

    def set_mode_list(
        self,
        titles: Mapping[GuardMode | int, str],
        *,
        icons: Mapping[GuardMode | int, int] | None = None,
    ) -> None:
        """Report a mode list (1256) naming custom modes ``titles`` (Custom 1-3 → title)
        in the station's dump; see :func:`~.station_config.mode_list_params`."""
        own = self.params.setdefault(STATION_CHANNEL, {})
        own.update(mode_list_params(titles, icons=icons, account_id=self.account_id))

    def set_schedule(
        self,
        slots: Schedule | Iterable[ScheduleSlot],
        *,
        default: GuardMode | int | None = None,
    ) -> None:
        """Report the weekly schedule (1254) of ``slots`` and, with ``default``, the mode
        outside every slot (1257) in the station's dump; see
        :func:`~.station_config.schedule_params`."""
        own = self.params.setdefault(STATION_CHANNEL, {})
        own.update(schedule_params(slots, default=default, account_id=self.account_id))

    def send_alarm_mode(self, mode: int, *, cipher: int = FrameCipher.GCM) -> None:
        """A guard-mode report (0x047F): GCM u64-LE, or ECB with the mode as the first u32."""
        if cipher == FrameCipher.ECB:
            body = self._static_ecb(struct.pack("<I", mode) + bytes(12))
        else:
            body = self._seal(struct.pack("<Q", mode))
        self.send_frame(FrameType.ALARM_MODE_NOTIFY, body, cipher=cipher, channel=2)

    def send_alarm_frame(
        self,
        ftype: int,
        *values: int,
        channel: int,
        cipher: int = FrameCipher.GCM,
        drw_channel: int = 2,
    ) -> None:
        """An alarm frame (tone 0x04B1, siren 0x04B2, light 0x0578): u32-LE ``values``
        about ``channel`` (subheader byte 2), on DRW channel 2 as the live station
        (``drw_channel``: another one)."""
        plain = struct.pack(f"<{len(values)}I", *values)
        if cipher == FrameCipher.ECB:
            body = self._static_ecb(plain)
            subheader = bytes([cipher, 0, channel, FRAME_STATIC_ECB, 0, 0])
        else:
            body = self._seal(plain)
            subheader = bytes([cipher, 0, channel, 2, 0, 0])
        self.send_frame(
            ftype, body, cipher=cipher, channel=drw_channel, subheader=subheader, sealed=True
        )

    def _static_ecb(self, plain: bytes) -> bytes:
        """A body the station sends under the static key (an ECB-tagged state frame)."""
        return ecb_encrypt(self.static_key, plain)

    def _seal(self, plain: bytes) -> bytes:
        """A body under the session's cipher: GCM, or an RSA session's AES-128-ECB."""
        if self.rsa_session:
            return self._rsa_seal(plain)
        return _gcm_broadcast(self.session_key, plain)

    def send_frame(
        self,
        ftype: int,
        payload: bytes,
        *,
        cipher: int,
        channel: int = 0,
        subheader: bytes | None = None,
        sealed: bool | None = None,
    ) -> None:
        """Send one frame. On an RSA session a GCM-tagged frame goes out ECB-tagged:
        encryption type 2 when its body is sealed (``sealed``; by default when there is
        no ``subheader``), else 0 (clear)."""
        if self.rsa_session and cipher == FrameCipher.GCM and ftype != FrameType.CONN_INIT:
            if sealed is None:
                sealed = subheader is None
            encryption = self._sealed_encryption if sealed else FRAME_PLAIN
            if subheader is None:
                subheader = bytes([FrameCipher.ECB, 0, 0xFF, encryption, 0, 0])
            else:
                subheader = bytes([FrameCipher.ECB, *subheader[1:3], encryption, *subheader[4:]])
            cipher = FrameCipher.ECB
        frame = encode_frame(ftype, payload, subheader or bytes([cipher, 0, 0xFF, cipher, 0, 0]))
        for peer in self._targets():
            for off in range(0, len(frame), CHUNK):
                index = peer.tx.get(channel, 0)
                peer.tx[channel] = (index + 1) & 0xFFFF
                self._sendto(peer, encode_drw(channel, index, frame[off : off + CHUNK]))

    def send_close(self) -> None:
        """The station closes the session(s) it is addressing (see :meth:`_targets`)."""
        for peer in self._targets():
            self._sendto(peer, encode_packet(MsgType.CLOSE))
            self._drop(peer)

    def _targets(self) -> list[_Peer]:
        """The sessions an outbound frame goes to.

        Inside the handling of a client's traffic (and in the tasks and timers it
        starts), that client's session alone, or nothing once it has closed. Anything
        a test sends directly goes to every open session, as a station push does.
        """
        peer = _CURRENT_PEER.get()
        if peer is None:
            return list(self._peers.values())
        return [peer] if self._peers.get(peer.addr) is peer else []

    def _send(self, packet: bytes) -> None:
        for peer in self._targets():
            self._sendto(peer, packet)

    def _sendto(self, peer: _Peer, packet: bytes) -> None:
        if self._session is not None:
            self._session.sendto(packet, peer.addr)

    def _drop(self, peer: _Peer) -> None:
        """Forget one session and stop what it was streaming."""
        peer.stop_media()
        peer.stop_device_pings()
        if self._peers.get(peer.addr) is peer:
            del self._peers[peer.addr]


@dataclass(eq=False)
class _Peer:
    """One client session on the fake station: its DRW counters and its streams."""

    addr: tuple[str, int]
    tx: dict[int, int] = field(default_factory=dict)
    decoders: dict[int, StreamDecoder] = field(default_factory=dict)
    live: asyncio.Task[None] | None = None
    live_camera: int | None = None
    """The channel :attr:`live` streams."""
    recordings: set[asyncio.Task[None]] = field(default_factory=set)
    pinger: asyncio.Task[None] | None = None
    """The 1152 pings sent to this session (:attr:`FakeStation.device_ping_every`)."""
    pings_unanswered: int = 0
    """Pings sent since the client's last 1152."""

    @property
    def live_streaming(self) -> bool:
        return self.live is not None and not self.live.done()

    @property
    def streaming(self) -> bool:
        return self.live_streaming or any(not task.done() for task in self.recordings)

    def stop_live(self) -> None:
        if self.live is not None:
            self.live.cancel()
            self.live = None

    def stop_media(self) -> None:
        self.stop_live()
        for task in self.recordings:
            task.cancel()
        self.recordings.clear()

    def stop_device_pings(self) -> None:
        if self.pinger is not None:
            self.pinger.cancel()
            self.pinger = None


_CURRENT_PEER: ContextVar[_Peer | None] = ContextVar("fake_station_peer", default=None)
"""The session whose traffic is being handled; tasks and timers started meanwhile keep it."""


def request_params(obj: Mapping[str, Any]) -> Any:
    """A received 1350 body's ``payload`` without the request's ``transaction``: the
    request's parameters (a list or other payload as it came)."""
    payload = obj.get("payload")
    if isinstance(payload, dict):
        return {k: v for k, v in payload.items() if k != "transaction"}
    return payload


def _stored_report(current: str | None, payload: Mapping[str, Any], plain: str) -> str:
    """What the station reports for a parameter after a payload write.

    As a T8170 does for its per-view quality (2730, as observed on hardware): a parameter that
    already reports base64 JSON ``{"mode_N": {"quality": q}, …}`` keeps that form, with
    the written ``quality`` put into the view the write names (``mode`` 12 → ``mode_1``,
    else ``mode_0``). Any other parameter reports the written value as a plain string.
    """
    if current is None or "quality" not in payload:
        return plain
    try:
        report = json.loads(base64.b64decode(current + "=" * (-len(current) % 4), validate=True))
    except ValueError:
        return plain
    if not isinstance(report, dict):
        return plain
    view = "mode_1" if payload.get("mode") == 12 else "mode_0"
    report[view] = {**(report.get(view) or {}), "quality": int(payload["quality"])}
    return base64.b64encode(json.dumps(report, separators=(",", ":")).encode()).decode()
