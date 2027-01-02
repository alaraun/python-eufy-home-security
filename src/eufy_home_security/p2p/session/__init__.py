"""A P2P session with one station.

One :class:`StationSession` owns one link to the station (a :class:`~.link.P2PLink`:
the :class:`~..transport.PPPPTransport`, the handshake and the frame ciphers, behind
:class:`~.link.StationLink`) and everything that rides on it:

* **Handshake.** After the link is punched the session sends one empty
  ``CONN_INIT``; the station answers with an ECIES-wrapped session key that the
  private key of the cipher it names (40 on a HomeBase 3, 98 on a T8170; from the
  cloud) unwraps. The station mints exactly **one session
  per connection** and ignores a second ``CONN_INIT`` on a live one, so a new key
  always means a new connection.
* **Requests.** Every inbound frame is offered to the waiters of in-flight
  requests before the built-in handlers see it. Requests are serialised: the
  station's replies carry no reliable correlation id.
* **Events.** Parameter dumps are diffed into :class:`~...events.ParamChanged`,
  guard-mode reports become :class:`~...events.GuardModeChanged`, camera pushes
  become :class:`~...events.SecurityEvent`, and the alarm frames (tone, siren, light)
  become :class:`~...events.ParamChanged` plus :class:`~...events.AlarmChanged` on an
  alarm's start and end.
* **Media.** One :class:`MediaStream` at a time (live video or a stored
  recording) receives the video and audio frames of DRW channel 1.
* **Liveness.** An idle home is silent and the transport answers keepalives even
  when the encrypted session is dead, so the only honest check is an
  application round trip: :meth:`async_start` probes with a parameter query on a
  fixed schedule (independent of other traffic) and reconnects when it goes
  unanswered. :class:`~...events.ConnectionChanged` ``connected=True`` is emitted
  after the first parameter read on a new connection, not after the handshake
  alone, so a session that punches but never answers does not flap up and down
  (an on-demand station's handshake that ends a key failure is the exception, see
  :meth:`StationSession.async_connect`).
  A station that pings the client (1152) gets the client's 1152 back, as the eufy
  app answers it; a T8420 closes a session that leaves its pings unanswered.

Two facts about success that the API encodes: a transport ACK only proves the
datagram arrived — the station silently ignores a command carrying an
``account_id`` it does not know — so a write is reported as applied only on an
application-level reply; and many settings never send one, which is why
:meth:`async_send_command` distinguishes ``APPLIED`` from ``DELIVERED`` and the
caller confirms by reading the parameter back.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Collection, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from enum import StrEnum
from ipaddress import IPv4Network
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Protocol, cast

from ..._logging import LogThrottle, Payload, Secret, redact, redact_serial, wire_logger
from ...cloud.const import CIPHER_ID_P2P, KEY_REFRESH_SLOW_RETRY
from ...devices.device_alarm import USER_NAME_SLOT
from ...devices.live_open import LiveOpen, LiveStop
from ...devices.live_view import LiveView
from ...devices.param_info import ParamInfo, param_info
from ...devices.recipes import (
    ConnectType,
    Recipe,
    RecipeCommand,
    ResultFrom,
    connect_type,
)
from ...devices.settings import Scope
from ...events import (
    AccountMismatch,
    AlarmChanged,
    CloudProblem,
    ConnectionChanged,
    DisconnectCause,
    EventBus,
    EventCallback,
    HistoryRecord,
    SecurityEvent,
    StorageChanged,
    Unsubscribe,
    as_guard_mode,
)
from ...exceptions import (
    CipherKeyMissingError,
    CipherUnavailableError,
    CipherUnusableError,
    CommandNotAppliedError,
    CommandRejectedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    EndToEndEncryptedError,
    EufySecurityError,
    HandshakeError,
    KeyRejectedCause,
    KeyRejectedError,
    ProtocolError,
    StationUnreachableError,
    TalkbackBusyError,
    UnsupportedError,
)
from ...models import STATION_CHANNEL, E2EKey, E2EKeyType, GuardMode
from ...recordings import RecordingRef
from ...rtc._tasks import cancel_and_reap, run_to_end
from .._json import json_int
from ..alarm import ALARM_FRAME_VALUES, AlarmFrame, decode_alarm_frame
from ..clip import ClipWriter, MediaClip, SectionCallback
from ..crypto import (
    ConnInit,
    ecb_decrypt,
    frame_encryption,
    gcm_decrypt_broadcast,
    load_rsa_private_key,
)
from ..did import Did
from ..key_override import KeyOverrideStore
from ..media import (
    DECODABLE_STILLS,
    PLAY_CTRL_VALUES,
    PLAYBACK_ENDED,
    MediaKeyType,
    Still,
    VideoCodec,
    classify_still,
    decode_record_play_ctrl,
    decode_still,
    media_variant_label,
    pin_key_refusal,
    video_codec_label,
)
from ..messages import (
    CAMERA_WAKE_CODES,
    CMD_CAMERA_PUSH_NOTIFY,
    CMD_DATABASE,
    CMD_DATABASE_IMAGE,
    CMD_DOWNLOAD_VIDEO,
    CMD_RECORD_VIEW,
    CMD_SET_ARMING,
    CMD_SET_TONE_FILE,
    CMD_START_REALTIME_MEDIA,
    DB_EVENT_COUNT,
    DB_HISTORY_DATES,
    DB_QUERY,
    ECB_RESULT_CODES,
    PARAM_QUERY_ALL,
    PARAM_QUERY_RTC,
    RECEIPT_CODES,
    RECEIPT_TAKEN,
    RESULT_DEV_BUSY,
    arm_payload,
    database_query_payload,
    decode_alarm_mode_notify,
    decode_command_result,
    decode_database_rows,
    decode_history_dates,
    decode_image_content,
    decode_json_payload,
    device_msg,
    ecb_scalar_body,
    encode_ecb_scalar_frame,
    event_count_payload,
    history_dates_payload,
    image_request_payload,
    native_recording_frame,
    string_command_body,
    tone_file_payload,
)
from ..mode_actions import CMD_SET_ALL_ACTION, ModeTable, table_param_value
from ..notify import decode_camera_push, stamped_accounts
from ..param_notify import ParamNotify, decode_param_notify, notify_commands
from ..params import ParamDump
from ..pppp import DISCOVERY_PORT
from ..storage_info import (
    CMD_HUB_STORAGE,
    CMD_SD_INFO,
    CMD_STORAGE,
    STORAGE_GET_DISK_INFO,
    STORAGE_QUERY_INFO,
    StorageInfo,
    disk_list_query_payload,
    disk_list_record,
    hub_storage_query_payload,
    parse_disk_list,
    parse_hub_storage,
    parse_sd_card_info,
    parse_storage_info,
    result_code,
    sd_status_group,
    storage_query_payload,
    storage_record,
)
from ..talk_lease import TalkLease
from ..talkback import _OPEN_LIVE_VIEW, TalkbackSpeaker
from ..transport import ConnectPath, PPPPTransport, SilentLinkError, StationClosedLinkError, Wake
from ..xzyh import Frame, FrameCipher, FrameType
from .budget import SessionBudget
from .core import (
    _RECORDING_COMMANDS,
    Inbound,
    Matcher,
    _receipt_error,
    _rejection,
    resend_busy,
)
from .history import HistoryQueries
from .link import HeldKeys, LinkHost, LinkTuning, P2PLink, StationLink
from .media_slot import MediaSlot, MediaWaits
from .media_stream import MediaStream
from .param_state import ParamOrigin, ParamState
from .recorder import (
    CommandForm,
    CommandId,
    CommandResult,
    LinkKind,
    OneCommand,
    Purpose,
    SessionRecorder,
    command_form,
    recorded,
    recorded_read,
)
from .stats import HealthCounters, MediaCounters, SessionStats, count_capped
from .wake import WakeBackoff

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import rsa

    from ...devices.model_settings import BatteryRead
    from ...devices.talkback import Talkback

TALKBACK_REPLY_TIMEOUT = 4.0
"""Seconds to wait for the station to confirm one talkback command."""
_TALKBACK_SEND_ALLOWANCE = 2.0
"""Extra seconds for command locks and media settling before the send."""

_LOGGER = logging.getLogger(__name__)
_WIRE = wire_logger("p2p")
"""Full decoded payloads (paths, serials, names): off unless wire logging is enabled."""

DISCOVERY_ATTEMPTS = 3
OP_LOCK_WAIT_LOG = 0.05
"""A wait for the command lock at least this long (seconds) gets a DEBUG line."""
DISCOVERY_TIMEOUT = 6.0
DISCOVERY_RETRY_DELAY = 0.5
"""Pause (seconds) before the next discovery attempt after one failed; none after the last."""
HANDSHAKE_TIMEOUT = 6.0
COMMAND_TIMEOUT = 6.0
"""The library's own wait (seconds from the send) for a reply the channel-0 result does not
carry: a command object's 0x0547 reply (``DELIVERED`` on its receipt 0 without one) and a
guard-mode write's reply or mode report after its receipt 0 (then the read-back). The
receipt itself is waited for :func:`result_timeout`; one that comes after this wait ends
it at once."""
COMMAND_RESULT_TIMEOUT = 20.0
"""How long (seconds from the send) a command waits for its channel-0 result: the eufy
app's wait for one (declared). A HomeBase that holds its channel-0 queue sends a rejected
command's -108 11 to 17 s after the send: inside the wait, so it answers its own command."""
LONG_COMMAND_RESULT_TIMEOUT = 35.0
"""The same wait for a frame whose type is in :data:`LONG_RESULT_COMMANDS` (declared, eufy
app)."""
LONG_RESULT_COMMANDS: Final = frozenset({1001, 1003, 1054, 1060})
"""Frame types whose channel-0 result the eufy app waits :data:`LONG_COMMAND_RESULT_TIMEOUT`
for: ``BIND_SYNC_ACCOUNT_INFO``, ``START_REALTIME_MEDIA``, ``BIND_SYNC_ACCOUNT_INFO_EX``,
``SET_BIND_HB_PAYLOAD``."""
REQUEST_TIMEOUT = 30.0
"""How long (seconds from a request's start) a command answered by a notify waits for that
notify when its handler names no timeout: the eufy app's request timeout (declared). Its
channel-0 result is still waited for :func:`result_timeout` from the send."""
TONE_CONFIRM_TIMEOUT = 10.0
"""How long (seconds from the call) a SET_TONE_FILE write left without a result waits
for the alarm-tone frame."""
LOOP_STALL_STEP = 0.25
"""A reply wait checks this often (seconds) whether the event loop was held."""
LOOP_STALL_LATENESS = 0.1
"""A wait step ending at least this late means something else held the event loop; the
reply deadline moves out by the step's duration (replies that arrived meanwhile are still
queued)."""
LOOP_STALL_MAX = 30.0
"""The most a reply deadline moves out for a held event loop, in all."""
PARAM_QUERY_TIMEOUT = 8.0
"""A parameter dump's wait for the station's own block."""
STILL_FETCH_TIMEOUT = 12.0
"""A still (1308) download's wait."""
COMMAND_RESEND_AFTER = 1.5
#: The subheader channel (byte 2) the eufy app always writes on a JSON-text frame other
#: than 1204/1271, a string command, an empty-body query and (over P2P; 0 over WebRTC)
#: the parameter query, to every station. A 1350 command to the station itself names the session's
#: :attr:`StationSession.command_channel` instead (see docs/protocol/p2p-transport.md).
STATION_HEADER_CHANNEL: Final = STATION_CHANNEL
RSA_RESULT_WINDOW = LONG_COMMAND_RESULT_TIMEOUT
"""How long (seconds) after a send on an RSA session a channel-0 frame of the sent type
is read as its result: the longest the eufy app waits for one (declared)."""
PARAM_QUERY_RESEND_AFTER = 2.0
PARAM_SETTLE = 1.0
"""After the station block arrives, keep collecting sub-device blocks this long."""
MODE_REPORT_GRACE = 1.5
#: Parameter reads that confirm a mode-table write, and the pause between them.
MODE_TABLE_READBACK_ATTEMPTS = 3
MODE_TABLE_READBACK_DELAY = 0.8
"""After a command result, wait this long for the guard-mode report that confirms it."""
PROBE_EVERY = 300.0
STALE_AFTER = 30.0
UNSOLICITED_REPROBE_DELAY = 2.0
#: Seconds an on-demand P2P session stays open after its last use: the eufy app closes
#: every P2P session 120 s after it leaves the foreground. (A WebRTC station's window is
#: its model's: :func:`~...devices.model_settings.keepalive_window`.)
ON_DEMAND_IDLE_CLOSE = 120.0
#: How often an on-demand session checks whether it has been idle long enough.
_IDLE_CHECK_EVERY = 5.0
ON_DEMAND_ASLEEP_AFTER = 6.0
"""Seconds since an on-demand session was last used after which its station is taken
as asleep, and the link is dropped and made anew (with a wake) before the next use. A
T8170 stops answering commands about 7 s after its last application traffic while it
still answers transport keepalives, so link silence is not the signal; a command sent
into the sleep (a live open 8 s after the last use) goes unanswered and fails only
after the 15 s silence timeout."""
RECONNECT_BACKOFF = (5.0, 15.0, 60.0, 300.0)
_KEY_FAILURES = (HandshakeError, CipherUnavailableError, CipherKeyMissingError)
"""Connect failures about the station's key: the station refused it, it cannot be used, or
the cloud holds none. An on-demand station reports only these (a sleeping one is normal)."""
MEDIA_LIVE_FIRST_FRAME_TIMEOUT = 25.0
"""A live open that shows no frame within this long has failed, as the eufy app's player
fails it. A battery camera takes about 2 to 2.5 s from the open to its first frame."""
WAKE_BACKOFF = (60.0, 300.0, 900.0)
"""Seconds a HomeBase camera's live open is refused after its 1st, 2nd, 3rd and later
consecutive wake failure (:class:`CameraWakeError`); a stream that starts clears it."""
STATION_SESSION_LIMIT = 9
"""Sessions a HomeBase 3 holds across all clients; past that it CLOSEs one of them."""
DEFAULT_STATION_SESSIONS = 6
"""Sessions this library holds to one HomeBase at most, by default: the station session,
one trigger-frame session and 4 extra sessions (up to 5 live streams). Leaves 3 of
:data:`STATION_SESSION_LIMIT` for the app and other clients."""
MIN_STATION_SESSIONS = 2
"""The smallest budget: the station session and the trigger-frame session (1 live stream)."""
MEDIA_RECORDING_FIRST_FRAME_TIMEOUT = 10.0
MEDIA_IDLE_TIMEOUT = 3.0
"""A 1025 playback that sent frames and then stays quiet this long has ended. A playback
normally ends earlier, on the station's end-of-playback frame; this is the fallback (a
lost end frame)."""
MEDIA_LIVE_WAIT = 3.0
"""A live stream quiet this long after a frame is waiting for media: its held last frame
is delivered and the stream stays open, as the eufy app's player shows its loading state
then and keeps the stream."""
MEDIA_LIVE_IDLE_TIMEOUT = MEDIA_LIVE_WAIT + 25.0
"""A live stream that sent frames and then stays quiet this long has ended: the eufy
app's player fails a live view 25 s after it began waiting (:data:`MEDIA_LIVE_WAIT`)."""
MEDIA_STOP_RECEIPT_WAIT = 20.0
"""The longest the session's next command waits for a live stop's (1004) receipt: the eufy
app sends one command to a device at a time, each after the previous one's result, and
waits 20 s for a result by default."""
MEDIA_DOWNLOAD_IDLE_TIMEOUT = 15.0
"""A 1024 download that sent frames and then stays quiet this long has ended without its
end-of-download frame: the eufy app fails a download after 15 s without progress. A
station can pause a download for more than :data:`MEDIA_IDLE_TIMEOUT` and then send the
rest; the download normally ends on its end-of-download frame instead."""
MEDIA_DRAIN_GAP = 0.5
"""Opening a stream waits until no media frame has arrived for this long. A recording
closed early on this session keeps streaming to its end (no command stops a playback,
only closing the session does), a stopped live stream sends what was in flight, and
those frames carry no stream id: they would otherwise be delivered as the next stream's."""
MEDIA_DRAIN_MAX = 5.0
"""The longest an open waits for the previous stream to go quiet."""
EVENT_COUNT_RESEND = 2.0
"""How often an unanswered event-count query (10013) is sent again: a just-woken T8170
ignores one sent immediately but answers one sent 5 s later within 0.3 s.
History calendar queries (10008) use the same resend interval; their behaviour
on standalone cameras is not yet verified."""
STORAGE_TIMEOUT = 30.0
"""Seconds a JSON storage query waits for its reply: the app's default request timeout.
A station that refuses the query ends the wait sooner with its receipt (a HomeBase 2
sent -1 after 18 s)."""
SD_INFO_RESEND = 2.0
"""How often the local-medium query (1144) is resent: a just-woken T8170 ignores it
briefly."""
SD_INFO_TIMEOUT = 15.0
"""How long the local-medium query (1144) keeps retrying a just-woken camera before
giving up."""
MEDIA_PING_INTERVAL = 3.0
"""How often a standalone device's open live stream gets the app's 1139 PING. A T8170
ends a stream about 10 s after it opens unless pinged; with a ping every 3 s (the app's
own rate) it streams for as long as it is wanted."""
BIND_STILL_REPLY_TO_PATH = True
"""Whether a 1308 reply whose ``file`` differs from the requested path is ignored.

On: the reply is exactly ``{"file", "content"}`` and ``file`` echoes the requested
path byte for byte, thumbnails and crops alike (HomeBase 3, fw 3.8.7.4).
A differing ``file`` is counted in :attr:`StationSession.still_file_mismatches` and
the reply is ignored (returned when off). A late reply to a timed-out request is
matched to it by ``file``, or by order when the reply names none, and discarded
(:data:`STILL_LATE_REPLY_WINDOW`)."""
CONN_INIT_MAX_LEN = 4096
"""Largest CONN_INIT payload accepted. A real one is a few hundred bytes; a larger one
(corrupt, or from whatever won the punch race on the LAN) is dropped before any of the
handshake's decryption runs on the event loop, its shape logged. A shorter one is read at
any length, as the eufy app reads it (docs/protocol/session-crypto.md)."""

HISTORY_QUERY_TIMEOUT = 15.0
"""Seconds one station database query (a history page 10011, the event count 10013, an
event list) waits for its answer. An idle HomeBase 3 answers a history page within 3 s; a
busy one takes longer and sometimes leaves a query unanswered that it answers when asked
again, so a listing asks a page once more after a timeout."""
STILL_LATE_REPLY_WINDOW = 30.0
"""After a 1308 request times out, the next 1308 reply within this many seconds is
taken as its late answer and discarded, so it cannot answer a later request."""

_MEDIA_FRAME_TYPES = frozenset({FrameType.VIDEO_FRAME, FrameType.AUDIO_FRAME})
_DATA_ANSWER_TYPES = frozenset({CMD_SD_INFO})
"""Commands whose channel-0 answer is their data, not a command result: the eufy app reads
it with that command's own reader. Its first bytes read as a code are a status, so it is
not counted in :attr:`SessionStats.receipts_by_code` nor logged as a result; its own
request reads it."""
_STATE_FRAME_TYPES = frozenset(
    {FrameType.PARAM_NOTIFY, FrameType.ALARM_MODE_NOTIFY, *ALARM_FRAME_VALUES}
)
"""Frames carrying station state, taken under any encryption
(:meth:`StationSession._take_state`)."""
_UNAUTHENTICATED_STATE: Mapping[str, str] = MappingProxyType(
    {
        "clear": "in clear",
        "type1": "under the fixed key",
        "ecb": "under the fixed key",
        "other": "under an unknown encryption type",
    }
)
"""How the log line on unauthenticated state names each state-frame label."""


@dataclass(frozen=True, slots=True)
class CommandIdentity:
    """Who the session's commands name, whatever the link: ``account_id`` is the station
    owner's user id (``member.admin_user_id``; a shared member's own id is silently
    ignored by the station), ``user_name`` the account's name (``user_name`` fields)."""

    account_id: str
    user_name: str


@dataclass(frozen=True, slots=True)
class P2PCredentials(CommandIdentity):
    """What a P2P session needs from the cloud, all of it the station OWNER's.

    ``account_id`` and ``user_name`` as :class:`CommandIdentity`. ``ecc_private_key`` is the
    owner's private key of cipher ``cipher_id``, the cipher the station names in its
    CONN_INIT (40 on a HomeBase 3, 98 on a T8170) or, once a key override opened the
    reply, that override's; empty when the cipher has none.
    ``rsa_private_key`` is the same cipher's RSA key (the cloud's ``private_key``),
    which a station answering with the RSA CONN_INIT needs; None when not held.
    """

    ecc_private_key: str = field(repr=False)
    cipher_id: int = CIPHER_ID_P2P
    rsa_private_key: str | None = field(default=None, repr=False)


class WakeProvider(Protocol):
    """Supplies the :class:`~..transport.Wake` for a rendezvous connect (its rendezvous
    servers and a device session key), or None when it cannot be built (no DSK yet, a
    cloud outage). Called before each connection attempt.

    With ``cached_only`` it answers without a cloud call: the wake when a fresh DSK is
    already held, else None (never a fetch). A held station's session asks so when the
    rendezvous is optional (:meth:`~.link.P2PLink._rendezvous_on`).
    """

    async def __call__(self, *, cached_only: bool = False) -> Wake | None: ...


class CredentialProvider(Protocol):
    """Supplies :class:`P2PCredentials`; ``refresh=True`` means the cached key failed.

    ``cipher_id`` is the cipher the station named in its CONN_INIT: the session asks
    after the handshake. None lets the provider pick (the cipher this station named
    last, else :data:`~...cloud.const.CIPHER_ID_P2P`).

    After a CONN_INIT of the RSA handshake the session also passes
    ``keys_optional=True`` (never ``False``, so a provider without the keyword serves
    ECIES stations): when the cloud serves no key for the cipher
    (:class:`~...exceptions.CipherUnavailableError` or
    :class:`~...exceptions.CipherKeyMissingError`), return the owner's credentials
    without keys instead of raising; the session then runs under the static key. Any
    other failure still raises.
    """

    async def __call__(self, *, refresh: bool, cipher_id: int | None) -> P2PCredentials: ...


class E2EKeyProvider(Protocol):
    """Supplies the RSA ``private_key`` (the cloud's text) of the station owner's cloud
    cipher ``key_id``, for a recording end-to-end encrypted under it; None when the cloud
    serves no RSA key for it. A failed fetch raises (a :class:`~...exceptions.CloudError`).
    """

    async def __call__(self, key_id: int) -> str | None: ...


class KeyRefreshLatch(Protocol):
    """The per-station stale-key latch: set after a key refresh, cleared by a handshake."""

    def retry_blocked_for(self) -> float:
        """Seconds until another automatic refresh is allowed; 0.0 when allowed now."""
        ...

    async def async_refreshed(self) -> None:
        """A refresh returned a key: set (or re-stamp) the latch."""
        ...

    async def async_accepted(self) -> None:
        """A handshake succeeded: clear the latch."""
        ...


class MemoryKeyRefreshLatch:
    """A :class:`KeyRefreshLatch` that lives as long as the session (the default)."""

    def __init__(self) -> None:
        self._at: float | None = None

    def retry_blocked_for(self) -> float:
        if self._at is None:
            return 0.0
        return max(KEY_REFRESH_SLOW_RETRY - (time.monotonic() - self._at), 0.0)

    async def async_refreshed(self) -> None:
        self._at = time.monotonic()

    async def async_accepted(self) -> None:
        self._at = None


class CommandOutcome(StrEnum):
    """How far a command is known to have got."""

    APPLIED = "applied"
    """The station answered at the application level."""
    DELIVERED = "delivered"
    """The station acknowledged the datagram but sent no result (confirm by read-back)."""


@dataclass(frozen=True, slots=True)
class EventSummary:
    """One device's retained-history count and the path of its newest still (10013)."""

    event_count: int
    newest_still: str | None
    """A station media path (``…_snapshot.jpg``), or None when no still is reported."""


@dataclass(frozen=True, slots=True)
class DeviceEventSummary:
    """One item of a station's event-count reply (10013).

    A device can have a separate item for each sensor_id.
    """

    device_sn: str | None
    """None when the device is unnamed in the reply (seen on a standalone T8170)."""
    sensor_id: int | str | None
    """The item's sensor identifier, when present."""
    event_count: int
    """The item's retained history rows of every kind, not a count of new events.

    A missing or null count is read as zero.
    """
    newest_still: str | None
    """The station media path (``crop_hb3_path``), or None when not reported."""


@dataclass(frozen=True, slots=True)
class RecipeReply:
    """What a recipe run got back: how far it went, and a notify-answered recipe's payload."""

    outcome: CommandOutcome
    payload: Mapping[str, Any] | None = None
    """The ``payload`` of the answering 1351 notify; None for a receipt-only recipe."""


@dataclass(slots=True, eq=False)
class _Waiter:
    match: Matcher
    future: asyncio.Future[object]


@dataclass(slots=True, eq=False)
class _CipherKeyFetch:
    """A cloud cipher key fetch in flight and how many callers wait on it."""

    task: asyncio.Task[rsa.RSAPrivateKey]
    waiters: int = 0


def _cipher_key_fetched(
    fetches: dict[int, _CipherKeyFetch],
    key_id: int,
    fetch: _CipherKeyFetch,
    task: asyncio.Task[rsa.RSAPrivateKey],
) -> None:
    """Forget a finished fetch; its failure counts as retrieved (no caller may be left)."""
    if fetches.get(key_id) is fetch:
        del fetches[key_id]
    if not task.cancelled():
        task.exception()


class StationSession:
    """A live, self-healing P2P session to one station."""

    def __init__(
        self,
        serial: str,
        credentials: CredentialProvider,
        *,
        host: str | None = None,
        port: int = DISCOVERY_PORT,
        local_port: int = 0,
        did: Did | str | None = None,
        expect_channels: Iterable[int] = (),
        block_aliases: Mapping[int, Sequence[int]] | None = None,
        paired_channels: Iterable[int] | None = None,
        on_demand: bool = False,
        idle_close: float = ON_DEMAND_IDLE_CLOSE,
        wake_provider: WakeProvider | None = None,
        key_refresh: KeyRefreshLatch | None = None,
        cloud_problems_reported: bool = False,
        max_sessions: int = DEFAULT_STATION_SESSIONS,
        extra_hosts: Sequence[str] = (),
        connect_path: ConnectPath | None = None,
        lan_reply_blocked: bool = False,
        local_networks: Sequence[IPv4Network] | None = None,
        e2e_keys: E2EKeyProvider | None = None,
        held_keys: HeldKeys | None = None,
        key_override: KeyOverrideStore | None = None,
        command_channel: int = STATION_CHANNEL,
        link_factory: Callable[[LinkHost], StationLink] | None = None,
        on_link_up: Callable[[], None] | None = None,
    ) -> None:
        # command_channel: see the command_channel property.
        # max_sessions: see the max_sessions property.
        # expect_channels: the paired sub-devices' channels, used by every parameter
        # read that does not name its own (the liveness probes included).
        # block_aliases: dump blocks filed under other dev_types (a standalone device's
        # block under 255 and its channel: params.standalone_aliases). With any, the
        # station is a standalone device and its dumps are filed by params.OwnBlocks.
        # paired_channels: see the paired_channels property.
        # on_demand: never hold the session (a battery station): async_start connects
        # nothing, nothing reconnects, and a link idle for idle_close seconds is closed.
        # wake_provider: the rendezvous connect's material (see _rendezvous_on).
        # connect_path: how the last link came up, also one of an earlier run.
        # lan_reply_blocked: whether that link needed the punch (see lan_reply_blocked).
        # local_networks: this host's directly connected networks, used instead of
        # reading the interfaces (netif) when given.
        # extra_hosts: searched by unicast beside the host (or broadcast).
        # key_refresh: where the stale-key latch lives (in memory when None).
        # cloud_problems_reported: the owner delivers cloud errors as CloudProblem, so
        # ConnectionChanged carries only their cause.
        # e2e_keys: the cloud cipher keys of end-to-end encrypted recordings (none: such
        # a recording fails naming its cipher).
        # held_keys: the ECC keys the client already holds for the account, tried against
        # a CONN_INIT reply the named cipher's key fails the tag check of (reported only).
        # key_override: the station's opt-in key override (none: the named key only).
        # link_factory: builds the link to the station from the session (None: P2P, from
        # the P2P arguments above; another link leaves them unused).
        # on_link_up: called each time a link to the station stands, its handshake answered
        # (a short-lived session's too), whatever connected it; ConnectionChanged waits for
        # an answered parameter read.
        self.serial = serial.strip()
        self._command_channel = _checked_command_channel(command_channel)
        self._e2e_keys = e2e_keys
        self._e2e_cipher_keys: dict[int, rsa.RSAPrivateKey] = {}
        """The cloud cipher keys fetched for end-to-end encrypted recordings, by key id
        (shared with this session's extra and short-lived sessions)."""
        self._e2e_key_fetches: dict[int, _CipherKeyFetch] = {}
        """The cipher key fetches in flight, by key id (shared as :attr:`_e2e_cipher_keys`)."""
        max_sessions = _session_budget(max_sessions)
        self._on_link_up = on_link_up
        self.on_demand = on_demand
        self._idle_close = idle_close
        self._last_used = time.monotonic()
        """When an operation on this session last ended (an on-demand link closes after it)."""
        self._cloud_problems_reported = cloud_problems_reported

        self._creds: CommandIdentity | None = None

        self._closed = False
        self._waiters: list[_Waiter] = []
        self._connect_lock = asyncio.Lock()
        self._op_lock = asyncio.Lock()
        self._still_lock = asyncio.Lock()
        """Serialises still fetches, whose replies are owed in request order."""
        self._recipe_lock = asyncio.Lock()
        """Serialises recipes. A recipe's receipt is bound by frame type alone, and
        every standalone-device recipe shares type 1700, so two in flight would each be
        able to complete or fail on the other's receipt."""
        self._bus = EventBus()
        self._notify_listeners: list[Callable[[Mapping[str, Any], FrameCipher, int], None]] = []
        self._alarm_listeners: list[Callable[[AlarmFrame], None]] = []
        self._alarming = False
        """Whether the last alarm-tone frame started the alarm (see :meth:`_handle_alarm`)."""
        self._delaying = False
        """Whether an alarm delay this session announced is running."""
        self._tone_waiters: list[tuple[bool, asyncio.Future[AlarmChanged]]] = []
        """SET_TONE_FILE writes waiting for an alarm-tone frame: (siren on?, result)."""
        self._siren_waiters: list[tuple[int, bool, bool, asyncio.Future[None]]] = []
        """Device-alarm writes other than SET_TONE_FILE waiting for a device-siren frame:
        (channel, on?, read by type?, result)."""
        self._arming_to: GuardMode | None = None
        """The mode an arm in flight asks for (see :meth:`_note_mode_report`)."""
        self.channel_scopes: dict[int, Scope] = {}
        """Each channel's device scope, set by the owning station once it knows the
        kinds; only log lines use it, to name a parameter precisely."""
        self.channel_battery_reads: dict[int, tuple[BatteryRead, ...]] = {}
        """The parameters each channel's device gives its battery level in, set by the
        owning station; only log lines use it, to show such a value in %."""
        self.own_device_channel: int | None = None
        """The channel of the station's own device when it is one (a camera without a
        HomeBase; None for a hub), set by the owning station; only log lines use it, to
        name its action bits."""
        self._storage: StorageInfo | None = None
        self._last_probe = 0.0
        """When a parameter read last succeeded (the probe schedule's only clock)."""
        self._announced = False
        """Whether ConnectionChanged(connected=True) was emitted for this connection."""
        self._account_mismatch_reported = False
        """Whether AccountMismatch was emitted for this connection."""
        self._outage_reported: set[
            tuple[DisconnectCause, type[EufySecurityError] | None, KeyRejectedCause | None]
        ] = set()
        """The (cause, error type) pairs already reported since the last connected=True."""
        self._last_error: EufySecurityError | None = None
        self._wake_backoff = WakeBackoff()
        """Per camera channel: the wake failures that refuse live opens for a while."""
        self._reprobe_at: float | None = None
        self._held = False
        """Whether :meth:`async_start` holds the session up and reads on a cue."""
        self._probing = False
        self._probe_ended_at: float | None = None
        """When this session's own parameter read last finished; stragglers right after
        it belong to that read."""
        self.ecb_state_refused = 0
        """Always 0 (:attr:`SessionStats.ecb_state_refused`)."""
        self._state_authenticated: bool | None = None
        """Whether authenticated state was taken; False after unauthenticated state only."""
        self._unauthenticated_logged: set[tuple[int, str]] = set()
        """The (frame type, encryption) kinds of unauthenticated state already logged."""
        self.still_file_mismatches = 0
        """1308 replies whose ``file`` differed from the requested path."""
        self.still_late_replies = 0
        """1308 replies discarded as the late answer to a timed-out request."""
        self._still_owed: deque[tuple[str, float]] = deque()
        """Timed-out 1308 requests whose reply may still arrive: (path, expiry)."""
        self._health = HealthCounters()
        self._last_error_name: str | None = None
        self.own_key_lost = False
        """See :attr:`SessionStats.own_key_lost`; set by the client, which remembers the
        station's earlier sessions."""
        self._media_counters = MediaCounters()
        self._supervisor: asyncio.Task[None] | None = None
        self._device_ping_task: asyncio.Task[None] | None = None
        """Answers the station's device pings (:meth:`_answer_device_pings`)."""
        self._device_ping_owed = False
        """A device ping arrived that no answer sent since covers."""
        self._throttle = LogThrottle()
        self._log_name = redact_serial(self.serial)
        self._recorder = SessionRecorder(
            LinkKind.LOCAL if link_factory is None else LinkKind.WEBRTC,
            lambda: self._link.stats(),  # noqa: PLW0108 - the link is built after it
        )
        """The last connects and commands (:attr:`SessionStats.last_connects`)."""
        self._p2p_link: P2PLink | None = None
        """The P2P link, None for another link (see :meth:`_require_p2p`)."""
        self._listed_did = _listed_did(did)
        """The station's P2P id as given (a still's key when no link learned one); None
        for one local P2P cannot use (a P2P link refuses it, another takes it as given)."""
        if link_factory is not None:
            self._link: StationLink = link_factory(self)
        else:
            self._p2p_link = self._link = P2PLink(
                self,
                self.serial,
                credentials,
                host=host,
                port=port,
                local_port=local_port,
                did=did,
                wake_provider=wake_provider,
                key_refresh=key_refresh or MemoryKeyRefreshLatch(),
                extra_hosts=extra_hosts,
                connect_path=connect_path,
                lan_reply_blocked=lan_reply_blocked,
                local_networks=local_networks,
                held_keys=held_keys,
                key_override=key_override,
                health=self._health,
                throttle=self._throttle,
                log_name=self._log_name,
            )
        self._keys = self._link.keys
        """The link's session keys (one object): station-state frames are read under them."""
        self._history = HistoryQueries(self)
        self._param_state = ParamState(
            self.serial,
            bus=self._bus,
            log_name=self._log_name,
            throttle=self._throttle,
            param=self._param,
            block_aliases=block_aliases,
            expect_channels=expect_channels,
            paired_channels=paired_channels,
        )
        self._budget = SessionBudget(self, max_sessions=max_sessions)
        self._media_slot = MediaSlot(self)
        self._talking = False

    # ── state ────────────────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        return self._link.connected

    @property
    def link(self) -> StationLink:
        """The link this session runs over."""
        return self._link

    @property
    def link_generation(self) -> int:
        """The number of transports this session has brought up, the current one
        included: a value read on one connection never matches on a later one."""
        return self._link.link_generation

    @property
    def rsa_session(self) -> bool:
        """Whether the station answered the RSA CONN_INIT, so the session runs
        AES-128-ECB under the key it carried instead of GCM."""
        return self._keys.rsa_session

    def video_codec(self, channel: int) -> VideoCodec | None:
        """The codec the latest keyframe picture of ``channel`` showed; None before any."""
        return self._media_counters.codecs_by_channel.get(channel)

    @property
    def rejected_conn_init(self) -> ConnInit | None:
        """The last ECIES CONN_INIT reply of the station that the re-fetched key failed the
        tag check of, or a key override opened in the named key's place (public bytes, see
        :attr:`P2PLink.rejected_conn_init`); None before one and on a link other than P2P.
        What :meth:`EufySecurity.async_account_report` checks the owner's swept cipher table
        against."""
        return None if self._p2p_link is None else self._p2p_link.rejected_conn_init

    @property
    def open_key_rejection(self) -> ConnInit | None:
        """:attr:`rejected_conn_init` until a handshake of this session succeeds without a key
        override, then None: what :meth:`EufySecurity.async_enable_key_override` looks a key
        up for."""
        return None if self._p2p_link is None else self._p2p_link.open_key_rejection

    @property
    def static_key_session(self) -> bool:
        """Whether the RSA session's key is the static key: its CONN_INIT names no cipher,
        the cloud serves no usable RSA key for the cipher (none, or one that does not
        parse), or the key it carries is the static key. Such a session authenticates nothing
        (the static key follows from the serial and DID): like the app, it takes the
        station's frames under every encryption type (clear, 1, 2), and none of its
        pushes is authenticated."""
        return self._keys.static_key_session

    @property
    def own_key(self) -> bool | None:
        """Whether the session runs under a key of its own: True for a GCM session and an
        RSA one with its own key, False for a :attr:`static_key_session`. None without a
        link, over WebRTC, and while the cloud could not be asked for the missing key."""
        return self._keys.own_key

    @property
    def state_authenticated(self) -> bool | None:
        """See :attr:`SessionStats.state_authenticated`."""
        return self._state_authenticated

    @property
    def max_sessions(self) -> int:
        """Sessions this library holds to the station at most: this one, one for trigger
        frames, and ``max_sessions - 2`` extra sessions shared by live streams and
        recording downloads, so up to ``max_sessions - 1`` live streams (a standalone
        device keeps one). :data:`MIN_STATION_SESSIONS` to
        :data:`STATION_SESSION_LIMIT`, else ``ValueError``; default
        :data:`DEFAULT_STATION_SESSIONS`.

        Settable at any time: a lower budget refuses new live streams past it and ends
        none; a higher one serves live opens waiting for it at once.
        """
        return self._budget.max_sessions

    @max_sessions.setter
    def max_sessions(self, value: int) -> None:
        self._budget.max_sessions = _session_budget(value)
        self._budget.notify_capacity()

    @property
    def standalone(self) -> bool:
        """Whether this station is a standalone device (its own station, like a SoloCam),
        by the app's rule: its serial names no station kind (:func:`~...devices.recipes.connect_type`)."""
        return connect_type(self.serial, self.serial) is ConnectType.SINGLE

    @property
    def carries_media(self) -> bool:
        """Whether this session's link carries media: live video, a recording's download
        or playback, and so a recording's trigger frame. True on the P2P link; False on a
        WebRTC station link, whose media requests raise :class:`UnsupportedError` before
        anything is sent: a camera's live view there is a WebRTC live call beside the
        session (:meth:`~...station.Station.live_route`)."""
        return self._p2p_link is not None

    @property
    def tags_live_camera(self) -> bool:
        """Whether this station's live frames name the streaming camera (subheader byte 2)
        and a frame for another camera is dropped: a HomeBase (serial ``T80…``), as in the
        eufy app's live decryptor. A standalone device's tag is not its channel (a T8442 and a
        T8200 tag channel-0 video 1), and the app does not check it there."""
        return "T80" in self.serial

    @property
    def homebase3(self) -> bool:
        """Whether this station is a HomeBase 3 (T8030): the app's live open then carries
        its multi-camera fields."""
        return connect_type(self.serial, self.serial) is ConnectType.HB3

    @property
    def announced(self) -> bool:
        """Whether a ``ConnectionChanged(connected=True)`` stands for a live connection."""
        return self._announced and self.connected

    @property
    def last_error(self) -> EufySecurityError | None:
        """The last connection failure; cleared by the next answered parameter read, and a
        key failure also by the next successful handshake (see :meth:`async_connect`)."""
        return self._last_error

    @property
    def host(self) -> str | None:
        """The station's LAN address (learned from discovery when not given); None on
        another link than P2P."""
        return None if self._p2p_link is None else self._p2p_link._host

    @property
    def search_host(self) -> str | None:
        """The address discovery is sent to, as configured; None broadcasts (and on
        another link than P2P)."""
        return None if self._p2p_link is None else self._p2p_link._search_host

    @property
    def extra_hosts(self) -> tuple[str, ...]:
        """Addresses discovery also searches by unicast (none on another link than P2P)."""
        return () if self._p2p_link is None else self._p2p_link._extra_hosts

    @property
    def connect_path(self) -> ConnectPath | None:
        """How the current or last link was set up (before this session's first link:
        the ``connect_path`` it was built with); None when unknown, and on another link
        than P2P."""
        return None if self._p2p_link is None else self._p2p_link._connect_path

    @property
    def lan_reply_blocked(self) -> bool:
        """Whether the current or last link came from a punch toward the station's
        address in this host's directly connected networks after its LAN search went
        unanswered for the on-link grace (:attr:`~..transport.PPPPTransport.lan_reply_blocked`):
        the station is on this host's network, but a firewall drops its LAN replies, so
        each connect needs its rendezvous servers. Each link sets it; before the first,
        the ``lan_reply_blocked`` the session was built with. False on another link than
        P2P."""
        return self._p2p_link is not None and self._p2p_link._lan_reply_blocked

    @property
    def local_port(self) -> int:
        """The pinned local UDP port; 0 binds an ephemeral one per session (and on
        another link than P2P)."""
        return 0 if self._p2p_link is None else self._p2p_link._local_port

    @property
    def did(self) -> Did | None:
        """The P2P id the current or last P2P link learned; None before one, and on
        another link than P2P."""
        return None if self._p2p_link is None else self._p2p_link._did

    @property
    def guard_mode(self) -> GuardMode | int | None:
        """The last selected guard mode known (param 1224; :attr:`GuardMode.SCHEDULE`
        while a schedule runs): observed over P2P, or noted from a push."""
        return self._param_state.guard_mode

    @property
    def active_mode(self) -> GuardMode | int | None:
        """The last effective guard mode known: the mode in force (param 1151, the
        ``0x047F`` report), which differs from :attr:`guard_mode` only under Schedule."""
        return self._param_state.active_mode

    @property
    def media_slot_channel(self) -> int | None:
        """The camera channel of the live stream holding this session's own media slot.

        ``None`` when the slot is free, or when it holds a recording or playback (which
        answer a request and carry no camera channel). Only a live view
        (:data:`CMD_START_REALTIME_MEDIA`) blocks a live still or a preset capture, so
        a consumer can end just that view's broadcast instead of every live view.

        A read is a point-in-time answer: the freed slot can be taken by another live
        open before a capture claims it. A capture opened with ``wait`` then waits for
        the slot up to its first-frame timeout.
        """
        return self._media_slot.live_channel

    def note_guard_mode(
        self, mode: GuardMode | int, active_mode: GuardMode | int | None = None
    ) -> None:
        """Record the modes a push delivered, without emitting a change.

        A report is emitted only when it differs from the last known modes; a change
        made elsewhere (the app) that only a push announced would otherwise swallow the
        report that moves the mode back. ``active_mode`` None: ``mode`` outside Schedule,
        else the effective mode stays as it was.
        """
        self._param_state.apply_modes(mode, active_mode)
        if not self.on_demand or self._param_state.guard_mode is None:
            return
        # A station reached on demand has no dump to follow the push: file the modes as
        # parameters, so its state (and a later, older cloud snapshot) sees them.
        self._param_state.file_modes("push")

    def cue_mode_read(self) -> bool:
        """Have the station asked for its guard mode within a few seconds; whether it is.

        False when nothing would ask it or the answer would not name the mode: no held
        session (a station reached on demand), one that is down, or a station whose dump
        lacks the mode."""
        if not (self._held and self.connected and self._param_state.dump_has_carried_mode()):
            return False
        if self._reprobe_at is None:
            self._reprobe_at = time.monotonic() + UNSOLICITED_REPROBE_DELAY
        return True

    def ingest_cloud_params(
        self,
        dev_type: int,
        params: Iterable[tuple[int, str, float | None]],
        *,
        replace: Collection[int] = (),
    ) -> int:
        """Merge the cloud's snapshot of a device's parameters; returns how many were news.

        ``params`` are ``(param_id, value, updated_at)`` of one device, ``dev_type`` the
        block they belong to (a standalone device's ``device_type``, filed through
        :attr:`block_aliases`). A value is taken only when it is newer than the one held
        (by P2P arrival or an earlier snapshot); an undated one only fills a gap. Those of
        ``replace`` are taken whatever their date: the caller has compared them. News
        emits ``ParamChanged`` (and ``GuardModeChanged``, as a cloud report) and completes
        a dump, so the station's state follows.
        """
        return self._param_state.ingest_cloud_params(dev_type, params, replace=replace)

    def apply_local_params(
        self, channel: int, values: Mapping[int, str], *, at: float | None = None
    ) -> None:
        """Merge parameter values a successful write just set on ``channel``, as one dump
        dated ``at`` (epoch seconds; default now).

        The device does not report them back at once; the next real dump overrides them.
        A standalone device's values are filed under every alias of its block. Emits
        ``ParamChanged`` for each change and notifies the dump listeners.
        """
        self._param_state.apply_local_params(channel, values, at=at)

    def apply_reported_params(self, channel: int, values: Mapping[int, str]) -> None:
        """Merge parameter values a device reported in another notify than a parameter
        notify (a garage door's state notify), as a parameter notify's: filed on the
        frame's device, dated now, replaced by the next dump's value. Emits
        ``ParamChanged`` for each change and notifies the dump listeners.
        """
        self._param_state.apply_notify(channel, values)

    @property
    def storage(self) -> StorageInfo | None:
        """The last storage record read or pushed on this session; None until one arrives."""
        return self._storage

    @property
    def params(self) -> Mapping[tuple[int, int], str | None]:
        """Every parameter held, keyed by ``(dev_type, param_id)``: the latest value of
        each, minus the blocks a full read no longer carries (see :meth:`add_dump_listener`)."""
        return self._param_state.params

    @property
    def param_origins(self) -> Mapping[tuple[int, int], ParamOrigin]:
        """The :attr:`params` keys whose value no dump delivered: a cloud snapshot's
        (:meth:`ingest_cloud_params`) or this library's own write
        (:meth:`apply_local_params`), until a dump carries the key again."""
        return self._param_state.param_origins

    def param_time(self, key: tuple[int, int]) -> float | None:
        """Epoch seconds :attr:`params` ``[key]`` dates from (see :meth:`ingest_cloud_params`);
        None when the key is not held."""
        return self._param_state.param_time(key)

    def has_dump(self) -> bool:
        """Whether a parameter dump of this session, over all its links, has come; a notify,
        a mode report, a push and a cloud snapshot are none."""
        return self._param_state.has_dump()

    def dump_has_carried(self, channel: int, param_id: int) -> bool:
        """Whether a parameter dump of this session, over all its links, has carried
        ``param_id`` for ``channel``, whatever replaced the value since; forgotten when a
        full read shows the device gone."""
        return self._param_state.dump_has_carried((channel, param_id))

    @property
    def expect_channels(self) -> frozenset[int]:
        """The paired sub-devices' channels every read without its own list waits for."""
        return self._param_state.expect_channels

    @expect_channels.setter
    def expect_channels(self, channels: Iterable[int]) -> None:
        self._param_state.expect_channels = channels

    @property
    def paired_channels(self) -> frozenset[int]:
        """The paired sub-devices' channels: the dump blocks that are never a standalone
        device's own, its own channel included when a paired device holds it. Not given:
        :attr:`expect_channels` without the standalone device's own."""
        return self._param_state.paired_channels

    @paired_channels.setter
    def paired_channels(self, channels: Iterable[int]) -> None:
        self._param_state.paired_channels = channels

    @property
    def command_channel(self) -> int:
        """The channel a 1350 command to the station itself names, in subheader byte 2
        (its low byte) and in the body's ``mChannel``: 255 for a HomeBase-class station,
        a standalone device's own channel (see
        :func:`~...station.base.command_channel`). -1 to 255; a ``ValueError`` outside.
        """
        return self._command_channel

    @command_channel.setter
    def command_channel(self, channel: int) -> None:
        self._command_channel = _checked_command_channel(channel)

    @property
    def unread_dump_keys(self) -> frozenset[str]:
        """Top-level keys of this session's parameter dumps that the library does not read."""
        return self._param_state.unread_dump_keys

    def merged_params(self) -> ParamDump:
        """A copy of :attr:`params` and the latest frame-level fields, as one dump."""
        return self._param_state.merged_params()

    def add_dump_listener(self, callback: Callable[[], None]) -> Unsubscribe:
        """Call ``callback`` once per completed parameter dump; returns the unsubscribe.

        A dump spans frames, so completion is signalled, not each frame:

        * a read (:meth:`async_get_params`) completes when it returns. When it waited
          for at least every channel in :attr:`expect_channels`, it is *full*: the
          blocks of channels it did not carry are dropped from :attr:`params` before
          the signal (a device removed from the base disappears; parameters missing
          from a block that did arrive are kept, since a block may be partial);
        * a dump nobody asked for (or a read's late block) completes as soon as the
          station block and every expected channel have arrived, else
          :data:`PARAM_SETTLE` seconds after its last frame. It drops nothing.

        A failing read signals nothing. A failing callback is logged, never raised.
        """
        return self._param_state.add_dump_listener(callback)

    @property
    def account_id(self) -> str:
        """The station owner's user id the session's commands name. Raises
        :class:`CommunicationError` before the credentials are loaded (:meth:`async_connect`
        loads them)."""
        return self._require_creds().account_id

    @property
    def user_name(self) -> str:
        """The account's name the session's credentials carry (the eufy app sends its
        nickname in a command's ``user_name``). Raises :class:`CommunicationError` before
        the credentials are loaded (:meth:`async_connect` loads them)."""
        return self._require_creds().user_name

    def add_notify_listener(
        self, callback: Callable[[Mapping[str, Any], FrameCipher], None]
    ) -> Unsubscribe:
        """Call ``callback(obj, cipher)`` with every JSON notify (0x0547) decoded, a
        request's answer included; returns the unsubscribe.

        An :attr:`~..models.FrameCipher.ECB` notify is forgeable by anyone on the LAN:
        use it for display state only. A failing callback is logged, never raised.
        """
        return self.add_channel_notify_listener(lambda obj, cipher, _channel: callback(obj, cipher))

    def add_channel_notify_listener(
        self, callback: Callable[[Mapping[str, Any], FrameCipher, int], None]
    ) -> Unsubscribe:
        """:meth:`add_notify_listener` for a notify whose JSON names no device:
        ``callback(obj, cipher, channel)`` also gets the channel its frame names (subheader
        byte 2)."""
        self._notify_listeners.append(callback)

        def unsubscribe() -> None:
            with contextlib.suppress(ValueError):
                self._notify_listeners.remove(callback)

        return unsubscribe

    def add_alarm_listener(self, callback: Callable[[AlarmFrame], None]) -> Unsubscribe:
        """Call ``callback(frame)`` with every alarm frame decoded (tone, siren, light),
        after the session took it; returns the unsubscribe. A failing callback is
        logged, never raised."""
        self._alarm_listeners.append(callback)

        def unsubscribe() -> None:
            with contextlib.suppress(ValueError):
                self._alarm_listeners.remove(callback)

        return unsubscribe

    def subscribe(self, callback: EventCallback) -> Unsubscribe:
        """Receive this session's events; returns the unsubscribe callable."""
        return self._bus.subscribe(callback)

    def stats(self) -> SessionStats:
        """A snapshot of this session's health counters (see :class:`SessionStats`)."""
        now = time.monotonic()
        link = self._link.stats()
        media = self._media_counters
        return SessionStats(
            connected=self.announced,
            connects=self._health.connects,
            reconnects=max(self._health.connects - 1, 0),
            connect_path=link.connect_path,
            connects_by_path=dict(self._health.connects_by_path),
            lan_reply_blocked=link.lan_reply_blocked,
            handshake_failures=self._health.handshake_failures,
            key_refreshes=self._health.key_refreshes,
            last_error=self._last_error_name,
            seconds_since_last_probe=now - self._last_probe if self._last_probe else None,
            seconds_since_last_event=(
                None if self._health.last_event_at is None else now - self._health.last_event_at
            ),
            events_by_type=dict(self._health.events_by_type),
            frames_by_cipher=dict(self._health.frames_by_cipher),
            ecb_state_refused=self.ecb_state_refused,
            dropped_undecodable=self._health.dropped_undecodable,
            receipts_by_code=dict(self._health.receipts_by_code),
            wrong_port_drops=self._health.retired_wrong_port_drops + link.wrong_port_drops,
            account_mismatch_seen=self._health.account_mismatch_seen,
            media_opens=media.opens,
            media_failures_by_type=dict(media.failures),
            media_failures_by_channel={
                str(channel): dict(counts)
                for channel, counts in sorted(media.failures_by_channel.items())
            },
            media_frames_by_variant=dict(media.variants),
            media_video_codecs=dict(media.codecs),
            media_codecs_by_channel={
                str(channel): codec.value
                for channel, codec in sorted(media.codecs_by_channel.items())
            },
            media_codec_overrides=dict(media.codec_overrides),
            media_codec_changes=dict(media.codec_changes),
            media_empty_nals=media.empty_nals,
            media_frames_without_nal=media.frames_without_nal,
            media_keyframes_rejected=media.keyframes_rejected,
            media_keyframe_continuations=media.keyframe_continuations,
            media_first_records=tuple(media.first_records),
            media_rejected_keyframe=media.rejected_keyframe,
            stills_by_format=dict(self._health.stills_by_format),
            still_late_replies=self.still_late_replies,
            still_file_mismatches=self.still_file_mismatches,
            trigger_frame_sessions=self._health.trigger_frame_sessions,
            extra_live_sessions=self._health.extra_live_opened,
            extra_live_sessions_open=len(self._budget.extra_live),
            recording_downloads=self._health.recording_downloads,
            recording_plays=self._health.recording_plays,
            media_slot_channel=self.media_slot_channel,
            conn_init_version=link.conn_init_version,
            cipher_id=link.cipher_id,
            conn_init_reply=link.conn_init_reply,
            key_probe=link.key_probe,
            key_override=link.key_override,
            static_key_session=self.static_key_session,
            own_key_lost=self.own_key_lost,
            media_frames_dropped_for_reader=media.dropped_for_reader,
            media_frames_skipped_for_keyframe=media.skipped_for_keyframe,
            media_pframes_without_start_code=media.pframes_without_start_code,
            state_frames_by_encryption=dict(self._health.state_frames),
            state_authenticated=self.state_authenticated,
            device_pings_received=self._health.device_pings,
            device_pings_answered=self._health.device_ping_answers,
            device_ping_answers_failed=self._health.device_ping_failures,
            rtc=link.rtc,
            last_connects=self._recorder.last_connects(),
            last_commands=self._recorder.last_commands(),
        )

    def connecting_for(self, purpose: Purpose) -> AbstractContextManager[None]:
        """Within the block, a connect this task makes is recorded as made for ``purpose``
        (:attr:`SessionStats.last_connects`)."""
        return self._recorder.purpose(purpose)

    def as_one_command(self, command: Callable[[], int]) -> OneCommand:
        """The block is one 1350 ``command`` in :attr:`SessionStats.last_commands`, from the
        connect it needs to its end, whatever it sends; another task's sends too, within
        :meth:`~.recorder.OneCommand.step`. :meth:`~.recorder.OneCommand.to` names its
        channel. When ``command`` raises, the block runs all the same and each send is its own
        entry."""
        return OneCommand(
            self._recorder, lambda: CommandId(Purpose.COMMAND, CommandForm.PAYLOAD, command())
        )

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def async_connect(self) -> None:
        """Connect and establish the encrypted session (no-op when already up).

        The credentials are loaded after CONN_INIT, for the cipher the station names
        there; a cloud error from that load ends the attempt. A cipher key that no
        longer unwraps the station's challenge is re-fetched
        once through the credential provider (which enforces its own cooldown).
        Only a fetch that returned a key sets the stale-key latch; a failed fetch
        raises its own error and sets nothing. While the latch is set, a rejected key
        raises :class:`KeyRejectedError` without fetching, until a handshake
        succeeds (which clears it), ``KEY_REFRESH_SLOW_RETRY`` passes (one more fetch),
        or the latch is released. A re-fetched key that is rejected too raises
        :class:`KeyRejectedError`. An RSA key that does not parse at all is neither
        re-fetched (the cloud serves the same bytes again) nor latched: like the eufy app,
        the session runs under the static key (:attr:`static_key_session`). Credentials
        without the key the station's handshake needs are re-fetched once, an RSA
        handshake's on the same link (a re-fetch refused by the cooldown counts as one).
        Still without it, an RSA handshake runs under the static key as the eufy app does,
        and its later connects skip the re-fetch for that cipher until
        ``FORCED_REFRESH_COOLDOWN`` passes; an ECIES one raises
        :class:`CipherUnusableError` (reason ``no_ecc_key``). Neither sets the latch. Credentials for
        another cipher than the station names are re-fetched once, and still for another
        cipher raise :class:`HandshakeError` without the latch. After
        :meth:`async_close` every call raises :class:`StationUnreachableError`: a closed
        session has no owner left to close it again.

        On an on-demand station, which no start or supervisor reports for, a key failure (a
        :class:`HandshakeError`, :class:`CipherUnavailableError` or
        :class:`CipherKeyMissingError`) is recorded in :attr:`last_error` and reported as
        ``ConnectionChanged(connected=False)`` once per outage; a station that is asleep or
        out of reach, and a connect that ends after :meth:`async_close`, report nothing. A
        handshake that succeeds clears a key failure from :attr:`last_error`, and on an
        on-demand station also announces the session (``connected=True``), which ends the
        outage.
        """
        self._raise_if_closed()
        async with self._connect_lock:
            self._raise_if_closed()
            if self.connected and self._probably_asleep():
                self._teardown("the on-demand station is asleep", cause=DisconnectCause.IDLE)
            if self.connected:
                # A caller holds no lock between here and its `_op`, so without this
                # the idle check could tear the link down underneath the very command
                # that just connected for it.
                self._last_used = time.monotonic()
                return
            with self._recorder.connecting():
                self._prepare_connect()
                try:
                    await self._link.connect()
                except _KEY_FAILURES as err:
                    if self.on_demand and not self._closed:
                        self._report_failure(err)
                    raise
                self._last_used = time.monotonic()
                if self._closed:  # closed while the handshake ran
                    self._teardown("closed by the client", cause=DisconnectCause.CLOSED)
                    self._raise_if_closed()
                if not self._link.connected:  # lost after the handshake (the key's record)
                    raise StationUnreachableError("the link went down during the connect")
            self._report_link_up()
            if isinstance(self._last_error, _KEY_FAILURES):
                self._last_error = None  # the station took the key
                if self.on_demand:
                    # Its state read, which announces a held session, may never come.
                    self._announce_connected()

    async def async_start(
        self, *, probe_every: float = PROBE_EVERY, stale_after: float = STALE_AFTER
    ) -> None:
        """Keep the session up in the background: connect, poll, reconnect.

        The first connection is awaited so setup errors (bad credentials, an
        unreachable station) surface to the caller — but the supervisor is started
        either way, so a station that is off when its consumer boots is picked up
        as soon as it answers. Afterwards the supervisor retries with backoff and
        reports through :class:`~...events.ConnectionChanged`. A failed first start is
        reported there too (``connected=False`` with its cause), besides being raised.
        """
        self._raise_if_closed()
        if self.on_demand:
            # Nothing to hold: connect when an operation needs it, close when idle.
            if self._supervisor is None or self._supervisor.done():
                self._supervisor = asyncio.get_running_loop().create_task(
                    self._close_when_idle(), name=f"eufy-p2p-idle-{self._log_name}"
                )
            return
        self._held = True
        try:
            with self._recorder.purpose(Purpose.START):
                await self.async_connect()
            await self.async_get_params()
        except EufySecurityError as err:
            self._report_failure(err)
            raise
        finally:
            # Only supervise a session that is still open. ``async_close`` can run while
            # this method is still awaiting the connect, and it cancels a supervisor
            # that does not exist yet; creating one here regardless would leave a task
            # nothing ever cancels, looping forever on a dead session.
            if not self._closed and (self._supervisor is None or self._supervisor.done()):
                self._supervisor = asyncio.get_running_loop().create_task(
                    self._supervise(probe_every, stale_after), name=f"eufy-p2p-{self._log_name}"
                )

    async def async_close(self) -> None:
        """Stop supervising and close the session for good. A cancel of the caller does not
        cut it short: it is raised once the session is closed."""
        await run_to_end(self._close(), _LOGGER, f"{self._log_name}: closing the session")

    async def _close(self) -> None:
        self._closed = True
        self._param_state.cancel_push_timer()
        if self._supervisor is not None:
            what = f"{self._log_name}: supervising"
            # Only a cancel of every task (the loop ends) lands here: the link still closes.
            with contextlib.suppress(asyncio.CancelledError):
                await cancel_and_reap([self._supervisor], _LOGGER, what)
            self._supervisor = None
        self._teardown("closed by the client", cause=DisconnectCause.CLOSED)
        answer, self._device_ping_task = self._device_ping_task, None  # cancelled by the teardown
        for extra in list(self._budget.extra_live):
            extra._budget.end_extra_live()
        self._budget.notify_capacity()
        await self._link.close()
        if answer is not None:
            await asyncio.wait((answer,))

    # ── requests ─────────────────────────────────────────────────────────────

    @recorded_read(FrameType.PARAM_NOTIFY, form=CommandForm.BARE)
    async def async_get_params(
        self,
        *,
        timeout: float | None = None,
        expect_channels: Iterable[int] | None = None,
        expect_params: Mapping[int, Collection[int]] | None = None,
    ) -> ParamDump:
        """Read every parameter of the station and its sub-devices (pure read).

        Returns once the station's own block (dev_type 255, which carries the guard
        mode) has arrived and either every channel in ``expect_channels`` has
        reported too or sub-device blocks have had :data:`PARAM_SETTLE` seconds to
        follow. Pass the paired devices' channels (here or to the constructor, the
        default) to skip the settle wait: on a HomeBase 3 they all ride in the
        station's own frame. With no channels expected, the settle always runs.

        ``expect_params`` (channel → parameter ids) also gives those parameters
        :data:`PARAM_SETTLE` seconds to follow: on a device that is its own station any
        frame of a dump in several, or a push, can complete the channels, since every label
        no paired device claims is its own (:class:`~.params.OwnBlocks`).
        """
        timeout = _or(timeout, PARAM_QUERY_TIMEOUT)
        await self.async_connect()
        dump = ParamDump()
        channels = self._param_state.expect_channels if expect_channels is None else expect_channels
        expected = {STATION_CHANNEL, *channels}
        whole: _Waiter | None = None  # collects every frame of the read, for expect_params

        def complete() -> bool:
            # Only the station itself expected: nothing tells the last block, so settle.
            return (
                len(expected) > 1
                and expected <= dump.reported
                and all(
                    set(params) <= dump.devices.get(ch, {}).keys()
                    for ch, params in (expect_params or {}).items()
                )
            )

        def collect(inbound: Inbound) -> None:
            if inbound.type == FrameType.PARAM_NOTIFY and (obj := inbound.json()) is not None:
                self._param_state.ingest_dump(dump, obj)

        def done(inbound: Inbound) -> ParamDump | None:
            collect(inbound)
            return dump if STATION_CHANNEL in dump.devices else None

        def rest(inbound: Inbound) -> bool | None:
            collect(inbound)
            return True if complete() else None

        rtc = self._p2p_link is None

        def send() -> None:
            self._send_secure(
                PARAM_QUERY_RTC if rtc else PARAM_QUERY_ALL,
                frame_type=FrameType.PARAM_NOTIFY,
                dev_type=0 if rtc else STATION_HEADER_CHANNEL,
            )

        async with self._op("parameter read"):
            self._probing = True
            try:
                if expect_params:
                    whole = self._add_waiter(rest)
                await self._request(
                    send,
                    done,
                    timeout=timeout,
                    resend_after=PARAM_QUERY_RESEND_AFTER,
                    label="parameter query",
                )
                self._last_probe = time.monotonic()
                self._last_error = None
                self._announce_connected()
                if whole is not None:
                    await asyncio.wait({whole.future}, timeout=PARAM_SETTLE)
                    _raise_waiter_error(whole)
                elif not complete():
                    await self._listen(collect, PARAM_SETTLE, until=complete)
                full = self._param_state.expect_channels <= expected
                self._param_state.complete_dump(dump.devices.keys() if full else None)
            finally:
                if whole is not None:
                    self._remove_waiter(whole)
                self._probing = False
                self._probe_ended_at = time.monotonic()
        return dump

    @recorded(
        lambda *_, scalar=False, **__: _write(
            CommandForm.SCALAR if scalar else CommandForm.PAYLOAD, CMD_SET_ARMING
        )
    )
    async def async_set_guard_mode(  # noqa: C901
        self, mode: GuardMode, *, timeout: float | None = None, scalar: bool = False
    ) -> GuardMode | int:
        """Arm or disarm; returns the mode the station applied.

        The request is the 1350 payload object ``{mode_type, user_name}``, or with
        ``scalar`` the station scalar 1224 (frame type 1224, channel 255,
        ``[u32 mode][char[128] account]``): the form the eufy app sends a station whose
        handler builds a bare 1224 (see docs/protocol/commands.md § Guard mode). Over
        WebRTC the scalar's body goes in clear inside the link's seal, and the station's
        acknowledgement of it is its result (declared, eufy app), its positive codes
        excepted (below).

        The station's answer is read as the eufy app reads it (declared, eufy app):

        - the arm's own result with code 0 (a 0x0547 naming 1224, the scalar's reply, on
          an RSA session the channel-0 result of the arm's own send, after every result
          owed to an earlier send) is final: the mode is filed as this library's write
          (:attr:`param_origins`) and returned, without waiting for a mode report;
        - a non-zero code raises: -108 and -103 :class:`CommandUnsupportedError`, -104
          :class:`AccountRejectedError`, any other :class:`CommandRejectedError`; on a GCM
          session a non-zero receipt too;
        - a GCM receipt 0 only says the station took the command off its queue: it stops
          the resend, and the arm waits on for its result, a report or the read-back. On
          the WebRTC link the station's acknowledgement 0 of the payload object reads the
          same way, and so does a positive one of the scalar, or one that is the scalar
          itself come back: the app takes those as success, but no other word says the
          station armed (a library rule, for arming only;
          :meth:`StationLink.unproven_code`);
        - a guard-mode report (0x047F) that comes first answers it, under any encryption
          (:meth:`_take_state`); another mode than asked raises
          :class:`CommandRejectedError`. While :attr:`GuardMode.SCHEDULE` is asked for,
          a report carries the slot's mode and answers nothing;
        - with neither, the mode is read back: the station is silent when asked for the
          mode it is in, so the asked mode is success. Anything else raises
          :class:`CommandNotAppliedError` (the transport ACK alone is no success; the
          classic case is an ``account_id`` that is not the owner's), or
          :class:`DeviceTimeoutError` when not even the datagram was acknowledged.

        The arm waits for its channel-0 result up to :func:`result_timeout` from the send,
        as every command does; after a receipt it waits ``timeout`` (default
        :data:`COMMAND_TIMEOUT`, the library's own window) from the send for the reply or a
        report, then reads the mode back. A busy result is resent once
        (:func:`~.core.resend_busy`).

        A later report or dump still moves the mode. Whether the station has ``mode`` is
        the caller's check (:meth:`~...station.Station.target_mode_name`).
        """
        request_started = time.monotonic()
        timeout = _or(timeout, COMMAND_TIMEOUT)
        await self.async_connect()
        creds = self._require_creds()
        if scalar and self._p2p_link is None:
            # Another link seals the plaintext body itself: no ECB inside it.
            header, plain = ecb_scalar_body(CMD_SET_ARMING, int(mode), creds.account_id)

            def send_once() -> int:
                return self._send_secure(plain, frame_type=CMD_SET_ARMING, dev_type=header)

        elif scalar:
            key, encryption = self._keys.scalar_cipher()

            def send_once() -> int:
                seq = self._keys.ecb_seq
                self._keys.ecb_seq = (seq + 1) & 0xFF
                frame = encode_ecb_scalar_frame(
                    key, CMD_SET_ARMING, int(mode), creds.account_id, seq=seq, encryption=encryption
                )
                index = self._p2p._send_request(CMD_SET_ARMING, frame, self._require_transport())
                self._recorder.sent()
                return index

        else:
            body = self._station_msg(
                creds.account_id, CMD_SET_ARMING, arm_payload(mode, creds.user_name)
            )

            def send_once() -> int:
                return self._send_secure(body)

        slots: set[int] = set()  # an RSA session's result slots of the arm's sends

        def send() -> int:
            first = self._result_slot()
            index = send_once()
            slots.update(range(first + 1, self._result_slot() + 1))
            return index

        applied = False
        taken = False
        taken_code = RECEIPT_TAKEN
        processed_at: float | None = None
        reported: list[int] = []
        schedule = mode is GuardMode.SCHEDULE

        def match(inbound: Inbound) -> int | None:
            nonlocal applied, taken, taken_code, processed_at
            code = self._arm_result(inbound, scalar=scalar)
            from_result = scalar  # a scalar's code is its channel-0 result, a reply's is not
            if code is None and inbound.type == FrameType.CMD_TRANSFER and not scalar:
                code = inbound.receipt()
                from_result = True
                if code is not None:
                    slot = inbound.result_slot()
                    if slot is not None and slot not in slots:
                        return None  # the result of a send before the arm
                    if slot is None and code == RECEIPT_TAKEN:
                        taken = True  # a GCM receipt: off the queue, not applied
                        receipt.set()
                        return None
            if code is not None:
                if code != 0:
                    raise _receipt_error(CMD_SET_ARMING, code, from_result=from_result)
                if scalar and (unproven := self._link.unproven_code(inbound.frame)) is not None:
                    taken, taken_code = True, unproven  # the station's word, not that it armed
                    receipt.set()
                    return None
                applied = True
                return int(mode)
            if inbound.type == FrameType.ALARM_MODE_NOTIFY:
                value = inbound.alarm_mode()
                if value is not None:
                    reported.append(value)
                    if not schedule:
                        return value
                    # A slot's mode, not the selection: processed, not confirmed.
                    processed_at = processed_at or time.monotonic()
            return None

        indices: list[int] = []

        result_wait = result_timeout(CMD_SET_ARMING if scalar else FrameType.CMD_TRANSFER)
        receipt = asyncio.Event()

        def reset() -> None:  # each send of the arm reads its own answer
            nonlocal applied, taken, taken_code, processed_at
            applied, taken, taken_code, processed_at = False, False, RECEIPT_TAKEN, None
            reported.clear()
            slots.clear()
            receipt.clear()

        async def attempt() -> None:
            reset()
            waiter = self._add_waiter(match)
            started = time.monotonic()
            self._arming_to = mode
            try:
                indices[:] = [send()]
                sent = time.monotonic()
                resent = not self._resends_commands()
                while not waiter.future.done():
                    now = time.monotonic()
                    # The channel-0 result is waited for as long as any command's; after a
                    # receipt the library's own window for the reply or report.
                    end = sent + (timeout if taken else max(timeout, result_wait))
                    remaining = end - now
                    if processed_at is not None:
                        # The station took it; give its result a moment.
                        remaining = min(remaining, processed_at + MODE_REPORT_GRACE - now)
                    if remaining <= 0:
                        break
                    step = remaining if resent else min(remaining, COMMAND_RESEND_AFTER)
                    flag = None if taken else asyncio.ensure_future(receipt.wait())
                    waits: set[asyncio.Future[Any]] = {waiter.future}
                    if flag is not None:
                        waits.add(flag)
                    try:
                        await asyncio.wait(waits, timeout=step, return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        if flag is not None:
                            flag.cancel()
                    if not (waiter.future.done() or resent or taken or processed_at is not None):
                        _LOGGER.debug("%s: no answer to the arm yet; resending", self._log_name)
                        indices.append(send())
                        resent = True
            finally:
                self._recorder.taken(taken)  # also when the wait was cut short
                self._arming_to = None
                self._remove_waiter(waiter)
            _LOGGER.debug(
                "%s: arm settled after %.0f ms: result %s, receipt %s, mode reports %s",
                self._log_name,
                (time.monotonic() - started) * 1000,
                "code 0" if applied else "none",
                taken_code if taken else "none",
                reported or "none",
            )
            _raise_waiter_error(waiter)  # the session was lost, or the station rejected it

        async with self._op("guard mode write"):
            _LOGGER.info(
                "%s: setting guard mode %s%s",
                self._log_name,
                mode.name,
                " (station scalar)" if scalar else "",
            )
            await resend_busy(attempt, started=request_started, log_name=self._log_name)

        if applied:
            self._param_state.set_modes(mode, None if schedule else mode)
            self._param_state.file_modes("arm", origin_kind=ParamOrigin.LOCAL_WRITE)
            return mode
        if reported and not schedule:
            result = as_guard_mode(reported[-1])
            self._param_state.set_modes(result, result)
            # The report is the station's word on its mode: file it as its parameters,
            # so the state follows it on a station no dump follows (one reached on
            # demand, one whose dump lacks the mode) until a newer dump or cloud
            # snapshot says otherwise.
            self._param_state.file_modes("arm", origin_kind=ParamOrigin.LOCAL_WRITE)
            if result != mode:
                # The error's code is the station's mode, not a refusal's code.
                self._recorder.note(CommandResult.NOT_APPLIED)
                raise CommandRejectedError(
                    CMD_SET_ARMING, int(result), f"station applied {result!r}"
                )
            return result
        error = self._unanswered_error(CMD_SET_ARMING, 0, indices)
        current = (await self.async_get_params()).guard_mode
        if current == mode:
            _LOGGER.debug(
                "%s: no result for the arm; the station reports %s", self._log_name, mode.name
            )
            return mode
        if taken:
            answer = "receipt" if taken_code == RECEIPT_TAKEN else "code"
            raise CommandNotAppliedError(
                CMD_SET_ARMING,
                f"the station took the arm ({answer} {taken_code}) but reports guard mode "
                f"{current!r}",
            )
        raise error

    def _arm_result(self, inbound: Inbound, *, scalar: bool) -> int | None:
        """The code of a reply naming the arm in ``inbound``, else None: the scalar's
        reply (frame type 1224, the code in clear at ``payload[0:4]``), or a 0x0547 reply
        naming 1224 to the payload form. Its channel-0 receipt or result names no
        command and is attributed in the arm's matcher."""
        if scalar:
            return self._scalar_code(inbound, CMD_SET_ARMING)
        return self._command_code(inbound, CMD_SET_ARMING)

    def _scalar_code(self, inbound: Inbound, command: int) -> int | None:
        """The result code of the scalar ``command`` in ``inbound``, else None: on P2P
        :func:`_scalar_result`; on another link the acknowledgement of a frame of type
        ``command`` on the request channel (:meth:`StationLink.decode_receipt`, an empty
        body 0), as the eufy app reads it."""
        if self._p2p_link is not None:
            return _scalar_result(inbound, command)
        if inbound.type != command:
            return None
        receipt = self._decode_receipt(inbound.channel, inbound.frame)
        return None if receipt is None else receipt[0]

    @recorded(
        lambda _self, command, *, channel=STATION_CHANNEL, **_: _write(
            CommandForm.PAYLOAD, command, channel
        )
    )
    async def async_send_command(
        self,
        command: int,
        *,
        channel: int = STATION_CHANNEL,
        value3: int = 0,
        payload: Mapping[str, Any] | Sequence[Any] | None = None,
        timeout: float | None = None,
        confirm: Callable[[], asyncio.Future[Any]] | None = None,
        head: Mapping[str, Any] | None = None,
        transaction_on_bean: bool = False,
        receipt_result: bool = False,
        on_receipt: Callable[[], None] | None = None,
    ) -> CommandOutcome:
        """Send a GCM command object and report how far it got.

        The frame's subheader and the body's ``mChannel`` name ``channel``, and for the
        station itself (255) the session's :attr:`command_channel`, as the app's do: a
        HomeBase passes the command on to a paired Wi-Fi camera only then.

        ``APPLIED`` needs a 0x0547 reply naming ``command`` with a zero code; a
        non-zero code raises :class:`CommandRejectedError`. ``DELIVERED`` means the
        station acknowledged the datagram (and usually sent receipt code 0, "taken off
        the queue") but no reply within ``timeout`` (default :data:`COMMAND_TIMEOUT`).
        Raises :class:`DeviceTimeoutError` when neither a receipt nor an ACK came within
        the command's result wait (:func:`result_timeout`).

        The station's command receipt decides two things. A receipt with code -108
        raises :class:`CommandUnsupportedError` (the firmware does not handle the
        command), -104 :class:`AccountRejectedError`, any other non-zero code
        :class:`CommandRejectedError`. The command is resent once only when neither a
        receipt nor an ACK came back: resending into the station's queue would queue a
        second copy. A command without a receipt by ``timeout`` waits for it up to
        :func:`result_timeout` after sending, still holding the op lock.

        Receipts carry no command id. One arriving while this command is in flight is
        taken as its receipt: commands are serialised, but a media open, still fetch,
        history query or live-stream stop sent just before (none of them holds the lock
        until its receipt) can still have its receipt arrive now. Those are taken
        (code 0), so the effect is at most a skipped resend; a ``receipt_result``
        request leaves those naming another channel.

        ``confirm``, for a command whose effect the station reports in another frame, is called once
        under the command lock just before the first send; the future it returns counts as the
        result once done (``APPLIED``), ending the wait like a 0x0547 reply. ``head`` holds fields
        the command object carries before ``account_id`` and ``transaction_on_bean`` keeps the
        request's ``transaction`` on the command object (:func:`~..messages.device_msg`).

        ``receipt_result`` takes receipt code 0 as the request's result, the app's result for an
        accessory's alarm test: it returns ``DELIVERED`` at the receipt (``APPLIED`` when a 0x0547
        reply or ``confirm`` came first), and an ACK without a receipt raises
        :class:`CommandNotAppliedError` instead of returning ``DELIVERED``. Such a request takes
        only a receipt that names its own channel (:meth:`_receipt_names`), so a still fetch's
        receipt arriving meanwhile is left to the fetch. ``on_receipt`` is called as that receipt
        ends the wait, before the caller resumes, so it also runs when the call is cancelled after
        the station took the request; an error it raises is logged and the receipt still ends the
        wait.
        """
        request_started = time.monotonic()
        timeout = _or(timeout, COMMAND_TIMEOUT)
        await self.async_connect()
        creds = self._require_creds()
        target = self._command_channel if channel == STATION_CHANNEL else channel
        body = device_msg(
            creds.account_id,
            command,
            payload if payload is not None else {},
            channel=target,
            value3=value3,
            transaction=str(int(time.time() * 1000)),
            head=head,
            transaction_on_bean=transaction_on_bean,
        )
        async with self._op("command"):
            # Called once, before the first send: only frames after it count.
            confirmed = None if confirm is None else confirm()
            return await resend_busy(
                lambda: self._command_attempt(
                    command,
                    body,
                    channel=channel,
                    target=target,
                    value3=value3,
                    timeout=timeout,
                    confirmed=confirmed,
                    receipt_result=receipt_result,
                    on_receipt=on_receipt,
                ),
                started=request_started,
                log_name=self._log_name,
            )

    async def _command_attempt(
        self,
        command: int,
        body: bytes,
        *,
        channel: int,
        target: int,
        value3: int,
        timeout: float,
        confirmed: asyncio.Future[Any] | None,
        receipt_result: bool,
        on_receipt: Callable[[], None] | None,
    ) -> CommandOutcome:
        """One send of :meth:`async_send_command`'s ``body`` and its wait; the caller holds
        the command lock."""
        receipt = asyncio.Event()
        taken: bool | None = None

        def match(inbound: Inbound) -> object | None:
            nonlocal taken
            if inbound.type == FrameType.CMD_TRANSFER and (code := inbound.receipt()) is not None:
                if receipt_result and not self._receipt_names(inbound, target):
                    _LOGGER.debug(
                        "%s: cmd %d: a receipt for channel %d, not this request's (channel %d)",
                        self._log_name,
                        command,
                        inbound.frame.subheader[2],
                        target & 0xFF,
                    )
                    return None
                receipt.set()
                taken = code == RECEIPT_TAKEN
                if code != RECEIPT_TAKEN:
                    raise _receipt_error(command, code)
                if not receipt_result:
                    return None
                if on_receipt is not None:
                    try:
                        on_receipt()
                    except Exception:
                        _LOGGER.warning(
                            "%s: cmd %d receipt hook failed", self._log_name, command, exc_info=True
                        )
                return _RECEIPT_RESULT
            code = self._command_code(inbound, command)
            if code is None:
                return None
            taken = code == 0  # a refusal takes a receipt 0 before it back
            _raise_for_code(command, code)
            return True

        _LOGGER.debug(
            "%s: cmd %d ch%d value3=%d / %s",
            self._log_name,
            command,
            channel,
            value3,
            self._param(command, channel).describe(),
        )
        waiter = self._add_waiter(match)

        def settle(_: asyncio.Future[Any]) -> None:
            if not waiter.future.done():
                waiter.future.set_result(True)

        try:
            if confirmed is not None:
                confirmed.add_done_callback(settle)
            indices = [self._send_secure(body, dev_type=target)]
            started = time.monotonic()
            clock, label = _StallClock(), f"cmd {command}"
            await self._wait_until(
                waiter.future,
                started + min(COMMAND_RESEND_AFTER, timeout),
                label,
                clock=clock,
                event=receipt,
            )
            if (
                self._resends_commands()
                and not waiter.future.done()
                and not receipt.is_set()
                and not self._link.acked(indices)
            ):
                _LOGGER.debug(
                    "%s: cmd %d (%s): no receipt or ACK after %.1fs; resending",
                    self._log_name,
                    command,
                    self._param(command, channel).label,
                    COMMAND_RESEND_AFTER,
                )
                indices.append(self._send_secure(body, dev_type=target))
            await self._wait_until(waiter.future, started + timeout, label, clock=clock)
            if not waiter.future.done() and not receipt.is_set():
                _LOGGER.debug(
                    "%s: cmd %d (%s) %s, no receipt yet; waiting for it",
                    self._log_name,
                    command,
                    self._param(command, channel).label,
                    "acknowledged" if self._link.acked(indices) else "no ACK",
                )
                await self._wait_until(
                    waiter.future,
                    started + result_timeout(FrameType.CMD_TRANSFER),
                    label,
                    clock=clock,
                    event=receipt,
                )
        finally:
            if taken is not None:  # also when the wait was cut short
                self._recorder.taken(taken)
            if confirmed is not None:
                confirmed.remove_done_callback(settle)
            self._remove_waiter(waiter)
        _raise_waiter_error(waiter)  # the session was lost, or the station rejected it
        if waiter.future.done() and not waiter.future.cancelled():
            if waiter.future.result() is not _RECEIPT_RESULT:
                return CommandOutcome.APPLIED
            _LOGGER.debug(
                "%s: cmd %d (%s) receipt 0, the app's result for this request: DELIVERED",
                self._log_name,
                command,
                self._param(command, channel).label,
            )
            return CommandOutcome.DELIVERED
        if receipt_result and self._link.acked(indices):
            raise CommandNotAppliedError(
                command, f"command {command} acknowledged without the station's receipt"
            )
        if receipt.is_set() or self._link.acked(indices):
            _LOGGER.debug(
                "%s: cmd %d (%s) acknowledged without a result (receipt %s): DELIVERED",
                self._log_name,
                command,
                self._param(command, channel).label,
                "0" if receipt.is_set() else "none",
            )
            return CommandOutcome.DELIVERED
        waited = max(timeout, result_timeout(FrameType.CMD_TRANSFER))
        raise DeviceTimeoutError(f"no reply from the station within {waited:.0f}s")

    @recorded(lambda *_, **__: _write(CommandForm.JSON, CMD_SET_ALL_ACTION))
    async def async_set_mode_table(
        self,
        table: ModeTable,
        *,
        verify: bool = True,
        timeout: float | None = None,
        one_block: bool = False,
    ) -> None:
        """Write one guard mode's whole action table (``SET_ALL_ACTION``, 1255) and
        confirm it by reading the parameters back.

        The frame type is 1255 and the body the table's JSON (see
        :mod:`..mode_actions`). The station answers only with a receipt; a non-zero
        receipt code raises :class:`CommandRejectedError`, but a zero one is not taken
        as success: every value the table leaves (each device's action and delays for
        the mode) is read back, and :class:`CommandNotAppliedError` names the first that
        differs after :data:`MODE_TABLE_READBACK_ATTEMPTS` reads. No resend: the station
        queues channel-0 frames, so a resend would only queue a second table. Raises
        :class:`DeviceTimeoutError` when not even the datagram was acknowledged, and
        ``UnsupportedError`` for a table whose delays cannot be expressed (before
        anything is sent). ``verify=False`` skips the read-back. ``one_block``: the
        station is a device of its own, whose dump may come in several frames of one
        block, so the read-back waits for the parameters it checks (``expect_params`` of
        :meth:`async_get_params`).
        """
        _LOGGER.info(
            "%s: writing the %s mode table (%d devices)",
            self._log_name,
            table.mode.name,
            len(table.actions),
        )
        # Acknowledged without a receipt: the read-back decides.
        taken = await self.async_send_json_frame(CMD_SET_ALL_ACTION, table.encode, timeout=timeout)
        if verify:
            await self._confirm_params(CMD_SET_ALL_ACTION, table.params(), one_block=one_block)
        else:
            self._recorder.note(CommandResult.DELIVERED if taken else CommandResult.NO_ANSWER)

    @recorded(
        lambda _self, command, *_, header_channel=STATION_HEADER_CHANNEL, **__: _write(
            CommandForm.JSON, command, header_channel
        )
    )
    async def async_send_json_frame(
        self,
        command: int,
        body: Callable[[str], bytes],
        *,
        header_channel: int = STATION_HEADER_CHANNEL,
        timeout: float | None = None,
    ) -> bool:
        """Send ``body(owner account id)`` (a JSON document) as a frame whose type is
        ``command``, the way the app sends a mode table (1255), the mode list (1256), the
        schedule (1254) and the JSON-text settings (1271, 1404), and wait for the station's
        receipt of that type on channel 0. ``header_channel`` is the subheader's channel
        byte (:data:`~..messages.JSON_TEXT_CALLER_CHANNEL_CMDS`: the device's channel).

        Returns True for receipt code 0 and False when the station acknowledged the
        datagram but sent no receipt within ``timeout`` (default :func:`result_timeout`).
        Neither is a read-back: the
        caller confirms the write. A non-zero receipt raises
        :class:`CommandRejectedError`; no acknowledgement :class:`DeviceTimeoutError`.
        No resend: the station queues channel-0 frames, so a resend would queue a
        second copy.
        """
        started = time.monotonic()
        timeout = _or(timeout, result_timeout(command))
        await self.async_connect()
        plaintext = body(self._require_creds().account_id)

        def match(inbound: Inbound) -> int | None:
            return inbound.receipt() if inbound.type == command else None

        async def attempt() -> bool:
            _LOGGER.debug(
                "%s: tx JSON frame %d ch%d (%d bytes): %s",
                self._log_name,
                command,
                header_channel,
                len(plaintext),
                Payload(decode_json_payload(plaintext)),
            )
            indices: list[int] = []
            try:
                code = cast(
                    int,
                    await self._request(
                        lambda: indices.append(
                            self._send_secure(
                                plaintext, frame_type=command, dev_type=header_channel
                            )
                        ),
                        match,
                        timeout=timeout,
                        label=f"cmd {command}",
                    ),
                )
            except DeviceTimeoutError:
                error = self._unanswered_error(command, 0, indices)
                if isinstance(error, DeviceTimeoutError):
                    raise error from None
                return False
            _raise_for_code(command, code, from_result=True)
            self._recorder.taken()
            return True

        async with self._op(f"cmd {command} write"):
            return await resend_busy(attempt, started=started, log_name=self._log_name)

    async def _confirm_params(
        self, command: int, expected: Mapping[int, Mapping[int, int]], *, one_block: bool = False
    ) -> None:
        """Read parameters until every ``channel → {param: value}`` in ``expected`` holds;
        ``one_block`` as in :meth:`async_set_mode_table`."""
        needed = {ch: values.keys() for ch, values in expected.items()} if one_block else None
        problem = ""
        for attempt in range(MODE_TABLE_READBACK_ATTEMPTS):
            dump = await self.async_get_params(
                expect_channels=expected.keys(), expect_params=needed
            )
            problem = ""
            for channel, values in sorted(expected.items()):
                block = dump.devices.get(channel, {})
                for param, want in sorted(values.items()):
                    got = table_param_value(param, block.get(param))
                    if got != want:
                        reported = "does not report it" if got is None else f"reports {got}"
                        label = self._param(param, channel).label
                        problem = (
                            f"channel {channel} param {param} ({label}): wrote {want}, "
                            f"station {reported}"
                        )
                        break
                if problem:
                    break
            if not problem:
                return
            if attempt + 1 < MODE_TABLE_READBACK_ATTEMPTS:
                await asyncio.sleep(MODE_TABLE_READBACK_DELAY)
        raise CommandNotAppliedError(command, f"command {command} not confirmed: {problem}")

    async def async_set_tone_file(
        self, seconds: int, *, timeout: float | None = None
    ) -> CommandOutcome:
        """Sound the station's siren for ``seconds`` (0 stops it): SET_TONE_FILE (1201)
        :func:`~..messages.tone_file_payload` with the session's user name, ``mChannel`` 0.

        Alarm-affecting. A HomeBase 3 acknowledges the command without a result and
        reports the siren in its alarm-tone frame (:mod:`..alarm`). Returns and raises as
        :meth:`async_send_alarm`.
        """
        return await self.async_send_alarm(
            CMD_SET_TONE_FILE,
            tone_file_payload(seconds, USER_NAME_SLOT),
            channel=0,
            on=seconds > 0,
            timeout=timeout,
        )

    @recorded(
        lambda _self, command, *_, channel, **__: _write(CommandForm.PAYLOAD, command, channel)
    )
    async def async_send_alarm(
        self,
        command: int,
        payload: Mapping[str, Any],
        *,
        channel: int,
        on: bool,
        by_type: bool = False,
        timeout: float | None = None,
        receipt_result: bool = False,
        on_receipt: Callable[[], None] | None = None,
    ) -> CommandOutcome:
        """Start (``on``) or stop an alarm: ``command`` with ``payload`` on ``channel``; a
        payload value equal to :data:`~..devices.device_alarm.USER_NAME_SLOT` is the
        session's user name.

        Alarm-affecting. Returns ``APPLIED`` as soon as a result arrives or an alarm frame
        received after the send shows the alarm in the asked state: for SET_TONE_FILE
        (1201) the alarm-tone frame on any channel (the alarm on, or ended), for any other
        command (SET_DEVS_TONE_FILE (1202), an accessory's 1826, 1871 or 61017) the
        device-siren frame on ``channel``, read as the state is read
        (:meth:`~..alarm.AlarmFrame.state`): with ``by_type`` (a channel whose frames the
        app reads by type, an accessory's) by its event type alone, so ``[10, 0]``
        confirms a start and ``[16, 5]`` a stop; otherwise by its time left too, and a
        frame that changes no state, ``[10, 0]`` or ``[16, 5]``, confirms nothing. A
        frame arriving after the command's own wait still counts within ``timeout``
        (:data:`TONE_CONFIRM_TIMEOUT`) of the call. Otherwise returns and raises as
        :meth:`async_send_command` (``DELIVERED``: acknowledged, never confirmed).

        ``receipt_result`` and ``on_receipt`` are passed on to :meth:`async_send_command`; with
        ``receipt_result`` its ``DELIVERED`` (receipt code 0, the app's result for this request)
        returns at once, without waiting for the frame.
        """
        await self.async_connect()
        creds = self._require_creds()
        body = {k: creds.user_name if v == USER_NAME_SLOT else v for k, v in payload.items()}
        started = time.monotonic()
        tone: asyncio.Future[AlarmChanged] = asyncio.get_running_loop().create_future()
        siren: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        tone_entry, siren_entry = (on, tone), (channel, on, by_type, siren)
        future: asyncio.Future[Any] = tone if command == CMD_SET_TONE_FILE else siren

        def watch() -> asyncio.Future[Any]:
            # Under the lock: only frames after the send count.
            if command == CMD_SET_TONE_FILE:
                self._tone_waiters.append(tone_entry)
            else:
                self._siren_waiters.append(siren_entry)
            return future

        try:
            outcome = await self.async_send_command(
                command,
                channel=channel,
                payload=body,
                timeout=timeout,
                confirm=watch,
                receipt_result=receipt_result,
                on_receipt=on_receipt,
            )
            if outcome is CommandOutcome.APPLIED or receipt_result:
                return outcome
            left = started + _or(timeout, TONE_CONFIRM_TIMEOUT) - time.monotonic()
            try:
                await asyncio.wait_for(future, max(left, 0.0))
            except TimeoutError:
                return outcome
            self._last_used = time.monotonic()  # the confirming frame came outside the lock
            return CommandOutcome.APPLIED
        finally:
            if tone_entry in self._tone_waiters:
                self._tone_waiters.remove(tone_entry)
            if siren_entry in self._siren_waiters:
                self._siren_waiters.remove(siren_entry)
            tone.cancel()
            siren.cancel()

    @recorded(lambda _self, recipe, *, channel=0, **_: _recipe_id(recipe, channel))
    async def async_run_recipe(
        self,
        recipe: Recipe,
        *,
        channel: int = 0,
        timeout: float | None = None,
    ) -> RecipeReply:
        """Send a handler recipe (:mod:`~...devices.recipes`) and wait for its answer.

        The recipe's frame (:meth:`Recipe.plaintext`, of type ``recipe.cmd``) goes to
        ``channel``'s subheader; the station itself (255) is named by
        :attr:`command_channel`, as in :meth:`async_send_command`. A receipt with code -108 raises
        :class:`CommandUnsupportedError`, -104 :class:`AccountRejectedError`, any other
        non-zero code :class:`CommandRejectedError`. A notify-answered recipe returns the
        payload of the 1351 notify naming its :attr:`~Recipe.answer_cmd` (``APPLIED``)
        and raises :class:`DeviceTimeoutError` without one; any other recipe returns
        ``DELIVERED`` on its receipt, since nothing else confirms it.

        A 1350 recipe (:attr:`RecipeCommand.SET_PAYLOAD`) is a command object of its
        sub-command. One answered by a notify returns that notify's payload as above (a
        non-zero command receipt raises as above). Any other goes through
        :meth:`async_send_command`; a standalone T8170 receipts it and sends no result, so
        it returns ``DELIVERED`` after ``timeout`` (default :data:`COMMAND_TIMEOUT`;
        confirm by read-back).

        Without a ``timeout`` any other recipe waits for its channel-0 result up to
        :func:`result_timeout` of its frame type from the send; one answered by a notify then
        waits for the notify until the request's timeout from the call (the handler's, else
        :data:`REQUEST_TIMEOUT`) or the result wait's end, whichever is later, as the eufy app
        does. A ``timeout`` given bounds the whole wait from the send.
        """
        started = time.monotonic()
        # A notify is waited for until the request's timeout, unless ``timeout`` is given.
        answer_by = None if timeout is not None else started + _request_timeout(recipe)
        if recipe.cmd == RecipeCommand.SET_PAYLOAD and recipe.sub_cmd is not None:
            if recipe.result_from is not ResultFrom.CALLBACK:
                return await self._run_notify_command(
                    recipe,
                    channel=channel,
                    timeout=_or(timeout, result_timeout(recipe.cmd)),
                    started=started,
                    answer_by=answer_by,
                )
            outcome = await self.async_send_command(
                recipe.sub_cmd,
                channel=channel,
                payload=dict(recipe.params) if recipe.params else {},
                timeout=timeout,
            )
            return RecipeReply(outcome)
        timeout = _or(timeout, result_timeout(recipe.cmd))
        async with self._recipe_lock:  # held across a busy resend: recipes stay in order
            return await resend_busy(
                lambda: self._run_recipe(
                    recipe, channel=channel, timeout=timeout, answer_by=answer_by
                ),
                started=started,
                log_name=self._log_name,
            )

    async def _run_notify_command(
        self,
        recipe: Recipe,
        *,
        channel: int,
        timeout: float,
        started: float,
        answer_by: float | None,
    ) -> RecipeReply:
        """Send the 1350 command of a notify-answered ``recipe`` to ``channel`` (the station
        itself, 255: :attr:`command_channel`) and take the first 1351 notify naming its
        :attr:`~Recipe.answer_cmd`; :class:`DeviceTimeoutError` without one. A notify whose
        integer ``mChannel`` names another channel (neither the target nor its low byte,
        the header's) answers another device's query and is skipped; one naming none is
        taken."""
        await self.async_connect()
        creds = self._require_creds()
        command = cast(int, recipe.sub_cmd)
        target = self._command_channel if channel == STATION_CHANNEL else channel
        named_target = (target, target & 0xFF)
        body = device_msg(
            creds.account_id,
            command,
            dict(recipe.params) if recipe.params else {},
            channel=target,
            transaction=str(int(time.time() * 1000)),
        )

        taken = asyncio.Event()

        def match(inbound: Inbound) -> RecipeReply | None:
            if inbound.type == FrameType.CMD_TRANSFER and (code := inbound.receipt()) is not None:
                if code != RECEIPT_TAKEN:
                    raise _receipt_error(command, code)
                taken.set()
                return None
            if inbound.type != FrameType.NOTIFY_PAYLOAD or (obj := inbound.json()) is None:
                return None
            if json_int(obj.get("cmd")) != recipe.answer_cmd:
                return None
            named = obj.get("mChannel")
            if type(named) is int and named not in named_target:
                _LOGGER.debug(
                    "%s: recipe %s: skipped a notify for channel %d (asked %d)",
                    self._log_name,
                    recipe.identifier,
                    named,
                    target,
                )
                return None
            payload = obj.get("payload")
            return RecipeReply(
                CommandOutcome.APPLIED, payload if isinstance(payload, Mapping) else {}
            )

        _LOGGER.debug(
            "%s: recipe %s: cmd %d sub %d ch%d",
            self._log_name,
            recipe.identifier,
            recipe.cmd,
            command,
            channel,
        )
        async with self._op(f"recipe {recipe.identifier}"):
            reply = await resend_busy(
                lambda: self._request(
                    lambda: self._send_secure(body, dev_type=target),
                    match,
                    timeout=timeout,
                    label=f"recipe {recipe.identifier}",
                    result=None if answer_by is None else taken,
                    answer_by=answer_by or 0.0,
                ),
                started=started,
                log_name=self._log_name,
            )
        return cast(RecipeReply, reply)

    async def _run_recipe(
        self, recipe: Recipe, *, channel: int, timeout: float, answer_by: float | None
    ) -> RecipeReply:
        if channel == STATION_CHANNEL:
            channel = self._command_channel
        await self.async_connect()
        plaintext = recipe.plaintext()
        command = recipe.sub_cmd if recipe.sub_cmd is not None else recipe.cmd
        wants_notify = recipe.result_from is not ResultFrom.CALLBACK
        taken = asyncio.Event()

        def match(inbound: Inbound) -> RecipeReply | None:
            if inbound.type == recipe.cmd and (code := inbound.receipt()) is not None:
                if code != RECEIPT_TAKEN:
                    raise _receipt_error(command, code)
                taken.set()
                return None if wants_notify else RecipeReply(CommandOutcome.DELIVERED)
            if not wants_notify or inbound.type != FrameType.NOTIFY_PAYLOAD:
                return None
            obj = inbound.json()
            if obj is None or json_int(obj.get("cmd")) != recipe.answer_cmd:
                return None
            payload = obj.get("payload")
            return RecipeReply(
                CommandOutcome.APPLIED, payload if isinstance(payload, Mapping) else {}
            )

        _LOGGER.debug(
            "%s: recipe %s: cmd %d sub %s ch%d",
            self._log_name,
            recipe.identifier,
            recipe.cmd,
            recipe.sub_cmd,
            channel,
        )
        reply = await self._request(
            lambda: self._send_secure(plaintext, frame_type=recipe.cmd, dev_type=channel),
            match,
            timeout=timeout,
            label=f"recipe {recipe.identifier}",
            send_only_under_lock=True,
            result=taken if wants_notify and answer_by is not None else None,
            answer_by=answer_by or 0.0,
        )
        if not wants_notify:
            self._recorder.taken()
        return cast(RecipeReply, reply)

    @recorded(
        lambda _self, command, *_, channel=STATION_CHANNEL, **__: _write(
            CommandForm.SCALAR, command, channel
        )
    )
    async def async_send_ecb_scalar(
        self,
        command: int,
        value: int,
        *,
        channel: int = STATION_CHANNEL,
        timeout: float | None = None,
        before_send: Callable[[], None] | None = None,
    ) -> None:
        """Send a legacy scalar setting (frame type = command id, AES-ECB body).

        Over WebRTC the same body goes in clear inside the link's seal
        (:func:`~..messages.ecb_scalar_body`, no ECB) and the station's acknowledgement
        of it is its result (declared, eufy app).

        ``before_send``, when supplied, runs once under the command lock before
        the first transmission, not again on a busy-result resend.
        An exception from the hook prevents the command being sent.

        Raises :class:`CommandRejectedError` with the station's result code
        (:class:`CommandUnsupportedError` for -103, a command it takes in no scalar
        form; :class:`AccountRejectedError` for -104), or
        :class:`CommandNotAppliedError` / :class:`DeviceTimeoutError` when no result came
        back. A ``channel`` the frame cannot carry raises :class:`DeviceChannelError` (a
        :class:`ValueError` too), an account id it cannot carry :class:`ValueError`, before
        anything is sent, like any out-of-domain argument.
        """
        started = time.monotonic()
        timeout = _or(timeout, result_timeout(command))
        await self.async_connect()
        async with self._op("ECB command"):
            if before_send is not None:
                before_send()
            await resend_busy(
                lambda: self._send_ecb_scalar(command, value, channel=channel, timeout=timeout),
                started=started,
                log_name=self._log_name,
            )

    async def _send_ecb_scalar(
        self, command: int, value: int, *, channel: int, timeout: float
    ) -> None:
        """:meth:`async_send_ecb_scalar` on the link as it is, never connecting; the caller
        holds the command lock."""
        creds = self._require_creds()
        p2p = self._p2p_link
        key, encryption = (b"", 0) if p2p is None else self._keys.scalar_cipher()

        def match(inbound: Inbound) -> tuple[int, int | None] | None:
            code = self._scalar_code(inbound, command)
            return None if code is None else (code, inbound.frame.cipher)

        indices: list[int] = []
        if p2p is None:
            header, plain = ecb_scalar_body(command, value, creds.account_id, channel=channel)
            _LOGGER.debug(
                "%s: tx scalar cmd %d value %d ch%d (account %s) / %s",
                self._log_name,
                command,
                value,
                channel,
                Secret(creds.account_id),
                self._param(command, channel).describe(value),
            )

            def send() -> None:
                indices.append(self._send_secure(plain, frame_type=command, dev_type=header))

        else:
            seq = self._keys.ecb_seq
            self._keys.ecb_seq = (seq + 1) & 0xFF
            frame = encode_ecb_scalar_frame(
                key,
                command,
                value,
                creds.account_id,
                channel=channel,
                seq=seq,
                encryption=encryption,
            )
            transport = self._require_transport()
            _LOGGER.debug(
                "%s: tx ECB scalar cmd %d value %d ch%d seq %d (account %s) / %s",
                self._log_name,
                command,
                value,
                channel,
                seq,
                Secret(creds.account_id),
                self._param(command, channel).describe(value),
            )

            def send() -> None:
                indices.append(p2p._send_request(command, frame, transport))
                self._recorder.sent()

        try:
            result = await self._request(
                send, match, timeout=timeout, label=f"scalar cmd {command}"
            )
        except DeviceTimeoutError:
            raise self._unanswered_error(command, 0, indices) from None
        code, cipher = cast(tuple[int, int | None], result)
        _LOGGER.debug(
            "%s: scalar cmd %d (%s) result %d %s",
            self._log_name,
            command,
            self._param(command, channel).label,
            code,
            ECB_RESULT_CODES.get(code, ""),
        )
        if cipher == FrameCipher.GCM and self._throttle.should_log(("ecb-migrated", command)):
            _LOGGER.warning(
                "%s: cmd %d replied under GCM, not ECB — this firmware may have moved it to the "
                "payload-object path",
                self._log_name,
                command,
            )
        _raise_for_code(command, code, from_result=True)

    @recorded(
        lambda _self, command, *_, channel=STATION_CHANNEL, **__: _write(
            CommandForm.STRING, command, channel
        )
    )
    async def async_send_string_command(
        self,
        command: int,
        value: str,
        *,
        channel: int = STATION_CHANNEL,
        number: int = 0,
        timeout: float | None = None,
    ) -> None:
        """Send a string setting the way the app does (its string + int handler).

        A GCM frame whose type is ``command``, subheader channel 255, body
        :func:`~..messages.string_command_body` (``channel`` addresses the device inside
        it, ``number`` is its first word). The station answers with a receipt of the same
        type: a non-zero code raises
        :class:`CommandRejectedError`, no answer :class:`CommandNotAppliedError` or
        :class:`DeviceTimeoutError`. A receipt is not a read-back. A value, account id or
        ``channel`` the body cannot carry raises ``ValueError`` before anything is sent.
        Over WebRTC the body carries the public-key field, zero-filled (declared, eufy
        app), and a recording's playback (1025) raises :class:`UnsupportedError` first.
        """
        started = time.monotonic()
        timeout = _or(timeout, result_timeout(command))
        rtc = self._p2p_link is None
        if rtc and command == CMD_RECORD_VIEW:
            raise UnsupportedError("a recording's playback is not sent over the WebRTC link")
        await self.async_connect()
        creds = self._require_creds()
        body = string_command_body(
            value, creds.account_id, channel=channel, number=number, key_field=rtc
        )

        def match(inbound: Inbound) -> int | None:
            return inbound.receipt() if inbound.type == command else None

        async def attempt() -> None:
            _LOGGER.debug(
                "%s: tx string cmd %d ch%d number %d: %s",
                self._log_name,
                command,
                channel,
                number,
                Payload(value),
            )
            indices: list[int] = []
            try:
                code = cast(
                    int,
                    await self._request(
                        lambda: indices.append(
                            self._send_secure(
                                body, frame_type=command, dev_type=STATION_HEADER_CHANNEL
                            )
                        ),
                        match,
                        timeout=timeout,
                        label=f"string cmd {command}",
                    ),
                )
            except DeviceTimeoutError:
                raise self._unanswered_error(command, 0, indices) from None
            _LOGGER.debug("%s: string cmd %d receipt %d", self._log_name, command, code)
            _raise_for_code(command, code, from_result=True)

        async with self._op("string command"):
            await resend_busy(attempt, started=started, log_name=self._log_name)
        self._recorder.note(CommandResult.DELIVERED)  # its answer is a receipt

    @recorded_read(CMD_STORAGE, STORAGE_QUERY_INFO)
    async def async_get_storage(self, *, timeout: float | None = None) -> StorageInfo:
        """Read the station's storage record (``1307`` / ``11001``): disk and eMMC figures.

        The query of the HomeBase 3 family; see
        :func:`~..storage_info.storage_query` for which station answers which. Read-only.
        The reply carries no correlation id, so a record the station sends to this
        session for another client's query in the same moment answers it too (it is the
        same record). Raises :class:`CommandRejectedError` for a non-zero result or a
        non-zero command receipt (:class:`CommandUnsupportedError` for ``NOT_HANDLED``;
        a station that refuses the query sends no record), :class:`ProtocolError` for a
        reply without a ``body``, and :class:`DeviceTimeoutError` when nothing answers
        within ``timeout`` (default :data:`STORAGE_TIMEOUT`). The record also becomes
        :attr:`storage` and, when it changed, a :class:`~...events.StorageChanged`.

        The answer to this query is taken under either cipher: on a fresh session the
        station answers it under ECB. It is the record this
        session asked for, and disk figures are not security state. Records nobody here
        asked for are kept only under GCM.
        """

        def parse(obj: Mapping[str, Any]) -> StorageInfo | None:
            if (record := storage_record(obj)) is None:
                return None
            _raise_for_code(CMD_STORAGE, record.code)
            if record.body is None:
                raise ProtocolError("the storage record carries no body")
            return parse_storage_info(record.body)

        return await self._read_storage(
            CMD_STORAGE, lambda _account: storage_query_payload(), parse, timeout, "storage"
        )

    @recorded_read(CMD_STORAGE, STORAGE_GET_DISK_INFO)
    async def async_get_disk_list(self, *, timeout: float | None = None) -> StorageInfo:
        """Read the station's disk list (``1307`` / ``11020``), the storage query the app
        sends a HomeBase 4 class station (:func:`~..storage_info.storage_query`).

        **[declared: app]**, not verified on hardware: the request names no disk (body
        ``{}``) and the reply's ``body.disks`` becomes a :class:`StorageInfo`
        (:func:`~..storage_info.parse_disk_list`). Read-only; errors, timeout and the kept
        :attr:`storage` as for :meth:`async_get_storage`.
        """

        def parse(obj: Mapping[str, Any]) -> StorageInfo | None:
            if (record := disk_list_record(obj)) is None:
                return None
            _raise_for_code(CMD_STORAGE, record.code)
            if record.body is None:
                raise ProtocolError("the disk list carries no body")
            return parse_disk_list(record.body)

        return await self._read_storage(
            CMD_STORAGE, lambda _account: disk_list_query_payload(), parse, timeout, "disk list"
        )

    @recorded_read(CMD_HUB_STORAGE)
    async def async_get_hub_storage(self, *, timeout: float | None = None) -> StorageInfo:
        """Read a HomeBase 2's storage (``55000``, ``APP_CMD_GET_HUB_STORAGE_INFO``).

        The query the app sends a HomeBase 2 from firmware 3.3.7.7 **[declared: app]**:
        the eMMC and disk totals and free space (:func:`~..storage_info.parse_hub_storage`).
        Read-only; errors, timeout and the kept :attr:`storage` as for
        :meth:`async_get_storage`.
        """

        def parse(obj: Mapping[str, Any]) -> StorageInfo | None:
            info = parse_hub_storage(obj)
            if info is not None:
                _raise_for_code(CMD_HUB_STORAGE, result_code(obj))
            return info

        return await self._read_storage(
            CMD_HUB_STORAGE, hub_storage_query_payload, parse, timeout, "hub storage"
        )

    async def _read_storage(
        self,
        command: int,
        payload: Callable[[str], Mapping[str, Any]],
        parse: Callable[[Mapping[str, Any]], StorageInfo | None],
        timeout: float | None,
        label: str,
    ) -> StorageInfo:
        """Send the JSON storage query ``command`` and take the reply ``parse`` accepts.

        Like the app's request client, a non-zero command receipt ends the wait with
        that code, and the reply may take up to :data:`STORAGE_TIMEOUT`.
        """
        timeout = _or(timeout, STORAGE_TIMEOUT)
        await self.async_connect()
        creds = self._require_creds()
        body = self._station_msg(
            creds.account_id,
            command,
            dict(payload(creds.account_id)),
            transaction=str(int(time.time() * 1000)),
        )

        def match(inbound: Inbound) -> StorageInfo | None:
            if inbound.type == FrameType.CMD_TRANSFER and (code := inbound.receipt()) is not None:
                if code != RECEIPT_TAKEN:
                    raise _receipt_error(command, code)
                return None
            if inbound.type != FrameType.NOTIFY_PAYLOAD or (obj := inbound.json()) is None:
                return None
            info = parse(obj)
            if info is not None:
                self._keep_storage(info)
            return info

        async with self._op(f"{label} read"):
            info = await self._request(
                lambda: self._send_secure(body), match, timeout=timeout, label=f"{label} query"
            )
        return cast(StorageInfo, info)

    @recorded_read(CMD_SD_INFO, form=CommandForm.BARE)
    async def async_get_sd_info(
        self, *, timeout: float | None = None, group: Callable[[int], int] = sd_status_group
    ) -> StorageInfo:
        """The device's local medium (SD card or built-in eMMC), via ``SDINFO_EX`` (``1144``).

        The query a standalone device answers where it does not answer the HomeBase
        storage record (``1307`` / ``11001``): a bare command frame of type ``1144``,
        answered by a frame of the same type carrying a 12-byte body (three ``int32``:
        status, total, free — see :func:`~..storage_info.parse_sd_card_info`). Every
        such answer is the result, a medium that is not usable (no card, total 0)
        included: a :class:`StorageInfo` with only ``emmc`` set, kept as :attr:`storage`
        and announced with :class:`~...events.StorageChanged` when it changed. ``group``
        groups the status (the device model's grouping, which the caller knows; default
        :func:`~..storage_info.sd_status_group`, the library's table).

        A T8170 just woken ignores the query for a few seconds (as it does the
        event-count query), so it is resent every :data:`SD_INFO_RESEND` seconds until
        answered or ``timeout``; raises :class:`DeviceTimeoutError` when nothing answers.
        """
        timeout = _or(timeout, SD_INFO_TIMEOUT)
        await self.async_connect()

        def match(inbound: Inbound) -> StorageInfo | None:
            # The answer is a frame of the request's own type on channel 0: GCM-tagged
            # but clear, like a receipt (never a JSON reply), so bind by type alone.
            if inbound.type != CMD_SD_INFO or inbound.channel != 0:
                return None
            emmc = parse_sd_card_info(inbound.frame.payload, group=group)
            if emmc is None:
                return None  # a body too short to be the answer; keep waiting
            info = StorageInfo(emmc=emmc)
            self._keep_storage(info)
            return info

        async with self._op("sd info read"):
            info = await self._request_resending(
                lambda: self._send_secure(
                    b"", frame_type=CMD_SD_INFO, dev_type=STATION_HEADER_CHANNEL
                ),
                match,
                timeout=timeout,
                every=SD_INFO_RESEND,
                label="sd info query",
                answer="SDINFO_EX",
            )
        return cast(StorageInfo, info)

    @recorded_read(CMD_DATABASE, DB_QUERY)
    async def async_query_events(
        self,
        device_sns: Sequence[str],
        start_date: str,
        end_date: str,
        *,
        count: int = 100,
        table: str = "history_record_info",
        timeout: float | None = None,
    ) -> list[dict[str, Any]]:
        """List the station's own event records (dates are ``YYYYMMDD``)."""
        timeout = _or(timeout, HISTORY_QUERY_TIMEOUT)
        await self.async_connect()
        creds = self._require_creds()
        payload = database_query_payload(
            device_sns,
            start_date,
            end_date,
            count=count,
            table=table,
            transaction=str(int(time.time() * 1000)),
        )
        body = self._station_msg(creds.account_id, CMD_DATABASE, payload)

        def match(inbound: Inbound) -> list[dict[str, Any]] | None:
            if inbound.type != FrameType.DB_SYNC or (obj := inbound.json()) is None:
                return None
            return decode_database_rows(obj)

        async with self._op("event query"):
            rows = await self._request(
                lambda: self._send_secure(body), match, timeout=timeout, label="event query"
            )
        return cast(list[dict[str, Any]], rows)

    @recorded_read(CMD_DATABASE, DB_HISTORY_DATES)
    async def async_list_history_dates(
        self, start_date: date, end_date: date, *, timeout: float | None = None
    ) -> list[date]:
        """The station's active history dates (10008), sorted, both bounds inclusive.

        Includes dates with only non-video rows. No device filter or per-day row
        counts. An empty successful list means no active dates in the range.
        An unanswered query is resent every :data:`EVENT_COUNT_RESEND` seconds
        until a reply or the timeout. Replies to any of the sent transactions,
        including numeric echoes or replies without a transaction, are accepted.
        The app declares this query for standalone cameras, not yet verified there.
        """
        if start_date > end_date:
            raise ValueError("start_date must not be after end_date")
        timeout = _or(timeout, HISTORY_QUERY_TIMEOUT)
        await self.async_connect()
        creds = self._require_creds()
        async with self._op("history dates"):
            sent: set[str] = set()

            def send() -> None:
                transaction = str(int(time.time() * 1000))
                sent.add(transaction)
                payload = history_dates_payload(start_date, end_date, transaction=transaction)
                self._send_secure(self._station_msg(creds.account_id, CMD_DATABASE, payload))

            def match(inbound: Inbound) -> list[date] | None:
                if inbound.type != FrameType.DB_SYNC or (obj := inbound.json()) is None:
                    return None
                if json_int(obj.get("cmd")) != DB_HISTORY_DATES:
                    return None
                echoed = obj.get("transaction")
                if echoed is not None and str(echoed) not in sent:
                    return None
                code = json_int(obj.get("mIntRet"))
                if code is None:
                    raise ProtocolError("history dates reply has an invalid return code")
                if code != 0:
                    raise _rejection(CMD_DATABASE, code, str(obj.get("msg", "")))
                return decode_history_dates(obj, start_date, end_date)

            days = await self._request_resending(
                send,
                match,
                timeout=timeout,
                every=EVENT_COUNT_RESEND,
                label="history dates",
                answer="history dates",
            )
        return cast(list[date], days)

    async def async_event_summary(
        self, device_sn: str, *, timeout: float | None = None
    ) -> EventSummary:
        """One device's count and newest still from :meth:`async_event_summaries`.

        Returns the device's first item when it has several sensor identifiers.
        A device not named in a non-empty successful reply keeps the legacy
        zero-count, no-still result. A standalone T8170 sometimes answers with
        just one unnamed item: its summary is returned for the requested device.
        An empty reply is not a zero-count result.
        """
        summaries = await self.async_event_summaries(timeout=timeout)
        unnamed = len(summaries) == 1 and summaries[0].device_sn is None
        for summary in summaries:
            if summary.device_sn == device_sn or unnamed:
                return EventSummary(summary.event_count, summary.newest_still)
        return EventSummary(0, None)

    @recorded_read(CMD_DATABASE, DB_EVENT_COUNT)
    async def async_event_summaries(
        self, *, timeout: float | None = None
    ) -> tuple[DeviceEventSummary, ...]:
        """Read every device's retained-history count and newest still (10013).

        One station-wide query, without a device or date filter. A count includes
        station, sensor and other rows without video. It is not a new-event
        counter; how counts follow deletion and retention rotation is unverified.
        A standalone T8170 may answer this query where it ignores a history list.

        No reply or a reply without rows is retried every
        :data:`EVENT_COUNT_RESEND` seconds until a non-empty reply arrives or
        raises :class:`DeviceTimeoutError`. A missing or null item count is
        read as zero. A non-zero result raises the typed command error;
        -1008 means the storage was removed (declared by the app).
        """
        timeout = _or(timeout, HISTORY_QUERY_TIMEOUT)
        await self.async_connect()
        creds = self._require_creds()

        def match(inbound: Inbound) -> tuple[DeviceEventSummary, ...] | None:
            if inbound.type != FrameType.DB_SYNC or (obj := inbound.json()) is None:
                return None
            if json_int(obj.get("cmd")) != DB_EVENT_COUNT:
                return None
            code = json_int(obj.get("mIntRet"))
            if code is not None and code != 0:
                message = "storage was removed" if code == -1008 else str(obj.get("msg", ""))
                raise _rejection(CMD_DATABASE, code, message)
            if "mIntRet" in obj and code is None:
                raise ProtocolError("event count reply has an invalid return code")
            rows = decode_database_rows(obj)
            if not rows:
                return None  # no rows in any form: the database is not ready
            items: list[DeviceEventSummary] = []
            for item in rows:
                info = item.get("payload")
                if not isinstance(info, Mapping):
                    raise ProtocolError("event count reply contains an invalid item")
                raw_count = info.get("event_count")
                count = 0 if raw_count is None else json_int(raw_count)
                if count is None or count < 0:
                    raise ProtocolError("event count reply contains an invalid event_count")
                serial = item.get("device_sn")
                if serial is not None and not isinstance(serial, str):
                    raise ProtocolError("event count reply contains an invalid device_sn")
                sensor_id = item.get("sensor_id")
                if sensor_id is not None and (
                    isinstance(sensor_id, bool) or not isinstance(sensor_id, (int, str))
                ):
                    raise ProtocolError("event count reply contains an invalid sensor_id")
                path = info.get("crop_hb3_path")
                items.append(
                    DeviceEventSummary(
                        device_sn=serial or None,
                        sensor_id=sensor_id,
                        event_count=count,
                        newest_still=path if isinstance(path, str) and path else None,
                    )
                )
            return tuple(items)

        def send() -> None:
            transaction = str(int(time.time() * 1000))
            payload = event_count_payload(transaction)
            self._send_secure(self._station_msg(creds.account_id, CMD_DATABASE, payload))

        async with self._op("event count"):
            summaries = await self._request_resending(
                send,
                match,
                timeout=timeout,
                every=EVENT_COUNT_RESEND,
                label="event count",
                answer="event count",
            )
        return cast(tuple[DeviceEventSummary, ...], summaries)

    async def async_list_history(
        self,
        start_date: str,
        end_date: str | None = None,
        *,
        count: int | None = None,
        before: int | None = None,
        before_day: date | None = None,
        keep: Callable[[HistoryRecord], bool] | None = None,
        stop: Callable[[HistoryRecord], bool] | None = None,
        device_sn: str | None = None,
        page_size: int | None = None,
        timeout: float | None = None,
    ) -> list[HistoryRecord]:
        """History records across all devices from ``start_date`` to ``end_date``, newest first.

        Dates are ``YYYYMMDD`` and both days are included (``end_date`` None: only
        ``start_date``). ``count`` caps the number of records (None: all of them).
        ``before`` (a ``record_id``) keeps only older rows: the days after its day are
        not asked and its day is paged from it. Its day is the one the id carries, else
        ``before_day`` (the station day it was listed under, as
        :meth:`async_list_history_by_day` gives it). ``keep`` filters the rows as they
        arrive, and ``count`` then counts the kept ones, so paging stops as soon as
        enough rows pass the filter. ``stop`` ends the walk: rows come newest first, so
        once a page holds a row ``stop`` accepts (one older than wanted), that page is
        the last one asked, of its day and of the window.

        ``device_sn`` keeps only that device's rows, picked here from the station's answer, and
        ``count`` then counts them. Under ``DB_QUERY_LOCAL_EVENTS`` a HomeBase 2 gets the requested
        device named in ``device_info`` (the library's choice, a camera filter **[reported]** by a
        user; dropped for the station once an answer carries another device's row); other 10017
        stations get only a sensor named, as the app's sensor screens do **[declared: app]**, and
        10011 names no device (see :func:`~..messages.history_query_device`). The app asks the
        sensor screens' list in one query over a 15-day range; whether a station answers every day
        of such a range is unmeasured, so the library pages one day at a time here too. A station
        the app never asks for its local events (:func:`~..messages.lists_local_events`: a smart
        safe, a lock without a camera, a smart drop, a tracker) is refused before anything is sent:
        :class:`UnsupportedError`.

        Uses the verb the app sends this station's model (:func:`~..messages.history_query_verb`)
        the way the app does: one day at a time (``start_date`` = the day, ``end_date`` = the next
        day), paging with ``count`` = ``page_size`` (None: :data:`~.history.HISTORY_PAGE_SIZE`, or
        :data:`~.history.HISTORY_LOCAL_PAGE_SIZE` under ``DB_QUERY_LOCAL_EVENTS``) until a page
        comes back short. Under ``DB_QUERY_HISTORY`` (10011, the HomeBase 3 group) the cursor is
        ``start_id`` = the previous page's oldest ``record_id``; under ``DB_QUERY_LOCAL_EVENTS``
        (10017, every other station, **[declared: app]**, verified on a HomeBase 2) it is
        ``start_time`` = the previous page's oldest ``start_time``, and a page whose first row
        repeats ends the day. A HomeBase 3 answered a 10011 query with the rows of its
        ``start_date`` only; a range of more than one day was never asked, on either verb, so every
        query names one day. A day with more rows than one page is cut short without the paging.
        ``timeout`` bounds each query (None: :data:`HISTORY_QUERY_TIMEOUT`); a query left unanswered
        is sent once more with the same cursor, and :class:`DeviceTimeoutError` is raised when that
        one times out too. A day asked while another request's walk of it (the same verb, page size,
        ``device_info``, 10011 cursor and ``timeout``) still waits for its first page, less than
        :data:`~.history.HISTORY_JOIN_WINDOW` seconds after it began, reads that walk's pages
        instead of sending its own, as the eufy app joins a fetch of the same station and day: the
        walk asks a page when its furthest reader needs it, and its error is raised to every reader.
        Nothing is kept once a walk ends: a later request asks the day again. Raises
        :class:`ValueError`, before sending, for a malformed date, a start after the end, a
        ``before`` without a day (none carried, no ``before_day``), a ``before_day`` other than the
        day ``before`` carries or without ``before``, or a ``page_size`` below 2 (a page repeats the
        cursor row, so a page of 1 cannot move).
        """
        rows = await self.async_list_history_by_day(
            start_date,
            end_date,
            count=count,
            before=before,
            before_day=before_day,
            keep=keep,
            stop=stop,
            device_sn=device_sn,
            page_size=page_size,
            timeout=timeout,
        )
        return [row for _day, row in rows]

    async def async_list_history_by_day(
        self,
        start_date: str,
        end_date: str | None = None,
        *,
        count: int | None = None,
        before: int | None = None,
        before_day: date | None = None,
        keep: Callable[[HistoryRecord], bool] | None = None,
        stop: Callable[[HistoryRecord], bool] | None = None,
        device_sn: str | None = None,
        page_size: int | None = None,
        timeout: float | None = None,
    ) -> list[tuple[date, HistoryRecord]]:
        """:meth:`async_list_history`, each row with the station day its query named (the
        day it belongs to on the station, whether or not its ``record_id`` carries one)."""
        return await self._history.list_by_day(
            start_date,
            end_date,
            count=count,
            before=before,
            before_day=before_day,
            keep=keep,
            stop=stop,
            device_sn=device_sn,
            page_size=page_size,
            timeout=_or(timeout, HISTORY_QUERY_TIMEOUT),
        )

    async def async_scan_camera_history(
        self, day: str, device_sn: str, *, keep: Callable[[HistoryRecord], bool]
    ) -> HistoryRecord | None:
        """The newest usable camera row on one day, or None.

        Use the station's camera query policy. The diagnostic predicate inspects
        every fresh row returned, even if the station ignores the native filter;
        only rows of the requested camera can be returned.
        """
        rows = await self._history.list_by_day(
            day,
            count=1,
            device_sn=device_sn,
            keep=keep,
            camera_scan=True,
            timeout=HISTORY_QUERY_TIMEOUT,
        )
        return rows[0][1] if rows else None

    async def async_history_record(
        self, record_id: int, *, timeout: float | None = None
    ) -> HistoryRecord | None:
        """The history row of one ``record_id``, or None when the station has none.

        One query, not resent (``timeout`` None: :data:`HISTORY_QUERY_TIMEOUT`): the
        record's day comes from the id (``YYYYMMDD`` and a five-digit counter), and a
        page asked from ``start_id`` starts with that row. Raises
        :class:`ValueError`, before sending, for an id that carries no valid day
        (check it with :func:`~..messages.record_id_day`), and
        :class:`UnsupportedError` on a station the app never asks for its local events
        (:func:`~..messages.lists_local_events`).
        """
        return await self._history.record(record_id, timeout=_or(timeout, HISTORY_QUERY_TIMEOUT))

    async def async_find_history_record(
        self, ref: RecordingRef, *, timeout: float | None = None
    ) -> HistoryRecord:
        """The history row ``ref`` names (as :func:`~...recordings.decode_ref` gives it),
        carrying its :attr:`~...events.HistoryRecord.ref`.

        Queries of the ref's day with the verb the app sends this station, none resent
        (``timeout`` None: :data:`HISTORY_QUERY_TIMEOUT` each). Under
        ``DB_QUERY_HISTORY`` one page of 2 from ``start_id`` = its ``record_id`` (the
        page starts with that row), matched by ``record_id`` and camera. Under
        ``DB_QUERY_LOCAL_EVENTS`` a page of :data:`~.history.HISTORY_LOCAL_PAGE_SIZE`
        from each cursor of :meth:`~...recordings.RecordingRef.time_cursors`, matched by
        ``record_id``, camera and start time: the second page is asked only when the
        first is full, lacks the row and holds no row that started before it. That
        finds the row whether the station lists the rows before the cursor or up to
        it, unless a full page of rows that started in its own second comes before
        it. HomeBase 2 names the ref's camera; other stations ask station-wide, so
        other devices' rows can fill that page there (or when a filter is ignored).

        Raises :class:`UnsupportedError`, before sending, on a station the app never
        asks for its local events (:func:`~..messages.lists_local_events`);
        :class:`RecordingRefError`, before sending, under
        ``DB_QUERY_LOCAL_EVENTS`` for a ref without a start time;
        :class:`RecordNotFoundError` when no page asked holds the row: the station no
        longer lists it (deleted), or lists that id for another camera.
        """
        return await self._history.find(ref, timeout=_or(timeout, HISTORY_QUERY_TIMEOUT))

    async def async_fetch_image(self, path: str, *, timeout: float | None = None) -> bytes:
        """The bytes of :meth:`async_fetch_still`, whatever their format."""
        return (await self.async_fetch_still(path, timeout=timeout)).data

    @recorded_read(CMD_DATABASE_IMAGE)
    async def async_fetch_still(self, path: str, *, timeout: float | None = None) -> Still:
        """Download one still (``thumb_path`` / ``crop_path``) off the station's disk.

        The result carries its :class:`~..media.StillFormat`. A V1 or V2 still is decoded
        with the station's DID (``data`` is then the picture); another obfuscated still,
        or one that does not decode, is returned as it came, not raised, and
        ``is_image`` is False for it. Content that is not
        strict URL-safe base64, is empty or exceeds 1 MiB raises
        :class:`ProtocolError`. A reply that arrives after its request timed out is
        discarded, never returned for a later request.
        """
        timeout = _or(timeout, STILL_FETCH_TIMEOUT)
        await self.async_connect()
        creds = self._require_creds()
        body = self._station_msg(creds.account_id, CMD_DATABASE_IMAGE, image_request_payload(path))

        def match(inbound: Inbound) -> bytes | None:
            if inbound.type != FrameType.MEDIA_DOWNLOAD or (obj := inbound.json()) is None:
                return None
            if "content" not in obj:
                return None
            if not self._still_reply_is_for(path, obj.get("file")):
                return None
            return decode_image_content(obj)

        def send() -> None:
            self._send_secure(body)
            _LOGGER.debug("%s: image fetch sent", self._log_name)

        started = time.monotonic()
        async with self._still_lock:
            # A new request for this path supersedes an abandoned one: leaving the old
            # entry owed would make this request's own reply look like the late answer
            # to its predecessor.
            self._still_owed = deque(entry for entry in self._still_owed if entry[0] != path)
            try:
                data = await self._request(
                    send, match, timeout=timeout, label="image fetch", send_only_under_lock=True
                )
            except DeviceTimeoutError:
                self._still_owed.append((path, time.monotonic() + STILL_LATE_REPLY_WINDOW))
                raise
        data = cast(bytes, data)
        still = Still(path, data, classify_still(data))
        if still.format in DECODABLE_STILLS:
            still = self._decode_still(still)
        self._health.stills_by_format[still.format.value] += 1
        _LOGGER.debug(
            "%s: image fetch bound: %s, %d bytes in %.2fs",
            self._log_name,
            still.format,
            len(data),
            time.monotonic() - started,
        )
        return still

    def _decode_still(self, still: Still) -> Still:
        """``still`` (V1 or V2) decoded with the station's DID, or unchanged when it
        cannot be."""
        did = self.did or self._listed_did
        if did is None:
            _LOGGER.debug("%s: %s still not decoded: no DID known", self._log_name, still.format)
            return still
        try:
            return Still(still.path, decode_still(still.data, lambda _: (str(did),)), still.format)
        except ProtocolError as err:
            _LOGGER.debug("%s: %s still not decoded: %s", self._log_name, still.format, err)
            return still

    def _param(self, param_id: int, channel: int) -> ParamInfo:
        """What ``param_id`` means on ``channel``, for a log line."""
        return param_info(
            param_id,
            channel,
            self.channel_scopes.get(channel),
            battery=self.channel_battery_reads.get(channel, ()),
            own_station=channel == self.own_device_channel,
        )

    @contextlib.asynccontextmanager
    async def _op(self, label: str, *, use: bool = True) -> AsyncIterator[None]:
        """Hold the command lock for ``label``, logging a wait of :data:`OP_LOCK_WAIT_LOG` or more.

        ``use`` False: keepalive traffic, which leaves the idle clock (``_last_used``) alone.
        """
        started = time.monotonic()
        async with self._op_lock:
            waited = time.monotonic() - started
            if waited >= OP_LOCK_WAIT_LOG:
                _LOGGER.debug(
                    "%s: %s waited %.2fs for the command lock", self._log_name, label, waited
                )
            # Stamp on entry as well as exit: the idle check reads `_last_used`, and an
            # operation that runs longer than the idle window would otherwise look
            # idle while it is still working.
            if use:
                self._last_used = time.monotonic()
                await self._media_slot.stop_settled()
            try:
                yield
            finally:
                if use:
                    self._last_used = time.monotonic()

    def _still_reply_is_for(self, path: str, file: object) -> bool:
        """Whether a 1308 reply naming ``file`` answers the request for ``path``."""
        if not isinstance(file, str) or file == path:
            return True
        self.still_file_mismatches += 1
        if self._throttle.should_log("still-file-mismatch"):
            _LOGGER.debug(
                "%s: image reply file %s differs from the requested %s (%s)",
                self._log_name,
                redact(file),
                redact(path),
                "ignored" if BIND_STILL_REPLY_TO_PATH else "accepted",
            )
        return not BIND_STILL_REPLY_TO_PATH

    def _take_late_still_reply(self, inbound: Inbound) -> bool:
        """Whether ``inbound`` is the late reply to a timed-out 1308 (then it is dropped).

        This runs before the waiter loop, so it must not take a reply that answers a
        live request: doing so hands that request's answer to the bookkeeping, and the
        request then times out while its own reply is discarded. While a fetch is in
        flight only a reply that names a *different* path can be a late one — a reply
        naming no path is left to the live request's own matcher, which binds it.

        With :data:`BIND_STILL_REPLY_TO_PATH` a reply naming a path is matched by it;
        otherwise requests are serialised, so the replies owed arrive in request order.
        """
        now = time.monotonic()
        while self._still_owed and self._still_owed[0][1] <= now:
            self._still_owed.popleft()
        if not self._still_owed:
            return False
        obj = inbound.json()
        if obj is None or "content" not in obj:
            return False
        file = obj.get("file")
        if BIND_STILL_REPLY_TO_PATH and isinstance(file, str):
            owed = next((entry for entry in self._still_owed if entry[0] == file), None)
            if owed is None:
                return False
            self._still_owed.remove(owed)
        else:
            # No path to bind by. The owed replies arrive in request order, so the
            # oldest entry names this one — and because a fetch drops its own path from
            # the owed list before sending, a request's own reply is never taken here.
            #
            # A station that names no path cannot be served safely in every case: a
            # stale reply arriving while another fetch waits is indistinguishable from
            # that fetch's answer, whichever guard sees it first. Real hardware always
            # echoes `file` (see BIND_STILL_REPLY_TO_PATH), so this is the degraded
            # path, not the normal one.
            owed = self._still_owed.popleft()
        owed_deadline = owed[1]
        self.still_late_replies += 1
        if self._throttle.should_log("still-late-reply"):
            _LOGGER.debug(
                "%s: discarded a late image reply, %.1fs after its request",
                self._log_name,
                now - (owed_deadline - STILL_LATE_REPLY_WINDOW),
            )
        return True

    # ── media ────────────────────────────────────────────────────────────────

    @recorded(lambda _self, path, channel, *_, **__: _recording(channel))
    async def async_trigger_frame(
        self,
        path: str,
        channel: int,
        *,
        trailing_frames: int = 0,
        keyframe_number: int = 1,
        first_frame_timeout: float | None = None,
        e2e_key: E2EKey | None = None,
    ) -> bytes:
        """A selected recording keyframe as Annex-B in the camera's codec
        (:func:`~..media.picture_codec`).

        ``keyframe_number`` selects a 1-based keyframe in recording order (default
        1). If the recording has fewer, its last keyframe is used. Up to
        ``trailing_frames`` P-frames after that keyframe are appended, never past the
        next keyframe. The camera is not woken. Asking for a later keyframe plays
        more of the recording while holding the trigger-frame lock; asking past the
        end plays the whole recording.

        No command stops a playback, so the recording (1025) is played on a
        **short-lived second session** to the same station, closed as soon as the
        frames are in: the station stops sending to a closed session within about
        5 ms. This session is never flooded by the rest of the recording, never waits
        for it to drain, and its command queue is never stalled. The short-lived
        session:

        * binds its own ephemeral local port, also when this session pins one (a
          pinned port is held by this session). A firewall that admits only the
          pinned port blocks it, and discovery fails with
          :class:`StationUnreachableError`;
        * uses the same credential provider and key-refresh latch, and the station
          address this session learned;
        * runs at most one at a time per station (calls queue), and is always closed.
          It counts in :attr:`max_sessions`, so live streams never take its place.

        ``e2e_key`` is the end-to-end key the recording's history row names, as for
        :meth:`async_open_recording`: a cloud cipher's key is fetched before the short-lived
        session connects; the user's PIN key raises :class:`PinProtectedKeyError` before
        anything is sent.

        Raises what the recording's open raises (see :meth:`async_open_recording`),
        and :class:`DeviceTimeoutError` when the recording ends before a keyframe.
        """
        self._require_media("a recording's frame")
        return await self._budget.trigger_frame(
            path,
            channel,
            trailing_frames=trailing_frames,
            keyframe_number=keyframe_number,
            first_frame_timeout=first_frame_timeout,
            e2e_key=e2e_key,
        )

    def _short_lived_session(self) -> StationSession:
        """A second, unsupervised session to this station for one media request."""
        p2p = self._require_p2p("a second session")
        short = StationSession(
            self.serial,
            p2p._credentials,
            host=p2p._host or p2p._search_host,
            port=p2p._port,
            local_port=0,
            did=p2p._did or p2p._expected_did,
            wake_provider=p2p._wake_provider,
            key_refresh=p2p._key_refresh,
            cloud_problems_reported=self._cloud_problems_reported,
            extra_hosts=p2p._extra_hosts,
            connect_path=p2p._connect_path,
            lan_reply_blocked=p2p._lan_reply_blocked,
            local_networks=p2p._local_networks,
            e2e_keys=self._e2e_keys,
            held_keys=p2p._held_keys,
            key_override=p2p._key_override,
            command_channel=self._command_channel,
            on_link_up=self._on_link_up,
        )
        short._recorder.record_into(self._recorder)
        short._e2e_cipher_keys = self._e2e_cipher_keys
        short._e2e_key_fetches = self._e2e_key_fetches
        return short

    async def _e2e_ready(self, key: E2EKey | None) -> None:
        """Have the key of a recording its history row names end-to-end encrypted
        (``e2e_key``) before it opens, as the app's player does: a cloud cipher's key is
        fetched (:meth:`_e2e_cipher_key`), the user's PIN key raises
        :class:`PinProtectedKeyError`."""
        if key is None:
            return
        if key.key_type is E2EKeyType.PIN:
            raise pin_key_refusal(key.key_id)
        await self._e2e_cipher_key(key.key_id)

    async def _e2e_cipher_key(self, key_id: int) -> rsa.RSAPrivateKey:
        """The RSA key of the owner's cloud cipher ``key_id``, for a recording end-to-end
        encrypted under it, fetched once per session; raises :class:`CommunicationError`
        (the provider's error chained) when the fetch fails, and
        :class:`EndToEndEncryptedError` when the key cannot be had otherwise.

        Concurrent callers share one fetch; it is cancelled when its last caller is."""
        cached = self._e2e_cipher_keys.get(key_id)
        if cached is not None:
            return cached
        fetches = self._e2e_key_fetches
        fetch = fetches.get(key_id)
        if fetch is None:
            task = asyncio.get_running_loop().create_task(self._fetch_e2e_cipher_key(key_id))
            fetch = fetches[key_id] = _CipherKeyFetch(task)
            task.add_done_callback(lambda done: _cipher_key_fetched(fetches, key_id, fetch, done))
        fetch.waiters += 1
        try:
            await asyncio.wait((fetch.task,))
        finally:
            fetch.waiters -= 1
            if not fetch.waiters and not fetch.task.done():
                if fetches.get(key_id) is fetch:
                    del fetches[key_id]  # a later caller fetches afresh
                fetch.task.cancel()
        return fetch.task.result()

    async def _fetch_e2e_cipher_key(self, key_id: int) -> rsa.RSAPrivateKey:
        """Fetch and parse the cloud cipher ``key_id`` (:meth:`_e2e_cipher_key`)."""

        def refused(reason: str) -> EndToEndEncryptedError:
            return EndToEndEncryptedError(
                f"the recording is end-to-end encrypted under cipher {key_id}, {reason}",
                key_type=E2EKeyType.CIPHER,
                key_id=key_id,
            )

        if self._e2e_keys is None:
            raise refused("and this session cannot fetch cipher keys")
        try:
            text = await self._e2e_keys(key_id)
        except EufySecurityError as err:
            # The cloud's failure, not the recording's: asking again can work.
            raise CommunicationError(
                f"the key of cipher {key_id} for the recording's end-to-end encryption "
                f"could not be fetched: {err}"
            ) from err
        if not text:
            raise refused("for which the cloud serves no RSA key")
        try:
            key = load_rsa_private_key(text)
        except CipherUnusableError as err:
            raise refused("whose RSA key does not parse") from err
        self._e2e_cipher_keys[key_id] = key
        return key

    def _media_waits(self) -> MediaWaits:
        """The media waits as ``p2p.session`` holds them now, where tests and consumers
        patch them (:class:`~.media_slot.MediaSlot` asks each time it waits)."""
        return MediaWaits(
            ping_interval=MEDIA_PING_INTERVAL,
            drain_gap=MEDIA_DRAIN_GAP,
            drain_max=MEDIA_DRAIN_MAX,
            wake_backoff=WAKE_BACKOFF,
            live_wait=MEDIA_LIVE_WAIT,
            stop_receipt_wait=MEDIA_STOP_RECEIPT_WAIT,
        )

    @recorded(
        lambda _self, channel, **_: CommandId(
            Purpose.LIVE_VIEW, None, CMD_START_REALTIME_MEDIA, channel=channel
        )
    )
    async def async_open_live(
        self,
        channel: int,
        *,
        first_frame_timeout: float | None = None,
        idle_timeout: float | None = None,
        wait: bool = False,
        live_open: LiveOpen | None = None,
        live_stop: LiveStop | None = None,
        media_key: MediaKeyType = MediaKeyType.RSA,
        live_view: LiveView | None = None,
    ) -> MediaStream:
        """Open a camera's live video and audio. This wakes a battery camera.

        Close the returned stream (``async with``) to stop it. A session carries one
        stream at a time. On a HomeBase the first live stream takes this session's
        slot; while the slot is busy (any stream, any camera, the same one included)
        the open runs on an extra session to the station, which the stream's end
        closes, up to ``max_sessions - 1`` live streams (:attr:`max_sessions`). Past
        that cap this raises
        :class:`LiveStreamLimitError`, or with ``wait`` waits for the slot or an extra
        session to free, for at most ``first_frame_timeout``. A standalone device
        keeps one stream: while it is open this raises :class:`CommunicationError`,
        or with ``wait`` waits for it to close. Timeouts default to
        :data:`MEDIA_LIVE_FIRST_FRAME_TIMEOUT` and :data:`MEDIA_LIVE_IDLE_TIMEOUT`; a
        stream quiet for :data:`MEDIA_LIVE_WAIT` delivers its held frame and stays open
        (:attr:`~.media_stream.MediaStream.stalls`). The stop goes out when the stream
        closes, and the session's next command waits for its receipt, at most
        :data:`MEDIA_STOP_RECEIPT_WAIT`.

        ``live_open`` is the open the device's handler sends
        (:func:`~...devices.live_open.library_live_open`; :meth:`~...station.Station.async_open_live`
        passes it). A standalone device (:attr:`standalone`) gets a 1700 frame with
        sub-command 1000 (:attr:`~...devices.live_open.LiveOpen.SINGLE`, the default, or
        without ``extValue``), or the station open below
        (:data:`~...devices.live_open.STATION_OPENS`, with their ``mValue5``), and a bare
        1004 stop.
        A HomeBase 3's camera gets the app's T8030 1003 in a command object; a camera
        behind any other station (a HomeBase 2) the camera handlers' 1003 without the
        T8030 fields (:func:`~...devices.recipes.open_live_stream_station`). Behind a
        station every open's stop is ``live_stop``
        (:func:`~...devices.live_open.live_stop`): a 1004 command object naming the
        channel, or a bare 1004 carrying the channel; without one, the former to a
        HomeBase 3 and the latter elsewhere. A 1700 ``live_open`` behind a station goes
        on this session with the camera's channel in the frame header (subheader byte 4
        is 0 without ``extValue``) and gets no 1139 ping. A non-zero receipt to a 1700
        open fails the stream at once (:class:`CommandRejectedError`,
        :class:`CameraWakeError` for a wake failure).

        A bare 1003 ``live_open`` (:attr:`~...devices.live_open.LiveOpen.BARE`) sends a
        1003 frame whose body is the channel (u32le), the stream key and a NUL, or the
        channel alone for a key of another length than an RSA modulus
        (:meth:`~...devices.recipes.Recipe.plaintext`). A standalone device gets channel 0
        and a bare 1004 stop of four zero bytes; behind a station it goes on this session
        with the camera's channel and stops as ``live_stop`` says. A non-zero receipt
        fails it at once, as for a 1700 open.

        A multi-camera ``live_open`` (:data:`~...devices.live_open.NVR_OPENS`) sends the
        handler's 1350/1003 for ``live_view`` (:mod:`~...devices.live_view`; default: the
        fixed lens alone), with the view fields only to a HomeBase 3, as the app's
        player does.

        ``media_key`` is the key pair the open offers (its ``key`` field): RSA, or ECC,
        which the app offers a device whose param 1103 is 128 or more
        (:func:`~..media.media_key_type_for`; :meth:`~...station.Station.async_open_live`
        picks it so). The station protects the stream for the key it is offered.
        """
        self._require_media("live video")
        return await self._media_slot.open_live(
            channel,
            first_frame_timeout=_or(first_frame_timeout, MEDIA_LIVE_FIRST_FRAME_TIMEOUT),
            idle_timeout=_or(idle_timeout, MEDIA_LIVE_IDLE_TIMEOUT),
            wait=wait,
            live_open=live_open,
            live_stop=live_stop,
            media_key=media_key,
            live_view=live_view,
        )

    @contextlib.asynccontextmanager
    async def async_talkback(
        self, stream: MediaStream, talkback: Talkback
    ) -> AsyncIterator[TalkbackSpeaker]:
        """Lease the speaker on this session's current live stream: one context is one
        talk (a press, in half duplex).

        Pass the camera's descriptor from Station.talkback; the stream must suit it
        (:meth:`MediaStream.talkback_unready_reason`). The start command goes out on
        entry and the stop on exit, including cancellation while waiting for the start's
        reply, and after a start the camera refused, as the eufy app sends it. A
        descriptor with a ``talk_limit`` ends the speaker that many seconds after the
        start and sends the stop then; the exit sends no second one. A start refused with
        -114 raises :class:`~...exceptions.TalkbackBusyError`. The live stream remains
        owned by its readers.
        """
        if self._media_slot.stream is not stream:
            raise UnsupportedError(_OPEN_LIVE_VIEW)
        unready = stream.talkback_unready_reason(talkback)
        if unready is not None:
            raise UnsupportedError(unready)
        audio_format = talkback.supported_p2p_format
        if audio_format is None:
            raise UnsupportedError("This camera has no supported P2P talkback format")
        if talkback.target != (self.serial, stream.channel):
            raise UnsupportedError("Talkback needs the descriptor for this live camera")
        start, stop = talkback.start, talkback.stop
        if self._talking:
            raise DeviceBusyError("Talkback is already in use on this station session")
        transport = self._require_transport()
        self._talking = True
        speaker = TalkbackSpeaker(stream, transport, audio_format, talkback=talkback)

        async def send_start(sent: Callable[[], None]) -> None:
            if not talkback.skip_command and start is not None:
                await self._send_talkback_command(start, stream, transport, sent, speaker=speaker)

        async def send_stop() -> None:
            if stop is not None:
                await self._send_talkback_command(stop, stream, transport)

        lease = TalkLease(
            speaker,
            send_start=send_start,
            send_stop=send_stop,
            limit=talkback.talk_limit,
            log_name=self._log_name,
        )
        try:
            async with lease.hold():
                yield speaker
        finally:
            self._talking = False

    @recorded(lambda _self, recipe, stream, *_, **__: _recipe_id(recipe, stream.channel))
    async def _send_talkback_command(
        self,
        recipe: Recipe,
        stream: MediaStream,
        transport: PPPPTransport,
        on_start_sent: Callable[[], None] | None = None,
        *,
        speaker: TalkbackSpeaker | None = None,
    ) -> None:
        """Run the recipe against the live link and wait for the camera's receipt. A
        start (``speaker`` given) goes out only while the speaker is active, and its -114
        receipt raises :class:`~...exceptions.TalkbackBusyError`."""
        channel = stream.channel
        payload = recipe.plaintext(channel)
        slot = 0

        def send() -> None:
            nonlocal slot
            if self._require_transport() is not transport:
                raise UnsupportedError("The talkback session changed")
            if speaker is not None and not speaker.active:
                raise UnsupportedError("The talkback stream has ended")
            self._send_secure(payload, frame_type=recipe.cmd, dev_type=channel)
            slot = self._result_slot()
            if on_start_sent is not None:
                on_start_sent()

        def match(inbound: Inbound) -> bool | None:
            if inbound.type != recipe.cmd or not self._receipt_names(inbound, channel):
                return None
            code = inbound.receipt()
            reply_slot = inbound.result_slot()
            if code is None or (reply_slot is not None and reply_slot != slot):
                return None
            command = recipe.sub_cmd or recipe.cmd
            if speaker is not None and code == RESULT_DEV_BUSY:
                raise TalkbackBusyError(
                    command, code, "another client is talking", from_result=True
                )
            if code != RECEIPT_TAKEN:
                raise _receipt_error(command, code)
            return True

        label = f"talkback {recipe.identifier}"
        try:
            async with (
                asyncio.timeout(TALKBACK_REPLY_TIMEOUT + _TALKBACK_SEND_ALLOWANCE),
                self._recipe_lock,
                self._op(label),
            ):
                await self._request(send, match, timeout=TALKBACK_REPLY_TIMEOUT, label=label)
        except TimeoutError as err:
            raise DeviceTimeoutError("The station did not confirm talkback") from err
        self._recorder.note(CommandResult.DELIVERED)  # its answer is a receipt

    @recorded(lambda _self, path, channel, *_, **__: _recording(channel))
    async def async_download_recording(
        self,
        path: str,
        channel: int,
        write: ClipWriter,
        *,
        first_frame_timeout: float | None = None,
        wait: bool = True,
        e2e_key: E2EKey | None = None,
        on_section: SectionCallback | None = None,
    ) -> MediaClip:
        """Play a stored recording to its end and mux it into one MPEG-TS clip.

        The camera is not woken: the station serves the clip off its own disk, about
        as fast as it was recorded or faster. Stations using local events
        (10017) use native download (1024); the 10011 family keeps the JSON commands. It runs
        on an extra session reserved from the live-stream session budget
        (:attr:`max_sessions`), closed when the clip ends or this call is cancelled, so
        this session's slot, commands and trigger frames are never held up. Downloads
        queue: one at a time per station. Past the budget this raises
        :class:`LiveStreamLimitError`, or with ``wait`` (the default) waits up to
        ``first_frame_timeout`` for a stream to end.

        A 1024 download ends on the station's end-of-download frame or after
        :data:`MEDIA_DOWNLOAD_IDLE_TIMEOUT` without data; the clip's ``end_frame`` says
        which (:attr:`~..clip.MediaClip.incomplete_reason`).

        ``write`` receives the muxed bytes in order (see :mod:`~..clip`). A recording
        whose video codec changes midway is cut there (``ended_early``) unless
        ``on_section`` is passed: then it goes on as a new section of the clip, a transport
        stream of its own, and ``on_section`` is awaited with each section
        (:class:`~..clip.ClipSection`) before its first byte. Raises what
        :meth:`async_open_recording` raises, and :class:`DeviceTimeoutError` when the
        recording ends before a keyframe; bytes already written stay written. A
        standalone device raises :class:`UnsupportedError` before anything is sent.
        ``e2e_key`` is as for :meth:`async_open_recording`.
        """
        self._require_media("a recording download")
        return await self._budget.download_recording(
            path,
            channel,
            write,
            first_frame_timeout=_or(first_frame_timeout, MEDIA_RECORDING_FIRST_FRAME_TIMEOUT),
            wait=wait,
            e2e_key=e2e_key,
            on_section=on_section,
        )

    @recorded(lambda _self, path, channel, *_, **__: _recording(channel))
    async def async_play_recording(
        self,
        path: str,
        channel: int,
        write: ClipWriter,
        *,
        first_frame_timeout: float | None = None,
        wait: bool = True,
        realtime: bool = True,
        e2e_key: E2EKey | None = None,
        on_section: SectionCallback | None = None,
    ) -> MediaClip:
        """Play a stored recording for a viewer: MPEG-TS into ``write`` as it arrives.

        The app's playback command (1025) on every station, on an extra session from the
        live-stream budget, as :meth:`async_download_recording` does, but never queued
        behind a download: ``write`` gets each frame's bytes as soon as it is muxed, the
        first with the first keyframe. Every frame is read as it arrives and held in
        memory until written (:class:`~..pacing.FramePacer`), so a slow ``write`` loses
        nothing. With ``realtime`` (the default) the frames go at the recording's own
        pace, as a viewer of a live window needs it; without it, as fast as ``write``
        takes them. The extra session goes back to the budget once the station has
        sent the whole recording (a station sends faster than realtime), even while
        frames read ahead are still being written. To stop early, cancel the call: the extra session
        closes, which is the only thing that stops a playback. Raises what
        :meth:`async_download_recording` raises; ``e2e_key`` and ``on_section`` are as
        for :meth:`async_download_recording` (with it a codec change goes on as a new
        section).
        """
        self._require_media("a recording's playback")
        return await self._budget.play_recording(
            path,
            channel,
            write,
            first_frame_timeout=_or(first_frame_timeout, MEDIA_RECORDING_FIRST_FRAME_TIMEOUT),
            wait=wait,
            realtime=realtime,
            e2e_key=e2e_key,
            on_section=on_section,
        )

    def _send_native_recording(
        self, path: str, channel: int, account_id: str, *, download: bool
    ) -> int:
        """Send native playback 1025 or download 1024 under the static ECB key."""
        command = CMD_DOWNLOAD_VIDEO if download else CMD_RECORD_VIEW
        frame = native_recording_frame(
            path, account_id, channel, self._keys.require_static_key(), command=command
        )
        if _WIRE.isEnabledFor(logging.DEBUG):
            _WIRE.debug(
                "%s: tx native recording cmd %d channel %d (path and account redacted)",
                self._log_name,
                command,
                channel,
            )
        index = self._require_transport().send_drw(0, frame)
        self._recorder.sent()
        return index

    @recorded(lambda _self, path, channel, *_, **__: _recording(channel))
    async def async_open_recording(
        self,
        path: str,
        channel: int,
        *,
        download: bool = False,
        first_frame_timeout: float | None = None,
        idle_timeout: float | None = None,
        wait: bool = False,
        e2e_key: E2EKey | None = None,
    ) -> MediaStream:
        """Play a validated stored recording (``.zxvideo`` or native ``.dat``) off disk.

        Sends the app's playback command (1025), or the download command (1024)
        when ``download`` is set. Its first keyframe is the moment that triggered
        the event, and the camera is not woken. The stream ends by itself after the
        last frame: a playback on the station's end-of-playback frame, a download on its
        end-of-download frame once no media has arrived for :data:`MEDIA_DRAIN_GAP`.
        ``wait`` is as for :meth:`async_open_live`. Timeouts default to
        :data:`MEDIA_RECORDING_FIRST_FRAME_TIMEOUT` and :data:`MEDIA_IDLE_TIMEOUT` (a
        download: :data:`MEDIA_DOWNLOAD_IDLE_TIMEOUT`).

        Closing the stream early sends nothing: no command stops a playback (1051 is
        rejected with -108 after 11 to 12 s and stalls the session's command queue until
        then; 1055 and 1026 change nothing), so the rest of the recording keeps
        arriving and the next open on this session waits for it to drain. To take
        frames without that, use :meth:`async_trigger_frame`, which plays the
        recording on a short-lived session and closes it.

        ``e2e_key`` is the end-to-end key the recording's history row names
        (:attr:`~...events.HistoryRecord.e2e_key`): a cloud cipher's key is fetched before
        anything is sent, as the app's player does, so the stream waits for no key; the
        user's PIN key raises :class:`PinProtectedKeyError` before anything is sent.
        Without it, a recording found end-to-end encrypted holds its records while the
        key is fetched (see ``docs/protocol/media.md``).
        """
        self._require_media("a recording")
        return await self._media_slot.open_recording(
            path,
            channel,
            download=download,
            first_frame_timeout=_or(first_frame_timeout, MEDIA_RECORDING_FIRST_FRAME_TIMEOUT),
            idle_timeout=_or(
                idle_timeout, MEDIA_DOWNLOAD_IDLE_TIMEOUT if download else MEDIA_IDLE_TIMEOUT
            ),
            wait=wait,
            e2e_key=e2e_key,
        )

    def wake_backoff_left(self, channel: int) -> float:
        """Seconds a live open of the camera on ``channel`` is still refused (0: none).

        Set by a :class:`CameraWakeError`, per :data:`WAKE_BACKOFF`; cleared by a live
        stream of that channel that starts, or by :meth:`clear_wake_backoff`.
        """
        return self._wake_backoff.left(channel)

    def clear_wake_backoff(self, channel: int | None = None) -> None:
        """Allow the next live open of ``channel`` (every channel when None) at once."""
        self._wake_backoff.clear(channel)

    def _on_play_ctrl(self, stream: MediaStream | None, frame: Frame) -> None:
        """End ``stream`` on the station's end-of-playback frame (0x0402 = 2).

        The frame is read under the key its tag and encryption type name, as station
        state (:func:`~..media.decode_record_play_ctrl`). Only a recording that has started
        takes it. The frame carries no stream id, and an earlier playback's end can arrive
        just after the next open (it follows the last frame by about 0.5 s, the drain gap),
        before that stream's first keyframe.
        """
        if self._plain_frame(frame):
            value = decode_record_play_ctrl(frame, clear=True)
        else:
            value = decode_record_play_ctrl(
                frame, static_key=self._keys.ecb_key(frame), session_key=self._keys.session_key
            )
        _LOGGER.debug(
            "%s: playback control %s (%s)",
            self._log_name,
            value,
            "undecodable" if value is None else PLAY_CTRL_VALUES.get(value, "unknown"),
        )
        if (
            value != PLAYBACK_ENDED
            or stream is None
            or stream.command not in _RECORDING_COMMANDS
            or not stream._has_media
        ):
            return
        stream._end()

    def _on_download_finish(self, stream: MediaStream | None) -> None:
        """End ``stream``, a download (1024), on the station's end-of-download frame
        (0x0518), once no media has arrived for :data:`MEDIA_DRAIN_GAP`: frames still in
        flight go into it first. Only a download that has started takes it; the frame
        carries no stream id.
        """
        if stream is None or stream.command != CMD_DOWNLOAD_VIDEO or not stream._has_media:
            return
        stream._download_finished(MEDIA_DRAIN_GAP)

    # ── connection internals ─────────────────────────────────────────────────

    def _report_link_up(self) -> None:
        """Call ``on_link_up``; a failing one is logged and leaves the connect as it is."""
        if self._on_link_up is None:
            return
        try:
            self._on_link_up()
        except Exception:
            _LOGGER.exception("%s: link listener failed", self._log_name)

    def _announce_connected(self) -> None:
        """Emit ConnectionChanged(True) once per connection, after an application reply."""
        if self._announced or not self.connected:
            return
        self._announced = True
        self._outage_reported.clear()  # the outage, if any, is over
        self._bus.emit(ConnectionChanged(station_sn=self.serial, connected=True))

    def _teardown(
        self,
        reason: str,
        *,
        cause: DisconnectCause | None = None,
        error: EufySecurityError | None = None,
    ) -> None:
        """Drop the link; with a ``cause``, report it when the connection was announced."""
        was_announced, self._announced = self._announced, False
        self._recorder.link_ended(cause, error)
        self._link.drop(reason)
        self._drop_device_ping_answer()
        self._still_owed.clear()  # a late reply cannot cross into a new connection
        # A pending settle timer would otherwise fire _complete_dump on a dead link and
        # announce a completed dump assembled from whatever arrived before the drop.
        self._param_state.cancel_push_timer()
        self._fail_waiters(StationUnreachableError(reason))
        if cause is not None and was_announced:
            self._emit_down(cause, error, reason)

    def _probably_asleep(self) -> bool:
        """Whether an on-demand station was last used over :data:`ON_DEMAND_ASLEEP_AFTER`
        ago with nothing in flight: it has since gone to sleep, and a command now would
        go unanswered rather than wake it. ``_last_used`` tracks application traffic
        (every op and media open/close), not the keepalives that outlast the sleep."""
        return (
            self.on_demand
            and self._p2p_link is not None
            and self._p2p_link._transport is not None
            and self._media_slot.stream is None
            and not self._waiters
            and time.monotonic() - self._last_used >= ON_DEMAND_ASLEEP_AFTER
        )

    def _on_lost(self, exc: Exception) -> None:
        # A battery station goes quiet a few seconds after its last command (a T8170:
        # about 7 s, then the link times out): with nothing in flight that is its
        # sleep, not an outage. Anything waiting still fails.
        asleep = (
            self.on_demand
            and self._media_slot.stream is None
            and not self._op_lock.locked()
            and not self._waiters
        )
        if asleep:
            _LOGGER.debug("%s: the on-demand station went quiet (asleep): %s", self._log_name, exc)
        else:
            _LOGGER.info("%s: %s session lost: %s", self._log_name, self._link_name(), exc)
        was_announced, self._announced = self._announced, False
        cause = _lost_cause(exc, asleep=asleep)
        self._recorder.link_ended(cause, None if asleep else exc)
        self._link.lost()
        self._drop_device_ping_answer()
        error = StationUnreachableError(str(exc))
        self._last_error_name = type(error).__name__
        self._fail_waiters(error)
        if was_announced:
            self._emit_down(cause, None if asleep else error, str(exc))

    def _report_failure(self, error: EufySecurityError) -> None:
        """A failed start, connect or probe: record it and report it once per outage.

        A failure while an announced connection is still up is not a disconnect
        (the link is torn down, and reported, by whatever ended it), so only
        ``last_error`` records it.
        """
        self._last_error = error
        self._last_error_name = type(error).__name__
        if not self.announced:
            self._emit_down(DisconnectCause.for_error(error), error, str(error))

    def _emit_down(
        self, cause: DisconnectCause, error: EufySecurityError | None, reason: str
    ) -> None:
        if error is not None:
            self._last_error = error
            self._last_error_name = type(error).__name__
        # An error the owner delivers as a CloudProblem is not delivered twice.
        shown = None if self._cloud_problems_reported and CloudProblem.covers(error) else error
        # A key rejection with another finding (KeyRejectedCause) is reported again.
        key = (
            cause,
            type(shown) if shown is not None else None,
            shown.cause if isinstance(shown, KeyRejectedError) else None,
        )
        if key in self._outage_reported:
            return
        self._outage_reported.add(key)
        self._bus.emit(
            ConnectionChanged(
                station_sn=self.serial, connected=False, reason=reason, cause=cause, error=shown
            )
        )

    async def _close_when_idle(self) -> None:
        """An on-demand session's only background task: close a link left idle (no
        operation running, none waiting for its answer, no live call on its login) for
        ``idle_close`` seconds."""
        while True:
            await asyncio.sleep(_IDLE_CHECK_EVERY)
            if self._link.live_call:
                self._last_used = time.monotonic()
                continue
            if (
                self.connected
                and self._media_slot.stream is None
                and not self._op_lock.locked()
                and not self._connect_lock.locked()
                and not self._waiters  # a request waiting for its answer outside the lock
                and not self._tone_waiters
                and not self._siren_waiters
                and time.monotonic() - self._last_used >= self._idle_close
            ):
                _LOGGER.debug(
                    "%s: idle for %.0fs; closing the on-demand session",
                    self._log_name,
                    self._idle_close,
                )
                self._teardown("idle on-demand session", cause=DisconnectCause.IDLE)

    async def _supervise(self, probe_every: float, stale_after: float) -> None:
        # The backoff resets only on a successful probe: a station that punches and
        # handshakes but never answers is retried with growing delays, not in a loop.
        failures = 0
        while True:
            try:
                fresh = not self.connected
                if fresh:
                    with self._recorder.purpose(Purpose.RECONNECT):
                        await self.async_connect()
                now = time.monotonic()
                # Scheduled by the last successful probe alone: media or other traffic
                # must not postpone the guard-mode poll.
                due = fresh or now - self._last_probe >= probe_every
                cued = self._reprobe_at is not None and now >= self._reprobe_at
                if due or cued:
                    _LOGGER.debug(
                        "%s: liveness probe (%s)",
                        self._log_name,
                        "new connection" if fresh else "scheduled" if due else "unsolicited dump",
                    )
                    self._reprobe_at = None
                    try:
                        await self.async_get_params(timeout=stale_after)
                    except DeviceTimeoutError:
                        error = DeviceTimeoutError(
                            f"parameter probe unanswered in {stale_after:.0f}s; re-establishing"
                        )
                        self._teardown(
                            "parameter probe unanswered",
                            cause=DisconnectCause.PROBE_UNANSWERED,
                            error=error,
                        )
                        raise error from None
                    failures = 0
                await asyncio.sleep(1.0)
                self._media_slot.close_abandoned()
            except asyncio.CancelledError:
                raise
            except EufySecurityError as err:
                self._report_failure(err)
                delay = RECONNECT_BACKOFF[min(failures, len(RECONNECT_BACKOFF) - 1)]
                failures += 1
                if self._throttle.should_log(("supervise", type(err))):
                    _LOGGER.warning("%s: %s; retrying in %.0fs", self._log_name, err, delay)
                else:
                    _LOGGER.debug("%s: %s; retrying in %.0fs", self._log_name, err, delay)
                await asyncio.sleep(delay)
            except Exception:
                # Anything unexpected — a decoder bug, a shape no known firmware sends —
                # must degrade to a retry, not end supervision. A supervisor that stops
                # here never probes or reconnects again, while `connected` keeps
                # reporting the last value it saw, so the session looks healthy for the
                # life of the process.
                delay = RECONNECT_BACKOFF[min(failures, len(RECONNECT_BACKOFF) - 1)]
                failures += 1
                _LOGGER.exception(
                    "%s: unexpected supervisor error; retrying in %.0fs", self._log_name, delay
                )
                await asyncio.sleep(delay)

    # ── frame dispatch ───────────────────────────────────────────────────────

    def _dispatch(self, inbound: Inbound) -> None:  # noqa: C901
        stream = self._media_slot.stream
        if inbound.type in _MEDIA_FRAME_TYPES:
            self._media_slot.rx_at = time.monotonic()
            label = media_variant_label(
                inbound.type, inbound.frame.payload, inbound.frame.subheader
            )
            if label is not None:
                count_capped(self._media_counters.variants, label)
            if inbound.type == FrameType.VIDEO_FRAME:
                count_capped(self._media_counters.codecs, video_codec_label(inbound.frame.payload))
            if stream is not None:
                stream._feed(
                    inbound.type,
                    inbound.frame.payload,
                    _frame_camera(inbound.frame),
                    inbound.frame.subheader,
                )
            elif self._throttle.should_log("media-orphan"):
                _LOGGER.debug("%s: media frame with no open stream", self._log_name)
            return
        _LOGGER.debug(
            "%s: rx frame 0x%04x ch%d v%s enc%s (%d bytes)",
            self._log_name,
            inbound.type,
            inbound.channel,
            inbound.frame.cipher,
            frame_encryption(inbound.frame.subheader),
            len(inbound.frame.payload),
        )
        if inbound.type == FrameType.DOWNLOAD_FINISH:
            self._on_download_finish(stream)
            return
        if inbound.type == FrameType.DEVICE_PING and inbound.channel != 0:
            self._on_device_ping()  # on channel 0 the type is its answer's result
            return
        receipt = inbound.receipt()
        if receipt is not None:
            if inbound.type not in _DATA_ANSWER_TYPES:
                self._note_receipt(inbound, receipt)
            self._media_slot.take_stop_receipt(inbound)
            if receipt in CAMERA_WAKE_CODES and self._media_slot.take_wake_failure(
                stream, inbound, receipt
            ):
                return
            if receipt != RECEIPT_TAKEN and self._media_slot.take_open_refusal(
                stream, inbound, receipt
            ):
                return
        elif inbound.type == FrameType.RECORD_PLAY_CTRL:
            self._on_play_ctrl(stream, inbound.frame)
            return
        if (
            stream is not None
            and inbound.type == FrameType.NOTIFY_PAYLOAD
            and self._media_slot.take_reply(stream, inbound)
        ):
            return  # not a result for whatever other command is waiting
        if inbound.type == FrameType.MEDIA_DOWNLOAD and self._take_late_still_reply(inbound):
            return

        matched = False
        for waiter in list(self._waiters):
            if waiter.future.done():
                continue
            try:
                result = waiter.match(inbound)
            except EufySecurityError as err:
                waiter.future.set_exception(err)
                matched = True
                continue
            except Exception:
                _LOGGER.exception("%s: request matcher failed", self._log_name)
                continue
            if result is not None:
                waiter.future.set_result(result)
                matched = True

        if receipt is not None:
            return  # not ciphertext: nothing for the built-in handlers
        if inbound.type == FrameType.PARAM_NOTIFY:
            self._handle_params(inbound)
        elif inbound.type == FrameType.ALARM_MODE_NOTIFY:
            value = inbound.alarm_mode()
            _LOGGER.debug("%s: alarm-mode report %s", self._log_name, value)
            if value is not None:
                self._note_mode_report(
                    as_guard_mode(value), authenticated=inbound.frame.cipher == FrameCipher.GCM
                )
        elif inbound.type in ALARM_FRAME_VALUES and inbound.channel != 0:
            # On the request channel a frame of this type is a command's result (an ECB
            # light write's), not the station's state.
            self._handle_alarm(inbound.frame)
        elif inbound.type == FrameType.NOTIFY_PAYLOAD and (obj := inbound.json()) is not None:
            if _WIRE.isEnabledFor(logging.DEBUG):
                _WIRE.debug(
                    "%s: notify%s %s",
                    self._log_name,
                    "" if matched else " (no request waiting)",
                    Payload(obj),
                )
            # _decode_json decodes only ECB-tagged frames (static key, an RSA session's
            # key, or clear) and GCM frames under the session key; any other tag is dropped
            # rather than mislabelled as authenticated.
            tag = inbound.frame.cipher
            if tag is None or tag not in FrameCipher:
                return
            cipher = FrameCipher(tag)
            for listener in list(self._notify_listeners):
                try:
                    listener(obj, cipher, inbound.frame.subheader[2])
                except Exception:
                    _LOGGER.exception("%s: notify listener failed", self._log_name)
            session_ecb = self._keys.session_ecb_frame(inbound.frame)
            own = cipher is FrameCipher.GCM or self._keys.station_frame(inbound.frame)
            if own and self._note_storage(obj):
                return
            notify = decode_param_notify(obj)
            if notify is not None:
                self._take_param_notify(inbound.frame, obj, notify)
                return
            event = decode_camera_push(
                obj, station_sn=self.serial, frame_cipher=cipher, session_ecb=session_ecb
            )
            if event is not None:
                if _LOGGER.isEnabledFor(logging.DEBUG):
                    _log_camera_push(self._log_name, event, cipher)
                self._health.last_event_at = time.monotonic()
                self._health.frames_by_cipher[cipher.name.lower()] += 1
                count_capped(
                    self._health.events_by_type,
                    f"{_or_unknown(event.msg_type)}:{_or_unknown(event.event_type)}",
                )
                self._bus.emit(event)
                if event.authenticated:
                    self._check_stamped_account(event.raw)
            elif not matched and _LOGGER.isEnabledFor(logging.DEBUG):
                _log_other_notify(self._log_name, inbound.frame.subheader[2], obj)
        elif inbound.type == FrameType.NOTIFY_PAYLOAD:
            _LOGGER.debug("%s: notify that cannot be read", self._log_name)

    def _on_device_ping(self) -> None:
        """The station's device ping (1152 on the notify channel): owe it the client's
        1152, as the eufy app answers every one, and start the answering task unless it
        runs."""
        self._health.device_pings += 1
        self._device_ping_owed = True
        if self._device_ping_task is None or self._device_ping_task.done():
            self._device_ping_task = asyncio.get_running_loop().create_task(
                self._answer_device_pings(), name=f"eufy-p2p-device-ping-{self._log_name}"
            )

    async def _answer_device_pings(self) -> None:
        """Send the client's 1152 (channel 0, value 0) while a ping is owed, one at a time
        through the command lock, so its result binds to it alone.

        A ping that comes during the handshake (with the CONN_INIT answer, while the
        credentials load) stays owed until the connect ends: answered once the session is
        up; a connect that fails tears the link down, which cancels this task. The owed
        mark clears as an answer goes out: pings that arrived before share that answer, a
        ping after it gets one more. A failure is counted and logged (throttled), never
        raised. The task ends with the link (:meth:`_drop_device_ping_answer`).
        """
        while self._device_ping_owed:
            if self._connect_lock.locked():
                async with self._connect_lock:
                    pass
            try:
                async with self._op("device ping answer", use=False):
                    self._device_ping_owed = False
                    await self._send_ecb_scalar(
                        FrameType.DEVICE_PING,
                        0,
                        channel=0,
                        timeout=result_timeout(FrameType.DEVICE_PING),
                    )
            except Exception as err:
                self._health.device_ping_failures += 1
                if not self._throttle.should_log(("device-ping-answer", type(err))):
                    continue
                if isinstance(err, CommandNotAppliedError):  # its text names the account
                    _LOGGER.debug("%s: device ping answer taken without a result", self._log_name)
                else:
                    _LOGGER.debug(
                        "%s: device ping answer failed: %s: %s",
                        self._log_name,
                        type(err).__name__,
                        err,
                    )
            else:
                self._health.device_ping_answers += 1

    def _drop_device_ping_answer(self) -> None:
        """End the device ping answer in flight or owed: it belongs to the link that goes."""
        if self._device_ping_task is not None:
            self._device_ping_task.cancel()

    def _take_param_notify(self, frame: Frame, obj: Mapping[str, Any], notify: ParamNotify) -> None:
        """File a parameter notify's values on the device the frame names (subheader
        byte 2), under any encryption as the other station state."""
        cmd = obj.get("cmd")
        channel = frame.subheader[2]  # a decoded frame's subheader is 6 bytes
        if notify.skipped and self._throttle.should_log(("param-notify-skipped", cmd)):
            _LOGGER.debug(
                "%s: parameter notify %s ch%d: %d item(s) without a value",
                self._log_name,
                cmd,
                channel,
                notify.skipped,
            )
        others = notify.dev_types - {channel}
        if others and self._throttle.should_log(("param-notify-dev-type", cmd)):
            _LOGGER.debug(
                "%s: parameter notify %s ch%d: items name dev_type %s, subheader ch%d",
                self._log_name,
                cmd,
                channel,
                ", ".join(map(str, sorted(others))),
                channel,
            )
        if notify.values:
            self._take_state(frame)
            self._param_state.apply_notify(
                channel, notify.values, authenticated=self._keys.under_own_key(frame)
            )

    def _note_storage(self, obj: Mapping[str, Any]) -> bool:
        """Keep a storage record (asked for or pushed); whether ``obj`` was one.

        Only an authenticated record (GCM, or under an RSA session's key) is kept: it is
        station state.
        """
        record = storage_record(obj)
        if record is None:
            return False
        if record.code != 0 or record.body is None:
            _LOGGER.debug("%s: storage record without data (code %d)", self._log_name, record.code)
            return True
        self._keep_storage(parse_storage_info(record.body))
        return True

    def _keep_storage(self, info: StorageInfo) -> None:
        """Make ``info`` the current storage record; announce it when it changed."""
        if info != self._storage:
            self._storage = info
            _LOGGER.debug("%s: storage record %r", self._log_name, info)
            self._bus.emit(StorageChanged(station_sn=self.serial, storage=info))

    def _check_stamped_account(self, payload: Mapping[str, Any]) -> None:
        """Emit :class:`AccountMismatch` once per connection when no stamp is the session's id.

        Only authenticated pushes reach here: an ECB frame is forgeable by anyone on
        the LAN. Neither id is logged except as a :class:`Secret`.
        """
        creds = self._creds
        if self._account_mismatch_reported or creds is None:
            return
        stamped = stamped_accounts(payload)
        if not stamped or creds.account_id.lower() in stamped:
            return
        self._account_mismatch_reported = True
        self._health.account_mismatch_seen = True
        _LOGGER.warning(
            "%s: the station stamps its records with another account id than the one "
            "commands carry (%s, stamped %s); commands may be dropped silently",
            self._log_name,
            Secret(creds.account_id),
            Secret(", ".join(sorted(stamped))),
        )
        self._bus.emit(AccountMismatch(station_sn=self.serial))

    def _handle_params(self, inbound: Inbound) -> None:
        obj = inbound.json()
        if obj is None:
            return
        dump = ParamDump()
        self._param_state.ingest_dump(dump, obj)
        self._param_state.merge_dump(
            dump,
            "read" if self._probing else "unsolicited",
            time.time(),
            authenticated=self._keys.under_own_key(inbound.frame),
        )
        now = time.monotonic()
        straggler = self._probe_ended_at is not None and now - self._probe_ended_at < PARAM_SETTLE
        if not self._probing and not straggler and self._reprobe_at is None:
            # A dump nobody asked for means something changed at the house — and a
            # guard change made outside P2P may send no 0x047F, so ask for everything.
            # A block right after this session's own read is that read's late sub-device block.
            self._reprobe_at = now + UNSOLICITED_REPROBE_DELAY
        if not self._probing:
            self._param_state.note_pushed_blocks(dump.reported, PARAM_SETTLE)

    def _handle_alarm(self, frame: Frame) -> None:
        """An alarm frame (tone, siren, light, delay): cache its value per channel, emit
        :class:`ParamChanged` when it moved, hand it to the alarm listeners, emit
        :class:`AlarmChanged` when a tone frame starts or ends the alarm and
        :class:`AlarmDelayChanged` when a delay frame starts the delay or ends one that
        runs. Taken under any encryption (:meth:`_take_state`)."""
        plain = self._state_body(frame)
        if plain is None:
            return
        alarm = decode_alarm_frame(frame, plain)
        if alarm is None:
            self._health.dropped_undecodable += 1
            return
        self._take_state(frame)
        _LOGGER.debug(
            "%s: alarm frame %d ch%d %s / %s",
            self._log_name,
            alarm.param_id,
            alarm.channel,
            alarm.values,
            self._param(alarm.param_id, alarm.channel).describe(),
        )
        self._param_state.take_alarm_value(alarm.channel, alarm.param_id, alarm.value)
        for listener in list(self._alarm_listeners):
            try:
                listener(alarm)
            except Exception:
                _LOGGER.exception("%s: alarm listener failed", self._log_name)
        if alarm.param_id == FrameType.SIREN_NOTIFY:
            for channel, on, by_type, waiter in self._siren_waiters:
                if (
                    channel == alarm.channel
                    and alarm.state(by_type=by_type) is on
                    and not waiter.done()
                ):
                    waiter.set_result(None)
        # GCM only: ECB has no tag, so any block decrypts to some alarm type.
        at, authenticated = datetime.now(UTC), frame.cipher == FrameCipher.GCM
        change = alarm.alarm_change(self.serial, at=at, authenticated=authenticated)
        if change is not None:
            for alarming, future in self._tone_waiters:
                if alarming == change.alarming and not future.done():
                    future.set_result(change)
        if change is not None and change.alarming != self._alarming:
            self._alarming = change.alarming
            if change.alarming:
                self._delaying = False  # the delay ran out into the alarm
            _LOGGER.debug("%s: alarm %s", self._log_name, "on" if change.alarming else "off")
            self._bus.emit(change)
        delay = alarm.delay_change(self.serial, at=at, authenticated=authenticated)
        if delay is not None and (delay.delaying or self._delaying):
            self._delaying = delay.delaying
            _LOGGER.debug(
                "%s: alarm delay %s",
                self._log_name,
                f"{delay.seconds} s" if delay.delaying else "ended",
            )
            self._bus.emit(delay)

    def _note_mode_report(self, value: GuardMode | int, *, authenticated: bool = False) -> None:
        """A ``0x047F`` report: the effective mode.

        Outside Schedule (or before the selection is known) the selected mode is the
        same. While Schedule is selected the report is a slot boundary — or a change of
        selection that says the same thing, so a parameter read is cued to tell them
        apart; a report of the mode this session's own arm asks for is that arm's. A report
        during an arm to Schedule is the slot's mode that selection put in force; the arm's
        result or read-back confirms the selection (or corrects it). On a station whose
        dump does not carry the mode, the report is filed as its parameters.
        """
        arming = self._arming_to
        if arming is GuardMode.SCHEDULE:
            self._param_state.set_modes(GuardMode.SCHEDULE, value, authenticated=authenticated)
        elif self._param_state.guard_mode != GuardMode.SCHEDULE or value == arming:
            self._param_state.set_modes(value, value, authenticated=authenticated)
        else:
            self._param_state.set_modes(None, value, authenticated=authenticated)
            if self._reprobe_at is None:
                self._reprobe_at = time.monotonic() + UNSOLICITED_REPROBE_DELAY
        if not self._param_state.dump_carries_mode():
            # A station whose dump lacks the mode: the report is its only local word.
            self._param_state.file_modes("mode report", origin_kind=ParamOrigin.LOCAL_WRITE)

    def _take_state(self, frame: Frame) -> None:
        """Count a decoded state frame (0x044F, 0x047F, an alarm frame) as taken.

        State is taken under any encryption, as the eufy app takes it: clear, the static
        key, the session key (see docs/protocol/session-crypto.md). Only GCM and an RSA
        session's own key authenticate it (:attr:`state_authenticated`, information
        only). State in clear, or under the static key on a session that holds its own
        key, is logged at INFO once per session, frame type and encryption.
        """
        encryption = self._keys.state_encryption(frame)
        self._health.state_frames[encryption] += 1
        if self._keys.under_own_key(frame):
            self._state_authenticated = True
            return
        if self._state_authenticated is None:
            self._state_authenticated = False
        if encryption != "clear" and not self._keys.holds_own_key:
            return
        kind = (frame.type, encryption)
        if kind in self._unauthenticated_logged:
            return
        self._unauthenticated_logged.add(kind)
        _LOGGER.info(
            "%s: station state 0x%04x arrived %s (unauthenticated), taken as the eufy app does",
            self._log_name,
            frame.type,
            _UNAUTHENTICATED_STATE[encryption],
        )

    def _state_body(self, frame: Frame) -> bytes | None:
        """The plaintext of a binary state frame: an RSA session's clear body as is, an
        ECB body under the key its encryption type names
        (:meth:`~.keys.SessionKeys.ecb_key`), a GCM body under the session key. None when
        it has no key or does not decode (counted)."""
        payload = frame.payload
        if self._plain_frame(frame):
            return payload
        if frame.cipher == FrameCipher.ECB:
            key = self._keys.ecb_key(frame)
            if key is None or len(payload) % 16:
                self._health.dropped_undecodable += 1
                return None
            return ecb_decrypt(key, payload)
        if frame.cipher != FrameCipher.GCM or self._keys.session_key is None:
            return None
        try:
            return gcm_decrypt_broadcast(self._keys.session_key, payload)
        except ProtocolError:
            self._health.dropped_undecodable += 1
            return None

    def _decode_alarm_mode(self, frame: Frame) -> int | None:
        if self._plain_frame(frame):
            mode = decode_alarm_mode_notify(frame, clear=True)
        else:
            mode = decode_alarm_mode_notify(
                frame, static_key=self._keys.ecb_key(frame), session_key=self._keys.session_key
            )
        if mode is not None:
            self._take_state(frame)
        return mode

    def _decode_json(self, frame: Frame) -> dict[str, Any] | None:
        obj = self._link.decode_json(frame)
        if obj is not None and frame.type in _STATE_FRAME_TYPES:
            self._take_state(frame)
        return obj

    @staticmethod
    def _command_code(inbound: Inbound, command: int) -> int | None:
        """The result code when ``inbound`` is ``command``'s own reply, else None.

        A reply carries no correlation id but its ``cmd``, so only a 0x0547 whose
        JSON decodes and names ``command`` counts. Never a result: a frame that does
        not decode (it cannot be attributed), a camera push (cmd 2037), another
        command's reply, a reply whose code is not an integer, and the undecoded
        0x04B1/0x04B2 blocks seen after an arm. The code is ``code`` or ``mIntRet``
        (absent = 0).
        """
        if inbound.type != FrameType.NOTIFY_PAYLOAD or (obj := inbound.json()) is None:
            return None
        cmd = json_int(obj.get("cmd"))
        if cmd is None or cmd == CMD_CAMERA_PUSH_NOTIFY or cmd != command:
            return None
        for key in ("code", "mIntRet"):
            if key in obj:
                return json_int(obj[key])
        return 0

    # ── request plumbing ─────────────────────────────────────────────────────

    def _add_waiter(self, match: Matcher) -> _Waiter:
        waiter = _Waiter(match, asyncio.get_running_loop().create_future())
        self._waiters.append(waiter)
        return waiter

    def _remove_waiter(self, waiter: _Waiter) -> None:
        if waiter in self._waiters:
            self._waiters.remove(waiter)
        if not waiter.future.done():
            waiter.future.cancel()
        elif not waiter.future.cancelled():
            waiter.future.exception()  # retrieved: a caller that stopped early is not "unhandled"

    def _fail_waiters(self, exc: Exception) -> None:
        self._media_slot.fail(exc)
        for waiter in self._waiters:
            if not waiter.future.done():
                waiter.future.set_exception(exc)

    async def _request_resending(
        self,
        send: Callable[[], object],
        match: Matcher,
        *,
        timeout: float,
        every: float,
        label: str,
        answer: str,
    ) -> object:
        """:meth:`_request`, sent again every ``every`` seconds until answered or ``timeout``.

        Raises :class:`DeviceTimeoutError` naming ``answer`` and the whole ``timeout``.
        """
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            try:
                return await self._request(
                    send, match, timeout=max(min(every, remaining), 0.1), label=label
                )
            except DeviceTimeoutError:
                if remaining <= every:
                    raise DeviceTimeoutError(f"no {answer} answer within {timeout:g}s") from None

    async def _request(
        self,
        send: Callable[[], object],
        match: Matcher,
        *,
        timeout: float,
        resend_after: float | None = None,
        label: str = "request",
        send_only_under_lock: bool = False,
        result: asyncio.Event | None = None,
        answer_by: float = 0.0,
    ) -> object:
        """Register ``match`` BEFORE sending, then wait for its first non-None result.

        ``send_only_under_lock``: take the command lock for the send alone and wait
        for the reply outside it, so a guard-mode write is not held up by a slow
        reply. Only for a request whose ``match`` binds its own reply (a path or a
        transaction) and that is serialised against its own kind by the caller.

        ``result``, for a request answered after its channel-0 result (a notify): ``match``
        sets it on that result, ``timeout`` bounds the wait for it, and the answer is then
        waited for until ``answer_by`` (monotonic) or that bound, whichever is later.
        """
        if send_only_under_lock and resend_after is not None:
            raise ValueError("a request that waits outside the lock is never resent")
        waiter: _Waiter | None = None
        try:
            lock = self._op(label) if send_only_under_lock else contextlib.nullcontext()
            async with lock:  # registered once the send is due, so no earlier frame binds
                waiter = self._add_waiter(match)
                send()
            started = time.monotonic()
            deadline = started + timeout
            clock = _StallClock()
            if resend_after is not None and resend_after < timeout:
                await self._wait_until(waiter.future, started + resend_after, label, clock=clock)
                if not waiter.future.done():
                    _LOGGER.debug(
                        "%s: %s unanswered after %.1fs; resending",
                        self._log_name,
                        label,
                        resend_after,
                    )
                    send()
            answered = await self._wait_until(
                waiter.future, deadline, label, clock=clock, event=result
            )
            if not answered and result is not None and result.is_set():
                deadline = max(deadline, answer_by)
                answered = await self._wait_until(waiter.future, deadline, label, clock=clock)
            if not answered:
                waited = deadline - started
                _LOGGER.debug("%s: %s: no reply within %.0fs", self._log_name, label, waited)
                raise DeviceTimeoutError(f"no reply from the station within {waited:.0f}s")
            _LOGGER.debug(
                "%s: %s answered in %.0f ms",
                self._log_name,
                label,
                (time.monotonic() - started) * 1000,
            )
            return waiter.future.result()
        finally:
            # The lock stamped the send; an answer ends the use, a timeout leaves the stamp.
            if send_only_under_lock and waiter is not None and waiter.future.done():
                self._last_used = time.monotonic()
            if waiter is not None:
                self._remove_waiter(waiter)

    async def _wait_until(
        self,
        future: asyncio.Future[object],
        deadline: float,
        label: str,
        *,
        clock: _StallClock | None = None,
        event: asyncio.Event | None = None,
    ) -> bool:
        """Wait for ``future`` (or ``event``) until ``deadline`` (monotonic); whether
        ``future`` is done.

        The wait runs in steps of :data:`LOOP_STALL_STEP`. A step that ends at least
        :data:`LOOP_STALL_LATENESS` late means something else held the event loop, and
        replies that arrived meanwhile are still queued (read one datagram per loop turn):
        the deadline moves out by that step's whole duration (the hold may have taken all
        of it), up to :data:`LOOP_STALL_MAX` in all, so the station gets its full timeout
        of time in which this client could hear it, and a held last step still leaves a
        step to read the queue. ``clock`` carries that credit across the wait phases of
        one request. A wait entered past its deadline still yields to the loop once.
        """
        clock = _StallClock() if clock is None else clock
        flag = None if event is None else asyncio.ensure_future(event.wait())
        waits: set[asyncio.Future[Any]] = {future} if flag is None else {future, flag}
        first = True
        try:
            while not future.done() and (event is None or not event.is_set()):
                started = time.monotonic()
                left = deadline + clock.credited - started
                if left <= 0 and not first:
                    break
                first = False
                step = min(max(left, 0.0), LOOP_STALL_STEP)
                await asyncio.wait(waits, timeout=step, return_when=asyncio.FIRST_COMPLETED)
                held = time.monotonic() - started
                late = held - step
                if late >= LOOP_STALL_LATENESS and clock.credited < LOOP_STALL_MAX:
                    extra = min(held, LOOP_STALL_MAX - clock.credited)
                    clock.credited += extra
                    _LOGGER.debug(
                        "%s: %s: the event loop was held %.1fs; deadline moved out by %.1fs",
                        self._log_name,
                        label,
                        held,
                        extra,
                    )
        finally:
            if flag is not None:
                flag.cancel()
        return future.done()

    async def _listen(
        self,
        handler: Callable[[Inbound], None],
        duration: float,
        *,
        until: Callable[[], bool] | None = None,
    ) -> None:
        """Feed frames to ``handler`` for ``duration`` seconds, or until ``until()`` holds."""

        def match(inbound: Inbound) -> bool | None:
            handler(inbound)
            return True if until is not None and until() else None

        waiter = self._add_waiter(match)
        try:
            await asyncio.wait({waiter.future}, timeout=duration)
        finally:
            self._remove_waiter(waiter)
        _raise_waiter_error(waiter)

    def _note_receipt(self, inbound: Inbound, code: int) -> None:
        """Count a command receipt and log it at DEBUG: frame type, channel, encryption
        type (subheader byte 3), payload length, code and whether the bytes after the
        code are zero."""
        count_capped(self._health.receipts_by_code, str(code))
        frame = inbound.frame
        _LOGGER.debug(
            "%s: result 0x%04x ch%d enc%s len %d: code %d %s, tail %s",
            self._log_name,
            frame.type,
            inbound.channel,
            frame_encryption(frame.subheader),
            len(frame.payload),
            code,
            RECEIPT_CODES.get(code, ""),
            "nonzero" if any(frame.payload[4:]) else "zero",
        )

    def _unanswered_error(
        self, command: int, channel: int, indices: Sequence[int]
    ) -> CommandNotAppliedError | DeviceTimeoutError:
        if self._link.acked(indices, channel):
            return CommandNotAppliedError(
                command,
                f"the station acknowledged command {command} but never acted on it — usually an "
                "account_id that is not the station owner's",
            )
        return DeviceTimeoutError(f"command {command} got no answer from the station")

    def _link_tuning(self) -> LinkTuning:
        """This module's link constants at their current values (tests patch them here)."""
        return LinkTuning(
            discovery_attempts=DISCOVERY_ATTEMPTS,
            discovery_timeout=DISCOVERY_TIMEOUT,
            discovery_retry_delay=DISCOVERY_RETRY_DELAY,
            handshake_timeout=HANDSHAKE_TIMEOUT,
            conn_init_max_len=CONN_INIT_MAX_LEN,
            rsa_result_window=RSA_RESULT_WINDOW,
        )

    def _station_msg(
        self,
        account_id: str,
        command: int,
        payload: Mapping[str, Any] | Sequence[Any],
        *,
        transaction: str | None = None,
    ) -> bytes:
        """A 1350 command body to the station itself (:func:`~..messages.device_msg`): its
        ``mChannel`` is :attr:`command_channel`, the subheader channel :meth:`_send_secure`
        sends it with by default, as the app's body names its header channel."""
        return device_msg(
            account_id, command, payload, channel=self._command_channel, transaction=transaction
        )

    def _station_header_channel(self) -> int:
        """The subheader channel of a 1350 command to the station itself,
        :attr:`command_channel` (the subheader holds its low byte: 255 for -1)."""
        return self._command_channel

    def _send_secure(
        self,
        plaintext: bytes,
        *,
        frame_type: int = FrameType.CMD_TRANSFER,
        dev_type: int | None = None,
        flag: int = 0,
    ) -> int:
        """Send ``plaintext`` under the session's cipher (:meth:`StationLink.send_command`):
        GCM after an ECIES handshake, AES-128-ECB under the session key after an RSA one.
        ``dev_type`` is the subheader channel; None: a 1350 command to the station itself
        (:meth:`_station_header_channel`)."""
        if dev_type is None:
            dev_type = self._station_header_channel()
        token = self._link.send_command(
            plaintext, frame_type=frame_type, dev_type=dev_type, flag=flag
        )
        self._recorder.sent()
        return token

    def _decode_receipt(self, channel: int, frame: Frame) -> tuple[int, int | None] | None:
        """See :meth:`StationLink.decode_receipt`."""
        return self._link.decode_receipt(channel, frame)

    def _receipt_names(self, inbound: Inbound, channel: int) -> bool:
        """Whether a command receipt can answer a request sent with subheader channel
        ``channel``: on a P2P GCM session its subheader byte 2 repeats the request's
        channel. An RSA session binds its results by send slot instead, and a WebRTC
        link's acknowledgements are taken as they come: there any receipt can."""
        if self._p2p_link is None or self.rsa_session:
            return True
        return inbound.frame.subheader[2] == channel & 0xFF

    def _require_transport(self) -> PPPPTransport:
        """The open PPPP transport, else :class:`StationUnreachableError`
        (:class:`UnsupportedError` on another link than P2P)."""
        return self._require_p2p("a raw P2P frame")._require_transport()

    @property
    def _p2p(self) -> P2PLink:
        """The P2P link; :class:`UnsupportedError` on another link (:meth:`_require_p2p`)."""
        return self._require_p2p("a P2P-only operation")

    def _require_media(self, what: str) -> None:
        """Raise :class:`UnsupportedError` naming the media request ``what`` when the
        session's link carries no media (:attr:`carries_media`)."""
        if not self.carries_media:
            raise UnsupportedError(f"{what} is not sent over this station's WebRTC link")

    def _require_p2p(self, what: str) -> P2PLink:
        """The P2P link, else :class:`UnsupportedError` naming ``what``: the session's link
        is another one (WebRTC), where only the link-neutral requests run."""
        if self._p2p_link is None:
            raise UnsupportedError(f"{what} is not sent over this station's WebRTC link")
        return self._p2p_link

    def _result_slot(self) -> int:
        """The P2P link's latest RSA result slot (:meth:`~.link.P2PLink._send_request`);
        0 on another link, which has none."""
        return 0 if self._p2p_link is None else self._p2p_link._result_slot

    def _forget_result_due(self, frame_type: int, slot: int) -> None:
        """Stop awaiting the RSA result of the send under ``slot``
        (:meth:`~.link.P2PLink.forget_result_due`); nothing on another link."""
        if self._p2p_link is not None:
            self._p2p_link.forget_result_due(frame_type, slot)

    def _prepare_connect(self) -> None:
        """Before each link connect: end the old connection's requests and media clock."""
        self._teardown("reconnecting")
        self._media_slot.rx_at = 0.0

    def _link_up(self, identity: CommandIdentity) -> None:
        """The link is up: its commands name ``identity`` (see :class:`~.link.LinkHost`)."""
        self._creds = identity
        self._param_state.link_up()
        self._account_mismatch_reported = False  # a new connection may report it again

    def _link_name(self) -> str:
        """The link's name in log lines."""
        return "P2P" if self._p2p_link is not None else "WebRTC"

    def _resends_commands(self) -> bool:
        """Whether a command with neither a receipt nor a transport ACK after
        :data:`COMMAND_RESEND_AFTER` is sent again: on P2P only (the WebRTC link's KCP
        retransmits by itself, so a second send would be a second command)."""
        return self._p2p_link is not None

    def _plain_frame(self, frame: Frame) -> bool:
        """Whether ``frame``'s payload is its plaintext: an RSA session's clear frame, or
        any frame of a link that opens frames itself (:attr:`StationLink.plain_frames`)."""
        return self._link.plain_frames or self._keys.plain_rsa_frame(frame)

    def _raise_if_closed(self) -> None:
        if self._closed:
            raise StationUnreachableError("session closed")

    def _require_creds(self) -> CommandIdentity:
        if self._creds is None:
            raise CommunicationError("session credentials not loaded")
        return self._creds

    def _require_p2p_creds(self) -> P2PCredentials:
        """The P2P link's credentials (:meth:`_require_creds`); :class:`UnsupportedError`
        on another link, whose identity carries no keys."""
        creds = self._require_creds()
        if not isinstance(creds, P2PCredentials):
            raise UnsupportedError("this station's WebRTC link holds no P2P keys")
        return creds


def _write(form: CommandForm, command: int, channel: int = STATION_CHANNEL) -> CommandId:
    return CommandId(Purpose.COMMAND, form, command, channel=channel)


def _recording(channel: int) -> CommandId:
    return CommandId(Purpose.RECORDING, None, CMD_RECORD_VIEW, channel=channel)


def _recipe_id(recipe: Recipe, channel: int) -> CommandId:
    """A recipe as the record names it: one answered by a notify is a query."""
    query = recipe.result_from is not ResultFrom.CALLBACK
    return CommandId(
        Purpose.READ if query else Purpose.COMMAND,
        command_form(recipe.cmd),
        recipe.cmd if recipe.sub_cmd is None else recipe.sub_cmd,
        channel=channel,
    )


def _session_budget(value: object) -> int:
    """``value`` as a session budget, or ``ValueError`` outside the range the station takes."""
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not MIN_STATION_SESSIONS <= value <= STATION_SESSION_LIMIT
    ):
        raise ValueError(
            f"max_sessions must be an int from {MIN_STATION_SESSIONS} to "
            f"{STATION_SESSION_LIMIT}, not {value!r}"
        )
    return value


def _listed_did(did: Did | str | None) -> Did | None:
    """``did`` (a listed P2P id) parsed; None for one that does not parse."""
    if not isinstance(did, str):
        return did
    try:
        return Did.parse(did)
    except ProtocolError:
        return None


def _checked_command_channel(value: object) -> int:
    """``value`` as a :attr:`StationSession.command_channel`: an int from -1 (a device the
    cloud gives no channel) to 255, else ``ValueError``."""
    if isinstance(value, bool) or not isinstance(value, int) or not -1 <= value <= STATION_CHANNEL:
        raise ValueError(f"command_channel must be an int from -1 to 255, got {value!r}")
    return value


def _scalar_result(inbound: Inbound, command: int) -> int | None:
    """The result code of an ECB scalar reply to ``command``, else None: frame type
    ``command`` on the request channel (0), read on every session as the eufy app reads
    it (:func:`~..messages.decode_command_result`). A frame of the same type on the notify
    channel is the station's state report (the light frame 1400), not the result."""
    if inbound.channel != 0 or inbound.type != command:
        return None
    return decode_command_result(inbound.frame.payload)


def _lost_cause(exc: Exception, *, asleep: bool) -> DisconnectCause:
    """The cause an announced link's loss is reported under."""
    if asleep:
        return DisconnectCause.IDLE
    if isinstance(exc, StationClosedLinkError):
        return DisconnectCause.STATION_CLOSED
    if isinstance(exc, SilentLinkError):
        return DisconnectCause.LINK_SILENT
    return DisconnectCause.UNREACHABLE  # a local failure: the socket or the ALIVE thread


def _log_camera_push(log_name: str, event: SecurityEvent, cipher: FrameCipher) -> None:
    """Two redacted DEBUG lines for a decoded camera push: what arrived, and what was bound.

    No serial (only :func:`redact_serial`), path, record id, unique id or name is logged:
    the full payload goes to the wire logger only.
    """
    _LOGGER.debug(
        "%s: camera push %s:%s under %s from %s ch%s%s",
        log_name,
        _or_unknown(event.msg_type),
        _or_unknown(event.event_type),
        cipher.name.lower(),
        redact_serial(event.device_sn),
        _or_unknown(event.channel),
        "" if event.push_count is None else f", push_count {event.push_count}",
    )
    raw = event.raw
    attached = [_list_len(raw.get(key)) for key in ("rec_content", "pic_content")]
    _LOGGER.debug(
        "%s: push binding: record_id %s, attached %d record(s) / %d crop(s); bound thumb %s, "
        "video %s, crop %s; rejected %s",
        log_name,
        "present" if event.record_id else "absent",
        attached[0],
        attached[1],
        event.thumb_path is not None,
        event.video_path is not None,
        event.crop_path is not None,
        ", ".join(sorted(event.rejected_fields)) or "none",
    )


def _log_other_notify(log_name: str, channel: int, obj: Mapping[str, Any]) -> None:
    """A DEBUG line for a notify that no request of the session took and that holds no
    parameter, storage record or push it reads: its command numbers, nothing else of its
    content. A lock, garage door or zoom control may have read it."""
    own, inner = notify_commands(obj)
    _LOGGER.debug(
        "%s: notify %s (payload cmd %s) ch%d: not used by the session itself",
        log_name,
        _or_unknown(own),
        _or_unknown(inner),
        channel,
    )


def _list_len(value: object) -> int:
    return len(value) if isinstance(value, list) else 0


def _frame_camera(frame: Frame) -> int | None:
    """The channel a station media frame carries (subheader byte 2), or None."""
    return frame.subheader[2] if len(frame.subheader) > 2 else None


def _raise_for_code(command: int, code: int, *, from_result: bool = False) -> None:
    """Raise the :func:`_rejection` of a non-zero result code (``from_result``: the
    command's channel-0 result)."""
    if code != 0:
        raise _rejection(command, code, ECB_RESULT_CODES.get(code, ""), from_result=from_result)


_RECEIPT_RESULT: Final = object()
"""A ``receipt_result`` command's waiter result: receipt code 0 ended the wait."""


def _raise_waiter_error(waiter: _Waiter) -> None:
    """Re-raise an exception the dispatcher set on ``waiter`` (session loss, a rejection)."""
    future = waiter.future
    if future.done() and not future.cancelled() and (error := future.exception()) is not None:
        raise error


class _StallClock:
    """The event-loop hold credited to one request, shared by its wait phases."""

    __slots__ = ("credited",)

    def __init__(self) -> None:
        self.credited = 0.0


def result_timeout(frame_type: int) -> float:
    """How long (seconds from the send) a frame of type ``frame_type`` waits for its
    channel-0 result, on every link: :data:`LONG_COMMAND_RESULT_TIMEOUT` for
    :data:`LONG_RESULT_COMMANDS`, else :data:`COMMAND_RESULT_TIMEOUT` (declared, eufy app)."""
    if frame_type in LONG_RESULT_COMMANDS:
        return LONG_COMMAND_RESULT_TIMEOUT
    return COMMAND_RESULT_TIMEOUT


def _request_timeout(recipe: Recipe) -> float:
    """How long (seconds from its start) ``recipe`` waits for a notify that answers it: the
    handler's timeout when it names one, else :data:`REQUEST_TIMEOUT` (declared, eufy app)."""
    return REQUEST_TIMEOUT if recipe.timeout is None else recipe.timeout


def _or(value: float | None, default: float) -> float:
    return default if value is None else value


def _or_unknown(value: int | None) -> str:
    return "?" if value is None else str(value)
