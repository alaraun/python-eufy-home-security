"""The P2P link of a station session: PPPP transport, handshake, frame ciphers.

:class:`P2PLink` is the :class:`StationLink` of a station reached over P2P. It brings the
PPPP link up (LAN search, rendezvous wake), runs the ``CONN_INIT`` handshake, seals the
session's commands (GCM after an ECIES handshake, AES-128-ECB after an RSA one),
reassembles DRW chunks into frames, opens a frame's JSON body and reads command receipts.
:class:`~eufy_home_security.p2p.session.StationSession` keeps the protocol: requests and
their replies, parameters, events and media. It reaches the link only through
:class:`StationLink`, except for what only a P2P link has (addresses, DID, the
connect path, raw frame sends), which it reads from the :class:`P2PLink` itself.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import IntEnum
from ipaddress import IPv4Network
from typing import TYPE_CHECKING, Any, Protocol, cast

from ..._logging import (
    Address,
    HexDump,
    LogThrottle,
    Payload,
    Secret,
    register_secret_bytes,
    wire_logger,
)
from ...cloud.const import FORCED_REFRESH_COOLDOWN
from ...events import DisconnectCause
from ...exceptions import (
    CipherUnusableError,
    CloudError,
    DeviceTimeoutError,
    EufySecurityError,
    HandshakeError,
    KeyRejectedError,
    ProtocolError,
    RefreshCooldownError,
    SessionReplacedError,
    StationUnreachableError,
    UnsupportedConnInitError,
)
from ..crypto import (
    CONN_INIT_ECC_VERSION,
    CONN_INIT_ECIES_LEN,
    CONN_INIT_NO_CIPHER,
    CONN_INIT_RSA_BLOB_LEN,
    FRAME_PLAIN,
    GCM_SEQ_START,
    ConnInit,
    aes_key_from_conn_init,
    conn_init_tag_matches,
    ecb_decrypt,
    ecb_encrypt,
    frame_encryption,
    gcm_decrypt_broadcast,
    gcm_encrypt_command,
    opens_conn_init,
    parse_conn_init,
    session_key_from_conn_init,
)
from ..did import Did, static_key
from ..key_override import KeyOverride, KeyOverrideStore, StoredKeyOverride
from ..messages import (
    conn_init_request,
    decode_command_receipt,
    decode_command_result,
    decode_json_payload,
    gcm_subheader,
)
from ..netif import async_local_networks
from ..pppp import DrwChunk, is_lan_address
from ..transport import ConnectPath, PPPPTransport, Wake
from ..xzyh import Frame, FrameCipher, FrameType, StreamDecoder, encode_frame
from .core import FRAME_READ_ERRORS, FrameDecoder, Inbound, Matcher
from .keys import SessionKeys
from .recorder import LinkStep
from .stats import ConnInitShape, HealthCounters, KeyProbe

if TYPE_CHECKING:
    from . import CommandIdentity, CredentialProvider, KeyRefreshLatch, P2PCredentials, WakeProvider

_LOGGER = logging.getLogger(__name__)
_WIRE = wire_logger("p2p")

KEY_PROBE_LIMIT = 32
"""Most other held ECC keys tried against a rejected CONN_INIT reply (each costs one ECDH,
about 0.2 ms)."""

HeldKeys = Callable[[], Sequence[tuple[int, str]]]
"""The ECC private keys the client already holds for the account, as (cipher id, key)
pairs: what a rejected reply is checked against, without a cloud call."""

_CLEAR_REPLY_TYPES = frozenset({FrameType.DB_SYNC, FrameType.MEDIA_DOWNLOAD})
"""Reply frame types a standalone device may send as clear JSON under the ECB tag."""


def _learns_host(peer: str, searched: Collection[str]) -> bool:
    """Whether a link's peer address becomes the host the next discovery searches: a
    LAN address (:func:`~..pppp.is_lan_address`), or one in ``searched`` (the hosts
    discovery already searches by unicast). A public peer is the station's router,
    which no ``LAN_SEARCH`` should go to unless it was configured."""
    return is_lan_address(peer) or peer in searched


class _MissingKeyError(HandshakeError):
    """The credentials hold no key for the handshake the station chose."""

    def __init__(self, cipher_id: int, *, rsa: bool) -> None:
        self.cipher_id = cipher_id
        self.rsa = rsa
        kind = "RSA" if rsa else "ECC"
        super().__init__(f"no {kind} private key held for cipher {cipher_id}")

    def held_by(self, creds: P2PCredentials) -> bool:
        """Whether ``creds`` hold the key this handshake needs."""
        return bool(creds.rsa_private_key if self.rsa else creds.ecc_private_key)

    def unusable(self) -> CipherUnusableError:
        """The error for an ECIES handshake still without its key (RSA falls back)."""
        return CipherUnusableError(str(self), cipher_id=self.cipher_id, reason="no_ecc_key")


class _CipherMismatchError(HandshakeError):
    """The credentials are for another cipher than the one CONN_INIT names."""

    def __init__(self, named: int, held: int) -> None:
        self.named = named
        super().__init__(f"CONN_INIT names cipher {named}, the key is cipher {held}")


class _TagMismatchError(HandshakeError):
    """An ECIES CONN_INIT whose key blob fails the HMAC tag check under the named
    cipher's key: the station wrapped its session key to another key. Holds the reply
    (public bytes) and the rejected key's digest, never the key."""

    def __init__(self, message: str, *, conn_init: ConnInit, key: str) -> None:
        super().__init__(message)
        self.conn_init = conn_init
        self.rejected = _key_digest(key)


def _key_digest(text: str) -> bytes | None:
    """A SHA-256 digest of an ECC key's scalar (``0x`` and case variants alike), None when
    it does not parse as a non-negative hex number: tells keys apart without keeping one."""
    try:
        scalar = int(text, 16)
    except ValueError:
        return None
    if scalar < 0:
        return None
    return hashlib.sha256(scalar.to_bytes((scalar.bit_length() + 7) // 8 or 1)).digest()


def _conn_init_shape(frame: Frame) -> ConnInitShape:
    """The shape of a CONN_INIT reply: its length, version, encryption type, and the
    cipher id when it is clear."""
    payload, subheader = frame.payload, frame.subheader  # a decoded frame's is 6 bytes
    clear_id = subheader[3] == FRAME_PLAIN and len(payload) >= 4
    return ConnInitShape(
        length=len(payload),
        version=subheader[0],
        encryption=subheader[3],
        cipher_id=int.from_bytes(payload[:4], "little") if clear_id else None,
    )


@dataclass(frozen=True, slots=True)
class LinkTuning:
    """The ``p2p.session`` constants a :class:`P2PLink` reads, at their values when asked
    (:meth:`LinkHost._link_tuning`): they stay patchable where they are documented."""

    discovery_attempts: int
    discovery_timeout: float
    discovery_retry_delay: float
    handshake_timeout: float
    conn_init_max_len: int
    rsa_result_window: float


class CommandRoute(IntEnum):
    """Which path of the link a command takes (a handler's ``rtcSendRoute``)."""

    DATA = 0
    """The link's command path: P2P's DRW channel 0, WebRTC's data channel."""
    RTCP = 1
    """WebRTC only: an RTCP APP packet on the media call."""


@dataclass(frozen=True, slots=True)
class LinkStats:
    """A link's own counters for :class:`~.stats.SessionStats` (P2P-only fields stay
    at their defaults on another link)."""

    wrong_port_drops: int = 0
    """Datagrams the live transport dropped from an unexpected port."""
    step: str | None = None
    """The last step the newest connect began (:attr:`~.recorder.ConnectRecord.step`)."""
    connect_path: str | None = None
    lan_reply_blocked: bool = False
    conn_init_version: int | None = None
    cipher_id: int | None = None
    conn_init_reply: ConnInitShape | None = None
    key_probe: KeyProbe | None = None
    key_override: KeyOverride | None = None
    rtc: Mapping[str, Any] | None = None
    """A WebRTC link's connect record (``RtcSessionStats`` as a dict, plus the link's
    ``commands_returned_unopened`` and ``commands_answered_positive``); None on P2P."""


class StationLink(Protocol):
    """What a station session needs from the link to its station.

    The link brings the connection up and down, seals a command under its cipher, and
    hands every inbound frame to the session's dispatcher; the session owns requests,
    replies, state and events. :class:`P2PLink` is the P2P one.
    """

    @property
    def connected(self) -> bool:
        """Whether the link is open and holds a session key."""
        ...

    @property
    def link_generation(self) -> int:
        """Links brought up so far, the current one included."""
        ...

    @property
    def keys(self) -> SessionKeys:
        """The P2P frame keys the session reads station frames under (empty on a link
        that opens its frames itself, :attr:`plain_frames`)."""
        ...

    @property
    def plain_frames(self) -> bool:
        """Whether every frame the link hands the session carries its plaintext (the
        link opened it); False: the session decrypts under :attr:`keys`."""
        ...

    @property
    def live_call(self) -> bool:
        """Whether a live call shares the link's login (WebRTC): the session then does not
        close the link as idle. Always False on P2P, whose live view is the session's own."""
        ...

    async def connect(self) -> CommandIdentity:
        """Bring the link and its session key up; returns who the commands name.

        Raises a :class:`~...exceptions.EufySecurityError` when it cannot.
        """
        ...

    def drop(self, reason: str) -> None:
        """Close the link (when one is up) and forget its session key."""
        ...

    def lost(self) -> None:
        """Forget a link that went down under the session, and its session key."""
        ...

    async def close(self) -> None:
        """Close the link for good (after the session's last :meth:`drop`)."""
        ...

    def send_command(
        self,
        plaintext: bytes,
        *,
        frame_type: int = FrameType.CMD_TRANSFER,
        dev_type: int = 0,
        flag: int = 0,
        route: CommandRoute = CommandRoute.DATA,
    ) -> int:
        """Send ``plaintext`` sealed under the session's cipher on ``route``; returns a
        token of the send for :meth:`acked`. Raises
        :class:`~...exceptions.StationUnreachableError` without a session."""
        ...

    def acked(self, indices: Sequence[int], channel: int = 0) -> bool:
        """Whether the station's transport acknowledged any of the sends whose tokens are
        ``indices`` (on ``channel``, where the link has several)."""
        ...

    def decode_receipt(self, channel: int, frame: Frame) -> tuple[int, int | None] | None:
        """The code of a command receipt and the result slot it answers (None outside an
        RSA session); None for any other frame."""
        ...

    def unproven_code(self, frame: Frame) -> int | None:
        """The code of the command acknowledgement ``frame`` where :meth:`decode_receipt`
        reads success that the station did not say (WebRTC): a positive one, or 0 when the
        command came back as it was sent. Else None: always None on P2P, whose receipts keep
        their codes."""
        ...

    def decode_json(self, frame: Frame) -> dict[str, Any] | None:
        """The JSON body of ``frame`` under the link's frame cipher; None when it has none."""
        ...

    def stats(self) -> LinkStats:
        """The link's own counters."""
        ...


class LinkHost(FrameDecoder, Protocol):
    """The session members a link calls: the handshake reply waits in the session's
    request core, inbound frames go to its dispatcher, a lost link to :meth:`_on_lost`,
    a failed handshake tears the session down, a second connect attempt on the same call
    is prepared like the first (:meth:`_prepare_connect`), and a link that is up reports
    who its commands name (:meth:`_link_up`) before any later step of its connect."""

    on_demand: bool
    _log_name: str
    _health: HealthCounters

    @property
    def static_key_session(self) -> bool: ...

    def _teardown(
        self,
        reason: str,
        *,
        cause: DisconnectCause | None = None,
        error: EufySecurityError | None = None,
    ) -> None: ...

    async def _request(
        self,
        send: Callable[[], object],
        match: Matcher,
        *,
        timeout: float,
        resend_after: float | None = None,
        label: str = "request",
        send_only_under_lock: bool = False,
    ) -> object: ...

    def _dispatch(self, inbound: Inbound) -> None: ...

    def _on_lost(self, exc: Exception) -> None: ...

    def _link_tuning(self) -> LinkTuning: ...

    async def async_connect(self) -> None: ...

    def _prepare_connect(self) -> None: ...

    def _link_up(self, identity: CommandIdentity) -> None: ...


class P2PLink:
    """The :class:`StationLink` of a station reached over P2P (PPPP)."""

    def __init__(
        self,
        session: LinkHost,
        serial: str,
        credentials: CredentialProvider,
        *,
        host: str | None,
        port: int,
        local_port: int,
        did: Did | str | None,
        wake_provider: WakeProvider | None,
        key_refresh: KeyRefreshLatch,
        extra_hosts: Sequence[str],
        connect_path: ConnectPath | None,
        lan_reply_blocked: bool,
        local_networks: Sequence[IPv4Network] | None,
        held_keys: HeldKeys | None = None,
        key_override: KeyOverrideStore | None = None,
        health: HealthCounters,
        throttle: LogThrottle,
        log_name: str,
    ) -> None:
        # See StationSession for the arguments; health, throttle and log_name are the
        # session's own (shared, so its stats and log throttling cover the link).
        self._session = session
        self.serial = serial
        self._health = health
        self._throttle = throttle
        self._log_name = log_name
        self._wake_provider = wake_provider
        self._credentials = credentials
        self._key_refresh = key_refresh
        self._held_keys = held_keys
        self._key_override = key_override
        self._host = host
        self._search_host = host
        self._extra_hosts = tuple(extra_hosts)
        self._connect_path = connect_path
        self._lan_reply_blocked = lan_reply_blocked
        self._local_networks = None if local_networks is None else tuple(local_networks)
        self._expected_did = Did.parse(did) if isinstance(did, str) else did
        # The static key slices the id's text as the cloud lists it (see static_key).
        self._did_text = did if isinstance(did, str) else None
        self._port = port
        self._local_port = local_port

        self._transport: PPPPTransport | None = None
        self._step: LinkStep | None = None
        """The last step the newest connect began."""
        self._links = 0
        """Transports this session brought up (:attr:`link_generation`)."""
        self._cipher_id: int | None = None
        """The cipher the station named in its last CONN_INIT (None before one arrived)."""
        self._keys = SessionKeys(self.serial)
        self._conn_init_version: int | None = None
        """The version (subheader byte 0) of the last CONN_INIT reply."""
        self._conn_init_reply: ConnInitShape | None = None
        """The shape of the last CONN_INIT reply, a refused one included."""
        self._key_probe: KeyProbe | None = None
        """The last check of the other held keys against a rejected reply."""
        self._rejected_conn_init: ConnInit | None = None
        """The last CONN_INIT reply the re-fetched key failed the tag check of, or a key
        override opened in the named key's place."""
        self._rejection_open = False
        """Whether no handshake succeeded without a key override since
        :attr:`_rejected_conn_init` was kept."""
        self._override_used: KeyOverride | None = None
        """The key override that opened the last CONN_INIT reply; None when none did."""
        self._rsa_keyless_at: tuple[int, float, bool] | None = None
        """(cipher id, monotonic time, whether the cooldown refused the re-fetch) of the last
        RSA handshake left without a key after a re-fetch: until ``FORCED_REFRESH_COOLDOWN``
        passes, that cipher is not re-fetched again."""
        self._did: Did | None = None
        self._decoders: dict[int, StreamDecoder] = {}
        self._results_due: dict[int, list[tuple[float, int]]] = {}
        """An RSA session's sends awaiting their result: frame type → (deadline (monotonic),
        slot), oldest first."""
        self._result_slot = 0
        """The slot of the latest RSA send awaiting its result (:meth:`_send_request`)."""

    @property
    def connected(self) -> bool:
        return (
            (self._keys.session_key is not None or self._keys.aes_key is not None)
            and self._transport is not None
            and self._transport.is_open
        )

    @property
    def link_generation(self) -> int:
        """The number of transports this session has brought up, the current one
        included: a value read on one connection never matches on a later one."""
        return self._links

    @property
    def keys(self) -> SessionKeys:
        """See :attr:`StationLink.keys`."""
        return self._keys

    @property
    def plain_frames(self) -> bool:
        """False: the session decrypts P2P frames under :attr:`keys`."""
        return False

    @property
    def live_call(self) -> bool:
        """False: a P2P live view runs in the session's media slot."""
        return False

    @property
    def rejected_conn_init(self) -> ConnInit | None:
        """The last ECIES CONN_INIT reply the re-fetched key failed the tag check of, or a key
        override opened in the named key's place (public bytes, kept after a later success;
        not in :meth:`stats`), None before one."""
        return self._rejected_conn_init

    @property
    def open_key_rejection(self) -> ConnInit | None:
        """:attr:`rejected_conn_init` until a handshake succeeds without a key override;
        then None."""
        return self._rejected_conn_init if self._rejection_open else None

    def stats(self) -> LinkStats:
        """See :meth:`StationLink.stats`."""
        return LinkStats(
            wrong_port_drops=0 if self._transport is None else self._transport.wrong_port_drops,
            step=self._step,
            connect_path=None if self._connect_path is None else str(self._connect_path),
            lan_reply_blocked=self._lan_reply_blocked,
            conn_init_version=self._conn_init_version,
            cipher_id=self._cipher_id,
            conn_init_reply=self._conn_init_reply,
            key_probe=self._key_probe,
            key_override=self._override_used,
        )

    async def close(self) -> None:
        """Nothing beyond :meth:`drop`: the PPPP transport closes there."""

    async def connect(self) -> P2PCredentials:
        """See :meth:`StationLink.connect` and :meth:`StationSession.async_connect`."""
        try:
            creds = await self._establish(None)
        except (CipherUnusableError, UnsupportedConnInitError):
            # The key cannot be used and the cloud serves the same bytes again, or the
            # reply cannot carry a key at all: re-fetching is pointless and would set the
            # stale-key latch. Let it propagate: the cipher is retried only after a
            # library change or the cached key being dropped.
            raise
        except HandshakeError as err:
            creds = await self._refetch_rejected_key(err)
            self._session._prepare_connect()
            try:
                creds = await self._establish(creds)
            except CipherUnusableError:
                raise
            except _MissingKeyError as again:
                raise again.unusable() from again
            except HandshakeError as again:
                raise self._key_rejected(
                    f"the station rejected the re-fetched cipher key too: {again}", again
                ) from again
        await self._key_refresh.async_accepted()
        return creds

    def drop(self, reason: str) -> None:
        """See :meth:`StationLink.drop`."""
        if self._transport is not None:
            _LOGGER.debug("%s: tearing the session down: %s", self._log_name, reason)
            self._transport.close()
            self._retire_transport(self._transport)
            self._transport = None
        self._keys.session_key = None
        self._keys.aes_key = None

    def lost(self) -> None:
        """See :meth:`StationLink.lost`."""
        if self._transport is not None:
            self._retire_transport(self._transport)
        self._transport = None
        self._keys.session_key = None
        self._keys.aes_key = None

    def _rendezvous_on(self, attempt: int) -> bool:
        """Whether discovery attempt ``attempt`` (from 1) runs the rendezvous connect even
        when its DSK must be fetched from the cloud.

        An on-demand station runs it on every attempt: it is what wakes the station.
        A held station runs it once LAN discovery has failed an attempt, or from the
        first attempt when its last link came through it or needed a punch because its
        LAN reply was blocked. Otherwise the attempt runs it
        only with a DSK the provider already holds (``cached_only``), so a station the
        LAN reaches costs no cloud call. The eufy app runs both from the start; the
        library does so whenever that needs no cloud call. The LAN search runs on every
        attempt.
        """
        return (
            self._session.on_demand
            or attempt > 1
            or self._connect_path is ConnectPath.RENDEZVOUS
            or self._lan_reply_blocked
        )

    async def _wake(self, *, cached_only: bool) -> Wake | None:
        """The rendezvous material for this connection attempt, or None when it cannot
        be built (with ``cached_only``: when it would need a cloud call).

        A failure to fetch the DSK (a cloud outage) is not fatal: discovery falls back
        to a plain ``LAN_SEARCH``, which still finds the station if it happens to be awake.
        A :class:`SessionReplacedError` is fatal for an on-demand station: it is raised
        at once, since no wake can be built until someone takes the cloud session back.
        A held station searches the LAN on.
        """
        if self._wake_provider is None:
            return None
        try:
            wake = await self._wake_provider(cached_only=cached_only)
        except SessionReplacedError:
            if self._session.on_demand:
                raise
            _LOGGER.debug(
                "%s: no rendezvous (the cloud session was replaced); LAN discovery only",
                self._log_name,
            )
            return None
        except EufySecurityError as err:
            _LOGGER.debug(
                "%s: no wake material (%s); trying LAN discovery only", self._log_name, err
            )
            return None
        if wake is not None:
            register_secret_bytes(wake.dsk)
        elif cached_only:
            _LOGGER.debug(
                "%s: LAN discovery only on this attempt (no rendezvous servers, or no DSK held)",
                self._log_name,
            )
        return wake

    async def _host_networks(self) -> Sequence[IPv4Network] | None:
        """This host's directly connected networks: the ones the session was given,
        else read from the interfaces (off the event loop); None when unknown."""
        if self._local_networks is not None:
            return self._local_networks
        return await async_local_networks()

    async def _establish(self, creds: P2PCredentials | None) -> P2PCredentials:
        """Connect and unwrap the session key; returns the credentials that unwrapped it.

        The station names its cipher in CONN_INIT. Without ``creds``, or when they are
        another cipher's, the named cipher's credentials are loaded (from the cache,
        else the cloud) before the unwrap: a different cipher is not a stale key.
        """
        # The session tore the old connection down (_prepare_connect). A closed UDP
        # transport releases its socket on the next loop iteration; a pinned local port is
        # only free again after that.
        self._step = LinkStep.LAN_SEARCH
        await asyncio.sleep(0)
        last_error: EufySecurityError = StationUnreachableError("no discovery attempt made")
        for attempt in range(1, self._session._link_tuning().discovery_attempts + 1):
            _LOGGER.debug(
                "%s: connecting (attempt %d/%d) to %s, local port %s",
                self._log_name,
                attempt,
                self._session._link_tuning().discovery_attempts,
                Address(self._host or "broadcast"),
                self._local_port or "ephemeral",
            )
            wake = await self._wake(cached_only=not self._rendezvous_on(attempt))
            self._step = LinkStep.LAN_SEARCH if wake is None else LinkStep.RENDEZVOUS
            # A punch answer is classified by this host's networks (see PPPPTransport.connect).
            networks = None if wake is None else await self._host_networks()
            transport = PPPPTransport(on_chunk=self._on_chunk, on_lost=self._session._on_lost)
            try:
                did = await transport.connect(
                    self._host,
                    port=self._port,
                    local_port=self._local_port,
                    expected_did=self._expected_did,
                    timeout=self._session._link_tuning().discovery_timeout,
                    wake=wake,
                    extra_hosts=self._extra_hosts,
                    local_networks=networks,
                    on_link_grace=not self._session.on_demand,
                )
            except StationUnreachableError as err:
                last_error = err
                _LOGGER.debug("%s: discovery attempt %d failed: %s", self._log_name, attempt, err)
                if attempt < self._session._link_tuning().discovery_attempts:
                    await asyncio.sleep(self._session._link_tuning().discovery_retry_delay)
                continue
            except BaseException:
                transport.close()
                raise
            break
        else:
            raise last_error

        try:
            ecb_key = static_key(self.serial, self._did_text or did)
        except ProtocolError as err:
            # Not a HandshakeError: re-fetching the cipher key cannot fix a serial or
            # DID that does not yield a static key.
            self._retire_transport(transport)
            transport.close()
            raise ProtocolError(f"cannot derive the static key for this station: {err}") from err
        self._transport = transport
        self._step = LinkStep.HANDSHAKE
        self._links += 1
        self._did = did
        self._keys.static_key = ecb_key
        path = transport.path or ConnectPath.LAN
        self._connect_path = path
        self._lan_reply_blocked = transport.lan_reply_blocked
        searched = [host for host in (self._search_host, *self._extra_hosts) if host]
        if transport.peer is not None and _learns_host(transport.peer[0], searched):
            self._host = transport.peer[0]
        self._decoders.clear()
        self._results_due.clear()
        self._keys.gcm_seq = GCM_SEQ_START
        self._keys.gcm_counter = 0
        self._keys.ecb_seq = 0

        key = self._keys.static_key
        _LOGGER.debug(
            "%s: link up (DID %s); static ECB key %s; sending CONN_INIT",
            self._log_name,
            Secret(did),
            Secret(key),
        )

        def match(inbound: Inbound) -> Frame | None:
            if inbound.type != FrameType.CONN_INIT:
                return None
            shape = self._conn_init_reply = _conn_init_shape(inbound.frame)
            # Bound the payload before the handshake decrypts it (CONN_INIT_MAX_LEN).
            limit = self._session._link_tuning().conn_init_max_len
            if shape.length > limit:
                _LOGGER.debug(
                    "%s: CONN_INIT reply refused (%d bytes, version %d, encryption %d, "
                    "cipher %s): longer than %d bytes",
                    self._log_name,
                    shape.length,
                    shape.version,
                    shape.encryption,
                    "unread" if shape.cipher_id is None else shape.cipher_id,
                    limit,
                )
                return None
            return inbound.frame

        try:
            payload = await self._session._request(
                lambda: transport.send_drw(0, conn_init_request()),
                match,
                timeout=self._session._link_tuning().handshake_timeout,
                label="CONN_INIT",
            )
        except DeviceTimeoutError as err:
            self._health.handshake_failures += 1
            self._session._teardown("no handshake reply")
            raise StationUnreachableError(
                "the station did not answer the session handshake"
            ) from err
        except BaseException:
            self._session._teardown("handshake interrupted")
            raise
        self._step = LinkStep.KEY
        try:
            creds, conn_init, session_key = await self._unwrap_conn_init(
                cast(Frame, payload), key, creds
            )
        except CipherUnusableError as err:
            _LOGGER.debug("%s: handshake failed: %s", self._log_name, err)
            self._health.handshake_failures += 1
            self._session._teardown("cipher key unusable")
            raise
        except HandshakeError as err:
            _LOGGER.debug("%s: handshake failed: %s", self._log_name, err)
            self._health.handshake_failures += 1
            self._session._teardown("handshake failed")
            raise
        except CloudError:
            self._session._teardown("no credentials for the cipher the station named")
            raise
        except BaseException:
            self._session._teardown("handshake interrupted")
            raise
        if self._transport is not transport:
            # Closed or lost while the credentials loaded: the teardown already ran and
            # failed the waiters; this connect has no link to bring up.
            raise StationUnreachableError("the link closed during the session handshake")
        if conn_init.rsa:
            self._keys.aes_key = session_key
        else:
            self._keys.session_key = session_key
        self._rejection_open = self._override_used is not None
        self._health.connects += 1
        self._health.connects_by_path[str(path)] += 1
        self._session._link_up(creds)
        _LOGGER.debug(
            "%s: %s session key %s%s",
            self._log_name,
            "AES-128-ECB" if conn_init.rsa else "GCM",
            Secret(session_key),
            " (the static key)" if self._session.static_key_session else "",
        )
        peer = transport.peer
        _LOGGER.info(
            "%s: P2P session established via %s (%s)",
            self._log_name,
            Address(peer[0] if peer is not None else self._host),
            path,
        )
        return creds

    async def _unwrap_conn_init(
        self, frame: Frame, static: bytes, creds: P2PCredentials | None
    ) -> tuple[P2PCredentials, ConnInit, bytes]:
        """The credentials of the cipher CONN_INIT names (of the key override's when that
        one opens the reply), the parsed reply, and the session key they unwrap: a 32-byte
        GCM key (version 8, ECIES) or a 16-byte AES-128 key (any other version, RSA)."""
        refetched = creds is not None
        conn_init = parse_conn_init(frame.payload, frame.subheader, static)
        named = conn_init.cipher_id
        self._cipher_id = named
        self._conn_init_version = conn_init.version
        self._keys.rsa_keyless = self._keys.key_unasked = False
        self._override_used = None
        _LOGGER.debug(
            "%s: CONN_INIT reply (%d bytes, version %d, encryption %s) names cipher %d",
            self._log_name,
            len(frame.payload),
            conn_init.version,
            frame_encryption(frame.subheader),
            named,
        )
        if not conn_init.rsa and len(conn_init.body) < CONN_INIT_ECIES_LEN:
            raise UnsupportedConnInitError(
                f"CONN_INIT reply of {len(frame.payload)} bytes (version {conn_init.version}) "
                f"holds no {CONN_INIT_ECIES_LEN}-byte ECIES key blob",
                length=len(frame.payload),
                version=conn_init.version,
                encryption=frame.subheader[3],
            )
        if (stored := self._stored_override()) and stored.override.named_cipher_id != named:
            await self._drop_override(stored, f"the station names cipher {named}")
        # By the bytes received, not the decrypted body: an ECB reply's zero fill is no key.
        short = conn_init.rsa and len(frame.payload) - 4 < CONN_INIT_RSA_BLOB_LEN
        if conn_init.rsa and (named == CONN_INIT_NO_CIPHER or short):
            # No session key: the app keeps the static key. A key block shorter than one
            # RSA block never decrypts in the app, whatever cipher it names.
            if short:
                _LOGGER.log(
                    logging.INFO
                    if self._throttle.should_log(("rsa-short", len(frame.payload)))
                    else logging.DEBUG,
                    "%s: the CONN_INIT reply (%d bytes) holds no RSA key block; the "
                    "session runs under the static key, as in the eufy app",
                    self._log_name,
                    len(frame.payload),
                )
            if creds is None or creds.cipher_id != named:
                creds = await self._load_credentials(refresh=False)
            self._keys.rsa_keyless = True
            return creds, conn_init, static
        if creds is None:
            creds = await self._load_credentials(refresh=False)
        elif named != creds.cipher_id:
            _LOGGER.debug(
                "%s: the station uses cipher %d, not %d; loading its key",
                self._log_name,
                named,
                creds.cipher_id,
            )
            creds = await self._load_credentials(refresh=False)
        if creds.cipher_id != named:
            raise _CipherMismatchError(named, creds.cipher_id)
        missing = _MissingKeyError(named, rsa=conn_init.rsa)
        if not missing.held_by(creds):
            if not conn_init.rsa:
                raise missing
            if not refetched and not self._rsa_keyless_recently(named):
                # Asked again on the same link, as the app does.
                held = creds
                creds = await self._refetch_rejected_key(missing, held=held)
                if not missing.held_by(creds):
                    self._rsa_keyless_at = (named, time.monotonic(), creds is held)
        if not missing.held_by(creds):
            # Still without an RSA key: the app sets no session key and keeps the static key.
            _LOGGER.log(
                logging.INFO
                if self._throttle.should_log(("rsa-keyless", named))
                else logging.DEBUG,
                "%s: the cloud serves no RSA key for cipher %d; the session runs under the "
                "static key, as in the eufy app",
                self._log_name,
                named,
            )
            self._keys.rsa_keyless = True
            last = self._rsa_keyless_at
            self._keys.key_unasked = not refetched and last is not None and last[2]
            return creds, conn_init, static
        if not conn_init.rsa:
            try:
                key = session_key_from_conn_init(conn_init, creds.ecc_private_key)
            except HandshakeError as exc:
                if self._tag_fails(conn_init, creds.ecc_private_key):
                    if (opened := await self._open_with_override(conn_init, creds)) is not None:
                        return opened
                    raise _TagMismatchError(
                        str(exc), conn_init=conn_init, key=creds.ecc_private_key
                    ) from exc
                raise
            if stored := self._stored_override():
                await self._drop_override(stored, "the named cipher's key opens the session")
            return creds, conn_init, key
        rsa_key = cast(str, creds.rsa_private_key)  # held_by checked it
        try:
            return creds, conn_init, aes_key_from_conn_init(conn_init, rsa_key)
        except CipherUnusableError as exc:
            # The app sets no session key when the RSA key fails to parse and runs the
            # session under the static key, as for a CONN_INIT naming no cipher.
            _LOGGER.info(
                "%s: cipher %d's RSA key cannot be used (%s); the session runs under the "
                "static key, as in the eufy app",
                self._log_name,
                named,
                exc.reason,
            )
            self._keys.rsa_keyless = True
            return creds, conn_init, static

    @staticmethod
    def _tag_fails(conn_init: ConnInit, key: str) -> bool:
        """Whether ``key`` parses and fails the reply's tag check (any other failure: False)."""
        try:
            return not conn_init_tag_matches(conn_init, key)
        except ProtocolError:
            return False

    def _stored_override(self) -> StoredKeyOverride | None:
        return None if self._key_override is None else self._key_override.current()

    async def _drop_override(self, stored: StoredKeyOverride, reason: str) -> None:
        if self._key_override is not None:
            await self._key_override.async_drop(stored, reason)

    async def _open_with_override(
        self, conn_init: ConnInit, creds: P2PCredentials
    ) -> tuple[P2PCredentials, ConnInit, bytes] | None:
        """:meth:`_unwrap_conn_init`'s result under the station's key override, for an ECIES
        reply the named key (``creds``) failed the tag check of; None without one for the
        cipher it names. One that does not open the reply, or is another owner's, is dropped
        (None too)."""
        stored = self._stored_override()
        if stored is None or stored.override.named_cipher_id != conn_init.cipher_id:
            return None  # one stored while the credentials loaded may name another cipher
        override = stored.override
        if stored.account_id != creds.account_id:
            await self._drop_override(stored, "the station has another owner")
            return None
        try:
            key = session_key_from_conn_init(conn_init, stored.ecc_private_key)
        except HandshakeError:
            await self._drop_override(
                stored, f"cipher {override.used_cipher_id}'s key does not open the reply either"
            )
            return None
        _LOGGER.debug(
            "%s: cipher %d's key fails the CONN_INIT tag check; the key override opens it "
            "with cipher %d's",
            self._log_name,
            override.named_cipher_id,
            override.used_cipher_id,
        )
        self._override_used = override
        self._rejected_conn_init = conn_init
        self._rejection_open = True
        used = replace(
            creds,
            ecc_private_key=stored.ecc_private_key,
            cipher_id=override.used_cipher_id,
            rsa_private_key=None,
        )
        return used, conn_init, key

    def _key_rejected(self, message: str, err: HandshakeError) -> KeyRejectedError:
        """The :class:`KeyRejectedError` for ``err``; after a tag failure, with the other
        held keys checked against the same reply."""
        if not isinstance(err, _TagMismatchError):
            return KeyRejectedError(message)
        probe = self._probe_held_keys(err)
        return KeyRejectedError(
            message,
            cause=probe.cause,
            cipher_id=probe.cipher_id,
            matching_cipher_id=probe.matching_cipher_id,
            other_keys_tried=probe.other_keys_tried,
        )

    def _probe_held_keys(self, err: _TagMismatchError) -> KeyProbe:
        """Try the other held ECC keys (up to :data:`KEY_PROBE_LIMIT`) against the reply
        the named key failed; record and log the result by cipher id only."""
        named = err.conn_init.cipher_id
        self._rejected_conn_init = err.conn_init
        self._rejection_open = True
        held = () if self._held_keys is None else self._held_keys()
        tried = 0
        match: int | None = None
        for cipher_id, key in held:
            if tried >= KEY_PROBE_LIMIT:
                break
            if _key_digest(key) == err.rejected:
                continue
            tried += 1
            if opens_conn_init(err.conn_init, key):
                match = cipher_id
                break
        probe = self._key_probe = KeyProbe(
            cipher_id=named, other_keys_tried=tried, matching_cipher_id=match
        )
        if self._throttle.should_log(("key-probe", probe)):
            keys = f"{tried} other held key{'' if tried == 1 else 's'}"
            _LOGGER.debug(
                "%s: cipher %d's key fails the CONN_INIT tag check; %s",
                self._log_name,
                named,
                f"none of {keys} opens it"
                if match is None
                else f"cipher {match} opens it ({keys} tried)",
            )
        return probe

    def _rsa_keyless_recently(self, cipher_id: int) -> bool:
        """Whether an RSA handshake for ``cipher_id`` was left without a key after a
        re-fetch within ``FORCED_REFRESH_COOLDOWN``."""
        last = self._rsa_keyless_at
        return (
            last is not None
            and last[0] == cipher_id
            and time.monotonic() - last[1] < FORCED_REFRESH_COOLDOWN
        )

    async def _refetch_rejected_key(
        self, err: HandshakeError, *, held: P2PCredentials | None = None
    ) -> P2PCredentials:
        """Re-fetch the credentials after ``err``, unless the stale-key latch holds it back.

        A missing RSA key is no rejected key: the latch does not hold that re-fetch back,
        and inside the forced-fetch cooldown ``held`` (the credentials without the key)
        are kept.
        """
        rsa_missing = isinstance(err, _MissingKeyError) and err.rsa
        wait = 0.0 if rsa_missing else self._key_refresh.retry_blocked_for()
        if wait > 0:
            raise self._key_rejected(
                f"the station rejects its cipher key, which was already re-fetched; "
                f"no automatic re-fetch for {wait:.0f}s ({err})",
                err,
            ) from err
        _LOGGER.log(
            logging.DEBUG if rsa_missing else logging.WARNING,
            "%s: %s (%s); re-fetching the cipher key once",
            self._log_name,
            "credentials without the key"
            if isinstance(err, _MissingKeyError)
            else "session key would not unwrap",
            err,
        )
        try:
            creds = await self._load_credentials(refresh=True)
        except RefreshCooldownError:
            if not rsa_missing or held is None:
                raise
            # The last forced fetch, inside the cooldown, served no RSA key either.
            creds = held
        if isinstance(err, _MissingKeyError) and not err.held_by(creds):
            if err.rsa:
                return creds  # the static-key session follows; nothing for the latch
            raise err.unusable() from err  # no key came back: nothing for the latch
        if isinstance(err, _CipherMismatchError) and creds.cipher_id != err.named:
            # Another cipher's key is no stale key of this one: nothing for the latch.
            raise HandshakeError(
                f"{err}; the re-fetched credentials are for cipher {creds.cipher_id} too"
            ) from err
        await self._key_refresh.async_refreshed()  # only now: the fetch returned a key
        self._health.key_refreshes += 1
        return creds

    async def _load_credentials(self, *, refresh: bool) -> P2PCredentials:
        version = self._conn_init_version
        rsa = version is not None and version != CONN_INIT_ECC_VERSION
        creds = await self._credentials(
            refresh=refresh,
            cipher_id=self._cipher_id,
            **({"keys_optional": True} if rsa else {}),
        )
        _LOGGER.debug(
            "%s: credentials%s: owner account %s, user %s, cipher-%d private key %s, RSA key %s",
            self._log_name,
            " (re-fetched)" if refresh else "",
            Secret(creds.account_id),
            Secret(creds.user_name),
            creds.cipher_id,
            Secret(creds.ecc_private_key),
            "held" if creds.rsa_private_key else "none",
        )
        return creds

    def _retire_transport(self, transport: PPPPTransport) -> None:
        """Keep the counters of a transport this session is letting go of."""
        self._health.retired_wrong_port_drops += transport.wrong_port_drops

    def _on_chunk(self, chunk: DrwChunk) -> None:
        decoder = self._decoders.get(chunk.channel)
        if decoder is None:
            decoder = self._decoders[chunk.channel] = StreamDecoder()
        try:
            frames = decoder.feed(chunk.index, chunk.data)
        except ProtocolError as err:
            _LOGGER.warning("%s: channel %d stream reset: %s", self._log_name, chunk.channel, err)
            self._health.dropped_undecodable += 1
            # Resume from the next chunk that arrives. A reset to index 0 would wait
            # for an index the station has long passed, silencing the channel for
            # the rest of the session.
            self._decoders[chunk.channel] = StreamDecoder(first_index=None)
            return
        for frame in frames:
            try:
                self._session._dispatch(Inbound(chunk.channel, frame, self._session))
            except FRAME_READ_ERRORS:  # the rest of the chunk still counts
                self._health.dropped_undecodable += 1
                if self._throttle.should_log(("unread-frame", frame.type)):
                    _LOGGER.exception("%s: frame 0x%04x dropped", self._log_name, frame.type)

    def decode_json(self, frame: Frame) -> dict[str, Any] | None:
        """The JSON object of a frame :meth:`StationSession._decode_json` lets through."""
        payload = frame.payload
        if self._keys.plain_rsa_frame(frame):
            return self._counted_json(payload)  # an RSA session's clear reply
        if (
            frame.cipher == FrameCipher.ECB
            and frame.type in _CLEAR_REPLY_TYPES
            and payload[:1] == b"{"
        ):
            # A standalone T8170 answers database queries and still fetches in clear
            # JSON under the ECB tag. Replies, not state: each
            # binds to its request by cmd, transaction or path.
            return self._counted_json(payload)
        if frame.cipher == FrameCipher.ECB:
            key = self._keys.ecb_key(frame)
            if key is None:
                return None
            if len(payload) < 16 or len(payload) % 16:
                self._health.dropped_undecodable += 1
                return None
            return self._counted_json(ecb_decrypt(key, payload))
        if frame.cipher == FrameCipher.GCM:
            if self._keys.session_key is None or len(payload) < 29:
                return None
            try:
                return self._counted_json(gcm_decrypt_broadcast(self._keys.session_key, payload))
            except ProtocolError:
                self._health.dropped_undecodable += 1
                if self._throttle.should_log(("gcm-auth", frame.type)):
                    _LOGGER.debug(
                        "%s: frame 0x%04x failed GCM authentication", self._log_name, frame.type
                    )
                return None
        return None

    def _counted_json(self, plain: bytes) -> dict[str, Any] | None:
        """The JSON object in ``plain``; one that has none counts as undecodable."""
        obj = decode_json_payload(plain)
        if obj is None:
            self._health.dropped_undecodable += 1
        return obj

    def send_command(
        self,
        plaintext: bytes,
        *,
        frame_type: int = FrameType.CMD_TRANSFER,
        dev_type: int = 0,
        flag: int = 0,
        route: CommandRoute = CommandRoute.DATA,
    ) -> int:
        """Send ``plaintext`` under the session's cipher: GCM after an ECIES handshake,
        AES-128-ECB under the session key after an RSA one (subheader
        ``01 <seq> <dev_type> 02 <flag> 00``, as the app sends every command then).
        Every route is DRW channel 0; the token is the DRW index."""
        if self._keys.aes_key is not None:
            return self._send_session_ecb(
                plaintext, frame_type=frame_type, dev_type=dev_type, flag=flag
            )
        key = self._keys.session_key
        if key is None:
            raise StationUnreachableError("no P2P session")
        seq = self._keys.gcm_seq
        self._keys.gcm_seq += 1
        nonce = os.urandom(12)
        payload = gcm_encrypt_command(key, plaintext, nonce=nonce, seq=seq)
        self._keys.gcm_counter = (self._keys.gcm_counter + 2) & 0xFF
        frame = encode_frame(
            frame_type, payload, gcm_subheader(self._keys.gcm_counter, dev_type, flag=flag)
        )
        if _WIRE.isEnabledFor(logging.DEBUG):
            obj = decode_json_payload(plaintext)
            _WIRE.debug(
                "%s: tx GCM frame 0x%04x seq 0x%08x nonce %s: %s",
                self._log_name,
                frame_type,
                seq,
                Secret(nonce),
                HexDump(plaintext) if obj is None else Payload(obj),
            )
        return self._require_transport().send_drw(0, frame)

    def _send_session_ecb(
        self, plaintext: bytes, *, frame_type: int, dev_type: int, flag: int
    ) -> int:
        """An RSA session's frame: AES-128-ECB under the session key, zero-padded, or
        clear when the session sends encryption type 0."""
        key = cast(bytes, self._keys.aes_key)
        seq = self._keys.ecb_seq
        self._keys.ecb_seq = (seq + 1) & 0xFF
        encryption = self._keys.session_encryption
        subheader = bytes([FrameCipher.ECB, seq, dev_type & 0xFF, encryption, flag & 0xFF, 0x00])
        body = plaintext if encryption == FRAME_PLAIN else ecb_encrypt(key, plaintext)
        frame = encode_frame(frame_type, body, subheader)
        if _WIRE.isEnabledFor(logging.DEBUG):
            obj = decode_json_payload(plaintext)
            _WIRE.debug(
                "%s: tx session-ECB frame 0x%04x seq %d: %s",
                self._log_name,
                frame_type,
                seq,
                HexDump(plaintext) if obj is None else Payload(obj),
            )
        return self._send_request(frame_type, frame, self._require_transport())

    def _send_request(self, frame_type: int, frame: bytes, transport: PPPPTransport) -> int:
        """Send ``frame`` on channel 0; on an RSA session the next channel-0 frame of
        ``frame_type`` within :data:`~.RSA_RESULT_WINDOW` is read as its result, under a new
        slot (:attr:`_result_slot`)."""
        if self._keys.aes_key is not None:
            due = time.monotonic() + self._session._link_tuning().rsa_result_window
            self._result_slot += 1
            self._results_due.setdefault(frame_type, []).append((due, self._result_slot))
        return transport.send_drw(0, frame)

    def _take_result_due(self, frame_type: int) -> int | None:
        """The slot of the oldest send of ``frame_type`` that awaits its result, taken;
        None when none does."""
        due = self._results_due.get(frame_type)
        if not due:
            return None
        now = time.monotonic()
        while due and due[0][0] < now:
            due.pop(0)
        if not due:
            return None
        return due.pop(0)[1]

    def forget_result_due(self, frame_type: int, slot: int) -> None:
        """Stop awaiting the result of the send under ``slot`` of ``frame_type``: the next
        result of that type goes to the sends before and after it."""
        due = self._results_due.get(frame_type)
        if due:
            due[:] = [entry for entry in due if entry[1] != slot]

    def decode_receipt(self, channel: int, frame: Frame) -> tuple[int, int | None] | None:
        """The code of a command receipt on the request channel (0) and, on an RSA
        session, the slot of the send it answers; None for any other frame.

        A GCM session: a GCM-tagged clear receipt (:func:`decode_command_receipt`). An
        RSA session: the first channel-0 frame of a sent request's type whose payload
        holds at most 132 bytes is that request's result, its code read in clear
        (:func:`decode_command_result`), as the eufy app reads it: nothing decrypted, the
        encryption type and the tail ignored. Frames of any other type stay notifies.
        """
        if channel != 0:
            return None
        if self._keys.aes_key is None:
            code = decode_command_receipt(frame)
            return None if code is None else (code, None)
        code = decode_command_result(frame.payload)
        if code is None or (slot := self._take_result_due(frame.type)) is None:
            return None
        return code, slot

    def unproven_code(self, frame: Frame) -> int | None:
        """None: :meth:`decode_receipt` gives a positive code as it came."""
        return None

    def acked(self, indices: Sequence[int], channel: int = 0) -> bool:
        """Whether the station acknowledged any of the DRW chunks ``indices`` on ``channel``."""
        transport = self._transport
        return transport is not None and any(transport.is_acked(channel, i) for i in indices)

    def _require_transport(self) -> PPPPTransport:
        if self._transport is None or not self._transport.is_open:
            raise StationUnreachableError("P2P link is not open")
        return self._transport
