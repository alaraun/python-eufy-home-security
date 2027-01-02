"""Persistence for what is expensive to re-derive.

Logging in to the eufy cloud is slow, rate-limited, and locks the account for 24 h
after repeated failures, so everything it yields is cached: the install identity
(``openudid``), cloud sessions, per-station owner ids and cipher keys, and the
FCM push registration — and the account password, so a lost session logs in again
unattended.

The library never decides *where* that lives. It takes a :class:`Store` — anything
with ``async_load()`` / ``async_save(data)``. Home Assistant's
``homeassistant.helpers.storage.Store`` already has exactly that shape and can be
passed in directly, created with ``private=True`` (its default file is readable by every
user of the host); :class:`JsonFileStore` serves the CLI and scripts, and
:class:`MemoryStore` serves tests.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import math
import os
import secrets
import tempfile
import time
from collections.abc import Iterable, Mapping
from dataclasses import asdict
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Protocol, runtime_checkable

from ._logging import redact_serial
from .cloud.const import (
    CIPHER_ID_P2P,
    DEFAULT_REGION,
    KEY_REFRESH_SLOW_RETRY,
    LOCKOUT_HOLD_OFF_SECONDS,
    REGIONS,
    region_from_mega_domain,
)
from .cloud.models import CACHED_PARAM_FIELDS, REGION_KEY, CloudDevice, device_cache_entry
from .devices.types import connects_on_demand
from .exceptions import StorageError
from .p2p._json import parse_json
from .p2p.key_override import KeyOverride, StoredKeyOverride
from .p2p.transport import ConnectPath

CACHE_VERSION = 2
#: The public name of :data:`CACHE_VERSION`. A change without a migration from the
#: previous version costs every install one unattended login (see :class:`SessionCache`),
#: so a deploy can warn before it. Version 1 is migrated.
CACHE_LAYOUT_VERSION: Final = CACHE_VERSION

#: How long :meth:`SessionCache.schedule_save` lets changes gather before it writes.
#: Only push delivery state (the dedupe ring, guard-mode stamps) is saved this way:
#: losing the last few seconds of it costs a redelivered push, not a login.
DELIVERY_STATE_SAVE_DELAY: Final = 30.0
#: PBKDF2 rounds of a refused password's hash: a mistyped one can be that of another service.
HASH_ROUNDS: Final = 600_000


class SectionPrivacy(StrEnum):
    """Whether a top-level cache section's contents may leave the library as they are."""

    REDACTED = "redacted"
    """Secrets or identifiers: only field names, counts and presence are ever reported."""
    SAFE = "safe"
    """Versions and timestamps only."""


#: Every top-level key of the cache document, classified. A key missing here is
#: reported by name only (``unclassified_sections``), and the guard test fails.
CACHE_SECTIONS: Final[Mapping[str, SectionPrivacy]] = MappingProxyType(
    {
        "version": SectionPrivacy.SAFE,
        "account": SectionPrivacy.REDACTED,
        "openudid": SectionPrivacy.REDACTED,
        "password": SectionPrivacy.REDACTED,
        "refused_passwords": SectionPrivacy.REDACTED,
        "cloud": SectionPrivacy.REDACTED,
        "push": SectionPrivacy.REDACTED,
        "devices": SectionPrivacy.REDACTED,
        "stations": SectionPrivacy.REDACTED,
        "replaced": SectionPrivacy.SAFE,
        "refresh_attempts": SectionPrivacy.SAFE,
        "throttle": SectionPrivacy.SAFE,
    }
)

# What a CACHE_VERSION change keeps for the same account. Everything else is
# re-derived at the cost of one login; these let that login happen unattended (the
# password, not one eufy refused), within the cloud's limits (the hold-off and the login
# budget), and never after another client took the session over (the replaced latch).
_KEPT_ACROSS_VERSIONS = ("password", "refused_passwords", "throttle", "replaced")
# What async_forget_account keeps: the throttle state, so removing and re-adding an
# account cannot reset the cloud's limits (the install identity is kept separately).
_KEPT_WHEN_FORGOTTEN = ("version", "account", "throttle")
# ``cloud.install_ids``: each extra country's install id, kept wherever ``openudid`` is.
INSTALL_IDS_KEY: Final = "install_ids"
# Older layouts SessionCache migrates on load instead of dropping them.
_MIGRATED_VERSIONS: Final = (1,)
# Top-level section of the session-replaced latch.
_REPLACED = "replaced"
# Per cached device entry: the parameters the client keeps (SessionCache.set_device_param).
KEPT_PARAMS_KEY: Final = "kept_params"
# Per-station key of the last link path, and the values it is read as.
_LINK_PATH = "link_path"
# Per-station flag beside it: that link needed a punch because the LAN reply was blocked.
_LAN_REPLY_BLOCKED = "lan_reply_blocked"
# Per-station flag: a session of the station had a key of its own (never the key).
_HAD_OWN_KEY = "had_own_key"
# Per-station key of the key override (SessionCache.set_key_override).
_KEY_OVERRIDE = "key_override"
# ``cloud.mqtt``: each login scope's MQTT certificate and the device set it was asked for.
_MQTT = "mqtt"
_CONNECT_PATHS: Final = tuple(str(path) for path in ConnectPath)

_LOGGER = logging.getLogger(__name__)


@runtime_checkable
class Store(Protocol):
    """Where the cache is persisted."""

    async def async_load(self) -> dict[str, Any] | None:
        """Return the stored document, or None if nothing has been stored."""
        ...

    async def async_save(self, data: dict[str, Any]) -> None:
        """Replace the stored document."""
        ...


class MemoryStore:
    """A store that lives only as long as the process."""

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self.data = data

    async def async_load(self) -> dict[str, Any] | None:
        return json.loads(json.dumps(self.data)) if self.data is not None else None

    async def async_save(self, data: dict[str, Any]) -> None:
        self.data = json.loads(json.dumps(data))


class JsonFileStore:
    """A JSON file, written atomically and readable only by its owner.

    One process per file: a load that finds the file damaged moves aside whatever is at
    the path then, a good file another process has just written included.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path).expanduser()

    async def async_load(self) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._load)

    async def async_save(self, data: dict[str, Any]) -> None:
        await asyncio.to_thread(self._save, data)

    def _load(self) -> dict[str, Any] | None:
        try:
            content = self.path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as err:
            raise StorageError(f"cache file {self.path} could not be read: {_reason(err)}") from err
        try:
            doc = parse_json(content)
        except ValueError:  # not UTF-8, not JSON, or nested past the depth bound
            # An empty, truncated or damaged file must not wedge every later start: move
            # it aside (kept for inspection) and start from nothing.
            aside = self.path.with_name(f"{self.path.name}.corrupt")
            try:
                os.replace(self.path, aside)
            except OSError as err:
                raise StorageError(
                    f"damaged cache file {self.path} could not be moved aside: {_reason(err)}"
                ) from err
            _LOGGER.warning("cache file was not valid JSON; moved it to %s", aside)
            return None
        return doc if isinstance(doc, dict) else None

    def _save(self, data: dict[str, Any]) -> None:
        try:
            self._write(data)
        except OSError as err:
            raise StorageError(
                f"cache file {self.path} could not be written: {_reason(err)}"
            ) from err

    def _write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


def _reason(err: OSError) -> str:
    """The OS's reason for ``err`` without the paths it names (the message names the file)."""
    return err.strerror or str(err) or type(err).__name__


async def async_cached_account(store: Store) -> str | None:
    """The account (e-mail) whose session ``store`` holds, if it holds one."""
    doc = await store.async_load() or {}
    readable = doc.get("version") in (CACHE_VERSION, *_MIGRATED_VERSIONS)
    account = doc.get("account") if readable else None
    return account if isinstance(account, str) and account else None


async def async_forget_account(store: Store, *, keep_install_identity: bool = True) -> None:
    """Remove every account secret and cloud-derived value from ``store``.

    Drops the password, the cloud session, the session-replaced latch, station keys
    and owner ids, the device list, the push registration and the refresh stamps.
    Keeps ``throttle`` (with the ``account`` it belongs to), so removing and re-adding
    the account cannot reset the hold-offs or the login budget; those stamps expire by
    themselves. Keeps the install identity (``openudid`` and the extra countries'
    ``cloud.install_ids``) unless ``keep_install_identity`` is False. Never contacts the
    cloud; call it instead of deleting the store, once every client on it was closed: a
    closed one writes nothing back (:meth:`~.client.EufySecurity.async_close`).
    """
    doc = await store.async_load()
    if not doc:
        return
    kept = {key: doc[key] for key in _KEPT_WHEN_FORGOTTEN if key in doc}
    if keep_install_identity:
        kept |= _install_identity(doc)
    await store.async_save(kept)
    _LOGGER.info("forgot the cached account data; kept %s", sorted(kept))


class SessionCache:
    """Typed access to the cached document, bound to one account.

    The document is namespaced so each subsystem owns its own section::

        {"version": 2, "account": "<email, lower-case>", "openudid": "…", "password": "…",
         "refused_passwords": "<salt>$<hash>$…",
         "cloud": {"sessions": {"<region>": {...}}, "listed": {"<region>": {...}},
                   "mqtt": {"<region>": {"certificate": {...}, "devices": ["<serial>-<bind>", …]}}},
         "push": {...}, "replaced": {"at": <epoch s>},
         "devices": [{..., "cloud_region": "<region>"}, …],
         "stations": {"<serial>": {"account_id": "…", "ciphers": {"40": "…"}, "cipher_id": 40,
                                   "rsa_ciphers": {"40": "…"},
                                   "refresh_attempts": {"cipher": <epoch s>},
                                   "key_refresh": <epoch s>,
                                   "key_override": {"named": 42, "used": 77, "key": "…",
                                                    "account_id": "…"},
                                   "dsk": {"key": "…", "expiration": <epoch s>},
                                   "link_path": "lan" | "rendezvous",
                                   "lan_reply_blocked": true,
                                   "had_own_key": true,
                                   "presets": {"<camera serial>": [{...}, …]}}},
         "refresh_attempts": {"owner": <epoch s>},
         "throttle": {"requests": <epoch s>, "login": {"<region>": <epoch s>},
                      "logins": {"<region>": [<epoch s>, …]}}}

    Everything except the install identity (``openudid`` and ``cloud.install_ids``)
    is scoped to ``account``: loading the cache for a different account discards the
    account-scoped part, so one install can never reuse another account's session or
    keys. A document of another ``version`` keeps only the install identity, the
    passwords, the throttle state and the session-replaced latch; the rest is fetched
    again. Version 1 (one session, flat in ``cloud``) is
    migrated: its session and devices belong to the region it was logged in to.

    The document holds the account password, the cloud session and each station's
    key: keep the store private.
    """

    def __init__(self, store: Store, account: str) -> None:
        self._store = store
        self._account = account.strip().lower()
        self._doc: dict[str, Any] = {}
        self._loaded = False
        self._lock = asyncio.Lock()
        self._pending_save: asyncio.TimerHandle | None = None
        self._saving: set[asyncio.Task[None]] = set()  # scheduled saves being written
        self.countries_asked = ""  # those (and the region option) a refused password counts for
        self.given_password: object = None  # the client's own, kept hashed if it is a string
        self._closed = False
        self._saved_last = False  # the save of the close was written

    @property
    def account(self) -> str:
        """The account (e-mail, normalised) this cache belongs to."""
        return self._account

    @property
    def loaded(self) -> bool:
        """Whether the stored document has been read in (by load or a first save)."""
        return self._loaded

    @property
    def closed(self) -> bool:
        """Whether nothing is saved: closed (:meth:`async_close`) and not reopened."""
        return self._closed

    async def async_load(self) -> None:
        """Load the document from the store (call once before use)."""
        self._doc = await self._read_store()
        self._loaded = True
        if "refused_passwords" in self._doc:
            await asyncio.to_thread(self.password_refused, self.given_password)

    async def _read_store(self) -> dict[str, Any]:
        """The stored document, reduced to what this account may see."""
        doc = await self._store.async_load() or {}
        same_account = doc.get("account") == self._account
        if isinstance(doc.get("devices"), list):
            doc["devices"] = _device_entries(doc["devices"])  # fields outside the allowlist go
        if not doc:
            _LOGGER.debug("session cache: nothing stored yet")
        elif doc.get("version") in _MIGRATED_VERSIONS and same_account:
            region = _migrate_v1(doc)
            _LOGGER.info(
                "session cache: version 1 migrated; its session is the %s region's", region
            )
        elif doc.get("version") != CACHE_VERSION or not same_account:
            kept = {k: doc[k] for k in _KEPT_ACROSS_VERSIONS if same_account and k in doc}
            kept |= _install_identity(doc)
            _LOGGER.info(
                "session cache is for %s; keeping only %s",
                f"version {doc.get('version')}, not {CACHE_VERSION}"
                if same_account
                else "another account",
                sorted(kept),
            )
            doc = kept
        else:
            _LOGGER.debug("session cache loaded: %s", _describe(doc))
        doc["version"] = CACHE_VERSION
        doc["account"] = self._account
        return doc

    async def async_save(self) -> None:
        """Persist the document.

        A save before any load first merges the stored document underneath, so a
        caller that skipped :meth:`async_load` cannot overwrite a good cache with a
        near-empty one (and the stored ``openudid`` is kept). The document is
        snapshotted on the loop, under the lock, so a store that writes from a
        worker thread never sees it change mid-dump. It writes whatever a
        :meth:`schedule_save` was waiting for, so that pending save is cancelled; when
        this one fails or is cancelled, a new one is scheduled in its place.

        Raises :class:`StorageError`, with nothing written, once the cache is closed.
        """
        covered = self.cancel_scheduled_save()
        try:
            async with self._lock:
                if self._closed:
                    raise StorageError("the client was closed meanwhile; nothing was saved")
                if not self._loaded:
                    self._doc = _merge_over(await self._read_store(), self._doc)
                    self._loaded = True
                await self._write()
        except BaseException:
            if covered:
                self.schedule_save()
            raise

    async def _write(self) -> None:
        snapshot = copy.deepcopy(self._doc)
        await self._store.async_save(snapshot)
        _LOGGER.debug("session cache saved: %s", _describe(snapshot))

    async def async_close(self) -> None:
        """Save a loaded document a last time; from then on nothing is written to the store,
        which another cache may use or :func:`async_forget_account` empty: :meth:`async_save`
        raises and :meth:`schedule_save` does nothing, until :meth:`async_reopen`.

        A save under way ends first. Closing again writes only what an earlier close failed
        to. A close whose save fails raises its error and closes the cache all the same.
        """
        async with self._lock:
            self._closed = True
            self.cancel_scheduled_save()
            if self._loaded and not self._saved_last:
                await self._write()
                self._saved_last = True

    async def async_reopen(self) -> None:
        """Save again after :meth:`async_close`: the client is used on. Does nothing while a
        close still writes: a call begun then counts as one running at the close."""
        if self._closed and not self._lock.locked():
            self._closed = self._saved_last = False

    def schedule_save(self, delay: float = DELIVERY_STATE_SAVE_DELAY) -> None:
        """Persist the document within ``delay`` seconds, coalescing repeated calls.

        For state whose loss costs little (push delivery state, a session's first
        accepted call). The earliest of several calls counts. Everything else saves at
        once with :meth:`async_save`, which also writes what a pending scheduled save was
        waiting for. A failed write is logged, not raised. Outside a running loop it does
        nothing: the next save persists the change. Nor does it once the cache is closed.
        """
        if self._closed:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        due = loop.time() + delay
        if self._pending_save is not None:
            if self._pending_save.when() <= due:
                return
            self.cancel_scheduled_save()
        self._pending_save = loop.call_at(due, self._save_due, loop)

    def cancel_scheduled_save(self) -> bool:
        """Drop the save a :meth:`schedule_save` is waiting to make; whether there was one."""
        pending, self._pending_save = self._pending_save, None
        if pending is None:
            return False
        pending.cancel()  # not due yet: _save_due clears the handle before it writes
        return True

    def _save_due(self, loop: asyncio.AbstractEventLoop) -> None:
        self._pending_save = None  # from here on the write must not be cancelled
        # Started at once: a close in between would find neither a timer nor a held lock.
        task = asyncio.Task(
            self._save_scheduled(), loop=loop, name="eufy-security-cache-save", eager_start=True
        )
        if not task.done():
            self._saving.add(task)
            task.add_done_callback(self._saving.discard)

    async def _save_scheduled(self) -> None:
        try:
            await self.async_save()
        except StorageError as err:
            _LOGGER.warning("session cache not saved: %s", err)
        except Exception:
            _LOGGER.warning("session cache not saved", exc_info=True)

    def redacted_summary(
        self, *, station_details: Mapping[str, Mapping[str, Any]] | None = None
    ) -> dict[str, Any]:
        """What the document holds, JSON-safe and secret-free, for diagnostics.

        The stored version, the sections present, which fields the cloud session and
        the push registration hold (names, never values), the number of cached devices,
        and per station (keyed by :func:`redact_serial`) whether the owner account id
        and the P2P cipher key are cached, whether the station named the cipher id
        (``cipher_id_named``) and the key override's two cipher ids (``key_override``,
        None without one), merged with ``station_details[serial]``. A
        section not in :data:`CACHE_SECTIONS` is listed by name only. Never a password,
        token, key, openudid, user id, push credential, full serial, DID or IP.
        """
        doc = self._doc
        version = doc.get("version")
        devices = doc.get("devices")
        details = station_details or {}
        stations: dict[str, dict[str, Any]] = {}
        for serial, label in _unique_serial_labels(self.station_serials()).items():
            entry = doc["stations"][serial]
            entry = entry if isinstance(entry, dict) else {}
            ciphers = entry.get("ciphers")
            ciphers = ciphers if isinstance(ciphers, dict) else {}
            cipher_id = self.station_cipher_id(serial)
            stored = self.key_override(serial)
            stations[label] = {
                "account_id_cached": _present(entry.get("account_id")),
                "cipher_id": cipher_id,
                "cipher_id_named": self.station_named_cipher_id(serial) is not None,
                "cipher_cached": _present(ciphers.get(str(cipher_id))),
                "key_override": None if stored is None else asdict(stored.override),
                **details.get(serial, {}),
            }
        return {
            "version": version
            if isinstance(version, int) and not isinstance(version, bool)
            else None,
            "sections": sorted(key for key in doc if key in CACHE_SECTIONS),
            "unclassified_sections": sorted(key for key in doc if key not in CACHE_SECTIONS),
            "password_cached": self.password is not None,
            "cloud_fields": _present_fields(doc.get("cloud")),
            "cloud_sessions": {
                region: _present_fields(session)
                for region, session in self.cloud_sessions().items()
            },
            "push_fields": _present_fields(doc.get("push")),
            "device_count": len(devices) if isinstance(devices, list) else None,
            "stations": stations,
        }

    # ── install identity ─────────────────────────────────────────────────────

    @property
    def openudid(self) -> str:
        """This install's eufy identity: 16 lowercase hex, minted once, kept forever.

        Never reuse a phone's or another install's value — the backend treats it as
        the device identity and has no way to list or unregister devices.
        """
        value = self._doc.get("openudid")
        if not isinstance(value, str) or not value:
            value = secrets.token_hex(8)
            self._doc["openudid"] = value
        return value

    # ── credentials ──────────────────────────────────────────────────────────

    @property
    def password(self) -> str | None:
        """The password of the last successful login, if one is kept."""
        value = self._doc.get("password")
        return value if isinstance(value, str) and value else None

    def set_password(self, password: str) -> None:
        self._doc["password"] = password
        self._doc.pop("refused_passwords", None)  # eufy accepts this one

    def drop_password(self) -> None:
        self._doc.pop("password", None)

    def password_refused(self, password: object) -> bool:
        """Whether ``password`` is a string eufy refused, with none accepted since. Slow for one
        not hashed in this process yet: ask in a thread first."""
        if not isinstance(password, str) or password in ("", self.password):
            return False
        held = str(self._doc.get("refused_passwords") or "")
        return password_among(held, password, self.countries_asked)

    async def async_refuse_password(self, password: str) -> None:
        """Remember that eufy refused ``password``, by a slow salted hash."""
        held = str(self._doc.get("refused_passwords") or "")
        self._doc["refused_passwords"] = await asyncio.to_thread(
            with_password, held, password, self.countries_asked
        )
        await asyncio.to_thread(self.password_refused, self.given_password)

    # ── subsystem sections ───────────────────────────────────────────────────

    def section(self, name: str) -> dict[str, Any]:
        """A mutable, subsystem-owned section (``"cloud"``, ``"push"`` …)."""
        return _subsection(self._doc, name)

    def cloud_session(self, region: str) -> dict[str, Any]:
        """The mutable cloud session section of ``region`` (``cloud.sessions.<region>``)."""
        return _subsection(_subsection(self.section("cloud"), "sessions"), region)

    def cloud_sessions(self) -> dict[str, dict[str, Any]]:
        """Every stored region session by region, without creating a section."""
        cloud = self._doc.get("cloud")
        sessions = cloud.get("sessions") if isinstance(cloud, dict) else None
        if not isinstance(sessions, dict):
            return {}
        return {r: s for r, s in sessions.items() if isinstance(s, dict)}

    def station(self, serial: str) -> dict[str, Any]:
        """The mutable per-station section."""
        return _subsection(self.section("stations"), serial)

    # ── MQTT certificate (``cloud.mqtt.<scope>``) ────────────────────────────

    def _mqtt(self, region: str) -> dict[str, Any]:
        return _subsection(_subsection(self.section("cloud"), _MQTT), region)

    def mqtt_certificate(self, region: str) -> dict[str, Any] | None:
        """The cached MQTT certificate answer of login scope ``region``, if one is kept."""
        value = self._mqtt(region).get("certificate")
        return dict(value) if isinstance(value, dict) else None

    def set_mqtt_certificate(self, region: str, certificate: Mapping[str, Any]) -> None:
        self._mqtt(region)["certificate"] = dict(certificate)

    def drop_mqtt_certificate(self, region: str) -> bool:
        """Forget scope ``region``'s MQTT certificate; whether one was kept."""
        return self._mqtt(region).pop("certificate", None) is not None

    def mqtt_devices(self, region: str) -> frozenset[str] | None:
        """The MQTT device set (``<serial>-<bind time>``) scope ``region``'s certificate was
        last asked for; None before the first."""
        value = self._mqtt(region).get("devices")
        if not isinstance(value, list):
            return None
        return frozenset(str(key) for key in value)

    def set_mqtt_devices(self, region: str, keys: Iterable[str]) -> None:
        self._mqtt(region)["devices"] = sorted(keys)

    def station_account_id(self, serial: str) -> str | None:
        """The owner id commands to ``serial`` must carry, if cached."""
        value = self.station(serial).get("account_id")
        return value if isinstance(value, str) and value else None

    def set_station_account_id(self, serial: str, account_id: str) -> None:
        self.station(serial)["account_id"] = account_id

    def cipher_key(self, serial: str, cipher_id: int) -> str | None:
        """The cached ECC private key (hex) of ``cipher_id`` for ``serial``."""
        value = self.station(serial).get("ciphers", {}).get(str(cipher_id))
        return value if isinstance(value, str) and value else None

    def set_cipher_key(self, serial: str, cipher_id: int, ecc_private_key: str) -> None:
        self.station(serial).setdefault("ciphers", {})[str(cipher_id)] = ecc_private_key

    def ecc_cipher_keys(self) -> list[tuple[int, str]]:
        """Every cached ECC private key of the account, any station, as (cipher id, key)
        pairs sorted by cipher id, each pair once. Secrets: never log them."""
        return self._ecc_keys_of(self.station_serials())

    def _ecc_keys_of(self, serials: Iterable[str]) -> list[tuple[int, str]]:
        pairs: dict[tuple[int, str], None] = {}
        for serial in serials:
            ciphers = self.station(serial).get("ciphers")
            if not isinstance(ciphers, dict):
                continue
            for cipher_id, key in ciphers.items():
                if isinstance(key, str) and key and str(cipher_id).isdigit():
                    pairs[int(cipher_id), key] = None
        return sorted(pairs)

    def owner_ecc_cipher_keys(self, account_id: str) -> list[tuple[int, str]]:
        """The cached ECC private keys (:meth:`ecc_cipher_keys`) of the stations whose
        cached owner is ``account_id``. Secrets: never log them."""
        return self._ecc_keys_of(
            serial
            for serial in self.station_serials()
            if self.station_account_id(serial) == account_id
        )

    def rsa_cipher_key(self, serial: str, cipher_id: int) -> str | None:
        """The cached RSA private key (the cloud's ``private_key``) of ``cipher_id`` for
        ``serial``: what a station answering with the RSA CONN_INIT needs."""
        value = self.station(serial).get("rsa_ciphers", {}).get(str(cipher_id))
        return value if isinstance(value, str) and value else None

    def set_rsa_cipher_key(self, serial: str, cipher_id: int, private_key: str) -> None:
        self.station(serial).setdefault("rsa_ciphers", {})[str(cipher_id)] = private_key

    def drop_cipher_key(self, serial: str, cipher_id: int) -> None:
        """Forget both keys of ``cipher_id`` for ``serial``."""
        station = self.station(serial)
        station.get("ciphers", {}).pop(str(cipher_id), None)
        station.get("rsa_ciphers", {}).pop(str(cipher_id), None)

    def dsk_key(self, serial: str) -> tuple[str, float] | None:
        """The cached device session key (DSK) and its expiration (epoch s) for
        ``serial``, or None when none is cached (see :meth:`set_dsk_key`)."""
        dsk = self.station(serial).get("dsk")
        if not isinstance(dsk, dict):
            return None
        key, expires = dsk.get("key"), dsk.get("expiration")
        if isinstance(key, str) and key and isinstance(expires, (int, float)):
            return key, float(expires)
        return None

    def set_dsk_key(self, serial: str, key: str, expiration: float) -> None:
        self.station(serial)["dsk"] = {"key": key, "expiration": expiration}

    def drop_dsk_key(self, serial: str) -> None:
        self.station(serial).pop("dsk", None)

    def presets(self, serial: str, device_sn: str) -> list[dict[str, Any]] | None:
        """The preset slots last read from camera ``device_sn`` of station ``serial``,
        as stored (see :meth:`set_presets`), or None when never read."""
        value = self.station(serial).get("presets", {}).get(device_sn)
        return value if isinstance(value, list) else None

    def set_presets(self, serial: str, device_sn: str, slots: list[dict[str, Any]]) -> None:
        """Store camera ``device_sn``'s preset slots, in the camera's own ``points`` shape
        (``index``, ``enable``, ``zoom``, ``isdefault``); saved with the next save."""
        self.station(serial).setdefault("presets", {})[device_sn] = slots

    def station_cipher_id(self, serial: str) -> int:
        """The cipher ``serial`` named in its last CONN_INIT, else :data:`CIPHER_ID_P2P`."""
        named = self.station_named_cipher_id(serial)
        return CIPHER_ID_P2P if named is None else named

    def station_named_cipher_id(self, serial: str) -> int | None:
        """The cipher ``serial`` named in its last CONN_INIT, None before one was stored."""
        value = self.station(serial).get("cipher_id")
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    def set_station_cipher_id(self, serial: str, cipher_id: int) -> None:
        self.station(serial)["cipher_id"] = cipher_id

    def link_path(self, serial: str) -> ConnectPath | None:
        """How the last link to ``serial`` came up, as stored by :meth:`set_link_path`;
        None when none is stored or the stored value is not a known path."""
        stations = self._doc.get("stations")
        entry = stations.get(serial) if isinstance(stations, dict) else None
        value = entry.get(_LINK_PATH) if isinstance(entry, dict) else None
        return ConnectPath(value) if value in _CONNECT_PATHS else None

    def lan_reply_blocked(self, serial: str) -> bool:
        """Whether the last link to ``serial`` needed a punch because the station's LAN
        reply was blocked, as stored by :meth:`set_link_path`; only a stored ``true``
        beside a known :meth:`link_path` counts."""
        if self.link_path(serial) is None:
            return False
        return self._doc["stations"][serial].get(_LAN_REPLY_BLOCKED) is True

    def set_link_path(
        self, serial: str, path: ConnectPath, *, lan_reply_blocked: bool = False
    ) -> bool:
        """Store how the last link to ``serial`` came up and whether its LAN reply was
        blocked; whether either changed."""
        if self.link_path(serial) is path and self.lan_reply_blocked(serial) is lan_reply_blocked:
            return False
        entry = self.station(serial)
        entry[_LINK_PATH] = str(path)
        if lan_reply_blocked:
            entry[_LAN_REPLY_BLOCKED] = True
        else:
            entry.pop(_LAN_REPLY_BLOCKED, None)
        return True

    def drop_link_path(self, serial: str) -> bool:
        """Forget ``serial``'s last link path and its blocked-reply flag; whether either
        was stored."""
        stations = self._doc.get("stations")
        entry = stations.get(serial) if isinstance(stations, dict) else None
        if not isinstance(entry, dict):
            return False
        flag = entry.pop(_LAN_REPLY_BLOCKED, None)
        path = entry.pop(_LINK_PATH, None)
        return flag is not None or path is not None

    def had_own_key(self, serial: str) -> bool:
        """Whether a session of ``serial`` once ran under a key of its own."""
        return self.station(serial).get(_HAD_OWN_KEY) is True

    def note_own_key(self, serial: str) -> bool:
        """Remember that a session of ``serial`` ran under a key of its own; whether that is
        news."""
        news = not self.had_own_key(serial)
        self.station(serial)[_HAD_OWN_KEY] = True
        return news

    # ── device list ──────────────────────────────────────────────────────────

    def cached_devices(self) -> list[dict[str, Any]] | None:
        """The stored ``get_devs_list`` entries, or None if never fetched.

        The device list changes rarely (a device is added or renamed), so it is
        cached to spare a cloud round trip — and, for a Home Assistant restart, to
        let local control come up before, or without, the cloud. Each entry holds only
        what :class:`~.cloud.models.CloudDevice` reads (see :meth:`set_devices`).
        Refresh with ``async_get_devices(refresh=True)`` (the CLI's ``devices``
        command does).
        """
        value = self._doc.get("devices")
        if not isinstance(value, list):
            return None
        return [_with_kept_params(entry) for entry in value if isinstance(entry, dict)]

    def set_devices(self, raw_devices: list[dict[str, Any]]) -> None:
        """Store the ``get_devs_list`` entries, each reduced to what the library reads
        (:func:`~.cloud.models.device_cache_entry`): the member's e-mail and phone, MAC
        addresses and the like never reach the store. The cloud's ``params`` snapshot
        is kept for a station (its settings the P2P dump lacks are read from it) and a
        device on the eufy app's on-demand list (:func:`~.devices.connects_on_demand`),
        whose state comes from it between sessions; a paired device reports its own over
        P2P. The parameters kept for a device still listed (:meth:`set_device_param`) stay,
        each replaced by the list's own of that id when that one is at least as new
        (:func:`_newer_kept`), so every fetch path keeps them."""
        before = {
            serial: e[KEPT_PARAMS_KEY]
            for e in self._doc.get("devices") or ()
            if isinstance(e, dict)
            and isinstance(serial := e.get("device_sn"), str)
            and isinstance(e.get(KEPT_PARAMS_KEY), list)
        }
        entries = _device_entries(raw_devices)
        raws: list[Any] = list(raw_devices)  # _device_entries skips a non-mapping entry
        for entry, raw in zip(entries, (e for e in raws if isinstance(e, dict)), strict=True):
            serial = entry.get("device_sn")
            kept = before.get(serial) if isinstance(serial, str) else None
            if kept:
                entry[KEPT_PARAMS_KEY] = _newer_kept(kept, raw.get("params"))
        self._doc["devices"] = entries

    def set_device_param(
        self,
        device_sn: str,
        param_id: int,
        value: str,
        updated_at: float | None,
        *,
        known_before: float = 0.0,
        copied: bool = False,
    ) -> bool:
        """Keep one parameter of the cached entry of ``device_sn`` (``param_type``, ``param_value``
        and ``update_time`` only), replacing the one of that id it keeps: the client's newest
        reading of a value the cached entry does not carry as new (the state of a lock no station
        serves, or of one that is its own station reached on demand). :meth:`cached_devices` reads
        it as one of the entry's ``params``; a fetched list (:meth:`set_devices`) keeps it while
        the device is listed, replaced by the list's own when that is at least as new. Returns
        whether it changed anything: False also without a cached entry for ``device_sn``, and
        when the entry carries that parameter with a later time than ``updated_at`` that is
        not in the future (a push is dated by another clock, which can run ahead), unless it
        has another value and dates from before ``known_before``: the reading was taken
        knowing it. ``copied``: the reading is a copy of the fetched list, kept only over a
        dated value that is another one."""
        entries = self._doc.get("devices")
        listed = entries if isinstance(entries, list) else []
        entry = next(
            (e for e in listed if isinstance(e, dict) and e.get("device_sn") == device_sn), None
        )
        if entry is None:
            return False
        param: dict[str, Any] = {"param_type": param_id, "param_value": value}
        if updated_at is not None:
            param["update_time"] = updated_at
        kept = [p for p in entry.get(KEPT_PARAMS_KEY) or () if isinstance(p, dict)]
        if param in kept:
            return False
        carried = [
            (str(p.get("param_value")) == value, _epoch_or_none(p.get("update_time")))
            for p in _with_kept_params(entry).get("params") or ()
            if isinstance(p, dict) and p.get("param_type") == param_id
        ]
        now = time.time()  # a time ahead of this clock orders nothing
        if updated_at is not None and any(
            at is not None and updated_at < at <= now and (same or at >= known_before)
            for same, at in carried
        ):
            return False
        if copied and not any(at is not None and not same for same, at in carried):
            return False
        entry[KEPT_PARAMS_KEY] = [p for p in kept if p.get("param_type") != param_id] + [param]
        return True

    def drop_device_params(self, device_sn: str) -> bool:
        """Drop the parameters kept for the cached entry of ``device_sn``
        (:meth:`set_device_param`); returns whether it kept any."""
        dropped = False
        for entry in self._doc.get("devices") or ():
            if isinstance(entry, dict) and entry.get("device_sn") == device_sn:
                dropped = entry.pop(KEPT_PARAMS_KEY, None) is not None or dropped
        return dropped

    def station_serials(self) -> list[str]:
        """The serials the cache holds per-station state for, sorted."""
        stations = self._doc.get("stations")
        return sorted(stations) if isinstance(stations, dict) else []

    # ── session-replaced latch ───────────────────────────────────────────────

    @property
    def replaced_at(self) -> float | None:
        """Epoch s at which another client's login ended the session (the latch), if set."""
        section = self._doc.get(_REPLACED)
        return _epoch_or_none(section.get("at")) if isinstance(section, dict) else None

    def set_replaced(self) -> None:
        self._doc[_REPLACED] = {"at": int(time.time())}

    def clear_replaced(self) -> bool:
        """Release the latch; whether one was set."""
        return self._doc.pop(_REPLACED, None) is not None

    # ── refresh throttle ─────────────────────────────────────────────────────

    def seconds_since_refresh(self, kind: str, serial: str | None = None) -> float | None:
        """Seconds since a forced ``kind`` refresh was attempted, or None.

        ``"owner"`` (the device list behind the owner ids) is account-wide; pass
        ``serial`` for a per-station kind (``"cipher"``).
        """
        at = _epoch_or_none(self._refresh_stamps(serial, create=False).get(kind))
        return None if at is None else time.time() - at

    def note_refresh(self, kind: str, serial: str | None = None) -> None:
        self._refresh_stamps(serial, create=True)[kind] = time.time()

    def _refresh_stamps(self, serial: str | None, *, create: bool) -> dict[str, Any]:
        """The stamps of ``serial`` (or the account); a read never creates an empty section."""
        if create:
            parent = self._doc if serial is None else self.station(serial)
            return _subsection(parent, "refresh_attempts")
        if serial is None:
            entry: object = self._doc
        else:
            stations = self._doc.get("stations")
            entry = stations.get(serial) if isinstance(stations, dict) else None
        stamps = entry.get("refresh_attempts") if isinstance(entry, dict) else None
        return stamps if isinstance(stamps, dict) else {}

    # ── key-refresh latch (per station) ──────────────────────────────────────

    def key_refresh_outstanding(self, serial: str) -> float | None:
        """Epoch s of a successful key refresh not yet followed by a handshake success."""
        stations = self._doc.get("stations")
        entry = stations.get(serial) if isinstance(stations, dict) else None
        return _epoch_or_none(entry.get("key_refresh")) if isinstance(entry, dict) else None

    def key_refresh_slow_retry_left(self, serial: str) -> float:
        """Seconds until a latched station may refresh its key again; 0.0 when it may now.

        0.0 when no latch is set. A stamp in the future (the clock jumped back) counts
        as set now, so it can delay a refresh by one window at most.
        """
        at = self.key_refresh_outstanding(serial)
        if at is None:
            return 0.0
        return min(max(KEY_REFRESH_SLOW_RETRY - (time.time() - at), 0.0), KEY_REFRESH_SLOW_RETRY)

    def note_key_refresh(self, serial: str) -> None:
        """Set the latch; call only after a fetch returned a key."""
        self.station(serial)["key_refresh"] = time.time()

    def clear_key_refresh(self, serial: str) -> bool:
        """Release the latch for ``serial``; whether one was set."""
        stations = self._doc.get("stations")
        entry = stations.get(serial) if isinstance(stations, dict) else None
        return isinstance(entry, dict) and entry.pop("key_refresh", None) is not None

    # ── key override (per station) ───────────────────────────────────────────

    def key_override(self, serial: str) -> StoredKeyOverride | None:
        """The key override stored for ``serial`` (:meth:`set_key_override`); None without
        one and for a malformed entry. Holds a key: never log it."""
        stations = self._doc.get("stations")
        entry = stations.get(serial) if isinstance(stations, dict) else None
        stored = entry.get(_KEY_OVERRIDE) if isinstance(entry, dict) else None
        if not isinstance(stored, dict):
            return None
        named, used = _param_id(stored.get("named")), _param_id(stored.get("used"))
        key, account_id = stored.get("key"), stored.get("account_id")
        if named is None or used is None:
            return None
        if not (isinstance(key, str) and key and isinstance(account_id, str) and account_id):
            return None
        return StoredKeyOverride(
            override=KeyOverride(named_cipher_id=named, used_cipher_id=used),
            account_id=account_id,
            ecc_private_key=key,
        )

    def set_key_override(self, serial: str, stored: StoredKeyOverride) -> None:
        """Keep ``stored`` for ``serial``. Its key stays in this entry, never among the
        station's ``ciphers``: those are read as the cloud's whole answer for an id, the RSA
        key a recording may need included."""
        self.station(serial)[_KEY_OVERRIDE] = {
            "named": stored.override.named_cipher_id,
            "used": stored.override.used_cipher_id,
            "key": stored.ecc_private_key,
            "account_id": stored.account_id,
        }

    def drop_key_override(self, serial: str) -> bool:
        """Forget ``serial``'s key override and its key; whether an entry was stored."""
        stations = self._doc.get("stations")
        entry = stations.get(serial) if isinstance(stations, dict) else None
        return isinstance(entry, dict) and entry.pop(_KEY_OVERRIDE, None) is not None

    # ── cloud throttle ───────────────────────────────────────────────────────

    def held_off_for(self, kind: str, *, longest: float, region: str | None = None) -> float | None:
        """Seconds left on the ``kind`` hold-off (``"requests"``, ``"login"``), or None.

        A hold-off kept per region (``"login"``) is read for ``region``; a single stored
        time applies to every region. A stored time more than ``longest`` ahead cannot
        have been set by this clock (it jumped back, or the document was edited) and is
        ignored rather than allowed to block the cloud indefinitely.
        """
        until = self.section("throttle").get(kind)
        if isinstance(until, dict):
            until = until.get(region) if region is not None else None
        if not isinstance(until, (int, float)) or isinstance(until, bool):
            return None
        left = until - time.time()
        return left if 0 < left <= longest else None

    def hold_off(self, kind: str, seconds: float, *, region: str | None = None) -> None:
        """Hold ``kind`` off for ``seconds`` from now (for ``region`` alone when given);
        never shortens a longer hold-off."""
        section = self.section("throttle")
        holder: dict[str, Any] = section
        key = kind
        if region is not None:
            holder, key = _per_region(section, kind), region
        until = time.time() + seconds
        current = holder.get(key)
        if isinstance(current, (int, float)) and not isinstance(current, bool):
            until = max(until, current)
        holder[key] = until

    def recent_logins(self, window: float, region: str | None = None) -> list[float]:
        """Epoch times of the login attempts inside the last ``window`` seconds, oldest
        first: those of ``region``, or of every region when None.

        As in :meth:`held_off_for`, a stamp more than ``LOCKOUT_HOLD_OFF_SECONDS``
        ahead cannot have been written by this clock and is ignored, so it cannot
        fill the login budget. A single stored list counts for every region.
        """
        now = time.time()
        cutoff, latest = now - window, now + LOCKOUT_HOLD_OFF_SECONDS
        stored = self.section("throttle").get("logins")
        if isinstance(stored, dict):
            lists = [stored.get(region)] if region is not None else list(stored.values())
        else:
            lists = [stored]
        return sorted(
            float(at)
            for entries in lists
            for at in (entries if isinstance(entries, list) else ())
            if isinstance(at, (int, float)) and not isinstance(at, bool) and cutoff < at <= latest
        )

    def note_login(self, window: float, region: str) -> None:
        """Record a login attempt to ``region`` now, forgetting those older than ``window``
        or implausible."""
        recent = self.recent_logins(window, region)
        _per_region(self.section("throttle"), "logins")[region] = [*recent, time.time()]


# The cloud session fields version 1 kept flat in ``cloud``.
_V1_SESSION_FIELDS: Final = (
    "key_ident",
    "shared_key",
    "auth_token",
    "user_id",
    "expires_at",
    "mega_domain",
)


def _migrate_v1(doc: dict[str, Any]) -> str:
    """Rewrite a version-1 document in place; returns the region its session served.

    The region is the one the session was logged in to (``cloud.region``), else the
    one its ``mega_domain`` names, else :data:`DEFAULT_REGION`. The session moves to
    ``cloud.sessions.<region>`` and every cached device is tagged with that region,
    which counts as listed with them. An empty device list is dropped, so the next
    fetch asks every region once.
    """
    cloud = doc.get("cloud")
    cloud = cloud if isinstance(cloud, dict) else {}
    stored = cloud.get("region")
    region = (
        stored
        if stored in REGIONS
        else region_from_mega_domain(cloud.get("mega_domain")) or DEFAULT_REGION
    )
    session = {key: cloud[key] for key in _V1_SESSION_FIELDS if key in cloud}
    migrated: dict[str, Any] = {"sessions": {region: session}} if session else {}
    devices = [e for e in doc.get("devices") or () if isinstance(e, dict)]
    if devices:
        for entry in devices:
            entry.setdefault(REGION_KEY, region)
        migrated["listed"] = {region: {"devices": len(devices), "at": None}}
    else:
        doc.pop("devices", None)
    doc["cloud"] = migrated
    return region


def _install_identity(doc: dict[str, Any]) -> dict[str, Any]:
    """The install-scoped part of ``doc``: ``openudid`` and ``cloud.install_ids``, as a
    document fragment. The backend treats each as a device identity it cannot
    unregister, so they outlive the account's data."""
    kept: dict[str, Any] = {}
    if doc.get("openudid"):
        kept["openudid"] = doc["openudid"]
    cloud = doc.get("cloud")
    install_ids = cloud.get(INSTALL_IDS_KEY) if isinstance(cloud, dict) else None
    if isinstance(install_ids, dict) and install_ids:
        kept["cloud"] = {INSTALL_IDS_KEY: install_ids}
    return kept


def _per_region(section: dict[str, Any], key: str) -> dict[str, Any]:
    """``section[key]`` as a per-region mapping; a single stored value becomes every
    region's."""
    value = section.get(key)
    if not isinstance(value, dict):
        value = section[key] = (
            {} if value is None else {region: copy.deepcopy(value) for region in REGIONS}
        )
    return value


def _device_entries(raw_devices: list[Any]) -> list[dict[str, Any]]:
    """``raw_devices`` as the cache stores them (see :meth:`SessionCache.set_devices`)."""
    entries = []
    for entry in raw_devices:
        if not isinstance(entry, dict):
            continue
        serial = entry.get("device_sn")
        on_demand = isinstance(serial, str) and connects_on_demand(serial)
        keep = on_demand or CloudDevice.from_api(entry).is_station
        slim = device_cache_entry(entry, keep_params=keep)
        kept = entry.get(KEPT_PARAMS_KEY)
        if isinstance(kept, list) and kept:
            slim[KEPT_PARAMS_KEY] = [
                {key: param[key] for key in CACHED_PARAM_FIELDS if key in param}
                for param in kept
                if isinstance(param, dict)
            ]
        entries.append(slim)
    return entries


def _newer_kept(kept: list[Any], params: object) -> list[dict[str, Any]]:
    """``kept`` (an entry's kept parameters), each replaced by the parameter of that id in
    ``params`` (a fetched entry's) when that one is at least as new: dated no earlier, or
    both undated; an undated one never replaces a dated one. A time is dated when it is
    epoch seconds as :func:`_epoch_or_none` reads them (a number, not a bool)."""
    fetched = {
        param_id: p
        for p in (params if isinstance(params, list) else ())
        if isinstance(p, dict) and (param_id := _param_id(p.get("param_type"))) is not None
    }
    result = []
    for param in kept:
        if not isinstance(param, dict):
            continue
        param_id = _param_id(param.get("param_type"))
        new = None if param_id is None else fetched.get(param_id)
        old_at = _epoch_or_none(param.get("update_time"))
        new_at = None if new is None else _epoch_or_none(new.get("update_time"))
        newer = (
            new is not None
            and "param_value" in new
            and (
                (old_at is None and new_at is None)
                or (new_at is not None and (old_at is None or new_at >= old_at))
            )
        )
        source = new if newer and new is not None else param
        result.append({key: source[key] for key in CACHED_PARAM_FIELDS if key in source})
    return result


def _with_kept_params(entry: dict[str, Any]) -> dict[str, Any]:
    """A copy of a cached entry with its kept parameters (:meth:`SessionCache.set_device_param`)
    among its ``params``, each replacing the entry's own of that id."""
    copy = dict(entry)
    kept = copy.pop(KEPT_PARAMS_KEY, None)
    if not isinstance(kept, list) or not kept:
        return copy
    ids = {_param_id(p.get("param_type")) for p in kept if isinstance(p, dict)} - {None}
    own = [p for p in copy.get("params") or () if isinstance(p, dict)]
    copy["params"] = [p for p in own if _param_id(p.get("param_type")) not in ids] + [
        dict(p) for p in kept if isinstance(p, dict)
    ]
    return copy


def _epoch_or_none(value: object) -> float | None:
    """A stored epoch-seconds stamp, or None when absent or malformed: no number, a bool, or
    a number that is no finite float (NaN, an infinity, an integer beyond float range)."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        stamp = float(value)
    except OverflowError:
        return None
    return stamp if math.isfinite(stamp) else None


def _param_id(value: object) -> int | None:
    """A parameter's ``param_type`` when it is an integer (not a bool), else None: the only
    ids the merge of kept parameters keys or looks up."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _present(value: object) -> bool:
    return value is not None and value not in ("", {}, [])


def _present_fields(section: object) -> list[str]:
    """The names of a section's fields that hold a value; never the values."""
    if not isinstance(section, dict):
        return []
    return sorted(str(key) for key, value in section.items() if _present(value))


def _unique_serial_labels(serials: list[str]) -> dict[str, str]:
    """Each serial's :func:`redact_serial` label, numbered where two would collide."""
    labels: dict[str, str] = {}
    taken: set[str] = set()
    for serial in serials:
        label, n = redact_serial(serial), 1
        while label in taken:
            n += 1
            label = f"{redact_serial(serial)}#{n}"
        taken.add(label)
        labels[serial] = label
    return labels


def _subsection(parent: dict[str, Any], name: str) -> dict[str, Any]:
    sec = parent.setdefault(name, {})
    if not isinstance(sec, dict):
        sec = parent[name] = {}
    return sec


def with_password(held: str, password: str, context: str = "") -> str:
    """``held`` (``<salt>$<hash>$…``, empty at first) with ``password``'s slow salted hash in
    ``context``. Run it in a thread."""
    held = held or secrets.token_hex(16)
    digest = _hash(password, held.split("$", 1)[0] + context)
    return held if digest in held else f"{held}${digest}"


def password_among(held: str, password: str, context: str = "") -> bool:
    """Whether :func:`with_password` put ``password`` into ``held`` in ``context``. Run it in a
    thread."""
    salt, *hashes = held.split("$")
    return bool(hashes) and _hash(password, salt + context) in hashes


@lru_cache(maxsize=16)
def _hash(password: str, salt: str) -> str:
    secret = password.encode(errors="surrogatepass")
    return hashlib.pbkdf2_hmac("sha256", secret, salt.encode(), HASH_ROUNDS).hex()


def _describe(doc: dict[str, Any]) -> str:
    """What a cache document holds, for a log line: sections and their keys, no values."""
    parts = []
    for key, value in sorted(doc.items()):
        if key in ("version", "account"):
            continue
        if key == "stations" and isinstance(value, dict):
            parts.append(f"stations={len(value)}")
        elif key == "devices" and isinstance(value, list):
            parts.append(f"devices={len(value)}")
        elif isinstance(value, dict):
            parts.append(f"{key}[{','.join(sorted(value))}]")
        else:
            parts.append(key)
    return " ".join(parts) or "empty"


def _merge_over(stored: dict[str, Any], memory: dict[str, Any]) -> dict[str, Any]:
    """``memory`` written over ``stored``, one level deep; the stored openudid wins."""
    merged = dict(stored)
    for key, value in memory.items():
        if key == "openudid" and stored.get("openudid"):
            continue
        base = merged.get(key)
        if isinstance(base, dict) and isinstance(value, dict):
            merged[key] = {**base, **value}
        else:
            merged[key] = value
    return merged
