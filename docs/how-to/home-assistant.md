# Building a Home Assistant integration

`eufy_home_security` is shaped for Home Assistant: it imports nothing from HA, takes
an injected `aiohttp` session and a pluggable `Store`, raises typed errors, and pushes
state changes instead of only being polled. This is how a config-entry integration
maps onto it.

## Logic belongs in the library

This applies to everyone building the integration, human or AI agent. The integration
is a thin adapter: it maps the library's objects, events and typed errors onto Home
Assistant's config entries, coordinators, entities, flows and repairs. Everything
about eufy lives in the library, where it is tested once and verified against the
hardware. That covers the cloud, the stations, the cache, rate limits, identifiers and
which account serves which station.

- **Look for the library function first.** Before writing logic in the integration,
  check the public API (`eufy_home_security.__all__`) and these docs.
- **Missing or awkward? Change the library** instead of working around it: add the
  API to the library, with a test. How that change travels is up to the setup:
  - developing both locally (the library installed from a local checkout): make the
    change in that checkout and commit it there; no issue or pull request is needed;
  - using the published library: propose the change as an issue or pull request
    describing the need, the proposed API and a test.

  If the integration cannot wait for a release, keep the workaround small, point it
  at the library change, and delete it once the integration uses the new version.
- **Never re-implement protocol, caching, throttling or identity rules in the
  integration.** Never read or write the cache document, and never parse
  `CloudDevice.raw`: if the integration needs a field, the library should expose it.
- What stays in the integration is Home Assistant glue: config, reauth and reconfigure
  flows, entity classes, coordinators, repair issues, diagnostics, translations.

## One config entry = one account

```python
import hashlib

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store
from homeassistant.util.hass_dict import HassKey
from eufy_home_security import EufySecurity, StationClaims

CLAIMS: HassKey[StationClaims] = HassKey(f"{DOMAIN}_claims")


def cache_store(hass, email: str) -> Store:
    """One store per eufy account — the same one for the config flow and the entry."""
    account = hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16]
    return Store(hass, 1, f"{DOMAIN}.{account}", private=True, atomic_writes=True)


def station_claims(hass) -> StationClaims:
    """One claim registry for every account in this Home Assistant instance."""
    if (claims := hass.data.get(CLAIMS)) is None:

        def rebuild(account: str) -> None:  # account == the entry's unique_id
            entry = hass.config_entries.async_entry_for_domain_unique_id(DOMAIN, account)
            if entry is not None:
                hass.config_entries.async_schedule_reload(entry.entry_id)

        claims = hass.data[CLAIMS] = StationClaims(rebuild)
    return claims


async def async_setup_entry(hass, entry):
    eufy = EufySecurity(
        async_get_clientsession(hass),  # HttpSession accepts a live session directly
        entry.data[CONF_EMAIL],
        None,  # the password is cached by the library
        store=cache_store(hass, entry.data[CONF_EMAIL]),
        country=hass.config.country or "",  # the login country, as the eufy app's
        timezone=hass.config.time_zone,
        claims=station_claims(hass),
    )
    try:
        await eufy.async_login()  # reuses the cached session; no round trip when warm
    except (SessionReplacedError, RateLimitedError) as err:
        # Cloud degraded, not broken: raise the repair issue (see the error table) and
        # carry on. A warm cache serves the device list, owner ids and cipher keys below.
        ...
    stations = await eufy.async_discover()  # cached device list; raises only on a cold cache
    entry.runtime_data = eufy
    entry.async_on_unload(eufy.async_close)

    async def _on_stop(_event) -> None:
        await eufy.async_close()

    # HA does not unload entries on shutdown: close explicitly so the cache is saved.
    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _on_stop))
    ...
```

`async_close` is bounded: the push listener drops its MCS socket instead of waiting for
the TLS close the server never answers, and waits at most `push.const.STOP_TIMEOUT`
(2 s) for its tasks; the P2P sessions close without a round trip. A reload or options
change from the UI therefore does not outlive the HTTP request that started it. A station
or live view reached over WebRTC through a relay can take longer: its close waits up to
64 s for a TURN server that does not answer, twice on a station that holds both a data
call and a live call. The stations close one after another.

`async_close` always runs to its end, a cancel of its caller included: an
`asyncio.timeout` around it raises `TimeoutError` once every station, the push listener,
the subscriptions and the cache are closed or saved, not at the limit. So do
`Station.async_close` and `StationSession.async_close`. A part that fails to stop stops
nothing else: the client logs it, a station closed on its own raises it at the end. All
three can be awaited in a callable the library awaits, such as `password`, also through
`hass.async_create_task`, but not in an `asyncio.TaskGroup` there: such a close never ends.

The config flow is the only place that passes a password. A successful login caches
it together with the session, so the entry itself stores just the e-mail:

```python
async def async_step_user(self, user_input):
    email = user_input[CONF_EMAIL].strip().lower()  # == EufySecurity(...).cache.account
    await self.async_set_unique_id(email)
    self._abort_if_unique_id_configured()
    eufy = EufySecurity(
        async_get_clientsession(self.hass),
        email,
        user_input[CONF_PASSWORD],
        store=cache_store(self.hass, email),
        country=self.hass.config.country or "",
        timezone=self.hass.config.time_zone,
    )
    try:
        # force: a typed password is sent even when eufy refused it before
        await eufy.async_login(force=True)  # caches the session and the password
    finally:
        await eufy.async_close()
    return self.async_create_entry(title=email, data={CONF_EMAIL: email})
```

`EufySecurity(...)` raises `ValueError` for an empty e-mail or one without `@`, before
anything touches the cache or the cloud: catch it and show an "invalid e-mail" form
error, so a typo never spends a sign-in. It raises `ValueError` too for a `country` that
is not a two-letter ISO 3166 code; HA's `hass.config.country` always is one (or None).

`country` and `timezone` make the logins look like the eufy app's: the login sends the
country as `ab`, only the home cluster of that country (eufy's own lookup) logs in, and
every request carries the country and the zone as headers. Without `country` the
library keeps the login country in use; an account without a device list yet uses the
country eufy places the HA host's IP address in, and when neither is known it logs in with
`ab` = the region. A country that changes (HA's own included) is tried
beside the one in use, see [§ Changed countries](#changed-countries). A session cached
without an `ab` logs in again once per region, inside the login budget; when that login is
refused, or meets a code or captcha question, the old session stays in use and the library
does not ask again for the same country. See
[cloud.md § Login country](../protocol/cloud.md#login-country). Every login, a code
answer included, first sends eufy's account check, which can ask for the password's
SHA-256 instead of the password; its refusals raise the same errors as a login's
([cloud.md § Login](../protocol/cloud.md#login)).

**The country is the user's choice.** eufy lists a device only to a login with the
country it is held under: an account whose own devices sit under one country (`AA`) and
that accepted a home shared from an account in another (`BB`) sees the shared devices
only with `BB`, as the
eufy app does. HA's country and the host's IP are guesses. Offer a country list in the
config flow and the options (default: HA's country), pass it as
`country=[first, *extra]`, and rescan after it changes
(`async_discover(rescan_regions=True)`): each new country costs one login on its home
region, a changed order or a country chosen again none while eufy still accepts its stored
session, and its devices come back with
`CloudDevice.region` `<region>:<country>`. An options dialog can try the choice first, see
[§ Trying countries in the options dialog](#trying-countries-in-the-options-dialog).
When the list comes back empty, tell the user to check the country the eufy app logs
in with.

The cache is what keeps the integration clear of the cloud's limits. Read the next
section before writing the config flow.

## The cache

### What it holds

One JSON document per account. The library owns its layout; the integration only
provides where it lives.

| section | contents | refreshed |
|---|---|---|
| `openudid` | this install's eufy device identity, minted once | never; kept, with `cloud.install_ids`, when the account changes |
| `password` | the account password of the last successful login | on every successful login; dropped as soon as the cloud rejects it |
| `refused_passwords` | a random salt and a slow hash (PBKDF2) of each password eufy refused, so that the library does not send it again by itself; never the password | when eufy refuses the password at a login to a country in use; counts for the same list of login countries and the same `region`; removed by the next successful login |
| `cloud.sessions.<region>` | per cloud region, and per extra country as `<region>:<country>`: key ident, shared key, auth token, the login answer's `user_id`, expiry, until when a refusal costs no other login (`untried_until`) and how long that wait is (`login_wait`), whether the login needed an e-mailed code (`code_login`), all three gone once the session is accepted (by any call, after a code by a whole device list), the `ab` the login sent and the one it asked for (`ab_wanted`; with `ab_open` when eufy did not refuse that one with a plain body code, so that a later login sends it), the install id it was made with once its scope was renamed (`install_id`), the login answer's `mega_domain` (before it, the domain an account check's 26502 named on the same cluster) and `country_code` | on a login to that region: a miss, an expiry, or a session-expired answer. A re-key answer (HTTP 463) replaces only the key ident and shared key, by a key exchange, no login. A kick-out (26084) drops that region's session |
| `cloud.country` | the login country (`code`, `source` `option` or `ip`, `home_region`) | on the first login of a process when the country or its home region changed |
| `cloud.extra_countries` | the home region of each extra country, and of each changed login country | when a login or a device list first needs a country not looked up |
| `cloud.install_ids` | the install id (`openudid`) of each extra country's login scope | minted on that scope's first key exchange, then kept wherever `openudid` is |
| `cloud.refused` | each extra country's scope whose login the cloud refused with a plain body code (the code, when, and the extra countries then); also each changed country not in use yet, with its `reason` and, when the library asks again by itself, from when on (`until`) | on that refusal; cleared by a rescan (a changed country's only when it can help), a later login there, or a change of the countries |
| `cloud.refused_passwords` | per scope of a country not in use, a random salt and a slow hash (PBKDF2) of each password eufy named wrong there; never the password | when eufy refuses the password at a login there, one of `async_try_countries` left out; cleared by the next successful login there |
| `cloud.challenges` | each login scope with an unanswered login challenge, and the `login_id` its answer carried, if any (no code, no captcha answer) | when a login raises a challenge; cleared by that scope's next successful login |
| `cloud.pending_logins` | per login scope, the pending login a verification-code answer is sent inside: key ident, shared key, pending auth token and user id, the password wrap's client public key and ECDH secret, the `ab`, expiry (15 min); or, for a captcha challenge (`kind: captcha`), the key ident and shared key its picture was fetched under, expiry (15 min) | when a login raises a verification-code challenge with a pending token, or a captcha challenge (also on `async_new_captcha`). A code's pending login: kept through a wrong code, cleared by that scope's next successful login or a refused answer, replaced by a captcha challenge. A captcha's entry: kept through a refused password, kept with a new expiry on a wrong answer, cleared by that scope's next successful login, replaced or dropped by a code challenge, dropped by a re-key answer to its answer (the answer then goes once more under a new key exchange, and a new picture its 100033 brings is kept under that one). `async_forget_account` removes both |
| `cloud.listed.<region>` | how many devices the region's last device list held, and when | on every device-list fetch that asked the region |
| `replaced` | when another client's login ended the session | set by a kick-out; blocks every non-forced login until `async_login(force=True)` or `async_reauthenticate(…, take_over=True)` |
| `stations.<serial>` | the owner's account id, the ECC private key of each cipher fetched for it (`ciphers`) and its RSA private key when served (`rsa_ciphers`), `cipher_id` (the cipher the station names in its handshake: 40 on a HomeBase 3, 98 on a T8170), the key-refresh latch, the key override a user agreed to (`key_override`: the two cipher ids, the key and the owner's account id; see [§ A key filed under another cipher](#a-key-filed-under-another-cipher)), a standalone camera's device session key (`dsk`, with its expiry), how its last link came up (`link_path`: `lan` / `rendezvous`, with `lan_reply_blocked: true` when that link needed a punch because its LAN reply was blocked), whether a session of it ever had a key of its own (`had_own_key: true`, never the key) and each camera's preset slots (`presets`) | keys on a P2P handshake failure: one fetch, then latched until a handshake succeeds, the latch is reset, or 24 h pass. `dsk` when a wake needs it and less than 5 min of it remain; `link_path` (and `lan_reply_blocked`) when a link comes up on another path or flag than the stored one, dropped when a whole device list (fetched, or the cached one) no longer names the station, kept on a list the cloud did not answer whole (`device_list_source` `fallback` / `unsent`); a cache without it loads as before; `had_own_key` once, at the first such session, then kept, also when the station gets another owner; `presets` on each preset read that differs |
| `devices` | the `get_devs_list` entries, each reduced to the fields `CloudDevice` reads (serials, type, name, channel, DID, IP, firmware versions, `app_conn`, the product code `device_new_pn`, the member's `admin_user_id` and `member_type`, and `cloud_region`, the region that listed it); the cloud's `params` snapshot for a station and a device on the eufy app's on-demand list (`devices.connects_on_demand`), and a station's `time_zone`; for a lock no station of the client serves, and a lock that is its own station reached on demand, its last lock state as its lock-state parameter (`kept_params`: `param_type`, `param_value`, `update_time`; for the latter not the list's own copy, unless the entry carries another dated value), dropped once the lock is paired to a station of the client or another account serves it, or the inclusion leaves it (or the station it is paired to) out. The member's e-mail and phone, MAC addresses and the rest never reach the store | on every device-list fetch (`async_discover(refresh=True)`, the cloud-state refresh, the session probe, a firmware or owner-id refresh), which keeps a lock's kept state while the lock is listed (the newer of it and the fetched copy); the kept state also when it changes; an entry stored with more fields is reduced on load |
| `push` | FCM credentials, the registered token, recent push ids and guard-mode times | on push start; delivery state written at most 30 s after it changes, and on close |
| `refresh_attempts` | when the owner id (account-wide) and each station's cipher key were last force-fetched | with those fetches |
| `throttle` | hold-off end times (requests, logins) and recent login attempts | when the cloud throttles, and on every login |

Everything except the install identity (`openudid` and `cloud.install_ids`) belongs to
one account. A `EufySecurity` built for a different e-mail on the same store discards it
and starts over (it keeps the install identity).

The layout version is exported as `CACHE_LAYOUT_VERSION`. A deploy script can compare it
before and after an upgrade and warn while the account is throttled or kicked out.

A library update that changes the document's layout (its `version`) keeps the install
identity, the passwords, the throttle state and the `replaced` latch, and drops the rest. The next cloud call logs in
again with the cached password and fetches the device list and keys again. That is one
login cycle, within the hold-off and the login budget, and nobody is asked for anything.
Version 1 (one session, before regions) is migrated instead: its session and devices
become the region it was logged in to, so the migration itself costs no login. That
session carries no `ab`, so with a login country known it logs in again once, inside the
login budget (see the login country above). A version-1 cache
with an empty device list drops that list, so the next start asks every region once.

Most of it is secret. The password and the auth token open the account, and a
station's ECC key is enough to control that station from the LAN. So:

- create the HA `Store` with `private=True` and `atomic_writes=True` (HA's default is a
  plain overwrite: a crash mid-write would lose the session and `openudid`);
- never put the document in diagnostics or logs unredacted: drop `password`,
  `refused_passwords`, `cloud`, `push`, `openudid` and every `ciphers`, `rsa_ciphers` and
  `key_override` entry;
- do not expose it as an entity attribute.

### Where it lives

HA's `homeassistant.helpers.storage.Store` already has the `async_load()` /
`async_save(data)` shape of the library's `Store` protocol, so pass it straight in. The
library saves as soon as something changes (a login is on disk before `async_login()`
returns); HA's own envelope around the document does not interfere.

**Key the store by the account, not by `entry_id`.** The config flow has no `entry_id`
yet, and it has to log in to validate the credentials. With an account key, the flow's
login lands in the same store the entry then opens, so setup reuses that session. With
an `entry_id` key, the session is thrown away and setup logs in a second time. Use the
normalised e-mail as the entry's `unique_id` as well, so one account cannot be added twice.

### One live instance per store

A `EufySecurity` loads the document once and later writes the whole document back. Two
live instances on the same store therefore overwrite each other's changes: a lost
session means another login, and a lost hold-off means calling a throttled cloud again.

Once `async_close()` returned, that instance writes nothing more, so a reload may build a
new one on the store, and a removal may empty it, whatever call of the old one still runs.
Such a call raises `StorageError` where it would save:

- A login that was already sent is not kept, also when eufy accepts it. It is counted in
  the login budget. It can end the stored session: on its next cloud call the new instance
  then logs in once more by itself, or raises `SessionReplacedError` when eufy calls the
  session taken over.
- A login not yet counted in the login budget is not sent. It is counted before eufy's
  account check, so one closed during that check is still sent.
- A refused password or a hold-off that eufy answers after the close is not kept either: the
  next instance may send that password once more.

A public call begun after the close (`async_login`, `async_discover`, ...) uses the closed
instance on, and it saves again. Begin none once the store has another user.

- **Config flow, adding the account:** nothing else is running. Build an instance, log
  in, `await eufy.async_close()` (which saves), then create the entry.
- **Login challenge:** carry `captcha_id` between flow steps, and close the instance
  before the step shows the form. The next step builds a new instance on the same store;
  it reloads the document, and the answer goes to the login scope that asked: a code
  inside that scope's pending login, a captcha answer (`async_login(captcha_id=…,
  captcha_answer=…)`) as a login of its own under the key identity its picture was
  fetched under (the store keeps the scope and that context for 15 min; after that the
  answer is a new login). A wrong captcha answer raises `LoginChallengeError` again with
  a new picture; show the form again with it. For an unreadable picture, `await
  eufy.async_new_captcha()` returns a new `LoginCaptcha` (`captcha_id`, `captcha_image`,
  `region`, named as on the challenge) without a login and without counting in the
  budget. When the cloud no longer knows the picture's key identity (HTTP 463), the
  library sends the same answer once more under a new key exchange, as the app does, and
  its answer decides as above: a session, or `LoginChallengeError` with a new picture. A
  second refusal raises `KeyExchangeRefusedError`; show it as an error, not a new
  picture. Any other `CloudApiError` on an answer is an error too. While the scope waits
  for an e-mailed code, `async_new_captcha()` raises that `verify_code` challenge again
  and fetches nothing. Pass `login_id` only if you hold one; it is not part of the
  challenge. The library's debug log shows a captcha picture as its length only and,
  unless secret logging is on (`set_secret_logging(True)`), a captcha id or answer as
  `***`, so such a log of a failed sign-in can be shared. `LoginVerificationError` on
  the answer: the code was refused and the pending login dropped; show the first step
  again (a plain login e-mails a new code). The password stays cached. With extra
  countries each scope logs in on its own, so an account with two-step verification
  answers one challenge per scope: after an answer, `async_login` may raise the next
  scope's challenge; show the form again. Two logins per scope count in that cluster's
  budget (3 per 6 h), so the last answer can meet `LoginLimitedError`; after its
  `retry_after`, `async_login()` asks that scope again with a new code.
- **Reauth / reconfigure:** these carry a new password. If the entry is still loaded,
  unload it first. Build an instance on the store and call
  `await eufy.async_reauthenticate(password)`, then close, then
  `async_update_reload_and_abort`: the reload reads the store, including the newly
  cached password, again. Do not use `async_login()` here: on a warm cache it returns
  without logging in, so the new password is never checked or stored, and the old one
  fails later and counts toward the lockout. `async_reauthenticate` always makes one
  real login, replaces the cached password only on success (a rejection leaves the old
  one as it was), and releases every station's key-refresh latch. It raises
  `SessionReplacedError` while the kick-out latch is set, unless the user chose to take
  the session back (`take_over=True`).
- **Options flow, services, diagnostics:** use `entry.runtime_data`, never a new instance.

### Keep it

The cache is only worth anything if it survives. Do not add a "clear cache" button, and
do not delete or recreate the store on reload, on reauth, or on a password change. The
login replaces the session in place.

Deleting it costs:

- a new `openudid`: the backend sees a new phone, and the old install's push
  registration is orphaned;
- the cached password: the next login needs a reauth;
- a login, a device-list fetch and a cipher fetch per station, all at once;
- the **hold-off and the login budget**: a user who deletes and re-adds the integration
  while the account is throttled goes straight back to the cloud.

When the user removes the entry, call `async_forget_account` in `async_remove_entry`,
and never delete the store:

```python
from eufy_home_security import async_forget_account


async def async_remove_entry(hass, entry):
    await async_forget_account(cache_store(hass, entry.data[CONF_EMAIL]))
```

It removes the passwords, the session, the station keys and owner ids, the device list,
the push registration and the refresh stamps, and the kick-out latch (re-adding the
account is the user's decision). It keeps `throttle`, so removing and re-adding the
integration cannot walk a throttled account back into the cloud, and the install identity,
`openudid` and `cloud.install_ids` (`keep_install_identity=False` drops them too). Throttle stamps expire by themselves. It
never contacts the cloud. No live instance may be open on the store, which holds in
`async_remove_entry`: a closed one writes nothing back, even when a sign-in it began is
answered later ([§ One live instance per store](#one-live-instance-per-store)).

### Refreshing on purpose

Nothing in the cache expires on a timer. `async_login()` and `async_discover()` use the
cache when it is warm, and the library re-fetches the session, the owner id and the
cipher key by itself when the cloud or the station says they are stale. What stays with
the integration is the device list:

- Refresh it deliberately: a daily `async_discover(refresh=True)`, or a "refresh
  devices" service. Never on every start.
- A refresh that cannot reach the cloud, or runs into a hold-off, returns the cached list,
  without the devices of a login scope no longer in use (a removed extra country). They stay
  while a scope in use that has fewer devices cached than it listed has not answered a list (as
  long as eufy refuses its login, too): a device two countries list is cached under one of
  them, which can be the removed one.
- `eufy.device_list_source` says how the last list was obtained: `"fetched"` (every scope
  asked answered now; `eufy.device_list_scopes`, below, names the others), `"cache"` (the
  cached list, covering every scope in use), `"fallback"` (the cached list after a refresh
  the cloud did not answer) or `"unsent"` (nothing asked: every scope is suspended, or is a
  removed country's without a session). Every one
  of them holds only devices of the scopes in use, so a removed country's devices are gone
  from each (but for the exception above); a cleanup that must also see devices eufy
  stopped listing waits for `"fetched"`.
  `eufy.listed_devices` maps every serial of that list to its `CloudDevice`: built
  stations, stations served elsewhere, remote stations, paired and skipped devices.
  `eufy.unserved_devices` names the ones no built station serves, with what serves each
  ([Locks](#locks)).
- A refresh adds new stations and updates the stations already built: each station's own
  record (`station.device`, firmware included) and its paired devices. When a station's
  devices change it emits `DevicesChanged(station_sn, added, removed, moved, firmware)`
  (serials): reload the entry on it, and never diff device lists in the integration. A
  refresh that changed nothing emits nothing, and the list a station is built from emits
  nothing either. `firmware` names the devices kept in the list, and the station itself,
  whose record lists another main or second firmware (`main_sw_version`,
  `sec_sw_version`). The hourly cloud-state refresh (`async_refresh_cloud_state()`,
  below), which runs while the client runs a station or keeps a lock no station serves,
  applies its list to the built stations the same way, so a paired device added, removed,
  moved or updated to new firmware arrives within the interval without a discovery; a
  station that appears in or leaves the list waits for the next `async_discover()`. The
  firmware-dependent calls answer from these records, so re-read them on a
  `DevicesChanged` with `firmware` (a reload does): `live_support`,
  `preset_image_support`, `image_sources`, `ptz_support`, `ptz_action_support`,
  `quick_response_support`, `quick_response_list_support`, `talkback`,
  `talkback_support`, `config_support`,
  `setting_in_use`, `app_uses_webrtc`, `live_route`, `lock_control`, and a paired device's
  `settings_for` / `has_setting` (its per-mode settings follow the station's firmware; its
  lamps, `lights_for`, do not). A listed device no built station serves (a lock without a
  station, `served_by` `mqtt`; a device of a remote station) whose record lists another
  firmware emits `DevicesChanged` with its own serial as `station_sn` and in `firmware`,
  after the stations' own events, from a discovery and, while that refresh runs, from the
  cloud-state refresh (not for a device another account serves or one of a station the
  inclusion leaves out; an account with only remote stations gets it from a discovery):
  reload on it the same way; its `lock_control` answers from that record. A discovery
  after the first that built a station, or whose list no longer names a built one, emits
  `StationsChanged(added, removed, source)` (station serials, each removal once): reload
  on it too. A removed station stays in `eufy.stations` until the client is rebuilt.
- Every list the cloud answered emits `DeviceListFetched(left_out)`, changed or not: from a
  discovery, the cloud-state refresh and the session probe, never for a cached list. It comes
  when `eufy.listed_devices` holds the new list and before the `DevicesChanged` and
  `StationsChanged` of the same list. Use it to read what only a fetched record carries
  (`CloudDevice.mac_address`; the cached list has none) instead of looking on a timer.
  `left_out` names the login scopes the list has no new answer of; their devices are the
  ones listed last. Two overlapping calls can tell the same list twice.
- `async_refresh_cloud_state(login=False)` costs no login on any path, for a refresh nobody
  asked for (a page that opens): no country lookup, no login for a scope without a usable
  session, no renewal of a session eufy no longer accepts. Such a scope is left out and keeps
  the devices it listed last, so none of them looks deleted. `eufy.device_list_scopes` (a
  `DeviceListScopes`) says what the last fetched list covers, each login scope in one field, as
  `async_read_pending_invites()` does: `answered`, `failed` (its session is no longer
  accepted), `not_asked` (no usable session, or a changed country not tried yet), `refused` and
  `suspended`; `complete` is false
  when a scope failed or was not asked. When that leaves no scope the call raises
  `NoCachedSessionError` (a `CloudProblem` too, as every cloud failure): no reauth, the next
  call that may log in restores the session. Like every refresh it falls back to the cached
  list when the cloud cannot be reached.
- `async_discover()` and `async_refresh_cloud_state()` may overlap (a "refresh" button during
  the hourly refresh); the integration needs no lock. The answer asked for last stands, for
  each login scope, however late an earlier request is answered, and a call that finds a newer
  list taken before it applied its own applies the newer one.
- Serials come from the cloud device list only (`SubDeviceState.serial_source` is
  `"cloud"`). A device paired after the last device-list refresh, or a channel whose
  identity is ambiguous, has `serial=None`: build no entities for it until a refresh
  brings its cloud entry and emits `DevicesChanged`.

### Cloud regions

The eufy cloud runs two clusters, `eu` and `us` (the app's production environments). A
login on either succeeds for any account and answers the same user id, but a login lists
only the devices its cluster holds for the login's country: the other cluster, or
another country, answers an empty list, not an error. So the library logs in once per
country, on that country's home cluster (eufy's `estimate_domain`), and remembers, per
device, the *login scope* that listed it: the region (`eu`) for the login country,
`<region>:<country>` (`eu:FR`) for each extra country of `country=[…]`:

- A cold cache costs one login per country. The login budget (3 per 6 h) and a
  login-count throttle (100028) are kept per cluster, so two countries homed on `eu`
  share its budget; a credential lock (too many wrong passwords) holds off every
  cluster. `async_login()` on a cold cache logs in to every scope the next device list
  asks, so a login challenge surfaces there; its `LoginChallengeError.region` names the
  scope, and the answer (`async_login(verify_code=…)`) goes back to it, on
  this instance or a new one on the same store.
- When eufy refuses the session of one scope, `SessionRejectedError.scope` names it. Sign in to
  that one alone with `async_login(force=True, scope=err.scope)`, or
  `async_reauthenticate(password, scope=err.scope)`; without `scope` both go to the login
  country, which leaves the refused scope as it is. Keep the name for the whole dialog and pass
  it with the code or captcha answer and to `async_new_captcha`, also from a new instance:
  `async_login(verify_code=…, scope=…)` signs in to no other scope. The sessions of the other
  scopes stay in use, and the login counts in the cluster's budget (two with a code). Fetch the
  device list afterwards (`async_probe_cloud_session()` or `async_discover(refresh=True)`): it
  shows whether eufy accepts the new session. `NoCachedSessionError` means that the account has
  no such scope any more (the country was removed): nothing was signed in to, so drop the
  repair. A plain `CloudApiError`: eufy refused that country's login; an extra country
  without an accepted session is then skipped until a rescan (`login_refused`; a changed
  country's refusal is in `countries_waiting`).
- While no country is known (no `country`, and eufy names no IP country), both regions
  log in with the region as `ab`.
- A scope's device list is its account-wide list merged with each of its houses' own
  lists, as the eufy app shows them (a shared home's devices can be in its house's list
  only; see `docs/protocol/cloud.md` § Device list).
- A scope that lists no devices in any of them is **suspended**: no later device list,
  login or push registration asks it. It is asked again only when the user says so:
  `async_discover(rescan_regions=True)` (one fetch that asks every scope), or the
  client option `EufySecurity(scan_regions=True)` (every device-list refresh asks every
  scope; one whose session lapsed costs a login). With every scope suspended a refresh
  sends nothing and returns the cached, empty list. There is no automatic retry.
- The cached device list is used only while it matches the scopes: a scope never listed
  (an extra country added, the login country moved to another home region, an override
  dropped) or a cached device of a scope no longer in use (a country removed) makes the
  next `async_discover()` fetch the list once.
- Every cloud call about a device goes to its scope's session: cipher key, DSK, firmware
  check. The push token is registered in every scope that has devices.
- `EufySecurity(region="eu" | "us")` pins the login country's scope to that region and
  leaves out extra countries homed on the other one.

#### Changed countries

Build the client with the new `country` list and start it as always: `async_login()`, then
`async_discover(rescan_regions=True)`. The library reuses every stored session and logs in only
to a country it holds none for. When eufy does not serve a new country, neither call raises for
it: the countries before the change stay in use with their sessions, device list and devices,
and `(await eufy.async_cloud_status()).countries_waiting` names each new country eufy has not
served, by its code, as a `CountryStatus`:

| field | meaning |
|---|---|
| `scope` | what `async_login(force=True, scope=…)` and `async_reauthenticate(password, scope=…)` log in to it with; None while eufy has named no cluster for it |
| `refusal` | a `CountryRefusal`: `login` (eufy refuses the login), `password` (eufy refuses the account's e-mail or password for this country; the stored password is kept and can be right), `session` (the login passed, its session is refused), `verify_code` or `captcha` (a question nobody answered; nothing was e-mailed), `no_cluster` (eufy does not know the country); None: not tried yet (no network, a hold-off, a spent login budget) |
| `next_login_in` | seconds until the library may try again by itself, None when it does not |

Read it after each setup and each `DeviceListFetched`, and show one notice per account while it
is not empty: name the country, say that the countries before it stay in use, and give the
reason. For `verify_code` and `captcha` offer a sign-in with that `scope` and ask for the code
there. For `password` say that eufy refused the password for this country, not that the
password is wrong, and offer `async_reauthenticate(password, scope=…)`: a right one puts the
country in use, a refused one leaves everything as it is. The library sends no password there
again by itself that this country named wrong, whatever changes in the list of countries; after
a login elsewhere with another password it tries that one there once. For the others offer the
country choice, and say when the library tries again. Sign in on the entry's own client, or
unload the entry first: a loaded client writes its own copy of the store when it closes, and
the session of a second client beside it is lost, the code used. Reload the entry after a
sign-in: a changed login country gives every station another `CloudDevice.region`. Remove the
notice when the mapping is empty. Going back to the countries before costs no login while eufy
still accepts their sessions.

An extra country already in use can be in the mapping too, when the change needs its session
renewed (it becomes the login country, say): its devices stay listed as they were listed last.

The device list holds the devices of the countries in use, all of them, so a cleanup by it
deletes nothing of theirs; `eufy.device_list_scopes.left_out` names the waiting ones. Once the
new countries are in use, the devices of a country no longer named leave the list. The one case
that raises: with no usable session of the login country in use, a changed one that asks for a
code raises its `LoginChallengeError`, as a first login does, when the one in use stays in the
list. A session of a country in use that eufy refuses raises as without a change.

A removed country is never signed in to by the library itself (a try or a sign-in someone asks for
can): while a new one waits, its session serves until it ends. Then its devices stay listed as they
were listed last and work locally, but get nothing new from the cloud (device state, snapshots,
keys), until the new country is in use or the old one is chosen again.
`regions[<its scope>].in_use` False tells it (`session_state` can still be `usable`): say so in
the notice then, instead of that everything works as before.

With the login country removed, the account always starts from the cached list, whatever eufy
answers the new one. The one error left is `AuthenticationError` when no password is stored and
the removed country's session ended: start the reauth, as for any account. Without a `scope` it
tries the new country first. When eufy refuses that one, the same password entered once more goes
to the country in use, is stored, and the entry starts. That country can ask for its code then.
When it refuses the login too, the next password goes to the new country again.

#### Trying countries in the options dialog

`await eufy.async_try_countries(countries)` on the loaded entry's client says what a country
choice would do before it is saved. It signs in to what the choice needs beside the countries
in use and lists the devices; the countries, sessions, device list and events of the entry stay
as they are, whatever comes out. The recipe:

1. **Try.** On submit call it with the chosen list. Show a progress step: it sends several
   requests.
2. **Ask.** `LoginChallengeError`: show the code or captcha field (`err.kind`,
   `err.captcha_image`), then call again with the *same* countries and
   `verify_code=…` or `captcha_id=…, captcha_answer=…`. `async_new_captcha()` fetches another
   picture. A second country can ask in turn. Closed and opened again within 15 minutes, the
   dialog gets the same question without another e-mail (`err.code_requested` is False: say that
   the code is the one already sent). `LoginVerificationError`: eufy refused the answer. A call
   without one asks anew, but only with two logins free: after one question and one refused
   answer it raises `LoginLimitedError`.
3. **Show what goes.** The `CountryTrial` holds `countries` (the codes to save), `added` and
   `removed` (`CloudDevice`s). When `removed` is not empty, name those devices and ask before
   saving: the cleanup deletes them.
4. **Save** `countries` as the option and **reload**. The new sessions are stored, so the reload
   signs in to none of these countries again. Discover with `rescan_regions=True` once, as after
   every change.

Not saving needs no cleanup: the stored sessions are not used and expire.

A choice that only removes or reorders countries can be tried with `login=False`: nothing signs
in, no answer is sent and no question is raised. When a country would need a login (no usable
session is stored, or eufy ended it), `NoCachedSessionError` is raised and the session is left as
it is (a removed country's is dropped, as by any call): save without naming the devices, the
reload then signs in once.

| raised | meaning | the dialog says |
|---|---|---|
| `CountryRefusedError` | eufy does not serve `err.country`; `err.reason` is a `CountryRefusal`: `login`, `password` (the account's e-mail or password refused there; the stored password is kept), `session` (refused, or taken over by another client) or `no_cluster`. The first refused country is named; no session of it is stored, the countries that passed before it keep their session | the country and the reason; choose another one. For `password` do not blame the country alone: with a changed eufy password sign in again first (`async_reauthenticate(password)`), then try again |
| `LoginLimitedError` | fewer logins are left than the choice can need (one per country without a session, and one for the answer to a code), or a hold-off runs. Raised before the first login, and again before that of a further country that no longer fits | try again in `err.retry_after`; countries that passed need no login then |
| `SessionReplacedError` | another client took the account's session over, before or during the try | the entry's own repair |
| `NoCachedSessionError` | no device list yet, or the entry was unloaded meanwhile; with `login=False` also a country that needs a login | try again once the entry is loaded; with `login=False` save without the list of devices |
| `AuthenticationError` itself | no password is stored, or eufy refused the given one before for the same login countries | the reauth flow |
| another `CloudError` | no answer, or a list that broke off: nothing is known, so nothing is returned | try again |
| `ValueError` | not a two-letter country code | - |

For the integration:

| what | where | use |
|---|---|---|
| a device's region | `CloudDevice.region` (`station.device.region`, each sub-device's `CloudDevice`) | a diagnostic attribute; never part of an entity id |
| per-region state | `(await eufy.async_cloud_status()).regions[<region>]`: `devices` (None = never listed), `suspended`, `in_use`, `login_refused` (an extra country the cloud refused to log in: skipped until a rescan), `logins_in_window` (its cluster's logins in the budget window; the account-wide `CloudStatus.logins_in_window` is the fullest cluster's), `next_login_allowed_in` (0.0 when this scope may log in now), `session_state` (`SessionState`: `usable`, for a session the client is using also past its expiry, until eufy refuses it; `none` never stored; `expired` past its expiry; `ended` the cloud answered it expired early, e.g. after another login under the same install id; `replaced` another client took it over), `listed_age`, `session_expires_in`, `country_code` | diagnostics; a repair issue when every region is suspended ("the account lists no devices in any eufy region") with a *rescan* fix |
| countries not in use | `(await eufy.async_cloud_status()).countries_waiting` | a notice per account, see [§ Changed countries](#changed-countries) |
| rescan | `async_discover(rescan_regions=True)` | only on the user's request: the "refresh device list" button and the repair's fix. Timers and automatic refreshes pass `refresh=True` alone, so a suspended region is never retried by itself |
| scan on every refresh | `EufySecurity(scan_regions=...)` | an options-flow switch, off by default |

The login answer's `country_code` echoes the request's `country` header (the login
country, else `US`), not the account's home.

### Account report (diagnostics)

`await eufy.async_account_report()` returns an `AccountReport` (`.as_dict()` is
JSON-safe and secret-free: put it in the config entry's diagnostics download as it is).
It answers "which devices does eufy list for this account, and could the library reach
them", including devices the library does not serve:

- `listings`: per region, how many entries each list answered (or its error): the
  account-wide house device list (`house`), the house list (`houses`), the pending
  invitations (`invites`), and the security realm's station and device lists
  (`security_stations`, `security_devices`). `houses`: per house, its own device count
  and this account's role.
- `invites`: each pending invitation sent to the account: whether it shares a home or a
  device, the device's redacted serial and product code, when it was sent.
- `devices`: each device once, merged over every list that named it (`listed_by`), with
  model, catalogue support grade, product code, the cloud's own model field, station
  kind (`connect_type`), firmware and hardware versions, the parameter ids of the cloud
  snapshot, the camera-info parameter (a version-8 hint), the cipher its station named
  in its last CONN_INIT, the cipher its key override uses instead (`override_cipher_id`,
  None without one), and `served` (whether this client built a station for it; None before
  a discovery). A lock `eufy.device_online` answers for has its reading (`online`) and, in
  `status_params`, the value and update time of its online statuses (1140, 1131) and
  battery levels (6001, 1101); a battery camera or doorbell that is its own station has
  1140 and 1131 there. Every lock has the update time of its state (1912, 6000) there,
  with the value left out (`value` None). `lock_settings` names the settings a lock's
  snapshot has a readable value for, without the values. `station_dump_params` names, for a
  lock paired to a station this client built, which of 1131 (online) and its state (1912)
  that station's own dumps have carried since its session was built, without the values (a
  notify does not count, and a full dump without the lock starts it again); None for every
  other device and before the first dump.
  A device listed by the security realm but not by `house` is one the library does not
  serve.
- `login_country`, `country_source` (`option`, `ip`), `home_region`: the country the
  logins send as `ab` (None while unknown); `client_country`: the country eufy places
  the host's IP address in; `logins`: per region, the `ab` its session was made with and
  `last_login_code`, the `ab` of the account's last login there by any client (the eufy
  app's included).
- `offline_confirmed` and `offline_fetches`: how often in this run a second list confirmed a
  lock offline, and how many fetches beyond the regular ones the online readings took.
  `offline_ended_by_lock`: how often a lock that read offline was then heard itself (a
  message, a push it caused, a session). A real outage counts there at most once, when the
  lock is heard before a list shows it online. Many within a day mean that eufy lists a
  working lock as offline.
- `ciphers`: per station owner (`"own"`, `"owner 1"` …), the whole cipher table read in
  one `get_ciphers` request: per cipher id whether the ECC key and the RSA key are
  usable, the RSA key's letter case and size, which stations named it, and
  `opens_rejected_reply_of`: the served stations (redacted) whose last CONN_INIT reply
  their re-fetched key failed (`KeyRejectedError`), or a key override opened in the named
  key's place, and this record's ECC key opens (the reply is kept after a later successful
  handshake, until the session is rebuilt). That names the record a station wraps its
  session key to when it is not the one it names (ids only; no request beyond the sweep;
  the session uses that key only with a
  [key override](#a-key-filed-under-another-cipher)).
- Serials redacted; no user id, house id, DID, IP, name, key or parameter value (but the
  camera-info one and `status_params`). Error texts have serials, account ids and e-mail
  addresses
  redacted.

It never logs in: it asks only regions whose session is held or cached
(`regions_without_session` lists the rest), and the first throttle, kick-out or
credential refusal ends it (`stopped`); a region whose session the cloud no longer
accepts records `NoCachedSessionError` on its lists and the other regions are still
asked. It sends a few requests per region plus one per
owner, on the account's shared throttle, and caches nothing: call it from the
diagnostics download only, never on a timer. `ciphers=False` leaves the cipher sweep out.

#### Pending invitations

An account that a home or device was shared with sees those devices only after it
accepts the invitation. `await eufy.async_pending_invites()` returns the
invitations it has not accepted (`CloudInvite`: `kind` `"house"` or `"device"`,
`house_name` or `device_sn` / `product_code`, `inviter`, `region`, `needs_code`), login-free and
uncached, two requests per region with a session. A region whose request fails is
skipped; the call raises only when no region answered, and a session the cloud no
longer accepts raises `NoCachedSessionError` there (no login was tried: not a reauth).
Ask it when the device list comes
back empty (and on a user's rescan), and when it is not empty raise a repair: "accept
the invitation from *inviter* to *home*", either in the eufy app or from the repair's
own step. `house_name` and `inviter` are for that message only: keep them out of logs and
diagnostics (`as_redacted_dict()` has neither).

`await eufy.async_read_pending_invites()` reads the same and also says which login scopes
(regions, and the extra countries' `<region>:<country>`) the read covered, so a partial read
is not mistaken for a complete one. It returns a `PendingInvites`: `invites`, and each login
scope in one of `answered`, `failed` (asked; the request failed, logged at debug),
`not_asked` (no session held or cached), `refused` (the cloud refused its login, as
`eufy.cloud.refused_regions()` lists; no session to ask) and `suspended` (its last device
list was empty, as `eufy.cloud.suspended_regions()` lists, and it holds no session; with
`scan_regions` such a scope is `not_asked`). It raises nothing for a scope's failure, also
when no scope answered. `complete` is true when no scope failed or went unasked: a refused
or suspended scope does not count, as no login or device list asks it until a rescan
(`async_discover(rescan_regions=True)` logs it in, and the next read asks it).
`covers(regions)` is true for a complete read in which none of `regions` is refused or
suspended (a region in none of the lists is no longer a login scope); it takes an iterable
of regions and raises `TypeError` for a bare string. A repair that lists the invitations
replaces its list only from a read that `covers` the regions of the invitations it lists
(`invite.region`), and keeps it as it is otherwise; such a read with no invitations
withdraws it. `async_pending_invites()` returns the invitations alone.

`await eufy.async_accept_invite(invite, code=...)` accepts one, as the eufy app does,
on the invitation's region (login-free). An invitation that `needs_code` takes the code
its inviter shared: the library checks it on this host, as the app does, and never sends
it; a missing or wrong code raises `InviteCodeError` (`missing` tells which) before
anything is sent, so the repair step can ask again. An invitation of eufy's home
appliance categories raises `UnsupportedError` (the app accepts those on another path):
tell the user to accept that one in the eufy app.
The call's other errors are those of every login-free cloud call: `NoCachedSessionError`
(no usable session for that region), `SessionReplacedError` (another client's login ended
the session; latched and persisted as on every call, so the next setup sees
`login_need` `REPLACED`), `RateLimitedError` (a throttle or hold-off; `LoginLimitedError`
is one), `AuthenticationError` (a credential-rejection answer), `ProtocolError` (an
answer that does not decode), `CommunicationError`, and `CloudApiError` when the cloud
refuses the accept; see the error table.
The shared devices appear from the next `async_discover(refresh=True)`.

### Firmware updates

`await eufy.async_firmware_updates()` asks the cloud OTA whether any device has a newer
firmware and returns a `FirmwareUpdate` per device that does. See
[the `update` entity](#update-entities-firmware) for how to build entities from it.

### What a warm cache buys

A normal HA restart performs no login and no device fetch: `async_login()` and
`async_discover()` answer from the document, and the P2P sessions need only the cached
station identities and cipher keys. The same holds during a eufy cloud outage or a
throttle: every entity is built and local control works. Only the FCM push needs the cloud
to be answering when it starts; `async_start()` logs that failure instead of raising, so
call it again later to retry the push. One exception: a station reached on demand
(`station.connects_on_demand`) and a lock no station of the client serves (a Wi-Fi lock)
read their state from the cached list at once (a lock, on demand or without a station, its
last reading taken: the fetched copy, a push, its MQTT status report), and
`async_start(p2p=True)` starts one device-list fetch for both to replace it when no list
was fetched in this run, as the eufy app shows its kept record and refreshes its list when
it starts. That fetch runs beside the stations' start, not before it: a slow or unanswering
cloud delays no station and does not hold up `async_start()` (see [§ Locks](#locks)).

## Which stations to include

Let the config flow say what it found, and let the user decide. The library
classifies; the flow only presents the choice and stores the answer.

`await eufy.async_station_choices()` lists every station on the account (each HomeBase,
and each standalone device) as a `StationChoice`. It runs one LAN probe, then one
rendezvous probe for the mains stations the LAN probe did not find; it builds nothing
and opens no session:

| field | meaning |
|---|---|
| `reachable_via` | `ConnectPath.LAN` (`"lan"`) if the station answered LAN discovery, `ConnectPath.RENDEZVOUS` (`"rendezvous"`) if a punch through its rendezvous servers reached it (another subnet behind a stateful gateway, or another site; see the network section), None if neither did |
| `reach` | `Reach.LOCAL` when `reachable_via` is set, else `Reach.REMOTE`. A station reached through its servers gets the same full session as one on the LAN |
| `rendezvous` | the rendezvous probe's outcome: True (reached, or a built station whose last link came through the servers: its last link of this run, or before the first the path stored from an earlier run), False (no punch within the probe's time), None (not tried or not finished: it answered the LAN probe, it is reached on demand, it lists no servers, its DSK could not be fetched, it is built and its last link did not come through the servers, or its probe was still running when the probe budget ended) |
| `connects_on_demand` | a battery station reached on demand, by the rule a built station follows (the eufy app's list, or a camera, doorbell or lock whose bundled settings declare it a battery device, or a camera or doorbell without bundled settings that shows other signs of one); one that did not answer the LAN probe is **not** probed through its servers, since the punch would wake it |
| `sub_devices` | the cameras and sensors paired to it; they are included with it |
| `supported` | whether the device catalog knows the model |
| `enabled_by_default` | local **and** supported |
| `path` | its `LanPath`, for the network step below (`answered` is the LAN probe's answer alone) |

The rendezvous probe: for each station that did not answer the LAN probe, lists
rendezvous servers in its cloud entry and is not reached on demand, the library fetches
its DSK (cached, one `get_dsk_keys` per station; never a login), sends the servers its
request and punches the addresses they name. The station's first `PUNCH_PKT` is the
success; the library then sends it a `CLOSE`. No session is set up, no credentials are
read. Up to 4 stations are probed at a time, each for 5 s, all within 20 s
(`client.RENDEZVOUS_PROBE_CONCURRENCY`, `RENDEZVOUS_PROBE_TIMEOUT`,
`RENDEZVOUS_PROBE_BUDGET`); cancelling the call cancels its probes. A cloud failure
arrives as a `CloudProblem`, and the station keeps its LAN result (`rendezvous` None).
One with `NoCachedSessionError` is no reauth: the probe never logs in, and the next
ordinary call does. A built station is not probed, connected or not (its own session
reconnects it, through the servers too): `rendezvous` is True when its last link came
through the servers, from this run or, before its first link, stored from an earlier one.
The probe does not read this host's networks: a station on Home Assistant's own network
that does not answer the LAN probe (a host firewall drops its reply) but answers the
punch shows `reachable_via` `"rendezvous"` here, which is what its connects need, while
its session, once built, reports `connect_path` `"lan"` (the punch came from an address
in the host's networks) and its `lan_path` warns `lan_reply_blocked`.

A battery station that did not answer the LAN probe stays `Reach.REMOTE` with
`rendezvous` None: whether its servers would reach it cannot be known without waking
it. Included as `Reach.LOCAL`, it is woken through its servers for each command (see
*A battery station* under *Coordinator per station*), so offer that choice for it,
unselected, with the battery cost named.

What each reach gives:

| | local | remote |
|---|---|---|
| served by | a P2P session over the LAN | the account's cloud push |
| state, guard mode | read at start and kept current | only from a push after it changes |
| arm / disarm, settings | yes | **no** |
| live view, snapshots, recordings | yes | **no** |
| detections and other events | yes (station and push; detections from the station only for a device whose `station.local_detections_for(device_sn)` is verified) | yes (push) |

The library has no cloud command path, so a remote station is monitor-only. Say so in
the flow before the user enables one.

With `rtc=True`, `local` also stands for a station the eufy app reaches only over WebRTC
(`devices.webrtc.app_webrtc_only(route_device(choice.device))`). It is served over the WebRTC
link instead, with live view, live image and live snapshot over a live call and without
recordings; that link needs eufy's signaling server and [may run over eufy's
relay](../protocol/rtc-signaling.md#direct-or-relayed). Label it "over WebRTC through eufy's
servers", not "local control", and add "(experimental)" for any but a T9000. One that did
not answer the LAN probe reads
`remote`, although it may still be served as `local`: offer that choice for it, unselected.

**Config flow step "stations"** (after the login step):

- Headline: "Found N stations Home Assistant can reach, with M cameras and sensors.
  They will be added with local control."
- One multi-select: every local station, preselected when `enabled_by_default`, listed
  with its sub-devices; one whose `reachable_via` is `"rendezvous"` labelled "reachable
  through eufy's servers (local control)". Then every remote station, **not**
  preselected, labelled "remote: events only, no arming, settings or live view"; a
  remote one with `connects_on_demand` also "battery device: not checked through eufy's
  servers, which would wake it". Show an unsupported station as "not supported yet"
  and leave it unselected.
- Store the answer as `entry.options["stations"] = {serial: "local" | "remote"}` and
  pass it back as `EufySecurity(stations={sn: Reach(value) for sn, value in …})`. A
  station missing from it is left out: the library builds nothing for it, does not claim
  it from other accounts, and drops its push events; a lock paired to it keeps no state
  and takes no command on this entry (`served_by` `none`). A lock that is its own
  station skipped for its link (served over MQTT, the `mqtt` row of `served_by`) is not
  among the choices, so such a map leaves it out the same way; a selection by policy
  (below) or no selection serves it. A value other than a `Reach`, its string or `None`
  raises `ValueError` when the client is built.
- Then the network step, for the local stations only.

**Selection by policy:** Instead of a fixed serial map, `stations` may be a
synchronous callable taking a station's `CloudDevice` and returning `Reach.LOCAL`,
`Reach.REMOTE` or `None`. For example, to leave out user-disabled standalone
devices while including newly discovered stations locally:

```python
stations = lambda device: (
    None if device.is_standalone and device.device_sn in disabled_serials else Reach.LOCAL
)
```

The callable receives station records, not their paired devices. Returning `None`
leaves out the station and its paired devices: no station is built or claimed by
this account, its push events are dropped, and a lock paired to it has no state
or command path on this entry (`served_by` `none`). The devices remain in
`listed_devices`.

The callable also receives the record of a lock that is its own station skipped for its
link and served over MQTT; `None` leaves it out as well: this account does not claim it,
keeps no state for it and refuses its commands (`served_by` `none`).

The callable must not perform I/O. The first answer for each serial, including
`None`, is retained for the client's lifetime. Newly discovered stations receive
their own selection. Rebuild the client to change an existing selection. An
invalid answer or a coroutine answer raises `ValueError` from `async_discover`,
and an exception from the callable propagates from it, both after
`listed_devices` has been replaced.

With several accounts, a station excluded by one account can still be claimed
by another account that includes it. Apply the same exclusion policy to every
account when a station must not be served anywhere in the integration.

**Options flow:** the same step, run again with a fresh `async_station_choices()`.
Changing it reloads the entry. The probe is safe on a loaded entry: it never sends a
`LAN_SEARCH` or a rendezvous request for a station that has a connected session, and reports that station as local
from the session itself (`observed_ip` is the address it is connected to). While any
station is connected the probe also sends no broadcast, so an unconnected station is
found only at its known address (`station_hosts`, or the cloud's): one more reason for
the DHCP reservation and fixed address recommended in the network section.

**After setup:**
- Build entities from `eufy.stations` (full) and `eufy.remote_stations` (devices,
  event entities, and a read-only guard-mode sensor that stays unknown until the first
  push).
- To act on a device by serial, take its station from `eufy.station_for(device_sn)`: the
  station whose serial it is (a HomeBase, a standalone camera) or that has it paired; None
  for a device no station of `eufy.stations` is or serves (a remote station's, or before
  discovery).
- Never demote a local station on its own: an unreachable one keeps its supervisor
  reconnecting and gets a repair issue (see the network section).
- A remote station that answers a later probe (the options flow, or a periodic
  `async_station_choices()` in the background) deserves a fixable repair issue:
  "HomeBase X is reachable on your network now; switch it to local control".

## Network, firewall and fixed addresses

Tell the user at setup what the network must allow. Once the entry is running, a
blocked path only looks like an unreachable station.

What the library relies on:

- **Discovery** sends a `LAN_SEARCH` to UDP 32108 on the station's address. If no
  address is known, it broadcasts, and a broadcast only reaches the host's own
  network. A container on a bridge network does not see the LAN at all.
- **The station replies from a random high port that changes every session.** A
  firewall cannot match the station's side, so a host or network firewall that filters
  inbound UDP has two options:
  1. allow all UDP from the station's address; or
  2. pin **one local UDP port per station** and allow UDP from the station's address
     to that port. Two stations cannot share a pinned port: the second cannot bind.
     A trigger frame (`async_event_trigger_frame`) opens a short-lived second session
     from an ephemeral port, which this rule does not cover: allow all UDP from the
     station's address if the integration fetches trigger frames.
- **Both rules name the station's address**, so the station needs a fixed IP: a DHCP
  reservation on the router. The same applies to a standalone camera, which the
  library treats as its own station.
- **A station on another subnet can need no rule.** Every station whose cloud entry
  lists rendezvous servers can also connect through them, as the eufy app does
  ([rendezvous connect](../protocol/p2p-transport.md#rendezvous-connect)): the servers
  name the station's addresses, the library punches them, and the station's answer
  returns as a reply. That holds only when every filter on the way (the host firewall
  and the gateway) admits replies by connection tracking; a stateless filter still needs
  the station's UDP admitted, as above. What it needs besides is outbound UDP to the
  servers (port 32100, also 32101-32102) and from Home Assistant to the station, and a
  cloud DSK per station (cached). A held station runs it beside the LAN search from
  the first attempt when its last link counted as `"rendezvous"` (kept in the session
  cache across restarts) or a fresh DSK is cached; otherwise after one failed LAN
  attempt, so a station that never reached the servers needs no cloud call, and only
  its very first connect takes about 6 s longer. A link counts as `"rendezvous"` only
  when the station answers from outside the host's own networks (its interfaces'
  subnets); a station on the host's LAN is `"lan"` however its answer arrived. The
  integration does nothing for it;
  `stats().connect_path` says which path a station's link took (`"lan"` /
  `"rendezvous"`; before the first link of a run, the one kept from the last run),
  worth showing in diagnostics.
- **A station on Home Assistant's own network whose LAN reply a host firewall drops**
  (ufw, firewalld or nftables admitting only `ct state established`: the station answers
  a search from a random port, a new flow) still connects: after the on-link grace
  (2.5 s) the library punches its LAN address, and its answer to the punch is a reply,
  so each of its connects comes up about 2.5 s later than a plain LAN link would
  (tested against fakes, not verified on hardware yet).
  The link counts as `"lan"`, but every connect then needs internet access, eufy's
  servers and a DSK, so the station does not come back in an internet outage. The
  library records it per station: `station.lan_path.warnings` holds
  `PathWarning.LAN_REPLY_BLOCKED` (read from the session at each access, no probe
  needed; `stats().lan_reply_blocked` too), with `LanPath.station_ip` for the rule and
  `LanPath.local_port` (0 = none pinned) for wording the fix: allow all UDP from the
  station, or pin a local port and allow UDP from the station to it. A later link that
  comes up from a LAN reply (the rule added) clears it. Only a link whose search went to
  the station's address counts (a broadcast, or the searched address): a station that
  moved away from a stale configured address is not flagged, but on a host with
  several networks a broadcast leaves by one interface, so a station on another
  interface's network that links through the punch is. A station without a firewall
  that ignores the first three searches (the third goes out at 2 s) and answers a later
  one is punched and flagged the same way, until its next link from a LAN reply: word
  the repair as likely, not certain. The record is kept in the
  session cache with the link path, so after a restart the warning shows before the
  station's first link and that link runs the rendezvous from its first attempt. Pass the host's networks as
  `EufySecurity(local_networks=…)`, built from Home Assistant's network adapters
  (`network.async_get_adapters(hass)`: each `ipv4` entry's `address` and
  `network_prefix` as `IPv4Network(f"{address}/{network_prefix}", strict=False)`):
  they are used instead of the library's own interface reader (Linux only). Without
  either there is no grace and no warning, and a punched link counts as `"rendezvous"`;
  an empty list says the host has no network to treat as on-link, with the same outcome
  (the interfaces are not read). An entry that is no `IPv4Network` raises `ValueError`
  at construction.
- **Without a configured or cloud address**, discovery also searches the LAN address the
  station reports (parameter 1176) by unicast, beside the broadcast; its `LanPath` shows
  `host_source` `device` and still warns `broadcast_only`: that address follows the
  station's lease until it is fixed.

The library describes each station's path; the integration only presents it:

| library | use in Home Assistant |
|---|---|
| `await eufy.async_probe_lan()` | one `LanPath` per station, after one LAN discovery (broadcast plus each known address: configured, the cloud's or the one the station reports): no session, no cloud |
| `LanPath` | `station_ip`, `host`, `host_source` (`configured` / `cloud` / `device` / `broadcast`), `cloud_ip`, `observed_ip` (where it answered), `answered`, `local_port` as description placeholders |
| `LanPath.warnings` (`PathWarning`) | one translation key each: `broadcast_only`, `ephemeral_port`, `no_lan_reply`, `address_changed`, `lan_reply_blocked` |
| `station.lan_path` | a built station's `LanPath` from its session, at each access: `lan_reply_blocked` appears once a link needed the punch and goes with the next LAN link; a path whose `answered` is True (a probe got the station's reply) never carries it; `async_probe_lan()` reports a connected station whose link needed the punch with `answered` None, so the warning stays |
| `suggest_local_ports(serials, taken=…)` | pre-fills a port per station; stable for the same stations |
| `EufySecurity(local_ports={serial: port}, station_hosts={serial: ip})` | what the options flow stores and setup passes back |

- **Probe duration:** `async_station_choices()` and `async_probe_lan()` listen for
  `LAN_DISCOVERY_TIMEOUT` (5 s) by default. A battery or solar standalone camera answers
  late (a T8170 after 2.1 s), so do not shorten it; show a progress step instead.
  `async_station_choices()` adds its rendezvous probe after that when a mains station
  did not answer (up to `RENDEZVOUS_PROBE_BUDGET`, 20 s; about the DSK fetch plus a
  fraction of a second for a station that answers).
- **Config flow:** after the stations step, show a "network" step for the local
  stations: each one's path (the `StationChoice.path` from that step, or
  `async_probe_lan()` once they are built), its warnings, and the two firewall options
  with the suggested port filled in. Recommend a
  DHCP reservation for every station. Probe rather than trust the cloud: its device list
  often has no LAN address for a station, or a public one, so the address the station
  answers from is the one to show.
- **Options flow:** a local port (0 = ephemeral) and, optionally, a fixed address per
  station serial, stored in `entry.options` and passed as `local_ports` /
  `station_hosts`. `EufySecurity` raises `ValueError` for a port used twice, so validate
  in the form. Changing them reloads the entry.
- **Repairs:** when a station stays unreachable (its entry in the `async_start()` result,
  or a `ConnectionChanged(False)` whose cause is `unreachable` and that lasts), raise a repair issue
  carrying the placeholders of a fresh `async_probe_lan()`. `address_changed` deserves an
  issue of its own: the station's address has probably changed. `lan_reply_blocked` on a
  built station's `lan_path` suits a warning issue that names the station and its
  `station_ip` and offers the two firewall rules (the same fix `ephemeral_port` or a
  pinned port's rule would state: say it once); re-decide it when a link comes up
  (`ConnectionChanged(connected=True)`) and withdraw it once the warning is gone.

The CLI does the same: `eufy-security login` prints the advice once the session is
cached, and `eufy-security network` prints it on demand.

## Coordinator per station, push for the rest

A `DataUpdateCoordinator[StationState]` per station:

- `_async_update_data` is `await station.async_update()` — the local P2P parameter dump
  (a fraction of a second once the session is up). Use a *generous* poll interval; it is
  a safety net, not the main path.
- Real-time changes arrive by push, not polling. `eufy.subscribe(callback)` delivers
  `GuardModeChanged`, `StationStateChanged`, `ParamChanged`, `SecurityEvent` and
  `ConnectionChanged`, among others. Route each by `station_sn` / `channel`:
  - `GuardModeChanged`: set the coordinator's data directly,
    `coordinator.data = dataclasses.replace(coordinator.data, guard_mode=event.mode)`,
    then call `coordinator.async_update_listeners()`.
  - `SecurityEvent`: deliver it to the entities through the dispatcher
    (`async_dispatcher_send`), not through the coordinator.
  - `StationStateChanged(station_sn, state)`: a complete, fresh `StationState` after any
    dump that changed it (one pushed by the station, a probe, or a read), coalesced to
    one event per dump. Set `coordinator.data = event.state` and call
    `coordinator.async_update_listeners()`. `station.state` gives the same merged
    snapshot on demand.
  - `ParamChanged`: per parameter and low level; `StationStateChanged` carries the
    same change as typed state. `source` says what delivered it: `ValueSource.NOTIFY` is
    the station's parameter notify, a status that moved between dumps (an entry
    sensor's door, a tamper flag; see `docs/protocol/events.md` § Parameter notifies).
    Use it for per-value reactions and logging, not to refresh entities.
  - **Refresh entities on `StationStateChanged`, not on each `ParamChanged`**
    (`GuardModeChanged` still applies at once, above). A notify (every form, one value or a
    list) is merged in one synchronous call: a `ParamChanged` per value, then the
    `GuardModeChanged` when it carries the mode, then one `StationStateChanged` with all
    of them (when the state changed), before the callback chain returns. A dump (a read,
    an unsolicited one, an on-demand station's cloud snapshot) emits its `ParamChanged`
    per frame as it merges, and one `StationStateChanged` once the dump completes.
    Refreshing on each `ParamChanged` applies partial states (n rebuilds for an n-value
    notify) and is then repeated by the `StationStateChanged`. An alarm frame's
    `ParamChanged` (the tone, the alarm delay) comes with no `StationStateChanged`: its
    own events are `AlarmChanged` and `AlarmDelayChanged`.
  - `ConnectionChanged(connected=False)`: `coordinator.async_set_update_error(...)`.
- **A battery station (`station.connects_on_demand`) must not be polled over P2P.** A
  held session keeps a battery device awake, so the library holds none for it: the
  prefixes the eufy app does not reconnect (`ON_DEMAND_PREFIXES`, a T8170 among them)
  and every camera, doorbell or lock whose bundled settings declare it a battery device
  (`device_is_battery_device` with the default True: a T81A0, a T85M0 lock). A camera or
  doorbell without bundled settings counts too when the eufy app files it under battery
  cameras or the cloud lists both a battery level and a charging source for it, so two
  units of such a model can differ. The decision is taken when the station is built: a unit
  whose entry gets the two values later follows it from the next start.
  Gate polling on `station.connects_on_demand`, the decision taken, not on
  `has_battery()`, which is also True for models the rule leaves held (a T8203 doorbell,
  a cloud-listed model):
  - `station.async_update()` returns its state **without waking it** (the cloud
    snapshot, pushes, the last session); only `async_update(wake=True)` reads it live.
    Keep the same coordinator and poll interval: the call is free.
  - The library refreshes that state itself: one device-list fetch for the account
    every `cloud_state_refresh` seconds (`EufySecurity(cloud_state_refresh=…)`, default
    `CLOUD_STATE_REFRESH` = 1 h, started by `async_start(p2p=True)`), each change
    arriving as `StationStateChanged`. After a warm start (a restart, a reload) the
    station's state is the cached copy, and `async_start(p2p=True)` starts one fetch of
    the list beside the stations' start (not awaited) when no list was fetched in this
    run, as the eufy app refreshes its list when it starts; a cold cache is fetched before
    `async_start()` returns. A guard-mode push updates it at once, and so does
    a confirmed arm: `station.state` and the next `async_update()` carry the mode the
    station confirmed until a newer cloud snapshot or push reports another one.
    `await eufy.async_refresh_cloud_state()` fetches on request (a "refresh" button);
    it also refreshes every other station's cloud copy of its settings and its paired
    devices (see **State** below). The same interval keeps that copy fresh for every
    station, battery or not, and a station without a copy yet (a list cached by an older
    version) is fetched once at start.
  - Every command (arm, a setting, a snapshot) **wakes the device first**: the library
    fetches its device session key (DSK, cached ~1 h) and pokes its rendezvous servers
    so it punches back over the LAN, then connects — the same path the eufy app uses. A
    `status` from cold sleep takes about 6.5 s; allow ~10 s. It can still fail with
    `StationUnreachableError` if the camera cannot be woken (its cloud link is down, or
    the cloud is unreachable so no DSK) — surface that as "could not reach the camera;
    try again" rather than a permanent error. An arm returns with the camera's result:
    code 0 is applied, as the eufy app takes it, though a T8170 sends no mode report
    (see **Live guard mode over P2P** below). The link ends
    when the camera falls asleep (a T8170 goes quiet about 7 s after the last command,
    and the link times out 15 s later) or after 120 s idle at the latest. (A battery
    station the eufy app reaches only over WebRTC, such as a T8170 on its own from its
    firmware 3.4.0.0, is reached on demand over that link and closes by its model's
    keep-alive window instead: see the WebRTC station paragraph of
    [§ Manifest](#manifest).) A link that
    answered a parameter read, or whose handshake ended a reported key failure, emits
    `ConnectionChanged(connected=True)`, and its end then emits
    `ConnectionChanged(connected=False, cause=DisconnectCause.IDLE)`: **not an outage**,
    so do not mark anything unavailable on it. Other commands (an arm, a setting write)
    may emit neither.
  - Availability: `SubDeviceState.online` (param 1131, from the snapshot; a lock's follows
    `eufy.device_online`, see [§ Locks](#locks)), never `ConnectionChanged`. A live
    snapshot or stream wakes the camera: offer it on demand only, never on a timer.
  - Key repairs: a command whose connect fails on the camera's key (a `HandshakeError`
    such as `KeyRejectedError`, `CipherUnusableError` or `UnsupportedConnInitError`, or
    `CipherUnavailableError` / `CipherKeyMissingError`) is reported as for a held
    station: `Station.last_error` holds it and one `ConnectionChanged(connected=False)`
    per outage carries its cause (`key_rejected`, `key_unusable`, `unsupported`,
    `credentials_unavailable`). Raise the same repair issues from it as for a held
    station, and mark nothing unavailable. A repair follows the error: a
    `KeyRejectedError`, `CipherUnusableError` or `UnsupportedConnInitError` on the
    event, a `CipherUnavailableError` or `CipherKeyMissingError` on `last_error`; a
    plain `HandshakeError` (credentials for another cipher, also after the re-fetch)
    reports `key_rejected` with no repair. The next handshake that succeeds clears that
    error and emits `connected=True` (clear the repairs on it). A camera that is asleep
    or out of reach reports nothing.
- **Never call `coordinator.async_set_updated_data(...)` for a push.** In Home Assistant
  2026.8 it cancels and reschedules the poll timer, so steady push traffic postpones the
  guard-mode poll without bound. Setting `data` directly leaves `last_update_success`
  as it was: after an update error, entities stay unavailable until the next good poll.
- Start the local sessions once, in setup, with
  `errors = await eufy.async_start(p2p=True, push=False)`. It never raises for a
  station: the result maps each station serial that failed its first connection to the
  error (`{}` when all started), and each of those stations keeps retrying in the
  background. Raise the unreachable repair from it (see *Network*), and build that
  station's entities as unavailable.
  Stations start in parallel, so setup takes about as long as the slowest station (about
  20 s for an unreachable one), not the sum; their credential lookups are serialised, so
  a cold cache does not fetch once per station at the same moment.
- Push (FCM) is opt-in and needs the cloud; its start can take its whole deadline. If
  the user enabled it, start it after the platforms are forwarded, as a background task:
  `entry.async_create_background_task(hass, eufy.async_start(p2p=False, push=True), …)`.
- **Which devices need push for their detections:**
  `station.local_detections_for(device_sn)` (an `Evidence`) says whether the station
  pushes that device's detections (`SecurityEvent.detection`, a motion sensor's
  `msg_type` 14 motion included) over P2P. Only `Support.VERIFIED` delivers them
  locally; for any other grade they arrive by cloud push only, so offer or require push
  for that station, name the device, and show the evidence's `source` as the reason.
  `station.local_events` is the station's own grade, for its cameras.

  | device | `local_detections_for` |
  |---|---|
  | any device of a station whose `station.local_events` is not verified (a HomeBase 2, an uncatalogued station), and a standalone camera itself | `station.local_events` |
  | behind a verified station (a HomeBase 3): a paired model with a camera (`DeviceModel.has_camera`: video doorbells and video locks too) | verified: its own model's entry where it was measured, else the station's with the source naming the extension to that model |
  | behind a verified station: the station itself (no camera, so no detections of its own), and any other paired device (motion, entry and other sensors, keypads, locks without a camera, uncatalogued models) | unknown: a sensor's motion (`msg_type` 14) has not been seen over P2P |
  | a device not paired to the station | unknown |

  It does not cover a doorbell's ring, a lock's events, or the station's alarm
  (`msg_type` 10) and arming (`msg_type` 9) pushes: a station sends no alarm or arming
  push over P2P and reports the alarm and the guard mode in other P2P frames
  (`AlarmChanged`, the guard mode; see
  [Station pushes: arming and alarm](../protocol/events.md#station-pushes-arming-and-alarm)
  and [Alarm over P2P](../protocol/events.md#alarm-over-p2p)).

  So with cloud push off, a HomeBase 3 delivers its cameras' detections but is not known
  to deliver a motion sensor's motion: a sensor's motion entity needs push. A sensor push
  that does arrive over P2P is decoded like the cloud one (`SecurityEvent.detection` is
  `MOTION` for `msg_type` 14). `SubDeviceState.pir_event_ms` (param 1605, the sensor's
  last PIR event time) changes when a parameter dump carries a new value. On supported
  sensors the library observes advances as a separate `MotionActivity` event; see
  [Motion Activity](#motion-activity). This is not a `SecurityEvent` detection push.
- **Detections the guard mode holds back:** besides the route (above), the station
  itself sends a device's detections only in modes whose action for that device has
  Notification on; `station.detection_delivery(device_sn)` says which. See
  [Detections held back by the guard mode](#detections-held-back-by-the-guard-mode).
- **Push status:** `PushChanged(running, error)` arrives on every change, and
  `eufy.push_running` / `eufy.push_error` give it on demand; `async_start` never raises for
  push. While push is enabled but not running, raise a "push is not running" repair
  issue and clear it on `PushChanged(running=True)`. A cloud error behind it is already
  its own `CloudProblem` (see the error table), so the `PushChanged` then carries
  `error=None`: key repairs about the cloud on `CloudProblem`, not on this. A remote
  station depends on push alone, so mark its entities unavailable while
  `push_running` is False.

So arming, disarming and motion reach HA immediately; the poll only reconciles.

**Live guard mode over P2P.** The station reports a real guard-mode change on the P2P
channel: a `0x047f` report, about 1 s before the cloud push, which every open session
receives. The library delivers it as `GuardModeChanged(source=EventSource.P2P,
origin=GuardModeOrigin.REPORT)`, with no cloud and no push opt-in. What is covered:

| change made by | reaches HA live over P2P |
|---|---|
| Home Assistant itself (`async_set_guard_mode`) | yes, verified (HomeBase 3, fw 3.8.7.4) |
| another P2P client on the LAN (the CLI, another integration) | yes, a separate session saw it (fw 3.8.7.4) |
| the eufy app | yes, verified (fw 3.8.7.4, eufy app): each app arm and disarm reached the library's sessions within a second |
| a schedule | yes, verified: each slot boundary reports the **slot's** mode (see below) |
| the keypad, a key fob | **not verified** |

- Apply every `GuardModeChanged` to the alarm panel straight away, as above; do not wait
  for the poll.
- Keep the poll as the safety net until the last row is settled: it catches a change
  made by a path that sends no report. Enable cloud push for remote stations, or where
  changes from the app must show within seconds.
- **An arm's result is final** [declared, eufy app]: the station's result code 0 to the
  arm means applied, as the eufy app takes it. `async_set_guard_mode` returns the mode
  at once, `station.state` and a `GuardModeChanged` carry it, and a mode report that
  follows (or never comes: a standalone camera such as a T8414 sends none) only moves
  the mode again when it says otherwise. A non-zero code raises (`CommandUnsupportedError`
  for −108 and −103, `AccountRejectedError` for −104, else `CommandRejectedError`), and an
  arm the station only acknowledged or took off its queue (a receipt 0, which is no
  result) raises `CommandNotAppliedError`. The request takes the form the eufy app uses
  for the station's model (`commands.md` § Arming); nothing to choose in the integration.
  Over WebRTC a T8215, T8217, T8223, T8224, T8532 or T85M1 on its own is armed by the
  scalar form. When it answers that with a positive code, the arm returns only once a mode
  report or a read-back shows the asked mode, and raises `CommandNotAppliedError` otherwise.
  The eufy app takes such a code as success; the library does not for an arm.
  The arm waits for its result up to 20 s (`COMMAND_RESULT_TIMEOUT`), as every command,
  and a busy one (1 to 20, over P2P) is sent once more; after a receipt 0 (or that positive
  code) the library waits until 6 s from the send (`COMMAND_TIMEOUT`) for the reply or a
  report, then reads the mode back. Budget a service call for about 30 s plus the read-back.
- A mode set to the one already in force sends no report; its result settles it (a
  station that sends no result is read back), so `async_set_guard_mode` still returns
  the applied mode.
- **A station whose dump lacks the mode** (a standalone T8414) takes
  `StationState.guard_mode` from the cloud copy until a local value arrives (an applied
  arm, a mode report), so it is known after a restart or reload; a cloud value dated
  after the local one wins again.
- A change can arrive on both channels (the `0x047f` report, then the cloud push). The
  library emits one `GuardModeChanged` per change, from the channel that delivered it
  first, and drops a guard-mode push older than the last mode applied for that station.
  While it holds a session to the station, it also drops a push of another mode dated before
  the station's own last report and asks the station (2 to 3 s, or once it is connected again),
  so a late or redelivered push does not move the panel back or end an alarm. The integration
  does no ordering of its own.
- **`origin` tells a report from a push.** `GuardModeChanged.origin` is
  `GuardModeOrigin.REPORT` for the station's own state (the `0x047f` report, a parameter
  dump or notify, an arm's result or read-back; with `source` CLOUD the device list's
  copy of its parameters) and `GuardModeOrigin.PUSH` for an arming push, on either
  channel. `source=P2P` with `REPORT` is live: end a pending entry delay on it at once. A
  `PUSH` is dated by its arming `SecurityEvent` (`event_time_ms`, delivered just before
  it), which can lie before its arrival: order it against the alarm by that time.
- **Schedule mode is two values, and the library keeps both.** `GuardModeChanged.mode`
  (and `StationState.guard_mode`) is the **selected** mode: `SCHEDULE` while a schedule
  runs. `GuardModeChanged.active_mode` (and `StationState.active_mode`) is the mode **in
  force**: the slot's mode under Schedule, equal to `mode` otherwise. One event per
  change of either, from whichever channel came first, so a schedule boundary is one
  `GuardModeChanged` with `mode=SCHEDULE` and the new `active_mode`. Arming to
  `GuardMode.SCHEDULE` returns `SCHEDULE` (by its result, else read back); the mode in
  force stays as it was until the slot's report.
- The station sends **no** arming push (msg_type 9) over P2P [verified]; the
  library's P2P arming-push path is dormant.

**Which events to trust.** Anyone on the LAN can derive a station's static key, so a frame
under it (ECB), or in clear, is forgeable. The library takes guard-mode reports, parameter
dumps and notifies, alarm, alarm-delay and siren frames and a lock's status reports under
any encryption, as the eufy app does; also a camera's zoom reports and the answers to its
own preset and storage reads. So `GuardModeChanged`, `AlarmChanged`, `AlarmDelayChanged`,
`DeviceAlarmChanged`, `LockStateChanged`, `GarageDoorChanged`, `ZoomChanged`,
`PresetsChanged`, `StorageChanged` and `ParamChanged` can come from such a frame, and with
them all that is built from the station's parameters: `StationStateChanged`,
`StationConfigChanged`, `MotionActivity`, `DetectedEventsCounted` and
`RecordedEventsCounted`. `DeviceOnlineChanged` with `source` `PUSH` can come from a local
push that is not authenticated. So can the confirmation of an arm, a siren, a lock command
or a door command. A `LockStateChanged` or `GarageDoorChanged` with `source` `CLOUD` is the
device list's (TLS); a lock's `PUSH` and `LOCK` can be either (a push from the cloud or the station, a report over MQTT or the
station), and `COMMAND` is this client's own command. `stats().state_authenticated` says
whether any of the station's state has come under a key only the session holds (see
`docs/protocol/session-crypto.md`), not whether a given change did.

**The change's own flag.** `AlarmChanged`, `AlarmDelayChanged` and `GuardModeChanged` carry
`authenticated`, for the frame or push behind that change:

| behind the change | `authenticated` |
|---|---|
| a P2P frame under GCM | True |
| a parameter dump or notify under an RSA session's own key | True |
| an alarm, alarm-delay or mode-report frame of an RSA session | False: its encryption has no tag, so any bytes decrypt to some state |
| a P2P frame in clear or under the static key (any frame of a `static_key_session`) | False |
| a cloud push; the device list's copy of the guard mode | True (TLS) |
| `SCHEDULE` reported or pushed alone, without the mode in force | False, whatever carried it |
| an alarm ended by a change to a disarmed mode | that `GuardModeChanged`'s |
| the result of this client's own arm, when no mode report of the station came before it | False |

On `GuardModeChanged` the flag speaks for the mode in force (`active_mode`), not for the
selected one (`mode`): the mode in force is what ends an alarm. It takes no part in equality,
and an object built without it says False. The other events named above carry no such flag: a
lock, a door, a device's own alarm, a parameter.

**False is common and no sign of a forgery.** A genuine change reads False when the
station reports `SCHEDULE` alone after a user selected it; for every alarm, alarm-delay
and mode-report frame of an RSA session; and for an arm of your own that no mode report
preceded.

- Use it to say the truth about a change, for example as an attribute of the alarm event or
  in the log.
- **Do not ignore an alarm's end, or wait for a second one, because it is False.** The
  library has ended the alarm by then, so an authenticated end that follows is a repeat and
  emits nothing: the alarm would stay on in Home Assistant. A genuine station can send its
  state under the static key too, for example before the session's first parameter read.
- True proves origin, not freshness: a recorded frame can be sent again within the session.
- A repeat never changes the flag: `station.last_alarm.authenticated` stays as it was when
  the alarm started or ended. The other fields of `last_alarm` are the last report's.

`SecurityEvent` delivers every camera push and says where it came from:

| `event.frame_cipher` | `event.authenticated` | meaning |
|---|---|---|
| `FrameCipher.GCM` | `True` | a P2P push under the session key |
| `FrameCipher.ECB` | `False` | a P2P push under the static key: could be forged |
| `FrameCipher.ECB`, `event.session_ecb` | `True` | a P2P push under an RSA session's key (legacy firmware) |
| `None` | `True` | a cloud push (TLS) |

- Let only an authenticated `SecurityEvent` drive a security decision: clearing TRIGGERED
  (`AlarmChanged` ends it whatever its flag, see above), setting `changed_by`, attributing
  an arm to a keypad or fob.
- Show an unauthenticated detection as a detection, but never let it change the alarm
  state.
- `authenticated` proves origin, not freshness: a GCM frame can be replayed within a
  session. Order by `event_time_ms`.

**One occurrence, one event.** `EufySecurity` de-duplicates before anything reaches
`eufy.subscribe` (`deduplicate=True`, the default), across the local push and the cloud
push and across reconnects, so the integration never de-duplicates:

- Count a detection once per `SecurityEvent` whose `enriches` is False, and turn the
  motion/person binary sensor on for it; there is no "cleared" edge, so turn it off on a
  timer.
- An event with `enriches=True` is the same occurrence arriving again with something the
  first copy lacked: media paths (typically the local copy after the cloud one), a
  picture source (`picture_sources`: fetch `async_push_image` again), or a more specific
  `detection` (a motion push followed by the same detection as a person, pet, vehicle or
  identified person). Update that occurrence's snapshot and kind (turn the person
  sensor on for an upgraded kind), do not count a new detection.
- A standalone T8170 sends two cloud pushes per detection, the second (`push_count` 2)
  with its own `unique_id` and the recording path in `file_path`, at the first one's
  `trigger_time`. The library matches them by device, event time (ms) and event type:
  the second arrives as an enrichment when its `video_path` is new, else it is dropped
  as a repeat. One detection, one event.
- A push without a `unique_id` (a HomeBase 2's) is keyed by its `session_id`, else by
  device and second regardless of which detection kind it names, so a later push that
  classifies the same detection differently is an enrichment, not a second detection.
  A pet camera's dog, lick and poop pushes are such classifications of its detection.
- A doorbell press, crying and a sound are occurrences of their own, never merged into a
  detection: a HomeBase 3 sends a press under the `unique_id` of the detection that
  opened the recording (with the press's own `session_id`), and the press still arrives
  with `enriches` False, in either order; its own two copies and its `push_count` > 1
  repeats are merged and dropped as usual. Such a push is one occurrence per session
  whatever it names: a press, crying, a sound and any other such kind of one session are
  one occurrence together, and a press in a new session is a new one. Inside it the
  kinds are not ranked: the first push of each `event_type` is delivered with `enriches`
  False, in any order (a baby camera's crying after its sound and its sound after its
  crying, a press after a sound), as the eufy app shows every push of a session as a
  notification of its own kind (a press with the ring sound chosen by `event_type`
  3103), replacing the session's notification (on a HomeBase 3's devices the app
  replaces the text without a new alert, so there the new event is the library's rule):
  turn on the Crying or Sound sensor, or ring, on each such event, no tracking of kinds
  needed. One `dedupe_key` then carries several events with `enriches` False. A pet or
  baby camera's line codes that name no detection (a baby's safety-zone 3107/3108; a
  pet's moving 3107, barking 3111, diary entry 3112) are keyed as detections, because
  the P2P copy does not name the product line: one in the session or under the
  `unique_id` of the recording's detection, or in the same second as a detection push,
  can arrive as an enrichment of that detection or not at all.
- A standalone camera's or lock's cloud push that names no device (empty `device_sn`,
  no inner `s`) arrives with that device's serial in `device_sn`. The eufy app does this
  for a camera. Doing it for a lock is this library's own rule. Any other push without a
  device keeps `device_sn` None.
- Station pushes (arming, alarm) are never merged away; a stale guard-mode push is
  dropped (see live guard mode above).
- **Which devices ring.** A doorbell press is `event.detection is
  DetectionType.DOORBELL_PRESS` with the pressed device's serial in `device_sn`. Give a
  device the ring event when `profile_for_serial(device.device_sn,
  device.product_code).support(Capability.DOORBELL_RING)` is not `Support.UNKNOWN`, not
  by its kind: a video smart lock (kind `LOCK`) rings too, as in the eufy app. A pure
  lookup, the same under every station.
- **Baby and pet cameras.** Their cloud pushes arrive like a camera's, with
  `event.product_line` `ProductLine.BABY_CARE` or `ProductLine.PET` (`SECURITY` for
  security devices, None over P2P): a baby camera's sound or crying is
  `DetectionType.SOUND` / `CRYING`. A code those lines read otherwise (a baby leaving the
  safety zone, a pet barking, a temperature alarm) has `event.detection` (or
  `event.message_type`) None and the wire code in `event_type` (`msg_type`): treat it as
  no security detection (no person, vehicle or ring); to show it,
  `event.product_line_meaning` names it (`"baby left the safety zone"`). Over P2P
  (`product_line` None) such a camera's codes still carry the security meaning (a 3107
  reads as a vehicle). See **Product lines** under
  [Payload](../protocol/events.md#payload) in Events.
- For diagnostics, `eufy.deduplicator.dropped_duplicates` and `dropped_repeats`.
- For diagnostics, count events by `frame_cipher`, alongside the session's
  `state_frames_by_encryption`.
- Both decoders validate what they lift: media paths (`/zx/…`, the right suffix, no
  `..`, printable, bounded), event times (epoch ms, plausible, not far ahead of the host
  clock) and names (at most 64 characters). A value that fails is `None`, and its field
  name is in `event.rejected_fields`: log it at debug or count it, and use
  `thumb_path`, `crop_path` and `video_path` as they are. They are bound to the event's
  own record (`record_id`), so an earlier event's thumbnail or crop never leaks in;
  for the thumbnail call `await station.async_event_thumbnail(event)`: it takes the
  bound `thumb_path`, or finds the event's history row by `record_id` in one query.
  A `StillNotWrittenError` (a `RecordNotFoundError`) right after a detection is normal:
  the row, or its thumbnail, comes later (see [Camera images](#camera-images)); retry
  once, later, rather than in a loop. Any other `RecordNotFoundError` is final (another
  camera's row, no valid thumbnail path).
  Its `timeout` bounds the query and the fetch each (None: each its own default), and neither holds up an arm
  while it waits for a reply, so no shortened timeout is needed. A record id whose
  first eight digits are no calendar day (a forged push) raises `UnsupportedError`
  before anything is sent.

**Account mismatch.** `AccountMismatch(station_sn)` means the station stamps its records
with an owner account other than the one the library sends, so it may silently ignore
commands (arming, stills). Raise an `account_id_mismatch` repair issue for that station;
it is emitted at most once per connection and never carries either id.

**Availability.** `ConnectionChanged(connected=True)` arrives after the session's first
successful parameter read (on an on-demand station also after the handshake that ends a
reported key failure). `ConnectionChanged(connected=False)` carries a `cause`
(`DisconnectCause`) and the `error`, and is emitted once per outage and cause, also for
a station that never came up. `Station.connected` and `Station.last_error` give the
same state on demand. Map it:

| `cause` | HA response |
|---|---|
| `unreachable`, `probe_unanswered`, `station_closed`, `link_silent` | entities unavailable; the supervisor is already reconnecting. After a grace period, the unreachable repair issue |
| `key_rejected` | a held station's entities unavailable (an on-demand station: the repair only). The first rejection refreshes the key by itself; an `error` that is a `KeyRejectedError` means that refresh did not help (see the error table) |
| `key_unusable` | a held station's entities unavailable (an on-demand station: the repair only). The cipher key cannot be used at all (`CipherUnusableError`; `error.reason` `no_ecc_key`: the cloud's record for the cipher of a station on the ECIES handshake has no `ecc_private_key`). A station on the legacy RSA handshake never reports it: when eufy serves no usable RSA key (no record, no `private_key`, or one lowercased), the session runs under the static key, as in the eufy app (`static_key_session`). No re-fetch helps. Raise a repair saying eufy serves no usable key for the station; do not call it a rejected key or suggest a reset. |
| `unsupported` | a held station's entities unavailable (an on-demand station: the repair only). The station's handshake reply has a form the library does not read (`UnsupportedConnInitError`): no key was fetched, and no key fetch, reset or retry helps. Raise the non-fixable "not supported yet" repair (see the error table); do not call it a rejected key or suggest a reset |
| `credentials_unavailable` | a held station's entities unavailable (an on-demand station: the repair only). With `error=None` the reason is the `CloudProblem` already emitted; with a `RefreshCooldownError` just wait, no repair |
| `protocol` | entities unavailable; log it, the supervisor retries |
| `closed` | the integration's own `async_close`: nothing to do |

### A key filed under another cipher

A station can name one cipher in its handshake while only the key eufy files under
another cipher id of the same owner opens its reply. Another fetch brings the same wrong
key, so the station stays at `KeyRejectedError`. A key override lets it connect with the
key that fits. **The eufy app offers no such choice**, so the library never takes it by itself,
and the repair must say so and ask. It has not been tested on a real device.

- **Offer it** in the fix flow of the `KeyRejectedError` repair, beside the existing choice
  (`async_reset_key_refresh`), for every `cause` but `unwrap_failed`. The text says: eufy
  serves a key this device does not accept; the integration can look for another key of the
  same owner that does; the eufy app offers no such choice and it has not been tested on a
  real device; one request goes to eufy; the device then stays on that key, also when eufy
  corrects its own, until the choice is removed or that key stops working; it can be removed at
  any time. On a member account the stored key belongs to the owner and may also open the
  owner's other devices; the text says that too.
- **On yes**, `override = await eufy.async_enable_key_override(serial)`. The library checks
  the reply the station was rejected on against the keys it holds for the same owner, then
  against the owner's cipher table (one request, no login), stores the key that opens it and
  releases the key-refresh latch. The caller names no cipher id. A second call returns the
  stored override and asks nothing. Call it while the entry is loaded: the reply is kept by
  the running client, not in the store.
- **Then reload the entry**, as the repair's other choice does: the supervisor's next retry
  can be 5 minutes away. The override is in the store, so the new client connects with it,
  without a cloud call. `ConnectionChanged(connected=True)` clears the repair as always.
- **`KeyOverrideError.reason`** when nothing was stored:

| `reason` | text |
|---|---|
| `no_rejected_reply` | the device has not answered since the integration started; wait until it was tried again, then repeat |
| `not_ecies` | the device uses the older handshake, for which a key cannot be checked |
| `named_key_works` | eufy's key for this device works (again): choose the normal retry (`async_reset_key_refresh`) |
| `no_matching_key` | none of the owner's keys fits; removing and adding the device in the eufy app is what is left to try |

  A cloud error of the request (`NoCachedSessionError` without a usable cloud session,
  `RateLimitedError`, `SessionReplacedError`, …) is raised as it is, and so is the
  `StorageError` of a store that cannot save; no new override is stored then.
- **When it ends.** Each handshake still tries the held copy of the named cipher's key first,
  but that key is not fetched again while the override's key works. So a key eufy corrects is
  picked up only after the override is removed. The library drops the override by itself when
  the held copy opens the reply, when the override's key fails, when the station names another
  cipher or when it has another owner; a rejection after that raises the repair again. A host
  on the LAN that answers in the station's place can end an override this way, never store one:
  the user enables it again.
- **Show and remove it:** `eufy.key_override(serial)` gives the stored `KeyOverride`
  (`named_cipher_id`, `used_cipher_id`; no key) or None, `await
  eufy.async_remove_key_override(serial)` removes it (after a `StorageError` it is still
  stored: call it again). A session that is up stays up; the next handshake uses the named key
  alone and fetches it again when the held copy fails, so reload the entry. The log has one
  INFO line when an override is stored and one when it is dropped, with the reason.
- **In tests**, `FakeCloud.misfile_key(station, cipher_id)` has the fake cloud file the
  station's key under another id.

`station_closed` is the station's own PPPP `CLOSE`: a HomeBase ends a session of its
own accord when more clients hold sessions than it serves (a HomeBase 3: 9, a T8170: 4; it then closes
one of them, not always the oldest) and when it reboots. A HomeBase 3 also ends a session
that sends no `ALIVE` for 5 to 7 s; the library sends `ALIVE` from a thread, so a held event
loop keeps the session (measured on a HomeBase 3 for holds up to 25 s; the thread pauses after
60 s without the loop), and a keepalive check that ends 2 s or more late logs `the event loop
was held` at DEBUG ([p2p-transport.md](../protocol/p2p-transport.md#keepalive-and-liveness)).
A station that pings the client (frame 1152, a T8420) closes a session that leaves three pings
unanswered; the library answers them as the eufy app does, and `stats()` carries
`device_pings_received`, `device_pings_answered` and `device_ping_answers_failed`
([commands.md § Device ping](../protocol/commands.md#device-ping-1152-declared-app)).
`link_silent` is 15 s without a
datagram and no `CLOSE`: the station or the network in between went quiet. The
supervisor reconnects either way, within a second (its backoff of 5 s, 15 s, 60 s and
300 s applies only after a failed attempt). Neither is held back by
the library: a drop that reconnects within seconds still emits `connected=False` then
`connected=True`. Holding entities available across such a blip is the integration's
choice (a short grace before marking them unavailable); the library reports the link as
it is.

A closed session (`async_close`) never reconnects on its own — build a new
`EufySecurity` after a reload.

## Entities

- **Device registry** — each `CloudDevice` is a HA device, identified by its own serial;
  the station is the parent of its cameras and sensors through `via_device_id` (see
  *Device and entity ids*). `owner_user_id` / `member_type` are available for attribution.
  The model comes from the same object, for the station and every camera or sensor alike:
  `CloudDevice.model_name` → `DeviceInfo` `model`, `CloudDevice.model_id` → `model_id`.
- **`alarm_control_panel`** — the state comes from two values. The armed state is the
  mode **in force**, `active_mode` (from `GuardModeChanged`, or `StationState.active_mode`;
  `GuardMode` → HA armed away / armed home / disarmed / custom); the **selected** `mode`
  (`StationState.guard_mode`) says whether a schedule drives it: when it is
  `GuardMode.SCHEDULE`, show the panel from `active_mode` and expose "schedule" as an
  attribute (or as the selected option of a mode `select`). Test for disarmed with
  `mode.is_disarmed`, not `mode is GuardMode.DISARMED`: the station can also report
  `GuardMode.OFF` (6, "all alarms off"), which is a disarmed state too. An unknown code
  arrives as a plain `int`. The alarm lifecycle comes from **`AlarmChanged`**:
  `alarming=True` → triggered, `alarming=False` → back to the armed state. It is one
  start and one end per alarm across both channels (the P2P tone frames and the cloud
  alarm pushes), transitions only, and a disarm ends it; `stop_source` says `APP`
  (verified), `KEYPAD` or `HOMEBASE` when a stop named one, `duration_s` the tone's
  length over P2P. `at` is when the library saw the change (UTC, aware: the time to show
  as "triggered at"), `event_time` the time an alarm push carries itself (the station's
  trigger time where its payload names one), None for a P2P frame or a disarm.
  `authenticated` says whether the frame or push behind the change proves it ("Which events
  to trust" above). A cloud-only station gets no end when the alarm times out: expect it
  to stay triggered until a stop or disarm, or end it on a timer of your own. The same
  state is on the station: `station.alarming` (bool) and `station.last_alarm` (the last
  `AlarmChanged`, None before any), already set when a subscriber receives the event, so
  a panel or card reads it at setup and on any later refresh instead of keeping a copy.
  The alarm delay (pending) comes over P2P as **`AlarmDelayChanged`**: `delaying=True`
  with `seconds` until the alarm (`alarm_type` 6: a sensor triggered) → `pending`;
  `delaying=False` → back to the armed state; an `AlarmChanged` start ends it too (no end
  event then). When the countdown runs out the station sends no end frame: it goes into
  the alarm (`AlarmChanged`) or a disarm ends it. So expire the pending state on your
  own, a little after `seconds` (a grace of about 2 s), not exactly at `at + seconds`:
  the alarm can arrive just after it (up to about 0.1 s later on a HomeBase 3), and
  expiring at the mark shows the armed state for a moment before the alarm. A second
  trigger sends another start with fresh seconds. `channel` is the frame's
  channel, 255 (the station) on a HomeBase 3: the frame does not carry the triggering
  device. Take the sensor from the `ParamChanged` with `source` `ValueSource.NOTIFY` just before it
  (its door state) or, once the alarm starts, from the alarm. On the cloud push it is
  `SecurityEvent.alarm_phase is AlarmPhase.DELAY` for `alarm_delay` seconds (msg_type 16,
  unverified). For `changed_by`, use
  `arming_source` (keypad, key fob, app; `None` when not authenticated) and `user_name`
  only as a plain label: any client can send any name. Arm with
  `station.async_set_guard_mode(GuardMode.AWAY)`; it returns the mode the station
  actually applied.
- **`number` / `switch` / `select` / `sensor`** — generate from the device's settings,
  never from param ids. `station.settings_for(device_sn)` (`settings_for()` for the
  station itself) lists them: the settings of the device's model, read from the bundled
  per-model file and keyed by the vendor identifier (`power_manager_mode`,
  `watermark_set`), in display order: by section, then as the app lays them out (see
  [Grouping settings in a UI](#grouping-settings-in-a-ui)); for a paired camera or
  sensor the list includes the per-mode delays and actions (see **Per-mode actions**
  below). `station.setting(key, device_sn=…)` (or `channel=…`) returns one
  `Setting`. A model the library has no settings file for gets its settings read-only
  from the cloud, or `()` (see [Models without a settings file](#models-without-a-settings-file)).
  Each `Setting` says what entity it is:
  - `kind` (`SettingKind`): `BOOL` → `switch`; `ENUM` → `select` with the options in
    `values`; `RANGE` → `number` from `minimum`, `maximum` and `step`, unit from `unit`
    (`SettingUnit`: `s`, `ms`, `d`, `%`, or None); `STRING` and `OTHER` → at most a
    diagnostic `sensor`; `OBJECT` → no entity of its own (a JSON object, below).
  - `writable=False` → a read-only `sensor` (`binary_sensor` for a bool). `note` says why
    a setting is not writable (on a writable one it is a caveat, such as `round trip
    does not return the written value`): the handler ignores, transforms or rejects the
    value, it has no write path, it is the guard mode (use `async_set_guard_mode`), it goes
    over a transport the library does not send (`cloud request`, `app-local`,
    `multi-command write`, `Bluetooth`, `MQTT`), its body cannot fill its command's frame,
    or the eufy app sends no frame for it (`the eufy app sends nothing for this write`:
    the light schedule `spotlight_schedule_config` of T8110, T8110E, T8115, T8119 and
    T817L, and `notification_interval_time` of T7100, T8E00, T8E00E, T8P00 and T8P10; on
    T814X and T814XS the light schedule's note is `the eufy app's screen sends this write
    as an object, which this setting is not`). These were writable before; keep their
    entities as read-only sensors.
  - `readable=False` → the dump never reports it, so its state is always unknown. An
    enum the handler does not read back, but whose write gives every value its own
    parameter value, is readable by the inverse of that write: the value read is the one
    the client wrote, after a write and after a reload. The eufy app's own display of
    the watermark setting (T8414, T8440, T8442) differs: it shows another choice than the
    one written.
  - A setting without a write is readable when the device's handler fills it from one
    parameter, as the eufy app reads it: an entry sensor's `sensor_door_status` (`True`
    = open), a tamper or low-battery flag. A status the device has not reported reads
    None, also on a station or a standalone device: its `default` never stands in (see
    `setting` below).
  - `role` (`SettingRole`) says what the setting is to the user; `shown` (`SettingShown`
    or None) says where the eufy app shows it: `CARD` on the device card or home page,
    `PAGE` only on a settings page, None nowhere. The two are independent (a control can
    sit on the card too); every `STATUS` has a `shown`. Map entities from them, never
    from per-key rules. A read-only setting (`writable` False) gets an entity only when
    it is `readable`: an unreadable one would always be unknown, so it gets none (most
    statuses: the library has no read for them yet, and some only steer the app's own
    pages). A `STATUS` or `DIAGNOSTIC` can be `writable` with no `control` (a write the
    library proves that no app control offers): map it by its role, as a read-only one.

    | `role` | `shown` | entity |
    |---|---|---|
    | `SETTING` | any | the control above when `writable`; when not, the app offers it as a control the library cannot write: a disabled diagnostic `sensor` (it keeps its identity once a write lands) |
    | `STATUS` | `CARD` | an enabled primary entity, no entity category: a `sensor`, a `binary_sensor` for a bool, one `binary_sensor` per member meaning for a read-only `FLAGS` status ([Device classes](#device-classes-from-meaning)). Its device class comes from `meaning` (an entry sensor's `sensor_door_status` is `OPENING`: device class `door`; a tamper or low-battery flag `TAMPER` / `LOW_BATTERY`). Its value moves with the station's parameter notifies: refresh it on the `StationStateChanged` that follows them (see [Coordinator per station](#coordinator-per-station-push-for-the-rest)) |
    | `STATUS` | `PAGE` | an enabled entity with entity category diagnostic: listed in the device page's Diagnostic section, neither hidden nor disabled |
    | `DIAGNOSTIC` | any | a disabled diagnostic entity, or none: the app shows it nowhere, or it is a value the device fields already give (battery level, online status, charging, a station's own status, counters, the active mode, a firmware update in progress), a structured value (`structured`), or a card status that is a bare code (an `OTHER` without labels or unit, which the app's card draws as an icon: a connection type, a Wi-Fi level). The device-field test ignores scope: on a camera paired to a HomeBase the storage status, and on a station that is not standalone its battery, charging and Wi-Fi values, are diagnostic though no device field carries them; none of these is readable today |

    Never make a structured value an entity's state: a setting with `structured` True
    (a JSON object or array, or its text, as the device reports it, such as
    `arming_get_alarm_*_mode`) is never a state, whatever its role or control (a writable
    light schedule keeps control `TEXT`: still no text entity; an `OBJECT`, such as a
    light's combined motion-light settings, has control `OBJECT`: still no entity of its
    own). Put it into an attribute of a related entity, or create no entity for it; it is
    known before the first read. A state is also limited to 255 characters. Some
    structured values hold the house's location (a floodlight's dusk-to-dawn `lat` and
    `lng`): pass the decoded value through `redact_location(value)` (exported from the
    package root) before it becomes an attribute. It returns a copy without the members
    whose key is in `LOCATION_KEYS` or has as its last word `address`, `addr`
    (`home_address`; also network and e-mail addresses such as `routerAddr`) or one of
    the coordinate words in `LOCATION_KEYS` (`gps_latitude`, `sw_lat`,
    `neLng`), at any depth: the keys the logs mask as location, matched
    the same way. Decode a JSON text, or base64 of one, first: a string comes back as it
    is.
  - `applies_when`: see [`applies_when`](#applies_when).
  - Values are the vendor's: int for an enum or a range (a few enums have str values),
    bool for a bool, str for a string, a `dict` (the JSON object the device stores) for
    an `OBJECT`. `default` is the vendor default; a station setting
    neither source carries reads it (see **State**).
  - Unique ids: `entity_unique_id(serial, setting.key)`; every setting key is valid for it.
  - Display text: `name` (a short English title) and `labels` (value → the app's title,
    also `setting.label(value)`). Show an option by its label and map the picked label
    back to its value, or pass the label itself: the write accepts both.

  **Generate from the settings list, never from what the device reports.** A parameter
  block is a template the station serves per channel, not a capability list: both
  eufyCam 3 report whole `BAT_DOORBELL_*` and `INDOOR_*` families they cannot own, the
  motion sensor reports the hub's ten alarm and leaving delays, and two cameras of the
  same model on the same station do not even carry the same parameters. Enumerating the
  dump would put a doorbell chime switch on an outdoor camera and make entities come and
  go between polls. See [reference/source-of-truth.md](../reference/source-of-truth.md).

  The reverse risk — the settings list claiming a setting a given unit never reports — is
  the library's to audit, not yours: `StationState.coverage()` and `eufy-security
  coverage` compare the two per block. If it ever shows a listed setting going unreported
  on your hardware, that is a library bug to file, not something to work around.

  **State:** `state.setting(key, device_sn=…)` (or `channel=…`) on the coordinator's
  `StationState`, or `SubDeviceState.setting(key)`, returns the decoded public value (the
  type above), or None when no source has a value or the setting is not readable. Show
  None as unknown; never substitute a default yourself. A paired device's value comes
  from the dump. A station setting (no target, the station's serial, or channel 255)
  reads the dump, then the cloud's copy of the station (the device list's `params`, and
  its `time_zone` for the time-zone setting), then the setting's `default`, which is what
  the eufy app shows when neither carries the parameter (not for a read-only status
  such as `battery_value`: unreported, it is None); `state.setting_source(key, …)`
  says which (`ValueSource.P2P`, `CLOUD`, `APP_DEFAULT`, or None for no value). So a
  HomeBase 3's cross-camera tracking switches, alarm volume and time zone have values
  although its dump never reports them. Put the source in an entity attribute if you
  like; a `CLOUD` value is as fresh as the last device-list fetch
  ([source-of-truth.md](../reference/source-of-truth.md#where-a-station-settings-value-comes-from)),
  so a change made in the eufy app shows after the next `async_discover(refresh=True)` or
  `async_refresh_cloud_state()`. `setting()` raises
  `UnsupportedError` for a key the device does not have, so build entities from
  `settings_for` and it never fires. A T8170 reports `live_streaming_resolution` per
  view (single and dual view each keep one); the library reads the quality of the view
  the camera is in.

  **Write** with `station.async_set_setting(key, value, device_sn=…, channel=…)`. It
  validates the value before anything is sent (`Setting.validate`: a str, int or bool is
  coerced per kind, an enum also takes its label; `ValueError` outside the domain), sends
  it on the path the setting's codec names (an ECB scalar, a 1350 or 1700 sub-command, or
  a command of its own id) and returns the `CommandOutcome`: `APPLIED` when the station
  answered, `DELIVERED` when it only acknowledged. A rejection raises a typed
  `CommandError` (`CommandRejectedError`, `CommandNotAppliedError`; its subclass
  `CurrentValueUnknownError` when nothing was sent): map it to your
  write-failed error, and `AccountRejectedError` (code −104) to the account hint of the
  errors table ([§ Errors map to HA control flow](#errors-map-to-ha-control-flow)). A
  setting the library does not write raises `UnsupportedError` with its `note`.
  Nothing is read back: the state shows the written value until the next dump replaces
  it, so the entity follows the write at once and the next poll settles it. A station
  setting the dump never reports keeps the written value until a later device-list fetch
  shows the cloud's value changed after the write. On a standalone camera (a T8170)
  address a setting with `device_sn=station.serial` (or no target): the library renders
  it for the camera's own channel.

  A doorbell's streaming quality, video encoding format and smart display setting share
  one number (T8203, T8210, T8210C, T8213, T8220, T8221, T8222). Write each like any other
  setting: the library keeps the others' part and, for these only, reads the value back for
  up to 5 s, so the call returns when the doorbell reports the change and the state then
  holds it for all of them. `CurrentValueUnknownError` says that the current number could
  not be read or is not one of theirs (nothing sent), `CommandNotAppliedError` that the
  station accepted the change but the doorbell does not show it. A doorbell that never reports the number
  locally is written from the last known one (the cloud's copy, a notify or the library's
  own last write) and confirmed by the station's result, without a read-back; when it is
  paired to a station, a change made in the app after such a write is not seen and the next
  write can undo it. Declared, not tried on such a doorbell.

  A write that merges into a value the device stores (a radar doorbell's zone: the T8213
  `detection_radar_sensitivity_standard` and `detection_radar_sensitivity_advanced_angle_a`
  … `_h`, enums 1-5 applying in the mode `detection_radar_mode` names) reads that value
  fresh first and changes only its own part, as the app does; a mode switch resets the
  distances to the default zone, so refresh them after one ([commands.md § Radar
  zone](../protocol/commands.md#radar-zone)). The mode reads Standard for an empty or
  unreadable zone, as the app shows it (unreported: its `default`, Standard, on a standalone
  doorbell). When the station's fresh read does not report the device, the write raises
  `CurrentValueUnknownError` and sends nothing. Writes of one parameter on one device (two
  angles, a mode switch, two bits of one mask) run one after the other, so an automation may
  send them at once. Declared, not tested on hardware.

  **Per-mode actions** — "sound the siren in Away", "notify in Home" — are bits of a
  per-mode action mask: each camera has `camera_action_away`, `camera_action_home` and
  `camera_action_custom_1`…`_3`, each doorbell `doorbell_action_<mode>`, each sensor
  `sensor_action_<mode>`, and `mode_action_flags(scope, device.device_type,
  serial=device.device_sn)` names the bits that apply to that device (camera: `record`,
  `camera_siren`, `station_alarm`, `notification`, `report_monitor_center`, and
  `light_alarm` where the eufy app's mode editor shows it: never for cloud `device_type`
  1, 8, 9, 14 and 15, the eufyCam, eufyCam E and eufyCam 2, 2C, 2 Pro and 2C Pro
  (`CAMERA_TYPE_ACTIONS`), and for a camera of another type by its serial, for example not
  on a T8400 or a T8130, on a T8170, and on a T8110 or a T814X by the serial's seventh
  character; pass the serial: without it, or with the serial of a product the library's
  generated app data does not know (a newer product), every camera outside the type list
  names `light_alarm`; a light alarm bit a camera without the flag reports is kept on
  every write); doorbell, as the eufy app offers them per cloud `device_type`
  (`DOORBELL_TYPE_ACTIONS`): `record`, `notification` and `report_monitor_center`, plus
  `station_alarm` for types 7, 16, 91 and 94-96, every camera flag for a doorbell with a
  siren and light of its own, and `notification`, `station_alarm` and
  `report_monitor_center` for a type that is unknown or in no list
  (`DOORBELL_DEFAULT_ACTIONS`); sensor: `notification`, `station_alarm`,
  `report_monitor_center`, and `motion_sensor_respond` on a motion sensor only, cloud
  `device_type` 10 or 127; `async_set_mode_action` refuses a flag the device does not
  have). A flag is on as the app's checkbox is ticked: `motion_sensor_respond` is the
  app's "React to motion", on while its bit (32) is **clear** (`MODE_ACTION_INVERTED`);
  read a switch with `mode_action_on(flag, mask)`, never `mask & bit`. Turning it off sets
  the bit and, as the app does, also turns that sensor's `notification` and
  `station_alarm` off in the same write (`MODE_ACTION_CLEARS`); turning it on again
  restores neither, so refresh those switches after a write. `MODE_ACTION_ALARM_AFFECTING`
  names the flags whose change changes what sounds or flashes on a trigger
  (`camera_siren`, `station_alarm`, `light_alarm`, and `motion_sensor_respond` for the
  HomeBase alarm it clears): confirm those switches with the user; `record`,
  `notification`, `privacy` and `report_monitor_center` sound nothing.
  `MODE_ACTION_LABELS` titles every flag. A siren accessory is of kind `other`, not
  `sensor`. One switch per (mode, flag), for example "Front · Away · camera siren",
  written with `station.async_set_mode_action("away", "camera_siren", on, device_sn=…)`:
  it reads the current mask fresh, changes that one bit, writes and confirms by read-back.
  **Never write a whole mask from Home Assistant state**: the bits without a name are mode
  bits, and a raw write clears them. The alarm and leaving delays (`alarm_delay_<mode>`,
  `leaving_delay_<mode>`, `RANGE` 0–300 s) are `number` entities on every camera and
  sensor, written with `async_set_setting`. They take only the app's choices,
  `setting.values` = `MODE_DELAY_CHOICES` (0, 15, 30, 45, 60, 180, 300 s): any other value
  is a `ValueError` before anything is sent, so offer those (a select, or a number that
  snaps to them). These settings are not in the model files: the library writes them
  through the station's mode tables. The table write is proven on hardware; the flag names
  come from the app.

  **A camera or doorbell that is its own station** (no HomeBase: a T8400 or T8170 on its
  own) has `record` and `notification` only. Pass the library that context and offer the
  flags where the camera's mode tables are supported:

  ```python
  own = device.device_sn == station.serial
  flags = mode_action_flags(scope, device.device_type, serial=device.device_sn, own_station=own)
  if station.config_support(StationFeature.MODE_TABLES).support is not Support.UNKNOWN:
      await station.async_set_mode_actions("home", {station.serial: {"notification": True}})
  ```

  `own_station` defaults to False, the answer for a paired device. Its other bits (its own
  siren, its light) mean something else than on a paired camera: they have no name, show in
  `ModeDeviceAction.action` only and are kept as read on every write. Refused before
  anything is sent (`UnsupportedError`): any other flag, a delay, a mode neither the camera
  nor the cloud's copy has (a T8400 without Custom 2, say), a siren accessory set for
  the mode, and a device paired to such a camera. The camera has no `camera_action_<mode>`
  setting, so no raw mask can be written. The write is declared: no camera on its own has
  been seen accepting it. One that refuses it ends in `CommandRejectedError`, and one that
  ignores it in `CommandNotAppliedError` where the camera reports the action or answers with
  no result.

  *Declared* does not say that the camera reports its actions over the local connection.
  Some do not (users' reports show a T8400, a T8410, a T8414 and a T8420), and only the
  cloud's device list has them. The library handles both, per mode, and the calls above stay
  the same:
  - `station.config` takes the mode's table from the cloud's copy. On a camera with a held
    connection `config.sources` then says `CLOUD` and `ModeTableView.reported` is False. A
    camera reached on demand (battery, `station.connects_on_demand`) has the cloud's snapshot
    as its state: source `P2P` and `reported` True, whether or not the camera itself ever
    reported the mode. A change made in the app shows with the next cloud refresh.
  - A write reads the camera up to three times, fetches the device list right before it
    sends, and changes the named flag of the action listed there; a value this library
    wrote, or the camera reported, that the cloud has not replaced since counts first. The
    camera's zero receipt confirms the write where its dump still lacks the action, and
    the list is then fetched once more. `station.config` shows the written value (source
    `P2P`) until the cloud's value changes after the write. Those reads and the confirming
    one wait a second each: allow for about 4 s on top of the two cloud requests.
  - Nothing is sent when that fetch fails, and the fetch's own error comes out:
    `CommunicationError` (also when the list has no current record of the camera),
    `RateLimitedError`, `SessionReplacedError`, or `NoCachedSessionError` where the account
    has no usable session (the write does not log in for it).
  - Nor is anything sent (`UnsupportedError`) while the list lacks a delay or siren trigger
    it had on before: the write would turn it off. The refusal ends when a list or the camera
    has the value again, on or off. A restart ends it too, and the next write then turns
    the value off.
  - A change made in the app after the write was sent wins over the written value once the
    cloud lists it, and the next write starts from it. The write's time on this host is
    compared with the cloud's date in whole seconds.
  - With `expect_revision`, a value the fetch changed raises `ConfigChangedError`.

  A write also replaces the mode's entry delay, exit delay and siren trigger. It sends the
  delays as the camera reports them, or as the cloud lists them where the write starts from
  its copy. When the camera reports the action and the fresh read lacks one of the three (it
  waits a second for it) while an earlier read or the cloud's copy has it on, the camera is
  read again, three reads in all, and the write then refused, naming the parameters. So is a
  write whose fresh read lacks an action the camera reported before. One that no copy has on
  goes out as 0. Show the message of either refusal as it is: it tells the user to change the
  action in the eufy app, or to try again first.

  The grade follows the route the app takes to the camera: a product it reaches only over
  WebRTC is `UNKNOWN` (T8174, T8180 and T8404 always; a T8170 from its firmware 3.4.0.0,
  unless the 7th character of its serial is `2`; one whose firmware the device list lacks
  counts as below that). Ask `config_support` again after a `DevicesChanged` that names
  the station in `firmware`.

  What to know before offering them:
  - Each write replaces the mode's whole table on the station (`SET_ALL_ACTION`): the
    library reads every device's current values fresh and writes them back unchanged,
    so a write is slower than other settings (a dump, the write, a read-back of every
    device). Every mode-table write of a station (single flag, bulk, delay setting)
    holds the same per-station lock, so concurrent writes run one after the other and
    keep each other's bits.
  - **A delay is one value per mode.** Setting a device's Away alarm delay to 30 also
    sets it to 30 on every device whose Away alarm delay is on; setting it to 0 turns
    off only that device. Refresh every delay entity after a write, and say so in the
    entity's description.
  - The write is refused (`UnsupportedError`, nothing sent) when the station has a
    paired device in the table that is not a camera, doorbell or sensor (it may be a
    siren accessory whose triggers the table would clear), or when devices hold
    different values for a delay the table must carry unchanged; surface the message
    instead of retrying.

  **Bulk edits** (a matrix of devices × flags, and the delays, behind one Save) go in one
  call per mode, which reads the mode once, writes one table and confirms it by read-back:

  ```python
  table = await station.async_set_mode_actions(
      "away",
      {front_sn: {"record": True, "camera_siren": True}, hall_sn: {"station_alarm": False}},
      entry_s=30,  # alarm (entry) delay of every device that has it on
      entry_devices={front_sn: True},  # turn the entry delay on / off per device
      exit_s=None,
      exit_devices=None,  # leaving (exit) delay, same shape
      expect_revision=None,
  )
  table.actions[station.channel_for(front_sn)]  # the mask now in effect
  await station.async_set_mode_delays("home", exit_s=60)  # delays only, one write
  ```

  It returns the mode's `ModeTable` (`from eufy_home_security import ModeTable`: per-channel
  `actions`, `alarm_delays`, `leaving_delays`). The delays keep the one-value-per-mode
  rule: `entry_s`/`exit_s` set the value of every device that has the delay on afterwards
  (0 turns it off on all); a device turned on without a value takes the value the others
  share. Nothing is sent for an empty edit or one the table already holds (the current
  table is returned). Refused before anything is sent: a serial not paired to the
  station or a flag its kind does not have (`UnsupportedError`), a mode without
  per-device actions or one the station stores no table for (an undefined custom mode),
  the unknown-kind and delay cases above, a flag value that is not a bool, an `entry_s`
  or `exit_s` outside `MODE_DELAY_CHOICES` and a device turned on with no delay value to
  take (`ValueError`). A read-back that does not show
  the table raises `CommandNotAppliedError` naming the device and flag (`… camera_siren:
  wrote on, station reports off`). Turning `motion_sensor_respond` off clears the
  sensor's `notification` and `station_alarm` too, and asking for either on in the same
  edit is a `ValueError`. `expect_revision` is checked against the revision of
  the configuration the fresh read gives (`ConfigChangedError`, nothing sent, when it
  differs in more than `sources`; see [Station configuration](#station-configuration)).

  **Labels:** `mode_action_label(flag)` (or `MODE_ACTION_LABELS`, from
  `eufy_home_security.devices`) gives each flag's display title in sentence case, the
  eufy app's title where it has one:

  | flag | label |
  |---|---|
  | `record` | Record video |
  | `camera_siren` | Camera alarm |
  | `station_alarm` | HomeBase alarm |
  | `notification` | Notification |
  | `privacy` | Privacy mode |
  | `motion_sensor_respond` | React to motion |
  | `report_monitor_center` | Monitoring center |
  | `light_alarm` | Light alarm |
  | `privacy_new` | Switch to privacy mode |
- **Diagnostic sensors** — from the typed state, never from `params`:
  - station: `StationState.name`, `lan_ip`, `firmware`, `sec_firmware`,
    `emmc_used_percent`. Disk figures come only from the storage record: param 1189
    reads 0 with an internal SSD in use, so the library does not read it. **`emmc_used_percent` is a HomeBase
    figure (param 1190); a standalone camera (a T8170) has no such param — its eMMC use
    comes from the storage record below (`storage.emmc.used_percent`), so show the eMMC
    from `storage.emmc` for a standalone camera, not this field.**
  - station storage, from `StorageInfo` (`await station.async_get_storage()`,
    [protocol/commands.md](../protocol/commands.md#storage-1307-verified)). Give the
    sizes in **GiB** (`used_gib`, `size_gib`, `free_gib`, unit `GiB`, device class
    `data_size`) so they match the numbers the eufy app shows (it labels GiB "GB"):
    - disk (`storage.disk`) and eMMC (`storage.emmc`), each when not None: both are a
      `StorageMedium` with the same attributes, so build **one set of descriptions
      for both** and skip a figure that reads None on a medium. Used, total, free,
      `used_percent`, `recordings_used_gib`, `wear_percent` (the eMMC's life used),
      `temperature_c` (°C, device class `temperature`; the disk's), a `problem`
      binary sensor from `healthy is False`, and a "formatting" binary sensor from
      `formatting`. The eMMC's `used_percent` is the app's figure, the same as the dump's
      `emmc_used_percent`. Keep `serial` and `label` out of state and attributes: they
      identify the drive, and the label changes on every format.
    - an external disk (`storage.external`) only when it is not None.
    - On a **T8040** (served over WebRTC) the record comes from its disk list
      ([protocol/commands.md](../protocol/commands.md#disk-list-1307--11020-declared-app)):
      per medium the sizes, `recordings_used_gib`, `temperature_c`, model and path;
      `wear_percent`, `healthy`, `formatting` and the record-level figures read None
      there, so the "skip a figure that reads None" rule above covers it. With several
      disks it reports the first one.
    - On a **standalone camera** (a T8170, a T817L), `async_get_storage()` reads the
      camera's own medium (its built-in eMMC or its SD card) through its own query and
      returns a `StorageInfo` with only `storage.emmc` set (no `disk`); it **wakes a
      battery camera**, so read it when the camera is awake anyway (at setup, or fold it
      into a preset/live capture) rather than on a timer. `storage.emmc.used_percent` is
      the "used" figure.
    - A `1144` record also says whether the medium can be used: `storage.emmc.usable`
      (True / False) and `storage.emmc.state` (`MediumState`: `normal`, `no_card`,
      `corrupted`, `other`), with the raw code in `work_status` and its group in
      `status_group`, grouped as the device's model groups it (its settings file's table;
      the same code can mean another group on another model, e.g. 30 is normal on most
      models and `other` on a T8115), so read `state` and `usable` rather than mapping
      codes in the integration. They are set on every `1144` record: a standalone
      camera's, and that of the HomeBases asked `1144` (a HomeBase 2 below firmware
      3.3.7.7, the T8001, T8002, T8020 and T8023). They are None on a `1307` record (the
      HomeBase 3 family) and a `55000` record (a HomeBase 2 from 3.3.7.7), which carry no
      such status. Any 12-byte answer is the result and ends the query at once,
      `[0, 0, 0]` included, so there is no retry to build: a camera with no card, or one
      it cannot use, answers within milliseconds with `usable` False. The sizes and
      `used_percent` are None only for a total of 0 or less; a status that is not normal
      keeps its figures when the answer has a size (`[22, 8000, 3000]`: 62.5 % used,
      `state` `corrupted`, `usable` False). `[0, 0, 0]` reads `state` `normal` with
      `usable` False (no size), so key the sensor on `usable` together with `state`, never
      on `state` alone. This is a result, not an error: show it as the medium's state (a
      binary sensor "Local storage usable" from `usable`, and an enum sensor "Local
      storage" from `state`, `normal` only while `usable` is True), leave a size sensor
      unknown while its figure is None, and do not turn on the storage `problem` sensor or
      log an error for it. Name these sensors neutrally: the medium is an SD card on some
      models and a built-in eMMC on others (a T8170, a T8023). Only `DeviceTimeoutError`
      ("no SDINFO_EX answer within 15s") means the device did not answer.
    - The library sends each model the query the eufy app sends it: a HomeBase 2 gets
      its eMMC and disk totals (sizes in MB, no recordings or wear figures), a HomeBase
      mini (T8023) and the older small HomeBases their eMMC only, like a standalone
      camera. A T8024 raises `CommandUnsupportedError` without sending anything, and a
      station that refuses the query raises `CommandRejectedError` at its receipt
      (within 30 s). Treat both as "no storage figures from this station": stop polling
      it until the next setup rather than logging an error per poll.
    - Poll it on its own slow interval (about 30 min: disk use moves slowly) rather than
      in the parameter-dump coordinator, and apply `StorageChanged(station_sn, storage)`
      in between: the station pushes a new record when a format finishes, and whenever
      the app opens its storage screen. `station.storage` has the last record.
    - No format button: a format (11003) destroys every recording, and the library
      does not send it.
  - each camera or sensor: `SubDeviceState.battery`, `rssi` (Wi-Fi for cameras, sub-1 GHz
    for the motion sensor; `wifi_rssi` / `sub1g_rssi` if you need both), `firmware`.
    `battery` is None for a model whose thing description declares no `battery_value`
    (a siren, a keypad, most stations, a mains-powered camera): the eufy app shows no
    level for it, at most its low-battery flag. A lock without a camera that is its own
    station reports it in another parameter than one behind a station
    ([locks.md](../protocol/locks.md#battery-level)); `battery` covers both.
  - `SubDeviceState.kind` (`DeviceKind`) picks the platforms for a device.
  - `pir_event_ms` is the time of the sensor's last PIR event: fine for a "last motion"
    timestamp sensor, never for availability or "last seen". A quiet, healthy sensor
    keeps an old value, and so does a dead one.
  - **Charging and power manager** (cameras; each None when the block omits it, all
    *declared* from the vendor handlers, values live-read only). Build these and the
    battery sensor only where `station.has_battery(device_sn)` is not False: the eufy
    app shows no battery level for a model whose thing description lacks
    `battery_value`, of any kind (a mains-powered camera or a wired doorbell reports a
    charging field too; a siren's or keypad's block can carry a 1101 that is no level).
    False drops the rows, True keeps them; None for a model without a settings list or
    a serial of no known model:
    - `charging` / `solar_charging` (bool) from `power_source`, the raw param 2111
      code: 0/2 not charging, 1 USB, 3 AC, 4 built-in solar, 5 USB + built-in solar,
      6/8 external panel, 7/12 external + built-in, 20 a connected panel. A binary
      sensor "Charging" with
      `solar_charging` and `power_source` as attributes, or an enum sensor of the
      source; do not map a code outside that list to text.
    - `solar_intensity` (param 1309): raw solar input, 0 at night or without a panel;
      its scale is not known for every model, so a diagnostic number, not a percentage.
    - `battery_temperature` (°C, param 1138), and the app's power-manager figures since
      the last USB charge: `working_days`, `detected_events`, `recorded_events`
      (1191-1193). Diagnostic sensors; the counters only grow until the next USB charge.
      Positive counter changes also produce the library events
      `DetectedEventsCounted` (1192) and `RecordedEventsCounted` (1193); see
      [camera activity counters](../protocol/events.md#camera-activity-counters-observed-not-individual-detections)
      for their timing and limitations.
    - `siren_actions` (params 1509-1513): per `GuardMode`, a bitmask of the paired
      sirens the device's trigger sounds in that mode (bit = the siren's channel − 32 on a
      HomeBase 2, − 16 elsewhere; [commands.md § Mode
      actions](../protocol/commands.md#mode-actions-delays-and-schedule-app-writes-verified));
      attributes at most.
  - Sensor or siren: `low_battery` (param 1601) is the device's own low-battery flag, a
    battery binary sensor beside `battery` (or alone, where `has_battery` is False). It
    does not follow `has_battery`. For sensitivity, use the model's
    `sensor_motion_detection_sensitivity_level` setting, not `pir_sensitivity_raw`
    (1609), which is the raw parameter value.
  - `battery_voltage` (V) where `station.battery_voltage_support(device_sn).support`
    is not `Support.UNKNOWN`. Both conversions below are graded *reported*, based on
    multimeter readings on devices paired to a HomeBase 2 (see [§ Reported by
    users](../reference/hardware-verification.md#reported-by-users)).

    - T8970 siren: 2.56 V + 0.01 V per raw unit of param 1101. The eufy app shows
      neither voltage nor battery level. The conversion window excludes the encoding's
      floor (raw 0-3, 2.56-2.59 V), where a cell at or below 2.56 V cannot be expressed.
      A raw value below 4 means a cell below 2.6 V. Rechargeable Li-ion cells
      (3.6-4.2 V) read above the window.
    - T8910 motion sensor: 0.1 V per raw unit of param 1101. Six multimeter observations,
      including a battery replacement on the same sensor, support this interpretation.
      Although the model declares `battery_value`, the library excludes this voltage
      parameter from percentage readings. Its resolution is 0.1 V; the exact rounding
      and encoding limits remain unmeasured.

    Both conversions use a conservative 2.6-3.4 V window. `battery_voltage` is None
    outside that window or without the parameter; `battery_voltage_raw` retains a
    usable raw value even outside the window. The low-battery threshold has not been
    measured. Models without a recorded conversion keep both voltage fields None.

    Expose the existing diagnostic sensor (device class voltage, unit V, state class
    measurement), with `battery_voltage_raw` as an attribute, beside `low_battery`.
    Do not present the voltage as a battery percentage. Describe the conversion as
    based on contributor measurements.
  - `upgrading` (`SubDeviceState` param 1134; `StationState` 1133, or 1134 on a
    standalone device): True while a firmware update is being installed, the flag the
    eufy app's device card shows as upgrading (*declared*). The `update` entity's
    `in_progress`, not an entity of its own.
  - Station: `storage_status` (param 1135, raw) with `storage_ok` (the code grouped as
    the station model's handler groups it, the same grouping as the storage record's
    `status_group`; normal is the app's group 0), a diagnostic problem sensor;
    `subsystem_firmware` (5006-5012, version strings by param id, the subsystems
    unnamed): attributes on the station's `update` entity at most. `sd_info` (1102) is
    an undecoded integer: do not build an entity from it; disk figures come from
    `async_get_storage`.
  - **Availability** comes from three things, in this order: the coordinator's success,
    whether the device's block is in the dump at all, and **`SubDeviceState.online`**.
    Never from battery or signal, which a dead device keeps reporting unchanged.
  - **`SubDeviceState.online`** (param 1131) is the only field that separates a device
    that is still reporting from one the station merely remembers. The station keeps
    serving a departed device's last block for months: a departed T8910 kept quoting
    battery 30 % and -76 dBm for over a year, with `online` False.
    Bind `available` to it — `online is False` means unavailable; `None` means the block
    said nothing, which is not the same as offline, so treat it as available.
    `offline_code` carries the raw value when it is above 1: the app renders it as an
    offline reason but never names the codes, so show it as a diagnostic attribute at
    most, and do not map it to text.
  - The station's own reachability is not part of this: a `StationState` exists only
    because a dump arrived. Use `ConnectionChanged` for the station.
- **`update`** — firmware: `StationState.firmware` and `SubDeviceState.firmware`, which
  already fall back to the device's cloud record when the dump names none (a motion
  sensor reports no firmware in the dump). Prefer them over `CloudDevice.main_sw_version`,
  the cached device list's value, which goes stale between list refreshes (a station
  that updated since shows its old version there); for the station's second firmware,
  `StationState.sec_firmware` over `sec_sw_version` (sub-devices have no state value for
  it).
- **`camera`** — see [Camera images](#camera-images) and [Live streaming](#live-streaming) below.

### Settings per model

The settings of a model come from its file, as `settings_for` lists them before the
per-mode settings; a paired camera, doorbell or sensor adds 15 per-mode delays and actions:

| model | settings | writable | read-only |
|---|---|---|---|
| T8030 | 74 | 13 | 61 |
| T8160 | 104 | 33 | 71 |
| T8170 | 146 | 41 | 105 |
| T8910 | 11 | 2 | 9 |

Every model's keys, values, units and labels are listed in
[reference/devices.md](../reference/devices.md#settings).

For the integration this means:

- **Keys are the vendor's.** Each setting is a `(serial, key)` unique id with the vendor
  identifier as key; new models arrive with a library release, without an integration
  release.
- **Names and labels come from the library.** Name the entity from `setting.name` and
  show each value by its label; do not ship translations of vendor keys.
- **Import the types from the package root:** `Setting`, `SettingKind`, `SettingControl`,
  `SettingRole`, `SettingShown`, `SettingUnit`, `CommandOutcome` and `SettingsCoverage` are exported there; capability grades
  (`Capability`, `Support`, `profile_for_serial`), `MODE_ACTION_FLAGS`,
  `MODE_ACTION_LABELS`, `MODE_ACTION_INVERTED`, `MODE_ACTION_CLEARS` and `mode_action_on`
  from `eufy_home_security.devices`.
- **Grade a device by its product code:** `profile_for_serial(device.device_sn,
  device.product_code)` (`CloudDevice.product_code`: the cloud's `device_new_pn`, else the
  code the serial names), the code its settings, lock and garage data are read by. For a
  device the client listed it reads no package data on the event loop: discovery and both
  refreshes load that code's file and the serial's own in a worker thread. Any other code
  is a first read from disk; make it off the loop.

`setting.name` is the eufy app's own title where the app has one (`Clip length`,
`Intervals between triggers`, `Working mode` on a T8160), else a title made from the key;
both in sentence case, as HA names entities.
`setting.unit` is the unit the eufy app's screen shows for the value (seconds for
`video_clip_length` and `trigger_interval_time` on every model, none for the power-manager
counters), else the TD's; use it as the entity's unit of measurement.
`setting.meaning` (`SettingMeaning` or None) says what the value stands for; map device
classes from it with one table, never from keys (see
[Device classes from `meaning`](#device-classes-from-meaning)). `setting.variant_of` is the key of the setting the app
uses in this one's place on the same model (`record_resolution__v1` →
`record_resolution`, `nightvision_type` → `nightvision_type_new`), else `None`. Which
member of a group the app uses depends on the unit (its station, firmware and reported
values): `station.setting_in_use(key, device_sn)` is True for the member in use, False
for the others and None when the library cannot tell yet (no device list or state for
the device, or an input it lacks such as the account's country). Enable by default the
member in use and register the others disabled; on None, fall back to the primary. Ask
again after a firmware update (`DevicesChanged` with `firmware`) or a state change
(`StationStateChanged`): the answer can change; leave alone an entity the user changed.
A key not in `settings_for(device_sn)` raises `UnsupportedError`, as `setting()` does.
The firmware it compares is the device
list's, the country the one the library logs in with (which can differ from the
account's registered country), and a HomeBase 2-generation station's firmware is
compared as listed: see [models-schema.md § Variants](../reference/models-schema.md#variants)
for where this can differ from the app. A variant identical to its
primary in codec, domain, labels and control is not in the file at all
(`detection_sensitivity_test_mode` on a T8160): an entity registered under such a key has no
setting; remove it. A released key stays: where a release shipped it (the same key on
a T8170), it remains as a variant of its primary. `setting.advanced` marks a setting the
app puts behind a warning (`working_mode_value`: switching to Standard reduces the HomeBase's Wi-Fi range); register
it disabled by default and show `setting.note`, the warning, where the user enables it.
A readable setting that is not writable and has no control (`hb_keypad_is_password_set`,
a status the app only reads) is a sensor, not a switch.

**Settings a release drops.** A later release can drop a key (a variant folded into its
primary, a vendor property removed, a key the app offers a paired device only without a
parent). Ask the library instead of matching key patterns: for every stored setting
entity, at setup once the stations are built (after `async_discover()`),
`station.has_setting(key, device_sn)` (`device_sn` None for the station itself) says
whether the key is still a setting of that device here:

```python
for entry in entity_registry.entries_for_config_entry(entry_id):
    device_sn, key = parse_unique_id(entry.unique_id)  # the integration's own scheme
    if station.has_setting(key, device_sn) is False:
        entity_registry.async_remove(entry.entity_id)
```

- **True**: the key is in `settings_for(device_sn)`, the model's file in the device's
  context plus a paired device's per-mode delays and actions.
- **False**: the device's list is known and lacks the key: remove the entity.
- **None**: the list is unknown (a model without a settings file whose thing
  description is not listed yet, or no product code): keep the entity and ask again
  after the next discovery.

It covers settings only: a per-(mode, flag) switch is the integration's own key and
stays as long as `mode_action_flags` of the device (with `own_station=True` for a camera
that is its own station) names its flag.

#### Device classes from `meaning`

`setting.meaning` is set from the model's data where the eufy app reads the property as
one thing (a security sensor's card status, a timestamp, a time of day, a temperature),
else from `setting.unit` (a time unit: a duration; `%`: a percentage). One generic table
maps it; a setting with `meaning` None keeps the platform its `kind` and `control` give,
without a device class.

| `meaning` | kind | HA platform | device class | unit |
|---|---|---|---|---|
| `DURATION` | `RANGE` or `OTHER` | `number` / `sensor` (`OTHER`: `sensor`) | `duration` | `setting.unit` (`s`, `ms`) |
| `PERCENT` | `RANGE` | `number` / `sensor` | none | `%` |
| `TEMPERATURE` | `RANGE` | `number` / `sensor` | none | none: the scale (Celsius or Fahrenheit) is not known (`setting.unit` is None), so no temperature device class and no unit |
| `TIMESTAMP` | `STRING` | `sensor` | `timestamp` | value: integer milliseconds since the epoch (UTC); 0 or empty: none recorded (state unknown) |
| `TIME_OF_DAY` | `STRING` | `sensor` (a `time` entity once writable) | none | value `HH:MM` |
| `OPENING` | `BOOL` | `binary_sensor` | `door` (or `opening`) | — |
| `TAMPER` | `BOOL` | `binary_sensor` | `tamper` | — |
| `LOW_BATTERY` | `BOOL` | `binary_sensor` | `battery` | — |
| `MOISTURE` | `BOOL` | `binary_sensor` | `moisture` | — |
| `COLD` | `BOOL` | `binary_sensor` | `cold` | — |
| `SIREN_RINGING` | `BOOL` | `binary_sensor` | `sound` | — |
| `SMOKE` | `FLAGS` member | `binary_sensor` | `smoke` | — |
| `PROBLEM` | `FLAGS` member | `binary_sensor` | `problem` | — |
| `END_OF_LIFE` | `FLAGS` member | `binary_sensor` | `problem` | — |
| `MUTED` | `FLAGS` member | `binary_sensor` | none fits: the integration's choice | — |
| `TESTING` | `FLAGS` member | `binary_sensor` | none fits: the integration's choice | — |

The binary meanings (`devices.model_settings.BINARY_MEANINGS`) sit on `BOOL` settings
(`setting.meaning`) and on the members of a read-only `FLAGS` status
(`setting.flag_meanings`, member → meaning), `True` being the named state. A `FLAGS`
status gets one `binary_sensor` per distinct meaning of its members, not one per member:
several members can share one (a smoke sensor's `alarm` and `highAlarm` both mean smoke,
its two test members testing). Its state is
`setting.meaning_on(state.setting(key, device_sn=sn), meaning)` (`meaning` a
`SettingMeaning` or its value, `"smoke"`): True when any member of that meaning is on,
None (unknown) while the device has reported no value or text other than ASCII decimal
digits. Members without a meaning are left out.

A consumer table with one rule per `SettingMeaning` needs a row for each of `SMOKE`,
`PROBLEM`, `MUTED`, `END_OF_LIFE` and `TESTING`. Proposed device classes: `SMOKE` smoke,
`PROBLEM` and `END_OF_LIFE` problem (`LOW_BATTERY` keeps battery). Home Assistant has no
binary sensor device class for a silenced alarm or a running self-test, so `MUTED` and
`TESTING` are the integration's decision: a `binary_sensor` without a device class (a
table that marks a binary meaning by its class then needs another mark for these two),
or a class read loosely (`running` for `TESTING`).

**Smoke sensor (`sensor_smoke_status`, e.g. the Smoke Sensor E10).** A read-only `FLAGS`
status, read from parameter 1823, `role` `STATUS`, `shown` `CARD`. The eufy app's device
card shows one state of it, the first member on in the order `highAlarm`, `alarm`,
`trouble`, `battery`, `muting`, `endoflife` (else online); those members carry that state
as their meaning. `TESTING` on the two test members (`localTesting`, `remotingTesting`) is
the library's reading of the member names: no card shows them. The smoke `binary_sensor`
(device class `smoke`) is `setting.meaning_on(value, SettingMeaning.SMOKE)`, on for
`alarm` or `highAlarm`, as the app's cards show smoke. A station notify of 1823 moves the
value at once (a `ParamChanged`, then `StationStateChanged`). Declared from the eufy app,
not tested on hardware: whether a test press also sets `alarm` is not known.

#### One entity per writable setting: `setting.control`

`setting.control` (`SettingControl`, None when the library does not write the setting)
is the control to build, decided by the library from the vendor's codec; map it 1:1:

| `control` | kind | HA entity | value |
|---|---|---|---|
| `switch` | `BOOL` | `switch` | `setting.decode(raw)`; write `True`/`False` |
| `select` | `ENUM` | `select`, options = `setting.labels` in `values` order | the label of the value |
| `select` | `STRING` with `setting.domain` | `select`, options = `setting.values` (ids, no labels) | the id; write the id |
| `slider` | `RANGE` (≤ 200 steps) | `number`, `NumberMode.SLIDER`, min/max/step, `unit` | the number; numbered scales (`detection_sensitivity` 1–7, `ptz_turn_speed` 1–5) are ranges of the number the app shows |
| `box` | `RANGE` (more than 200 steps) | `number`, `NumberMode.BOX` | the number |
| `toggles` | `FLAGS` | one `switch` per member in `setting.flags`, named `setting.flag_label(member)` | on = `member in setting.decode_flags(raw)[0]`; write with `station.async_set_flag(key, member, on)` |
| `text` | `STRING` | `text` | the string |
| `object` | `OBJECT` | none of its own (a service or a related entity's attribute) | `setting.decode(raw)` is the object the device stores (a `dict` with snake_case members, as the model's handler stores it; a schedule's days are a bitmask); write the whole object back with one member changed: `station.async_set_setting(key, {**current, "enable": 1})`. An empty object, or one nested deeper than 32 levels, is refused (`ValueError`). The motion-light and ambient-light objects can carry the house's coordinates (`latitude`, `longtitude`), and a floodlight's dusk-to-dawn object (`ambient_light_schedule_sunset_to_sunrise`: `{enable, lat, lng}` written, `sun_rise` and `sun_set` added on read) is them (`lat`, `lng`): leave those members out of states and attributes (`redact_location(value)`); the logs mask them. A doorbell's MiniBase Chime list (`device_chime_minibase_chime_setting`) is not written this way (`writable` False, its `note` names the chime calls): use [MiniBase Chimes](#minibase-chimes); its read, `{"chimes": [...]}` without the owner id the doorbell stores beside it, names each chime by serial and MAC, which states and attributes should not show |

Follow `control` for durations too: the app draws the clip length and the retrigger
interval as sliders; `unit` (seconds) still sets the device class. `OTHER` settings have
no control: show them read-only at most.

**Time zone (`timezone_set`, domain `timezone`).** `values` are the IANA ids of the eufy
app's zone table (`devices.timezones`, 503 zones, all `zoneinfo` keys). A write takes
an id (`"Europe/Tallinn"`) and sends the device form `<POSIX rule>|1.<row>`; anything
else raises `ValueError` before sending. The value read is the id, or None while the
device holds a form the table does not place (a bare id or rule another client wrote):
show `unknown`. Verified on a T8170 (write, read-back, the camera clock follows); the
HomeBase reports no zone. HA's own time-zone pickers show IANA ids, so the options
need no labels; sort or filter them in the integration if wanted.

Two kinds of setting share one parameter with others, and the library writes them by
reading the current mask fresh and moving only their bits, so other features' bits are
kept. Do not write them from the coordinator's cached value:

- a `FLAGS` setting (`detection_type_set`: human, vehicle, pet, other motion;
  `switching_notification`): write one member with `async_set_flag`;
- a `BOOL` with `setting.bit` (`notification_ignore_switch`, the per-type
  notification switches `notification_ai_*_switch`): `async_set_setting(key, on)` as
  for any switch; it raises `CurrentValueUnknownError` (nothing sent) when the station
  does not report the current mask.

On a device that is its own station and whose dump never carried the mask, both start from
the last known one instead (the cloud's copy, a notify or the library's own write) and are
always sent. That one may be old: a change made in the app since can be undone.

### `applies_when`

Some settings only take effect while another setting holds a given value.
`setting.applies_when` is `(key, value)` for those, else `None`: the other setting's
key and its public value. On a T8160, `video_clip_length`, `trigger_interval_time` and
`motion_stop_end_early` apply only while `power_manager_mode` is `3` (custom recording).
It is a hint for display: show or enable the entity only in that state, or say so in its
description. It never blocks a read or a write.

### Grouping settings in a UI

Every setting belongs to exactly one section: `setting.section` is its id (never None),
`setting.section_info` its `SettingSection(id, heading, order, alarm_affecting)`. `SETTING_SECTIONS` lists
every section in display order; `setting_section(id)` looks one up (`UnsupportedError`
for an unknown id). All are exported from the package root.

| id | heading | order | alarm-affecting | holds |
|---|---|---|---|---|
| `picture` | Picture | 10 | | night vision, image, lights and indicator LEDs, watermark, orientation |
| `detection` | Detection | 20 | | motion, sound, radar and AI detection, zones, package guard, cross-camera tracking |
| `recording` | Recording | 30 | | recording and streaming quality, clip length, continuous recording, audio recording |
| `audio` | Audio | 40 | | microphone, speaker, two-way talk |
| `power` | Power | 50 | | power mode, power source, battery and solar |
| `ptz` | Pan & tilt | 60 | | pan/tilt speed, tracking, cruise, presets, gestures |
| `notifications` | Notifications | 70 | | push notifications, their types, intervals and snooze |
| `doorbell` | Doorbell & chime | 80 | | chimes, ringtones, quick and automatic responses |
| `alarm` | Alarm | 90 | yes | siren, alarm tone and volume, prompts, anti-theft, SOS |
| `modes` | Modes | 100 | yes | guard modes, keypad, and the per-mode delays and device actions |
| `storage` | Storage | 110 | | HomeBase, NAS, SD-card and cloud storage |
| `network` | Network | 120 | | Wi-Fi, bridges, the HomeBase link, HomeKit and streaming protocols |
| `system` | System | 130 | | name, time zone and format, working mode, firmware, device information |
| `other` | Other | 140 | | a setting no other section fits |

- **Build tabs or headings from `setting.section`, never from lists of keys.** A new model
  or a new setting arrives in its section with a library release.
- **Ids are stable across releases;** a later release may add a section at any `order`.
  Place sections by `order`, and treat an id the UI does not know like any other (its
  `heading` from `section_info`), so a newer library never hides settings.
- **Within a section** `settings_for()` already gives the display order: the eufy app's
  placement where it has one (`page`, `group`, `order`), then the name. A variant
  (`variant_of`) shares its primary's section and follows it; an `advanced` setting stays
  in its section, hidden by default.
- **Per-mode delays and actions** (`camera_action_*`, `doorbell_action_*`,
  `sensor_action_*`, `alarm_delay_*`, `leaving_delay_*`) are in `modes`
  (`MODES_SECTION`): a camera view skips that section rather than matching key patterns.
- **Confirm alarm-affecting settings.** `setting.alarm_affecting` is true for every
  setting of an alarm-affecting section (`alarm`, `modes`): a write sounds the HomeBase
  or camera (the alarm volume and tone play at once) or changes when and how the alarm
  sounds (siren, anti-theft, SOS, guard mode, keypad, per-mode delays and actions). Ask
  the user before sending one; the library does not prompt. The rule follows the
  section the settings-file generator gives each setting from the eufy app's page, so
  a new alarm setting is covered with the release that brings it.
- The same setting key can sit in different sections on different device kinds
  (`led_on_off`: `picture` on a camera, `system` on a HomeBase).
- A setting from a model without a settings file (see below) is in `other`.
- **What a frontend needs:** the whole layout per device, from one request: the
  sections in `SETTING_SECTIONS` order, each with its `heading` and the device's
  entities in `settings_for()` order. In Home Assistant that is a websocket command
  the integration registers (`websocket_api.async_register_command`, on the existing
  websocket), which the card or panel calls with `hass.callWS`. A UI takes sections,
  headings and order only from that layout and keeps no section table of its own.
- **An entity attribute is for templates only.** A `section` attribute with the id
  (kept out of the recorder) lets templates and automations filter entities by
  section; a card or panel does not read it, since it carries neither the heading
  nor the order.

### Models without a settings file

The bundled files cover 168 product codes. For any other code of the account,
`async_discover()` asks the cloud for its thing description, once on the first discovery
and again on every `async_discover(refresh=True)`, in the same request as every other
code. The request uses the cached cloud session and never logs in: without one, the
code stays unlisted until a later refresh. A re-key answer costs one key exchange on the
same session and one retry, as every cloud call. A failure is logged once (a key identity
the cloud still refuses at INFO, others at WARNING with the error's message) and never
fails discovery.

When the thing description arrives, `station.settings_for(device_sn)` lists the model's
properties with domain, labels, unit and default, all read-only: `writable` and
`readable` are False and `note` is `"not in bundled data"`. The domains the eufy app's
screens give some settings (a select in place of a bare number) come with the bundled model
files: a product listed only from its thing description keeps that description's domain. There is no codec, so the
state never reports a value and `async_set_setting` raises `UnsupportedError`. Offer
them as disabled diagnostic entities at most, or not at all. The listing is held in
memory only; after a restart it is back once discovery has run. A later library release
that bundles the model replaces it with writable settings under the same keys.

`eufy.model_status()` returns one `ModelStatus` per product code of the account (sync,
`()` before the first discovery): `state` is `"bundled"`, `"cloud-listed"` or
`"unknown"`, with `bundled_td_version` and `cloud_td_version`. `newer_vendor_data` is
True when the cloud's thing description is newer than the bundled file: the bundled data
stays in use, and the library logs it once at INFO. Put it in diagnostics, and raise a
repair issue at most for `"unknown"`.

### Station actions

Restart and sound/stop the alarm are calls on `Station`, not settings:

| call | does | refuses |
|---|---|---|
| `async_restart()` | reboots the station; returns after its answer | `config_support(StationFeature.RESTART)` is `UNKNOWN` |
| `async_trigger_alarm(seconds=30)` | sounds the station's siren (**alarm-affecting**) | `config_support(StationFeature.SOUND_ALARM)` is `UNKNOWN`; `ValueError` for seconds not in `SOUND_ALARM_SECONDS` (30) |
| `async_stop_alarm()` | stops the siren (**alarm-affecting**) | as the trigger, without the seconds |

Each returns `CommandOutcome.APPLIED` only once the station answered; a rejection raises
`CommandRejectedError`, an acknowledged command without an answer
`CommandNotAppliedError`. A refusal (`UnsupportedError`, naming the grade's reason)
comes before anything is sent.

Support per model is the station configuration support above
([§ Station configuration support](#station-configuration-support)): offer an action
only where `station.config_support(StationFeature.RESTART)` (or `SOUND_ALARM`) is not
`UNKNOWN`, behind a confirmation in the UI (both features are `alarm_affecting`), and
show the grade. After a restart the station's state is unavailable until the session
reconnects on its own (a `ConnectionChanged` reports the drop and the return); do not
retry the restart meanwhile. Wire formats:
[commands.md](../protocol/commands.md#station-actions-verified-t8030-declared-app).

### Motion Activity

React to motion must be enabled in the eufy app for local motion activity.
Push notifications are not required.
**[Reported by a contributor: T8910 behind HomeBase 2]**

Expose a Motion Activity event entity where
`station.motion_activity_support(device_sn).support` is not `Support.UNKNOWN`.
Subscribe to the library's `MotionActivity` event rather than tracking raw parameters
in the integration. `event_time_ms` is the reported motion timestamp; `observed_at` is
the library's observation time. This event is distinct from `SecurityEvent`,
`DetectedEventsCounted` and `RecordedEventsCounted`.

Motion Activity uses the reported last-motion timestamp from existing station
reads, parameter notifications and reports from the existing cloud device-list refresh. All
paths share the same baseline and deduplication. Reuse the integration's activity
polling interval without starting another polling task. A shorter interval can
reduce observation latency but increases station traffic.

The event represents the latest observed motion occurrence, not continuous occupancy
or a complete count of detections.

### Motion sensor walk-test mode

Models declaring both walk-test actions and `sensor_motion_trigger_time`
(T8910 and T90M0) declare support for the app's user test mode.
Entry and exit were tested by a contributor on T8910 behind HomeBase 2.

- `station.motion_test_mode_support(device_sn)` describes support.
- `station.motion_test_mode(device_sn)` returns the last reported state, or None
  before a usable notification.
- `await station.async_set_motion_test_mode(device_sn, True)` enters test mode.
- `await station.async_set_motion_test_mode(device_sn, False)` exits test mode.

Both operations require a fresh matching 1612 work-mode report. `timeout` covers the
connect, the send and that report: `DeviceTimeoutError` when it ran out before the command
went out, `CommandNotAppliedError` when no report followed the command. A sensor the cloud
lists on a channel above 50 cannot be sent the exit (`DeviceChannelError`, an
`UnsupportedError` and a `ValueError`; nothing was sent).
This confirmation has been reported on T8910 only.
Operation was tested in Disarmed, Home and Custom modes, independently of the
React to motion setting.

Walk-test mode is separate from normal motion event delivery. On the tested
T8910/HomeBase 2, the red LED flashed on movement during walk-test and ordinary
app motion notifications stopped, including in a mode with React to motion and
notifications enabled. The library does not change guard mode or its action
settings. Cached state is not a live query.

### Device sirens and the camera switch

A device's own siren or light (the eufy app's alarm button, live view and device
card) is a call on the station it is paired to, for every device the app offers one:

| call | does | refuses |
|---|---|---|
| `device_alarms(device_sn)` | the offered choices (`DeviceAlarm.SOUND`, `LIGHT`, `SOUND_AND_LIGHT`), empty when none | — |
| `device_alarm_default(device_sn)` | the choice the app preselects, None when none | — |
| `device_alarm_test(device_sn)` | whether its alarm is an accessory's short alarm test (`DeviceAlarms.alarm_test` by the model and connect type `device_alarms` reads), False where `device_alarms` is empty; no I/O | — |
| `async_trigger_device_alarm(device_sn, alarm=None)` | sounds `alarm` (default: the preselected one): 30 s on a camera, a siren accessory's alarm test (**alarm-affecting**) | `UnsupportedError` when the app offers the device no alarm, or not that choice |
| `async_stop_device_alarm(device_sn, alarm=None)` | stops it (**alarm-affecting**) | as the trigger |
| `device_alarm_on(device_sn)` | whether it is on (`True`/`False`), None before any report, where `device_alarms` is empty and for a paired device without a channel | — |

The choices and requests come from the model's handler per connect type (generated data,
[commands.md § Device siren](../protocol/commands.md#device-siren-declared-app)); graded
*declared (eufy app)*, not verified on hardware. Each returns `CommandOutcome.APPLIED`
only once the station answered or its alarm frame shows the alarm in the asked state;
otherwise as the station actions above. A serial that is neither the station nor paired to
it gets `()` / None and `UnsupportedError`, as does an int choice that is no
`DeviceAlarm`. For a siren entity per device: create it where `device_alarms(sn)` is not
empty, whatever the device's kind (cameras, sirens and sensors alike;
`device_alarm_test(sn)` marks the accessories whose alarm is the short test), `turn_on` →
trigger, `turn_off` → stop, offer the choices as tones, and take `is_on` from
`device_alarm_on(sn)`, refreshed on `DeviceAlarmChanged` and read again on (re)connect and
on `StationStateChanged` (a device list change can move a device's channel).

`DeviceAlarmChanged(station_sn, device_sn, on, alarm, event_type, alarm_test, at)` is
emitted once per transition, whoever sounded or stopped the alarm (this library, the
eufy app, a detection, a timeout, a disarm), and once more, still on, when a siren frame
takes over a running alarm test (below); the state is set before it is emitted.
`alarm` names the choice whose request sends the reported type (a manual alarm), None
for a detection's siren and when off. A device counts as off before its first report, so
the `[0, 0]` frames an arm or disarm sends emit nothing. The state comes from the frames
the eufy app reads (declared: eufy app, not verified on hardware):

- a device whose alarm request is 1202 (most cameras behind a HomeBase) or an
  accessory's 1826: the device-siren frame on its channel, as the app counts it down: on
  from an alarm type with time left, off from an off type with none, other frames
  ignored; an on state reads off by itself (`event_type` None) a little after its time
  left runs out without an end frame, also across a dropped session. A parameter dump
  does not count. On the channel of a model the app files as a sensor (the sirens and
  sensors with an alarm, `frames_read_by_type`) the time left is not read: an alarm type
  reads on (a siren an automation sounds, reported on a HomeBase 2: `event_type` 53,
  `alarm_test` False) until the off frame on its channel or about 27 s
  (`ACCESSORY_ALARM_WINDOW_S` plus the margin), and an off type reads off. An
  accessory's alarm test also reads on from the receipt of this library's start (`alarm`
  and `event_type` None, `alarm_test` True) until the station's off frame on its channel
  (the test ended), the stop's receipt, or 15 s (`ALARM_TEST_EXPIRY_S`). The stop's
  receipt ends only that test: an on state a siren frame set (an automation's alarm
  sounding the accessory) stays on. A siren frame on during a running test (a station
  alarm starting within the test's few seconds) takes the state over: it stays on and is
  announced again with `alarm_test` False and the frame's `event_type`; a test started
  while a frame holds the state on changes nothing;
- a device whose alarm request is 1201 (a HomeBase's own serial, most standalone
  devices, a few devices behind a station): the station's alarm tone, which is
  `alarming` and `AlarmChanged`, with their rules (no countdown); every such device of
  the station changes with it.

No `source` is given: a manual alarm from this library and from the eufy app send the
same request and are reported by the same frame. `alarm_test` is True only for a change
that comes from an accessory's alarm test this library sent (its receipts or its
expiry): show such an on state as "alarm test running" (an attribute, an icon), not as
"siren sounding". While the station is open the last event's `alarm_test` is the
current one: keep it from each event (an event with `on` unchanged and `alarm_test` False
is a station alarm taking the test over).

A HomeBase's own serial is its station siren: it offers sound only where the app's
choices all send the request of `async_trigger_alarm` (refused where that is); choices
that send the same requests are offered once (the app lists each; the library offers
one). Do not create a second siren entity for it; the existing station siren covers it.

Accessories come through the same calls, for every station the app's data names
(`DeviceAlarms.alarm_test`; per device `device_alarm_test(sn)`, the gate that tells an
accessory's test from a camera-style alarm such as the T870G's, whatever the device's
kind): they offer an alarm whose start is the accessory's alarm test (1826) and whose stop
is the one its handler sends, the manual stop (1871) for the T8970 siren and the T8920
water and freeze sensor, the device siren stop (61017) for the T90R0, T90G0 and T90S0.
**The siren entity of an accessory is a short test, not an alarm:** `turn_on` sounds the
app's alarm test of that accessory alone (about 5-6 s on a HomeBase 2 with a T8970,
reported by a contributor, not verified by us), once, with no duration; the station ends
it by itself. `turn_off` sends the accessory's stop, which ends only that test. Both calls
return `DELIVERED` on the station's receipt, the app's result for these requests: treat it
as success. A receipt with a non-zero code raises `CommandRejectedError`; an ACK without a
receipt raises `CommandNotAppliedError` (not confirmed: do not retry in a loop). Show the
entity's state from `device_alarm_on`, which covers the test as above.

An alarm the station runs (the HomeBase's alarm, a camera's alarm, a mode's or an
automation's alarm), even one that sounds the accessory, is not ended by the accessory's
stop. Offer the station's stop for it: `async_stop_alarm()` (the station siren entity's
`turn_off`), the camera's own `async_stop_device_alarm(camera_sn)` for a camera's alarm,
or a mode change ([commands.md § Device siren](../protocol/commands.md#device-siren-declared-app)).

**Managed alarm (opt-in).** For an accessory whose alarm is the short test
(`device_alarm_test(sn)` True), the library can repeat that test for a bounded time:

| call | does | raises |
|---|---|---|
| `async_start_managed_alarm(device_sn, duration, *, interval=3.0)` | sends the alarm test's start every `interval` s from the first (by the clock) while `duration` s run, then its stop once at the end; returns `ManagedAlarm(device_sn, duration, interval, started_at, ends_at)` once the first start was taken (**alarm-affecting**) | `ValueError` for `duration` outside (0, 180] s or `interval` outside [1.5, 10] s; `UnsupportedError` where `device_alarm_test(sn)` is False; `ManagedAlarmActiveError` while one runs on the station (any device); when it ended before its first start was taken (no event then): the first start's or the session's error (after one stop was tried), or `ManagedAlarmEndedError` (`reason` `stopped`, `duration` or `closed`) |
| `async_stop_managed_alarm(device_sn)` | ends it: no further start, the stop once; returns the stop's outcome, None when none of that device runs (nothing sent) | the stop's error (the managed alarm has ended anyway); `StationUnreachableError` when `async_close` ended it before that stop's result |
| `managed_alarm` | the running one (`ManagedAlarm`), None when none runs; no I/O | — |

**The sound stays intermittent.** Each test sounds a few seconds and a start during a
running test does not make it continuous: a user reported audible gaps at every spacing
from 1.5 to 6 s on a T8970 behind a HomeBase 2, every start and stop taken by the station,
the 3 s default as the compromise (reported by a user, not verified by us). Offer it as an
opt-in option of the accessory's siren entity, never as its default `turn_on`: an option
"repeat the alarm test" with a duration (`turn_on`'s `duration` when the option is set,
else a configured default, at most 180 s), and say in its description that the sound is
intermittent and that it is the app's alarm test repeated, not a sustained alarm.

One runs per station at a time, its requests sent one at a time by one task, and it never
changes the security mode. `duration` is a hard bound: no start is sent after it, a start
still waiting for its result then is given up, and the stop follows at the end; a start
slower than `interval` makes the run skip the start times it ran past instead of sending
them late. It ends after `duration`, on `async_stop_managed_alarm` or on the device's own
`async_stop_device_alarm` (the entity's `turn_off` ends it with the one stop), when a
start fails or the session goes down (one stop tried; nothing is resent or resumed after a
reconnect), when the start call is cancelled before it returns, and on `async_close` (no
stop sent). The stop tried after the session went down is sent like any request, so the
session may reconnect to send it: a reconnect right after a `FAILED` end is that stop, not
a resumed alarm. `ManagedAlarmChanged(station_sn, device_sn, on, reason, error, at)`
announces it on (after the first start was taken) and off once, after its final stop, with
`reason` `ManagedAlarmEnd.DURATION`, `STOPPED`, `FAILED` or `CLOSED` and `error` the error
that ended it (a start's, the session's) or the final stop's. One that ends before its
first start was taken is announced neither on nor off: the start call raises instead. It
is apart from `DeviceAlarmChanged`, which keeps reporting each test (on and off within the
run): show the entity's `is_on` from `managed_alarm` while one runs for its device, else
from `device_alarm_on`, and surface `FAILED` (a repair issue or a log line with the
error).

A camera's on/off switch is the setting `camera_on_off` (bool, `True` = on) on every
model whose handler writes it; write it with `async_set_setting("camera_on_off", on,
device_sn=…)`. The command and its polarity come from the model's file.

### Lights

`station.lights_for(device_sn)` (model level: `eufy_home_security.devices.lights_of(product_code,
connect, standalone=…)`) gives one `Light` per lamp of the eufy app's live view, in the
device's context as `settings_for` resolves it, `()` for a device without one. A lamp is
one of the app's lamp switches present on the model as a readable or writable bool:
`spotlight` (the main lamp of the live view and device card) and `zoom_spotlight` (a
track light's second lamp). A doorbell's `bottom_spotlight_switch` (whether its bottom
camera uses its fill light for night vision) is no lamp and stays an ordinary setting. The
"Light" products whose switch is neither readable nor writable have none. Each `Light`
carries:

| field | meaning |
|---|---|
| `id`, `name` | stable id (use it with the serial for the unique id), the app's title of the switch |
| `on_off`, `on_off_writable`, `on_off_readable` | the switch setting's key and what it allows in this context (a Wall Light Cam S100 behind a HomeBase reads its lamp but cannot switch it) |
| `brightness` | `LightBrightness` or None: `key`, `writable`, `readable`, `evidence` (the brightness write's grade: *verified* on a eufyCam 3 behind a HomeBase 3, else *declared (eufy app)*), the percent bounds `minimum`/`maximum`, and `step` for a range (its value is the percent) or `levels` (enum value → percent, Low/Medium/High = 40/70/100 on a eufyCam 3); `percent(value)` and `value_for(percent)` convert |
| `color_temp` | `LightColorTemperature` or None: a 0-100 range on the app's own scale; `kelvin` is None on every model, so offer no colour temperature in Kelvin and keep the setting as its own number |
| `enabled_by` | the master setting (`spotlight_status`); while it is off the app disables the lamp's control |
| `config` | the settings that configure the lamp (master, automatic lighting, schedule): keep them as their own entities |
| `keys` | the settings a light entity replaces: `on_off` and the brightness, variants included |
| `state_reported` | True where the switch is read from param 1400, the param the station's light frame `0x0578` updates: the read follows a lamp that changes by itself (observed on a eufyCam 3 behind a HomeBase 3: a lamp that went dark around a detection read off; after a write, the written value replaces the frame's 0 once the result arrives). False for another param or a switch that cannot be read: show an assumed state then |
| `evidence` | the on/off write's grade: *verified* only where it was written and read back on hardware for that model and context (eufyCam 3 behind a HomeBase 3, standalone Battery SoloCam), else *declared (eufy app)* |

For a `light` entity: create it where `on_off_writable`, with brightness where
`brightness.writable` (else on/off only). `turn_off` writes `on_off` False; `turn_on`
with a brightness writes `brightness.value_for(pct)` first and then `on_off` True when
the lamp is off: the app writes brightness on its own, writes no brightness of 1 or less
and turns the lamp off instead, so do the same for such a percent (`value_for` gives no
range value below 2). Read `is_on` from the `on_off` setting and the brightness through
`brightness.percent(value)`. The settings in `keys` stay in `settings_for` as well: hide
their own switch and number or select where the light covers them (a read-only brightness, as on a
T8L60 or a standalone T81A0, and both keys of a lamp with no light entity, as a T84A1 behind
a station, stay their own entities); the colour temperature
and `config` settings stay entities of their own. Writes go through `async_set_setting` as
for any setting.

### Locks

A device graded `Capability.LOCK` (*declared (eufy app)*: every bundled lock model whose
settings file names its lock-state parameter, see the [support
matrix](../reference/devices.md#locks-and-garage-doors); a smart safe has none) has a lock
state. Whether this client can also lock and unlock it is per unit:
`eufy.lock_control(device_sn)` answers from the lock's command route, firmware and cloud
record, without a session or network, with `writable`, `path` (`station` or `mqtt`),
`reason` (a text for the UI when not writable) and `guest`. A lock whose route is its
station's session is writable only while this client runs that station. A lock on the MQTT
path is writable exactly when `EufyMqttAccount` connects it (one rule for both,
[protocol/mqtt.md](../protocol/mqtt.md#which-devices)); `writable` does not follow the
account's connection, so it holds while the account starts or after a failed start, and a
command then raises `CommunicationError`. A lock paired to a station the inclusion leaves
out is writable on neither path. The lock grade follows the device's product code
(`CloudDevice.product_code`), the command route its serial, as the eufy app picks it: a
record that lists a lock's product code on another product's serial has a lock state but
no route (`reason` says so). Give the `lock` entity lock and unlock where `writable`,
and make it read-only otherwise. The answer follows the lock's firmware: re-read it after
a `DevicesChanged` whose `firmware` names the lock (a lock no built station serves gets
one keyed by its own serial, see [Refreshing on purpose](#refreshing-on-purpose)). The
account's connections are reported after `eufy.use_mqtt(account)` as
`MqttConnectionChanged(connected, device_sns)`, once per change of one login scope's
connection, naming exactly the locks whose connection changed (up: those the scope serves
now; down: those its last up named); a lock of another scope is not named. None is emitted
for the state the account already has when handed over, so read
`account.client_for(sn).connected` then. It is one half of an MQTT lock's availability (the
other is `eufy.device_online`, [below](#locks)): set the serials in `device_sns` to
`connected`, and leave the other locks as they are. Adding
or removing a lock of a scope reconnects that scope with a new certificate (its locks
`False`, then `True` within seconds), and a drop that reconnects within seconds also emits
`False` then `True`; a short grace before marking a lock unavailable is the integration's
choice, as for a station's `ConnectionChanged`.

`await eufy.async_lock(device_sn)` / `async_unlock(device_sn)` send the command over that
path and return the `LockState` once the lock reports the asked state, never on an
acknowledgement ([protocol/locks.md](../protocol/locks.md#commands)). Before sending they
raise `GuestAccessError` (the account is a guest of the lock), `UnsupportedError` (no
route the library sends, no member record for the lock in the cloud's device list, no
cloud user id before the first login, a member record, account name or public key the
command cannot be built from, which the message names without its value, or a lock paired
to a station the inclusion leaves out), `MqttAccountRequiredError` (an MQTT lock: call
`eufy.use_mqtt(account)` with the account's `EufyMqttAccount`), `CommunicationError`
(the account runs no connection for the lock now: not started, starting or stopped),
`ServedByOtherAccountError` (another account of this Home Assistant serves the lock,
`served_by` `other_account` below; `err.account` names it, None while no account holds
it) or `DeviceBusyError` (a command for that lock still waits). After sending they raise
`CommandRejectedError` (`err.code`; -151 is a refused sequence number),
`LockNotMovedError` (`err.state`: jammed or stopped between positions) or
`DeviceTimeoutError`. Every one of them imports from
`eufy_home_security` itself, as every library error does.

The command is always sent, also when the lock's reading already is the asked state: that
reading can be old (a cloud copy, a push, a station that missed a move by hand), so do not
skip the call on it in the integration either. For a lock that already is there: its
"already locked" (or "already unlocked") answer or a state report returns the state at
once; an accepted command after which it reports nothing returns the asked state after the
whole 30 s state wait, when its last report was that state, came in a push or over the
connection that is up now, and that connection held; otherwise the call raises
`DeviceTimeoutError`. So a state known only from the device list (`source` `cloud`, also
the kept state after a restart), or from an earlier connection (a lock woken for each
command), confirms nothing during the wait. Nor does a lock's own status report alone that
comes before its answer: the lock has to accept the command, and its refusal is raised
whatever it reported (a lock of the 1961 form answers through its station). After that timeout on the station path, the
client reads the device list once if the caller's `timeout` still has time. The asked
state is returned when that copy is dated after the command began and shows it; otherwise
the timeout stands. It always does behind a station that reports the lock's state (1912)
itself ([protocol/locks.md](../protocol/locks.md#commands)). A failed read raises the
timeout. On a lock that stays silent and whose cloud copy is still the old state, each such
command ends in `DeviceTimeoutError`, repeated ones too, until the lock is heard again. A
caller's `timeout` that leaves less than 30 s for the state wait turns the second case into
the third, so give it at least 75 s (95 s with room for a connect). A T8510 behind a T8021 was
reported to answer "already locked"; which of these another lock takes is not known.

Each wait is the app's: on the station path the connect, the lock's public key (a cloud
call, on the 1961 and 1930 forms) and the station's result come first, with no bound of
their own beyond the session's, then 20 s for the lock's answer; over MQTT up to 15 s for
the broker to take the command (a connection that is not up gets 10 s of them), then 20 s
for the answer; on both, then 30 s for the state. `timeout` caps the whole call, every
step above included, and each wait keeps its own default within it: `timeout=75` still
ends a lock that never answers after 20 s, and `timeout=5` ends any step after 5 s in all.
Run it as a task and let `LockStateChanged` drive the entity. Once the lock took the
command (its answer accepted it) the lock reads `locking` or `unlocking` (`source`
`command`) until a report ends the wait. When the call then fails (a timeout, a lost
connection) or is cancelled, the lock keeps reading `locking` or `unlocking` until its
next report taken, at most 30 s (the app's state wait) after the take, then its last
report again (with a `LockStateChanged`; `unknown`, `source` `command`, when nothing was
reported before, and `lock_state` gives that reading too). A refusing status report ends
it at once. A call cancelled before the lock took it leaves the reading as it was. A
command names the account's nickname as its sender, as the app does
(`eufy.cloud.display_name`: the e-mail's local part only when the account has none).
Declared from the eufy app, not tested on hardware.

`eufy.lock_state(device_sn)` gives the lock's one merged `LockReading`, whichever station
serves it or none (`station.lock_state(device_sn)` the same for a lock of that station;
None before anything was reported or a command was taken, and for a device that is no
lock; `UnsupportedError` for a device not listed): `state`, a `LockState`, `source` (`p2p`,
`notify`, `cloud`, `push` or `lock`, the lock's own status report, or `command`: locking or
unlocking while a command of this client the lock took is unconfirmed, below, and
`unknown` after such a command ended on a lock with nothing reported before it), `raw`
(the parameter's value, or the status report's code) or `event_type` (the push's), and
`observed_at` (epoch seconds the report or the take dates from; None for a cloud copy
without an upload time or that `unknown`). Each
report the reading takes emits `LockStateChanged(device_sn, state, source, station_sn,
raw, event_type, observed_at, changed)` on the client's stream, the first one included; `changed` is False
when the state repeats the previous reading's (another source, raw value or time). A
report the reading does not take (older, a repeated value) emits nothing, so the entity
needs no merging of its own: write the state from the event, or read `lock_state` on it.
The state is the lock-state code as the eufy app's lock controls read the lock's
`smart_lock_onoff_status`, or what a push about the lock sets:

| `LockState` | lock-state code (param 1912 behind a station, 6000 for a lock that is its own station) | push `event_type` | suggested HA lock state (the library's suggestion) |
|---|---|---|---|
| `initial` | 0 (nothing reported yet) | | unknown |
| `uncalibrated` / `calibrating` | 1 / 2 | | unknown |
| `unlocked` | 3 | an unlock event: 257-261, 269, 270, 530, 532, 538, 549, 550, 562 | unlocked |
| `locked` | 4 | a lock event: 262-268, 271, 531, 533, 551, 552, 561 | locked |
| `intermediate` | 5 (the bolt stopped between its positions; the app shows it as jammed) | | jammed |
| `unlocking` / `locking` | 6 / 7 | | unlocking / locking |
| `passage_mode` | 8 (held unlocked) | | unlocked |
| `privacy_mode` | 9 (locked against every key but the owner's) | | locked |
| `jammed` | | 517, 519 (mechanical fault) | jammed |
| `unknown` | any other code, a value that is no number, nothing reported | 516 (the lock went offline) | unknown |

A lock or unlock push also names how the lock was operated: `SecurityEvent.lock_method`
(`LockMethod`: `manual`, `automatic`, `passcode`, `fingerprint`, `app`, `keypad`,
`temporary_passcode`, `nfc`, `palm`, `face`, `matter`; None for a fault or offline push).
Read that field; the integration needs no eufy event-type numbers.

Every source feeds one reading per lock, the station's reports, pushes and the lock's own
status reports over its station or the MQTT broker alike, and the newest report wins, as
for the guard mode: a push is ignored when it is more than 300 s old, older than the last
push taken, or more than 30 s older than the lock's last status report or parameter report
(a push is dated by the lock's or the cloud's clock, a report by its arrival). A push of
another state than the lock's last status or parameter report, dated no later than it, may
be older or newer than it. It is shown, unless it says locked while that report says
otherwise (any state but locked, locking and privacy mode): then the lock keeps its state,
with no event. Until the reading takes its next report
(another push of the same kind leaves the order unknown too), such a push does not confirm
a command waiting for its state, nor does the shown state stand for a report the lock did
not send. A push dated before a command was sent does not end that command's wait either.
So on a lock whose clock runs behind and that sends no report of its own after a command, a
push confirms the command only once the 30 s state wait is over, and not at all
(`DeviceTimeoutError`, though the lock moved) when it is dated before the lock's last
report. The lock's own status report is always taken (a T8520 of the 1961 form or a T8530
sends one after a command and when it was turned by hand, as long as its station is
connected; a T8500 or T8510 after a command, and whether also when turned by hand is not
known; declared from the eufy app, not tested on hardware, though a T8510 was reported to
send the message); a parameter value is taken when it
differs from the lock's last value (the last status report's code included), and also when
it repeats but dates from after the push the state came from, or comes from the station
while the state is the device list's copy or the last value is a copy that was kept out
(until the next push or report taken). So the next dump after a push replaces it, but
never with a locked state after the push that calls a lock offline, as long as its station
lists it as offline too: the door can have been opened by hand since. `jammed`, which only
a push reports, lasts until the lock's next report
([events.md](../protocol/events.md#lock-pushes-declared-app)). A changed value from the
device list's copy is not taken when the cloud dates it more than 30 s
(`LOCK_REPORT_SLACK_SECONDS`) before the reading. One dated less than that before it
replaces only a locked, locking or privacy mode reading: an older copy never shows an
unlocked (or jammed, or unknown) lock as locked. The cost: a lock that was locked again
reads unlocked when the only word of it is a push or copy dated before the unlocked
reading, until its next report or a copy uploaded later. A copy without an upload time
never replaces a dated reading, and one undated or dated before a lock command still out
does not end that command. Keep `state` (and `raw`) as attributes when the entity maps
passage and privacy mode to unlocked and locked. A lock that no station of this client
serves has no `station.lock_state`; the client keeps its reading (`eufy.lock_state`) from
the device list's copy, pushes about it and, served through `use_mqtt`, its MQTT status
reports, with `LockStateChanged.station_sn` None (none for a lock another account serves:
`served_by` `other_account` below, nor for a lock paired to a station the inclusion leaves
out). The cached device list keeps such a lock's last reading taken as its lock-state
parameter (the fetched copy, or the newer push or MQTT status report written into it, as
the eufy app writes each status into its record), so after a warm start `eufy.lock_state`
reads it at once, an unlocked one also when a locked report dated later was known: `source`
`cloud`, `observed_at` the value's time (`jammed` reads `intermediate`, and the `unknown` of
an offline push `initial`, until a report dated after that push), and
`eufy.device_list_source` `"cache"` says the list is the cached one.
`async_start(p2p=True)` starts one fetch of the list beside the stations' start (not
awaited) when no list was fetched in this run, and the fetched copy replaces that state
unless the kept one is newer; the loop then refreshes it every `cloud_state_refresh`
seconds as it does a station's copy (also on an account without any station); an account
without such a lock or a station reached on demand fetches nothing more at start. A cache
written by an older version keeps no state for the lock: `lock_state` is None until that
fetch. A lock that is its own station takes its MQTT status reports into its station's
reading.

**Battery of a lock no station serves** (declared, eufy app; not checked on hardware). Such a
lock has no `SubDeviceState`, so the client keeps its level: `eufy.lock_battery(device_sn)`
gives a `LockBattery(level, source, observed_at)`, or None while the lock reported no level.
`level` is in %; `source` is `cloud` (the device list's copy, dated by the cloud's upload time
or None) or `lock` (the level the lock's MQTT status report names, dated by its arrival). A
report is always taken; a list copy is taken unless it is undated or dated before the
reading. A silent lock keeps its last level. Each changed level, the first included, emits
`LockBatteryChanged(device_sn, level, source, station_sn, observed_at)` with `station_sn`
None; a repeated one emits nothing. The cached device list keeps the last level, so a warm
start reads it at once (`source` `cloud`). A cache written by an older version keeps none
until the fetch at start. Nothing is polled and no lock is woken for it.

Build a battery sensor for each `mqtt` row of `eufy.unserved_devices` (below) where
`eufy.has_battery(device_sn)` is not False: the rule of `station.has_battery`, for every
listed device, whichever station serves it. `lock_battery` is None for a lock a built station
serves (read `SubDeviceState.battery` there) and for one another account serves;
`UnsupportedError` for a device not listed.

**Settings of a lock** (reported by a user on a T8520; no other lock's values were seen).
`eufy.lock_settings(device_sn)` gives the settings the device list names for a lock, whichever
station serves it, or none: a `LockSettings` with `auto_lock`, `auto_lock_seconds`,
`auto_lock_schedule`, `auto_lock_schedule_start` and `auto_lock_schedule_end` (`datetime.time`),
`one_touch_locking`, `wrong_try_protection`, `wrong_try_attempts`, `wrong_try_lockdown_seconds`,
`scramble_passcode`, `volume` (`LockVolume`: `off`, `low`, `medium`, `high`),
`notification_locked`, `notification_unlocked` and `observed_at` (the newest upload time the cloud
gives for them, or None). A field is None when the list does not name it or its value cannot be
read: build an entity only for a field that has a value, and show it as a read-only diagnostic.
Which ones were seen to follow a change is in
[protocol/locks.md](../protocol/locks.md#settings-in-the-device-list). One to know: the locked and
unlocked notification can both be on while the lock's main notification switch, which is not read,
is off.

Nothing is asked of the lock, so nothing wakes it, and a change made in the eufy app shows only
after the next device list: the regular one (`cloud_state_refresh`, an hour by default) or one the
user asks for, `await eufy.async_refresh_cloud_state()`, which had a change within about two
minutes. Each list that names other settings emits `LockSettingsChanged(device_sn, settings,
station_sn)` with all of them, the first reading included, also one from the cached list at start;
`station_sn` is None for a lock no station of this client serves. A list that names none of a lock's
settings leaves the last ones.

`lock_settings` is None for a device that is no lock, a lock that lists no such number, a lock
another account serves or the inclusion leaves out (as `lock_state`), and for a guest of the lock,
whom the eufy app shows none of them. After a warm start it is also None, until the first fetched
list, for a lock whose parameters the cache does not keep: one that is neither its own station nor
on the eufy app's on-demand list (a T85L1 behind a HomeBase; a T8520 or T8506 reads at once).
For one behind a station the start fetches no list of its own, so that can take a whole
`cloud_state_refresh`: add its entities when `LockSettingsChanged` comes, or call
`async_refresh_cloud_state()`. For one no station of this client serves the start fetches a list.
`UnsupportedError` for a device not listed. The values say when a door locks itself, so leave them
out of diagnostics: the account report names the fields only (`lock_settings`).

**Whether a lock is online** (declared, eufy app; one user's T85F1 was listed with
1140 `0`). `eufy.device_online(device_sn)` says whether eufy lists the lock as online,
by the eufy app's rule ([protocol/cloud.md](../protocol/cloud.md#online-status)), for
a lock this client holds no session to: an `mqtt` row of `eufy.unserved_devices` (below), a
lock paired to a station this client does not build, and a lock that is its own station
reached on demand. It gives an `OnlineReading(online, source, observed_at, code)` or None:

- `online` False: two device lists fetched at least 60 s apart had the lock offline, and the
  lock was not heard since. `code` is the reason its own status names (a value above 1 the app
  gives no text for; show it as an attribute at most).
- `online` True: the newest list has it online (`source` `cloud`), or the lock itself was
  heard after that list was asked for: a message over the broker (`mqtt`;
  [which ones](../protocol/mqtt.md#lock-commands)), a push it caused (`push`: an unlock,
  lock or jam, a ring, a person, motion or other detection;
  [which ones](../protocol/events.md#pushes-that-say-a-lock-is-online)) or a session
  with it (`session`): a lock on its own that answered the handshake, whether a command, a
  live view, a setting write or a parameter read connected it, also where no
  `ConnectionChanged` comes. That reads online at once and needs no second list, and a list
  fetched while the link is up does not call the lock offline. A push that ends an offline
  reading wakes nothing. A ring or detection is delivered after the `DeviceOnlineChanged`, so
  it finds the lock online. A push or status report that names the lock's state sets that
  state first, then the lock reads online.
- None: nothing tells. That is so until the first list fetched in this run or the lock is
  heard (the cached list is not read for it, and a client opened again after `async_close()`
  starts anew), when the list names no status, for a lock in outdoor mode, and for every
  device outside those three cases: a paired device's or camera's reachability is
  `SubDeviceState.online`, a station's `station.connected`. Treat None as available.

Each change emits `DeviceOnlineChanged(device_sn, online, source, observed_at, code)`, the
first reading and a change back to None (`online` None) included. A failed or throttled fetch
changes nothing.

A lock over MQTT is available when both signals say so, the reading and the broker connection
(`MqttConnectionChanged`, above), which stay separate: a lock with empty batteries leaves the
broker connection up, and a lost broker connection says nothing about the lock.

```python
@property
def available(self) -> bool:
    reading = self._eufy.device_online(self._device_sn)  # sync, no I/O
    listed_offline = reading is not None and not reading.online
    return self._broker_connected and not listed_offline
```

Write the state on `DeviceOnlineChanged` for the lock's serial and on `MqttConnectionChanged`.
A lock that needs no broker (its `lock_control` path is `station`) follows the reading alone.
**Home Assistant skips service calls to unavailable entities**: an automation's `lock.lock`
then does nothing and raises no error, so say so in the integration's documentation. The
library itself never refuses or delays a command because of the reading: `async_lock` is still
sent.

The reading costs no request while every such lock is online. Beyond the refresh every
`cloud_state_refresh` seconds the client fetches the list once 60 s after a first offline
status, every 15 minutes while a lock reads offline (for 6 hours per outage), and once on a
push that calls such a lock offline (event 516, at most one fetch per 10 minutes). Each of
these that brings a list starts the regular interval again; one that fails or is left out
leaves the regular refresh at its time. One timer serves every lock of the client, and such a
fetch is left out while no usable session is held or a hold-off runs (a session the cloud
ended early is renewed once, as by the regular refresh). So a day with one long outage has 25
extra fetches (42 in all instead of 24), each two requests plus one per house and login
region. Only a lock that keeps going offline costs more: at most 144 fetches a day for its
pushes, each with one confirming fetch. An account without such a lock makes none.

A lock that is its own station (a T8530, T8531, T8532, T85M0, T85M1 or T85V0 without a
HomeBase, for example) is reached on demand (`station.connects_on_demand`), as a battery
camera is: no session is held, `station.async_update()` does not wake it once it has a
state (a lock whose list entry carries no parameters at all has none, so each poll tries to
connect until one read succeeds), and its availability is `eufy.device_online` (above), which
its `SubDeviceState.online` and `offline_code` repeat, with a `StationStateChanged`. Its lock
state comes from pushes, its MQTT status reports where MQTT serves it, and the device
list's copy (at start and every `cloud_state_refresh` seconds); when the list has no lock
state for it, `lock_state` is None until one of the others gives one. The cached device
list keeps its last reading too, so a restart reads that one and not an older copy of the
cloud's. Its other events (a ring, a detection, a tamper alert) come only by push while it
sleeps, so run push for it. Lock and unlock on the `mqtt` path need no session. On the
`station` path (a T8530) the command wakes the lock first, which takes some seconds, as
does a settings write or a live view. A lock command is always sent, whatever the reading
says. A lock that accepts it and reports nothing is confirmed after the 30 s only by a push
or a report on the connection the command opened; with a reading from the cloud's copy or
kept over a restart the call raises `DeviceTimeoutError`, unless the one device-list read
after that timeout finds a copy dated after the command began that shows the asked state.
When a push was lost, the reading is as old as the cloud's copy, which the lock uploaded
last and the client fetches every `cloud_state_refresh` seconds.
`await eufy.async_refresh_cloud_state()` fetches that copy now, and
`station.async_update(wake=True)` reads the lock itself.

`eufy.unserved_devices` lists the devices of the last discovery's list that no built
station of this client serves, in list order, as `UnservedDevice(device, served_by)`
(`device` the `CloudDevice`); `()` before the first discovery and after `async_close()`.
`served_by` says what serves each one. The rules apply in this order: `other_account`,
then a station left out by the inclusion and its devices (`none`, an MQTT lock paired to
it or a skipped lock station it leaves out included), then `mqtt`, then `remote`, else
`none`:

| `served_by` | the device | entities from this entry |
|---|---|---|
| `other_account` | another account of the process serves it: it is a lock the `mqtt` row would take, paired to no station this entry's account holds, whose claim another account holds, with the station it is paired to or by itself (below); or any other device whose station (or itself) is in `eufy.stations_served_elsewhere` | none: that account's entry builds them. This client keeps no lock state for such a lock (`eufy.lock_state` None, no `LockStateChanged`), drops its pushes and refuses its commands with `ServedByOtherAccountError` |
| `mqtt` | a lock (graded `Capability.LOCK`) the MQTT selection serves ([protocol/mqtt.md](../protocol/mqtt.md#which-devices)) that is not in `skipped_devices`: a Wi-Fi lock without a P2P id, or one paired to a station that is not on the list, that another account holds without listing the lock (below), that the library does not build (WebRTC only without the WebRTC link, a P2P id that does not parse) or that is included as remote, or a lock that is itself a station included as remote; also a lock of the MQTT route that is its own station in `skipped_devices` as `rtc_unavailable`, `webrtc_only` or `bad_did` (a T8532 or T85M1 on its own from firmware 2.0.0.0 without the WebRTC link, say) that the inclusion does not leave out: the eufy app locks it without a station link | a `lock` entity on its own device (no station of this entry to link to), state from `eufy.lock_state` and `LockStateChanged` (`station_sn` None), a battery sensor from `eufy.lock_battery` and `LockBatteryChanged`, lock and unlock per `eufy.lock_control`; a command needs `eufy.use_mqtt(account)` with a running `EufyMqttAccount` (the `mqtt` extra), else it raises `MqttAccountRequiredError` |
| `remote` | its station (or itself) is included as remote (`eufy.remote_stations`) and it is no lock the `mqtt` row takes | as for the remote station's devices: cloud pushes only |
| `none` | nothing: any other device in `skipped_devices` (an MQTT device that is no lock, a chime, among them), or a station left out by the inclusion and its devices, or a skipped lock station of the `mqtt` row the inclusion leaves out | none. This client keeps no lock state for a lock paired to a station left out (`eufy.lock_state` None), and `eufy.lock_control` says it is not writable, so its commands raise `UnsupportedError` |

A lock paired to no station of the list (a Wi-Fi lock) that several accounts of one Home
Assistant list is claimed like a station (`StationClaims`, [§ A station that several
accounts can see](#a-station-that-several-accounts-can-see)): it reads `mqtt` on exactly
one entry's client and `other_account` on the others. A lock paired to a station goes with
that station when the account that holds the station's claim lists the lock too: that
entry serves it, whichever entry discovered first, and the lock's owner account does not
take it over. There the lock is one of the station's devices when the station is built,
and an `mqtt` row on its own device when the station is included as remote; an entry that
lists the lock but not the station, or does not build it (such as a station reached only
over WebRTC without the WebRTC link), reads `other_account`. When the station's account
does not list the lock (its HomeBase is shared to it without the lock), or nobody holds
the station's claim (or the lock has no station), the lock is claimed by itself: the owner
account's client (`CloudDevice.account_is_owner`) serves it, else the first to discover
it. That includes an entry that lists the station too while another entry holds the
station's claim: it reads `mqtt` for the lock and `other_account` for the station and its
other devices. Build the `lock` entity on the entry where `served_by` is `mqtt`, and start
that account's `EufyMqttAccount` for it; nothing on the others. A client that loses a lock
it holds by itself (to the owner's account, or to the station's account once its list
names the lock) reads `other_account` at once, and `on_change` asks for its reload. A
client that holds the lock with its station (built or remote) and loses the station to the
station's owner account keeps the station until its reload, as for any station ([§ A
station that several accounts can see](#a-station-that-several-accounts-can-see)), and
with it the lock: until then another entry may serve the lock too. When the serving entry
unloads or its device list no longer names the lock (or the station moves to an account
that does not list the lock), the waiting entries are asked to reload and the next
discovery hands the lock over. A lock that is its own station (a T8532 on its own, say)
that one entry builds (with the WebRTC link) and another skips goes to the entry that
builds the station, whichever discovered first and also against the owner's entry: the
skipping entry reads `other_account`, and `mqtt` again once that entry unloads. When the
building entry's account is a guest of the lock and the skipping one is not, the skipping
entry serves the lock instead and the guest's entry loses that device's station (its
camera and settings too); turn on the WebRTC option on the owner's entry to serve
everything there. A lock or unlock command over MQTT still waiting on the client that
loses the lock takes no more of the lock's reports and ends in `DeviceTimeoutError`,
though the lock may have moved; the reload that follows shows the lock's state on the
entry that serves it.

### Garage doors

A garage-door camera graded `Capability.GARAGE_DOOR` (*declared (eufy app)*, from its
settings file's `garage`: the garage-door cameras T8452 and T8453) drives up to two doors.
`station.garage_doors(device_sn)` gives one `GarageDoor` per door its unit reports a motor
or a sensor bound to: `door` (1 or 2, the app's doors A and B), `motor_bound`,
`sensor_bound`, `sensor_calibrated` and `state`, a `GarageDoorState` (`open`, `closed`,
`opening`, `closing`, `unknown`). Make one `cover` entity (device class `garage`) per door,
with open and close where `motor_bound`. Each change emits
`GarageDoorChanged(station_sn, device_sn, door, state, source)`: `source` `p2p`, `notify`,
`cloud` (the door-state parameter or the camera's door notify) or `command`.

`await station.async_open_garage_door(device_sn, door)` and `async_close_garage_door` send
the app's door command and **confirm by the door's report**: the door reads
`opening`/`closing` until the camera's next door notify for it (the camera reports no
movement; the app shows the same between its send and the report). That report ends the
wait, as it ends the app's, and the door reads the reported state at once: the asked state
returns, another one (the door stopped, reversed, or reads `unknown`) raises
`DoorNotMovedError` (`err.state`, `err.door`). A report of the camera's other door is shown
and the wait goes on. No report within `timeout` (default `GARAGE_CONFIRM_TIMEOUT`, 300 s,
the app's wait) raises `DeviceTimeoutError` and the door reads its last reported state
again; run the call as a task and let the events drive the entity. Each call first reads
the station's parameters, so the door's own state decides, not the cloud's copy or a report
from before a lost notify: a door that reads the asked state returns without a command.
When the read fails, no command is sent: `DoorStateReadError` (a `DeviceTimeoutError`) when
the station does not answer it, cannot be reached or the link goes down meanwhile, any
other connect failure (a `HandshakeError`, a cloud error of the key fetch) with its own
error. A plain `DeviceTimeoutError` or `StationUnreachableError` can follow a command that
went out, so catch `DoorStateReadError` first to tell the user that nothing was sent. An
answer without the door's state keeps the last known one (the device list's copy only where
it is dated after the camera's own last report). A door that a cancelled command still
moves (below) is not read first, so it can always be reversed. To reverse a moving door (a
close while the open still waits), cancel the running task first: a second command while
one waits raises `DeviceBusyError`. The cancelled call sends nothing; once the camera took
its command, the door keeps reading `opening`/`closing` (state and `GarageDoorChanged`)
until a report of that door or of a new state, at most `GARAGE_CONFIRM_TIMEOUT` (300 s)
after the take (then it reads its last report again, with a `GarageDoorChanged`, as the
app's wait ends), and meanwhile the next open or close of the door is sent even where its
last report is the asked state (a close after a cancelled open of a door last reported
closed). "Took" means the library has processed the camera's receipt: a call cancelled
before that, or in the same instant as the receipt arrives, leaves the door at its last
reported state. A reversing call can end on the cancelled command's own report (the door
notify of the open, say): it then raises `DoorNotMovedError` with that state while the door
may still reverse, so take the error as no final state and let the door's next report
(`GarageDoorChanged`) set the entity. A door in an `unknown` state raises
`DoorStateUnknownError` (an `UnsupportedError`), since open and close cannot be told apart:
pass `operate=True` for the app's operate command, which runs the motor whichever way it
moves the door (offer it as a separate button or confirm it, never as a plain open). A door
without a bound motor raises `UnsupportedError`, a second command while one waits on the
camera `DeviceBusyError`, a refused command `CommandRejectedError`.

### MiniBase Chimes

`station.chimes_for(doorbell_sn)` gives one `MiniBaseChime` per chime the eufy app's
MiniBase Chime screen lists for the doorbell, `()` for a device without the chime list
(`device_chime_minibase_chime_setting`: T8213, T8214, T8214C, T8215, T8217, T8223, T8224,
T8531, T8532, T85M0, T85M1, T85V0). The screen lists the chimes the account owns (it
searches the whole device list of the account, every station's: serials of the T8023
MiniBase Chime, T8024 Repeater, T8026 Wi-Fi Doorbell Chime 2 and T8028 eufy Doorbell Chime
mini; a T8215 leaves out the T8028), in serial order. Each carries:

| field | meaning |
|---|---|
| `doorbell_sn`, `chime_sn` | the pair that identifies it: unique id `<doorbell_sn>_<chime_sn>`; neither belongs in a state or attribute |
| `name`, `product_code` | the chime's device name (entity name `<name> ringtone`), its product |
| `enabled` | whether the chime rings for this doorbell; None before the doorbell reported its list |
| `tone`, `tones`, `tone_label` | the ringtone, a key of `tones` (`CHIME_TONES`: 0 Default, 1 Silent, 2 Beacon, 3 Chord, 4 Christmas, 5 Circuit, 6 Clock, 7 Ding, 8 Hillside, 9 Presto); None before the report or for a stored value outside them |
| `volume`, `volume_min`, `volume_max` | the volume, 1–26 (1–100 on a T8026 or T8028); None before the report |
| `stored` | whether the doorbell holds an entry for it; without one the values are the screen's starting values (off, tone 0, half the range) |
| `writable` | False for a T8026 or T8028, which the app writes through its repeater first, a path the library does not send: show it read-only |
| `evidence` | *declared (eufy app)*, not tested on hardware |

Per chime with `writable`: one `select` (`<name> ringtone`, options the ten labels, a
translation key per value 0–9) written with `station.async_set_chime_tone(doorbell_sn,
chime_sn, tone)`; optionally a `number` (slider `volume_min`..`volume_max`,
`async_set_chime_volume`) and a `switch` (`async_set_chime_enabled`). Each call returns
the chime's new descriptor. Rebuild the values from `chimes_for` on `StationStateChanged`:
every change of the list (a dump, a notify, a write) is followed by one. A chime that
appears or leaves (the account's device list changes) shows in the next `chimes_for`
after the client's device-list refresh. No serial, MAC or owner id in states or
attributes.

Each write reads the doorbell's list fresh, changes that one chime as the app's screen
does (see `docs/protocol/commands.md` § MiniBase Chime list) and writes the whole list;
writes to one doorbell run one after the other. `ValueError` for a tone or volume outside
the choices or a switch that is not a bool, `UnsupportedError` for a doorbell without the
list, a chime it does not list or a repeater chime, all before anything is sent;
`ChimeLimitError` (`limit`; an `UnsupportedError`) for switching on a chime past the
doorbell's limit (a T8217 takes 7), checked on the fresh list before anything is written;
`CurrentValueUnknownError` (nothing sent) when the list cannot be read first, and
`CommandNotAppliedError` when, for a write the doorbell only took, a fresh read does not show the chime's written switch, volume and tone. The
generic `async_set_setting` refuses the chime list.

### Camera images

A camera has three image sources, described as data in `IMAGE_SOURCES`
(`ImageSourceInfo`: `high_resolution`, `content_type`, `wakes_camera`,
`needs_recording`, `needs_media`, `typical_seconds`, `support`). Build the option labels
and descriptions from it rather than restating them, and offer for a camera only the
sources `station.image_sources(device_sn)` lists: a standalone device has no
`TRIGGER_FRAME`, a camera without a live open no `LIVE`, and a station whose session
carries no media (a WebRTC station link) no `TRIGGER_FRAME`. Another
source raises `UnsupportedError` before anything is sent.

| `ImageSource` | what | size | camera | typical |
|---|---|---|---|---|
| `THUMBNAIL` | the still the station stored with the event (`image/jpeg`) | 640×360 | stays asleep | about 0.4 s |
| `TRIGGER_FRAME` | the first keyframe of the event's recording (`video/hevc` or `video/h264`) | the recording's resolution: 3840×2160 on a T8160 | stays asleep | about 1–1.5 s, plus the decode |
| `LIVE` | a keyframe of the live stream now (`video/hevc` or `video/h264`) | 3840×2160 on a T8160; none over a WebRTC live call (declared, see [Which cameras stream](#which-cameras-stream)) | **wakes a battery camera** | a few seconds (the camera wakes first) |

Two calls, each returning a `CameraImage(source, device_sn, data, content_type,
record_id, recorded_at, started_at, preset, width, height, codec)`, with `is_jpeg` and
`high_resolution` (`width`/`height`: a live keyframe's picture size, None for the other
sources; `preset`: the slot of a preset image, else None):

- **For a detection:** `await station.async_event_image(event, source)`. `THUMBNAIL`
  is `async_event_thumbnail` (the bound path, else the history row by `record_id`);
  `TRIGGER_FRAME` is `async_event_trigger_frame` (a short-lived second session, so
  arming and polls are never delayed); `LIVE` wakes the event's camera. Each source
  fails on its own, so "the thumbnail at once, then HD" is two calls.
  For a later keyframe than the first, call
  `async_event_trigger_frame(event, keyframe_number=n)`, which returns the bytes.
  A shorter recording gives its last keyframe.
- **On demand, without a detection:** `await station.async_camera_image(device_sn,
  source, days=7)`. `THUMBNAIL` and `TRIGGER_FRAME` come from the camera's newest
  recorded event in the history (today in the station's time zone, then back day by
  day), with the camera asleep:
  this gives an HD image at setup, after a restart, or from a "refresh image" button,
  without spending battery. `record_id` and `recorded_at` say which event it shows;
  `RecordNotFoundError` when there is none in the window (for example after a format).
  `LIVE` takes a live keyframe.
- **When it was recorded:** `started_at` is the recording's start as an aware time (at a
  fixed UTC offset), to show or to compare with other times; `recorded_at` is the
  station's own text, without an offset. The start is read in the history row's own
  offset, else (a row without one, a standalone camera's still) in the station's zone
  (`async_device_zone`), else in the host's: also where the zone cannot be read, which
  never fails an image. In the hour a clock set back repeats, a time without an offset is
  the first pass. `recorded_at` and `started_at` are None for a live image and for a
  detection's (`async_event_image`: use the event's own time), `started_at` also where the
  text is no time.
- **For a cloud push that names a picture of its own:** `await
  eufy.async_push_image(event)` when `event.picture_sources` is not empty, returning a
  `PushImage(source, device_sn, data, content_type, face_id)` (`PushPictureSource.FACE`:
  the cloud's face crop of a person push, `PIC_URL`: the push's own picture). This is
  the only picture a HomeBase 2 person push has: its station path is not on the push,
  and the camera stays asleep. The library decodes the eufy-obfuscated V1/V2 pictures
  itself; `VideoEncryptedPictureError` (an `UnsupportedError`) means the account's
  Video Encryption protects the picture, which no client but the eufy app can show:
  keep the previous image (the station's thumbnail calls raise the same error, see
  below). See [events.md](../protocol/events.md#push-pictures).
- **`LIVE` shows the camera asked for** on a station with several cameras (the live
  open names the channel in its subheader). A live stream
  whose frames come from another camera raises `ProtocolError` rather than returning
  that camera's view. No workaround is needed in the integration.

**Suggested configuration** (Configure options; the defaults cost no battery):

| option | values | behaviour |
|---|---|---|
| Camera image | **HD from the recording** (default) | on a detection: `THUMBNAIL`, then `TRIGGER_FRAME` replaces it once decoded; at setup: `async_camera_image(device_sn, TRIGGER_FRAME)` |
| | Fast thumbnail only | `THUMBNAIL` for detections and at setup; no playback, no ffmpeg |
| | HD only | `TRIGGER_FRAME` only (no low-resolution image in between) |
| HD image size | original (default) / 1920 wide | the ffmpeg scale below; the camera entity still scales on request |
| Live image when there is none | off (default) / on | `LIVE`, at most once per camera per 300 s: it wakes a battery camera |

A "refresh image" button per camera calls `async_camera_image(device_sn, <the chosen
HD or thumbnail source>)` and never `LIVE` unless the live option is on. A press costs
one history listing per day back to the camera's newest recording, then one still fetch
or one playback; on a standalone camera a thumbnail press is its event-count query and
one still fetch instead, with no history listing. Each day's query uses verb 10011 on
the app's HomeBase 3 group (T8030, T8025, T8040 MindBase, T8N00, T9000 and T7000 NVR E5)
and 10017 on other hubs (a HomeBase 2, a Wi-Fi Bridge & Doorbell Chime, a MiniBase
Chime). On a HomeBase 2 the query names the camera in `device_info`, the library's own
choice: a camera filter *reported* by a user, which the app's camera screens do not
send. Other hubs ask for every device's rows, as the app's camera screens do; the
library picks the camera's rows from every answer. If a HomeBase 2 answers a camera
query with another device's row, the library logs a WARNING and asks that station
station-wide from then on (the day in progress is read again), until the client builds
the station again. Rows come newest first, so the page holding the camera's newest
usable row is the last one asked; on a station-wide query, pages of other devices' newer
rows cost more. A day without a usable row of the camera is read whole. On a HomeBase 2
a two-day scan took 11 pages / 13.5 s station-wide against 3 pages / 5.5 s with the
camera named ([reported by
users](../reference/hardware-verification.md#reported-by-users)); a HomeBase 3 on
firmware 3.8.9.4 (one station) ignored it
([commands.md](../protocol/commands.md#event-database-1306-verified), *Camera filter on
a HomeBase 2*).

**Decoding a keyframe to JPEG stays in the integration** (Home Assistant ships ffmpeg;
the library has no native dependencies). Pipe `data` into ffmpeg with the image's codec
as the input format (`-f {image.codec}`: `hevc` or `h264`, see
[Video codecs](#video-codecs)):

```
ffmpeg -hide_banner -loglevel error -f <codec> -i pipe:0 -frames:v 1 [-vf scale=1920:-2] -q:v 2 -f image2 -c:v mjpeg pipe:1
```

Check that the output starts with `FF D8`, bound the run (about 20 s), and keep the
previous image on any failure. Never serve `video/hevc` or `video/h264` as the camera
image.

**Other rules:**
- **Offer what `station.image_sources(device_sn)` lists.** Behind a station reached
  over P2P it is all three, behind a station served over WebRTC `THUMBNAIL` and `LIVE` (its
  link carries no media, the live image rides a live call); a standalone camera (T8170)
  lists no recordings, so it offers `THUMBNAIL` (its newest event still, through the
  event-count query) and `LIVE`, and `TRIGGER_FRAME` raises `UnsupportedError` at once.
  Its history listing is graded per verb: 10011 measured unanswered on a standalone
  T8170 (verification log, *T8170 event history and stills*); the verb the app sends it
  and every station outside the HomeBase 3 group, 10017 (`history_query_verb`), is
  declared from the app, answered by a HomeBase 2 and not observed on a standalone
  camera. An unanswered 10017 query ends after one resend with `DeviceTimeoutError`, a
  reply without rows ends the listing empty; `THUMBNAIL` stays a standalone camera's
  only still until a log shows 10017 rows. Its stills come in the V1
  `eufysecurity` format, which the library decodes: the integration gets a JPEG.
  `LIVE` is listed only where the library sends the camera a live open: not where the
  open is refused (`live_support` is then `UNKNOWN` with the reason), such as a camera
  the app streams over WebRTC where the library opens no WebRTC live call for it.
- **A standalone camera's detection** (cloud push only, no path or record):
  `async_event_image(event, THUMBNAIL)` wakes it, reads its newest still and returns it
  only when the still's time lies within `STANDALONE_STILL_WINDOW` (15 s before to 30 s
  after) of the detection, read in the camera's own `timezone_set` (else its cloud
  entry's `time_zone`, else the host's zone). Otherwise `StillNotWrittenError` when the
  newest still is older, or lies more than 2 s before the detection and may be an earlier
  one's: the detection is less than 12 s old by the host's clock, or the still was
  already returned for an earlier detection it lies nearer to (retry later; `offset` is
  the still's time minus the detection's), a plain `RecordNotFoundError` when a later
  detection's still replaced it or there is no dated still (give up). On a T8170 the
  still was named 2 s after the trigger and the call took 2.5 s (one sample). On a T8417
  a user measured names 8 to 12 s before the detection. Looked at every 20 s or so, the
  still was found about 20 s after the motion for 62 of 68, after 43 s for 5 and after 66
  s for one, so a single retry misses a few. Each try wakes a battery camera: bound them.
  A host clock that runs behind delays a still named well before the detection, and
  refuses it when it is further behind than the retries reach; one that runs ahead
  shortens the 12 s, so an earlier detection's picture can be shown.
- **A standalone camera's database is not ready:** a `THUMBNAIL` request
  through `async_camera_image`, or through `async_event_thumbnail` without a
  bound still path, retries the event-count query for up to 15 s by default
  (or the supplied event thumbnail timeout). If no rows arrive, it raises
  `DeviceTimeoutError` rather than reporting that there is no still. Other
  commands to that camera wait while the query is in progress.
- **A standalone camera's HD image:** a woken T8170 climbs 1280×720 → 1920×1080 →
  2880×1616 over about 8.5 s, so a plain `LIVE` image is its first rung (1280×720 in
  5.2 s). `async_event_image(event, LIVE, full_resolution=True)` (also on
  `async_camera_image`) holds the stream until the size stops changing
  (`SETTLE_STANDALONE`, at most `FULL_RESOLUTION_TIMEOUT` = 30 s after the first
  keyframe) and returns the largest size's keyframe: 2880×1616 in 16.8–17.0 s on a T8170
  (two cold wakes), the camera awake meanwhile. Behind a station `SETTLE_STATION`
  applies. `TRIGGER_FRAME` of a standalone event raises `UnsupportedError` before
  anything is sent: the camera did not play its own recording (verification log,
  *T8170 recording playback*).
- A thumbnail the account's Video Encryption protects (a V8 still) raises
  `VideoEncryptedPictureError`, an `UnsupportedError`, from both calls: no client but
  the eufy app can show it. Keep the previous image, tell the user that the eufy app's
  Video Encryption (Local Advanced Encryption) protects the camera's event pictures,
  and offer the live image. Any other thumbnail that is still not a JPEG (a V1 or V2
  still that did not decode, unknown bytes) raises a plain `UnsupportedError`. The
  lower-level `async_fetch_still` and `async_event_thumbnail` return the still labelled
  instead (`still.format is StillFormat.V8`).
- `StillNotWrittenError` from a detection's thumbnail right after the push is normal: in
  one sample the event's history row was missing 3.8 s after the trigger and present
  (with its `thumb_path`) 42 s after. Show the trigger frame meanwhile, and retry the thumbnail
  once, later, not in a loop.
- Calls queue per station (one short-lived session at a time). Pass `wait=True` to a
  live `async_snapshot` when requests can overlap. A still fetch that times out can be
  retried; its late reply is never served as the next image.
- A live image never returns a stale frame: a battery camera woken again may first
  replay its previous stream's last keyframe (minutes old), so the library takes the
  fresh one that follows. Show `LIVE` images as they come.

### Live streaming

A camera's live video reaches Home Assistant as **MPEG-TS over HTTP**. That one URL
feeds both of HA's consumers — the `stream` component (HLS, recording, snapshots) and
go2rtc (WebRTC) — and neither decodes video, so the camera's own video (HEVC or H.264,
see [Video codecs](#video-codecs)) travels to the browser untouched.

**Nothing on the HA host decodes or re-encodes video, and that is not an optimisation.**
A typical HA host cannot do it: on an RK3328 board, decoding one 4K HEVC stream alone
measured **0.58× realtime** with all four cores saturated, while remuxing the same
stream costs about **2 % of one core**. Any design that decodes video on the host is
unusable on small hardware. Audio is passed through too; only WebRTC needs a transcode
(see *Audio*, below).

#### Which cameras stream

Ask the station: `station.live_support(device_sn)` returns an `Evidence` whose `support`
is `VERIFIED` (proven on hardware), `DECLARED` (the library sends the open the device's
own handler in the eufy app sends, under this station) or `UNKNOWN` (no open recorded, an
open the library does not implement, or a device the eufy app streams over WebRTC;
`source` says which). Offer a stream entity for anything but `UNKNOWN`. It depends on the
station and the firmware as well as the model: a Wi-Fi camera linked to a HomeBase is
opened differently from the same camera on its own, the library implements only some of
those opens, and the app streams some devices over WebRTC from a firmware on (most T8170
units on their own from 3.4.0.0; `station.app_uses_webrtc(device_sn)` evaluates the app's
rule), which the library does not implement, except the live view of a camera behind a
HomeBase 3, T8025, T9000, T8N00, T7000 or T8040, or on its own, whose handler's open and
stop the library builds (the T8215, the T8223/T8224 doorbells and others; the library
sends each on the WebRTC call the eufy app picks: the live call or the station's data
call, opened beside it on the same login): with `EufySecurity(..., rtc=True)` and the
`rtc` extra that one is `DECLARED` and `async_open_live` returns a `RtcLiveStream`
(iterate and close it as the P2P `MediaStream`; type hints take
`eufy_home_security.LiveStream`, the protocol both satisfy; the client's close ends it,
no live stop sent). Users report a picture from a T8215 and a T8223 behind a HomeBase 3,
no other model there yet, and from cameras behind a T9000 and a T8N00
([hardware-verification.md § Reported by
users](../reference/hardware-verification.md#reported-by-users)); none yet from a device
on its own. The stream carries the camera's AAC-LC as `MediaKind.AUDIO` frames between
the video frames, as a P2P stream does (declared; a camera that sends AAC-ELD has no
sound), so a `StreamBroadcast` needs no other option for it. Code that iterates the
stream itself checks `frame.kind`. A WebRTC live view is not authenticated: someone on
the network path can watch parts of it and replace the picture. That path may include
eufy's relay server, also for a station on the same LAN ([rtc-signaling.md § Direct or
relayed](../protocol/rtc-signaling.md#direct-or-relayed)). Do
not base a security decision on it, and say both where the user turns the option on
([rtc-signaling.md § Media plane](../protocol/rtc-signaling.md#media-plane)). Its live
image (`ImageSource.LIVE`, declared) is the next keyframe of the newest live view open on
that camera (no second call), else a fresh keyframe of a live call opened for the image
and ended after it, which wakes a battery camera as a P2P live image does; that image has
no `width` or `height`. A live snapshot (`async_snapshot` without `recording`) is that
keyframe too, as the eufy app's live player takes its snapshot from the call. A live image
never places a call beside a live view of that camera: an image asked while a view opens
takes its keyframe from that view, and a view asked while an image's own call runs opens
after that call ends (a few seconds; `RTC_IMAGE_CALL_WAIT`, 310 s, at most, then
`DeviceTimeoutError`). The image's own call ends at `RTC_IMAGE_CALL_TIMEOUT` (290 s)
without a keyframe, and one live image takes
`eufy_home_security.station.RTC_LIVE_IMAGE_TIMEOUT` (580 s) at most from the ask to its
image or `DeviceTimeoutError`, its waits for views, taps and own call together (also where
views keep ending before their keyframe): cap a live image job with that one name. Unlike
a P2P live snapshot, a live snapshot of such a camera is a capture as the
`LIVE` image is: it joins a `LIVE` image running for that camera, emits
`CameraBusyChanged`, makes PTZ commands and preset captures raise `DeviceBusyError` while
it runs, and a caller's cancel does not stop it (a live view asked meanwhile waits for its
own call), so cap it with `RTC_LIVE_IMAGE_TIMEOUT` too, not with a P2P snapshot's cap. A
view's wait for an image's call and the image's own bound end once that call has closed
its connection after the hang-up: closing a TURN allocation on an unreachable TURN server
can take 30 s and more, which neither bound covers (the view then raises
`DeviceTimeoutError` although the call ends later). `station.live_route(device_sn)` says
how the library carries a device's live stream (`LiveRoute.P2P`, `RTC_CALL` on a live
call, `NONE`); use it rather than `app_uses_webrtc`, which is the app's route. The eufy
app runs one WebRTC live player per station (opening one releases the previous), so it
never places two live calls to one station at once; whether a station takes more than one
is not measured. Behind a HomeBase 3 or T8025 two live views of one
camera still place two calls; behind a T9000, T8N00, T7000 or T8040, and
to a device on its own, the library keeps to one live call, and another
open raises `LiveCallBusyError` ([rtc-signaling.md § Behind a WebRTC-only
station](../protocol/rtc-signaling.md#behind-a-webrtc-only-station-app)).
Where the stop or the open rides the data call, the open places that call
first and fails with its error (as a live call's below); closing the last
stream that needs it hangs it up. A stream closed while its data call is
down sends no stop. That is a library bound: the close never places a data
call, so it stays within the stop's 5 s bound; the station ends the
camera's stream only when it drops the ended live call. On a device on its
own the data call is its session's: it stays up after the stream, and a
lost one is placed again by itself, so a stream closed once it is back
sends its stop there. An open waits up to 20 s for its answer or its first
picture, or on the data call 15 s for its answer (a T8223 or T8224 behind a
T8025, or on its own up to firmware 3.3.7.5 or 3.4.7.5, whose open rides
it), signing in and placing the calls apart. Behind a HomeBase the sign-in, with
the wait for another open's, ends after 60 s with `DeviceTimeoutError`; the next
open signs in anew. Live views that end first because the station refused a call
(480) can add 64 s to it. On its own such a device's
open first waits up to 60 s more for a data call lost meanwhile, and fails
with `CommunicationError` when the live call ends during that wait. Once an
open succeeded, the first picture may take 20 s on every model. A live or
data call the station's signaling
refuses with 480 raises `CallRefusedError` (code 480) to its open and ends the station's
other live-call streams with `CommunicationError` (no live stop), as the eufy app hangs up
every call of that login; the next open logs the signaling in again first, at most once
per 9 s, so reopen after either error as after a lost connection. That open can take up to
about 18 s longer (a 9 s wait, then one login of at most 9 s; the station's other live
opens wait behind it), so a timeout around `async_open_live` leaves room for it; a
re-login that fails raises its failure to that open (`DeviceTimeoutError`,
`SignalingError`, `ProtocolError`, or `OSError` when its socket cannot open), and the next
open signs in anew. Grade and refusal are one decision: wherever an open raises
`UnsupportedError` (before anything is sent), `live_support` is `UNKNOWN` with the same
text as `source`, and `image_sources` leaves `LIVE` out (also after a
firmware update moved a device on its own between P2P and WebRTC, until the
reload that `DevicesChanged` with `firmware` asks for builds its station
again: `async_discover` alone does not); a model profile verified on
hardware does not override it. The grades read the firmware of the device list last
applied: `async_discover()` and the cloud-state refresh (`async_refresh_cloud_state()`,
also on its timer) take the records of each built station and its paired devices. A
standalone camera's firmware, or a station's, which decides for its paired devices, can
move a device onto WebRTC, so read the grades again after either; until one runs, the
grade and the refusal follow the older firmware together.
`profile_for_serial(...).support( Capability.LIVE_STREAM)` is `DECLARED` when the library
sends the handler's open under *some* station, so it can say yes for a camera this station
cannot stream; prefer `live_support`.

A device whose handler sends the multi-camera open (the T8172 camera, the T8215
doorbell, the T8532 and T85M1 video locks and others) streams one picture. Behind a
HomeBase 3 it is in the layout the eufy app opens with: every lens stacked when the device
lists lenses (`station.lenses(device_sn)`: the list its station reports, else the cloud's),
else the fixed lens. When the session holds none of the camera's parameters, the open
first reads the station's, at most once per channel per connection and for 3 s at most.
A stacked picture of two lenses is 8:9 (1280x1440 at first), taller than wide: keep the
picture's shape, no 16:9 crop. Pass
`lens_view=LensView.MAIN` / `SUB` / `STACKED` / `PIP` to `async_open_live` for another
layout, each its own open. Behind any other station (a HomeBase 2, a T8025, …) the app
sends no layout, and the library ignores `lens_view` there (see `docs/protocol/media.md`
§ Multi-camera open). The open carries the eufy app's view mode for the layout; the T8217
doorbell has its live view through it behind a HomeBase 3 and on its live call, and behind
the other stations where the eufy app streams it over P2P with the view mode its handler
adds.

A live-call (WebRTC) open of a camera that lists lenses opens the same way: every lens
stacked unless `lens_view` asks another layout, so the picture keeps the same 8:9 shape.
The products whose data declares a lens list (T7100, T8E00, T8E00E, T8P10) send their
open on the live call only behind a station the eufy app reaches only over WebRTC. Not
verified on hardware.

#### What the library gives you

```python
from eufy_home_security import StreamBroadcast

broadcast = StreamBroadcast(
    lambda: station.async_open_live(device_sn, wait=True),
    audio=True,  # carry the camera's AAC; silence until it arrives
    standalone=station.is_standalone,  # the settle window, for on_resize="end"
    name=device_sn,  # for log messages
    on_stream_closed=on_closed,  # optional: once per camera stream, after it closed
)

async for chunk in broadcast.subscribe():  # muxed MPEG-TS bytes
    await response.write(chunk)
```

`StreamBroadcast` opens the camera on the first subscriber, muxes once, fans the bytes
to every subscriber, and closes the camera when the last one leaves. A subscriber that
joins while that close (or the close at the end of a reconnect grace, or `aclose()`) is
still running gets the next camera stream; the closing one does not end it. **Two
viewers of one camera cost one station session**, which matters: a HomeBase 3 holds 9
sessions across all clients, a T8170 4, and a live open wakes a battery camera.

| member | what |
|---|---|
| `subscribe()` | an async generator of muxed TS bytes; close it (or stop iterating) to unsubscribe |
| `header` | the current picture group (tables, the latest keyframe and everything since), sent to each new subscriber automatically |
| `size` | the frame size being streamed, once it has settled; follows a size change |
| `settle` | the settle window in use: 0 by default (see *Starting*) |
| `error` | why the last stream ended, or `None` if it ended cleanly |
| `ended_by_resize` | the last stream ended at a picture-size change (`on_resize="end"` only) |
| `ended_by_codec_change` | the last stream ended at a video-codec change (either policy); reconnect |
| `resizes` | size changes the running stream followed (`on_resize="continue"`) |
| `subscribers` | how many readers the current stream has; one released by a stream's end or `aclose()` no longer counts, also before it has left |
| `running` | whether the camera stream is open |
| `aclose()` | stop the camera and release the subscribers attached when it is called; one that joins while it waits gets the next stream, as after the last leave; returns once the streams being stopped at the call are closed and then those another leave stopped during that wait (a stream stopped after that closes on its own), and a caller's timeout or cancel ends only the wait (the close goes on) |

**Knowing when the camera stream closed.** `on_stream_closed` (a plain callable, no
arguments) is called once per open the broadcast made, after that open failed or was
cancelled or its stream was closed, P2P or WebRTC alike: re-read what follows the live
views open (`station.zoom_refusal`) there instead of wrapping the stream `open_stream`
returns. It runs on the event loop once the stream's task has ended; `running` is False
by then and `error` says why, unless a new subscriber already started the next stream.
When `aclose()` or the last subscriber's leave stops the camera, it has run by the time
that returns, also when another stop was already closing the stream. A subscribers' end
that keeps the camera open for a reconnect (a codec change, `resize_grace`) does not
call it; the later close does. An awaitable it returns is not awaited (the library
closes a coroutine and logs a warning). An exception it raises is logged by the library
and does not affect the broadcast. An `open_stream` cancelled after its own open
succeeded (a zoom sent after the open) closes that stream itself before re-raising; the
hook then reports the cancelled open.

**Keep one broadcast per camera for the life of the config entry.** It reopens cleanly
on the next subscriber after a stream ends, with a fresh encoder; discarding and
rebuilding it per stream throws away nothing useful and costs an extra object.

**Telling the user why a stream failed.** A subscriber only ever sees its iteration end
— a failed stream must never hang a reader — so read `error` afterwards to decide what
to say. `StationUnreachableError` is "could not reach the camera, try again" and
deserves a retry; `None` after frames flowed is a clean end and deserves nothing.
`CameraWakeError` (a `CommunicationError`, not a `StationUnreachableError`) is a HomeBase
camera the station could not wake: the station is up, the camera is not reachable. It
arrives with the station's failure receipt, about 12 s after the open, not after the
25 s first-frame timeout. Answer the viewer with an error (HTTP 503) rather than an empty
200, and do not reopen at once: the session itself refuses further live opens of that
camera for `WAKE_BACKOFF` (60 s, then 300 s, then 900 s for consecutive failures), each
refusal a `CameraWakeError` with `retry_after` set and nothing sent, so a dashboard left
open does not make the station wake the camera again every few minutes. A stream of that
camera that starts clears the backoff; `StationSession.clear_wake_backoff(channel)` clears
it on the owner's word (a user pressing "retry"). `wake_backoff_left(channel)` says how
long is left.

#### Serving it

The library does not own an HTTP server — HA has one. Register a view that subscribes:

```python
class EufyStreamView(HomeAssistantView):
    url = "/api/eufy_security/stream/{token}"
    name = "api:eufy_security:stream"
    requires_auth = False  # see the note on tokens below

    async def get(self, request, token):
        broadcast = self.broadcasts.get(token)  # a random token per camera
        if broadcast is None:
            return web.Response(status=404)
        response = web.StreamResponse(headers={"Content-Type": "video/mp2t"})
        await response.prepare(request)
        try:
            async with contextlib.aclosing(broadcast.subscribe()) as stream:
                async for chunk in stream:
                    await response.write(chunk)
        except ConnectionResetError:
            pass  # the client went away
        return response
```

`aclosing` runs the subscriber's leave as soon as the loop ends, so the last viewer's
leave stops the camera at once instead of when the generator is collected. Let
`asyncio.CancelledError` propagate: aiohttp cancels the handler when the client
disconnects or HA shuts down, and a handler that swallows the cancel returns as if
nothing had asked it to stop, which defeats the caller's timeout or shutdown.

Then hand the URL to HA:

```python
async def stream_source(self) -> str | None:
    return f"http://127.0.0.1:8123/api/eufy_security/stream/{self._stream_token}"
```

`stream_source()` is called repeatedly (every WebRTC offer, every recording), so it must
**return a stable URL without opening anything**. The camera opens when something
actually connects.

**On `requires_auth`.** go2rtc fetches the URL as a plain HTTP client with no HA
credentials, so a view behind HA's auth is unreachable to it. Use an unguessable
per-camera token in the path and treat the URL as the secret, or bind the view to
loopback. Do not simply leave an authenticated camera stream open to the network.

**Do not put the camera serial in the URL.** go2rtc writes the URL it dials into its
own config and logs, so a serial in the path ends up recorded outside HA. A random
per-camera token avoids that and is what you want for the reason above anyway.

#### Starting: the first keyframe, then the camera's own ramp

A camera does not open at its final resolution, and the two kinds ramp in **opposite
directions** (measured):

| camera | ramp | first keyframe after the request |
|---|---|---|
| T8160 behind a HomeBase | 3840×2160 → 2304×1296 in ~0.6 s (none at the 4K quality) | ~2.4 s |
| T8170 standalone battery | 1280×720 → 1920×1080 → 2880×1616 over ~8.5 s | ~4.3 s, wake included |

Each step lands on a keyframe with fresh parameter sets, and the broadcast follows a
size change (below), so **by default the stream starts at the first keyframe** and the
ramp plays out in the viewer: a T8170 shows 1280×720 first and sharpens twice. In HA's
HLS player an H.265 picture is scrambled from the first step on (HA 2026.10 and later,
below).

With `on_resize="end"` a ramp step would end the stream, so that policy waits for the
size to hold for a settle window first (`SETTLE_STATION` = 2.5 s, `SETTLE_STANDALONE` =
6.0 s, both exported, picked by `standalone=station.is_standalone`); expect about 3 s
(station) or 12–20 s (battery) of latency there. An explicit `settle=` wins under
either policy.

**A size change after the start is followed by default** (`on_resize="continue"`).
A T8170 zoom from 2x to 2.5x, or a go-to between presets of different zoom, changes the
picture size mid-stream. MPEG-TS carries no picture size, so the broadcast keeps the
same muxer and resumes the video at the first keyframe of the new size, behind fresh
tables; that keyframe becomes the `header` for later subscribers. At most one frame
(67 ms at 15 fps) is dropped; audio keeps flowing. Measured against the consumers with
recorded T8170 zoom streams (the first row with a T8170 opening ramp):

| consumer | result |
|---|---|
| HA `stream` worker (PyAV → fMP4 → HLS), H.265, HA 2026.10 and later | carries on with no error, but **the picture is scrambled after the change** |
| the same with HA 2026.9 | every segment decodes; Chrome (MSE) plays through both changes, 0 dropped, 0 corrupted frames |
| go2rtc 1.9.14 → WebRTC H.265 in Chrome | follows both changes in the same session, 0 dropped frames, no reconnect |
| go2rtc 1.9.14 → fMP4 (`stream.mp4`) | carries on, decodes at both sizes |

HA's HLS has one fMP4 init, made from the first segment. HA 2025.12 to 2026.9 tagged H.265
as `hev1`, which keeps the parameter sets in the samples, so a player took the new size
from them. HA 2026.10 and later tag it `hvc1`, as Apple devices require: the muxer then
takes the parameter sets out of the samples, and every frame after a change is decoded with
those of the first size, also for a viewer who opens HLS later in the same stream. A
recorded T8170 ramp remuxed this way kept none of them, and all its frames decoded at
1280×720. HA's own recordings (`camera.record`) are made from the same segments and are
scrambled the same way; its snapshots decode the camera's keyframe and are not affected.
H.264 keeps its parameter sets in the samples. A viewer on go2rtc's WebRTC is not affected;
HA shows HLS until WebRTC plays and wherever it does not (Firefox has no H.265 over
WebRTC). The fix belongs in HA's `stream` component ([core PR
186371](https://github.com/home-assistant/core/pull/186371), not merged).

Until then an explicit `settle=` longer than the camera holds any one size of its ramp
(about 4.3 s on a T8170, so `SETTLE_STANDALONE`; `SETTLE_STATION` is too short for a T8170
behind a HomeBase) keeps the opening steps out of the stream. The broadcast is shared, so
go2rtc's WebRTC viewers start later too. A zoom or a go-to that changes the picture size
still scrambles the picture. `on_resize="end"` is not known to help an open HLS player: HA
reconnects after 10 s and marks a discontinuity, but the playlist names the same init URL,
which serves the old init until the segments from before the change are gone.

With `on_resize="end"` the subscribers' stream ends at the change
and `ended_by_resize` says so (`error` stays `None`). Add `resize_grace=` seconds to keep
the camera stream open with no subscriber, so a reconnect within that time needs no
wake and no settle: the next subscriber gets the new size's keyframe at once. **A
battery camera stays awake for the grace time**: a stream costs about the same power as
a watched one, so 30 s of grace per resize end is 30 s of live-view battery.

**A video-codec change ends the stream under either policy.** Some cameras open a live
stream with a short picture group in one codec (HEVC) and go on in the other (H.264). A
transport stream declares its codec once and neither go2rtc nor HA's stream worker
follows a change inside one, so the broadcast ends the subscribers' stream at the first
keyframe of the new codec: their iteration ends, `ended_by_codec_change` is set and
`error` stays `None`. When subscribers were attached, the camera stream stays open for
`CODEC_CHANGE_GRACE` (20 s, or `resize_grace` when longer), and a subscriber that joins
within it gets the new codec's keyframe first, with no new open and no wake. Another
change before anyone rejoins keeps the later deadline, but the camera closes at the
latest two graces after the first change, so a camera that keeps changing codec with
nobody watching does not stay awake. With only captures attached there is no grace: the
camera closes when the last capture returns (a capture ends at the change, see
*Recordings and clips*). **Treat this end as a reconnect, not a failure:** re-subscribe
within the grace (or let go2rtc / the stream worker reconnect to the same URL) without an
error to the viewer. How the consumers reconnect:

- HA's stream worker restarts its source 10 s after it ended the first time, so its first
  reconnect falls within the grace. Later restarts wait 10 s longer each (20 s, 30 s, …;
  the wait resets after a run of more than 300 s), so a view that goes on across more changes can miss the
  grace and open the camera again, which wakes a battery camera.
- go2rtc reconnects to its source at once, but a WebRTC session keeps the codec it
  negotiated: a player on the old codec stays frozen until it starts a new session, so
  the player has to re-attach when the picture stalls.

`station.stats().media_codec_changes` counts the changes (`{"hevc->h264": 1}`).

#### Audio

The camera's AAC (16 kHz mono) is carried untouched, so **HLS and recording have audio
for free**. WebRTC cannot carry AAC at all — RFC 7874 admits only Opus and G.711 — so
that path needs an AAC→Opus transcode. It is audio-only (`-vn`, about 24 kb/s) and never
touches video, but it is still a transcode: leave it off unless someone wants WebRTC
audio.

`audio=True` declares the AAC track at the start. The camera's audio arrives shortly
after the first keyframe (0.2–0.6 s on a T8160, a few ms on a T8170), and a transport
stream cannot gain a track later: consumers read the program map once. So until the
camera's first audio frame the broadcast carries **silent AAC** (16 kHz mono, one frame
per 64 ms of video), and a camera that never sends audio gives a silent track, not a
missing one. Measured with HA's stream worker: a declared track with no data fails it
("Error muxing stream"); a track added by a later program map is ignored; the silence
fill plays through, with the camera's audio following. `fill_audio=False` declares the
track only if audio arrived before the start. On a WebRTC live stream (one whose
`fill_audio_gaps` is True; a wrapper of it forwards that) the silence also comes back when the
camera's audio stays away for more than 1.5 s of video, from where the audio ended, so the
picture is not held for it. Audio that returns goes on from the end of that silence; what is
older is dropped. A capture (`async_capture`) keeps such a gap.

#### Which HA path serves it

HA wires both consumers to the same URL by itself:

| path | via | video | audio | latency |
|---|---|---|---|---|
| HLS, recording, snapshots | the `stream` component (demux/remux, no decode) | HEVC or H.264 passthrough | AAC passthrough | 4–8 s |
| WebRTC | go2rtc, which dials `stream_source()` | HEVC (Chrome 136+, Safari 18+; **not** Firefox); H.264 everywhere | needs Opus | 0.1–0.3 s |

Note HA's go2rtc is built **WebRTC-only**: its `mp4`, `hls` and `mpegts` modules are not
loaded and `/api/stream.mp4` returns 404. Do not plan to read media back out of it.

#### Costs and limits

- **Several cameras of one HomeBase stream at once; the library owns the cap.** A live
  open while the station session's slot is busy runs on an extra session to the same
  station, closed with the stream (see [media.md](../protocol/media.md)). The first
  camera's start is unchanged; a second pays one handshake (about 0.5 s, first keyframe
  in 2 to 3 s measured) and the first stream is undisturbed as it starts and stops.
  Keep no per-station rule of your own (no "one live view per station" in a card):
  - the budget is `station.max_sessions` (default 6: 5 live streams per station),
    from `EufySecurity(max_sessions=…)` for every station and settable per station at
    runtime. Offer it as an **option** of the config entry (a number, 2–9, default
    `DEFAULT_STATION_SESSIONS`, bounds `MIN_STATION_SESSIONS` / `STATION_SESSION_LIMIT`)
    and assign `station.max_sessions` from the options-update listener: no reload
    needed, running streams are not ended. Say in its description that a HomeBase 3
    holds 9 sessions for everyone, the eufy app included: at 9 the app or another
    client gets disconnected when it connects;
  - over the budget the open raises `LiveStreamLimitError` (`err.limit` = live streams),
    with `wait=True` after waiting up to `first_frame_timeout` for a stream to end.
    Answer the view with a 503 and a log line naming the limit; do not retry in a loop;
  - the same camera twice is still one broadcast (`StreamBroadcast` fan-out): opening
    it again would cost a session of the station's 9;
  - a live still (`async_snapshot` without `recording`) and a preset capture are live
    opens: while a live view holds the station session's slot they run on an extra
    session **[verified, HB3: a still of the viewed camera and of another camera, 2.2
    and 2.6 s, the view streaming on]**. A live view blocks a capture only when the
    budget is used up: `LiveStreamLimitError`, or with `wait=True` a wait for a stream
    to end. End a view for a capture only then, and only `station.media_slot_camera`'s
    (ending it frees the slot). Trigger frames never wait on live views.
  - the image calls that open live take `wait`: `async_snapshot` and
    `async_preset_image` (default `False`: raise at once) and
    `async_camera_image(…, ImageSource.LIVE)` (default `True`: wait). To capture at the
    budget without the first-frame wait, call with `wait=False`; on
    `LiveStreamLimitError` end `media_slot_camera`'s view and retry once with
    `wait=True`.
  - A standalone camera keeps one stream (it holds 4 sessions in all): fan out.
- **CPU and RAM.** Three simultaneous streams cost ~10–14 % CPU each for the
  library and ~2 % for the remux, with load average ~2 of 4 cores; RAM is the binding
  constraint on a 2 GB host. Tear streams down promptly.
- **A live stream wakes a battery camera and drains it.** Keep it strictly
  user-initiated: never poll, never pre-warm, never keep a broadcast open "ready".
- **Snapshots stay on `async_camera_image`.** Do not use go2rtc's `/api/frame.jpeg`: it
  returns 500 on an HEVC stream. The `stream` component's own keyframe decode costs
  about 200 ms per snapshot, which is the only decode anywhere in the path.
- `CameraEntityFeature.STREAM` on the entity; the rest of the camera entity is
  unchanged (see [Camera images](#camera-images)).

#### What the library handles so you do not

These are handled inside `StreamBroadcast`; none need integration code:

- **Timestamps.** Frames carry the station's own clock, and it is neither monotonic nor
  unbounded: it jitters backwards by a millisecond or two, the 33-bit PES clock wraps
  every 26.5 hours, and the station's millisecond clock wraps every 49.7 days. Jitter is
  clamped, wraps are passed through.
- **A viewer joining mid-stream** first gets the current picture group: the tables, the
  latest keyframe and every frame since, so every frame it receives decodes. The
  P-frames after a keyframe reference the frames before them; a keyframe alone followed
  by the live frames would show about a picture group of broken video.
- **Slow readers.** A subscriber that cannot keep up has its backlog dropped and resumes
  at a keyframe. Its queue holds 120 chunks (`queue_chunks`), one per video or audio
  frame, so with sound it is full after about half the time: some 4 s at 15 frames a
  second. It never stalls the camera — the station stops sending when its frames are not
  read, which would end the stream for everyone. One whose stream has ended (the
  camera's end, a resize or codec-change end, `aclose()`) reads that end however far
  behind it is: it gets nothing of a later stream and does not keep one open.
- **The codec is read per stream**, not assumed: a camera that sends H.264 is declared
  as H.264.
- **A frame sent in parts** (a HomeBase 2 camera splits a large keyframe or P-frame over
  several records) is joined into one picture before it is delivered, so every video
  access unit in the TS starts with a start code; go2rtc reads an access unit without one
  as an empty packet.

### Video codecs

Cameras send **HEVC or H.264**, decided per camera, not per integration: a HomeBase 3's
cameras and the T8170 send HEVC; a HomeBase 2's cameras, some battery doorbells (T8210)
and Solo cameras send H.264, and a HomeBase 2 camera's header even names HEVC for its
H.264 picture. The library reads the codec from the picture and says so on every
output; hard-code neither codec anywhere.

| output | where the codec is | what to do with it |
|---|---|---|
| live MPEG-TS (`StreamBroadcast`) | declared in the TS itself | nothing: HLS and go2rtc read it |
| `MediaClip` (download, capture) | `clip.codec` for a one-section clip, else each section's `codec` (`MediaClip.sections` / `on_section`) | MP4 remux, one per section: `-tag:v {codec.mp4_tag}` only when it is not None |
| `CameraImage` (trigger frame, live, preset) | `image.codec`, `image.content_type` | JPEG decode: `-f {image.codec}` |
| `station.async_snapshot`, `async_trigger_frame`, `async_event_trigger_frame` (bytes) | `picture_codec(data)` | as `CameraImage` |
| `MediaFrame` (a raw `MediaStream`) | `frame.codec` | as the TS muxer does |
| a camera, before opening anything | `station.video_codec(device_sn)`: the codec of its latest keyframe in this run, None before any | pick a player: WebRTC carries H.264 to every browser, HEVC only to Chrome 136+ and Safari 18+ |

`VideoCodec` values are ffmpeg's raw input format names (`hevc`, `h264`);
`VideoCodec.content_type` is `video/hevc` / `video/h264`, `VideoCodec.mp4_tag` is
`hvc1` / None. `picture_codec`, `VideoCodec` and the content-type constants are exported
from the package root. For diagnostics, `station.stats()` has `media_video_codecs` (by
header), `media_codec_overrides` (header vs picture), `media_codec_changes` (codec
changes within a stream) and `media_codecs_by_channel`.

### Recordings and clips

Two producers of video files, one shape: an MPEG-TS clip (`video/mp2t`, the camera's
video and AAC untouched, starting at a keyframe) written through the integration's own
`write` coroutine, returned with a `MediaClip` that says what was written.

| | call | camera | typical (T8160, 3840×2160) |
|---|---|---|---|
| a stored recording | `station.async_download_recording(record, write)` | stays asleep (off the station's disk) | 6–11 s clips in 4.9–6.6 s |
| a stored recording, for a viewer | `station.async_play_recording(record, write)` | stays asleep (off the station's disk) | the recording's own length, from its first keyframe |
| the live stream now | `broadcast.async_capture(seconds, write)` | **wakes a battery camera**, shared with live viewers | `seconds` plus the camera's start, about 2.5 s cold |

**End-to-end encrypted recordings** (the owner turned on the app's video encryption)
play and download like the others when the station seals them for the owner's cloud
cipher: the library fetches that key itself, before anything is sent when the row's
`HistoryRecord.e2e_key` names the cipher. When the cloud fails that fetch, the call
raises `CommunicationError` (the cloud's error as `__cause__`; a `CloudError` also
arrives on `eufy.subscribe` as a `CloudProblem`), with nothing sent when the row named
the cipher: answer it as any unreachable cloud (`HomeAssistantError`, or 503 from a
view) and let the user try again; the next call fetches the key again. Under the user's PIN-protected key they raise
`PinProtectedKeyError` (an `EndToEndEncryptedError`, an `UnsupportedError`): before
anything is sent when the row's `HistoryRecord.e2e_key` names it, else at the first
record; the library neither asks for nor stores a PIN, so offer no retry. The
`TRIGGER_FRAME` image of `async_camera_image` raises it the same way, before anything is
sent (a recording opened by path alone, `async_event_image`'s, fails at its first record).
See [media.md](../protocol/media.md#end-to-end-encrypted-recordings-app).

`MediaClip`: `video_frames`, `audio_frames`, `keyframes`, `bytes_written`, `duration_s`
(by the camera's clock), `width`/`height` (the last frame's), `resizes`, `codec`
(`VideoCodec` of the first section, None without video; picks the MP4 tag below),
`sections` (`ClipSection`s, one per video-codec run with `on_section`; below),
`started_at` (aware), `device_sn`, `record_id` (downloads), `expected_frames` (the
record's `frame_num`), `ended_early` (a capture whose stream ended first, or a clip cut
at a video-codec change: a capture, or a recording transferred without `on_section`),
`stopped` (a capture ended by its `stop` event; complete), `end_frame` (a 1024 download:
whether the station's end-of-download frame ended it; None otherwise), `complete`,
`incomplete_reason` (`IncompleteReason`, None when complete), `content_type`.

`complete` is false, with `incomplete_reason`, for a clip cut early (`ended_early`), one
with fewer video frames than its record's `frame_num` (`missing_frames`), and a download
that went quiet without the end-of-download frame and has no `frame_num` to check
(`no_end_frame`). A 1024 download (a station whose history is local events, such as a
HomeBase 2) ends on that frame, or after 15 s without data, so a station that pauses
mid-download does not cut the clip short; a HomeBase 3's recordings are played (1025)
and end on the end-of-playback frame. Store only `complete` clips and download the
others again later; `ended_early` comes back the same on every try.

**A recording whose video codec changes midway** (recordings of an S4 (T8172) were seen to
change from HEVC to H.264 midway; stream sizes seen: 2688x3040 HEVC, 960x1080 H.264) is
cut at the keyframe of the new codec (`ended_early`) unless the caller passes `on_section`
to `async_play_recording` / `async_download_recording`: then the play and the download go
on from that keyframe as a new **section**, as the eufy app's player switches its decoder
there and its download starts a new file. Each section is a transport stream of its own
(its own PAT/PMT, the PMT version raised by one, continuity counters from 0, the camera's
clock running on). `on_section` is awaited with a `ClipSection` (`index`, `codec`,
`width`, `height`, `byte_offset`, `start_s`) before the section's first byte reaches
`write` (the bytes of the previous section are all written by then), once per section, the
first included. For a play, start a new demuxer and a new init segment with an
`EXT-X-DISCONTINUITY` at each section after the first; for a stored clip, write one file
per section (or split the TS at each `byte_offset`) and remux each with its own section's
tag (`hvc1` for HEVC only). Every frame of every section counts toward `frame_num`, so
such a clip is `complete`. The integration gets sections by passing `on_section`; a caller
that does not keeps the cut.

#### The station's recordings

- **Station-wide event summaries:** `await station.async_event_summaries(timeout=None)`
  returns a tuple of frozen `DeviceEventSummary` objects in one successful query
  (10013), rather than querying each camera. Each has `device_sn` (None for an
  unnamed item), optional `sensor_id`, `event_count` and `newest_still` (a station
  media path or None). A device can have a separate item per `sensor_id`; the
  existing single-device `async_event_summary` returns its first item.
  Counts cover all retained history rows, including station
  and sensor events and rows without video, not just playable recordings or new
  events. Deletion and retention rotation are unverified; unchanged counts and
  still paths do not establish unchanged history. A reply without rows is
  retried until the timeout (`DeviceTimeoutError`); a missing or null item count
  is read as zero. A rejected request raises a typed command error, including
  code -1008 if storage was removed **[declared: app]**. Do not treat an
  omitted device, timeout or rejection as zero retained rows.
- `await station.async_list_history_dates(start_date, end_date, timeout=None)`:
  one successful station-wide calendar query (10008), taking two `date` values with both
  bounds included and returning sorted active `date` values, the station's own
  calendar days. Includes days with station and sensor events even when there are
  no playable recordings.
  There is no camera filter and no per-day recording count. An empty successful
  reply is an empty date list; a reversed range raises `ValueError` before
  sending. Unanswered queries are resent every two seconds until answered or
  the timeout (`DeviceTimeoutError`). On standalone cameras the app declares
  the command but hardware behaviour is unverified.
- `await station.async_list_recordings(device_sn=None, *, days=2, since=None,
  limit=None, before=None, until=None, zone=None, timeout=None)`: the history rows with a
  recording, newest first, of one camera or of every camera paired here; one history
  query per day and page, the camera asleep. For an incremental sync pass `since` (the
  newest `started_at` already stored) and the station's zone (*A sync asks by the
  station's days*, below). A standalone camera lists none.
- **Which day is today:** `zone` (a `tzinfo`) on both list calls sets it, and the day a
  `datetime` in `since` or `until` falls on; None takes the host's zone. Each day asked is
  the station's own day of that date, and no day after today is listed. Count `days` and
  `until` in the same zone, and pass it for every page. A list view may pass Home
  Assistant's (`dt_util.get_default_time_zone()`): in a container on UTC the host's day is
  another one for the hours between the two midnights. A station ahead of `zone` then
  shows the recordings of its new day only after midnight in `zone`.
- **A sync asks by the station's days:** a sync that keeps a mark (a `since`, or the day it
  lists from) passes the station's zone on every call, Home Assistant's only when that is
  None:

  ```python
  zone = await station.async_device_zone() or dt_util.get_default_time_zone()
  rows = await station.async_list_recordings(days=days, since=mark, zone=zone)
  ```

  `days` must reach back to the mark's day (the default is 2). A larger value costs
  nothing: no day before `since` is asked.

  By another zone's days it can lose recordings for good, also when the rows carry their
  UTC offset. With the station ahead of `zone`, its new day is not asked before midnight in
  `zone`, and a mark moved on meanwhile (to the time of the pass, say) passes those
  recordings. With the station behind, `since` falls on a later day than the station's, so
  the rest of the station's day is not asked. While the zone is None and the station is in
  another zone than Home Assistant, that loss remains.
  `days` counts back from today at each call: a pass that asks day by day with `until` and
  runs past midnight finds its older days outside a `days` counted before it, and gets
  empty lists. Count `days` again before each call (today in `zone` minus the day, plus 1),
  and drop rows older than the mark by their `started_at`.
- **The station's zone:** `await station.async_device_zone()` is the time zone the station's
  clock follows (a `tzinfo`): the `timezone_set` it reported, else its cloud entry's
  `time_zone`; None when it names none, or one the host does not know. A HomeBase reports
  none, so its zone is the cloud entry's: it may be wrong, and a change shows up to an hour
  late, later while the cloud gives no device list. The call sends nothing and wakes
  nothing, and answers before the first connect: ask for it at the start of each pass
  instead of keeping it.
- **A page for a list view:** `await station.async_list_recordings_page(device_sn=None,
  *, limit, days=2, cursor=None, until=None, page_days=None, zone=None, timeout=None)`
  returns a
  `RecordingsPage(rows, next_cursor)`: up to `limit` rows (a tuple, newest first) and the
  cursor of the next page, None when the window holds no more. Only today and the days
  back to the page's last row are asked, at most `page_days` of them (None: the rest of
  the window); no day before the window is asked. Pass `next_cursor` back as `cursor`
  exactly as it came: it is opaque text (JSON-safe, hashable, the same for the same
  position of the same station and `device_sn`, so it can key a cache and cross a
  websocket to a card and back). It names either the page's last row (a full page; the
  next one may be empty) or, when a short page stopped at `page_days` with window days
  left, the day before the ones it asked. A full page that ends on rows without a
  `record_id` names its last row that has one, so those rows may come again on the next
  page but are never skipped. Positions are the station's own days (the day a row's id
  carries, else the day its query named; a HomeBase 2's ids carry none), so a consumer
  never decodes record ids or picks a day in the host's zone. A cursor that does not
  check out for that station and `device_sn`, or one that no longer parses, raises
  `RecordingCursorError` (a `ValueError`) before anything is sent: answer
  "invalid format". `async_list_recordings(limit=…, before=<record_id>)` still pages
  as before, but only by ids that carry a day; `before` is deprecated in favour of the
  page call.
- **Go to a day:** `until=<date>` lists that day's rows and older ones (up to today in
  `zone`), combinable with `limit`; the next page is the page's `next_cursor`
  as usual, and `cursor` (or `before`) wins when both are given. `days` still counts
  back from today: an `until` before the window lists nothing, a day after today lists
  from today. Size `days` to reach the chosen day (`(today - until).days + n`).
- **Slow pages:** `timeout` bounds each history query (None:
  `p2p.session.HISTORY_QUERY_TIMEOUT`, 15 s). An idle HomeBase 3 answers a query of 50
  rows in 0.5-3 s (median 0.7 s); a busy one takes several seconds and sometimes leaves
  a query unanswered that it answers when asked again. So a listing asks an unanswered
  page once more with the same cursor (logged at INFO), and a late answer to the first
  query is taken too; `DeviceTimeoutError` follows only when the second query times out
  as well, so one page may take up to twice `timeout`. A single `async_history_record`
  lookup is not resent. Listings of one station started together with the same `timeout`
  (camera cards loading at once) share one walk of each day, each query under that
  bound; listings one after another each walk it, as the eufy app's screens do; nothing
  is cached in the library (see
  [commands.md](../protocol/commands.md#event-database-1306-verified), *Shared day
  walks*).
- `HistoryRecord` carries what a media browser needs: `video_path` (the validated
  recording path: a `/zx/…/….zxvideo` path, or a HomeBase 2 camera's `.dat` file; else
  None), `started_at`/`ended_at` (aware, in the row's own UTC
  offset; a row without one is read in the host's zone, `times_near(near, zone)` reads it
  in the station's), `duration_s`, `frame_count`, `size_bytes`, `thumb_path`,
  `record_id`, `ref`,
  and `e2e_key` (`E2EKey(key_type, key_id)` when the recording is end-to-end encrypted:
  `E2EKeyType.PIN` does not play, see *End-to-end encrypted recordings* below; from the
  row's `cipher_id`).
- **Finding a listed row again:** every row a listing or lookup returns carries `ref`,
  opaque text that names that row of that camera on that station (URL-path-safe, so it
  can be one segment of a thumbnail URL as it is, and JSON-safe; the same row always
  gives the same text). `await station.async_history_record_by_ref(ref, *,
  device_sn=None, timeout=None)` asks the station for that row on every station, a
  HomeBase 2 included (its ids carry no day: the ref carries the station day and the
  row's start time), and returns it with the same `ref`. A station paged by record id
  (the HomeBase 3 group, verb 10011) gets one query and the row is matched by id and camera; a
  station paged by start time (a HomeBase 2) gets one query from the second after the
  row's start, and a second one from its start only when the first page is full and
  holds no older row; there the start time must match too. No query is resent;
  `timeout` bounds each. With `device_sn` the ref must be a row of that camera. Before
  anything is sent, a ref that does not check out for the station (and `device_sn`) or
  does not parse raises `RecordingRefError` (a `ValueError`; a page cursor is never
  accepted as a ref, nor a ref as a cursor), a `device_sn` not paired here or a
  standalone device `UnsupportedError`. `RecordNotFoundError` means the station no longer lists that
  row (deleted, or that id now belongs to another camera); on a station paged by start
  time it also comes for a row behind a full page (20) of rows that started in its own
  second, which no start-time query reaches. No row is cached: keep rows as long
  as the view needs them and the ref for anything that outlives it. `ref` is None for a
  row that cannot be found again (no `record_id`, no camera, or a row without a start
  time on a station paged by start time, such as a HomeBase 2). `record_id` stays
  the row's id: files saved under it keep their names, and the ref of a row can always
  be taken from a fresh listing.
- `Station.recording_settled(record)`: the row's end lies `RECORDING_QUIET` (30 s) in
  the past. A detection's row exists while its clip still records, so download only
  settled rows. After a download the library reads the row again: a clip that grew
  meanwhile comes back with `complete` False; download it again later.
- `await station.async_history_record(record_id)`: one row by id (None when the station
  has none), for a detection's `record_id`; an id that carries no day (a HomeBase 2's)
  raises `UnsupportedError`: find a listed row by its `ref` instead.
- Downloads run on an extra session from the same budget as live streams of other
  cameras (`max_sessions - 2`), one per station at a time; `wait=False` raises
  `LiveStreamLimitError` instead of queueing. The station session's commands, polls
  and trigger frames are never held up. `session.stats().recording_downloads` counts
  them.

#### The recording of a detection that names none

A HomeBase 2 sends its cameras' detections only by cloud push, and that push names no
recording (no `record_id`, no `video_path`), so nothing in the event leads to the clip or
its trigger frame. The library finds it:

- `station.needs_recording_match(event)` says when: a camera detection
  (`SecurityEvent.detection` in `events.DETECTION_KINDS`) of this station with a time,
  naming no recording, of a paired device whose model has a camera
  (`DeviceModel.has_camera`) or is unknown, whose station does not send its detections
  over P2P (`local_detections_for(device_sn)` not verified). On a HomeBase 3 the
  detection of a camera whose model the library knows never needs it: its P2P copy names
  the recording (a model the library does not know counts as a camera whose detections
  the station does not send, so its detections do). A standalone camera lists no
  recordings, so it never does either.
- `await station.async_wait_recording_for_detection(event, *, quiet=RECORDING_QUIET,
  timeout=None)` returns the detection's `HistoryRecord` once it has settled
  (`recording_settled`), or None when none was listed by `RECORDING_MATCH_GIVE_UP`
  (180 s) after the event. It lists the camera's recordings around the event's time, every
  `RECORDING_MATCH_RETRY` (15 s) while none is listed, and again when a running row's end
  plus `quiet` has passed. A listing goes back only to the page that reaches 180 s before
  the event (or before the camera's oldest detection still searched), so a busy day costs
  one page per look, and the waits of one camera's detections share their listings (one
  in flight, or one finished less than `RECORDING_MATCH_FRESH`, 5 s, ago). The wait is
  the clip's length plus `quiet` (30 s) plus at most one re-list, never more than 180 s
  after the event (the longest clip length the eufy app offers is 120 s). A row that
  ended before the event (the camera's previous short clip) is taken only when no other
  row matched by then: until 180 s after the event it answers `RECORDING`, since the
  event's own row may still be listed. Run it as a background task per detection and
  cancel it at unload; `timeout` bounds each history query.
- The match: the row named by the event's `video_path` when it names one; else the
  camera's row that started within `RECORDING_MATCH_WINDOW` (10 s before to 10 s after
  the event's time, both included), a row that ended before the event's time after every
  other, then the closest start, on a tie the one that began first, then the lower
  `record_id`; else the camera's row that holds the event's time (it began earlier and
  had not ended by then, or still runs), the latest start first. A row of another camera
  never matches. So a second detection of the same camera inside one clip gets that
  clip's row: key the copy and the frame by its `ref` and do it once. A row without an
  offset is read in the station's zone (`async_device_zone`), not the host's; in the hour
  a clock set back repeats, as the reading nearer the event. An event that names a
  `record_id` with a day is looked up by it instead. The window is inferred, not measured
  on a HomeBase 2: on a HomeBase 3 a recording started in the second of its detection's
  time (one sample), and a cloud push without the station's own time carries one about 3 s
  later. The eufy app itself opens a push's clip only from the push's own recording fields.
- `station.event_with_recording(event, record)` is the event naming that row (its
  `video_path`, its `record_id`, its `thumb_path` when that is a valid still path,
  `events.is_station_still_path`: a HomeBase 3's `/zx/` still or a HomeBase 2's `.jpg`
  under `/media/`): pass it to `async_event_image(..., ImageSource.TRIGGER_FRAME)` for
  the trigger frame, and to `THUMBNAIL` for that still. A row without a valid still keeps
  the event's own `thumb_path`; on a HomeBase 2 `THUMBNAIL` then raises `UnsupportedError`
  (its record ids carry no day to look the still up by). Download the row itself with
  `async_download_recording`.
- `await station.async_recording_for_detection(event, *, quiet=…, timeout=…)` is the
  same look without waiting: a `DetectionRecording(state, record, retry_at, offset_s)`
  whose `state` is `SETTLED`, `RECORDING` (the row is listed, its clip may still grow) or
  `NOT_LISTED`, and `retry_at` when asking again can give another answer (None: it
  cannot). A row settles only by a listing that began `quiet` or more after its end, so
  a listing slower than `quiet` (many pages) settles no row that grew while it ran; its
  answer is due again a `RECORDING_MATCH_RETRY` later. `offset_s` is the matched row's
  start minus the event's time; for `NOT_LISTED` the camera's nearest listed
  recording's, before or after the event (a whole number of hours off shows the
  station's clock read in the wrong zone). For a scheduler of its own instead of a
  waiting task, or to show the trigger frame before the clip is done: fetch the frame at
  the first answer that has a `record` (on a HomeBase 3 the trigger frame of a clip
  still recording was shown 5 s after the push; not tried on a HomeBase 2), fetch it
  again if a later answer names another row (another `ref`: the first was the camera's
  previous clip), and copy the clip at `SETTLED`. This loop raises what the look raises;
  the waiting call is the one that rides out a `CommunicationError`.

```python
if station.needs_recording_match(event):
    record = await station.async_wait_recording_for_detection(event)
    if record is not None:
        named = station.event_with_recording(event, record)
        image = await station.async_event_image(named, ImageSource.TRIGGER_FRAME)
        clip = await station.async_download_recording(record, write)
```

The same with the frame early (`async_recording_for_detection` as the loop body):

```python
shown = None
while True:
    found = await station.async_recording_for_detection(event)
    if found.record is not None and found.record.ref != shown:
        named = station.event_with_recording(event, found.record)
        image = await station.async_event_image(named, ImageSource.TRIGGER_FRAME)
        shown = found.record.ref
    if found.state is DetectionRecordingState.SETTLED:
        clip = await station.async_download_recording(found.record, write)
        break
    if found.retry_at is None:
        break  # no settled row by the bound
    await asyncio.sleep(max(0.0, (found.retry_at - datetime.now(UTC)).total_seconds()))
```

Errors: `UnsupportedError` before anything is sent for an event of another station, one
naming no camera paired here, one without a time, and on a standalone device;
`RecordNotFoundError` when an event's `record_id` names another camera's row; a
`CommunicationError` (`DeviceTimeoutError` from a history query, see *Slow pages*,
`StationUnreachableError`) from `async_recording_for_detection`. The waiting call rides
out a `CommunicationError`: it logs it (once per 5 minutes) and asks again
`RECORDING_MATCH_RETRY` later within the same 180 s; at the bound it returns None when
some look was answered and raises the last error when none was (an event without a time
has no bound: raised at once). The other errors it raises at once. In tests,
`FakeStation.add_detection_recording(device_sn, started_at, seconds, listed_after=…)`
adds a row in the station's own shapes that is listed from `listed_after` on and runs on
the host's clock (its end grows until `seconds`), so a test sees it not listed, then
running, then settled. The growing end time is the fake's assumption: how a station
writes a running row's `end_time` is not measured.

#### Playing a recording without downloading it first

`await station.async_play_recording(record, write, *, wait=True, realtime=True)` plays
the same recording with the app's playback command and writes the same TS as a
download, but as it arrives, so a viewer starts at the first keyframe instead of after
the whole clip:

- each frame's bytes go to `write` as soon as they are muxed (a download writes
  512 KB chunks);
- every frame is read as it arrives and held in memory until it is written, so a slow
  `write` loses nothing; with `realtime` (the default) the frames go at the
  recording's own pace: the station sends faster than that (a HomeBase 3 sent a 26.5 s
  recording in 9.2 s). A live-window consumer such as Home Assistant's HLS output needs
  it, or the window slides past what the viewer has seen; `realtime=False` writes as
  fast as `write` takes the frames;
- it runs on an extra session from the live-stream budget like a download, but never
  waits for a download of the same station; `wait=False` raises `LiveStreamLimitError`
  instead of queueing for a free session. The session goes back to the budget once the
  station has sent the whole recording, even while frames read ahead are still being
  written;
- **stop** by cancelling the call (the viewer went away): the extra session closes,
  which is the only thing that stops a station's playback;
- no seeking: the station sends the recording from its start;
- `session.stats().recording_plays` counts them.

Serve it as live view is served: the TS through the integration's own stream URL,
repackaged by Home Assistant's stream machinery, no re-encode and no ffmpeg of the
integration's.

#### A live clip

`StreamBroadcast.async_capture(seconds, write, *, start_timeout=30, stop=None)` taps the broadcast
the camera entity already serves:

- no second camera stream: a capture beside a live view shares it; a capture with no
  viewer opens the camera and closes it when done (like a subscriber);
- its own muxer and timestamps, from the next keyframe; a picture-size change is
  carried at the next keyframe;
- `seconds` of camera time; a writer slower than the camera loses video to the next
  keyframe (`CAPTURE_QUEUE_FRAMES`), the broadcast is never stalled;
- a stream that ends first returns what it got with `ended_early`; no keyframe within
  `start_timeout` raises `DeviceTimeoutError`; the open's error (asleep, −204, budget)
  is raised as is; `broadcast.captures` counts running captures.
- **Stop early:** pass an `asyncio.Event` as `stop` and set it (a "stop recording"
  action). The capture ends at the next frame, finalises the TS as for a full clip and
  returns it with `stopped` True, `ended_early` False, `complete` True. A stop before
  the first keyframe raises `CaptureStoppedError` (nothing was written: "nothing
  recorded"). The camera stays open for viewers and other captures; it closes when the
  stopped capture was the last holder. Cancelling the call instead loses the clip.

#### Storing them

Remuxing to MP4 is a stream copy with Home Assistant's ffmpeg (no decode). Pick the
video tag by `MediaClip.codec.mp4_tag`: `-tag:v hvc1` for HEVC (it makes the HEVC
playable in Safari and in HA's media browser), no tag for H.264 (ffmpeg's `avc1`
default; ffmpeg refuses `hvc1` on H.264 and writes nothing):

```
# HEVC
ffmpeg -hide_banner -loglevel error -y -i clip.ts -map 0 -c copy -tag:v hvc1 -movflags +faststart -f mp4 clip.mp4
# H.264
ffmpeg -hide_banner -loglevel error -y -i clip.ts -map 0 -c copy -movflags +faststart -f mp4 clip.mp4
```

A clip transferred with `on_section` that holds more than one section is remuxed per
section, each with its own section's tag (§ Recordings and clips). The camera's frame
timing varies (VFR); the MP4 carries it as is. Write to a temporary name and rename on
success; on a failure keep nothing.

**Suggested shape in the integration:**

- One media pool per camera (`<media>/eufy_home_security/<camera>/`), named
  `<stamp>_<camera>_<kind>.mp4|.jpg`, served by a `media_source` platform, with the
  detection's still beside its video. Retention prunes by age.
- **Recordings sync:** on each detection, and on a slow periodic catch-up (missed
  pushes, a restart), `async_list_recordings(since=<newest stored>, days=<back to its
  day>, zone=<the station's zone>)` (*A sync asks by the station's days*, above), then
  download each settled row not yet stored, idempotent by `record_id`. A clip that is not
  `complete` is retried on the next pass.
- **A `record` entity service** on the camera: `duration` in seconds (a "Recording
  length" option gives the default; HA's own `camera.record` uses 30 s), returning
  the stored media id (`supports_response`) for an automation's next step. A capture
  already running for the camera, a standalone limit or a sleeping camera map to
  translated `HomeAssistantError`s.

### Update entities (firmware)

`await eufy.async_firmware_updates()` returns one `FirmwareUpdate` per device the cloud
OTA offers a newer firmware for (`from eufy_home_security import FirmwareUpdate`).
**An empty list is the normal, healthy state** — it means every device is on the newest
published firmware, not that the check failed. A check that fails raises (`CloudApiError`
when the OTA answers an error other than "up to date", `EmptyResponseError` for an answer
that is no verdict, the usual cloud errors otherwise): keep the entities' last state then.

| field | use in the `update` entity |
|---|---|
| `device_sn` | which HA device the entity belongs to |
| `version_name` | `latest_version` (e.g. `3.8.7.4`) |
| `download_url` | the image on eufy's CDN; see below — do not fetch it |
| `md5`, `size_bytes` | the image's checksum and length, for display only |
| `forced` | eufy marks the update mandatory; worth a hint in the UI, nothing more |
| `notes` | `release_summary`, when the cloud sends any |

The **installed** version is not on `FirmwareUpdate` — it comes from the device you
already have: `StationState.firmware` for the station, and the per-device entry for a
camera. Only devices whose installed version is known are checked at all. Whether an
update is being installed right now is `StationState.upgrading` /
`SubDeviceState.upgrading`: the entity's `in_progress`.

**The library never installs firmware, and neither should the integration.** Set
`UpdateEntityFeature.INSTALL` only if you have a verified install path — the library
has none. Without it the entity is a notification: "an update exists, go to the eufy app".
Do not download `download_url` and do not try to push an image to a station: the OTA
write is not implemented, and a failed firmware write bricks a HomeBase.

**Poll it slowly, on its own timer — never from the station coordinator.** It is one
cloud call *per device*, on the account's shared throttle, and eufy publishes firmware
rarely: **daily is ample**, hourly is wasteful, per start is wrong. Give it a separate
`DataUpdateCoordinator` (account-scoped, not station-scoped) so a slow or throttled
firmware check never delays the entities that matter:

```python
firmware = DataUpdateCoordinator(
    hass,
    _LOGGER,
    name="eufy firmware",
    update_interval=timedelta(days=1),
    update_method=eufy.async_firmware_updates,
)
```

**Which devices are covered.** The hub and each camera paired to it are checked, each
under the hub's firmware-kit type. A **standalone battery camera is skipped** (a T8170
on its own): its OTA kit type is not established, so it is left out rather than guessed
at, and it simply never gets an `update` entity. Create entities from the devices you
know, and mark a device's entity "up to date" when it is absent from the list — do not
create entities from the returned list alone, or a device would lose its entity the
moment its update is installed.

**Errors.** A cloud hold-off, throttle or outage raises the usual cloud errors
(`RateLimitedError`, `CloudError` — see *Errors map to HA control flow*); let the
coordinator hold the previous result and try again on the next tick. A firmware check
failing is never a reason to fail setup or to mark anything else unavailable.

### Pan/tilt presets

A pan/tilt camera has preset slots, each a stored direction and zoom. The library reads
them, turns the camera to one, and takes that view's live image, so the integration can
offer one "capture" per preset without knowing any command.

#### Which cameras pan, tilt, zoom and keep presets

Ask the station: `station.ptz_support(device_sn, capability)` for
`Capability.PTZ_CONTROL` (one-step pan/tilt), `Capability.PTZ_PRESETS` (read the slots,
turn to one) and `Capability.PTZ_ZOOM` (picture zoom) returns an `Evidence` like
`live_support`: `VERIFIED` (proven on hardware: the T8170), `DECLARED` (the device's thing
description in the eufy app declares the actions and the library sends each as the
device's own handler does, under this station) or `UNKNOWN` (`source` says why: no such
action, or a recipe or route the library does not implement). Create the controls for
anything but `UNKNOWN`. Where the eufy app reaches the device over WebRTC
(`station.app_uses_webrtc(device_sn)`), it sends these commands over WebRTC as well, and
none has been tried over P2P on such a device: all three are `UNKNOWN` there with the
route as `source` (a capability the thing description lacks keeps that reason), and
every pan/tilt, preset and zoom call raises `UnsupportedError` before sending. No
pan/tilt, preset or zoom action is known to work over P2P on such a camera, with or
without a live session.
The table behind it is generated from the app's handlers for
every product (`scripts/gen_ptz.py`), so a new pan/tilt model needs a regeneration, not
code. `profile_for_serial(...).support(...)` answers the same per model, `DECLARED` when
the library sends the actions under *some* station; prefer `ptz_support`.

Storing, deleting, picturing a slot and changing the default each need an action of
their own, which some models lack (a T8423 declares no change of the default). Ask
`station.ptz_action_support(device_sn, action)` with `PtzAction.STORE`, `DELETE`,
`SET_DEFAULT` or `SLOT_PICTURE` (exported from the package root). It grades like
`ptz_support`, from the same generated data: `UNKNOWN` when a capability the action needs
is `UNKNOWN` under `ptz_support` (`PTZ_PRESETS`, and `PTZ_CONTROL` for a store, delete or
slot picture), or when the device's thing description does not declare the action or the
library does not send it as the handler does under this station; `VERIFIED` where proven
on hardware (the T8170) and sent there; else `DECLARED`. Create each control only where
its action is not `UNKNOWN`: the "Save view" button and the `save_preset` target for
`STORE` (with `make_default`, `SET_DEFAULT` too), the `delete_preset` target for `DELETE`,
the slot pictures for `SLOT_PICTURE`, the default select for `SET_DEFAULT`. A call for an
action the model lacks raises `PtzActionUnsupportedError` (an `UnsupportedError`;
`err.action` equals the `PtzAction`) before anything is sent; a slot the camera does not
have, or an empty one, stays a plain `UnsupportedError`.

| call | what | camera |
|---|---|---|
| `station.presets(device_sn)` | the slots as last read (`PresetPosition(index, enabled, zoom, is_default)`), or `None` if never read; no I/O | — |
| `await station.async_refresh_presets(device_sn)` | reads the slots from the camera | **wakes it** |
| `await station.async_preset_image(device_sn, preset)` | turns to `preset`, returns a `CameraImage` (`source=LIVE`, `preset=preset`) taken once the camera has settled (about 7 s after the turn, 8–10 s in all); graded by `station.preset_image_support(device_sn)`, the weaker of `PTZ_PRESETS` and `live_support`: where that is `UNKNOWN` (no presets, or no live open, as for a camera the app streams over WebRTC) it raises `UnsupportedError` before the camera turns | **wakes it**, and leaves it at the preset |
| `station.is_capturing(device_sn)` | whether a live or preset image of the camera is being taken | — |
| `station.default_preset(device_sn)` | the slot the camera returns to on its own when idle (the `is_default` slot), from the last read; `None` if never read or none is set | — |
| `await station.async_set_default_preset(device_sn, preset)` | make `preset` that slot and turn the camera there; returns the re-read slots | **wakes it** |
| `await station.async_pan_tilt(device_sn, PanTilt.LEFT)` | move the camera one step (`PanTilt.LEFT` / `RIGHT` / `UP` / `DOWN`) | **wakes it**, and moves it |
| `await station.async_save_preset(device_sn, preset=None, make_default=False)` | store the current view in the lowest free slot (or in `preset`), optionally make it the default; returns its `PresetPosition` as read back | **wakes it** |
| `station.free_preset(device_sn)` | the slot a save without `preset` would take, from the last read; `None` if never read or the camera is full; no I/O | — |
| `await station.async_store_preset(device_sn, preset)` | store the camera's current view in slot `preset`; returns the re-read slots | **wakes it** |
| `await station.async_delete_preset(device_sn, preset)` | clear slot `preset` (and its default flag); returns the re-read slots | **wakes it** |
| `await station.async_preset_picture(device_sn, preset)` | the JPEG the camera stored for that slot, or `None` when it has none | **wakes it**, without moving it |
| `station.zoom(device_sn)` | the picture zoom as last reported (1.0 = 1x), or `None` before the first report; no I/O | — |
| `await station.async_set_zoom(device_sn, zoom)` | zoom the picture to `zoom` (`MIN_ZOOM` 1 .. `station.max_zoom(device_sn)`) about its centre | **wakes it** |
| `station.zoom_refusal(device_sn)` | why `async_set_zoom` would refuse a zoom now (a `ZoomRefusal`), or `None`; no I/O (see Zoom below) | — |
| `station.zoom_levels(device_sn)` / `station.max_zoom(device_sn)` | the zoom levels the eufy app offers (`(1, 3)` for most, `(1, 3, 5)` on a T8180) and the largest zoom `async_set_zoom` accepts; no I/O | — |

**Build entities from the cached slots, never by waking the camera to look.** The
slots are kept in the session cache, so they are there after a restart; the library
re-reads them whenever the camera is awake anyway (any live or preset image) and emits
`PresetsChanged(station_sn, device_sn, presets)` when they differ. The re-read goes out on
the image's own stream before it closes, so it adds no wait for that stream's stop
(`MEDIA_STOP_RECEIPT_WAIT`); the stream is kept open meanwhile (`MediaStream.keep_open()`),
so the session does not reclaim it as unread while the read waits. The read takes up to
30 s on top of the image: the request's timeout (`REQUEST_TIMEOUT`, 30 s from its start),
which also covers a busy answer within `RESULT_RESEND_WINDOW` (10 s) and its one resend's
result wait (`COMMAND_RESULT_TIMEOUT`, 20 s). Its failure is logged at DEBUG and the image
is returned. So:

- at setup, create per enabled slot a **button** "Capture preset *n*" and an **image**
  entity showing that preset's last capture (`image` platform, `image_last_updated` =
  when it was taken), with unique ids keyed by the slot index;
- when `presets(device_sn)` is `None` (never read), call `async_refresh_presets` once,
  at setup, and offer a "refresh presets" button for later;
- on `PresetsChanged`, add the entities of a new slot; mark those of a removed slot
  unavailable rather than deleting them, so entity ids and automations survive;
- offer a service action `capture_preset(device, preset)` for automations, calling the
  same method.

**One capture at a time is the library's job.** A capture holds the camera for its
8–10 s: a second call for **the same preset** joins it and gets the same image; any
other capture of that camera (another preset, a live image) raises `DeviceBusyError`
at once, before anything is sent, so the camera is never turned away from a view that
is being captured. Turn that into `HomeAssistantError("capture in progress")` (a toast);
do not queue presses and do not make the button unavailable while busy (entities that
flicker unavailable break automations). `CameraBusyChanged(station_sn, device_sn, busy)`
reports the state if a card should show it.

**The camera returns to its default preset on its own.** One slot is the *default*
(`PresetPosition.is_default`, `default_preset(device_sn)`): the camera turns back to it
whenever it goes idle — after a manual turn, a preset capture or motion tracking. So a
preset capture leaves the view on that preset only until the camera sleeps (about 7 s
later); it is not a way to *park* the camera. The default preset **is** the parking
position, and the library sets it (**verified**, T8170: write, read-back, and the camera
back at the new default after 90 s and 5 min of sleep).

#### The default preset as a select entity

Offer one **select** per pan/tilt camera, `EntityCategory.CONFIG`, named "Default
preset", so the choice is also available to automations (`select.select_option`):

| select | from the library |
|---|---|
| created when | `station.ptz_action_support(device_sn, PtzAction.SET_DEFAULT).support is not Support.UNKNOWN` |
| `options` | the enabled slots of `station.presets(device_sn)`, as strings (`"0"`, `"2"`, …), or friendlier labels you map back to the index |
| `current_option` | `station.default_preset(device_sn)`; `None` (unknown) when the slots were never read or no slot is the default |
| `async_select_option` | `await station.async_set_default_preset(device_sn, int(option))` |
| refreshed by | `PresetsChanged(station_sn, device_sn, presets)`: rebuild `options` and `current_option` from `event.presets` (no I/O) |
| available | while the camera's station is available; a capture in progress is an error on select, not unavailability (as for the capture buttons) |

- **Read, don't poll.** Both properties come from the cached slots, never from a wake.
  The library re-reads the slots whenever the camera is awake anyway and after every
  preset write, so a default changed in the eufy app shows up after the next capture or
  live view. The "refresh presets" button (above) covers the rest.
- **Setting it turns the camera** to the new default, as the app does, and returns the
  re-read slots once the camera shows the slot as default (about 1 s on an awake camera,
  plus a wake of 4–6 s on a sleeping one). It also emits `PresetsChanged`, so the select
  updates itself; do not set `current_option` optimistically.
- **Errors**, all raised before or instead of a change, so keep the previous value.
  Catch `DeviceBusyError` before `CommunicationError`, its base class:

  | error | when | HA |
  |---|---|---|
  | `UnsupportedError` | the model has no presets, or the slot is not stored (the last read showed it empty) | `ServiceValidationError` |
  | `DeviceBusyError` | a live or preset image of the camera is being taken: nothing was sent, since the turn would spoil that image | `HomeAssistantError("capture in progress")` |
  | `CommandNotAppliedError` | the camera took the write but the read-back does not show the slot as default | `HomeAssistantError` |
  | `CommandRejectedError` with `code == -502` | the camera asks for confirmation (the app's "set anyway?" dialog) | retry once with `confirm=True` only when a service field requests it, else an error |
  | `CommunicationError` | the camera could not be reached or woken | `HomeAssistantError`; the select stays available |

- `async_pan_tilt` refuses a camera held by a capture the same way (`DeviceBusyError`),
  and `async_save_preset(device_sn, make_default=True)` makes a new parking position:
  pan to it, then save it as the default (see *Saving the current view* below).
- **Deleting the default slot leaves no default.** The camera clears the slot's
  default flag with it, so `default_preset()` is `None` and the select shows unknown
  until another slot is set as default.

The camera stays at the last preset captured only until it next sleeps (above). A preset
image fails with `DeviceTimeoutError` if the stream ends before the camera settles, and
with `UnsupportedError` for a slot the last read showed empty, or for a camera without
presets; keep the previous image of that preset on any failure.

**A battery camera sleeps between calls; the library wakes it.** A standalone T8170 stops
answering about 7 s after its last use (transport keepalives outlast that), so a call more
than a few seconds after the previous one reconnects first (a wake, about 4–6 s) instead of
timing out. Nothing to do in the integration beyond expecting the first image after an idle
gap to take a few seconds.

#### Moving the camera, and editing its slots

`PTZ_CONTROL` (a second profile capability, alongside `PTZ_PRESETS`) covers moving the
camera; with `PTZ_PRESETS` as well it covers editing what its slots hold. The T8410
Indoor Cam 2K Pan & Tilt has `PTZ_CONTROL` without `PTZ_PRESETS` (declared): it offers
`async_pan_tilt` only, and every slot call raises `UnsupportedError` before sending.
`PanTilt`, `PresetPosition` and
`MAX_PRESET_SLOTS` import from the package root
(`from eufy_home_security import PanTilt`).

**`async_pan_tilt` is a step, not a joystick.** Each call moves the camera a fixed
amount and it stops there; there is no "stop" and no hold-to-pan. Map it to four
**buttons** (or a `service` action taking a direction), not to a continuous control —
and expect the user to press repeatedly. It returns once the camera has settled
(`PTZ_SETTLE_SECONDS`, 1.5 s: a step moves for about 0.7 s and ends about 1 s after the
send). A step sent while the previous one still moves shortens it, so queue presses
rather than firing them at once.

**A manual turn does not last.** The camera goes back to its default preset a few
seconds after it goes idle, so panning is for *looking now*, never for re-aiming the
camera. To make a new view stick, pan to it and then `async_save_preset` it (optionally
making it the default) while the camera is still awake. Say so in the UI, or users will report the camera "moving back
on its own" as a bug.

**A camera holds at most 5 stored slots** (`MAX_PRESET_SLOTS`), out of the ten indices a
read reports. Storing into a full camera raises `PresetSlotsFullError` (a
`CommandNotAppliedError`): the camera accepts the command and stores nothing, so the
library reads the slots back to tell. Surface it as "delete a preset first", and free
one with `async_delete_preset`. Every edit returns the
re-read slots and emits `PresetsChanged`, so entity bookkeeping is the same as for any
other slot change.

**`async_preset_picture` shows a slot without moving the camera.** It is the thumbnail
the camera stored when the slot was saved, so it is a picture of *that view* at the time
it was stored — not a current image. It is ideal for a "which preset is which" picker,
and cheap compared to `async_preset_image` (no turn, no stream, no 8–10 s hold). A slot
whose picture the camera does not have returns `None`; show a placeholder, not an error.
Do not present it as a live view — stamp it with the stored capture time or a "saved
view" label.

**A camera that is still moving rejects the next command** with code 1. Over P2P the
library sends any command whose result is 1 to 20 once more at once, as the eufy app
does, and raises the second answer's `CommandRejectedError`; it does not wait for the
camera to stop. An edit issued right after a turn can therefore fail with code 1: retry it
after the turn (about 1 s for a pan/tilt step). Over WebRTC a positive code reads as
success, as in the eufy app, so a busy camera's code 1 raises nothing: wait for the turn
to end before an edit, and trust the read-back. `commands_answered_positive` in
`station.stats().rtc` counts such codes.

#### Saving the current view

`async_save_preset` is the one call a "save view" button or service needs; the
integration never picks a slot index itself. It is fake-tested; the camera behaviour it
relies on is the one verified for the store (6032) and the default (6242) writes.

```python
# the lowest free slot
slot = await station.async_save_preset(device_sn)
# a new parking position
slot = await station.async_save_preset(device_sn, make_default=True)
# overwrite slot 2
slot = await station.async_save_preset(device_sn, preset=2)
# slot: PresetPosition(index, enabled=True, zoom, is_default), as read back
```

- **Without `preset`** it re-reads the slots and stores into the lowest free index, so a
  slot stored in the eufy app since the last read is never overwritten. When the last
  read already shows 5 slots it raises before sending anything.
- **With `preset`** it stores there, in use or not. That re-storing a slot in use
  replaces its view is **declared** (the library sends it and the read-back shows the
  slot in use either way; the new view itself is not confirmed on hardware). Offer this only as an explicit
  "overwrite slot *n*" field; the plain action takes the free slot.
- **With `make_default`** it then makes the slot the default and turns the camera there
  (`async_set_default_preset`); `confirm` is passed to both writes.
- **The view must still be there.** A pan lasts only while the camera is awake (about
  7 s after the last command, or as long as a live view runs); then the camera is back
  at its default. So the flow is: open the live view, pan until the view is right,
  press "Save view" while the view still runs (or within a few seconds of the last pan
  without one), and optionally tick "make default". Say this in the button's
  description.
- `station.free_preset(device_sn)` is the slot a save would take, or `None` when the
  camera is full (or was never read). It reads the cache only, so a card can show
  "delete a preset first" before the press; the save itself re-reads.

A service action on the camera entity, next to `pan_tilt` and `goto_preset`, and a
"Save view" **button** per pan/tilt camera whose `PtzAction.STORE` is not `UNKNOWN`
under `ptz_action_support` (next to the four pan buttons) calling
`async_save_preset(device_sn)`:

```yaml
save_preset:
  target: {entity: {integration: eufy_home_security, domain: camera}}
  fields:
    preset:        # optional: overwrite this slot instead of taking the lowest free one
      required: false
      selector: {number: {min: 0, max: 9, step: 1, mode: box}}
    make_default:
      required: false
      default: false
      selector: {boolean: {}}

delete_preset:
  target: {entity: {integration: eufy_home_security, domain: camera}}
  fields:
    preset:
      required: true
      selector: {number: {min: 0, max: 9, step: 1, mode: box}}
```

`delete_preset` calls `async_delete_preset(device_sn, preset)`. Return the saved index
as an optional service response (`SupportsResponse.OPTIONAL`) if automations want it.

**Errors** (catch `DeviceBusyError` before `CommunicationError`,
`PresetSlotsFullError` before `CommandNotAppliedError` and `PtzActionUnsupportedError`
before `UnsupportedError`, their base classes):

| error | when | HA |
|---|---|---|
| `PresetSlotsFullError` (`slots`, `in_use`) | 5 slots are stored and `preset` is not one of them; nothing was sent when the cached read already showed it | `HomeAssistantError("all 5 preset slots are in use; delete a preset first")` |
| `CommandNotAppliedError`, otherwise | the camera took the write but the read-back shows no store; with `err.command == 6242`, the store took but the slot did not become the default | `HomeAssistantError` |
| `PtzActionUnsupportedError` (`action`) | the model has no such action through this station: `ptz_action_support(device_sn, err.action)` is `UNKNOWN`; nothing sent. In the current data only `async_set_default_preset` on a T8423 raises it | `ServiceValidationError` naming the action, never "no preset slot *n*" |
| `UnsupportedError`, otherwise | a model without pan/tilt presets or without pan/tilt control through this station (a T8423 has no control), or `preset` outside the camera's range (0–9); nothing sent | `ServiceValidationError` |
| `DeviceBusyError` | a live or preset image capture holds the camera; nothing sent | `HomeAssistantError("capture in progress")` |
| `CommandRejectedError` | the camera refused: code 1 to the command and its one resend (still moving), or -502 for the default (`confirm` wanted) | `HomeAssistantError` |
| `CommunicationError` | the camera could not be reached or woken | `HomeAssistantError` |

`async_store_preset` and `async_delete_preset` raise the same errors; a delete that
did not take is `CommandNotAppliedError` with `err.command == 6033`.

**Entity bookkeeping** is the one already in place for `PresetsChanged`, which every
save, delete and default write emits when the slots change: a saved slot gains its
capture button and image entity and joins the default and live-view selects' options;
a deleted slot's entities go unavailable and it leaves the options; the default select
follows `is_default`. A re-stored slot keeps its index and entities, but its stored
picture (`async_preset_picture`) is a new one: refresh a "saved view" thumbnail after
any save of that index.

#### Pan/tilt in a live view

Two calls turn the camera without taking an image, so a live view can show a chosen
preset and switch presets while it runs:

| call | what | camera |
|---|---|---|
| `await station.async_open_live(device_sn, preset=n, wait=True)` | turns to slot `n`, then opens the live stream at once | **wakes it**; the first seconds may show it turning |
| `await station.async_goto_preset(device_sn, n)` | turns to slot `n`; no image, no stream of its own. Returns after `settle` (default: the library's, about 7 s; `settle=0` returns at the camera's receipt) | **wakes it**; a running live stream keeps running |

- **The order is the library's.** A sleeping battery camera must get its live open
  straight after the turn, or it sleeps and returns to its default before the stream
  starts; `async_open_live(preset=)` does both in that order. Build the broadcast as
  `StreamBroadcast(lambda: station.async_open_live(sn, preset=chosen(), wait=True),
  standalone=station.is_standalone)`, with `chosen()` returning `None` for "camera
  default".
- **Neither call ends a stream.** A change of the chosen preset while a view runs is one
  `async_goto_preset(sn, n, settle=0)`: the viewers see the camera turn. A change with no
  viewer sends nothing; the next open uses it.
- **Both check before sending**, as the other preset calls: `UnsupportedError` for a
  camera without presets or a slot the last read showed empty (an open at a stale slot
  raises rather than silently opening at the default), `DeviceBusyError` while an image
  capture holds the camera, `ValueError` for `preset=` without `device_sn`. A go-to the
  camera refuses raises and opens nothing.
- **`async_preset_image` opens its own stream.** On a standalone camera (one stream) a
  "capture preset *n*" press while a view runs has to end the view first; on a HomeBase
  it would run beside the view on an extra session, within the session budget, as a
  live still does (see [Costs and limits](#costs-and-limits); not verified with a
  HomeBase camera that has presets). Only the go-to and the open-at-a-preset share
  a running view.
- **`FakeStation.gotos_while_streaming`** records, per go-to, whether a live stream of
  that channel was open, so "switching while watching does not end the view" is testable
  without private state; **`preset_queries_while_streaming`** does the same per slot
  read (6034).

#### Zoom

`PTZ_ZOOM` (a profile capability) covers the picture zoom: `async_set_zoom(device_sn,
zoom)` with `MIN_ZOOM` ≤ `zoom` ≤ `max_zoom(device_sn)`, and `zoom(device_sn)`,
the zoom the camera last reported. The camera reports it after every write, go-to and
live open, and the library emits `ZoomChanged(station_sn, device_sn, zoom)` when it
differs, so the entity follows the camera rather than what was last sent. It works the
same for a standalone T8170 and for one paired to a HomeBase 3.

- **Zoom is for the running view.** It lasts while the camera is awake and watched: a
  go-to sets the slot's own stored zoom, and a reopened view or the idle return (~7 s)
  is back at 1x. Offer it next to the live view, not as a setting: closing a zoomed
  view and opening it again gives 1x. When the link drops, `zoom()` is set to 1.0 and
  `ZoomChanged` is emitted.
- **A `number` entity fits** (slider 1 to `station.max_zoom(device_sn)`, step 0.5, unit
  "×"): the camera honours fractions and reaches the asked zoom within 10 %. The maximum
  is the largest level the eufy app offers (`station.zoom_levels(device_sn)`: 3x for
  most models, 5x on a T8180), and 12 on the T8170, whose 1–12 range is verified on
  hardware (a T8170E, on the same serial prefix, keeps 3x).
- **Zoom depends on the view; gate it with `station.zoom_refusal(device_sn)`.** It
  returns `None` where `async_set_zoom` would send a zoom in range, else a `ZoomRefusal`
  (exported from the package root), from the camera's last reported parameters and the
  live views open, with no I/O; `async_set_zoom` raises `ZoomRefusedError` (an
  `UnsupportedError`) with the same value in `err.reason`, from the same decision, so
  map the error by `err.reason`, not by its message. Ask it again on each
  `StationStateChanged` and after each live open and close (a broadcast's
  `on_stream_closed` tells the close). Its values: `NO_ZOOM` (`ptz_support` grades
  `PTZ_ZOOM` `UNKNOWN`); `DUAL_VIEW` where
  `devices.ptz.zooms_in_dual_view(product_code)` is False (the T8170, T8170E, T8180,
  T8416 and T8425) and the camera is in dual view (its `view_mode` setting);
  `UNREADABLE_VIEW_MODE` when such a camera reports a view mode the library cannot read;
  `FIXED_LENS_VIEW` for a camera that lists lenses (`station.lenses(device_sn)`) while
  the live view the integration opened last among those still open shows its fixed lens
  alone (`lens_view=LensView.MAIN`); the stacked, picture-in-picture and moving-lens
  views zoom, and with no view open the lens rule refuses nothing; a view-mode refusal
  (`DUAL_VIEW`, `UNREADABLE_VIEW_MODE`) comes before the lens one. A view mode not yet
  reported reads as not dual, as in the eufy app; so does the T8416's, whose `view_mode`
  is write-only: the camera never reports a view mode the library reads, so its zoom is
  sent in every view. Where `zooms_in_dual_view` is True (the T8172 eufyCam S4, T8172E,
  T8174, T7100, T8E00 and T8E00E) zoom works in dual view too, as in the eufy app.
  `async_set_zoom` also raises `ValueError` outside the range (after a refusal: a
  refused zoom raises `ZoomRefusedError` whatever its value) and `DeviceBusyError`
  during a capture (`station.is_capturing(device_sn)`, which `zoom_refusal` does not
  report); it sends nothing then. Show `zoom()`, and `None` as unknown, not as 1x.
- **Crossing 2x changes the stream's picture size.** From 2.5x up a T8170 streams at
  2304×1296 instead of 2880×1616 (at `live_streaming_resolution` 1080p: 1920×1080 →
  2304×1296). A `StreamBroadcast` follows it by default (see the live-stream section);
  the view carries on. Zooms up to 2x keep the size. Neither `live_streaming_resolution`
  nor the handler's `fixed_resolution` (1700/1018) keeps the size fixed under zoom.
- **Pan steps grow with the zoom.** `async_pan_tilt` turns the camera a fixed angle, so
  at 8x one step moves the view more than a frame width. Offer pan/tilt at low zoom, or
  say so in the card.

How the camera behaves during a view (T8170, see the
[hardware verification](../reference/hardware-verification.md)):

- **The camera holds a preset for the whole view.** A view opened at a preset stays
  there (two minutes observed), well beyond the ~7 s idle return, because the stream
  keeps the camera awake; the idle return happens after the view ends.
- **A cold open shows the default first.** On a camera asleep for over a minute, the
  first keyframes (about 2 s) show the default view, and the chosen preset from about
  4 s after the call. Nothing to do; do not hide the first frames.
- **A go-to while watching turns the running stream.** The turn takes about 7 s and
  may sweep through other views; the stream does not end and the picture size does not
  change between two presets of the same zoom. A go-to to a preset with another zoom
  across 2x changes the size like a zoom does, and the broadcast follows it.
- **A pan step while watching holds** for the rest of the view (60 s observed); the
  camera returns to its default only once the view ends and it goes idle.
- **Several viewers share the turn.** A go-to during a broadcast with two viewers
  reaches both, with no error and no size change; one leaving does not end the other's
  view.

### Doorbell quick responses

A doorbell's quick responses are the short recorded messages the eufy app's live view
offers to play to a visitor ("We will be right there", the owner's own recordings). The
library reads the list the doorbell holds and plays one by its id
([commands.md § Quick responses](../protocol/commands.md#quick-responses-1350--6237-ecb-1706-declared-app)).
Both are **declared** from the eufy app and not verified on hardware.

```python
evidence = station.quick_response_support(device_sn)  # play: Evidence
listing = station.quick_response_list_support(device_sn)  # list: Evidence
responses = await station.async_quick_responses(device_sn)  # tuple[QuickResponse, ...]
station.quick_responses(device_sn)  # last list read, no I/O; None before
await station.async_play_quick_response(device_sn, responses[0].voice_id)
```

`EufySecurity` has the same five calls by device serial
(`client.quick_response_support(device_sn)`, …) on the station `station_for(device_sn)`
names. For a device no station the client runs is or serves, the two support calls answer
`UNKNOWN` with that reason and `quick_responses` None, as a station answers for a device
not paired to it; the list and the play raise `UnsupportedError`. A `QuickResponse`
carries `voice_id` (int), `name` and `path` (str or None).

Which devices: create the controls where `quick_response_support` is not `UNKNOWN`. It is
`DECLARED` where the device's thing description offers the play under this station and the
library sends it as the device's handler does; `UNKNOWN` with the reason (`source`) for a
device not paired here, a model without the action (cameras, older wired doorbells), a
doorbell whose conditions name other stations or a newer station firmware than this one (a
T8210 on its own gets none; behind a HomeBase 3 only from 3.8.2.8), a doorbell whose
handler sends no play (the eufy app sends nothing either), or a device the eufy app reaches
over WebRTC. A firmware update of the doorbell or its station can change the answer:
re-read it after a `DevicesChanged` whose `firmware` names either (see
[Refreshing on purpose](#refreshing-on-purpose) for when a list brings it and the other
calls to re-read).
`quick_response_list_support` is `UNKNOWN` also for a doorbell that holds no list (it
plays by id only): offer no list there.

| entity | created when | options / value | action | refreshed by | available |
|---|---|---|---|---|---|
| `select` "Quick response" (or a button per response) | `quick_response_support` and `quick_response_list_support` not `UNKNOWN` | `name` of each `QuickResponse` (the id as fallback), from `quick_responses()`; no current value (playing is an action) | `async_play_quick_response(device_sn, voice_id)` | `async_quick_responses` at setup and on demand (a "reload" button or when the options open); whether the query wakes a battery doorbell is not measured | the station's session is up |
| service `play_quick_response(voice_id)` | `quick_response_support` not `UNKNOWN` | — | `async_play_quick_response` with any 32-bit id | — | as above |

| error | when | HA |
|---|---|---|
| `QuickResponseUnsupportedError` (`reason`; an `UnsupportedError`) | the library sends nothing to this device (as the support grade says); nothing sent | `ServiceValidationError` with the reason |
| `UnsupportedError`, otherwise | a device no station of this client serves (`EufySecurity` calls only); nothing sent | `ServiceValidationError` |
| `ValueError` | a `voice_id` that is no 32-bit int; nothing sent | `ServiceValidationError` |
| `CommandUnsupportedError` / `AccountRejectedError` / `CommandRejectedError` | the station refused the play (result code -103 / -104 / other) or the list query (receipt code) | `HomeAssistantError` naming the code |
| `CommandNotAppliedError`, `DeviceTimeoutError` | no result for the play within its result wait (20 s), or no list within the request's timeout (30 s) | `HomeAssistantError`; retry later |

A play returns when the station's result code is 0: the station took it. Nothing reports
that the doorbell played it, so show no "played" state. A list the eufy app would show as
empty (an entry without a usable id) reads as no responses, with one warning in the log.

### Talkback

The library describes talkback per device from the eufy app's own data
([media.md § Talkback](../protocol/media.md#talkback-declared-eufy-app)). It sends
AAC-LC on an existing live view, P2P or WebRTC, in full duplex (a talk toggle) or half
duplex (push-to-talk, a hold-to-talk button).

```python
talk = station.talkback(device_sn)  # Talkback | None; no I/O
evidence = station.talkback_support(device_sn)  # Evidence
blockers = station.talkback_blockers(device_sn)  # tuple[TalkbackBlocker, ...]; no I/O
```

`talkback` is None for a device not paired to the station or whose thing description
declares no talkback. A `Talkback` carries `offered` (True, False, or None when the
account's country is unknown and decides it), `route` (`TalkbackRoute.P2P` or `WEBRTC`, as
the live view), `connect` (the station kind it is reached through), `skip_command`,
`duplex` (`TalkbackDuplex.FULL` or `HALF`), `codec` (`TalkbackCodec`, the declared value,
which the app reads in half duplex only: 2 forces PCM), the `start` and `stop` recipes the
device's handler sends there (None where the app sends none), `start_call` and `stop_call`
(the WebRTC call each rides, None over P2P), `format`, the audio the library sends, and
`target`, the station serial and channel of the camera it talks to (None where the cloud
reports no channel for the device). `format` is
`P2P_FORMAT` in full duplex (AAC-LC, 16 kHz mono, 1024 samples a frame, 32 kbit/s,
frames up to 640 bytes), `P2P_HALF_FORMAT` in half duplex where the declared codec is
AAC-LC (the same encoder, frames of 10 bytes or less not sent), `RTC_FORMAT` over WebRTC in
either mode (the same encoder, frames up to 775 bytes), else None. Test
`supported_p2p_format` or `supported_rtc_format` for the route in use, or `supported_format`
for either. In full duplex over P2P the app encodes as the live stream's audio: AAC-LC (live
audio codec 0) in this format, AAC-ELD (7) as AAC-ELD, any other codec not at all; every
frame carries audio type 0.
`push_to_talk` is True in half duplex, and `talk_limit` is then
`HALF_DUPLEX_TALK_LIMIT` (60 s), else None. These types import from
`eufy_home_security`.

`talkback_support` is `DECLARED` for a device the app offers talkback to, over P2P in
full duplex or in half duplex with a declared AAC-LC codec, or over WebRTC in either mode
where the library opens its live call (`rtc=True` and a route `live_support` declares; a
device on its own included, [which products](../protocol/rtc-signaling.md#talkback-app)),
with a start and stop the library has (or none, where the app skips them); its `source`
names the route and the mode. Else `UNKNOWN` with the reason (`source`): not offered or the
country unknown, a WebRTC route without a live call here, a start or stop without a library
form, an unknown mode, half duplex over P2P with another codec (the T8420 declares PCM), no
channel from the cloud. Nothing of half duplex or of WebRTC talkback is verified on hardware
yet.

`talkback_blockers` names the device settings that keep the eufy app's bottom-menu talk
button from starting (its hold-to-talk button does not check them):
`TalkbackBlocker.SPEAKER_OFF` while `speaker_on_off` reads off, `MICROPHONE_OFF` while
`microphone_on_off` does (the app says audio is disabled). It reads the state already held,
as the app reads the switch: the device's P2P block over the cloud's copy, and where
neither reports it the model's default from its thing description. Among the talkback
products that default is off for the speaker and microphone of the T7100, T8E00, T8E00E,
T8P00, T8P10 and T8790 and for the T8217's microphone, so such a device shows a blocker
until it reports the switch on. It is empty before a state, for a device not paired here
and for a model without the setting. It is state, not support: the grade stays `DECLARED`,
and talkback itself does not check it. Hide the control or say why before a press.

With a subscriber already watching `broadcast`, poll
`broadcast.talkback_unready_reason(talk)` until it is None and pass the descriptor from
`Station.talkback` for that camera: a descriptor whose `target` is not the live stream's
station serial and channel is refused. The reason is the message `async_talkback` would
raise: no subscribed live view or none receiving pictures yet; in full duplex over P2P, live
audio that is not AAC-LC; in half duplex, and over WebRTC in either mode, live audio that is
AAC-ELD (no live audio is needed otherwise). `broadcast.talkback_ready` stays the
full-duplex check (over P2P live AAC-LC), and `broadcast.live_audio` (`LiveAudio.AAC_LC`,
`AAC_ELD`, `OTHER`, or None before any audio) says what the live view carries, so a camera
with its microphone off or AAC-ELD audio can be told apart before a press.
`MediaStream.talkback_unready_reason(talk)`, `MediaStream.live_audio`,
`MediaStream.talkback_ready` and `MediaStream.async_talkback(talk)` offer the same for the
raw P2P stream, and `RtcLiveStream` has the same members. The broadcast checks what its
stream offers (those members, the `TalkbackStream` protocol, exported from the package
root), not its type: a stream wrapped by `open_stream` keeps talkback when the wrapper
forwards them, and one that forwards only `talkback_ready` and `async_talkback` keeps full
duplex only. The context leases one speaker: per station session over P2P, per camera over
all its live views over WebRTC (its type is `RtcTalkbackSpeaker`, with the members of
`TalkbackSpeaker`).

Over WebRTC a camera that sends AAC-ELD cannot be talked to while its microphone is on,
although `talkback_support` says `DECLARED`: the codec is known only once live audio
arrives (a T8215 probably sends AAC-ELD). A live view opened with the microphone off
should take a talk (not verified); one that already received AAC-ELD has to be opened
again after the microphone went off. So show `talkback_unready_reason` instead of a talk
button that fails, and do not require the microphone for WebRTC talkback as full duplex
over P2P does.

Entering the context can take a while on the first talk of a WebRTC live view behind a
HomeBase 3 or HomeBase Mini: the station's data call is placed then (usually seconds, at
most 20 s), before the 4 s for the camera's answer. Later talks on the view use the same
call. Show a "connecting" state until the context is entered and let a release cancel
it.

```python
async with broadcast.async_talkback(talk) as speaker:
    async for access_unit in encode_microphone(speaker.format):
        await speaker.send(access_unit)
```

Have the microphone encoder use `speaker.format` and pass one raw AAC-LC access unit per
`send`. The library builds the ADTS frame, paces the audio, and drops frames outside the
format's size limits. Exiting the context stops talkback and drops its queued retries,
including on cancellation and after a start the camera refused (the app sends that stop
too).

**Hold-to-talk (half duplex).** One context is one press: enter it on press, send while
held, leave it on release (or cancel). While the button is held, mute the live view's
audio in the player and restore the user's previous mute state on release, as the eufy
app does; the library does not drop the camera's audio for you. The library ends a press
at `talk.talk_limit` (60 s, the app's): `speaker.active` turns False, `send` raises
`UnsupportedError` naming the limit, and the stop goes out at once; leaving the context
then sends no second stop. Tell the user to press again. The app's newer hold button
starts on touch down; its older one waits for a 500 ms hold, which a consumer may copy as
its own debounce. A press while one is held gets `DeviceBusyError`; there is no minimum
gap between presses.

- `UnsupportedError` means the live view is not ready for this descriptor (the reason
  above), the stream ended or the talk limit was reached before a send, or the
  descriptor cannot be used on that camera.
- `DeviceBusyError` means a talk is under way already: over P2P on the station session, over
  WebRTC to the same camera on this or another live view. Nothing was sent; try again once
  that talk has ended. Two P2P live views of one camera are not kept apart: each has a
  session and a speaker of its own.
- `TalkbackBusyError` (a `CommandRejectedError`, code -114) means the camera refused the
  start because another client is talking to it; try again later.
- `CommandRejectedError` means the station refused the start or stop command.
- `DeviceTimeoutError` means the station did not confirm a talkback command in time, or over
  WebRTC did not take the data call within 20 s. Over WebRTC new presses can fail the same
  way until 20 s after the last one the station left unanswered; pressing again meanwhile
  does not make it longer. On a T8223 or T8224 on its own (firmware from 3.3.7.6 or 3.4.7.6)
  a press within 10 s of opening the view can fail so too, when the device did not answer
  the open: press again.
- `CallRefusedError` with code 480 (WebRTC) means the station refused the data call: every
  live view on that login ends, this one included; open the view again.
- `CommunicationError` when the context exits (WebRTC) means the connection for the stop was
  gone or ended before its answer, so the camera may not have got it. The live view goes on
  when only the data call was lost; closing it ends the live call.
- `ValueError` means the caller passed an empty access unit to `send`.

The revised sender still awaits hardware verification. The
[hardware report](../reference/hardware-verification.md#reported-by-users) describes
the earlier full-duplex prototype; half duplex and WebRTC talkback are declared from the
eufy app only. Over WebRTC no error tells that the camera played nothing: the start was
answered and the packets left. The log line at the end of a talk says whether the camera had
reported receiving packets of that talk; a camera may never report, and a short talk can end
before its first report.

### Arming groups

The eufy app's Group Control arms or disarms several stations at once: a group is a
house-level list of members (a HomeBase or a standalone device) each with the guard mode
it takes. The library reads and writes the groups in the cloud and activates them as the
app does; none of it is verified on hardware or against the live cloud yet.

```python
from eufy_home_security import ArmingOutcome, GuardMode

listing = await eufy.async_arming_groups()  # ArmingGroupList(house_id, groups, guided)
group = await eufy.async_create_arming_group("Leaving", {hub_sn: "away", solo_sn: GuardMode.AWAY})
await eufy.async_update_arming_group(group.group_id, name="Out")  # or members={...}
activation = await eufy.async_activate_arming_group(group.group_id)  # changes alarm state
logs = await eufy.async_arming_group_logs(group.group_id)
await eufy.async_delete_arming_group(group.group_id)
```

The models are exported from the package root: `ArmingGroupList`, `ArmingGroup`,
`ArmingGroupMember`, `ArmingGroupPreset`, `ArmingGroupLog`, `ArmingActivation`,
`ArmingMemberResult` and `ArmingOutcome`.

- **The house.** Without `house_id` every call works on the house holding this account's
  stations (`ValueError` when they are in several houses: pass `house_id`). The app's
  shared-devices view has no groups, and a house with a T9000 uses the app's professional
  arming instead (`UnsupportedError` for both). Each call reads the house list and the
  house's device list first; nothing is cached, so read groups on a user's request or on
  a slow timer, not per poll.
- **Refusals before any write.** A name the app refuses (blank, over 31 characters with
  one above U+00FF counting two, special characters such as `!`, `/`, `'` or an emoji)
  or already used in the house, no member, or an unknown mode code: `ValueError`, before
  any request for the name and the modes. A member that is not a station or standalone
  device of the house (a paired camera, say), a 21st group, a custom mode a member's
  station does not have while that station's mode list is known, or Off (6) for a
  station the eufy app does not offer it on or that this client has no local station for
  (`Station.target_mode_name`; a member without a local station that the group already
  stores with Off keeps it): `UnsupportedError`. Each member's `mode` title is its
  station's name for the mode (a custom mode's own title) where the station's list is
  known.
- **Off as a member's mode.** Pass `GuardMode.OFF` or 6: the name `"off"` stores Disarmed,
  also for a member the group holds with Off. A member whose local station no longer offers
  Off (its keypad was removed) is refused in `members`, even when the group stores Off for
  it: give it another mode or leave it out. A rename keeps it, and an activation reports it
  as `FAILED` with nothing sent, unless the station already reports Off.
- **Activation changes the alarm state** of every member: offer it as a button or a
  service action the user presses, never from an automation the integration starts by
  itself. The activation is recorded in the cloud first; if that fails it raises and no
  station is touched. Then each member gets its mode over its own session, concurrently
  and without retry. `activation.results` has one `ArmingMemberResult` per member:
  `CHANGED` (with `applied`), `ALREADY` (it reported that mode; nothing sent),
  `SKIPPED_OFFLINE` (its session is down; a station reached on demand is woken instead)
  or `FAILED` with `error` (the station's typed error, or `UnsupportedError` for a member
  this client has no local station for: remote, served by another account, left out).
  `activation.complete` is true when every member is in its mode; otherwise tell the user
  which members failed, as the app's "Activate Again" does. The guard-mode changes arrive
  as `GuardModeChanged` like any other.
- **Status.** `ArmingGroup.active` is the cloud's flag for the last activated group; whether
  a group is in effect is better read from the members' own guard modes.
- **Logs.** `ArmingGroupLog.create_time` is the cloud's epoch seconds;
  `ArmingGroupLog.created_at` is the same as an aware UTC `datetime`. `user_name` is the
  name an activation was recorded under: the library sends the account's nickname, as
  the app does: the login answer's `nick_name`, else the account profile's, read once on
  the first activation without a login and kept with the cached session
  (`EufyCloudApi.async_activation_user_name`; `display_name` reads it without a request);
  the e-mail's local part only when neither names one. The members' guard-mode writes still carry the e-mail's local part.

### Station configuration

`Station.async_get_config()` returns a `StationConfig`: one read model of what the eufy
app shows on a HomeBase's Security and settings pages. Build a configuration card, a
"Security mode" select and the per-mode entities from it; the integration needs no mode
table of its own.

```python
config = await station.async_get_config()  # refresh=True: fresh P2P read + cloud list once
for mode in config.modes:  # ModeInfo(code, name, icon, custom), app order
    ...
config.settable_modes  # what async_set_guard_mode writes on this station
config.mode_tables[GuardMode.AWAY]  # ModeTableView | None, per device: action, delays
config.schedule, config.schedule_default  # weekly slots (1254) and the mode outside them
config.cross_camera  # switches, chosen cameras, tracking groups
config.alarm_volume, config.time_zone  # with config.setting_keys naming the setting
config.sources["schedule"]  # ValueSource.P2P / CLOUD / APP_DEFAULT
station.config  # the same, built from the current state, no I/O
```

- **Defined modes.** `config.modes` lists the modes the station has, in the app's order
  (`MODE_ORDER`: Home, Away, Off, Custom 1-3, Disarmed, Schedule, Geofencing):
  - Home, Away and Disarmed always, with their fixed names;
  - Custom 1-3 only when the station's mode list (param 1256, usually the cloud's copy)
    names them, with the user's title (`Custom N` when the title is blank), and while the
    station reports one as its mode;
  - Schedule when the schedule has a slot or Schedule is selected;
  - Off where the eufy app offers it: the mode list names it, or the station has a keypad,
    a firmware from the app's threshold on and is no T7000, T8N00, T9000 or T90H1
    (`StationState.adds_off_mode`); also while the station reports it;
  - Geofencing while it is selected: the library cannot tell whether a station offers it
    otherwise. The eufy app shows a Geofencing tile among its modes all the time, but
    geofencing follows the phones running the app, which Home Assistant cannot do, so it
    is never in `settable_modes`.

  A mode outside `modes` does not exist on the station: mark its per-mode entities
  unavailable (or do not create them) instead of showing `unknown`. Without a mode list
  from either source (`config.sources["modes"]` is `APP_DEFAULT`) no custom mode is
  listed; the client's cloud refresh fills it in.
- **Setting a mode.** `async_set_guard_mode` writes every mode in `settable_modes`: the
  defined modes except Geofencing, and except Off where the station reports it but the
  eufy app does not offer it. Off (6) turns all alarms off, Disarmed (63) disables the
  devices' triggers: show both where both are settable, and keep a plain "disarm" action
  on `DISARMED`, which every station takes. The name `"off"` parses to `DISARMED`; pass
  `GuardMode.OFF` or 6 for Off. To save a mode and restore it later, keep the code
  (`int(mode)`), not the name: a saved `"off"` would come back as Disarmed. Off on a
  station that does not offer it is refused (`UnsupportedError`, nothing sent). A custom
  mode is written through 1224 like a built-in one; one the station does not have is
  refused (`UnsupportedError`, nothing sent) while its mode list is known, and sent as
  asked while it is not. A station model whose `config_support(StationFeature.GUARD_MODE)`
  is `UNKNOWN` (the T8021, whose thing description has no guard-mode selection, and the
  T8028, whose handler builds no 1224 request) is refused before sending
  (`UnsupportedError`, `device_sn` the station): hide the mode control there. A station
  whose model is not a station on record is written as before.
- **Names.** `ModeInfo.name` is the display name. For a code alone, `GuardMode.label` (or
  `guard_mode_label(code)`, which also names an unknown code) gives the sentence-case
  label: Away, Home, Schedule, Custom 1-3, Off, Geofencing, Disarmed.
- **Mode tables.** One entry per defined mode that has a table (Home, Away, Custom 1-3,
  Disarmed): each device's action mask (`ModeDeviceAction.flags` names its bits) and its
  entry (`alarm_delay`) and exit (`leaving_delay`) delays, read from the devices' own
  per-mode parameters in the dump (a write's read-back updates them at once), else from
  the copy the station stores per mode (on a HomeBase 3, 1157-1161 and 1177, usually from
  the cloud list, which lags a write until the next list fetch). None when no source
  carries the table (a mode never configured); a table is never invented.
  Where the stored copy lives depends on the model
  (`mode_table_storage(product_code)`):
  - `ACTION_PARAMS` (T8001, T8002, T8010, T8025): the devices' per-mode parameters only.
    So does a camera or doorbell that is its own station: its table has its own entry
    (`ModeDeviceAction.own_station` is True), whose `flags` hold `record` and
    `notification` only. A mode it does not report has the cloud's copy of those
    parameters; `ModeTableView.reported` is then False on a held connection, and True on a
    camera reached on demand, whose state is that copy.
  - `HB3_TABLES` (T8030): the devices' parameters, else 1157-1161 / 1177.
  - `PRO_ALARM` (T8020, T8023, T8024, T8026): the devices' parameters, as the eufy app
    reads these models, else the station's 61300 Home, 61301 Away, 61307-61309 Custom 1-3
    and 61306 Disarmed (the parameter dump first, then the cloud list). The per-mode
    settings (`camera_action_<mode>`, `alarm_delay_<mode>`, ...) read the same copy where
    the device's block lacks them.

  The integration needs no per-model code: `config.mode_tables`, the per-mode settings
  and the writes below pick the layout. On these models the tables are *declared*
  (`config_support`), not tested on hardware.
- **Delay choices.** An entry (`alarm_delay`) or exit (`leaving_delay`) delay takes one of
  `MODE_DELAY_CHOICES` (`from eufy_home_security import MODE_DELAY_CHOICES`: 0, 15, 30,
  45, 60, 180, 300 s; 0 is off), the list the eufy app offers on every station. No model
  has a list of its own; a station whose `config_support(StationFeature.MODE_DELAYS)` is
  `UNKNOWN` (the app offers no delays there, or the library cannot send them) gets no
  delay control at all: among the declared models, the pro-alarm stations (T8020, T8023,
  T8024, T8026), where the eufy app shows no entry or exit delay. On such a station the
  paired devices list no per-mode delay settings (`station.has_setting(key, sn)` is
  False), and none of the per-mode actions where mode tables are `UNKNOWN`; a station of
  no model on record lists all of them. The per-mode delay settings carry the same list
  as `setting.values`.
- **Cross-camera tracking time.** `config.cross_camera.continuous_time_s` is the
  continuous tracking time in seconds (120-1800); `continuous_time` is the same choice
  as the setting's value (`setting_keys["cross_camera.continuous_time"]` names the
  setting): an option index on a HomeBase 3 (1 = "3 min" = 180 s), titled by the
  setting's `labels` and written with `async_set_setting`.
- **Cross-camera cameras.** `config.cross_camera.eligible` lists the serials tracking can
  follow, by channel: every paired device the eufy app's list offers (it leaves out
  sensors, keypads and sirens; a paired lock is listed, as in the app).
  `station.cross_camera_eligible()` gives the same from the cloud's device list, without
  a state. Offer these in the card's camera picker and group editor instead of picking
  by device kind: `async_set_cross_camera_cameras` and `async_set_cross_camera_groups`
  refuse any other serial with the same rule, and `None` chooses all of them.
  `cameras` None means every one of them is chosen. Declared from the app.
- **Missing and unreadable values.** A value no source carries is None and has no
  `sources` entry. A value a source carries but that does not decode is named in
  `config.unreadable` with the reason; the field falls back to the next source, else None.
- **Changes.** `StationConfigChanged(station_sn, revision, fields)` is emitted (through
  `Station.subscribe`) after any state update that changes the configuration: a parameter
  dump, a cloud refresh, a write's read-back; the first configuration is emitted too, with
  every field. Nothing is emitted when no field changed. Re-read `station.config` and
  refresh what `fields` names. A guard-mode change arrives at once as `GuardModeChanged`;
  the configuration follows with the next dump.
- **Revision.** `config.revision` changes whenever any field changes and is the same for
  the same content in every process (it fits a JSON number exactly). A write call that
  takes `expect_revision` reads the station fresh first and raises `ConfigChangedError`
  without sending anything when the revision differs; `err.config` is the fresh
  configuration, so a card shows it and asks the user to redo the edit. It does not raise
  when that read changed only `sources`: the guard mode of a camera reached on demand comes
  from the cloud until the write's own connection reads the same value. `ModeInUseError`
  (an `UnsupportedError`) refuses a change to a mode that is in use; its `reason` is a
  sentence a UI can show.

#### Changing the configuration

```python
info = await station.async_create_custom_mode("Garden", icon=3, expect_revision=rev)
info = await station.async_rename_custom_mode(GuardMode.CUSTOM_2, "Yard")  # ModeInfo
await station.async_delete_custom_mode("custom_2")
from eufy_home_security import GuardMode, Schedule, ScheduleSlot, Weekday

schedule = Schedule(
    account_id=None,
    slots=(ScheduleSlot(Weekday.MONDAY, time(8), time(17), GuardMode.AWAY),),
)
slots, default = await station.async_set_schedule(schedule, default_mode=GuardMode.DISARMED)
await station.async_set_cross_camera_cameras([cam_sn, other_sn])  # 2 or more; None: all
await station.async_set_cross_camera_groups([[cam_sn, other_sn]])  # []: no group
await station.async_set_mode_actions("away", {cam_sn: {"camera_siren": True}})
```

- **Slots to midnight.** A slot that runs to the end of its day has `end` 00:00
  (`slot.ends_at_midnight`; show it as 24:00). The eufy app stores and shows that end as
  23:59, and the library reads 23:59 (or a stored 24:00) as 00:00 and writes it back as
  23:59, so a card that re-sends the slots it read leaves them unchanged. Build one with
  `end=time(0)` (an end of `time(23, 59)` is the same slot). A slot over midnight is two
  slots, to 00:00 and from 00:00 on the next weekday, as the app stores it. Declared from
  the app, not tested on a station.
- **What is sent.** Each call reads the station fresh, changes the one object and writes
  it whole: the mode list (1256: add, rename or delete), the schedule (1254) and, when
  it changes, the mode outside its slots (1257), the tracking cameras (1072) or groups
  (1073), a mode table (1255). Nothing is sent for a value the station already holds.
  Writes of one object are serialised per station, so two concurrent edits keep each
  other's changes. On a HomeBase 3 (T8030) each is verified: written, confirmed, checked
  in the eufy app and restored (the 1257 default and the tracking switches aside); on
  other models they are declared from the eufy app (`config_support` grades them).
- **A new custom mode.** The station seeds its device table: every camera records and
  notifies, every sensor notifies (a motion sensor also reacts to motion), no delays;
  change them with `async_set_mode_actions`. `icon` is the app's `iconType` 0-7; the
  default 7 (`DEFAULT_MODE_ICON`) shows as the app's sliders ("customize") icon.
- **Refused before sending.** `UnsupportedError` when `config_support` of the call's
  feature is `UNKNOWN`, for a tracking serial not in `cross_camera.eligible` (a sensor,
  a keypad, another station's camera), for a mode list that cannot be read or that no
  source carries yet (a station without a cloud copy: refresh first). `ValueError`, with
  a message a card can show: a mode name that is empty, over 30 characters or already
  used, an icon outside 0-7, a fourth custom mode, a built-in or missing mode to rename
  or delete, a schedule slot or default whose mode the station does not have, an empty
  camera choice or group, a camera listed twice. A schedule's own rules (start before
  end, no overlap) raise their `ValueError` when the `ScheduleSlot` / `Schedule` is
  built. `ModeInUseError` (`reason`) for deleting the current mode or one the schedule
  uses. `ConfigChangedError` for a stale `expect_revision`.
- **`expect_revision`.** Pass the `revision` of the configuration the user edited; the
  call compares it with the fresh read it writes from, leaving out what that read changed
  in `sources` alone. On `ConfigChangedError` show `err.config` and let the user redo the
  edit.
- **Confirmed, then shown.** A write counts only when the station confirms it. Where its
  parameter dump carries the value (1072, 1073, 1257, the mode tables), a fresh dump must
  show it (`CommandNotAppliedError` otherwise). A HomeBase 3's dump carries neither the
  mode list nor the schedule: there the station's zero receipt confirms it, and
  `station.config` shows the written value at once (source `P2P`) until the cloud's copy
  changes after the write; the next cloud refresh then carries it. A mode table a
  pro-alarm station keeps only in its stored copy (61300-61309) is confirmed the same
  way: by the dump where it carries the param, else by the zero receipt. So is a mode that
  a camera on its own does not report.
- **Never blind.** A mode table write replaces the whole mode, so it is refused before
  sending (`UnsupportedError`) when neither the devices' parameters nor the stored copy
  give the current table, when the stored copy does not decode, or when it makes a
  trigger sound a siren accessory (the library's table would clear that). On a camera that
  is its own station the source is the camera's own fresh parameters, or, for a mode it
  does not report, a device list fetched for the write; a delay or siren trigger the fresh
  parameters lack while another copy has it on is a refusal too.
- **Ask first.** `StationFeature.alarm_affecting` names the writes that change how the
  station alarms (schedule, mode tables and delays, guard mode): confirm those with the
  user. Within a mode table, `MODE_ACTION_ALARM_AFFECTING` names the flags that make a
  device or the HomeBase sound or flash on a trigger, so a card can confirm a siren
  toggle and pass a record or notification toggle straight through; a delay is always
  alarm-affecting. Per setting, `setting.alarm_affecting` says the same (the alarm
  volume and tone sound the HomeBase when written). The bulk mode-table write is refused when `MODE_TABLES` (or, for delays,
  `MODE_DELAYS`) is `UNKNOWN`.

### Station configuration support

Which configuration sections a station offers comes from the library, per model, never
from a model list in the integration. `station.config_support(feature)` takes a
`StationFeature` (`GUARD_MODE`, `CUSTOM_MODES`, `SCHEDULE`, `MODE_TABLES`, `MODE_DELAYS`,
`CROSS_CAMERA`, `CROSS_CAMERA_GROUPS`, `ARMING_GROUPS`, `RESTART`, `SOUND_ALARM`,
`WORKING_MODE`) and returns an `Evidence`:

```python
from eufy_home_security import StationFeature
from eufy_home_security.devices import Support

support = {f: station.config_support(f) for f in StationFeature}
shown = [f for f, e in support.items() if e.support is not Support.UNKNOWN]
```

- **`UNKNOWN`: hide the section.** `source` says why (the model's thing description
  lacks it, the app reaches the model over WebRTC, the station's firmware is below the
  app's gate, no data for the model).
- **`DECLARED`: show it with a "not yet tested on this model" badge.** The eufy app
  offers it on the model and the library sends what the model's handler sends.
- **`VERIFIED`: show it plainly** (written and read back on hardware: the HomeBase 3's
  guard mode, mode tables and delays). `note` carries caveats, such as what was only read.
- **A camera or doorbell that is its own station** has a grade of its own for
  `MODE_TABLES`, per product: `DECLARED` where the app sends that camera a mode table the
  library can send, else `UNKNOWN` with the reason. It is `UNKNOWN` as well where the app
  reaches the camera only over WebRTC, which for a T8170 depends on its firmware and
  serial. Every other feature is `UNKNOWN` there, the delays because the app offers none.
- **Confirm alarm-affecting writes.** `feature.alarm_affecting` is true for the guard
  mode, schedule, mode tables, delays, arming groups, restart and sound alarm: ask the
  user before sending, naming the effect. The library does not prompt.

Without a `Station` (a config flow, a diagnostics dump), the same answers come from
`eufy_home_security.devices.config_support(product_code, feature, firmware=...,
serial=...)` (the serial matters for a camera that is its own station), with
`mode_table_storage`, `mode_table_params`, `max_custom_modes` and
`cross_camera_intervals` for the per-model data. The grades per model are in
[devices.md § Station configuration](../reference/devices.md#station-configuration), for
cameras on their own in [its last part](../reference/devices.md#per-mode-actions-of-a-camera-that-is-its-own-station).

### Detections held back by the guard mode

Each camera, doorbell and sensor has an action per guard mode (the mode tables above):
record, Notification, the camera's siren, the station alarm, the light. **Notification
off holds the device's detection pushes back while the mode is in force**: the station
sends none, over P2P or through the cloud, so its motion, person and other detection
entities stay unchanged however often it records. Observed on a HomeBase 3 with
eufyCam 3 cameras and reported on a second HomeBase 3 with an indoor and a battery
camera; sensors and doorbells carry the same Notification bit in the eufy app, but their
gating was not observed. The eufy app shows the bit as the device's **Notification**
switch in Security mode → the mode → the device, and the phone gets no eufy notification
for it either. Turning Notification on there is the only remedy; it also notifies the
phone.

```python
report = station.detection_delivery(device_sn)  # DetectionDeliveryReport, no I/O
report.delivery  # DetectionDelivery.SENT / NOT_SENT_IN_MODE / UNKNOWN
report.mode  # the guard mode the answer is for (None: unknown)
report.action  # the device's action mask in that mode (None: no table lists it)
report.sending_modes  # the modes that do send it, app order; names: config.mode_name(m)
report.reason  # a sentence for a log line

config = station.config  # grading every device per refresh: build the config once
reports = {sn: station.detection_delivery(sn, config=config) for sn in serials}
away = station.detection_delivery(device_sn, mode=GuardMode.AWAY)  # a mode not in force
```

| `delivery` | when | what HA does |
|---|---|---|
| `SENT` | Notification on in the graded mode (`report.mode`), or no action set for the device in that mode while its own actions are reported: its block in the dump or the stored table (the eufy app reads a missing action as on) | nothing |
| `NOT_SENT_IN_MODE` | Notification off in the graded mode | tell the user (below); never mark entities unavailable: the device works and records |
| `UNKNOWN` | no configuration yet, the graded mode unknown, Schedule without a slot mode, Geofencing, a mode whose table the station does not report (on a HomeBase 3 a custom mode no device block carries and no stored table backs; on a camera on its own with a held connection a mode only the cloud's copy has, `ModeTableView.reported` False; one reached on demand is judged by the cloud's snapshot, its state); a device no table lists whose own actions are not reported (no block in the dump and no stored table); a device on a channel the cloud lists for several devices; the station itself, a keypad, a device of unknown kind (no Notification action); a device not paired here | nothing |

- **Which mode.** The mode in force: the session's latest (a dump, a `0x047F` mode report,
  a push), else `config.effective_mode`. Off and Disarmed both read the Disarmed table
  (param 1177 on a HomeBase 3, 61306 on a pro-alarm model); a schedule's slot mode reads
  that mode's table.
- **Another mode.** `mode=` grades a mode from its own table, the one the station applies
  once that mode is in force, so a repair kept per held-back mode can stay open (and
  ignored) while that mode is not in force. An asked Schedule or Geofencing is `UNKNOWN`
  (ask for the slot's mode); so is a custom mode the station does not list as defined
  while it is not in force (no table is reported for it).
- **Every model.** The rule reads the mode tables, so it covers every station and device
  that has them, with no per-model code. Other stations follow the eufy app's mode
  editor, not tested.
- **Refresh on** `GuardModeChanged` (the mode in force: the report reads it at once),
  `StationConfigChanged` whose `fields` name `mode_tables`, `guard_mode` or
  `effective_mode` (an action changed in the eufy app arrives with the next parameter
  dump or cloud refresh; this library's own `async_set_mode_action` reads it back at
  once), and `DevicesChanged`. `StationStateChanged` carries the same dumps.
- **Surfacing it.** Suggested: a diagnostic enum sensor per device with a Notification
  action (`sent`, `not_sent_in_mode`, `unknown`), attributes `mode` and
  `sending_modes` by name; and one ignorable repair issue per station while any device is
  `NOT_SENT_IN_MODE` in an armed mode, deleted when none is. Skip the disarmed modes
  (`GuardMode(report.mode).is_disarmed`): a station that sends nothing while disarmed is
  what most users want. For example: "In *Home* mode the station sends no detections
  for *Front, Garden*: their Notification action is off in this mode, so Home Assistant
  gets no motion or person events from them until a mode that sends is in force
  (*Away*). To receive them in *Home*, turn on Notification for each camera in the eufy
  app: Security mode → *Home* → the camera → Notification (this also notifies your
  phone)." Name only the armed modes of `sending_modes`; with none (empty, or only
  disarmed modes), name no mode: "...no motion or person events from them in any armed
  mode the station reports." A user who keeps a record-only mode on
  purpose ignores the issue.
- **Not covered.** Whether a detection happens at all (the device's detection switches and
  types) and the route (`local_detections_for`, cloud push) are separate: `SENT` says the
  mode holds nothing back, not that a push arrived.

## Errors map to HA control flow

The library raises typed errors; translate them at the coordinator / setup boundary:

| library error | HA response |
|---|---|
| `LoginChallengeError`, `AuthenticationError` | `raise ConfigEntryAuthFailed` — start the reauth flow. Answer a challenge with `async_login(verify_code=…)` (or `captcha_id`/`captcha_answer`; `async_new_captcha()` fetches a new picture without a login). `LoginVerificationError` (an `AuthenticationError`): the cloud refused a code answer; the password is kept, start over with a plain login for a new code. A `verify_code` challenge (`kind`) is also how an account with two-step verification answers a correct password; `code_requested` says the library has asked eufy to e-mail the code. `SessionRejectedError` and `LoginRefusedError` are `AuthenticationError`s too: catch them first, next two rows |
| `LoginRefusedError` (a `SessionRejectedError`; `code`, `next_login_in`, `scope`) | eufy refused the login itself (HTTP 401) without naming the e-mail or password wrong; it gave no session. Catch it before `SessionRejectedError`. `raise ConfigEntryAuthFailed`: without a session nothing works until a login gets through, so ask the user, and say that eufy refused the sign-in rather than "wrong password". The password is kept. The library's own next login comes no sooner than `next_login_in` seconds (None: no wait runs). When an earlier session is still cached (`next_login_in` None, `login_need` `NONE`; only after a login you asked for), it stays in use. `scope` names the sign-in country, as in the next row |
| `SessionRejectedError` itself (`code`, `next_login_in`, `scope`) | the login passed, and eufy refuses its session before it accepted any call on it or, when that login needed an e-mailed code, before it served a whole device list on it (other calls may have worked). The e-mail, password and code were right and the session is kept, so start no reauth by yourself: say that eufy refuses the new session, and carry on from the cache as below; `raise ConfigEntryNotReady` only on a cold cache. Every later call tries the kept session again, and the state ends by itself once eufy accepts it. `next_login_in` says when the library makes a new login by itself: 6 h after the last one, then 12 h, then every 24 h. None: not while it holds this session, because its login needed an e-mailed code. Then offer the user a new sign-in (a repair or reconfigure step that calls `async_login(force=True, scope=err.scope)` or `async_reauthenticate(password, scope=err.scope)`), and say that it e-mails a code. `scope` is the refused sign-in country (`"eu"`, `"eu:FR"`); without it the sign-in goes to the login country ([§ Cloud regions](#cloud-regions)) |
| `SessionReplacedError` | not a reauth: another app or integration logged in with this account and the cloud ended the library's session. Raise a repair issue ("give Home Assistant its own eufy account, shared from the owner"). At setup, carry on from the cache: `async_discover()` and `async_start()` need no login when the cache is warm, so local control keeps working. `raise ConfigEntryNotReady` only if `async_discover()` fails too (a cold cache). Nothing logs in again by itself, restarts included (`EufySecurity.session_replaced`); when the user confirms in the repair flow, call `async_login(force=True)` and reload the entry |
| `LoginLimitedError` (a `RateLimitedError`) | not a reauth: the credentials are fine. Raise a repair issue ("eufy is refusing logins, retrying in …"; with `origin == "budget"` it is the library's own limit for `scope`, see below the table) and carry on from the cache as above; `raise ConfigEntryNotReady` only on a cold cache. Clear the issue on the next successful login |
| `RateLimitedError` | `raise ConfigEntryNotReady` / `UpdateFailed`; schedule the next attempt no sooner than `err.retry_after` seconds |
| `StationUnreachableError`, `DeviceTimeoutError` | `raise UpdateFailed` — the session's own supervisor is already reconnecting. A reply wait moves its deadline out by the time something else held the event loop (another integration's blocking setup at HA start; up to `p2p.session.LOOP_STALL_MAX`, 30 s), so a held loop alone does not raise `DeviceTimeoutError` |
| `DeviceBusyError` (a `CommunicationError`, raised while an image capture holds the camera: by another capture, a default-preset write or a pan/tilt step; and for a garage door command while another one waits for its door) | not an outage: from a button or service action, `raise HomeAssistantError` ("capture in progress", "the door is still moving"); never `UpdateFailed` |
| `CommandNotAppliedError` | surface to the user; usually a wrong owner id or an unpaired channel |
| `CurrentValueUnknownError` (a `CommandNotAppliedError`) | nothing was sent: the write changes one part of a value (a bit of a mask, one entry of a list, one device of a mode table) and the device or the station did not report the current value, or reported one that is none of the setting's. `raise HomeAssistantError` ("the current setting of … is not known, so nothing was sent; check that the device is online and try again"), never "took the change but did not apply it". Catch it before `CommandNotAppliedError` |
| `InviteCodeError` (from `async_accept_invite`) | not a reauth: the invitation needs the code its inviter shared. Show the form again with an error: `missing` → "enter the code", otherwise "wrong code". Nothing was sent |
| `AccountRejectedError` (a `CommandRejectedError`; `code` −104, `INVALID_ACCOUNT`) | the station refused the account the command was sent under, on any command path (arm, setting write, device alarm, preset edit, station action, storage or event read, media open). Retrying changes nothing: `raise HomeAssistantError` with the account hint ("the station does not accept this account: check in the eufy app that it is shared with this account, or remove and add it again"). Catch it before `CommandRejectedError` |
| `LiveCallBusyError` (a `DeviceBusyError`) | a live view is open or opening (not closing, nor an open that was cancelled or failed) on a station (or a device on its own) that carries one WebRTC live call at a time; nothing was sent. Not an outage: from a live view answer 503, from a button `raise HomeAssistantError` ("another live view of this station is open"), for an image keep the last picture. Catch it before `DeviceBusyError` |
| `LiveStreamLimitError` (a `CommunicationError`; `limit`) | the station's session budget (`station.max_sessions`) allows no further live stream; nothing was sent. From a live view answer 503 and log the limit; the station is fine |
| `CameraWakeError` (a `CommandRejectedError` and a `CommunicationError`; `code` -204, -203 or -205) | the station could not wake the camera: not a station outage, no `UpdateFailed`. From a live view, answer 503 and let the session's wake backoff (`retry_after`) decide when the next attempt goes out; from a button or service action, `raise HomeAssistantError` ("the camera did not wake") |
| `KeyRejectedError` (a `HandshakeError`; in `ConnectionChanged.error`, `Station.last_error` or the `async_start()` result) | the station rejected a key that was already fetched again once. Not a reauth: raise a fixable repair issue whose fix calls `eufy.async_reset_key_refresh(serial)`, which allows one more fetch. Without it the library tries one fetch a day by itself. `cause` (`KeyRejectedCause`) says how the key failed, `cipher_id` names the cipher the station named and `other_keys_tried` how many other ECC keys the client holds (any station's cache) were tried against the same reply: `key_mismatch`, the re-fetched key fails the reply's tag check too and none of the other held keys opens it (say that eufy serves a key this device does not use rather than offering another fetch first; show `other_keys_tried`: 0 means no other key was held, and the account report's cipher sweep tells more, see [Account report](#account-report-diagnostics)); `key_under_other_id`, a key the client holds under another cipher id, `matching_cipher_id`, opens the reply (the session does not use it by itself; name both ids in the issue text); `earlier_key_copy`, an earlier copy of the named cipher's key (another station's cache; `matching_cipher_id` equals `cipher_id`) opens the reply while the re-fetched one does not: eufy serves a new key for that cipher and the device still uses the earlier one (say so; another fetch brings the new key again); `unwrap_failed`, any other unwrap failure (an RSA reply included), handled as before. A later rejection with another `cause` in the same outage emits another `ConnectionChanged`, so the repair text can follow `ConnectionChanged.error`; `Station.last_error` and `stats().key_probe` hold the latest finding too. For every `cause` but `unwrap_failed` the repair can offer a key override as a second choice ([§ A key filed under another cipher](#a-key-filed-under-another-cipher)) |
| `KeyOverrideError` (from `async_enable_key_override`; `reason`, `cipher_id`) | not a reauth: no key override was stored. Show the form again with a text per `reason` ([§ A key filed under another cipher](#a-key-filed-under-another-cipher)) |
| `UnsupportedConnInitError` (a `HandshakeError` and an `UnsupportedError`; `length`, `version`, `encryption`) | the station's CONN_INIT reply has a form no key unwraps (fewer than 4 bytes, or an ECIES reply shorter than its key blob); raised at once, no key was fetched; `ConnectionChanged.cause` reads `unsupported`, not `key_rejected`. Not a reauth and not a stale key: raise one non-fixable repair issue saying the station's connection form is not supported yet, naming `length` and `version`; clear it on `ConnectionChanged(connected=True)`. Catch it before `HandshakeError` and `UnsupportedError` |
| `RefreshCooldownError` (a `RateLimitedError`, `code` 0) | the library's own spacing of key fetches, not a eufy throttle: no repair, just wait |
| `CipherUnavailableError` (an `EmptyResponseError`; `cipher_id`, `owner_source`, `retry_after`) | the cloud has no key for the cipher a station on the ECIES handshake named, under the owner id asked (a station on the legacy RSA handshake runs under the static key instead, with no error) (`owner_source`: `"member.admin_user_id"` or `"own user id"`). Not a reauth and not an outage of the station: the share or the station's binding needs the owner. Raise one non-fixable repair issue naming the station and `cipher_id`; clear it on `ConnectionChanged(connected=True)`. The library asks the same station and cipher again only after `retry_after` (an hour) or once a refreshed device list names another owner id; until then every attempt raises this without a request. A reload of the entry asks once more |
| `CipherKeyMissingError` (an `EmptyResponseError`; `cipher_id`, `retry_after`) | the cloud answered records for the cipher a station on the ECIES handshake named, none carrying a key (a station on the legacy RSA handshake runs under the static key instead, with no error). Handle it as `CipherUnavailableError`: one non-fixable repair issue naming the station and `cipher_id`, cleared on `ConnectionChanged(connected=True)`; the same station and cipher are asked again only after `retry_after` (an hour) |
| `StillNotWrittenError` (a `RecordNotFoundError`; `offset`) | the device has not written the event's row or still yet: keep what is shown and ask once more later (about 20 s). A plain `RecordNotFoundError` is final for that event: no retry |
| `RecordingCursorError` (a `ValueError`) | `async_list_recordings_page` got a `cursor` that does not check out for that station and camera, or one that no longer parses (garbled, another version); nothing was sent. Answer "invalid format" and let the client start again from the first page; never retry the same cursor |
| `RecordingRefError` (a `ValueError`) | `async_history_record_by_ref` got a `ref` that does not check out for that station (and `device_sn`), or one that no longer parses; nothing was sent. Answer "not found" and let the client list again; never retry the same ref. A plain `RecordNotFoundError` from that call means the station no longer lists the row (on a station paged by start time, or that a full page of rows of its own start second hides it): answer "not found", let the client list again, and do not retry the same ref |
| `ManagedAlarmActiveError` (`device_sn` of the running one) | `async_start_managed_alarm` while a managed alarm runs on the station; nothing was sent. `raise HomeAssistantError` naming the running device |
| `ManagedAlarmEndedError` (`reason`) | the managed alarm ended before its first start was taken: `stopped` (a stop of the device, its stop sent), `duration` (the duration ran out during that start) or `closed` (the station closed); none runs and no `ManagedAlarmChanged` came. Leave the entity off; not an error for the user who pressed stop |
| `CaptureStoppedError` | a live capture's `stop` was set before its first keyframe: nothing was recorded, nothing to store. Not an error for the user who pressed stop |
| `ConfigChangedError` (`config`, `expected`) | a write's `expect_revision` is stale: the station's configuration changed elsewhere and nothing was sent. Show `err.config` and let the user redo the edit; not an outage |
| `DoorStateReadError` (a `DeviceTimeoutError`) | the read of a garage door's state before an open or close failed (no answer, station unreachable, link lost); no command was sent. `raise HomeAssistantError` saying so; the door keeps its last reported state. Catch it before `DeviceTimeoutError`, which can follow a sent command |
| `DoorStateUnknownError` (an `UnsupportedError`) | a garage door's state is unknown, so open and close were refused; nothing was sent. `raise HomeAssistantError` and offer the operate action (`operate=True`) separately |
| `DoorNotMovedError` (a `CommandNotAppliedError`; `door`, `state`) | the camera took a garage-door command, but the door's report says `state` (closed after an open, open after a close, or unknown): blocked or reversed. The door's entity already shows `state`; `raise HomeAssistantError` naming it, never retry on its own. Catch it before `CommandNotAppliedError` |
| `ChimeLimitError` (an `UnsupportedError`; `limit`) | `async_set_chime_enabled`: the doorbell already has `limit` chimes switched on, as the eufy app blocks it; nothing was written (the list was only read). `raise ServiceValidationError` ("the doorbell takes at most `limit` chimes switched on") and leave the switch off |
| `ModeInUseError` (an `UnsupportedError`; `reason`) | the mode is in use (current, or named by the schedule or its default); nothing was sent. `raise HomeAssistantError` with `reason` |
| `LockKeyUnusableError` (a `ProtocolError` and an `UnsupportedError`) | the cloud's public key of a lock is malformed: nothing was sent. `raise ServiceValidationError` as for any other `UnsupportedError` of a lock command. The key is not kept, so the next command works once the cloud's record is corrected |
| `DeviceChannelError` (an `UnsupportedError` and a `ValueError`) | the cloud lists the device on a channel above 50, which this command's frame cannot carry (a scalar setting, a quick response, the end of a walk test): nothing was sent. Catch it before `ValueError` where that means an invalid value |
| `ServedByOtherAccountError` (an `UnsupportedError`; `account`) | a lock another entry's account serves (`served_by` `other_account`): this entry builds no entity for it, so it reaches a service call only by serial. `raise ServiceValidationError` naming the entry whose `unique_id` is `err.account` (None while no account holds the lock: this entry is asked to reload and takes it then) |
| `KeyExchangeRefusedError` (a `CloudApiError`; `code` 4404 or 463, `status` 463) | the cloud gateway refused the client's key identity and a new key exchange did not restore it (also on a login or a captcha answer, which the library sends once more under a new key exchange first). Not a reauth and not a kick-out: no login reached eufy and none helps by itself. In a config flow show it as a cloud error, not a new captcha picture. Carry on from the cache and retry on the next interval; the library re-keys at each attempt. Raise a repair issue only if it persists (hours) |
| any error with `device_sn` (every `EufySecurityError` has the attribute, None by default) | the message names a device by its redacted serial (`T8030***4321 has no local station`); `err.device_sn` is that device's full serial (the first one the message names). Map it to the device's name for the user instead of matching the redacted form in the text; the message itself stays as it is, fit for logs |
| any error with `device_sns` (every `EufySecurityError`; `()` by default) | every device the error is about, in the order the message names them, `device_sn` first: one serial for an error about one device, several where a message names several. A mode-table write (`async_set_mode_actions`, `async_set_mode_delays`, `async_set_mode_action`) names several: `CommandNotAppliedError` for the devices whose flag or delay the read-back does not show, `CurrentValueUnknownError` (nothing sent) for paired devices missing from the parameter dump, and `UnsupportedError` for devices of no known kind. Name each device for the user; a channel the cloud lists no device on is in the message only |

Errors that happen in the background (a key or owner-id refresh inside a running session,
the push listener's token upload) do not raise anywhere the integration can catch. They
arrive on `eufy.subscribe` instead:

| event | HA response |
|---|---|
| `CloudProblem(error=AuthenticationError)`, `LoginRefusedError` included | start the reauth flow (`entry.async_start_reauth(hass)`), the event-side equivalent of `ConfigEntryAuthFailed` |
| `CloudProblem(error=SessionRejectedError)`, not a `LoginRefusedError` | no reauth: as in the table above |
| `CloudProblem(error=SessionReplacedError)` | the replaced repair issue, as in the table above |
| `CloudProblem(error=LoginLimitedError / RateLimitedError)` | the limited repair issue, using `error.retry_after` |
| `CloudProblem(error=KeyExchangeRefusedError)` | as in the table above: retry later, a repair issue only if it persists |
| `CloudProblem(error=CipherUnavailableError)` | the repair issue of the table above |
| `CredentialsRefreshed(station_sn, cipher, owner_id, login)` | a persistent, non-fixable repair issue telling the user a key or owner id was fetched (and whether it cost a login); emitted only when the fetch returned the key the station's handshake uses, so none for an RSA station left on its static key |
| `ConnectionChanged(connected=True)` | clear that station's repair issues |

A `CloudProblem` is emitted at most once per error type until the next successful login,
reauthentication, token upload, forced fetch, device-session-key fetch, cloud-state
refresh or session probe; clearing its repair issue is the integration's call. So with two
sign-in countries refused, the second one's problem comes after the first is signed in to.

**Noticing a lost session while idle.** An account of HomeBases alone makes no
authenticated cloud call on a timer, so a kick-out or a lapsed key identity would stay
unseen until the next command needs the cloud. Call `await eufy.async_probe_cloud_session()`
on a long interval (hours): one device-list fetch on the cached session, applied as the
hourly cloud-state refresh applies its own (`DeviceListFetched`, then `DevicesChanged` when
something changed: a probe can be what reloads the entry); no wake. It **never** answers from
the cached list: every failure raises (and is reported once as a `CloudProblem`), including
`CommunicationError` when the cloud could not be reached. It costs a login only where
every call does (a session-expired answer); a lapsed key identity costs a key exchange.
`async_discover(refresh=True)` and `async_refresh_cloud_state()` still fall back to the
cached list when the cloud cannot be reached, so a restart during an outage comes up —
but a refusal from the cloud itself (a kick-out, a key identity a new exchange did not
restore) raises there too.

**The session-replaced latch survives a failed take-over.** `async_login(force=True)` and
`async_reauthenticate(…, take_over=True)` release the latch only once their login
succeeds; one that fails (held off, rejected, a challenge, the network) leaves it set, so
nothing signs in by itself afterwards. An on-demand station whose device session key
must be fetched while the latch is set fails its connect at once with
`SessionReplacedError`, instead of after a LAN search a sleeping camera never answers.

For tests, `FakeCloud(call_errors=[…])` makes the next non-login requests raise, in
order, as the library's own answer classification would: `SessionReplacedError()` for a
kick-out, `FakeCloud.refusal(463, 4404)` for the gateway's lapsed-key answer (the
library re-keys once, so two in a row make a call fail with `KeyExchangeRefusedError`).
The fake also answers device-session-key requests (`dsk_keys`, else a synthetic key).

**The 24-hour lockout is the sharp edge.** The eufy cloud locks an account for a day
after a handful of failed logins. The cache exists so a normal restart performs **no**
login and **no** device fetch at all — keep it that way: never call
`async_login(force=True)` on a timer, and let `RateLimitedError` stop retries. The
library itself re-logs in at most once per call, and only when the server says the
session expired — never after a credential rejection, never after another client's login
ended the session, and never to replace a session whose login needed an e-mailed code
before eufy has served a whole device list on it. While eufy keeps refusing the logins
or their sessions, they come 6, 12, 24 and then every 24 h (`next_login_in` on the
error), across restarts. Calls made concurrently on a cold cache share a single login.

**Throttling is held off for the whole account, and survives a restart.** When the
cloud throttles (HTTP 429, a "too fast" or request-limit code, a login limit or lock),
the library stores a not-before time in the cache (`throttle`) and refuses every later call locally
until it passes: requests sent during a block reportedly restart it. A request throttle
stops every cloud call (each station's credential refresh, the push listener's token
upload, device refreshes — which fall back to the cached list); a login throttle stops
only logins, so a still-valid session keeps working. On top of that the library allows
at most 3 login attempts in a rolling 6 h. Every refusal is a `RateLimitedError` with
`retry_after`, so the coordinator needs no timers of its own. Its `origin` says who
refused: `"cloud"` (eufy answered a throttle code now), `"hold_off"` (refused locally
because eufy throttled earlier), `"budget"` (the library's own 3-per-6-h login budget;
eufy was not asked) or `"cooldown"` (`RefreshCooldownError`). A refused login carries its
`scope` (`"eu"`, `"eu:FR"`): a budget refusal for an extra country's scope means only the
devices listed under that country wait, so the repair can name the country instead of
"eufy is refusing sign-ins". `scope` is None when the refusal covers every call or every
scope. `cloud_status().regions[scope].next_login_allowed_in` tells, without a login
attempt, whether a scope may log in now. Local control is
unaffected: the P2P sessions need no cloud once the station identities and cipher keys
are cached.

## Several accounts, and stations shared between them

### One eufy account per consumer

A login from another client ends the session of whoever was already logged in with
the same account. The eufy app, the CLI, another add-on and Home Assistant would log
each other out. The library does not log in again by itself when that happens, because
two consumers doing so would take turns until the account locks: every cloud call
raises `SessionReplacedError`, restarts included (`EufySecurity.session_replaced`), until
the user decides and the integration calls `async_login(force=True)`.

Give Home Assistant its own eufy account and share the HomeBase to it from the owner's
app with **admin** rights: a guest share cannot arm or change settings. Devices added
later have to be shared again. A throttle or a lock then hits only the integration's
account, and the phone app keeps working. The library handles a shared member itself:
commands carry the owner's id, which it fetches and caches per station.

### A station that several accounts can see

Home Assistant may hold entries for the owner's account and for a shared account, or
for two shared accounts. The same HomeBase is then in both device lists. Serving it
from both would open two P2P sessions to one base: the base limits sessions, and
live media is the first thing to stall. It would also deliver every event twice and
register the same ids twice.

Pass the same `StationClaims` to every `EufySecurity` (see `station_claims` above), and
likewise one `InstallState` (kept in `hass.data` the same way,
`EufySecurity(..., install=install_state(hass))`). When the cloud throttles requests for
one account, every account sharing the `InstallState` holds off too, since the limit may
be per host; a login hold-off stays with its own account.
`async_discover()` then builds each station in exactly one account:

- the **owner's account** wins; between shared accounts, the first to discover it;
- a lock that is its own station (a T8532 or T85M1, say) goes to the account that builds
  its station rather than to one that skips the station and serves only the lock over
  MQTT, the owner's account included ([§ Locks](#locks));
- but such a lock goes to the account that skips its station when the building account
  is a guest of the lock and the skipping one is not (a guest could not lock it);
- the other accounts get no `Station` for it and list it in
  `eufy.stations_served_elsewhere`: log it, or raise a non-fixable repair issue
  ("HomeBase X is provided by another eufy account");
- when an account loses a station to the owner, or a station it was waiting for is
  released (that account's entry unloaded), `StationClaims` calls
  `on_change(account)`. Reload that entry. The account is the normalised e-mail, which
  is why the entry's `unique_id` must be exactly that. An account keeps its sessions
  until it is reloaded.
- a lock paired to no station of the list (a Wi-Fi lock served over MQTT) is claimed by
  the same rule; it is also released when the serving account's device list no longer
  names it ([§ Locks](#locks), `served_by` `other_account`). A lock paired to a station
  goes with that station's claim instead when the station's account lists the lock too;
  else an account that lists the station and waits for it claims the lock by itself too.

Create devices and entities only for `eufy.stations` and their `sub_devices`, and for the
locks of `eufy.unserved_devices` whose `served_by` is `mqtt`; never for
`stations_served_elsewhere` nor for a device whose `served_by` is `other_account`.

### Device and entity ids

Since Home Assistant Core 2026.8, a device belongs to exactly one config entry and its
identifiers are unique only within that entry. Entity unique ids stay unique across
the whole integration. The claim above makes sure only one entry registers a
station's serials (or a lock's), so the ids below never collide between accounts:

| registry item | value |
|---|---|
| device `identifiers` | `{(DOMAIN, serial)}`: the station's serial, or the camera's or sensor's own serial |
| device parent | `via_device_id` = the station's device, from `device_registry.async_get_device_by_identifier((DOMAIN, station.serial), entry.entry_id)`; register the station first. `DeviceInfo["via_device"]` is deprecated since 2026.8 |
| device `manufacturer` | `"eufy"` |
| device `model` | `CloudDevice.model_name`: the unit's product name (`"eufyCam 3"`; by product code, and by serial where a name table names single units, `product_name`), in three steps: the product's own name table where it names the prefix, as the eufy app shows it; else, as the library's choice, the newest name table that names it; else the name derived from the app's model constant. A product whose thing description declares no `device_model` is named the same way, though the app shows no such name for it. `None` for a model none of these name |
| device `model_id` | `CloudDevice.model_id`: the serial's 5-character prefix (`"T8160"`), set for uncatalogued models too |
| device `serial_number`, `sw_version` | `CloudDevice.device_sn`, `CloudDevice.main_sw_version` |
| entity `unique_id` | `entity_unique_id(serial, key)`: `key` is the setting's `Setting.key` for settings, or a fixed lower-case name for the rest (`"guard_mode"`, `"battery"`, `"camera"`) |

**A standalone device is one HA device.** A standalone camera (`station.is_standalone`,
from `CloudDevice.is_standalone`: a T8170) is its own station. The library files its
one parameter block twice, so it looks like any other station: `StationState` (guard
mode, `name`, `lan_ip`, `firmware`) **and** `StationState.devices[channel]`, a
`SubDeviceState` whose `serial` is the station's own (battery, signal, `online`,
settings). Register one device with `identifiers = {(DOMAIN, station.serial)}` and no
`via_device_id`, and put the entities of both views on it.

**Loop over `station.devices`, not `station.sub_devices`,** for every per-device entity
(battery, signal, `online`, firmware, detections, camera) and for the serials a
detection may name. `devices` is the paired devices plus, on a standalone station, the
station itself on its own channel; `sub_devices` stays empty there. On that one device
the station view already owns some keys, so skip the per-device descriptions whose key
the station has (`firmware`, `model`): `entity_unique_id(serial, key)` would collide.
Registering devices still iterates `sub_devices` (the station is registered on its own).
`station.channels`, `station.channel_for(station.serial)` and
`settings_for(station.serial)` include the device itself; `settings_for(None)` already
returns every setting of a standalone model, so do not add its serial as a second
settings target. Its `ParamChanged` events come
twice, on channel 255 and on its own channel: each entity listens to the channel of
the view it reads. A T8170 gets the settings of its model file (see [Settings per
model](#settings-per-model)); a standalone model without a file gets the read-only
listing at most (see [Models without a settings file](#models-without-a-settings-file)).

Build ids from the device's own serial, never from (station, channel). A camera moved
to another HomeBase keeps its serial, so its entities and history survive; its channel
and station change. `entity_unique_id` rejects anything that could make two different
(serial, key) pairs produce the same id.

## The password

Pass a password only where the user types one: the config flow, reauth and
reconfigure. After a successful login the library caches it with the session and uses
it for every later login (an expired session, a cache layout change), so
`async_setup_entry` passes `None` and `entry.data` holds only the e-mail.

- **Precedence:** a password passed in, then the cached one, then a `PasswordSource`
  callable (`Callable[[], Awaitable[str]]`), which is awaited only when a login really
  happens and nothing is cached.
- **A rejected password is not tried again** by the library itself, also not after a
  restart. If the cloud rejects the cached password, the library drops it and raises
  `AuthenticationError`: raise `ConfigEntryAuthFailed`, and the reauth flow passes the
  new one to `async_reauthenticate`. A rejected password that was passed in raises
  `AuthenticationError` at every later login without contacting the cloud, and
  `login_need` is `password_required`; so does a login with no password given and none
  cached. The refusal counts for the list of login countries it was met with: after a
  change of the list, or of `region`, the password goes out once more (the order of the
  extra countries is no change).
- **What a user does sends it again:** `async_reauthenticate(password)`,
  `async_login(force=True)` and the answer to a challenge always send the password, a
  rejected one too (it may have been changed back). Another password is always sent, and
  a successful login forgets the rejected ones. `async_forget_account` does too. What a
  waiting country rejected is also sent there by `async_login(scope=…)` and
  `async_try_countries`, and forgotten only by a successful login there. An extra country in
  use that refused the password raises `AuthenticationError` at each start: sign in with its
  `scope`, or take it off.
- A password that only a country not in use rejects, one that waits
  (`CountryRefusal.PASSWORD`) or that `async_try_countries` tries, does not count as
  rejected: it can be right for the countries in use. Nor does a refusal that is about
  the account and not the password: not registered (22008), not activated (26015, 26105).
  The stored password is dropped then too, but the same one passed in is sent again.
- The cached password lives in the private store, with the same protection as Home
  Assistant's own config entries. Redact it from diagnostics.

## Diagnostics

`diagnostics.py` builds on the library's redacted views and never reads the store:

```python
async def async_get_config_entry_diagnostics(hass, entry):
    eufy = entry.runtime_data
    stations = {
        redact_serial(s.serial): {
            "model": s.device.device_type,
            "connected": s.connected,
            "last_error": type(s.last_error).__name__ if s.last_error else None,
            "lan_path_warnings": [w.value for w in s.lan_path.warnings],
            "local_events": s.local_events.support.value,
            "sub_devices": [d.as_redacted_dict() for d in s.sub_devices],
            "cloud_params": list(s.state.cloud_param_ids) if s.state else None,
        }
        for s in eufy.stations.values()
    }
    return async_redact_data(
        {
            "cache": await eufy.async_cache_summary(),  # never contacts the cloud
            "stations": stations,
            "served_elsewhere": [d.as_redacted_dict() for d in eufy.stations_served_elsewhere],
            "unserved": [d.as_redacted_dict() for d in eufy.unserved_devices],
        },
        TO_REDACT,  # names, anything HA adds
    )
```

- `async_cache_summary()` reports which cache sections and secrets are present (never
  their values), the `CloudStatus` (login need, hold-offs, login budget) and, per
  station, whether the owner id is cached, `cipher_id` (the cipher the station uses),
  `cipher_id_named` (whether the station named it in a handshake; false means `cipher_id`
  is the default 40 and no handshake has completed), `cipher_cached` (whether its key
  is), `key_override` (the stored override's `named_cipher_id` and `used_cipher_id`, or
  None), and the key-refresh latch state.
- `CloudDevice.as_redacted_dict()` gives a device without its DID, IP or owner id (only
  whether each is present) and with redacted serials.
- `StationState.cloud_param_ids` names the station parameters read from the cloud's copy
  (ids only: their values can hold mode names and schedules).
- Put any other serial through `redact_serial` (exported from the package root), and a
  setting's structured value through `redact_location`.
- A non-empty `unclassified_sections` in the summary means the library is newer than the
  integration; it lists names only and is safe to show.
- Add `eufy.skipped_devices` (`SkippedDevice(device_sn_redacted, reason)`: `bad_serial`,
  `bad_did`, `webrtc_only`, `rtc_unavailable`, `no_did`, `orphan`). A `bad_serial`,
  `bad_did`, `webrtc_only` or `orphan` deserves a non-fixable repair issue; `bad_did` is a
  station the library reaches over P2P whose P2P id local P2P does not accept (the eufy
  app does not connect to it either), and its paired devices are listed as `orphan`;
  `webrtc_only` is a station the eufy app reaches only over its WebRTC path, whatever is
  paired to it (its thing description says so: the HomeBase Professional S1 T9000, the NVR
  T8N00, the T7000 and the T8040, and on their own the eufyCam S4 T8172/T8172E, the
  eufyCam E52 T8174, the SoloCam E50 T8180, the Video Doorbells S4 T8215, C45 T8217, C31
  T8223 and C30 T8224, the Window Camera E10 T8404, the TrackLight Cam S1 T8L60, the T8532
  and T85M1 locks from their firmware 2.0.0.0 and the T8170 from its firmware 3.4.0.0
  unless the 7th character of its serial is `2`; [media.md § WebRTC or
  P2P](../protocol/media.md)), whose device-list entry lacks the signaling inputs the
  library's WebRTC link needs, and every device paired to it (its P2P id is never
  checked); `rtc_unavailable` is such a station the library would serve over its WebRTC
  link with the opt-in (§ Manifest), and every device paired to it; `no_did` is a device
  the library does not serve (a robot vacuum on the same account). A lock that is no
  station and that the client serves over MQTT (a Wi-Fi lock without a P2P id) is never
  skipped as `no_did`, `orphan`, `webrtc_only` or `rtc_unavailable`; an MQTT device that
  is no lock (a chime) is. A lock of the MQTT route that is itself a station skipped as
  `bad_did`, `webrtc_only` or `rtc_unavailable` (a T8532 or T85M1 on its own) is listed
  too, yet its lock is served over MQTT (`served_by` `mqtt`): a repair for it concerns its
  camera, settings and station events, not its lock.
- `unserved` in the snippet lists each device no built station serves, as
  `CloudDevice.as_redacted_dict()` plus `served_by` (`mqtt` for a lock the client serves
  over MQTT). It carries the device's `name`, like the other redacted views: keep it
  inside the `async_redact_data` payload, with `name` in `TO_REDACT`.
- Add per station `dataclasses.asdict(station.stats())` (`SessionStats`): it carries no
  identifiers and needs no redaction. For "live view shows no picture", look at
  `media_video_codecs`, `media_codec_overrides`, `media_first_records`,
  `media_rejected_keyframe` and `media_failures_by_channel` (which camera channel's
  opens failed, by error class); for "the picture freezes", at
  `media_frames_skipped_for_keyframe` against `media_frames_dropped_for_reader` (which
  also counts frames dropped during a busy preset re-read on an image's stream)
  and `media_codec_changes` (see `docs/protocol/media.md`). For "events stopped", compare
  `seconds_since_last_event` with `seconds_since_last_probe` and look at
  `state_frames_by_encryption`, `dropped_undecodable` and `wrong_port_drops`; for a flapping
  station, `reconnects`, `handshake_failures`, `key_refreshes`, `last_error` (a class
  name, kept after recovery), `connect_path` and `connects_by_path` (whether its links
  come up over LAN discovery or through its rendezvous servers), and `lan_reply_blocked`
  (a station on the host's network whose LAN replies a firewall drops, linked through a
  punch). In which order things failed, after what and how fast is in `last_connects` and
  `last_commands` ([below](#last-connects-and-commands)). Add `eufy.push_running`
  and the deduplicator's counters.

Each station's `stats()` (`SessionStats`) also carries `conn_init_version` (8: ECIES, anything else:
the legacy RSA handshake) and the `cipher_id` it named, once a CONN_INIT reply arrived, and
`conn_init_reply` (`ConnInitShape`: `length`, `version`, `encryption`, `cipher_id` of a clear
reply), the shape of the last reply, one the session refused included, and `key_probe` (`KeyProbe`:
`cipher_id`, `other_keys_tried`, `matching_cipher_id`, and its `cause`), the last check of the other
held ECC keys against a reply the re-fetched key failed (None before one; kept after a later
success). `key_override` (`KeyOverride`: `named_cipher_id`, `used_cipher_id`) is the key override
the last reply was opened with, None when the named cipher's key opened it. `static_key_session` is
True on an RSA session whose key is the static key (cipher 0, a reply with fewer than 128 bytes
after its cipher id, a station that wraps its static key, or a cipher the cloud serves no usable RSA
key for): it works, but none of its pushes is authenticated (see `docs/protocol/session-crypto.md`).
`own_key_lost` is True when such a station had a session key of its own before, in an earlier run
too; the library logs that once per start as a warning and changes nothing else. It is False again
once a session has its own key.
`state_frames_by_encryption` counts the state frames taken by encryption (`"type2"`, `"type1"`,
`"clear"`, `"gcm"`, `"ecb"`, …), and `state_authenticated` is False while the station's state came
only in clear or under the static key (an RSA station such as a T8414 sends its state under the
static key), True once it came under a key only the session holds, None before any. Both are
information only: state counts under any encryption, as in the eufy app. `lens_lists_by_channel`
(filled only by `Station.stats()`; empty from the session's own `stats()`) gives, per channel of a
camera sent a layout (a multi-camera open behind a HomeBase 3), a `LensReport(count, source)`: its
lens count and where the list came from (`LensSource.STATION`, `CLOUD` or `NONE`); other cameras and
standalone devices have no entry. For "a multi-lens camera shows one lens", look there; for
`state_authenticated` False on an RSA station, or unauthenticated pushes, at `static_key_session`.
`rtc_live_call` (filled only by `Station.stats()`) is what the newest WebRTC live call of a camera
behind the station received, open or ended (a call whose live open failed after its connection came
up included), None before one: `channel` (the camera's; a call that fails before its connection, at
the CALL or ICE step, leaves the record of the call before it, which may be another camera's),
`media_packets`, `heartbeats` (the station's stream heartbeat, payload type 44, which is not media),
`frames`, `sealed` (whether the client read the media as encrypted), `late`, `lost`,
`order_restarts`, `sender_reports` (the station's), `reports_sent` and `keyframes_requested`
(the client's RTCP reports, and those that asked the camera for a new keyframe), `audio`
(packets), `audio_frames` (delivered), `audio_adts`, `audio_format`, `audio_unsupported`,
`audio_copies`, `audio_late`, `audio_unplaced`, `audio_restarts`, `audio_offset_ms`,
`audio_steps`, `audio_failed`, `audio_mismatched`, `fec`,
`video_span_ms` (first to last video packet),
`parameter_sets_opened`, `parameter_sets_short`, `parameter_sets_failed`, `keyframes_failed`,
`bytes_after_tag` (of the first keyframe that did not open or was refused for its trailer: `"9"`,
`"1"`, `"0"` or `"none"`, else None), `keyframes_incomplete`, `trailers_timed`, `trailers_plain` and
`trailers_mismatched` (the bytes the station puts behind each frame), `trailer_channel` and
`trailer_channel_seen` (the channel they must name and the last other one seen), `dropped` by reason
(`short`, `version`, `extension`, `header`, `padding`) and `groups` by payload type and SSRC arrival
order (`"pt99 ssrc#2"`: `packets`, `dropped`, `nal_headers`, `nal_types`, `min_size`, `max_size`):
channel numbers, counts and that one label only (from a station that sends no trailer,
`trailer_channel_seen` is the last byte of a frame). For "the WebRTC live view decodes no keyframe",
look there (the same counts are logged at INFO when each live view closes, with the station and the
camera's channel): [rtc-signaling.md § Receiving](../protocol/rtc-signaling.md#media-plane) has a
table of which counts name which failing layer. For "the WebRTC live view has no sound":
`audio` 0 is a camera that sends none (its microphone may be off), `audio_adts` 0 beside opened
packets is AAC-ELD, which is not delivered, and `audio_unsupported` another format than AAC-LC at
16 kHz mono (`audio_format`). A debug log answers it for a P2P live view too: which audio came and
whether it was delivered ([debug-logging.md § Sound of a live
view](debug-logging.md#sound-of-a-live-view)).

### Last connects and commands

`last_connects` and `last_commands` in `station.stats()` hold what the station's session did last,
at most 20 entries each, oldest first. They are always on, need no setup and add at most about 20 kB
to an indented download. They live as long as the `Station`: reconnects keep them, **a Home
Assistant restart or a reload of the integration empties them**, so ask a user to download the
diagnostics before restarting.

An entry holds fixed words and numbers only: no value sent or received, serial, name,
address, path or error text. It does show what was done and when: from these lists a posted
file tells that an arming command, a lock command or a live view of channel N happened and
how long before the download, but not which mode was set and not whether the lock was locked
or unlocked. Say so where you ask users to post the file.

`age_s` counts whole seconds from an entry's begin to the snapshot, the same way in both
lists and in `rtc.last_attempts`, so the three can be put in one order; a link went down
`age_s - ms / 1000 - up_s` seconds before the snapshot.

A `last_connects` entry (`ConnectRecord`):

- `link`, `path`: `local` or `webrtc`; `lan` or `rendezvous` for a P2P link that stood, else
  None.
- `trigger`: what needed the link. `start`, `reconnect` (the library's own retries),
  `command`, `read` (a poll, a lookup), `live_view`, `recording`, or `unknown` (the consumer
  called `async_connect` itself).
- `result`: `connected`, `failed`, `cancelled` (the caller gave up) or `connecting`.
- `step`: the last step begun, unless it connected. P2P: `lan_search`, `rendezvous` (LAN and
  rendezvous servers), `handshake` (the link stood, no usable CONN_INIT reply), `key` (the
  reply came; its key or the session failed). WebRTC: `identity`, or a step of
  `rtc.last_steps`.
- `error`, `error_code`: the error's class and, where it has one, its code.
- `ms`, `up_s`: how long the connect took; how long its link lasted, or has so far.
- `ended`, `ended_error`, `ended_code`: why the link went down (a `DisconnectCause` value,
  or `unknown`); None while it is up.
- `extra_session`: an extra session beside the main one (a second live view, a recording).
  Only failed ones are listed.

A `last_commands` entry (`CommandRecord`):

- `link`, `kind`: as above; `command`, `live_view`, `read` or `recording`.
- `command`, `command_name`, `sub_command`: the command number, the library's name for it
  (None when it has none), and the query of a database (1306) or storage (1307) read.
- `form`: the frame it went out in, `payload`, `doorbell`, `scalar`, `string`, `json` or
  `bare`; None for a live view or recording that was not sent.
- `channel`: the device channel, 255 for the station, None for a read of the station.
- `result`: `applied` (the station's result or report says so; a live view: its first
  picture; a lock: its state is the one asked for), `delivered` (the station took it, its
  receipt says 0, and no result came), `refused` (its code in `code`), `not_applied`
  (acknowledged and not done, or another state), `no_answer` (nothing but a packet
  acknowledgement; a read: no reply), `link_lost`, `not_sent` (`error` says why),
  `cancelled`, `failed` or `pending`. The forms `string` and `doorbell`, a single `json`
  frame and talkback are answered by a receipt only, so they are `delivered` at best; a mode
  table is `applied` once read back.
- `code`, `error`: the error's code and class; both None when the call raised none.
  `delivered` with an error: the station took the command, and the wait for its result, the
  read-back or the lock's state ended in that error.
- `sent_after_ms`, `ms`: from the call to its first send (the wait for a link and for other
  commands), and to its end.

What is listed, and what stays:

- Every write and every live view, whatever its result. A read only when it did not work:
  the polls of a healthy station would fill the list in 15 minutes. A recording only when it
  did not start (no first picture came).
- When a list is full, two entries alike in everything but their times become one, the two
  that stand closest together first. `count` says how many it stands for, `first_age_s` how
  old the oldest is, and the other fields are the newest's. So one refused command stays
  readable through hours of failing polls, and the newest failures keep their own times.
  Only when no two are alike an entry goes: first the oldest that worked, then the oldest
  failed read. The connect whose link is up always stays.

Not listed: a live view over a WebRTC call (`rtc_live_call`), commands to a lock over MQTT,
cloud requests, a write the library refuses before it reaches the session, and the library's
own keepalives, ping answers and the stop of a live view.

A live view or a recording that breaks after its first picture adds nothing to its entry.
When the link of the station's own session went down under it, `last_connects` shows that as
the end of that connect. Downloads, playbacks, trigger frames and a second live view run on
extra sessions, whose working connects are not listed, so a break there is in neither list.

A lock command is one entry from the connect it needs to what its caller was told, a
repeated send included. A garage door command is `delivered` when the station took it;
whether the door then moved is in the error or state the call gave, and one whose connect
failed is in `last_connects` only.

## Testing the integration

Test against the real library, not a mock of it: `eufy_home_security.testing` ships in the
wheel (see [testing.md](testing.md)). It wires a real `EufySecurity` — real cache,
throttle, claims and inclusion — to a `FakeCloud` and loopback `FakeStation`s, so a test
can prove what a boundary mock cannot:

- **A warm restart makes no cloud call:** build with `warm_store(...)` and assert
  `cloud.calls == []` after `async_login()`, `async_discover()` and `async_start()` (when
  the list holds a lock no station serves or a station reached on demand, `async_start()`
  starts one list fetch beside it, its `"devices"` and `"houses"` calls: wait for them
  before asserting).
- **A first setup:** start from `MemoryStore()` instead.
- **Repair flows:** set `cloud.login_error = LoginLimitedError(retry_after=…)`; the
  hold-off is recorded, so `async_cloud_status()` agrees with the error.
- **Unreachable stations:** a stopped `FakeStation` makes `async_start()` return its error.
  Lower `DISCOVERY_ATTEMPTS` / `DISCOVERY_TIMEOUT` in `eufy_home_security.p2p.session`
  first, or the test waits the production timeouts.
- **Events:** `fake.push_camera_event(cipher=…)` reaches `eufy.subscribe`, GCM or ECB;
  `event_type=`, `unique_id=`, `session_id=` and `trigger_time=` shape its payload (a
  person detection, then a doorbell press under the same `unique_id`).
- **Modes and schedule:** `fake.set_mode_list({GuardMode.CUSTOM_1: "Night watch"})` and
  `fake.set_schedule([ScheduleSlot(...)], default=...)` seed what `StationConfig` reads;
  `mode_list_params` / `schedule_params` give the same values for the cloud's copy
  (`FakeCloud.set_station_params`), its online status with `FakeCloud.set_online_status`.
  See [testing.md](testing.md#controlling-the-fakes).
- **A camera on its own whose per-mode actions only the cloud has:**
  `FakeStation(serial=…, params={30: {1224: "1", 1225: "1"}}, cloud_only_params={1225})` with
  `station_device(serial, standalone=True)`; `FakeCloud.upload_params(fake)` is the camera's
  upload. See [testing.md](testing.md#controlling-the-fakes).
- **A standalone battery camera:** a device-list entry whose `parent_sn` is its own serial
  (build it as `"T8170" + SYNTHETIC.station_sn[5:]`), `device_type` 48, `device_channel` 0,
  a `p2p_did`, and a `params` list (`param_type`, `param_value`, `update_time`) for its
  cloud state; and `FakeStation(serial=…, cipher_id=98,
  receipt_len=p2p.messages.STANDALONE_RECEIPT_LEN, params={48: {…}})`. It is reached on
  demand: `async_start()` never connects it (`fake.conn_inits == 0`), its state comes
  from the entry's `params`, and `station.async_update(wake=True)` reads the fake.
- Push (FCM) is not faked: start with `async_start(push=False)`.

Use only the synthetic identities in `testing.SYNTHETIC`, never a real serial.

## Manifest

List the library's loggers so users can turn on debug from the UI. The opt-in push
stack logs under `firebase_messaging`, outside the library's own tree:

```json
"loggers": ["eufy_home_security", "firebase_messaging"]
```

Wire-level hexdumps stay off even at DEBUG; enable them explicitly with
`set_wire_logging(True)` only when chasing a protocol issue.

Wi-Fi locks reach the eufy app through its MQTT broker, not a station; the library's
client for it needs the `mqtt` extra (`aiomqtt`). An integration that serves such
locks requires the extra:

```json
"requirements": ["eufy-home-security[mqtt]==<version>"]
```

The extra pins `aiomqtt>=2.2,<3`, which runs on the paho-mqtt 2.1.0 Home Assistant
pins ([protocol/mqtt.md](../protocol/mqtt.md) § The client). Without it the library
imports and serves stations as before; constructing
`eufy_home_security.mqtt.account.EufyMqttAccount` (or a single scope's `EufyMqttClient`)
raises `MissingDependencyError` (its `extra` is `"mqtt"`). The transport is declared from the eufy app and not yet tested
against the broker; lock commands go through `eufy.use_mqtt(account)` (§ Locks); see
[protocol/mqtt.md](../protocol/mqtt.md). Its loggers are under `eufy_home_security.mqtt`;
`aiomqtt` logs each MQTT packet under `mqtt`, outside the library's tree and unredacted
(the client id carries the account's user id), so leave `mqtt` out of `loggers`; its
ERROR `Unexpected message ID "<n>" in on_subscribe callback` on an unload is harmless
([debug-logging.md](debug-logging.md) § Reading the signals). Start one
`EufyMqttAccount` per account with the cloud device list and call `async_update_devices()`
after each device-list refresh: the library decides which devices are MQTT devices, which
login scope's connection serves each (one connection per scope holding MQTT devices),
reuses each scope's certificate and reconnects by itself. The certificate request never
logs in: a cloud error of it arrives as a `CloudProblem` with `station_sn` None once the
account is given to `use_mqtt` (route it as the other cloud problems: an
`AuthenticationError` to reauth; a `NoCachedSessionError` means the connection waits for
the integration's next login, which the next ordinary cloud call or a reauth makes).
Call `async_publish` and
`async_request` on the account; it routes them by device. A request pending when a
connection ends or the client stops raises `CommunicationError` at once. Call `async_stop()` on unload: it waits
for a device update in progress and for a connect step (30 s at most), then closes what
they opened (up to 15 s more); a connect step still running after that is closed when it
ends. A device-list refresh that reaches `async_update_devices()` after the stop (queued
behind it during an unload) starts nothing; the next `async_start()` serves updates again.
A cancel of the unload (an `asyncio.timeout` around the stop) raises at once while the
clients still stop; a client stop that fails after it is logged as a warning.

A station the eufy app reaches only over WebRTC (the T9000, T8N00, T7000 and T8040, and
the cameras, doorbells and video locks on their own that [media.md § WebRTC or
P2P](../protocol/media.md) lists; its P2P id is never checked) is built only when the
integration opts in: `EufySecurity(..., rtc=True)` with the `rtc` extra installed
(`"requirements": ["eufy-home-security[rtc]==<version>"]`, which pulls `aioice`). It is
then a `Station` like any other: its session runs over the WebRTC data channel instead of
P2P (commands, settings, parameters, history, events, the storage record). A held one
is kept up while idle by the eufy app's heartbeat, which the library sends on the data
channel twice a second (about 530 bytes per second in all, with the station's own
heartbeat; seen to hold on a HomeBase 3), and reconnects on its own after a loss; a
battery camera, doorbell or lock on its own is reached on demand, as over P2P
(`station.connects_on_demand`; a T8532's or T85M1's lock and unlock go
over MQTT at every firmware: `eufy.lock_control`): its link comes
up for an operation and closes after the model's keep-alive window idle (60 s or 300 s on
a product the eufy app keeps a link alive for after a command; on the T8170, T8215, T8223
and T8224, whose link the app lets drop, within 5 s), so its state between operations
comes from the cloud's device list and pushes. Its `SessionStats.connects_by_path` counts
`webrtc`, and its session carries no media (`station.session.carries_media` is False):
recordings (download, playback and its 1025 command), a recording's trigger
frame and the snapshot trigger raise `UnsupportedError` before anything is sent, as does a
feature its model's data grades unknown. The live view of a camera behind a T9000, T8N00,
T7000 or T8040, and of a camera, doorbell or video lock on its own, rides a WebRTC live
call beside the session (`station.live_route(device_sn)` is `RTC_CALL`, `live_support`
`DECLARED`; users report a picture behind a T9000 and a T8N00, none yet from a device on
its own), and so do its live image and live snapshot. `station.image_sources(device_sn)`
lists `THUMBNAIL` and `LIVE` for such a camera (the history and the station's still ride
the data channel), so a refresh source picked from it never lands on a refused one.
A live view holds the link of a device reached on demand until it ends, so stop
it when nobody watches: it keeps a battery device awake. Pan/tilt and presets of
a device on its own over WebRTC stay graded unknown and refused.

`Station.async_open_live_grid(device_sns)` shows several of its cameras in one live view,
which the station composes: `Station.live_grid_cameras` says how many (0: it has no such
view). It shows the fixed lens of each camera, is silent and counts as the station's one live
view.

Such a station carries one live call at a time. A live view asked while another is open there,
and a live image or snapshot of another camera than the open view's, raise `LiveCallBusyError`
(a `DeviceBusyError`) at once, nothing sent: say that another camera's live view is open, and
keep the last picture. A view that is closing, or whose open was cancelled or failed, refuses
nobody: the next open waits until it is gone, so a viewer who leaves during the open and comes
back gets the view. The wait takes as long as closing that call does (30 s and more on an
unreachable TURN server; `RTC_IMAGE_CALL_WAIT`, 310 s, at most, then `DeviceTimeoutError`), and
one view waits at a time. An open that waits for a lost data call still goes on, and refuses:
up to 60 s on a T8223 or T8224 on old firmware, about two minutes on a station that holds its
session. Share one library stream among the viewers of a camera (`StreamBroadcast`). Live
images of several cameras asked together take turns, each within `RTC_LIVE_IMAGE_TIMEOUT`.
When the signaling server refuses a call with 480, the live view and the station's link both
end, as in the eufy app: `ConnectionChanged` says so, the link comes back by itself, and the
consumer opens the view again.

`async_get_storage()` sends the storage query the eufy app sends the model (the 1307
record, on a T8040 the 11020 disk list, whose `StorageInfo` leaves the fields that reply
lacks None: [commands.md § Disk
list](../protocol/commands.md#disk-list-1307--11020-declared-app)) and returns the
station's record. A setting whose write is a scalar (ECB-form) command, of the station or
a paired device, goes as its body inside the link's seal, as the eufy app sends it. Its
guard mode is declared (eufy app): the arm goes as the 1350 payload with 1224 over the
data channel. The link is declared from the eufy app and verified on a HomeBase 3 for reading
parameters and storage only: offer it as an option, off by default. Users report live view
of a T8215 and a T8223 behind a HomeBase 3 and of the cameras tried behind a T9000 working,
for one user often laggy there and at times without a picture ([reported by
users](../reference/hardware-verification.md#reported-by-users)). Call the rest
experimental: arming over this link, sound and talkback over WebRTC, a device on its own,
and any other station; behind a T8N00 a user reports live view with lost video packets.
The same option opens the WebRTC live views of its cameras and of those behind a HomeBase 3
or T8025, which are not authenticated
([Which cameras stream](#which-cameras-stream)). Both need eufy's signaling server for every
connect and may run over eufy's relay, also on the station's LAN: do not call them local.
Without the opt-in or the extra the station
is in `skipped_devices` as `rtc_unavailable` (a repair issue can say which is needed); a
lock on its own (a T8532 or T85M1) is then still served over MQTT (`served_by` `mqtt`, a
`lock` entity on its own device), and only its camera, settings and station events need
the link. With the opt-in, `async_station_choices` lists it after the LAN probe but never
punches it through the P2P rendezvous servers (it has no P2P path). Its loggers are under
`eufy_home_security.rtc`. For diagnostics, `station.stats().rtc` holds its RTC connect
record (None on a P2P station): connects begun and made, the steps the newest one reached
(`discover`, `login`, `call`, `answer`, `ice`, `data_channel`), the data CALL's answer
codes (`{"100": 1, "200": 1}`, a refusal as `"480"` or `"486"`; the first 64 answers of
each CALL, at most 16 distinct codes, later ones as `"other"`), the newest 10 connects
(`last_attempts`: each one's answers as `[code, ms after the CALL]`, `trying_first`, how
many CALLs it placed (`calls`: a second one replaces one left unanswered), how often they
were sent again (`copies`), its age in seconds (`age_s`), one word for its `end`, which
tells a refusal by the signaling server, one by the station and silence apart, and for one
that came up a `link` record, kept after it ended: how long it was up, what ended it, the
ICE consent checks sent and answered, the packets received, how long before the end the last
answer and the last packet came, the pair's candidate types, whether the client was
connected to its own address, the station's messages by type (`messages`; after a
parameter read, receipts without `notify` mean its state did not arrive) and the
datagrams it could not read (`refused`):
[rtc-signaling.md § Session](../protocol/rtc-signaling.md#session)), the ICE
candidate types on each side (the client's own as they go out: its `relay` only when no
direct path was up in time) and of the selected pair (`host`, `srflx`, `prflx`,
`relay`, any other as `other`), whether the call was accepted with a TURN relay (None
while no answer accepted it), the time to connect, the last error's class and code and
how many signaling servers the session knows, logged in to and marked failed (it fails
over between them as the eufy app does), how the newest CALL answer carried `crypto_key`
and `crypto_iv` (`answer_crypto_key`, `answer_crypto_iv`: `absent`, `empty`, `same` as
the value in the answer's own `sdp_info`, `differs`; a non-empty one is the call's key
or IV, otherwise the call uses the client's own), whether the key and IV in that
`sdp_info` are the client's own (`answer_sdp_key`, `answer_sdp_iv`: `repeated`,
`differs`; None before an answer), which answer fields a device INFO on that call
carried (`device_info_fields`: `sdp`, `crypto_key`, `crypto_iv`; names only; these five
stay when a later CALL gets no answer), `commands_returned_unopened`
(acknowledgements that were a sealed command as it was sent: no station acted on it) and
`commands_answered_positive` (positive answer codes by `"<frame type>:<code>"`, for example
`{"1224:1": 2}`; the call that got one raised nothing, an arm by the scalar excepted); no
address, serial, contact id or key. Dump it as it is.

A HomeBase 3 was seen to leave a call unanswered now and then, and to answer it when it was
sent again. The library sends the call again, as the eufy app does, and places a new one
after 20 s without an answer (10 s for a live view, a library choice). A connect or a live
view can take that much longer; the library's own bounds do not change, and the integration
has nothing to repeat. A station that needs longer than that to answer every call does not
connect: `DeviceTimeoutError` ([rtc-signaling.md § Unanswered
CALL](../protocol/rtc-signaling.md#unanswered-call)).

A held session whose station stays silent on three connects in a row (`last_attempts` ends
with three or more `station_silent`, or `not_connected` with a `link` ended by `silent`)
pauses before each further one: 3 s, then twice as long each time, at most 64 s. The pause is the library's own choice. The WebRTC
session notices a station that comes back up to 64 s later; the station session follows
with the supervisor's next connect. A command waits for the connection for at most 60 s,
then raises `StationUnreachableError`, so one given shortly before a long pause or in its
first seconds can fail although the station is back. The debug log names each pause
(`RTC station silent on 3 connects in a row, calling again in 3 s`).
