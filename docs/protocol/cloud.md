# Cloud: eufy_mega

The cloud provides four things, all needed before any local traffic: a login session,
the device list, the station owner's user id, and the station's cipher 40 private key.
After those are cached, a client can run a HomeBase on the LAN with no cloud calls at
all. Only cloud push ([events.md](events.md)) stays on the cloud; a battery camera,
doorbell or lock on its own also needs a [DSK](#device-session-key-dsk) for each wake,
and a station LAN discovery does not reach needs one to connect through its rendezvous
servers. The opt-in WebRTC connections need eufy's signaling server for every connect
([rtc-signaling.md](rtc-signaling.md#direct-or-relayed)).

Code: `src/eufy_home_security/cloud/crypto.py` (pure primitives),
`cloud/api.py` (calls), `cloud/const.py` (constants and codes).

## Hosts

| realm | host | used for |
|---|---|---|
| eufy.com ("basic") | `app-{service}-{region}-pr.eufy.com` | key exchange (`openapi`), login (`passport`), devices (`house`), push token (`push`), also `devicerelation`, `event`, `things` |
| eufy_security | `security-app-eu.eufylife.com` (`eu`), `security-app.eufylife.com` (`us`) | `/v3/...`, and in particular `/v3/app/cipher/get_ciphers` |

- `region` is `eu` or `us`: the app's two production environments (the rest are QA)
  **[app]**. The US security-realm host carries no region;
  `security-app-us.eufylife.com` does not resolve.
- Each region is its own cluster. A login on either succeeds for any account (code 0,
  the same user id, `ab_code` = the `ab` sent, `country_code` and an empty `domain`
  alike on both), but `get_devs_list` lists only the devices homed on that cluster; the
  other answers `{"devices": null}` **[verified]**. A session on one cluster does not end
  the other's **[verified]**. Within a cluster the login's country decides the list (see
  [Login country](#login-country)): the library logs in once per country, on that
  country's cluster (see [the guide](../how-to/home-assistant.md#cloud-regions)).
- A login answer's `mega_domain` (`mega-{region}-pr.eufy.com`), when present, gives the
  region's hosts: the domain with `mega-` replaced by `app-{service}-`, as the app builds
  them **[app]**. The library uses it only for the region it names; the answers seen so far
  carried none (`domain ""`).
- The library's `region` argument pins every call to one region.
- `POST mega-{region}-pr.eufy.com/passport/estimate_domain` names a country's cluster;
  the library uses it to find the home region of the login country (see
  [Login country](#login-country)).
- A redirect is followed as `aiohttp` does (the tenth in a row fails), but the account's
  headers and body go only to https on the same host, `*.eufy.com` or `*.eufylife.com`. A
  signed call (the login and the key exchanges included) redirected anywhere else is not
  followed and fails as an unreachable cloud does (`CommunicationError`, naming the host).
  No redirect by eufy has been seen **[open]**.

## Request envelope (MegaCrypto)

Every call is `POST` with a JSON body, over HTTPS (the app uses HTTP/2, but HTTP/1.1 works).

| header | value |
|---|---|
| `app-name` | `eufy_mega` |
| `app-version`/`app_version`, `os-type`/`os_type`, `os-version`/`os_version`, `phone-model`/`phone_model`, `model-type` | app context. The app sends both dash and underscore spellings. `os-type: android` also decides FCM rather than APNs for push. |
| `openudid` | per-install id, 16 lowercase hex. Mint once and persist. |
| `country`, `language`, `timezone`, `user-agent: ktor-client` | context |
| `x-encryption-info` | `algo_ecdh` |
| `x-key-ident` | the identity's 32-hex key ident |
| `x-request-ts` | unix seconds |
| `x-request-once` | random 32-hex nonce |
| `x-signature` | `hex(HMAC-SHA256(signing_key_ascii, ts + "+" + once + "+" + signed_body))` |
| `x-auth-token`, `authorization` | the session token (authenticated calls) |
| `gtoken` | lowercase hex MD5 of the login answer's `user_id` (authenticated calls, both realms) **[app]**. Another id is answered HTTP 401, body code 401 `gtoken not equal userid error` **[reported]** |
| `category`, `app-tab` | `eufy_security`. **Required** on `get_ciphers` and **forbidden** on the security-realm key exchange. The app sends it on other calls, and whether they need it is not established **[open]**. |

**Body encryption.** A request body is `base64(IV16 ‖ AES-128-CBC-PKCS7(json))` with
key `bytes.fromhex(shared_key[:32])` and a random IV. The response's `data` field is
encrypted the same way under the same key. `signed_body` is the base64 string
actually sent. An empty object must still be encrypted: a plaintext `{}` gets
`HTTP 400 symmetric.AesCBCDecryptV2 Error` **[verified]**.

**Signing key.** `shared_key[:32]` as ASCII for an established identity, or the
preset key's hex string as ASCII for the key exchange itself.

## Key exchange

Each realm has its own static preset key (embedded in the app) and its own exchange path.

| realm | preset key | path | authenticated |
|---|---|---|---|
| eufy.com | `2500a7d5617812f9d52515b2c8f20a3d` | `/openapi/oauth/key/exchange` on the `openapi` host | no |
| eufy_security | `118c12c81e211149304bd70a0c071d01` | `/v3/openapi/oauth/key/exchange` on `security-app-*` | yes (token + gtoken), no `category` |

```
client: priv, pub  = fresh P-256 key pair
        key_ident  = random 32-hex
        inner      = base64(IV16 ‖ AES-128-CBC-PKCS7(hex(pub_uncompressed_130), key=preset))
POST {"client_public_key": inner}
        x-key-ident = key_ident
        x-signature = HMAC-SHA256(preset_ascii, ts + "+" + once + "+" + inner)
resp:   data.server_public_key = same preset encryption of the server's uncompressed P-256 point
        shared_key = hex(ECDH(priv, server_pub).x)                  # 64 hex chars
```

From then on the pair `(key_ident, shared_key)` **is** the transport identity. An
identity minted in one realm is refused by the other's cipher gateway **[verified]**.

## Login

`POST app-passport-{region}-pr.eufy.com/passport/login`, on a fresh eufy.com identity:

```json
{"email": "<e-mail>", "password": "<wrapped>", "ab": "<country>",
 "client_secret_info": {"public_key": "<client P-256 pub, uncompressed hex>"},
 "answer": "", "captcha_id": "", "verify_code": "", "login_id": ""}
```

**Account check [declared (eufy app); not verified on an account that needs it].** Every
login, the answer to an e-mailed code included, is preceded by `POST
app-passport-{region}-pr.eufy.com/passport/validate_email`, body `{"email": "<e-mail>"}`,
encrypted under the identity the login then uses (inside a pending login: its identity
and pending token; for a captcha answer: the captcha's identity). An answer
`data.enc_text` of exactly `"sha2"` means the login wraps the lower-case hex SHA-256 of
the password's UTF-8 bytes, after the characters up to U+0020 at either end are removed,
instead of the password; any other answer (no `enc_text`, another value) wraps the
password as given. The check carries no password, so it cannot count
toward the wrong-password lock; the library counts the check and its login as one login
attempt in its budget, before the check is sent. The accounts tested log in with the
password as given.

The login is sent only after the check succeeds, as in the app: a refused check stops
it, and its answer is classified as a login's would be (a challenge code raises the
challenge, a throttle starts the hold-off, a credential code is a credential rejection,
HTTP 401 and no answer at all raise as on any call; another body code raises
`CloudApiError`, recorded as a refused scope for an extra country). A re-key answer
(HTTP 463) to the check or to its login makes one new key exchange and sends the refused
request again under it, as the app re-keys and resends any request. A login of the
library always starts with the check, so a resent login follows the check again under
the new identity: that repeat is the library's own step (the app resends only the
refused request). The gateway refused the request unread, so the resend is not counted
again in the budget; after a re-key answer to the region fallback (*Sessions made with
another `ab`* below), the resend repeats that fallback login, not the country login the
cloud already refused. A second re-key answer (to the resend or to that exchange) raises
`KeyExchangeRefusedError`. Code 26502 (the account is on another cluster domain) looks
the login's `ab` up again with `estimate_domain` and repeats the check once on the
domain it names, which then serves the scope's hosts. The library follows only a domain
of the scope's own cluster: a domain of the other cluster, or none, raises
`CloudApiError` 26502 and no login is sent; a second 26502 does the same. The library's
own `ab` fallback below re-sends the login without a second check.

**Password wrap.** `secret = ECDH(client_priv, LOGIN_SERVER_PUBLIC_KEY).x` (32 bytes).
The value is `base64(AES-CBC(key=secret, iv=secret[:16], PKCS7-pad(text, block=256 bits)))`,
where `text` is the password or, after a `sha2` account check, its SHA-256 (above).
The login server public key is a static P-256 point embedded in the app
(`cloud/const.py: LOGIN_SERVER_PUBLIC_KEY`). The pad block is **256 bits**, the key
size, not the AES block size. That looks wrong, but short passwords log in with it
repeatedly **[verified]**. Change it only against a capture of the app's own login body.

**Response `data`** (fields that matter):

| field | use |
|---|---|
| `auth_token` | session token, valid for weeks (`token_expires_at` when present) |
| `user_id` | the **logged-in** account's id **[app]**: `gtoken` hashes it, a `member` record names the account by it (`member_user_id`), and it is the owner id of the account's own stations. It is **not** the P2P `account_id` for a shared member (see below). |
| `ap_cloud_user_id` | equal to `user_id` on one account **[verified]**; on a second only the last four characters of both were compared, and they match; another id on a third **[reported]**. The app sends it in none of the calls described here **[app]**; the library uses it only when an answer has no `user_id`. |
| `mega_domain` / `domain` | the cluster's host base when present; empty on the answers seen |
| `ab_code` | echoes the request's `ab` |
| `country_code` | echoes the request's `country` header (`US` on an EU-homed account sent `US`); not the account's home |
| `fa_info` | `{info, step}`: `step` 26052 while two-step verification is pending (see below), 0 otherwise **[verified: step 0]** |

## Login country

The eufy app logs in with the user's country, and the library does the same **[app]**:

1. **Country**: the `country` argument (ISO 3166 alpha-2; Home Assistant passes its own
   country setting; the first code of a list, see *Extra countries* below), else the
   login country in use (*Changed countries* below), else the host's IP country: `POST
   app-passport-{region}-pr.eufy.com/passport/get_client_real_code`, body `{}`, on a
   fresh key-exchange identity before any login, answers `{"ab_code": "<IP country>"}`
   **[verified]**. Neither known: `ab` is the region (`eu`/`us`) and the `country` header
   `US`.
2. **Home cluster**: `POST mega-{region}-pr.eufy.com/passport/estimate_domain`, a
   **plaintext** body `{"ab": "<country>", "mode": 1}` with no identity, answers
   plaintext `data.domain` = `mega-eu-pr.eufy.com` or `mega-us-pr.eufy.com` (and the
   product-domain map), the same from either host **[verified]**. A lowercase or unknown
   code answers another domain (`aiot-api-eu.eufylife.com`): the library then does not
   use the country. Only the home region logs in; the other cluster is not asked.
   A lookup of either step that does not answer (no network, a non-200 or non-JSON
   answer, a throttle) leaves the country open: no login is sent until a later lookup
   answers, which the next login asks again, so a cold cache spends no login on a
   guessed cluster. A body-code refusal counts as an answer: an IP country is then
   unknown, an option keeps its code without a home region.
3. **Login**: `ab` = the country, `country` header = the country, `timezone` header =
   the caller's IANA zone (default `UTC`). A login in the other cluster with the same
   `ab` succeeds but lists nothing there **[verified]**. While no country is known, every
   region logs in with `ab` = the region and the empty ones are suspended.
4. **Sessions made with another `ab`**: each cached session records the `ab` it was made
   with. A changed country is tried beside the session in use (*Changed countries* below).
   Where no device list was cached yet, or the session was made with the region as `ab`, a
   session made with another `ab` logs in again once, inside the login budget. A plain body-code
   refusal of a country login (26502 "Failed to request." was seen for `ab` `US` on the
   `eu` cluster) keeps the old session there, or, for a fresh login, retries once with
   the region as `ab`; either way that country is not asked again for that region: a
   later login there (an expiry, a forced login) sends the `ab` the session settled on.
   The one-time re-login runs unattended: when it meets a challenge it asks for no
   e-mailed code and keeps the old session. That, and any refusal without a plain body
   code (HTTP 401), is not repeated by the library either, but settles nothing: a later
   login there sends the country (`ab_open` in the cached session). One that does not get
   through (a hold-off, no network, or a lapsed key identity the re-key resend did not
   restore: `KeyExchangeRefusedError`) keeps the old session and is asked again at a later
   login.

`POST app-passport-{region}-pr.eufy.com/passport/get_last_login_code`, body `{"email":
…}`, answers `{"ab_code": …}`: the `ab` of the account's last login on that cluster, by
any client **[verified]**. The account report shows it per region, with the IP country.
The app compares it with the chosen country before logging in.

`POST app-passport-{region}-pr.eufy.com/passport/get_profile`, body `{}`, on a session:
the account's profile, read-only **[app]**. The library reads only `data.nick_name`, the
account's nickname (the name the app records arming-group activations under and names a
lock command's sender with; `EufyCloudApi.display_name`), and only
when no login answer gave one: `EufyCloudApi.async_get_nick_name`, at most once per
process from `async_activation_user_name`, cached with the session like a login's
`nick_name`. The answer's other keys (expected: `user_id`, `email`) are **[open]**.

**What a country login lists [verified].** Within one cluster the login's `ab` decides
which devices the lists show: a login with another country lists the devices held under
that country and not the others. On a member account that holds a home shared under one
country (`AA`) and a home station shared under another (`BB`), both on `eu`, the `AA`
session lists only the first and a `BB` session only the second; the eufy app logged in
with `BB` shows the same split.
The `country` header does not change any list: on one session, `AA`, `BB`, `DE`, `GB` and
`US` headers answered the same house, security and invitation lists. Sessions made with
different `ab` on the same cluster coexist: a new `BB` login left the `AA` session valid.
`ab` = the region (`eu`) listed the same devices as `ab` = `AA` on that account.

**Extra countries.** `country` may name several codes (`["DE", "FR"]`). The first is the
login country above; each further one has its home region looked up
(`estimate_domain`, cached) and logs in once more there with `ab` = that country, as the
login scope `<region>:<country>` (`eu:FR`). Its devices join the device list tagged with
the scope, and every call about them (lists, ciphers, DSK, push) uses its session. An
extra scope is listed and suspended like a region; its logins count in its cluster's
login budget. Each extra scope logs in under its own install id (`openudid`, minted once
and cached): a `BB` login from another install id left an `AA` session on `eu` valid
**[verified]**, while `BB` and `AA` under one install id did not both survive
**[observed once]**, which reads as one session per install id and cluster. A country eufy names no cluster for gets no session, and a refused extra
login is not retried with the region as `ab`: a plain body-code refusal is recorded
(`cloud.refused`) and that scope is skipped, with no login and no device list, until a
rescan or a change of the extra countries; the other scopes carry on, and the devices
it listed last stay in the list. A scope that still holds an accepted session when a
login the caller asked for is refused so keeps it and is not skipped. An extra country
whose lookup does not answer gets no session until a later lookup does: the next login or
device-list fetch asks again.

**Changed countries.** Once a device list is cached, the countries it was listed with are
*in use*. When the `country` argument names another login country or a further one, the
library tries each new country in a scope of its own, `<region>:<country>`, under that
scope's own install id, so the sessions in use stay valid. A new country is served once eufy
answers its whole device list, and put in use in one store write: an added country at once, a
changed login country together with every other new one:

- The scopes are renamed: the new login country's `eu:CH` becomes `eu`, the old one's `eu`
  becomes `eu:EE`. The session, its marks and waits, MQTT certificate, pending login,
  challenge, listing and the devices' region tags follow the name. The session keeps the
  install id it was made with (`install_id`), which its later logins send too. `openudid`,
  the push identity and the login budget (per cluster) do not change.
- A country whose stored session eufy accepted needs no login while that session is valid: a
  changed order, a removed country and a country chosen again cost none. The session of a
  country no longer named stays stored until it expires; its devices leave the list.
- A device two countries list is cached once, under one of them. A stored list that is short of
  devices does not put its country in use: the country is asked for its list first, on its
  stored session. The cached devices of a country that left stay until every country in use
  that is short of devices has answered a list, and so does a device no list names any more.
- A login to a new country is sent only when it leaves the cluster's login budget one for each
  country in use whose session has lapsed (not for a suspended, refused or removed one).
  Without the `country` argument nothing changes: the login country in use stays, and the IP
  country is not asked for.

Until then the countries before the change stay in use, a removed one included. The library
never logs in to a removed country by itself: its session serves while eufy accepts it. After
that its lists are not asked, its devices stay as it listed them last (`not_asked`; `failed` in
the list that found the session ended), a call for one of them raises `NoCachedSessionError`, and
nothing it answers is an error of the account: no re-login, no code question, no
session-replaced latch. Only a login that names its scope, a forced one that goes to the login
country in use, or a try that names the country still reaches it.

The login to a new country runs unattended: it asks for no e-mailed code and no captcha. One
exception: while the login country in use is still asked for and has no usable session, a changed
one's question is raised, as at a first login. With the one in use removed it is only reported,
so every start goes on from the cached list; only a missing password (none stored, none given
that eufy did not refuse before for the same countries) raises `AuthenticationError` then, as
for any account. What stopped the login is kept in `cloud.refused` and reported
(`CloudStatus.countries_waiting`):

| eufy's answer | `refusal` | asked again by the library |
|---|---|---|
| the login refused (HTTP 401) | `login` | after the wait of a refused login: 6 h, 12 h, then 24 h |
| the login refused with a body code | `login` | at a rescan, except the first one after the refusal by the same client; or after another change of the extra countries |
| the e-mail or password refused (a credential body code) | `password` | no: not with a password this country named wrong, whatever changes; with another one once a country in use accepted it |
| the login passed, its session refused | `session` | after the same wait; never when the login needed a code |
| a code or captcha question | `verify_code`, `captcha` | no: a login with someone to answer it |
| no cluster named | `no_cluster` | with the next lookup |
| none (no network, a hold-off, a spent login budget) | none | as soon as a login may be sent |

A password a waiting country refuses is not dropped from the cache: the countries in use log in
with it, and it can be right. `cloud.refused_passwords` keeps a slow salted hash of it for that
country, so that no login nobody asked for sends it there again. A session another client took
over does not set the session-replaced latch when a waiting country met it.
`async_reauthenticate(password, scope=<region>:<country>)` sends another password to the
waiting country and puts it in use; refused there, only its hash is stored. Without a `scope` a
reauthentication goes to the changed login country until eufy refused that one, then to the
login country in use, so a password only the new country refuses can still be stored. With no
password stored a removed login country in use that refuses it too passes the turn back to the
new one. A country in use as an extra one can wait too, to become the login country: with its
session lapsed and its login refused, its devices stay listed, and no call for one of them logs
in again. A list fetched meanwhile names the waiting scope in `refused` or `not_asked`. A
running client takes an added country with a later device list, and a changed login country
with its next `async_login()`, since that changes the region of every station.

**Trying countries.** `EufySecurity.async_try_countries()` does the same for countries that are
not asked for yet, and puts none of them in use. A country in use is asked for its list on its
own session, any other one in its scope `<region>:<country>`, on the stored session or that of
one login. The result compares every country's whole list, by serial, with the cached list and
the last discovery, so a device two countries list is neither added nor removed; a list that
fails raises.

- *Without a login* (`login=False`): a country with no usable session raises before any list is
  asked for, and a session eufy answers as ended raises too and stays stored, for the next
  ordinary call to renew (a removed country's is dropped, as by any call).
- *Stored:* the session of each country eufy served, the install id and home region of each one
  tried, and an open question (`cloud.pending_logins`, `cloud.challenges`). A refused country's
  session and refusal are put back as they were; only a country in use keeps the refused
  session, or the end of its session and the wait after a login refused with HTTP 401, as
  after any call. No list, scope name or login country is written, so a later start is the
  same, but for the logins saved, the recorded refusal of a country, which is gone once a try
  of it passes, and that wait: a start then logs in to the country in use, as after a device
  list that met the refusal.
- *Budget:* before the first login, each cluster needs one login for each tried country without
  a usable session, one for the answer to a question and one for each lapsed country in use that
  is neither tried nor removed (at most the whole budget), and no hold-off; else
  `LoginLimitedError`. Each
  further country is checked again before its login. An answer is always sent while the budget
  has a login.
- *Beside other calls:* two tries run one after the other. While one runs, no waiting country
  is put in use, so no scope changes its name; the next call does it. Closing the client
  cancels a try.

## Login challenges

A challenge arrives as a non-zero body `code` on `/passport/login` (or on the account
check before it). The client re-submits the login with the answer filled in. The codes
and the flow come from the app **[app]**. The library implements them, but they have not
been triggered on a live account.

| code(s) | challenge | re-submit with |
|---|---|---|
| 26052 `NEED_VERIFY_CODE` (26050 wrong, 26051/26167 expired, 26054 mismatch) | e-mailed code | `verify_code` (see *Answering the code*) |
| code 0 with `fa_info.step` 26052 | two-step verification | as 26052: the answer's `auth_token` is not a session; it asks for the code (below) and carries the answer **[app; reported: the token's first request answers HTTP 401]** |
| 100032 `LOGIN_NEED_CAPTCHA` (100033 wrong answer) | captcha | first `POST /passport/generate/captcha` (passport host, an encrypted `{}`), which returns `{captcha_id, item}` with `item` a base64 image, then re-submit with `captcha_id` and `answer` (see *Answering the captcha*) |

**Asking for the code [app].** For a 26052 answer that carries an `auth_token`, the
library sends `POST app-push-{region}-pr.eufy.com/app/sendmsg/verify_code` under that
token, body `{transaction, message_type: 2 (e-mail; 1 SMS, 3 app push), biz_type: 1004
(login), captcha_id: "", answer: ""}`, before raising `LoginChallengeError`
(`code_requested`). When that request fails (an HTTP 401, a body code, the network),
the challenge is raised all the same with `code_requested` false, so the login can still
be answered. The token is never stored as a session.

**Answering the code [app; not verified on a live account].** The answer is a second
`/passport/login` sent inside the pending login, not a fresh one:

- the same key-exchange identity (`X-Key-Ident`, shared key), no new key exchange;
- the pending `auth_token` as `x-auth-token` and `authorization`, and `gtoken` =
  MD5 of the pending answer's `user_id`;
- the account check first, under the same identity and token (above);
- the same password wrap: the same `client_secret_info.public_key` and, for the same
  password and the same `enc_text`, the same ciphertext;
- body exactly `{email, password, ab, client_secret_info, verify_code, login_id}`, with
  no `answer` and no `captcha_id`.

`login_id` is the account's quick-login (biometric) credential, not part of a challenge:
the login answer declares none, and a password login sends `""`. The library sends the
caller's `login_id` when one is passed, else `""`.

The library keeps that context per login scope in the cache (`cloud.pending_logins`: key
identity, pending token and user id, the wrap's client public key and ECDH secret, the
`ab`), for 15 min, so an answer on a new instance (a config-flow step) goes inside it
too. Without it (lapsed, or a challenge that carried no `auth_token`) the answer is a
new login with a new key exchange and wrap. A captcha answer never goes inside it
(*Answering the captcha*). A wrong code (26050) raises the challenge again and keeps the
context. A credential code (26006 and the rest of *bad credentials*), HTTP 401 or a
re-key answer to a code answer inside it (a code answered as a new login: the second
one, see *Account check*) raises `LoginVerificationError`: the password stays cached,
the context is dropped, and nothing logs in again until the caller starts over.

**Answering the captcha [app; not verified on a live account].** The app fetches the
captcha and sends the answer under one key-exchange identity, and so does the library:
the identity of the login (or account check) that answered 100032.

- the fetch: `POST /passport/generate/captcha` under that `X-Key-Ident` and shared key,
  body an encrypted `{}`, no token headers;
- the answer: a login of its own under the same identity, no new key exchange: the
  account check first, then `/passport/login` with body `{email, password, ab,
  client_secret_info, answer, captcha_id, verify_code: "", login_id}` and the password
  wrapped anew;
- a wrong answer (100033) raises the challenge again, with a new picture fetched under
  the same identity; the next answer goes under it too;
- a new picture without a login (`async_new_captcha`, as tapping the picture in the app
  does): one more fetch under the same identity, nothing counted in the login budget. A
  re-key answer (HTTP 463) to that fetch makes one new key exchange, keeps it and
  fetches again; a second one raises `KeyExchangeRefusedError`. While the scope keeps a
  code's pending login, it fetches nothing and raises that `verify_code` challenge again
  (the code answer still goes inside it).

The library keeps that identity per login scope in `cloud.pending_logins` (`kind:
captcha`: key ident, shared key, expiry 15 min), in place of a code's pending login, so
an answer on a new instance goes under it too. Without it (lapsed or forgotten) the
answer is a new login with a new key exchange, and `async_new_captcha` fetches under a
new key exchange, which it keeps for the answer. A re-key answer (HTTP 463) to an answer
under the kept identity drops it, and the same answer goes once more under a new key
exchange, as for any login (*Account check*): the cloud's answer to it decides, a
session, or 100033 with a new picture fetched under the new identity, which is kept for
the next answer. A second re-key answer raises `KeyExchangeRefusedError`.

**Which scope answers.** Each login scope logs in on its own, so each can raise its own
challenge. The library keeps the scope of every unanswered challenge in the cache
(`cloud.challenges`, with the `login_id` its answer carried, if any; no code, no captcha
answer) and sends an answer to the scope whose `login_id` it carries, else to the only
one pending, else to the home region; a call that names a `scope` sends its answer there.
That scope's successful login clears it. Two-step verification therefore costs two logins
per scope, which count in its cluster's login budget.

## Device list

The eufy app shows an account's devices per house: a house selector holding every house
of `get_house_list`, "All Devices" (the account-wide list) and "Shared Devices" (the
account-wide entries without a `house_id`); one `get_devs_list` per selection
**[declared: app]**. A shared home's devices can be listed by its house only: the app
selects a shared home when its invitation is accepted. So the library asks, per login
scope and in this order **[declared: app]**:

1. `POST app-house-{region}-pr.eufy.com/app/house/get_devs_list`, body
   `{"house_id": "", "device_sns": {}}` (encrypted): every device of the account;
2. `POST app-house-{region}-pr.eufy.com/app/house/get_house_list`, body `{}`;
3. for each house, in the answer's order, `get_devs_list` with
   `{"house_id": <house_id>, "device_sns": {}}`.

Each house's answer is merged as the app merges it: it replaces every entry of that
house (`house_id`) and every entry of a serial it names. A scope is suspended only when
the merged list is empty, i.e. when every list is. Each fetch costs two requests plus
one per house per scope. Of two fetches that overlap, each scope keeps the answer asked for
last, in the cached list too; that is the library's rule (the app joins a request for the
same house that is less than 10 s old **[declared: app]**).

The device entries:

| field | use |
|---|---|
| `device_sn`, `device_type`, `device_name` | identity. `device_type` 18 = HomeBase 3 here, but event records for the same station say 43 **[verified]**. 19 = eufyCam 3. |
| `house_id` | the house the device belongs to; empty for a device shared on its own **[declared: app]** |
| `parent_sn` | the station a sub-device is paired to |
| `device_channel` | the sub-device slot: `mChannel` in commands, `channel` in events, `dev_type` in the parameter dump |
| `p2p_did` | the DID. Discovery also returns it, so LAN use does not strictly need this field. |
| `local_ip` | LAN address for unicast discovery |
| `member.admin_user_id` | **the station owner's user id**, the P2P `account_id` by the rule in [Owner account_id](#owner-account_id) |
| `member.member_type` | 0 guest, 1 admin, 2 owner (super-admin). Only the app's UI enforces it; the station does not **[app]**. |
| `main_sw_version`, `sec_sw_version` | firmware. The command set is firmware-dependent. |
| `app_conn` | the PPPP **rendezvous servers** (obfuscated), which wake a battery station and connect a station LAN discovery does not reach ([p2p-transport.md](p2p-transport.md#waking-a-battery-station-verified)). Decoded by `pppp.decode_init_string` **[verified]**. `p2p_conn` is the same list plus relay host names. |
| `p2p_license`, `signaling_servers`, `webrtc_sdk_version` | a station's WebRTC signaling inputs ([rtc-signaling.md](rtc-signaling.md#inputs)); kept in the cache, read when a station the eufy app reaches only over WebRTC is served over the WebRTC link **[app]** |
| `mqtt_info` | MQTT material, not used by LAN operation **[open]**. MQTT (`aiot-mqtt-eu.anker.com`) grants no topic for a camera, so it is not a camera channel **[verified]** |
| `parent_sn` = own `device_sn` | a standalone device (a T8170), its own station; a HomeBase 3 leaves `parent_sn` empty **[verified]** |
| `params` | the cloud's snapshot of every parameter: `[{param_type, param_value, update_time}]`, `update_time` in epoch seconds. The device (or its hub) uploads a value when it changes, so a battery camera's state is here without waking it **[verified]**: at one fetch a T8170's battery was 3 min old, its Wi-Fi signal 17 min and its guard mode 18 min. The library keeps it in the cache for stations (the second source of their settings, see [source-of-truth.md](../reference/source-of-truth.md#where-a-station-settings-value-comes-from)) and devices reached on demand. |
| `time_zone` | a station's device time zone, in the form parameter 1215 takes (`<POSIX rule>\|1.<row>`); empty on a paired device. The eufy app reads a station's time zone from the station record's `time_zone` (the security realm's `get_hub_list` entry, which carries the same field) **[declared: app]**. The library's time-zone setting reads this one when the dump lacks 1215 (a HomeBase 3 never reports 1215) |

`app/devicerelation/get_device_list` returns a station → sub-devices tree but
carries no P2P material.

### Online status

Two parameters of a device-list record say whether eufy reaches the device **[declared:
app]**. One user's list gave 1140 as `0` with update time 0 for a T85F1 that is its own
station; the value of a paired lock's 1131 while it is offline has not been seen.

| parameter | on | value |
|---|---|---|
| 1140 | a device that is its own station (a HomeBase, a Wi-Fi lock, a camera on its own) | `1`, `true` or `TRUE` online, anything else offline. The cloud's own status: its `update_time` can be 0, so it is not ordered against another copy by time |
| 1131 | a device, as its station reports it | the same. A value above 1 is offline with a reason: 2 to 5 occur, the app shows no text for them |
| 6271 | a device | `1`: outdoor mode, reached directly; the two above do not decide |

The app's rule, for a device that is its own station (`parent_sn` empty or its own serial):
1140 of its record. For a paired device: its own 1131 and the 1140 of its station's record
together; its own 1131 alone when the model reaches the station over a link of its own
(`device_to_hb_connect_type` other than 0).

`devices.online.listed_online` applies it to the records of one list. It answers unknown in
these cases, where the app decides:

| case | the app | the library |
|---|---|---|
| a status missing or empty, or a station that is not in the list | offline (a missing 1131 behind an NVR counts as online) | unknown |
| `device_to_hb_connect_type` that cannot be read | the device's own 1131 alone | unknown |
| outdoor mode (6271 `1`) | online while it holds a P2P session with the device | unknown |

Two more signs the app counts are left out: its live P2P session with a paired device's
station stands in for the station's 1140 (not where it reaches the station over WebRTC), and a
Bluetooth connection makes a device of some models online.

`EufySecurity.device_online` builds on it for locks without a held session: an offline
status counts once a second list, asked for 60 s or more later, repeats it, and what the
lock itself sends after a list was asked for outweighs that list ([the
guide](../how-to/home-assistant.md#locks)). Both are the library's rules, not the app's.
Of its pushes, those only the lock can have caused count: a lock or unlock, a ring, a
detection ([which ones](events.md#pushes-that-say-a-lock-is-online)). A push is dated by
another clock than the list's request, so one dated less than 30 s before the request
counts too when it arrives after it. For every other device the library reads its
station's report of 1131, or its own session with the station.

## Houses and the security realm's lists

Read by `EufyCloudApi.async_list_houses`, `async_list_house_devices(region, house_id)`
and `async_list_security_devices(region, stations=…)`, uncached; the library serves
the account-wide and per-house lists merged ([Device list](#device-list)), not the
security realm's. The request bodies are the app's **[declared: app]**; the answers
below were read on one account (a shared member, one HomeBase 3 with four paired
cameras) **[verified, one account]**.

- `POST app-house-{region}-pr.eufy.com/app/house/get_house_list`, body `{}`:
  `data.house_infos[]` with `house_id`, `house_name`, `admin_user_id`, `member_type`,
  `is_default`, `user_id` and location fields. The account had three houses in `eu`
  and one in `us`. A house whose `admin_user_id` is not the account's `user_id` is a
  home shared with it.
- The same `get_devs_list` per house. On that account one house listed the same six
  devices as the account-wide list, the others none; the bodies `{"device_sn": ""}`,
  `{}`, `{"house_id": ""}` and, per house, `{"house_id": …, "categories": [],
  "add_pns": []}` answered the same **[verified, one account]**; the app's own body
  ([Device list](#device-list)) was not compared there. A member of a shared home
  reported an empty account-wide list while the eufy app showed the home's devices
  under that home **[open]**.
- Pending invitations, read by `EufyCloudApi.async_list_invites(region)`: a shared home
  shows its devices only once the invitation is accepted.
  `POST app-house-{region}-pr.eufy.com/app/house/get_house_invite_records`, body
  `{"transaction": …, "is_inviter": 1}`: `data.house_invite_records[]` with `id`,
  `house_id`, `house_name`, `action_user_nick`, `role_type`, `email`, `user_id`, and
  `encrypted_data` when the inviter set a code.
  `POST app-devicerelation-{region}-pr.eufy.com/app/devicerelation/get_invites`, body
  `{"transaction": …, "is_inviter": 1, "categories": [], "add_pns": []}`: `data.invites[]`
  with `id`, `device_sn`, `product_code`, `action_user_nick`, `action_user_email`,
  `member_type`, `create_time`, `status`, `user_id` (the owner), `category`, `sub_sns`,
  and `encrypted_data` when the inviter set a code. `is_inviter` 1 asks the invitations sent to
  the account (the app's start-up invitation dialog), 0 the ones it sent **[declared:
  app]**. Both answer code 0 with empty lists on an account whose shares were accepted
  **[verified, one account]**; a pending device entry with `encrypted_data` was listed and
  accepted on another account **[verified, once]**.
- Accepting one, `EufyCloudApi.async_accept_invite(invite, code=…)`: a home **[declared:
  app]** with `POST app-house-{region}-pr.eufy.com/app/house/confirm_house_invited`, body
  `{"transaction": …, "categories": [], "add_pns": [], "house_id": …, "invite_id": <id>,
  "is_inviter": 1}`; a device with
  `POST app-devicerelation-{region}-pr.eufy.com/app/devicerelation/confirm_invite`, body
  `{"transaction": …, "invites": [{"category": …, "device_sn": …, "invite_id": <id>,
  "owner_user_id": <the entry's user_id>, "sub_sns": …}]}` (a missing `category` is sent
  as `eufy_security`, a missing owner or `sub_sns` as `""`) **[verified, one device
  invitation with a code]**. Success is code 0 with no data. A device entry of category
  `eufy_home` or `eufy_home_tuya` is accepted by the app on another path; the library
  refuses it.
- An invitation whose entry carries `encrypted_data` needs the code the inviter shared.
  The app checks the code on the phone and the accept request does not carry it:
  `encrypted_data` = `base64(salt16 ‖ nonce12 ‖ ciphertext ‖ tag16)`, AES-256-GCM under
  `PBKDF2-HMAC-SHA256(code, salt, 100000 rounds, 32 bytes)`; the code is right when it
  opens to a non-empty text **[verified: the inviter's code opened a live
  `encrypted_data`]**. A device entry without its own `encrypted_data` takes the one of
  another pending device entry with the same `user_id` (the app asks one code for an
  owner's invitations) **[declared: app]**.
- The security realm (the same identity as `get_ciphers`, `category: eufy_security`):
  `POST <security host>/v3/app/get_hub_list` (stations; the region's host from
  [Hosts](#hosts)) and
  `/v3/app/get_devs_list` (devices), body `{"device_sn": "", "station_sn": "",
  "num": 1000, "page": 0, "orderby": "", "time_zone": <UTC offset ms>,
  "event_num_type": 1, "transaction": …}`. `data` is a list. A station entry names
  itself in `station_sn` only (no `device_sn`), with `station_name`, `station_model`,
  `p2p_did`, `app_conn`, `member`, `params` and firmware and hardware versions; a
  device entry has `device_sn`, `device_name`, `device_model`, its station in
  `station_sn`, `device_channel`, `local_ip`, `member` and `params`. Neither carries
  `device_new_pn`. On that account they listed the HomeBase 3 and its four cameras,
  the same as the house list; the house list's non-security device was not in them.
  The eufy Security app reads them in its binding flows and per-device screens.
  `security_device_entry` maps an entry to the house list's shape, tagged
  `cloud_source: "security"` (`CloudDevice.source`).

## Face records

`EufyCloudApi.async_get_faces(face_ids, station_sn)` asks the cloud's record of faces the
stations' AI matched, by AI face id **[declared: app]**:
`POST <security host>/v3/aiassis/get_faces_by_ids` on the security realm (the same
identity as `get_ciphers`, `category: eufy_security`), body
`{"ai_face_ids": [<int>…], "station_sn": "<serial>"}`. The app sends the detection push's
short-key `s` as `station_sn` (the camera's serial on a HomeBase 2 push) and one id: the
push's `i` read as hex. `data` is a list of records: `ai_face_id`, `face_url` (where the
face crop is fetched), `face_path`, `is_stranger` (0/1), `create_time` (epoch seconds),
`status`, `owner_id`, `Identifier` and `feature` (a face feature vector). The library
lifts `ai_face_id`, `face_url`, `is_stranger`, `create_time` and `status`
(`CloudFace`), never the feature vector, and never logs `face_url`. An id without a
record is left out. Not yet seen live: no captured push has carried a face id.

`EufyCloudApi.async_fetch_picture(url)` downloads such a picture (and a push's https
`pic_url`): one GET with `app-name` and `model-type`; on eufy's own hosts
(`*.eufylife.com`, `*.eufy.com`) also the session's `x-auth-token` and `gtoken`, as the
app's image loader sends on every picture request; elsewhere no credential, also when
eufy's host redirects there. The URL must be https; a redirect to plain http is followed
without a credential. At most 8 MiB.

## Arming groups

The eufy app's Group Control: house-level groups of (station or standalone device,
guard mode). Read and written by `EufyCloudApi.async_list_arming_groups`,
`async_add_arming_group`, `async_update_arming_group`, `async_delete_arming_group`,
`async_activate_arming_group` and `async_arming_group_logs` (models and bodies in
`cloud/arming.py`). Paths and bodies are the app's **[declared: app]**. On a HomeBase 3
account `guard_list`, `add_guard`, `update_guard` (with both keys, below), `delete_guard`,
`setup_guard` and `get_guard_logs` were each answered `code 0`, each write showing in the
next `guard_list`, and a renamed group in the eufy app **[verified]**.

All six are `POST <security host>/v3/house/<op>` on the security realm, with the same
identity as `get_ciphers` (the eufy_security key exchange on the logged-in session, then
`category: eufy_security`); success is `code 0`, `data` as below or none.

| op | body | answer used |
|---|---|---|
| `guard_list` | `{"house_id"}` | `data.guided` (int), `data.groups[]` |
| `add_guard` | `{"house_id", "group_name", "devices": [member…], "default": 0}` | none: the new `group_id` only appears in the list |
| `update_guard` | `{"house_id", "group_id", "group_name", "devices": [member…]}`: always both the name and the whole member list (never a delta), whatever changes | none |
| `delete_guard` | `{"house_id", "group_id"}` | none |
| `setup_guard` | `{"house_id", "group_id", "user_name", "enable": true}` | none |
| `get_guard_logs` | `{"house_id", "group_id"}` | `data.logs[]` |

`update_guard` is refused with code 10000 (`INPUT_PARAM_INVALID`, "Failed to request")
unless the body carries both `group_name` and `devices`: a name alone and a member list
alone are both refused **[verified]**. So a rename sends the group's current members and
a member change its current name, both as `guard_list` reads them;
`EufySecurity.async_update_arming_group` does that, and `EufyCloudApi.async_update_arming_group`
takes both.

A member is `{"device_sn", "mode", "mode_id"}`: the station's (or standalone device's)
serial, never a paired device's; `mode_id` the guard mode it takes (command 1224's codes:
0 Away, 1 Home, 2 Schedule, 3–5 Custom 1–3, 6 Off on a station the app offers it on, 47
Geofencing, 63 Disarmed); `mode` the mode's display name when saved (`Away`, `Home`,
`Off`, `Disarmed`, `Schedule`, `Geofencing`, or a custom mode's own name), display only.
The library sends those English names and `Custom N` for a custom mode whose name it does
not know, and keeps a stored name for a member whose mode does not change. `user_name` is
the account's nickname, as the app sends it: the login answer's `nick_name`, else the
profile's (`get_profile` above, asked once and cached with the session), else the e-mail's
local part.

A group (`data.groups[]`): `group_id` (string), `group_name`, `status` (`"1"` on the group
the app shows highlighted, `"0"` otherwise; read as the last activated group, inferred),
`default` (0 a user group, 1 the app's "I'm Leaving" preset, 2 "I'm Staying"; an icon
only) and `devices[]` (members, each with `isBypass`, which the app only dims). `guided`
2 means the app's introduction was completed. A log (`data.logs[]`): `group_id`,
`group_name`, `user_id`, `user_name`, `create_time` (epoch seconds **[verified]**), the
first entry taken as the latest. `group_id` is a 32-digit hex string on the account seen. The parser ignores unknown keys and
raises `ProtocolError` for a missing `groups`, `group_id`, `group_name`, member
`device_sn` or `mode_id`, or log `group_id` or `create_time`.

The app's rules, which `EufySecurity` checks before any write: a name of at most 31
characters (one above U+00FF counts two), trimmed, not blank, without
`` ` ~ ! $ % = | { } : ; [ ] < > / ? \ ' " ``, some full-width punctuation or emoji, unique in
the house; at most 20 groups per house; real houses only (not the app's `shared.devices`
view); and no groups in a house holding a T9000, which the app arms with its separate
professional-arming flow.

**Activation is two steps, both the client's:** `setup_guard` records it (inferred: the cloud
changes no station, since the app sends the guard-mode writes itself), and only after it succeeds the client sends the guard-mode
command (1224, [commands.md](commands.md)) to each member that is online and not already
in its mode, in parallel; offline or failing members are skipped, without retry, and the
group's status is the comparison of each member's mode with its target. Rejection codes
other than `update_guard`'s 10000 are **[open]**.

## Owner account_id

The station accepts commands only from the id it is bound to: the **owner's** cloud
user id, never the session's. The eufy app picks the id from the device's
`devices[].member` record with one rule **[app]**, which the library applies to P2P
commands, the cipher fetch ([Station ciphers](#station-ciphers-security-realm)), the
account report's cipher sweep and lock commands ([locks.md](locks.md)):

- `member.admin_user_id` (the owner's id) when the record names this account
  (`member_user_id` equals the logged-in account's `user_id`), holds an
  `admin_user_id` and its `member_type` is not 2;
- the logged-in account's own `user_id` otherwise: no `member` record (the literal
  owner), an `admin_user_id` that is missing or `""`, `member_type` 2, or a
  `member_user_id` that is missing or names another account.

The record's values are compared as the cloud sends them: an `admin_user_id` of
whitespace only counts as one. A shared member arms, writes settings and streams
with the owner's id **[verified]**. A wrong id is acknowledged at the transport
level and silently ignored, with no error ([commands.md](commands.md)). The id only
changes when the sharing changes, so cache it per station. A station event push also
carries the id (`rec_content[].account`, [events.md](events.md)).

## Station ciphers (security realm)

1. Run the eufy_security key exchange on the logged-in session (token + gtoken, no `category`).
2. `POST <security host>/v3/app/cipher/get_ciphers` (the region's host from [Hosts](#hosts)) with that identity and `category: eufy_security`:

```json
{"cipher_ids": [40], "user_id": "<owner user id>", "station_sn": "T8030XXXXXXXXXXX"}
```

`data` decrypts to a list of
`{cipher_id, ecc_private_key (P-256, 64 hex), private_key (RSA PEM), user_id}`.
`ecc_private_key` unwraps the ECIES CONN_INIT (version 8) and is the root of the P2P
session key for every station the current app supports **[declared: app]**
([session-crypto.md](session-crypto.md)). The RSA `private_key` serves a station whose
CONN_INIT is not version 8 (the legacy RSA handshake), and unwraps the key of a recording
end-to-end encrypted under that cipher
([media.md](media.md#end-to-end-encrypted-recordings-app); there a lowercased key ends
the recording with `EndToEndEncryptedError`). Whether it is usable depends on the
record **[verified, one account]**: in one response to a shared member, ciphers 98 and 155
came back intact (a mixed-case PEM that parses as RSA-1024) and 13, 40 and 212 came back
**lowercased by the server**, armour included. A lowercased body is irreversible, so
`load_rsa_private_key` fails; like the app, the library then sets no session key and runs
the session under the static key ([session-crypto.md](session-crypto.md)). Lowercased on
cipher 40 (a HomeBase 3's) on two accounts, and on cipher 202 of a standalone T8410
(one sample). The request body field name makes no difference (`station_sn` and `sn`
return the same key), and the unversioned endpoint 404s. The MegaCrypto decrypt is not
the cause: mixed-case fields (device names) and `ecc_private_key` survive intact in the
same response. Which records eufy lowercases, and whether the station owner is served
another copy, is **[open]**.

| request | answer **[verified]** |
|---|---|
| the owner's user id, an id the owner holds | the cipher object |
| the owner's user id, an id the owner does not hold (41) | `HTTP 200`, `code 0 "Succeed."`, **no `data`** |
| a shared member's own user id | `HTTP 200`, `code 0 "Succeed."`, **no `data`** |
| any, on a eufy.com-realm identity | `HTTP 200`, `code 463` |

The empty answer does not tell "wrong user id" from "no such cipher under this owner".
The library raises `CipherUnavailableError` for it (with the cipher id and whether the
user id asked was the account's own or `member.admin_user_id`) and does not ask the
same station and cipher again for an hour (`CIPHER_UNAVAILABLE_BACKOFF`), unless a
refreshed device list names another owner id for the station. An answer with data in
which no record of the cipher carries a key (neither `ecc_private_key` nor
`private_key`) raises `CipherKeyMissingError` (an `EmptyResponseError`) under the same
back-off. For a station on the RSA handshake the session runs under the static key
instead in both cases
([session-crypto.md](session-crypto.md#static-key-rsa-sessions-declared-app)).

`EufyCloudApi.async_list_ciphers` reads an owner's whole table this way (default ids
0–400 in one request, `CIPHER_ID_SWEEP`; it answered the five held records
**[verified]**) as `CipherRecord`s, uncached; `CipherRecord.check_rsa()` and
`ecc_state` report whether each key is usable without exposing it. The account report
(`async_account_report`) also checks each swept ECC key against the CONN_INIT reply a
station's named key failed, by cipher id only
([session-crypto.md](session-crypto.md#conn_init-establishing-the-session-key-verified)).
Enabling a [key override](session-crypto.md#key-override-the-librarys-own-opt-in) sends the
same request once.

The key belongs to the **cipher id under the owner**, not to the serial **[verified]**:
asked for ids 0–400 with each serial on one account (a HomeBase 3, a T8170, two T8160
and a T8910), the cloud served the same ids (13, 40, 98, 155, 212) with the same
`ecc_private_key` per id every time; 13 and 212 carry an empty one. Which id a station
uses is named in its CONN_INIT: 40 on the HomeBase 3, 98 on the T8170. Fetch only that
id, after the CONN_INIT reply: the eufy app does the same **[declared: app]**
([session-crypto.md](session-crypto.md)). Whether other owners hold the same ids is
**[open]** (one owner's table is known). Owner and members get the same key
**[verified]**. Whether a key changes when a station is re-bound is
**[open]**. The station gives no
signal for a stale key except that CONN_INIT fails to unwrap
([session-crypto.md](session-crypto.md)). On that failure, re-fetch once, then stop.
Whether a guest (`member_type` 0) is served is untested **[open]**.

## Response and error conventions

- **Failures arrive as HTTP 200 with a non-zero body `code`.** Check `code` before
  reading `data`, on every call.
- **Success can carry no data.** `code 0` without `data` is a real answer (for
  example, `get_ciphers` under the wrong user id). Treat it as "nothing", not as a
  parse error.
- A refusal's message can quote the request's token **[reported]**. The library masks
  token-like text in it, in errors, in the debug log and in the wire dump.
- An answer that is no JSON object is a `CommunicationError`; a non-numeric `code`, or `data`
  that does not decrypt to JSON of the expected shape, is a `ProtocolError`. A device-list
  success without a `devices` field is one too, and it leaves the cached list untouched.
  The library reads every body as strict JSON (no NaN or Infinity) nested at most 64
  levels deep; a deeper one counts as not JSON.
- A WAF sits in front of `security-app-*`. Under pressure it answers 403 or stalls
  instead of refusing, so bound every request with a timeout (the library uses 30 s).

| group | codes (`cloud/const.py: CloudCode`) | client action |
|---|---|---|
| success | 0 | read `data` if present |
| session expired | 401, or HTTP 401 with any body code but 26084 | one re-login. On a session that is not accepted yet: `SessionRejectedError`, no login (see [Caching and rate limits](#caching-and-rate-limits)). As the answer to a login: `LoginRefusedError`, the password kept |
| session replaced | 26084 `SESSION_REPLACED`, as body code or with HTTP 401 **[verified: HTTP 401 + 26084 after another client logged in]** | stop: never log in again automatically, or two clients on one account kick each other out into the login lock. The app logs out on it too. |
| re-key | HTTP status 463, or body 463 `NEED_EXCHANGED_KEY` / 4404 `NEED_NEGOTIATE_KEY` under any status. Live: `HTTP 463 {"code":4404,"msg":"get identity error"}` on `get_devs_list`, starting 72 h after the session's key exchange on one account **[verified, one sample]** | a new key exchange on the login realm, then the same request with the **same auth token** under the new `key_ident` / shared key; no login. **[verified]**: this restored the device list on a session refused for 18 h. The app does the same (its HTTP-463 handler re-keys and retries). A second refusal is `KeyExchangeRefusedError`. A login (its account check included) is re-keyed and sent once more the same way, with no token to keep (*Account check*). On `get_ciphers` 463 also means a wrong-realm identity. |
| signature / clock | 4416, 461 `TS_NOT_MATCH` | a client bug or clock skew, so do not retry blindly |
| bad credentials | 22008, 26006, 26015, 26055, 26105, 26108 | stop and ask the user. Never log in again automatically: each failure counts toward the lock. 26006, 26055 and 26108 name the password: the library remembers it (see [Caching and rate limits](#caching-and-rate-limits)); the others are about the account. On a verification-code answer: `LoginVerificationError`, the password kept (see Login challenges). |
| challenge | 26050–26054, 26167, 100032, 100033 | see Login challenges |
| throttled (requests) | 26145 `API_REQUEST_LIMIT`, 250999 `REQUEST_TOO_FAST` **[reported]**, HTTP 429 | hold off every call (1 h, or a longer `Retry-After`) |
| throttled / locked (logins) | **100028 `MAX_LOGIN_LIMIT`** (hold off logins 2 h); 10019, 100056, 26053 (24 h) | hold off logins; a valid session keeps working |
| login crypto | 100029, 100030 | the password wrap was wrong |
| domain mismatch | 26502 on the account check | look the login's `ab` up again (`estimate_domain`) and check once more on that domain if it is the scope's cluster; otherwise stop (see Login) |

## Device session key (DSK)

`POST app-devicerelation-{region}-pr.eufy.com/app/devicerelation/get_dsk_keys` with the
`Category: eufy_security` header and body
`{"device_dsks": [{"invalid_dsk": "", "device_sn": "<sn>", "category": "eufy_security"}],
"invalid_dsks": {}, "station_sns": ["<sn>"]}`.

`data.device_dsks[0]` = `{device_sn, dsk_key (20 chars), expiration (epoch s, ~1 h),
enabled, about_to_be_replaced, category}`. The DSK wakes a battery station over its
rendezvous servers and connects a station LAN discovery does not reach
([p2p-transport.md](p2p-transport.md#waking-a-battery-station-verified)).
Each client gets its own key; pass a stale one as `invalid_dsk` to force a rotation. The
library caches it per station until ~5 min before it expires **[verified]**, then fetches
a new one with an empty `invalid_dsk`; it names a key invalid only when a caller rejects
it (`refresh=True`). One fetch per station runs at a time, and concurrent callers share
its key or its error.

## Firmware (OTA)

`POST app-ota-{region}-pr.eufy.com/app/ota/get_rom_version` (a normal MegaCrypto call)
asks whether a newer firmware exists for a device. Body:

```json
{"transaction": "<32-hex>", "current_version_name": "3.8.7.4",
 "device_sn": "<sn>", "device_type": "T8030_Kit", "rom_version": 0, "sn": "<sn>"}
```

- **`device_type` is the station's firmware *kit*, not the cloud model code.** A HomeBase
  updates itself and its paired cameras as one bundle, so every device behind a hub — the
  hub and each camera, each by its own `device_sn` — is queried under the hub's kit type:
  `T8030_Kit` for a HomeBase 3 **[verified]**, `<model>_Kit` for the others (`T9000`,
  `T7000`, `T8025`) **[app]**. The app derives it from the station, not the device.
- **A device already on the newest published firmware is "up to date", reported oddly:**
  the envelope is `code 0 "success!"` and its `data` decrypts to the error object
  `{"reason": "error: code = 20004 reason =  message = "}`. So body `code` 20004 lives
  *inside* a success, and means no update — not a transport failure **[verified]**.
  The server keys the answer on the device's registered version, so sending an older
  `current_version_name` does not produce a package.
- **When an update exists**, `data` is the offered version:
  `{device_type, rom_version, rom_version_name, force_upgrade, up_forced, introduction,
  full_package: {file_md5, file_name, file_path, file_size}, …}`. **`full_package.file_path`
  is the image URL** on eufy's CDN, with `file_md5` and `file_size` **[app]**. No update
  has been seen for these devices (they are current), so the populated shape is app-only.

The library exposes this as `EufyCloudApi.async_check_firmware(...)` → a `FirmwareUpdate`
(or None when up to date: 20004, or a version without a `full_package`; an error object with
another code raises `CloudApiError` with that code, an answer that is neither
`EmptyResponseError`) and `EufySecurity.async_firmware_updates()`, which checks the hub
and each camera and returns what has one. It is an ordinary authenticated call on the
account's shared throttle, meant for a slow poll, never per start (see below).

## Caching and rate limits

Logins are expensive. `/passport/login` returns `100028 Hit max login limit` after a
handful of logins in a short window **[verified]**, and repeated **failed** logins
lock the account for 24 h. A session lasts weeks, so there is no reason to log in
per start.

| item | lifetime | why cache it |
|---|---|---|
| `openudid` | forever | a new value looks like a new device to the backend and orphans push registrations |
| account password | until the cloud rejects it | a lost session (expiry, cache layout change) logs in again unattended |
| each password the cloud named wrong, as a slow salted hash with the login countries and the `region` option asked for | until a login succeeds | a client given it again with the same ones, after a restart too, does not send it by itself; a login a person asks for does |
| `key_ident`, `shared_key`, `auth_token`, the login answer's `user_id` | until expiry, a session-expired answer, or a kick-out (26084, which also blocks automatic logins until a forced one) | a login per start hits 100028 |
| per-station owner `admin_user_id` | until the sharing changes | every command needs it |
| per-station `ecc_private_key` of the cipher the station names (`ciphers.<id>`), its RSA `private_key` when served (`rsa_ciphers.<id>`), that id (`cipher_id`), and a key override's key (`key_override`) | until the station is re-bound | several round trips behind a WAF, and may cost a login |
| FCM credentials and token | install-scoped | Google identity of the install ([events.md](events.md)) |

Rules the library follows: at most one automatic re-login per call, and only on a
session-expired code (a login-free call raises `NoCachedSessionError` instead) — never
on a re-key answer (a key exchange instead) and never after a kick-out (26084), which
blocks automatic logins until a forced one; growing waits while eufy keeps
refusing (*Refused logins and sessions*, below); concurrent calls share one login; a cooldown (15
min) on forced cipher re-fetches and, separately, on the forced device-list re-read
behind an owner-id refresh (inside it the cached owner id is used); no retries on
throttle or credential codes; no cloud call on a timer except the device-list refresh
(`cloud_state_refresh`, 1 h) while the client runs a station or keeps the state of a
lock no station serves, and, for a lock without a held session that the list has
offline, one confirming fetch after 60 s and one every 15 min for at most 6 h per
outage (none while no usable session is held or a hold-off runs). The cipher fetch
(security-realm key exchange plus `get_ciphers`) sits inside the same one-re-login
retry as every other authenticated call. Every session change is saved to the store
immediately, but for the call that makes a new session an accepted one: when it saves
nothing itself, a save of its own follows within 5 s, and the call does not wait for it.

**Refused logins and sessions.** The eufy app never logs in by itself: after a refused
session it returns to its login screen. The library's own logins, and these limits on
them, are its own rule.

- A session is **accepted** by the first call the cloud serves on it. One whose login
  needed an e-mailed code is accepted only by a whole device list: the account-wide list,
  the house list and each house's own list, all served on that session. Any other call
  (the house list alone, invitations, the profile, the push token, the MQTT certificate,
  thing descriptions) does not show that the cloud serves the device list on it, and
  renewing a session it refuses has another code e-mailed each time. This is the library's
  own caution: whether eufy ever serves one and refuses the other is not known.
- A session refused before it is accepted is kept and tried by every later call, which
  raises `SessionRejectedError`: another login would get the same answer.
- A login that is itself answered as an expired session raises `LoginRefusedError`; there
  is no session.
- After either, the library's next own login in that login scope comes no sooner than 6 h
  after the last (`UNTRIED_SESSION_SECONDS`), and each one refused in turn doubles the
  wait: 12 h, then 24 h (`UNTRIED_SESSION_MAX_SECONDS`) for as long as it lasts, across
  restarts. `next_login_in` on both errors is what is left. An accepted session and
  every login the caller asks for with `async_login(force=True)`, a challenge answer or
  `async_reauthenticate` start it over. Those and a plain `async_login()` without a cached
  session are sent whatever the wait; a plain one that is refused doubles the wait too.
- A session not accepted yet whose login needed an e-mailed code is not replaced by a
  login of the library's own, however long ago that login was: `next_login_in` is None.
  Once a device list was served on it, or the token has run out, the ordinary renewal
  applies. A client that lives on its cached list and never fetches one therefore gets
  `SessionRejectedError` when such a session ends early, not a new login; the hourly
  refresh of a client that runs a station and `async_probe_cloud_session` fetch one.
- Both errors name the login scope as `scope`. `async_login(force=True, scope=…)` and
  `async_reauthenticate(…, scope=…)` log in to that scope alone and leave the sessions of
  the others as they are; the login counts in its cluster's budget, and its challenge is
  answered with the same `scope`. Without `force` or an answer, `async_login(scope=…)`
  logs in only when that scope has no usable session. A name that is no login scope of the
  account (a removed extra country) raises `NoCachedSessionError` with no login sent, and
  a scope in `cloud.refused` its recorded `CloudApiError`. A forced login after a kick-out
  takes the account back for every scope.
- `async_refused_sessions()` asks the device list on the sessions in use that are not
  accepted yet and returns a `SessionRejectedError` for each the cloud refuses, without a
  login and without storing the lists. It leaves out suspended extra scopes and sessions
  whose token has run out; an unreachable cloud, a throttle and a takeover raise.

**Stale cipher keys.** A P2P handshake whose session key does not unwrap asks for the
station's cipher again. The cipher cooldown is per station, so one base's refresh
never blocks another's; the device-list re-read behind the owner id stays
account-wide. A locally refused refresh is a `RefreshCooldownError` (`code` 0), which
is not a cloud throttle. Only a fetch that returned a key sets that station's
**key-refresh latch** (persisted with its keys); a failed fetch (throttle, rejected
credentials, network) sets nothing, so it cannot wedge the station. While the latch is
set, a rejected key raises `KeyRejectedError` without contacting the cloud. One more
automatic fetch is allowed once `KEY_REFRESH_SLOW_RETRY` (24 h) has passed, and that
fetch re-stamps the latch. The latch clears when a handshake succeeds, on
`async_reset_key_refresh(serial)` (the release), on `async_enable_key_override(serial)`
([session-crypto.md](session-crypto.md#key-override-the-librarys-own-opt-in)), and on
`async_reauthenticate`. Each
fetch that returned the key the handshake uses (the RSA key for the RSA handshake, else
the ECC key) emits `CredentialsRefreshed`; one that leaves an RSA station on its static
key emits none.

The limits themselves are not published. Reports put a "too fast" block (`250999`, "The
request is too fast. Please stop and have a rest", or HTTP 429) at 30–60 min per IP or
session, restarted by requests sent during it, and a `100028` login block at 1–2 h. So a
throttling answer starts a **hold-off**, set at the long end of those reports, that is
persisted with the session: until it ends the library refuses locally and sends nothing
— every call for a request throttle, logins only for a login throttle. Independently, at
most 3 login attempts (of any outcome; the account check and the login it precedes are
one attempt) are sent in a rolling 6 h. A refusal is a `RateLimitedError`
(`LoginLimitedError` for logins) carrying `retry_after`, its `origin` (`cloud`: the
answer was a throttle; `hold_off`: refused locally after one; `budget`: the library's
login budget; `cooldown`: a key-refresh cooldown) and, for a refused login, its login
`scope`.
