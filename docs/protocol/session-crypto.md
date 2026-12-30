# Session crypto

Three schemes, verified against a live HomeBase 3, and a fourth, the RSA session of
a station whose CONN_INIT is not version 8 (a T8410), declared from the eufy app:

| scheme | key | protects |
|---|---|---|
| AES-128-ECB | **static key** (serial + DID) | CONN_INIT, legacy scalar commands and results, ECB-tagged station frames |
| ECIES (P-256 + HMAC-SHA256 KDF) | the `ecc_private_key` of the cipher CONN_INIT names (40 on a HomeBase 3, 98 on a T8170) | the session key inside CONN_INIT |
| AES-256-GCM | **session key** (32 bytes) | JSON commands and GCM-tagged station frames, in both directions |
| RSA-1024 PKCS#1 v1.5, then AES-128-ECB | the cipher's RSA `private_key`; then the 16-character key it carries | the RSA CONN_INIT; then every frame of that session |

Media keyframes use a separate RSA/AES-128 scheme ([media.md](media.md)).

Code: `src/eufy_home_security/p2p/did.py` (static key), `p2p/crypto.py` (ECB, GCM,
ECIES, CONN_INIT), `p2p/messages.py` (ECB scalar frames).

## Static key **[verified]**

```
key = serial[-7:] + did_text[7:16]        # exactly 16 ASCII bytes
```

| input | value | part |
|---|---|---|
| serial | `T8030XXXXXXXXXXX` | `XXXXXXX` |
| DID | `EUPRAMA-123456-ABCDE` | `123456`, `A` |
| key | `XXXXXXX-123456-A` | hex `585858585858582d3132333435362d41` |

`did_text` is the DID as the cloud's device list gives it (`p2p_did`): the key is a
slice of that text, not a reformatted number. For the usual 7-letter prefix and 6-digit
number this is `"-" + number + "-" + suffix[0]` **[verified]**; for other shapes the
slice follows the eufy app **[declared]**. The key is derivable offline, with no cloud
call.

**ECB details.** AES-128-ECB, no IV. The client zero-pads to a 16-byte boundary.
Station JSON payloads carry trailing NUL padding, so decode the leading JSON object
and ignore the rest. Identical plaintext encrypts identically: a given guard-mode
notify is always the same 16 bytes.

## CONN_INIT: establishing the session key **[verified]**

```
client → station  ch0 idx0   XZYH 0x044C  subheader 01 00 FF 00 00 00   payload: none
station → client             XZYH 0x044C  payload: 144 bytes
```

```
ECB-decrypt(static_key, payload[144]) =
  cipher_id u32le ‖ ECIES blob (129 bytes) ‖ padding tail

ECIES blob =
  eph_pub    33   compressed P-256 point
  iv         16
  ct         48   AES-128-CBC, PKCS7 (a 32-byte key padded to 48)
  tag        32   HMAC-SHA256
```

Unwrap:

```
S          = ECDH(ecc_private_key, eph_pub).x                     # 32 bytes
fb         = HMAC-SHA256(S, "ECIES")
km         = HMAC-SHA256(S, fb ‖ "ECIES")                         # block 1
while len(km) < 48:
    fb     = HMAC-SHA256(S, fb)
    km    += HMAC-SHA256(S, fb ‖ "ECIES")
aes_key    = km[0:16]
hmac_key   = km[16:48]
check        HMAC-SHA256(hmac_key, iv ‖ ct) == tag
session    = PKCS7-unpad(AES-128-CBC-decrypt(aes_key, iv, ct))   # exactly 32 bytes
```

- The blob is the first 129 bytes after the cipher id; the ECB layer adds a padding
  tail after it, which the tag does not cover.
- The session key is used as-is: any 32 bytes. A HomeBase 3 sends 32 printable ASCII
  bytes [verified]; nothing requires it [declared], and a key of another length fails
  the handshake.
- **The station chooses the cipher [verified].** `cipher_id` is 40 on a HomeBase 3
  (fw 3.8.7.4) and 98 on a T8170 standalone camera (fw 3.3.5.4), on the same account.
  The id is readable before any cloud key is needed (only the static key), so it tells
  which cipher to fetch ([cloud.md](cloud.md)). The library loads no credentials before
  the reply: it reads the id (`crypto.parse_conn_init`), stores it per station
  (`stations.<serial>.cipher_id`), then loads that cipher's key from the cache, else the
  cloud. A cipher other than the one of the credentials held is not a stale key (no
  re-fetch latch): credentials still for another cipher after one re-fetch raise
  `HandshakeError`. The station's `APP_CMD_GATEWAYINFO` (1100) message names the same id,
  and a key is needed per owner id and cipher id, never before the station names it
  **[declared: app]**.
- An HMAC mismatch, or a key that is not 32 bytes, means the cached key of
  that cipher no longer matches the station. Re-fetch it **once**. No other signal
  tells a stale key apart from a dead link.
- When the re-fetched key fails the tag check too, the library tries the other ECC keys
  it already holds for the account (the cached keys of every station, at most
  `KEY_PROBE_LIMIT` = 32, one ECDH each, no cloud call) against the same reply's key
  blob and reports the cipher id whose key passes the tag check, or none: at DEBUG, in
  `SessionStats.key_probe` (`KeyProbe`: `cipher_id`, `other_keys_tried`,
  `matching_cipher_id`, `cause`) and on the `KeyRejectedError` (`cause`
  `key_under_other_id`; `earlier_key_copy` when another station's earlier copy of the
  named cipher's key opens it; `key_mismatch` when none does). Cipher ids only, never
  key bytes. The session does not switch to the matching key by itself: the eufy app
  looks the key up only under the id the station names and tries no other on a failure
  **[declared: app]**; only a [key override](#key-override-the-librarys-own-opt-in)
  does. A reply that fails for another reason (no curve point, a session key that is not
  32 bytes, an RSA reply) is not probed and gives `cause` `unwrap_failed`.
- The session keeps that rejected reply, or the one a key override opened in the named
  key's place (public bytes, not in the stats; kept after a later successful handshake,
  until the session is rebuilt). The account report
  (`async_account_report`, with its cipher sweep of ids 0–400 per owner) checks every
  swept ECC key of the station's owner against it and names the matching records
  (`CipherReport.opens_rejected_reply_of`), with no request beyond the sweep. The sweep
  is the library's own diagnostic, not a path of the eufy app, which asks only the id
  the station names on connect.

### Key override (the library's own, opt-in)

A station can name cipher X while its reply opens only under the key eufy files under
another id Y of the same owner. The eufy app has no step for this: it knows only the key of
X. `EufySecurity.async_enable_key_override(serial)` stores an override for such a station,
after its user agreed. Not verified on hardware.

- **Finding the key.** The kept rejected reply is checked against the ECC keys cached for
  stations of the same owner, then against the owner's cipher table (one `get_ciphers` for
  ids 0–400, without a login). Only a key that passes the reply's HMAC tag check is taken; a
  caller cannot name an id. When the key of X opens the reply, there is nothing to override
  (`KeyOverrideError`, `named_key_works`): the held copy is checked first, the key eufy serves
  for X only when no held key fits and the request is sent. "Same owner" goes by the owner id
  cached for each station, so a key cached before its station changed owner counts as the new
  owner's; like every key it is taken only if it opens this station's reply.
- **What is stored.** `stations.<serial>.key_override`: X (`named`), Y (`used`), the key and
  the owner's account id, apart from the station's `ciphers`. An end-to-end encrypted
  recording keeps using the key of the cipher its own record names. Y equals X when the key
  is an earlier copy of X's.
- **At a handshake** the key of X is always tried first:

| the reply | the session | the override |
|---|---|---|
| names another cipher than X | goes on without the override | dropped |
| opens under X's key | runs on it | dropped |
| fails the tag check under X's key, opens under the override's | runs on the override's key, before any re-fetch | kept |
| fails the tag check under both | goes on without the override: one re-fetch of X's key, else `KeyRejectedError` | dropped |
| fails the tag check under X's key, and the station's owner is not the override's | the same | dropped |
| is an RSA reply naming X | the RSA handshake (no tag to check a key against) | kept, not used |

- **Back to the key of X.** X's key is not fetched again while the override's key works. When
  eufy corrects it, the station stays on the override until `async_remove_key_override`: the
  next connect then fetches X's key (at most every 15 min, as every re-fetch). It returns by
  itself only once the held copy of X's key opens the reply.
- **A forged reply can end an override, never store one.** The reply is encrypted under the
  static key alone, so a host on the LAN that answers in the station's place can name another
  cipher, or send a reply neither key opens. The override is dropped and has to be enabled
  again.
- The connect asks the cloud for nothing the station without an override would not ask for.
  A HomeBase 2 recording file read in its native form, whose keyframes are wrapped to the
  key of the handshake, is decoded with the override's key while the session runs on it
  **[inferred]**.

### Reply version and encryption type **[declared: app]**

Two subheader bytes of the CONN_INIT reply select its handshake and its encryption:

| byte | meaning | values |
|---|---|---|
| 0 | version | `08`: the ECIES handshake above and a GCM session; any other: the RSA handshake |
| 3 | encryption type | `00`: clear; otherwise AES-128-ECB under the static key over whole blocks |

A HomeBase 3 and a T8170 answer `08 xx FF 01` (144 bytes) **[verified]**. A T8410
(fw 2.3.2.6) answers version `01` with 133 bytes (one sample; byte 3 not recorded). A
T8506 (fw 1.2.3.1) answers version `01`, encryption `00`, 36 bytes (reporter logs).

### Reply length **[declared: app]**

The eufy app reads the cipher id from the first 4 bytes at any reply length and bounds
nothing; what follows decides whether a session key comes out. The library reads it the
same way:

| reply | app | library |
|---|---|---|
| longer than `CONN_INIT_MAX_LEN` (4096 bytes) | read | not taken: its shape is logged at DEBUG (length, version, encryption, the cipher id of a clear reply; no payload bytes) and the handshake waits on until `HANDSHAKE_TIMEOUT` |
| fewer than 4 bytes | no cipher id | `UnsupportedConnInitError` at once |
| version 8, fewer than 129 bytes after the cipher id | the ECIES unwrap over a fixed 129 bytes fails: no key | `UnsupportedConnInitError` at once, no credentials loaded, no re-fetch |
| any other version, fewer than 128 bytes received after the cipher id | the RSA decrypt fails: no key, the static key stays | a [static-key RSA session](#static-key-rsa-sessions-declared-app) |

`UnsupportedConnInitError` is a `HandshakeError` and an `UnsupportedError` carrying the
reply's `length`, `version` and `encryption`; it is raised without a cipher re-fetch or
the stale-key latch, since no key makes such a reply unwrap, and a session reports it as
`DisconnectCause.UNSUPPORTED` (`unsupported`), not as a rejected key. The RSA row counts
the bytes received (an ECB reply of 130 bytes holds no RSA block, as in the app); the
version-8 row counts an ECB reply's zero-filled tail as body bytes. Each station's
`SessionStats.conn_init_reply` (`ConnInitShape`) keeps the shape of the last reply, a
refused one included.

### RSA CONN_INIT **[declared: app, legacy]**

This is a **legacy** path: a station on current firmware answers version 8 and takes the
ECIES handshake (above). Only an older-firmware station whose CONN_INIT reply is not
version 8 (e.g. a T8410 on fw 2.3.2.6) uses it, decrypted with the cipher's cloud RSA
`private_key`. Not verified on hardware.

```
payload (after the encryption type is undone) =
  cipher_id u32le ‖ RSA-1024 ciphertext (128 bytes) ‖ tail (a T8410: 1 byte)
key = RSA-PKCS#1-v1.5-decrypt(private_key, ciphertext) up to its first NUL, first 16 bytes
```

- `private_key` is the same cipher's RSA key from `get_ciphers` (base64 PKCS#8, PEM armour
  optional; [cloud.md](cloud.md)). The library keeps it beside `ecc_private_key`
  (`stations.<serial>.rsa_ciphers`).
- The 16 bytes are an AES-128 key. From then on **every** frame in both directions is
  AES-128-ECB under it, zero-padded, subheader byte 3 = `02`; there is no GCM. A
  client frame is `01 <seq> <dev_type> 02 <flag> 00`. Byte 3 = `01` is still the static
  key, `00` a clear frame. A command's result carries its code in clear whatever
  byte 3 says ([below](#command-results-on-an-rsa-session-declared-app)).
- A wrong RSA key decrypts to noise rather than failing (PKCS#1 implicit rejection);
  the library takes a key that is not 16 printable bytes as a handshake failure.
- A `private_key` whose bytes do not parse as a key at all is distinct from a wrong
  key: the cloud serves the same bytes on every fetch, so re-fetching cannot help. On
  some accounts the cloud lowercases the base64 of `private_key` ([cloud.md](cloud.md)),
  which lands here. The app's key callback catches the parse failure and sets no session
  key; the library does the same, without re-fetching or the stale-key latch, and runs
  a [static-key RSA session](#static-key-rsa-sessions-declared-app).
- Credentials without the key the station's handshake needs (no `private_key` for an
  RSA CONN_INIT, no `ecc_private_key` for version 8; a cache written before the RSA key
  was kept holds none) are re-fetched once; a re-fetch refused by the cooldown counts as
  one. An RSA CONN_INIT re-fetches on the same link, as the app asks twice without a new
  handshake, and the stale-key latch does not hold that re-fetch back (a missing key is
  no rejected one). Still without it, an RSA CONN_INIT runs a
  [static-key RSA session](#static-key-rsa-sessions-declared-app), and its later
  connects skip the forced re-fetch of that cipher for `FORCED_REFRESH_COOLDOWN`
  (15 minutes); version 8 raises `CipherUnusableError` (reason `no_ecc_key`). Neither
  sets the stale-key latch.
- After an RSA CONN_INIT the session asks its credential provider with
  `keys_optional=True` (never with `False`: a provider without the keyword serves ECIES
  stations unchanged). When `get_ciphers` serves no key for the cipher, either no record
  (success with no data, `CipherUnavailableError`) or records of the cipher none of which
  carries a key (`CipherKeyMissingError`), the provider returns the owner's credentials
  without keys: the owner id is still required, the answer is not reported as a
  `CloudProblem`, and the one-hour back-off on that cipher still holds, so the cloud is
  asked again at most hourly and a key served later is used on the next connect. A
  failed `get_ciphers` request (network, rate limit, an error code) still ends the
  attempt. On version 8 both answers still raise (`CipherUnavailableError`,
  `CipherKeyMissingError`, an `EmptyResponseError`).
- Library code: `crypto.parse_conn_init`, `crypto.aes_key_from_conn_init`,
  `crypto.load_rsa_private_key`, `StationSession.rsa_session`. Not observed on hardware:
  whether the T8410's reply is clear (the 133 bytes only fit as clear: ECB needs whole
  blocks), the shape of its receipts, and whether any account serves its `private_key`
  with the case intact.

### Static-key RSA sessions **[declared: app]**

These RSA handshakes leave the session with nothing beyond the static key:

| reply | station (reporter logs) | app | library |
|---|---|---|---|
| cipher id ≥ 1, the RSA blob unwraps to the static key | T84A1 (cipher 42) | key = the unwrapped string, sends type 2 | same; `static_key_session` |
| cipher id 0 (`CONN_INIT_NO_CIPHER`), no key in the blob | T8200 (132 bytes, encryption 0) | fetches no cipher key and sets none | fetches no cipher key; `static_key_session` |
| cipher id ≥ 1, the cipher's RSA `private_key` does not parse | T84A1 (cipher 199, a lowercased key) | the key callback catches the parse error and sets no key | sets no key; `static_key_session` |
| cipher id ≥ 1, the cloud serves no record for the cipher | T8423 (cipher 1, encryption 0) | the key lookup returns nothing and sets no key | sets no key; `static_key_session` |
| cipher id ≥ 1, the cipher's record has no `private_key` | none reported | the key lookup returns nothing and sets no key | after one re-fetch, sets no key; `static_key_session` |
| any cipher id, fewer than 128 bytes after it | T8506 (36 bytes, encryption 0) | the RSA decrypt of the short block fails and sets no key | loads the cipher's credentials (keys optional), no RSA unwrap, no re-fetch; `static_key_session` |

- With no key set the app's sender falls back per model: a serial starting with one of
  `STATIC_KEY_FALLBACK_MODELS` (`T8001`, `T8002`, `T8010`, `T8030`, `T8021`, `T8025`)
  gets its commands AES-128-ECB under the static key (type 1), any other model in clear
  (type 0, the body unpadded). The library sends the same. Station frames of type 2
  decrypt under the static key while no key is set.
- The app decrypts every station frame by its own encryption type (0 clear, 1 static
  key, 2 the session key) and applies no trust rule. On these sessions the library takes
  the station's state under any of the three, since the session key authenticates no
  more than the static key does. `SecurityEvent.authenticated` stays False for their
  pushes, and `session_ecb` is never set.
- **A station that had a key of its own before** (GCM, or an RSA key other than the static key):
  `EufySecurity` remembers that per station (`stations.<serial>.had_own_key`, never the key) and
  logs one WARNING when its session later runs under the static key. The session itself is the
  same: nothing is refused, delayed or sent differently. It is logged once per client until a
  session has its own key again, and once more after a restart; `SessionStats.own_key_lost` says
  the same. When the cloud could not be asked for the key (a failed fetch, then its cooldown),
  `StationSession.own_key` is None and nothing is logged until a later connect gets the cloud's
  answer. An RSA station that names a new cipher right after a change of owner can be warned
  about once by mistake, while the owner list may not be fetched again yet: the cloud is then
  asked under the old owner. A change from GCM to an RSA key of its own is no loss. Judged on
  the station's main session, once it answered a parameter read.
- Whether the T84A1 wraps exactly its static key is inferred from the logged key tails
  (2 bytes, two sessions); the comparison runs on the full key. None of these cases is
  verified on hardware.

### One session per connection **[verified]**

- Send **exactly one** CONN_INIT per PPPP connection, and derive the key from its reply.
- **A second CONN_INIT on the same connection is not honoured.** Two operations on
  one client need a close, re-discovery (expect the ignored first LAN_SEARCH) and a
  new CONN_INIT. A repeated CONN_INIT makes the station mint a fresh challenge,
  invalidating the key already derived: never resend it.
- Every reconnect starts fresh: DRW indices at 0, the GCM seq at `0x01020304`, the
  message counter at 0, the ECB seq at 0, and new per-channel reassembly buffers.
- **Two readers cannot share one UDP socket**, and the station mints one session per
  connection. Concurrent work (a long-lived monitor plus a media fetch) needs
  separate connections, which count against the session budget
  ([p2p-transport.md](p2p-transport.md)).

## AES-256-GCM frames **[verified]**

| | client → station | station → client |
|---|---|---|
| key | session key (32 bytes, used as-is) | same key. **There is no separate receive key.** |
| AAD | `"eufy security"` (13 bytes, a constant in the app) | same |
| nonce | 12 random bytes per frame | chosen by the station |
| layout | `tag(16) ‖ nonce(12) ‖ seq u32le(4) ‖ ciphertext` | `tag(16) ‖ nonce(12) ‖ ciphertext` |
| plaintext | command object JSON, or the 8-byte parameter query | JSON (NUL-padded) |

- The **tag comes first**, and the ciphertext has no trailing tag. To use a standard
  AEAD API: `decrypt(nonce, ct ‖ tag, aad)`.
- `seq` is a plaintext counter that starts at `0x01020304` and grows by 1 per GCM
  frame the client sends. It is not in the AAD.
- The station → client layout has **no seq**. Reading 4 bytes of seq there
  misaligns the ciphertext and every tag fails; there is no second key.
- The subheader of a client GCM frame is `08 <ctr> <dev_type> 08 <flag> 00`
  ([p2p-transport.md](p2p-transport.md)).

## Per-frame cipher selection **[verified]**

Station frames are **not** all encrypted the same way. Subheader byte 0 names the
cipher of that frame alone:

| byte 0 | cipher | key | payload |
|---|---|---|---|
| `0x08` | AES-256-GCM, no-seq layout | session key | JSON, or an 8-byte u64le guard mode (`0x047F`) |
| `0x01` | AES-128-ECB | static key | JSON, a 16-byte binary block (`0x047F`), or an int32 result |

Observed behaviour:

- Two clients connected at once received **the same camera event**: as `0x08` on
  the client that had sent a GCM frame, and as `0x01` on the client that had sent
  nothing after CONN_INIT.
- Image replies (`0x051C`) come back `0x01` even on a session that has sent GCM commands.
- The parameter dump (`0x044F`) can arrive under either tag.
- The guard-mode notify (`0x047F`) arrives under either tag: GCM carries the mode as
  an 8-byte u64le plaintext, ECB as the first u32le of a 16-byte block.
- Legacy scalar results are ECB.

**Why.** The app's command dispatcher switches on
the command id. Only `0x0546` (1350) takes JSON with GCM, and every other command id
uses the legacy AES-128-ECB path under the static key. The station keeps both
schemes and evidently answers in the one it associates with the client's traffic and
the frame type. A client must therefore keep both keys and pick per frame. Assuming
one cipher per session silently loses part of the traffic.

### Station state under any encryption **[declared, app]**

The library takes station state as the eufy app does: parameter dumps (`0x044F`),
guard-mode reports (`0x047F`) and alarm frames (`0x04B1`, `0x04B2`, `0x0578`, `0x048C`)
count under whatever encryption they arrive, on every session type. Each is decoded with the
key its tag and encryption type name, then used like any other state: parameter reads, change
events, the arm result and read-back, and the siren confirmation.

| session | frame | decoded with |
|---|---|---|
| ECIES (GCM) | GCM tag | the session key |
| ECIES (GCM) | ECB tag | the static key |
| RSA | ECB tag, encryption type 0 | nothing: the body is clear |
| RSA | ECB tag, encryption type 1 | the static key |
| RSA | ECB tag, encryption type 2 | the session key |
| RSA | ECB tag, another type | the static key |

A frame that does not decode (a body that is not whole AES blocks, not a JSON object, a
GCM tag that fails, a tag that names no key the session holds) is dropped and counted in
`SessionStats.dropped_undecodable`. So is a frame whose reading raises, logged as an error
once per 5 minutes and frame type; the frames behind it in the same chunk are still read.

**Security.** The static key is derived from the serial and DID alone (above), both of
which are visible to anyone on the LAN. State in clear or under the static key therefore
proves nothing about its origin: anyone on the LAN who knows the serial and DID can forge
a parameter dump, a guard mode, an arm or disarm confirmation or an alarm. GCM frames,
and an RSA session's frames under its own key, are sealed under a key only the session
holds. They authenticate the origin but not freshness: station → client frames carry no
seq, so a frame can be replayed within the same session.

ECB has no tag. A body nobody sealed still decrypts to some bytes under an RSA session's own
key: as a dump or notify it does not parse as JSON and is dropped, as an alarm frame or a
mode report it reads as some event type or mode. Such a binary frame therefore proves nothing
on an RSA session. Neither does ECB protect the order of blocks: blocks recorded in the
session could be put together anew, in JSON too.

A genuine station uses the static key too. In one session a HomeBase 3 sent the light frame
(`0x0578`) under it until the session's first parameter read and under GCM after that
([hardware-verification.md](../reference/hardware-verification.md)). So a frame under the
static key is unproven, not forged.

- `AlarmChanged`, `AlarmDelayChanged` and `GuardModeChanged` carry `authenticated` for the
  frame or push behind the change: True under GCM, and for a dump or notify under an RSA
  session's own key; False for the binary frames of an RSA session
  ([events.md](events.md#alarm-lifecycle)).
- `SessionStats.state_frames_by_encryption` counts the state frames taken, by encryption:
  on an RSA session `"clear"`, `"type1"`, `"type2"` or `"other"`; on a GCM session
  `"gcm"` or `"ecb"`.
- `SessionStats.state_authenticated` (information only) is True once state of any kind, a
  binary frame included, came under a key only the session holds, False while it came only
  in clear or under the static key (always on a
  [static-key RSA session](#static-key-rsa-sessions-declared-app)), None before any state.
- State in clear, or under the static key on a session that holds a key of its own, is
  logged at INFO once per session, frame type and encryption, naming the station:
  `station state 0x044f arrived under the fixed key (unauthenticated), taken as the eufy
  app does`.
- `SessionStats.ecb_state_refused` is kept for compatibility and is always 0.

### Command results on an RSA session **[declared, app]**

On an RSA session the station answers each request it takes from channel 0 with one
frame **of the request's own type** on channel 0: the request's result. The library
reads it as the eufy app does:

- The first channel-0 frame of a sent request's type, within 35 s of the send
  (`RSA_RESULT_WINDOW`, the app's longest wait), is that request's result; each send
  takes one. A live stop whose receipt the session stopped waiting for
  (`MEDIA_STOP_RECEIPT_WAIT`, [media.md](media.md)) awaits none after that, so the next
  result of its type goes to the next send. Frames of another type, on another channel
  or with no send waiting are decoded as usual.
- A payload of up to 132 bytes carries the result: an `int32le` code in **clear** at
  bytes 0..3. Nothing is decrypted: the encryption type (subheader byte 3) and the bytes
  after the code are ignored. An empty payload (a header alone) is code 0, as the app
  reads it. A 1- to 3-byte payload gives the code's low bytes; the app leaves the high
  bytes undefined, the library takes them as 0. A longer payload is no result here; the
  app fails the command with the length as its code.
- Code 0 is done (for a recipe without a notify answer, the app's final result);
  −108 and −103 raise `CommandUnsupportedError`, −104 `AccountRejectedError`, any other
  non-zero code `CommandRejectedError`.
  A result of 1 to 20 (busy) sends the command once more, at once, if it came within
  10 s of the command's start; the second answer is final, as in the eufy app.
- A result is never JSON: it is counted in `SessionStats.receipts_by_code`, never in
  `dropped_undecodable`, and logged at DEBUG as
  `result 0x06a4 ch0 enc1 len 132: code 0 TAKEN, tail nonzero` (frame type, channel,
  encryption type, payload length, code, whether the bytes after the code are zero).

The same rule reads an ECB scalar result. A HomeBase 3 answers with the code and 128 zero
bytes, a T8170 with 32 zero bytes; a standalone T8414-class camera sends 132 bytes whose
last 128 are not zero (reporter log). The end-of-playback frame (`0x0402`) is no result:
it is decoded like station state, under the key its encryption type names (0 clear, 2 the
session key, any other the static key). A GCM session takes a GCM-tagged channel-0 frame of
up to 132 bytes as a receipt and reads it the same way
([commands.md](commands.md#command-receipt-verified)).

A result in clear proves nothing about its origin: a forged one can fail a command with
its code, or report an arm applied that the station never applied, as it can to the
eufy app, which takes the same result as final [declared, eufy app]. A recipe without a
notify answer returns `DELIVERED`.

- A camera push records the cipher of its frame in `SecurityEvent.frame_cipher`.
  `SecurityEvent.authenticated` is False for a push under the static ECB key and True
  for a GCM push, a push under an RSA session's key (`SecurityEvent.session_ecb`) or a
  cloud push (`frame_cipher` None, TLS). It proves origin, not freshness.

## Legacy ECB scalar frames **[verified]**

Plain scalar settings do not ride `0x0546`. They use an XZYH frame whose **type is
the command id**, with a cleartext header and an AES-128-ECB body under the static key:

```
"XZYH" | type = cmd u16le | length = padded body u32le | 01 | seq u8 | channel u8 | 01 | 00 00
ECB(static_key, body, zero-padded)
```

The body layout depends on which of the app's scalar handlers the command id maps to:

| handler | body | header channel | catalogued commands (full sets in `p2p/messages.py`) |
|---|---|---|---|
| channel + value | `u32le channel ‖ u32le value ‖ char[128] account_id` (136 B → 144 padded) | the sub-device channel | 1045, 1207, 1210, 1229, 1230, 1246 (51 ids in all) |
| value | `u32le value ‖ char[128] account_id` (132 B → 144 padded) | the sub-device channel | 1249, 1250, 1251, 1252 |
| station | `u32le value ‖ char[128] account_id` | **forced to 255** | 1235, 1253 (23 ids in all) |
| channel + value, no account | `u32le channel ‖ u32le value` (8 B → 16 padded) **[declared]** (eufy app) | the sub-device channel | 1013, 1202, 1205, 1206 |
| default | none. The app rejects the command with −103. | — | everything else, including 1157–1175, 1276, 1277, 1296, 1298 |

- `account_id` is the **owner's** user id, ASCII, NUL-terminated inside the 128-byte field.
- `value` comes from one field of the handler's body, fixed per command (`open` for
  1400, `brightness` for 1401, `volume` for 1230; the table is `ECB_VALUE_FIELDS` in
  `p2p/messages.py`); the body's other fields are not sent
  ([commands.md](commands.md#settings), library write path).
- A command on the default handler is not a scalar: it goes in another frame form
  ([commands.md § Frame forms](commands.md#frame-forms)) or not at all.
- Id 1224 (arming) is in the station scalar set: the eufy app arms a model whose
  handler builds a bare 1224 (a standalone T8414) with it, and every other model with
  the payload object; the library does the same
  ([commands.md](commands.md#arming-1224-verified)).

**String commands [verified: 1215 on a T8170].** The app's set-with-string handler
(`msgType 6`) sends a GCM frame whose **type is the command id**, subheader channel 255,
and a fixed body: `u32le 0 ‖ u8 channel ‖ char[128] value ‖ char[128] account_id`. The
reply is a receipt of the same type (code 0, or −104 for a foreign account). The device
time zone (1215) takes only this form; the handler's command object JSON for 1215 is
refused (−1). The app routes 1132, 1216 and 1217 the same way; the library sends
only 1215 this way (`p2p/messages.py` `STRING_CMDS`).

**Reply.** A frame of the **same type** on DRW channel 0 (the request channel). Its
payload starts with an int32le result code. A frame of the same type on DRW channel 2 is
the station's state, not the reply: a HomeBase 3 sends the light frame `0x0578` there
before the result of an ECB 1400 write ([commands.md](commands.md#settings)). The eufy
app reads results on channel 0 only, and the library does the same; a channel-0 frame of
an alarm frame's type is not taken as state.

| code | name | usual cause |
|---|---|---|
| 0 | SUCCESSFUL | applied: final, as the eufy app takes it ([commands.md](commands.md)) |
| −103 | INVALID_COMMAND | the command is not a scalar on this path (`CommandUnsupportedError`) |
| −104 | INVALID_ACCOUNT | missing or wrong owner id, **or a wrong body layout** (for example, a channel-prefixed command sent without its prefix, which puts the value where the account belongs) (`AccountRejectedError`) |
| −106 | NOT_FIND_DEV | a camera command sent on a channel with no device |
| −110 | INVALID_PARAM | header channel outside 0..50 and 255 |

**Firmware drift.** ECB is the legacy scheme. The multi-field commands (arming,
detection type, night vision, motion sensitivity) are GCM payload objects. A scalar
reply tagged `0x08` means the firmware handles that command under GCM: the library
logs a warning, and read-back verification catches a silent change. These layouts
hold on main fw 3.8.7.4 / security fw 1.4.0.8.
