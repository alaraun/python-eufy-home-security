# Lock commands

How a lock or unlock command is encoded for a eufy smart lock, per lock family, and how the
lock's answer is read. The library holds these as pure codecs
(`eufy_home_security.lock_commands`) and the choice of form as generated data
(`devices.lock_routes`), and sends them over a station session or the MQTT broker
(§ Commands).

**Grade: declared (eufy app); not verified on hardware.** Every byte below follows the eufy
app's behaviour; only the 1911 form was reported working by a user. The ECIES scheme is pinned
against the app's own output for synthetic keys. Unlock is a physical security action: a
command is a codec output until a lock owner has tested the path.

All P2P forms travel to the lock's **station** (for a Wi-Fi lock without a HomeBase, the
lock is its own station) as the payload of a P2P command inside the station's command
wrapper, on the lock's channel ([commands.md](commands.md)). The app sends no `transaction`
with any lock form, neither on the wrapper nor inside the lock's payload; the library sends
the request's `transaction` as the wrapper's last member, outside the lock's payload, until
the app's form is checked on a lock. A command is applied only when the lock's state
follows: the app confirms by the new state, never by the transport answer.

## Routes

Which form a lock takes is the app's rule over per-product data generated from the app's
lock configuration (`devices/_lock_routes_data.py`, `scripts/gen_lock_routes.py`):

1. The rows of the product the lock's serial names (its first five characters): the app
   picks a lock's route by its serial, while the lock grade and state parameter follow the
   device's product code (`CloudDevice.product_code`). A row for a serial character (the
   serial's 7th character) wins over the product's plain row.
2. **MQTT** when the row says so always, or for a lock that is not behind a station when
   it says so for standalone locks only.
3. Else the row's P2P form, with two per-unit switches: the **HKDF** key for the 1940 form
   when the row carries firmware thresholds and both the lock's main and Wi-Fi firmware
   reach them, and **ECDH** for the 1930 form when the lock reports the row's parameter as
   `"1"`.

| products | form | path grade |
|---|---|---|
| T8502; T8506; T8520 with 7th serial character `8` or `9`; T8531, T8532, T85M0, T85M1, T85V0 behind a station | 1940 (time key) | current |
| T8502 with main firmware ≥ 2.2.0.0 and Wi-Fi firmware ≥ 0.3.0.0 | 1940 (HKDF key) | current |
| T8520 (other serials) | 1961 (ECIES-wrapped key) | current |
| T8530 | 1961 (plain JSON) | current |
| T8501, T8503 | 1930 (ECIES-wrapped key) | current |
| T8501, T8503 reporting parameter 6610 = `"1"` | 1930 (ECDH key) | current |
| T8500, T8510 behind a station | 1911 (a BLE frame through the station) | current |
| T85D0, T85D2, T85F0, T85F1, T85F2, T85F3, T85L0, T85L1, T85P0, T85P1, T8506 with 7th serial character `8`; T8531, T8532, T85M0, T85M1, T85V0 not behind a station | MQTT (the 1940 frame over the eufy cloud's broker) | current; sent over the broker ([mqtt.md](mqtt.md#lock-commands)) |

A lock of the MQTT row on its own (the T8531, T8532, T85M0, T85M1 and T85V0 by the
standalone rule, the products of the always-MQTT rule anywhere) keeps it whatever reaches
its own station: P2P, or WebRTC (the T8532 and T85M1 from their firmware 2.0.0.0,
[media.md](media.md)); that firmware moves only the station's link, not the route. When the
library skips that station (no WebRTC link, an entry without the WebRTC inputs, a P2P id
that does not parse), the lock is still served over MQTT, as the eufy app locks it
([mqtt.md](mqtt.md#which-devices)). A lock of a P2P row on its own (the T8501, T8502, T8503,
T8520, T8530 and the T8506 unless its 7th serial character is `8`) takes that form over its
own station; with that station skipped it takes no command. The 1911 frame of the T8500 and
T8510 needs another station that passes it on over Bluetooth, so the library refuses the
command for one the device list pairs to none.

The HKDF thresholds are the app's defaults for two Remote Config values; the generator takes
a fetched Remote Config over them when it names the keys. Versions compare as the app
compares a firmware with a Remote Config value: every character but digits and dots dropped,
fields as integers, missing fields 0, an empty or unparsable version reaching nothing.
Keypads (T8592, T85A3) have no lock command route. No legacy path is ported: where the app
holds two forms for one lock family (time key and HKDF, ECIES and ECDH), the lock's firmware
or parameter picks between them, and the library ports both.

## Shared parts

- **Serial IV**: the lock serial's UTF-8 bytes zero-padded to 16.
- **AES**: AES-128-CBC with PKCS#7 padding, under the serial IV.
- **Sequence number**: the codec takes the `seq_num` to send. For 1940 and 1930 a reported
  sequence number `R` is stored as `R + 1` and each send uses the stored value plus one
  (the first send after a report carries `R + 2`; the current Unix time plus one when
  nothing is stored); for 1961 it comes from one
  counter shared by every lock, set to the last reported sequence number plus one and
  incremented after each command.
- **User fields**: the lock member record's `admin_user_id` (1940: the key user id, below)
  and `short_user_id` (hex text) and the account's nickname as the sender
  (`EufyCloudApi.display_name`: the login's or the profile's `nick_name`, the e-mail's local
  part only without one). An absent `short_user_id` is sent as each form sends it: 1940 as
  an empty `A5` entry, 1961 by leaving the field out; 1930 needs its 2 bytes. 1961 leaves an
  absent `admin_user_id` out too.
- **Result**: an answer code 0 is accepted (the state change follows). The lock's answer can
  also say it already is there: "already unlocked" is 48 and "already locked" 49 on the 1940
  form (P2P and MQTT), 0x50 and 0x51 on the 1930 and 1911 forms (declared, eufy app; a T8510
  was reported to answer 0x51, no lock seen to send the others). The 1961 form has no such
  answer known to the library. Any other code is refused. A well-formed answer for another lock, another command or another time value (both
  times positive as signed 32-bit hex, as the app reads them, and different) raises
  `LockReplyMismatchError` (the caller keeps waiting); anything that does not decode raises
  `ProtocolError`.

## 1940: cm2 frame in through-data

Body, a TLV of `[tag, length u8, value]` entries, tags from `A1`:

| tag | value |
|---|---|
| A1 | the current Unix time, u32 little-endian |
| A2 | the key user id, UTF-8 |
| A3 | operation u8: **0 lock, 1 unlock** |
| A4 | the account's nickname, UTF-8 |
| A5 | `short_user_id` as bytes (empty when absent) |

The **key user id** is the user id the eufy app picks from the lock's member record, by
the one rule in [cloud.md § Owner account_id](cloud.md#owner-account_id).

**Time key.** A time value `t` = the Unix time in whole seconds OR a random 0..99. The key
is the key user id's last 12 characters (UTF-8) followed by the 4 bytes of `t` as 8 hex
digits (big-endian). The body is zero-padded to whole AES blocks and then encrypted (so an
aligned body gains a whole padding block).

**HKDF key.** The key is HKDF-SHA256 (RFC 5869) with the key user id (UTF-8) as input key
material, `t` as a 4-byte big-endian salt, info `F0 F1 … F9`, 16 bytes. The `time` field is
then not `t` but the hex of AES-128-CBC/PKCS#7 under the fixed key `ANKER_SMARTLOCK_` and
IV `OCK_WORLD'S_NO.1` of the user id followed by the salt, and the payload adds
`"version": "1"`.

Frame: `FF 09 | total length u16 LE | version 03 | slave id 00 | function type 02 |
u16 BE (encrypted 0x4000 | command 0x23) | encrypted body | XOR of all previous bytes`.
Payload of P2P command 1940:

```json
{"apiCommand": 6018, "lock_payload": "<frame hex>", "seq_num": 42, "time": 1700000037}
```

**Answer**: 1940 through-data `{"dev_sn", "lock_payload", "time"}`. The frame must be
function type 2, command 0x23. For a time-key request, an answer whose `time` reads as a
positive hex number other than the request's `t` is a late answer to another request,
encrypted or not; an unencrypted answer without a readable `time` is read. An encrypted body
opens with the key its own `time` names: for the time key `time` is 8 hex digits equal to the
request's `t`; for the HKDF key `time` opens under the fixed key to a 40-byte user id and a
4-byte salt (further bytes are ignored), and the answer has no time check. The first byte of
the body is the result code.

## 1961: JSON

`{"shortUserId", "slOperation", "userId", "userName"}` with `slOperation` **1 lock, 0
unlock** and `userId` the member's `admin_user_id` (`shortUserId` and `userId` left out
when absent),
written compact with the app's JSON escaping (`<`, `>`, `&`, `=`, `'` as `\u` escapes).

- **ECIES form**: the object gains `seq_num`, is encrypted under a random 16-byte AES key
  and sent base64 as `payload`; `key` is the lower-case hex of the ECIES (below) of that
  AES key written as 32 upper-case hex characters (129 bytes). The P2P payload object is
  `{"key", "account_id", "cmd": 1961, "mChannel", "mValue3": 0, "payload"}`.
- **Plain form**: the object itself is `payload`, without `seq_num` or `key`.

The lock's public key is 64 bytes, `X || Y` of a P-256 point, from the cloud's
`app/public_key/query` (type 2) per lock. The **answer** is the command's result code.

**Status report** (declared, eufy app; not tested on hardware). A lock of this form reports
its state in a notify of its own, on both 1961 forms, after a command and when it was moved
otherwise: the 1351 notify `{"cmd": 1955, "payload": {...}}`, under the session's encryption
only, `payload` an object or its JSON text. The JSON names no lock; the frame's channel does.
A lock that is its own station takes the report on any channel. Behind another station it must be
the one listed on exactly that channel; any other report is dropped (library choice: the app gives
it to the station's first 1961 lock), since it may come from a lock the device list does not name.

| member | meaning |
|---|---|
| `slState` | the lock-state code of parameters 1912 and 6000 ([home-assistant.md](../how-to/home-assistant.md)) |
| `trigger` | what made the lock send it: 0 turned by hand, 1 a status query, 2 a lock or unlock command |
| `slBattery`, `slDoorState`, `slOpenDirection` | battery level (text), door state (0 none), opening direction; not read |

It sets the lock's state (`source` `lock`) whatever its trigger, except 2, 6 and 7
(calibrating, unlocking, locking), which give no state: the next report does. Towards a
command it counts as in step 4 below, but the first one after the send with trigger 0 or 1,
or a trigger that is no integer, is not about the command and does not end its wait (a
missing trigger does not hold it back). One that cannot be read (no object, an
`slState` that is missing, no integer or an unknown code), or whose channel two devices share, is
dropped with a debug line. The app can also ask for this report, with a 1350 command 1955; the
library never does.

## 1930: Anker cm frame in through-data

Body: `A1 02 <short user id, 2 bytes> | A2 01 <slOperation: 1 lock, 0 unlock> |
A3 04 <Unix time u32 LE> | A4 <length> <nickname UTF-8>`, encrypted under a 16-byte key.

Frame: `FF 09 | total length u16 LE | version | device type FF | command 08 | package flag C0
| index A0 | key length | key field | encrypted body | XOR of all previous bytes`.

- **ECIES form** (version 18): a random key; the key field is the ECIES of its 16 bytes
  under the lock's public key (113 bytes).
- **ECDH form** (version 20): the client's ephemeral P-256 key agrees with the lock's ECDH
  public key (the cloud's `app/public_key/query` type 3, a SEC1 point); the key is the first
  16 bytes of the shared x-coordinate and the key field is the client's public key,
  uncompressed (65 bytes).

Payload of P2P command 1930: `{"apiCommand": 6018, "lock_payload": "<frame hex>",
"seq_num"}`. **Answer**: 1930 through-data `{"dev_sn", "lock_payload"}`; a single-packet
answer frame is `FF 09 | length | version | device type | command | C0 | body | XOR` (its
length field is not read). A version other than 33 means the body is encrypted under the
request's key. The first byte of the body is the result code.

## 1911: a BLE frame through the station

The station the lock is paired to (a HomeBase or a Wi-Fi bridge) passes the frame on over
Bluetooth. The owner id and the short user id are those of the **lock's** member record and
the name is the account's nickname, as on the other forms; the serial in the key and the IV
is the **station's**.

Body (on/off TLV): `A1 02 <short user id, 2 bytes BE> | A2 01 <1 lock, 0 unlock> |
A3 04 <Unix time u32 LE> | A4 <length> <nickname UTF-8>`. The library cuts a nickname to the
whole characters that fit in 255 bytes, the bound of the length field.

Plaintext: `{"channel": 0, "lock_cmd": 8, "lock_payload": "<body base64>", "seq_num"}`,
written compact in that order.

Blob: the plaintext zero-padded to whole AES blocks, then AES-128-CBC/PKCS#7 under the
**station lock key** with the station serial's IV, base64. The key, from the 40-character
owner id `A` and the 16-character station serial `S` (UTF-8 bytes), is
`key[i] = seed[i] + S[(S[i]·3 + 5) mod 16] + A[(A[i]·3 + 5) mod 40]` (mod 256) with
`seed = 68 AD B8 26 95 63 92 11 A1 87 36 39 D2 9E 91 59`.

The P2P payload object is `{"account_id", "cmd": 1911, "mChannel", "mValue3": 0,
"payload": {"payload": "<blob>"}}` on the lock's channel.

**Answer**: the station's result says only that it took the frame. The lock answers with a
notify `{"cmd": 1911, "payload": {"lock_cmd": 8, "lock_payload": "<base64>"}}`, sealed under
the same key and IV; its first byte is the result (0 accepted, 0x50 already unlocked, 0x51
already locked, anything else refused). A notify 1918 with `err` 1 says that the station got no
answer from the lock. None of them has to name the lock's serial: `dev_sn`, else `mChannel`,
says which lock it is about. One that names neither a paired device by `dev_sn` nor a
Bluetooth lock by `mChannel` is taken for the only command waiting.

**Status report** (declared, eufy app; that the message comes after a command was reported for
a T8510, its reading is not tested on hardware). The lock reports its state in a 1911 notify of
its own, `{"cmd": 1911, "payload": {"lock_cmd": 18, "lock_payload": "<base64>"}}`, sealed as the
answer is. It is taken with and without a command waiting; whether a lock turned by hand or by
its automatic lock sends one is not known. Its body is the code byte and entries of the 1940
status report in exactly 7 bytes: `code | A1 01 <battery level> | A2 01 <lock-state code>`. It
names neither the lock nor its time or cause, and two locks of one
owner on one station share the key. So only the frame's channel says which lock it is: the one
T8500 or T8510 listed on exactly that channel. One on the station's channel (255), or on a
channel that two devices, no listed device or another device has, is dropped; the command that
waits does not take it either (the library's rule).

Code 0 sets the lock's state (`source` `lock`) and counts towards a command as in step 4 below,
except states 2, 6 and 7 (calibrating, unlocking, locking), which give no state: the next
report does (the library's rule, as for 1955). Another code gives no state and refuses the
command that waits, as on the 1940 form. Since the report has no time, one that comes after the
command was sent and before the lock accepted it may be from before the command: it does not end
the wait (the library's rule; the app counts it). It is still the lock's last report, which
step 5 below may use. A report that does not open under the station lock key, has another layout
or names an unknown state is dropped with a debug line. The battery level is not used. The lock
can also be asked for its state (`lock_cmd` 17); the library never does.

**Sequence number**: one per station, not per lock. A report `R` (notify 1916) puts `R + 1`
on the wire and resends the waiting command; with nothing stored the current Unix time + 1
is sent. A -151 result waits for that report.

Grade: declared (eufy app); lock and unlock reported working by a user
([hardware-verification.md](../reference/hardware-verification.md#reported-by-users)).

## ECIES

P-256 ECIES as the station's session handshake uses it ([session-crypto.md](session-crypto.md)):
an ephemeral key `r`, `S` = x-coordinate of `r · LockKey`, `K` = TLS-1.2 P_SHA256(`S`,
`"ECIES"`) to 48 bytes, AES-128-CBC/PKCS#7 under `K[0:16]` with a random IV, HMAC-SHA256
under `K[16:48]` over IV and ciphertext. Output: the compressed ephemeral point (33 bytes),
the IV (16), the ciphertext and the tag (32).

## Commands

`EufySecurity.async_lock(device_sn, timeout=None)` and `async_unlock` send the lock's form
over the path its route takes (`Station.async_lock`/`async_unlock` for the station path
alone) and return the `LockState` once the lock reports the asked state. A station or lock
acknowledgement alone never counts. In order:

1. **Before sending** (nothing goes out on a refusal). `lock_control(device_sn)` decides
   from the route, the firmware and the cloud record, without a session: no route, a
   1911 lock paired to no station, or a station route whose station this client does not
   run raise `UnsupportedError`; an account whose member record for the lock names a
   guest (`member_type` 0, or none named, which the app reads as 0) raises
   `GuestAccessError`, as the app refuses guests. A cloud entry without a member record
   raises `UnsupportedError`, as the app sends nothing then; a record without
   `admin_user_id` is enough (a 1940 command is then keyed by the account's own user id, a
   1961 one names no `userId`). A 1940 command (station or MQTT) raises `UnsupportedError`
   while the cloud client has no user id for the account (before its first login), and a
   1961 ECIES or 1930 command on a station built without a cloud client, which the lock's
   public key comes from. So does a record the command cannot be built from (every form,
   both paths): a short user id that is missing (1930, 1911), not hex or of the wrong
   length, a user id too short, too long or not of the key's length, an account name over
   255 bytes (the 1911 form cuts it) or that is no valid text, a malformed public key; and,
   for the 1940 time key, a host clock before 1978 or after 2106. The message names the
   value and never shows it. An MQTT route that the app's MQTT selection leaves out
   ([mqtt.md](mqtt.md#which-devices): a T8506 with 7th serial character `8`) is not
   writable and raises `UnsupportedError`, as the account runs no connection for it. An
   MQTT route with no account given to `use_mqtt()` raises `MqttAccountRequiredError`;
   one whose account runs no client for it now (not started yet, starting, stopped, or a
   start that failed) raises `CommunicationError`, sending nothing: `lock_control()` does
   not follow the account's connection. A command still waiting for the same lock raises
   `DeviceBusyError`. A lock another account of the process serves (it holds the lock's
   claim, with its station or by itself, [mqtt.md](mqtt.md#which-devices)) raises
   `ServedByOtherAccountError` (an `UnsupportedError`) before any other check. A lock
   paired to a station the client's inclusion leaves out is writable on neither path and
   raises `UnsupportedError` (`its station is left out by the inclusion`). The lock's
   reading decides nothing here: it can be old whatever its source (a door opened by hand
   while the station was offline, a cloud copy, a late push), so the command is sent also
   when the reading already is the asked state, unknown or offline.
2. **The station's result** (P2P): a non-zero code raises `CommandRejectedError(code)`,
   except -151 (sequence number refused) on the 1940, 1930 and 1911 forms, where the wait for
   the lock's answer goes on, as in the app. On the 1961 form the station's result is the
   lock's answer: any non-zero code refuses, -151 included. Over MQTT the broker's
   acknowledgement takes its place (15 s; [mqtt.md](mqtt.md#lock-commands)).
3. **The lock's answer** (1940 and 1930: a through-data notify `{"cmd": 1940|1930,
   "payload": {"dev_sn": ..., ...}}`; 1911: [its own](#1911-a-ble-frame-through-the-station);
   over MQTT a device message on the response topic): an answer to another request (another
   time value) is skipped, as is one that comes before the send, which is to an earlier
   command; one that does not decode (a `time` that is not 8 hex digits)
   raises `ProtocolError` over P2P and is skipped over MQTT. "Already locked" to a lock command, or "already unlocked" to an
   unlock (the codes above), is the lock's own word on its state: the reading takes it
   (`source` `lock`) and the call returns at once. Any other non-zero code, the "already" code
   of the other state included, raises `CommandRejectedError(code)` and leaves the reading as
   it was. A -151 followed by neither an answer nor a resend within the wait raises
   `CommandRejectedError(-151)`.
4. **The state**: the asked state from any source (the lock's status report: `0x4A` in the
   1940 through data, a code byte, then `A1` the battery level and `A2` the lock-state
   code, a missing entry read as 0 as the app reads it, a 1961 lock's
   [1955 notify](#1961-json) or a 1911 lock's
   [`lock_cmd` 18](#1911-a-ble-frame-through-the-station); a parameter dump or notify; a push)
   taken after the send returns it, also when it comes before the lock's answer (the
   status report of a 1940 or 1911 lock: see below), or when the station's result
   never comes (the connection lost, the wait for it run out);
   `jammed` or `intermediate` raises `LockNotMovedError` (`err.state`); a status report
   with a non-zero code raises `CommandRejectedError`; another state keeps the wait, so a
   stale dump does not end it. Nor does an unsettled push: one of another state than the
   lock's last status or parameter report, dated no later than it (on another clock its
   order against that report is unknown, [events.md](events.md#lock-pushes-declared-app));
   the next report taken or a push dated after it does. Nor does a report from before the
   send, which tells nothing about the command, whatever state it names: a push dated
   before it (delivered late, or by a clock that runs behind), the device list's copy
   unless the cloud dates it after the send, a dump or notify that came in before the send,
   a dump that only repeats the value the station had reported on the current connection by
   then (without such a value the first dump after the send is news, whatever it repeats
   from an earlier connection). Such a push still becomes the lock's reading (one that
   says locked and is dated before an open report does not), which step 5 may use. The send
   is the moment the command goes out, after any wait behind a parameter read or for the broker
   connection. These rules are the library's: the app ends on the first status report with
   code 0 (or, on the 1961 form, the first 1955 notify about the command), whatever state it
   names.

   A status report of a 1940 lock (over a station or the broker) or a 1911 lock that comes
   after the send and before the lock accepted the command may be from before it: it sets
   the lock's state and ends no wait. Whether a 1940 lock reports its new state before it answers is not known, so
   the last such report of a 1940 lock counts from the moment the lock accepts: a non-zero
   code refuses the command, a state ends the wait if it still is the lock's last report and
   nothing puts it in doubt. Any other answer decides by itself. A frame sent again after a
   sequence report (station path) forgets the report, and without an answer the report
   confirms nothing.
5. **An accepted command and no report.** Whether a lock that already is in the asked
   state reports it again after it accepted a command is not known. So when the lock
   accepted the command and the whole 30 s passed without a report that ends the wait,
   the call returns the asked state if the lock's last report was that state and came in a
   push, or from the station or the lock itself on the connection that is up now: a lock
   that had moved would have reported it. It raises `DeviceTimeoutError` instead when that
   is not certain enough: the last report is another state or there is none; it is the
   device list's copy (the cached list's after a restart too), or came over an earlier
   connection to the station or the broker; another state came during the wait, also from a
   device list's copy older than the command; the last report is a push of unknown order
   (step 4), or was kept over a lock push or device list's copy of unknown order
   ([events.md](events.md#lock-pushes-declared-app)), or dates from before a command for
   another state that ended unconfirmed or from before a 1961 or 1911 lock said that it
   is moving or calibrating (state 2, 6 or 7); the
   call's `timeout` cut the 30 s; or the connection to the station or the broker was
   lost meanwhile, so a report could have been missed. A lock that never answers
   and reports nothing is always a `DeviceTimeoutError`, whatever its reading. This rule is
   the library's.

   After that `DeviceTimeoutError` on the station path, `EufySecurity.async_lock` and
   `async_unlock` read the device list once, with no login and without waking the lock,
   when the caller's `timeout` still has time, the client is open and a further fetch is
   allowed. The asked state is returned when the lock's cloud copy is dated after the
   command began and shows that state and, for a lock command, is not dated before an open
   state the lock reported since. Otherwise the timeout is raised. A read that fails or
   runs out of the remaining time raises the timeout, not the read's error. The read also
   takes a newer copy as the lock's reading when it does not confirm the command. A copy
   that only repeats the value the lock's reading already has from the device list is no
   news, whatever its date, and confirms nothing.

   Behind a station whose own dump or notify has named the lock's state (1912) the copy is
   not looked at, so the timeout stands for a lock and an unlock: there the station's value
   counts whatever the dates. The cloud dates the copy and this host the command, so by
   clocks that differ a locked copy from before the command could confirm it, with the door
   opened by hand since. Whether a HomeBase names 1912 for a lock has not been seen; the
   account report's `station_dump_params` says whether its dump does (not a notify).

From the lock's accepting answer until a report ends the wait, the lock reads `locking` or
`unlocking` (`LockStateSource.COMMAND`). A call that fails after that (a timeout, a lost
connection) or is cancelled leaves it so until the lock's next report taken, at most
`LOCK_CONFIRM_TIMEOUT` (30 s) after the answer; a refusing status report ends it at once.
When it ends the lock reads its last report again; a lock with nothing reported before it
reads `unknown` (`LockStateSource.COMMAND`), the state its `LockStateChanged` names.

The waits are the app's: 20 s for the lock's answer (over MQTT counted from the broker's
acknowledgement, which has 15 s), then 30 s for its state. A `timeout` caps the whole
command, the connect, the public-key query and the send included, and each of those waits
keeps its own default within it (`phase_wait`: the default cut to what is left of the
call): a lock that never answers ends after 20 s even with `timeout=75`. The steps before
the answer have no default of their own beyond the session's. A wait that runs out raises
`DeviceTimeoutError`, whose message names what was missing and the wait it had: the send
("not sent"), the station's result after the send went out ("no station result"), the
lock's answer or its state.

**Sequence numbers.** The 1940 and 1930 forms (and MQTT) count per lock: a report `R` (the
station's notify 1916 `{"dev_sn", "seq_num", "bus_type", "lock_cmd"}`) is stored as `R + 1`,
each send takes the stored value plus one and stores it, so a report `R` puts `R + 2` on the
wire; with nothing stored the current Unix time stands in. A 1916 naming the waiting 1940
command (`lock_cmd` the on/off command) resends it with the next number, each time one arrives
within the wait. The 1961 form counts on one number per station client from a random start
below 1000; a 1916 of a 1961 lock moves it to `R + 1`. The 1911 form counts per station ([its
own rule](#1911-a-ble-frame-through-the-station)). All are kept in memory, as the app keeps
them: a restart starts again from these fallbacks.

**Public keys.** The 1961 (ECIES) and 1930 forms need the lock's key:
`EufyCloudApi.async_get_lock_public_key(device_sn, key_type)`, a signed GET of
`v3/app/public_key/query` (type 2 the ECC key, 3 the ECDH key), cached in memory per lock and
type. A key that is not hex or no P-256 point raises `LockKeyUnusableError` (a
`ProtocolError` and an `UnsupportedError`) and is not cached: the next command asks again.

## Battery level

**[declared: app]**, not checked on hardware. Which parameter gives the level depends on the
lock and on whether it is paired to a station (`devices.model_settings.battery_reads`, its
`standalone`):

| lock | read from |
|---|---|
| a lock without a camera (the app's product category `SmartLock`) on its own | 6001, where 0 and 255 are no level. When the lock does not report 6001: what its settings file names, which is the library's addition (the app shows no level then) |
| the same lock behind a station | what its settings file names (`battery`, [models-schema.md](../reference/models-schema.md#top-level)): 1101, for the T8503 also 6001 after it |
| a video lock, anywhere | the same |

A 6001 that is no level (0, 255 or empty) is not replaced by 1101. A negative value is never a level.

The lock's own status report (`A1`, [Commands](#commands) step 4) names the level too; one not
above 0 is none. For a lock no station of the client serves, `EufySecurity.lock_battery` holds
the newer of that report and the device list's copy (`LockBatteryChanged`). For a lock a
station serves the library reads the parameters above only.

## Settings in the device list

A lock's device-list entry can name its settings as parameters. `EufySecurity.lock_settings`
reads them (`devices/lock_settings.py`, `LockSettings`), for every lock whose entry lists one of
the numbers; the lock itself is not asked and nothing is written.

**Grade: reported** by a user on two T8520, not declared: the eufy app reads these settings from
the lock and never from the list. A change made in the app was in the list fetched within about two
minutes.

| number | setting | value | seen |
|---|---|---|---|
| 6500 | auto-lock | 0 / 1 | followed a change |
| 6501 | auto-lock schedule | 0 / 1 | followed a change |
| 6502 | one-touch locking | 0 / 1 | only 1, never changed; the meaning is the eufy app's name of the number |
| 6503 | wrong-try protection | 0 / 1 | the same |
| 6504 | scramble passcode | 0 / 1 | only 0, never changed; the meaning as for 6502 |
| 6505 | sound | 0 off, 1 low, 2 medium, 3 high | 1 and 3 followed a change; 0 and 2 are the eufy app's values for the lock's own message |
| 6600 | auto-lock timer | seconds | followed a change |
| 6601, 6602 | start and end of the schedule | two hex digits of hour, two of minute: `172d` = 23:45 | followed a change |
| 6603 | wrong tries before the lockdown | count | followed a change |
| 6604 | length of the lockdown | seconds | followed a change |
| 6605 | notification about locking | 0 / 1 | two runs with the two apart, one each way; the eufy app's names of the numbers are the other way round |
| 6606 | notification about unlocking | 0 / 1 | the same two runs |

A value outside its range (an hour above 23, `ffff`, text) leaves that one field None. Not read:

- 6506: not the main notification switch. It was 1 with that switch off and the two others on, 1
  with that switch and only the one about locking on, and 0 with all three off.
- 6607, 6608: listed, meaning unknown.
- 1919: the notification switches as bits, which other locks list. Which bit means locking depends
  on the lock and its station, and the eufy app does not read the number for every lock.

Other locks list some of these numbers: a T85L1 6500 to 6504 and 6600, a T8506 6500, 6503 and
6505, a T8531 and a T85V0 6605 and 6606. Nobody has reported their values, or whether they follow
a change.

## Online status

**[declared: app]**; one user's T85F1 was listed with 1140 `0`. A Wi-Fi
lock and a video lock on its own are online by the 1140 of their own device-list record, a lock
behind a station by its own 1131 and the station's 1140 ([cloud.md](cloud.md#online-status)).
The app shows an offline lock's card as offline and takes no lock command from it; the library
reports the status (`EufySecurity.device_online`, `DeviceOnlineChanged`) for a lock it holds no
session to and still sends a command. A lock's own message over the broker ([which
ones](mqtt.md#lock-commands)), a push it caused ([which
ones](events.md#pushes-that-say-a-lock-is-online)) and a session with it (its handshake
answered, whatever used it) each say that it is online. The push that calls a lock offline
(516) only makes the library fetch the list.

## Not covered

- The app's status query over MQTT: the library sends none.
- The query of the lock's own settings and every write of one: the library reads only what the
  [device list names](#settings-in-the-device-list).
- The 1911 form's other `lock_cmd` values (status query, settings): only lock and unlock,
  their answer and the status report are read.
- The status report a lock of the 1930 form sends by itself (command 18 in the 1930
  through data): its state comes from the lock-state parameter and pushes.
- Multi-packet frames: a lock command and its answer fit one packet; a multi-packet answer
  raises `ProtocolError`.
