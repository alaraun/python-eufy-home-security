# Commands, parameters and the event database

All commands in this file travel on DRW channel 0 inside an established session
([session-crypto.md](session-crypto.md)). Legacy scalar settings use the ECB frame
described there. Everything else is a **command object** in a GCM `0x0546` frame.

Code: `src/eufy_home_security/p2p/messages.py` (builders, decoders, result codes),
`p2p/params.py` (dump model), `p2p/session/` (send and confirm),
`src/eufy_home_security/devices/` (command names, per-model settings).

## Command object

```json
{"account_id": "<owner user id>",
 "cmd": 1224,
 "mChannel": 255,
 "mValue3": 0,
 "payload": {"mode_type": 1, "user_name": "home-assistant"}}
```

| field | meaning |
|---|---|
| `account_id` | **the station owner's** user id, verbatim ([cloud.md](cloud.md)). Any other id is silently dropped. |
| `cmd` | the CommandType |
| `mChannel` | sub-device channel, 255 = station. A command to the station itself names the same channel here and in subheader byte 2, as the app does ([p2p-transport.md](p2p-transport.md#subheader)): 255 for a HomeBase-class station (the examples below), a standalone device's own channel (normally 0; −1 when the cloud gives none), its setting writes included. A HomeBase 3 answers its station-level commands the same with 0. |
| `mValue3` | scalar slot. No verified payload-object command reads it. The media commands set it to the command id. |
| `payload` | an object for nearly every command. **A list for `1308`.** |
| `mValueStrSub`, `mValue5` | sent by the app on media commands only ([media.md](media.md)) |

Serialize compactly (no spaces). This is the app's command shape
**[app]**, byte-for-byte what the app sends for arming **[verified]**.

### The request's `transaction` **[declared: app; verified on a HomeBase 3]**

A request the app sends through its request client (every handler request, the storage
query, the event database, the image fetch) carries an id, epoch milliseconds as a
string, which the client puts into the request's parameters. Where it lands follows from
the payload's shape:

| payload | `transaction` | example |
|---|---|---|
| an object (the request's parameters) | the payload's last member (one already among the parameters keeps its place and takes the id); none on the command object | `{"account_id": <owner>, "cmd": 1307, "mChannel": 255, "mValue3": 0, "payload": {"cmd": 11001, "version": 0, "mChannel": 255, "transaction": "<ms>"}}` |
| a list (`1308`) | none anywhere | [image fetch](#image-fetch-1308-verified) |
| a media command, whose request is the command object itself | the command object's last member | [media.md](media.md) |
| a lock command (1940, 1961 with a plain or a sealed payload, 1930) | none in the app's form; the library sends it as the command object's last member until the app's form is checked on a lock **[library; not tested on a lock]** | [locks.md](locks.md) |

The arm (1224) above comes from the app's mode switch, which carries no `transaction`.
The station echoes an event-database request's id in its reply. A HomeBase 3 answered
the storage query (id in the payload) and the image fetch (no id) as it answered them
with the id at the command object's top level.

## What counts as success

| evidence | proves |
|---|---|
| DRW_ACK of the command chunk | the datagram arrived. **Nothing else.** |
| receipt code 0 ([below](#command-receipt-verified)) | the station took the command off its queue. Not that it applied. |
| receipt code −108 | rejected: the station does not handle this command |
| `0x0547` frame whose JSON `cmd` names the command sent (never 2037), `code` 0 | the station processed the command (a command result) |
| the same with a non-zero `code` (or `mIntRet`) | rejected; the code says why (−104: not the owner id) |
| `0x047F` guard notify decoding to a mode (GCM u64le, or ECB first u32le) | applied, as reported by the station |
| the value in a fresh parameter dump | applied, as observed |

- **A wrong `account_id` is ACKed and then ignored:** no result, no error, no state
  change **[verified]**. An ACK with no application-level answer should be reported
  as "not applied", and the owner id is the first thing to check.
- `0x0547` also carries camera pushes and replies to other commands (a media open,
  a stream stop). **Match the reply's `cmd` to the command sent** and exclude
  `cmd == 2037`, or a stray reply or a person walking past a camera mid-command
  reads as success. Frames that do not decode (and `0x04B1`/`0x04B2`) are not
  counted as results: they cannot be attributed to a command.
- GCM settings commands send **no** command result. Only read-back confirms them.
- **A busy result is sent once more** **[declared, app]**, over P2P only (a WebRTC link
  takes a positive result as success, an [arm sent as a scalar](#arming-1224-verified)
  excepted, [rtc-signaling.md § Station link](rtc-signaling.md#station-link)): a command
  whose channel-0 result (receipt) is 1 to 20 is sent again at once, once, if that result
  came within 10 s of the command's start; the second answer is final. A code in a
  `0x0547` reply's body is not resent on.
  The library does this for every command it sends this way (1700 recipes, `0x0546`
  command objects and 1350 notify commands, the guard-mode write, ECB scalars, string
  commands and JSON frames), raising the final code as `CommandRejectedError` with
  `from_result` True. The resend goes out under the same command lock, so a command queued
  behind it is sent after it and two writes of one setting keep their order, as the eufy
  app keeps a request queued until its final answer. A 1700 recipe's resend goes out under
  the recipe lock: a recipe queued behind it is sent after it, while other commands are
  not held, as a recipe holds the command lock for its send only. Live opens and talkback
  are not resent.
- **The result wait** **[declared, app]**: a command waits for its channel-0 result up
  to 20 s from the send (`p2p.session.COMMAND_RESULT_TIMEOUT`), 35 s for the frame types
  1001, 1003, 1054 and 1060 (`LONG_COMMAND_RESULT_TIMEOUT`; `result_timeout(frame_type)`
  gives a type's wait). The library waits that long, on every link, for a 1700 recipe's
  result, an ECB scalar's result, a string command's and a JSON frame's receipt, a
  device-ping answer's result, a `0x0546` command's receipt and the guard-mode write's
  result. A result that comes within the wait answers its own command, never the next one
  of its type.
- **The notify wait** **[declared, app]**: a command answered by a notify (a 1350 notify
  command, a 1700 recipe answered by a 1351) waits for its channel-0 result as above,
  then for the notify until the request's timeout, 30 s from the request's start
  (`p2p.session.REQUEST_TIMEOUT`; the handler's own when it names one), or the result
  wait's end if that is later. A caller's `timeout` bounds the whole wait from the send.
- **The library's own waits** (`COMMAND_TIMEOUT`, 6 s from the send), for a reply the
  channel-0 result does not carry: a `0x0546` command's `0x0547` reply (without one the
  command is `DELIVERED` on its receipt 0) and a guard-mode write's reply or mode report
  after its receipt 0 (then the read-back). A receipt that comes after the 6 s ends the
  wait at once. The eufy app ends such a request at its receipt and reads nothing back.

### Command receipt **[verified]**

Every GCM frame the station takes from channel 0 — a `0x0546` command or the `0x044F`
parameter query — is answered on channel 0 with one frame **of the request's own
type**, 132 bytes, GCM-tagged (subheader `08 00 <dev_type> 00 01 00`, byte 2 the
request's own subheader channel: `08 00 FF 00 01 00` for the query and a command to a
HomeBase itself). It is **not ciphertext**: an `int32le` code
followed by a 128-byte data area, zero on a HomeBase 3. A T8170 standalone camera (fw
3.3.5.4) answers the query with the same code in **36 bytes** (32 zero bytes, subheader
`08 02 FF 08 01 00`). The eufy app reads only the code and ignores the data area,
whatever it holds, and takes a reply of any length up to 132 bytes **[declared, app]**.

| code | seen for |
|---|---|
| 0 | the parameter query; the eufy app's 1306, 1308 and 1310 (from an app capture) |
| −108 (`94 ff ff ff`) | every `APP_CMD_GET_*` command sent ([below](#get-commands-not-served-verified)) |
| −204 | a live open (1003) of a HomeBase camera the station could not wake, about 12 s after the open, instead of the code-0 receipt ([media.md](media.md#open-1003-verified)) |

`RECEIPT_CODES` names the other codes of the app's error table as well (−100 to −135,
−203 to −205, spelled as in the app) **[declared]**; the app calls 0
`SUCCESSFUL` and −108 `WAIT_TIMEOUT`; the library raises `CommandUnsupportedError` for −108
and −103 (`INVALID_COMMAND`: no command of this form), `AccountRejectedError` for −104
(`INVALID_ACCOUNT`: the station does not take the account the command carried),
`CameraWakeError` for −203, −204 and −205 and `CommandRejectedError` with the name for the
rest; a talkback start's −114 (`DEV_BUSY`: another client is talking) raises
`TalkbackBusyError`, a `CommandRejectedError` ([media.md](media.md#talkback-declared-eufy-app)).
A result code (ECB scalar, JSON `code` / `mIntRet`, a media reply) maps the same way,
−108 and the wake codes aside: one mapping on every command path, which tells −104 apart
from other refusals as the eufy app does.

The receipt carries no command id or transaction, so it can be attributed only while a
single command is in flight. Its subheader byte 2 repeats the request's own subheader
channel (a HomeBase 2 likewise on its receipts to a siren accessory's 1826 and 1871,
from a contributor's wire log; [reported by
users](../reference/hardware-verification.md#reported-by-users)).

**The station works through channel-0 GCM frames one at a time, per session.** A
rejected command holds the queue until its −108 receipt, **12–17 s** after it was
sent. Everything sent behind it on the same session waits, the parameter query
included, so three rejected commands in a row delay a query by about 50 s. Other
sessions are not held up: a second client's full parameter read took 2.6 s while
one was pending. Never send a command the firmware may not handle on a session
that serves reads, and do not resend into a stall — each resend queues again.

**In the library** (`decode_command_receipt` in `p2p/messages.py`, `p2p/session/`):

- A frame on channel 0 that is GCM-tagged and at most 132 bytes long is taken as a
  receipt before any decrypt attempt. On an RSA session the result is the first
  channel-0 frame of the request's type after the send, at most 132 bytes, whatever its
  encryption type. Both are read as the eufy app reads every channel-0 result
  (`decode_command_result`;
  [session-crypto.md](session-crypto.md#command-results-on-an-rsa-session-declared-app)):
  the `int32le` code in clear at bytes 0..3, the bytes after it ignored; a body shorter
  than 4 bytes gives the code's low bytes, the rest 0 (an empty body: 0).
  Receipts are counted by code in `SessionStats.receipts_by_code` (over WebRTC a positive
  one as `"0"`, its code in `commands_answered_positive` of `SessionStats.rtc`) and never in
  `dropped_undecodable`; each is logged at DEBUG with its frame type, channel,
  encryption type, payload length, code and whether its tail is zero.
- `async_send_command` takes a `0x0546` receipt that arrives while it is in flight as
  its own. An accessory's alarm test, whose result the receipt is
  ([below](#device-siren-declared-app)), takes on a GCM session only a receipt whose
  byte 2 names its own channel and leaves any other to the request it belongs to; on an
  RSA session results are bound by send slot, and over WebRTC it takes any. Code −108 or
  −103 raises `CommandUnsupportedError` (a `CommandRejectedError` with that `code` and
  an `UnsupportedError`), −104 `AccountRejectedError`; any other non-zero code raises
  `CommandRejectedError`. Code 0 only means taken: the outcome is still `APPLIED` on a
  `0x0547` result, else `DELIVERED`.
- The command is resent once, after 1.5 s, only when neither a receipt nor a DRW ACK
  came back. A command that has no receipt when its timeout runs out, acknowledged or
  not, keeps the session's request lock until the receipt arrives, at most its result
  wait after sending (20 s, [above](#what-counts-as-success)). That way a late −108 is
  attributed to its own command, and the next request does not queue behind the stall.
- **Stills and history pages wait outside the lock.** A still fetch (1308) and a
  history query (10011) take the request lock only to send; their replies are bound
  by path and by transaction, and they wait for them after releasing the lock. Each
  kind is still serialised against itself. So a guard-mode write or a command issued
  while a still reply is late or lost goes out at once instead of after the fetch's
  timeout. The station may still work through the frames in order, but it answers a
  still in well under a second.
- **Limit.** Requests on one session are serialised, but a media open (sent under the
  lock), a still fetch and a history query (both wait outside it) and a live-stream stop
  (sent on close) can have their receipts arrive while a later command is in flight.
  Such a receipt (code 0) can be taken as that command's, which at most skips its
  resend. An accessory's alarm test on a GCM session skips a receipt naming another
  channel (a still fetch's names the station's); a late receipt of an earlier request to
  the same accessory can still be taken as its own.

## Arming (1224) **[verified]**

```json
{"account_id": "<owner user id>", "cmd": 1224, "mChannel": 255, "mValue3": 0,
 "payload": {"mode_type": <mode>, "user_name": "<free text>"}}
```

| `mode_type` | mode | status |
|---|---|---|
| 0 | Away | **[verified]** |
| 1 | Home | **[verified]** |
| 2 | Schedule | **[verified]** as the *selected* mode (see below) |
| 3, 4, 5 | Custom 1, 2, 3 | **[app]** |
| 6 | Off, only where the app offers it (see below) | **[declared: app]**, the station's report of it reported by a user |
| 47 | Geofence | **[app]** |
| 63 | Disarmed | **[verified]** |

- **Request form per model [declared, eufy app].** The payload object above is the form
  for a HomeBase and for every model whose handler builds `arming_selected_mode` as
  1350/1224. A model that is its own station and whose handler builds a bare 1224 (a
  standalone T8414, and the other models the generated data names) is armed with the
  station scalar instead: frame type 1224 (`0x04C8`), header channel 255, body
  `u32le mode ‖ char[128] account_id`
  ([session-crypto.md](session-crypto.md#legacy-ecb-scalar-frames-verified)); such a
  camera answers the payload object with −103. The library picks the form from the
  station model's generated data (`model_settings.arms_by_scalar`). A camera paired to a
  HomeBase is armed through the HomeBase, in the HomeBase's form. Not verified on
  hardware for the scalar form.

- **Off (6) [declared, eufy app].** "All alarms off", a mode of its own beside Disarmed (63,
  "Disable all device triggers"); it is sent like every other mode. The app offers it on a
  station whose stored mode list (1256) has an entry for 6, and adds it to the list when
  all three hold: a keypad (cloud `device_type` 11) is paired to the station; the station's
  firmware reaches the app's bundled threshold 2.0.8.4, compared as one number (the digits
  up to the first other character, dots dropped: `3.4.2.6h` is 3426); and the station is no
  T7000, T8N00, T9000 or T90H1 (`APP_OFF_MODE_FIRMWARE` and `APP_NO_OFF_MODE` in
  `devices/app_models.py`, generated). The library writes 6 under the same rule and raises
  `UnsupportedError` before sending elsewhere. The write is not verified on hardware.

- `user_name` is free text. The station records it in its event history as "by
  <user_name>" without authenticating it. The station also writes an `ARMING_EVT`
  row within about 2 s of the command.
- **Confirmation.** After an arm the station sends `0x047F` (1151) on DRW channel 2,
  under the cipher named by its subheader byte 0 — read it per frame:
  - `0x08`, AES-256-GCM under the session key, base->app layout
    `tag(16) ‖ nonce(12) ‖ ct`: the plaintext is 8 bytes, a u64le whose value is the
    applied mode (same value space as the command and the FCM `arming` field).
  - `0x01`, AES-128-ECB under the static key: a 16-byte block holding four u32le
    values `mode, 0, <constant marker>, 0`. The first is the applied mode.
- **Result [declared, eufy app].** The arm's own result is final, as the eufy app
  takes it, with one exception over WebRTC (next point): code 0 (a `0x0547` naming 1224,
  the scalar's reply, on an RSA session the
  channel-0 result of the arm's own send) means applied. The library files the mode (1224; 1151 the same
  outside Schedule) as its own write and returns it, without waiting for a mode report.
  A non-zero code is a rejection: −108 and −103 `CommandUnsupportedError`, −104
  `AccountRejectedError`, any other `CommandRejectedError`. A decoded `0x047F` that
  arrives before the result answers the arm, and another mode than asked fails it. With
  neither, the mode is read back: the station is silent when asked for the mode it is
  in, and any other mode raises `CommandNotAppliedError` (a transport ACK alone is no
  success).
- **Positive code to the scalar over WebRTC (a library rule).** The eufy app takes any
  code that is not negative as success there. The library does not for an arm: the code
  only says the station took it, so the arm waits for the `0x047F` (6 s from the send) and
  else reads the mode back. Schedule is always read back, as its report names the slot's
  mode. Another mode, or parameters without one, raises `CommandNotAppliedError` naming the
  code. It is sent once. Code 0 stays final, a negative code stays a refusal, and every
  other command keeps the app's rule. No device is known to answer an arm this way.
- The `0x047F` follows every change, whoever made it: a P2P client, the eufy app, or a
  schedule slot starting or ending, and every open session on the station receives it
  (fw 3.8.7.4; see [events.md](events.md#guard-mode-announcements)). Keypad changes are
  untested. The library takes the report under any encryption, as the eufy app does
  ([session-crypto.md](session-crypto.md#station-state-under-any-encryption-declared-app)).
- **Selected and effective mode are two parameters [verified].** Param **1224** is the
  mode the user *selected*; param **1151** is the mode *in force*. They differ only
  while Schedule is selected: 1224 reads 2 and 1151 follows the schedule's slots (1
  Home, 0 Away, 63 Disarmed …). The `0x047F` report carries the **effective** mode —
  it never says 2 — and a schedule change reports the slot's mode. The cloud arming
  push carries both (`arming` = selected, `mode` = effective;
  [events.md](events.md#station-pushes-arming-and-alarm)).
- **Receipt.** The station also answers the arm with a `0x0546`
  [command receipt](#command-receipt-verified). On a GCM session a receipt 0 only means
  the station took the arm off its queue: it stops the resend, and the arm waits on for
  the `0x0547`, the report or the read-back; a non-zero receipt fails it with the
  receipt's error. On an RSA session the channel-0 frame is the arm's
  [result](session-crypto.md#command-results-on-an-rsa-session-declared-app) only after
  every result owed to an earlier send has arrived; its code 0 applies the arm.
- **Mode without a dump [declared].** A station whose parameter dump does not carry
  1224 (a standalone T8414) reports its mode in the state from the cloud copy (the
  device list's `params`) until a local value arrives: an applied arm or a mode report,
  which the library files as the station's parameters. A cloud value dated after that
  local value wins again. A station whose dump carries the mode keeps the dump's.
- Resend once if neither a receipt, a result nor a report comes back. The library
  resends after 1.5 s. It waits for the arm's channel-0 result (its receipt, or the
  scalar's result) up to 20 s from the send, as for every command; after a receipt 0, or
  over WebRTC a positive code to the scalar or the Away scalar come back as it was sent,
  its own 6 s from the send for the `0x0547` or the report, then reads the mode back
  ([What counts as success](#what-counts-as-success)).
- GET commands do **not** read guard mode on this firmware: `1107`, `1108` and
  `1151` are rejected with receipt −108
  ([GET commands](#get-commands-not-served-verified)).
- **Per model [app].** The library sends this request to every station model graded
  *declared* or *verified* for `GUARD_MODE` (verified on a T8030 and a standalone T8170)
  and to stations whose model is not a station on record. The eufy app arms a T7000,
  T8040, T8N00 and T9000 over WebRTC: the library sends them the same 1350 payload over
  its WebRTC station link ([rtc-signaling.md § Station
  link](rtc-signaling.md#station-link)). It refuses the write before sending on every
  station model graded *unknown*, the T8021 and T8028 ([devices.md § Station
  configuration](../reference/devices.md#station-configuration)).
- **`0x0473` (1139).** The eufy app sends an empty `0x0473` about every 20 s and the
  station answers each with a GCM body of 8 zero bytes **[verified]** — a keepalive,
  not a status read. Over P2P the library sends it only to a standalone device while it
  streams
  ([media.md](media.md#standalone-device-open-17001000-stop-bare-1004-ping-1139-verified)).
  On a WebRTC data channel it is the client's heartbeat, sent twice a second and not
  answered by a HomeBase 3 ([rtc-signaling.md § Data
  channel](rtc-signaling.md#data-channel)).

## Settings

The frame a write goes in is chosen by its command id ([Frame forms](#frame-forms) below,
[session-crypto.md](session-crypto.md)); the two forms most settings use:

**GCM payload objects.** The value **and the channel** go inside `payload`.
`mValue3` is ignored, and a payload without `channel` is not applied **[verified]**.

| setting | cmd | payload | status |
|---|---|---|---|
| detection types | 1298 | `{"ai_detect_type": <bitmask>, "channel": <ch>}` (face 1, body 2, vehicle 4, pet 8) | **[wire verified]** (written with read-back), meaning **[declared]** (not proven), bit names **[app]** |
| motion sensitivity | 1276 | `{"sensitivity": <1–7>, "channel": <ch>}` | **[verified]** |
| night vision | 1277 | `{"night_sion": <0\|1\|2\|3>, "channel": <ch>}` (the key is spelled `night_sion` on the wire) | **[verified]** for 0, 1, 2 and 3 (written with read-back; 2 and 3 by the library, and the app sends 2 too). Meanings from the vendor description: 0 off, 1 black & white, 2 color. 3's meaning is unknown: no vendor description of this model names it, and what the camera does in mode 3 was not observed. |

**JSON object settings** **[declared]** (eufy app; not tested on hardware). A light's
combined settings are one JSON object the device stores, written whole: the motion
light (`motion_activated_light_setting`, 1350 with sub-command 1422) and the ambient
light (`light_ambient_lighting_setting`, 1421) send the object as the payload and store
the base64 of its compact JSON text in the parameter of the same id, which a dump
reports. Members are snake_case (`enable`, `time`, `mode`, `sunset2rise`, `brightness`,
`manual_switch`, `manual_brightness`, and the coordinates `latitude` and `longtitude`,
spelled so, which logs mask) and a `schedule` entry's
`week` is a day bitmask (bit `1 << day`). Which models write them
is per model data ([models-schema.md § Object writes](../reference/models-schema.md#object-writes),
[devices.md](../reference/devices.md)); a write sends the object as the client gives it,
so change members of a fresh read.

**ECB scalars** (frame type = cmd, [session-crypto.md](session-crypto.md)):

| setting | cmd | handler | scope | values | status |
|---|---|---|---|---|---|
| PIR sensitivity | 1210 | channel + value | camera | 1–7 | **[verified]** |
| mirror | 1207 | channel + value | camera | 0/1 | **[wire verified]** (written with read-back), meaning **[declared]** (not proven) |
| status LED | 1045 | channel + value | camera | 0/1 | **[wire verified]** (written with read-back), meaning **[declared]** (not proven) |
| speaker volume | 1230 | channel + value | camera | 0–100 | **[verified]** |
| power mode | 1246 | channel + value | camera | `<0\|1\|2\|3>`: 0 optimal battery life, 1 optimal surveillance, 2 custom (the T8160 handler and description, and the eufy app's labels); 3 undocumented (the station keeps it and the app shows "Optimal Battery Life", but no vendor description names it) | **[verified]** (0, 1, 2 and 3 written with read-back on a T8160, and the app label of each observed). A write of 1 or 3 can be reported as not acted on although it applied; re-read before trusting that error |
| mic volume | 1229 | channel + value | camera | 0–100 | **[app]** (not in the dump, so not written) |
| clip length | 1249 | value | camera | 10–120 s; applies only when power mode is custom (2) | **[verified]** |
| retrigger interval | 1250 | value | camera | 0–60 s; applies only when power mode is custom (2) | **[verified]** |
| record auto-stop | 1251 | value | camera | **0 = on**, 1 = off; applies only when power mode is custom (2) | **[wire verified]** (written with read-back), meaning **[declared]** (not proven) |
| clock format | 1253 | station | station | 0 = 12 h, 1 = 24 h | **[verified]** (wire); meaning from the vendor corpus |
| hub speaker volume | 1235 | station | station | 0–100 | **[app]** (not in the dump, so not written) |
| manual light | 1400 | channel + value | camera | 0/1 (the body's `open`) | **[wire verified]** (written with read-back on a HomeBase 3 with an eufyCam 3: result 0 on DRW channel 0, param 1400 read back 1, then 0; the lamp itself was not observed); the value field is **[declared]** (eufy app). Before the result the station sends the light frame `0x0578` on DRW channel 2 (16 bytes under the static key, value 0 for on and off). That frame is state ([events.md](events.md#alarm-over-p2p)), not the result: the result is read on channel 0 only, as for every scalar |

**Couplings** **[verified]**: on a T8160, writing 1276 also sets 1210 and param
6041, but writing 1210 moves only 1210. Writing 1045 also moves 1056, 1716 and 6014.
Always re-read after a write.

**Not writable by their own id.** The arm, alarm and leaving delays (1157–1161,
1166–1170, 1171–1175, one id per mode) sit on the default ECB handler (−103), and a
GCM write of the id changes nothing. The alarm and leaving delays are written through
the mode table (`SET_ALL_ACTION` 1255,
[below](#mode-actions-delays-and-schedule-app-writes-verified)); 1157–1161 are the
app's copy of each mode's table, not a number. `1203` (`SET_RECORDTIME`, a hub-wide
record time) is not reported by the station.

**Read-back.** The authoritative confirmation is a fresh parameter dump. The
parameter id equals the command id, filed under `dev_type` = the sub-device channel
(255 for the station). A camera block can arrive after the station block, so allow
a few seconds.

**Library write path.** `Station.async_set_setting(key, value, device_sn=…,
channel=…)` writes one setting of the addressed device's model file
(`devices/data/models/<PN>.json`, [models-schema.md](../reference/models-schema.md)),
keyed by the vendor identifier. The value is validated against the setting's domain,
the write template is rendered for the device (station, station child on its channel,
or a standalone camera on its own channel) and sent in the frame form the eufy app's
send handler gives its command ([Frame forms](#frame-forms) below): a `0x0546` (1350)
command object whose `cmd` is the template's `subCmd`, the 1700 wrapper with its `subCmd`
([below](#the-1700-wrapper-a-standalone-devices-commands-verified)), or, for a bare
command, its ECB scalar, channel-value, string or JSON-text frame. A command with no frame
form is not sent: the setting is not writable and its note says so. The model files carry
a write only in a form the eufy app sends (the generator's rule,
[models-schema.md § Write routing](../reference/models-schema.md#write-routing)).

An ECB scalar's value is the request's `mValue` when the template's body names one, else
the body's field for that command, as the eufy app reads it **[declared]** (eufy app):
`open` for 1400, `brightness` for 1401, `switch` for 1403. A switch field such as 1403's
sends 1 for `true`, `1`, `"1"`, `"true"` or `"TRUE"`, else 0; a number field sends its
integer (a finite float's integer part), and an infinite or NaN float, a list or an
object there is refused before sending. The body's other fields are not sent: the manual
light's `{value, open, type: 2}` goes out as ECB 1400 with `open` (wire verified on a
HomeBase 3 with an eufyCam 3, see the table above). A body without the command's field (or
a command with none) must hold one value, perhaps under several names, and that value is
sent; otherwise the write is refused. Sending the user's value there is the library's
choice: the eufy app sends 0 for a body that lacks the field. A template that goes to the
cloud, stays in the app or uses another transport is not sent: such a setting is not
writable and says why. A rejection raises the typed error; nothing is read back, except
for a number two settings share where the dump carries it
([below](#doorbell-video-quality)). After a send, the parameter values the template's
`update` names are merged into the cached dump, as the app does, until the next real
dump replaces them. The mode-table settings are the exception: they go through the 1255
table write ([below](#mode-actions-delays-and-schedule-app-writes-verified)).

### Doorbell video quality

**[declared]** (eufy app; not tested on such a doorbell). On the doorbells T8203, T8210,
T8210C, T8213, T8220, T8221 and T8222 parameter 1705 holds two settings in one number,
`quality + 5 × high`:

| part | values | settings |
|---|---|---|
| quality | 0 Auto, 1 Low, 2 Medium, 3 High | `live_streaming_resolution` |
| high | 1: video encoding High, smartphone first; 0: encoding Low, smart display first | `video_quality_encode_format`, `video_quality_streaming_smart_displays` |

So 0-3 and 5-8 are the stored values (6 is Low quality with High encoding) and any other
reads unknown. A write is the ECB scalar 1705 on the doorbell's own channel with the whole
number: `Station.async_set_setting` reads it fresh, changes the one part and keeps the
other, as the app does, whatever station the doorbell is paired to. The number is read
back for up to 5 s after the station's result, and writes of these settings to one
doorbell run one after the other.

Some doorbells never carry 1705 in the parameter dump, only the cloud's device list has
it. There the write starts from the last known number (the cloud's copy, a notify, the
library's own last write), as in the app, is sent also when it changes nothing, and the
station's result alone confirms it. A number nobody has reported counts as 0. On such a
doorbell that is paired to a station, the library's own last write stays the starting number
even when the cloud's copy changed later, so a write can undo a change made in the app since.
The write is refused, with nothing sent, when an earlier dump carried the number and three
fresh reads do not, and when the number does not hold the two parts.

### Radar zone

**[declared]** (eufy app; not tested on hardware). A radar doorbell (T8213) keeps its
detection zone in one parameter, 2705, as JSON text `{"block_list": [r1, …, r5],
"model": m}`, and every write of it (1350 with sub-command 2705) sends the whole zone.
`model` is the mode: 0 Standard (one distance for every angle), 1 Advanced (a distance
per angle). The zone has eight angles, A-H (bits 0-7), and five distance steps; row
`r<i>` names the angles that detect at least step *i* far:

| angles a row names | row value |
|---|---|
| all eight | `0` |
| none | `65535` |
| some | `65280 + (255 ^ bits)`: 65280 plus the bits of the angles it leaves out |

An angle's distance is the last row naming it; a row names the angles whose bit is clear
in its low byte (`0` and `65280` both name all). The default zone, which a device that
reports no or no readable 2705 has, is `[0, 0, 0, 65535, 65535]` with mode 0: every
angle at 3. The eufy app's screen writes:

- a mode switch: the default zone with the new mode (the distances reset);
- a Standard distance *d*: the stored zone with every angle at *d*
  (`[0]*d + [65535]*(5-d)`), its mode kept;
- an Advanced distance: the stored zone with the picked angle at *d*, the others and the
  mode kept.

The Standard screen shows the fourth angle's distance. The library writes these as the
settings `detection_radar_mode` (the zone's mode; Standard when 2705 is unreported, empty or
unreadable, as the app shows it), the Standard distance
`detection_radar_sensitivity_standard` and one setting per angle,
`detection_radar_sensitivity_advanced_angle_a` … `_h` (each 1-5, applying in its mode;
[models-schema.md § Member and zone reads](../reference/models-schema.md#member-and-zone-reads)).
A distance write reads 2705 fresh before it merges, and refuses (`CurrentValueUnknownError`,
nothing sent) when the station's answer does not report the device at all. Writes of 2705
on one device run one after the other (a distance write holds it from its read to the
reply), so two distance writes or a mode switch in flight cannot lose one.

### Watch view mode

**[declared]** (eufy app; not tested on hardware). A dual-camera doorbell's live-view
layout (`watch_view_mode`) is written as 1350 with the object `{"video_type": v,
"restore": 1}`, sub-command 2700 on a T8213 and 6243 on a T8214, T8214C and T8217; the
device reports `v` in that parameter. `v`: 2-5 picture-in-picture with the small picture
top left, top right, bottom left, bottom right; 12 split view; 14 mirror (offered on the
T8213 only). A device that reports no layout shows split view (12) in the eufy app, the
setting's `default`. After the change the eufy app also stores which live-view tab to
show; that stays in the app and sends nothing to the device.

### Frame forms

The eufy app's send handler picks a frame's form by its command id alone; a command in
none of these sets is not sent (the handler returns −103) **[declared]** (eufy app). Every
form has frame type = the command id and goes under the session's cipher rules
([session-crypto.md](session-crypto.md)); over the WebRTC link the four scalar forms go as
their body in clear inside the link's seal, without ECB ([rtc-signaling.md § Station
link](rtc-signaling.md#station-link)). `p2p.messages` holds the sets.

| form | commands | header channel | body |
|---|---|---|---|
| ECB channel + value | `ECB_CHANNEL_VALUE_CMDS` (1011 1015 … 1709) | the device's | `u32 channel, u32 value, char[128] owner id` |
| ECB station | `ECB_STATION_CMDS` (1029 1034 … 1800) | 255 | `u32 value, char[128] owner id` |
| ECB value | `ECB_VALUE_CMDS` (1249–1252) | the device's | `u32 value, char[128] owner id` |
| channel + value | `CHANNEL_VALUE_CMDS` (1013 1202 1205 1206) | the device's | `u32 channel, u32 value` (8 bytes, no owner id) |
| string + int | `STRING_CMDS` (1025 1132 1215 1216 1217 1414) | 255 | `u16 number, 00 00, u8 channel, char[128] text, char[128] owner id` (261 bytes) |
| JSON text | `JSON_TEXT_CMDS` (1060 1204 1254–1256 1258–1262 1264 1271 1404) | 255; the device's for 1204 and 1271. The library sends the same; the mode table, mode list and schedule writes ([below](#mode-actions-delays-and-schedule-app-writes-verified)) are verified with header channel 0 and **[declared]** (eufy app) with 255 | the JSON document (compact) |
| 1350 transfer | 1350 with a `subCmd` | as [above](#command-object) | the command object above |
| 1700 wrapper | 1700 with a `subCmd` | as [below](#the-1700-wrapper-a-standalone-devices-commands-verified) | `{commandType, data}` |

The integers are little-endian, the strings NUL-terminated within their field. The
settings that use the forms beyond the ECB scalars (each **[declared]**, eufy app; not
tested on hardware unless marked):

- **Night vision** (`nightvision_type`, `nightvision_type_new`, `nightvision_on_off`;
  1013): channel + value. Body for channel 3, value 1: `03 00 00 00 01 00 00 00`.
- **Snooze** (`device_snooze_time`; 1271): JSON text of the handler's body, the owner id
  first, the device's channel in the header. Body for the 30-minute choice:
  `{"account_id":"<owner id>","snooze_time":1800}`; `snooze_time` 0 ends a snooze. The
  frame and the library's `set` and `get` of the setting are **[verified]** on a HomeBase 3
  with a T8160 and a T8170 (receipt 0, applied, read back as the chosen duration;
  [hardware-verification.md](../reference/hardware-verification.md)): without the owner
  id the station refuses it (−104), with header channel 255 too (−106). While a snooze
  runs, the device reports 1271 as base64 JSON `{"snooze_time": <end>, "startTime":
  <start>}` (Unix seconds; empty when off), which the setting reads as the choice whose
  duration is end − start, as the eufy app's handler reads it
  ([models-schema.md § Span reads](../reference/models-schema.md#span-reads)). Whether the
  device clears the record when the snooze runs out is not known.
- **Alarm sound** (`device_alarm_sound_type` of a T90E0; 1507): ECB channel + value with
  the value the template names in `mValue` and the owner id, as the app's sensor screen
  sends it.
- **Dusk to dawn** (`ambient_light_schedule_sunset_to_sunrise` of T8420, T8420X, T8422,
  T8423, T8424; 1414): string + int. The number is the switch (1 on, 0 off), the text the
  location as the app's light screen spells it, `{"lat": "<lat>","lng": "<lng>"}` (a space
  after each colon). The value is `{enable, lat, lng}`; the read assembles
  `{enable, lat, lng, sun_rise, sun_set}` from parameters 1414 (the switch) and 1415 (a
  JSON object of the location and the sun times the device fills). A write replaces the
  cached 1415 with `{sn, lat, lng}`, as the handler's own update does, so `sun_rise` and
  `sun_set` read `""` until the next parameter dump.
- **Light schedule** (`ambient_light_schedule_config` of the same five; 1404): JSON text
  `{"account_id":"<owner id>","schedules":{"loop":[…]}}`, each entry
  `{cross_day, enable, end_h, end_m, interval, start_h, start_m, week: [{day}]}` in this
  order (`interval` 0 when the entry has none), no `once` list, header channel 255. Each
  member is an integer, as the screen sends it: a digit text or a whole float goes out as
  its number, anything else (a bool, a fraction) is refused before sending.
- **MiniBase Chime list** (`device_chime_minibase_chime_setting` of T8213, T8214, T8214C,
  T8215, T8217, T8223, T8224, T8531, T8532, T85M0, T85M1, T85V0; 1350 sub-command 6239):
  the doorbell's whole list of chime entries beside the owner id,
  `{"chimes":[{chime_mac, chime_sn, enable, volume, voice_type, is_play,
  trigger_type}],"encrypt_key":"<owner id>"}`, which the device stores in 6239 (base64 of
  that JSON). Written only per chime (`Station.async_set_chime_tone`, `_volume`,
  `_enabled`), as the app's chime screen does after each change of one chime: 6239 is read
  fresh, the chimes the account owns (by serial: T8023 MiniBase Chime, T8024 Repeater,
  T8026 Wi-Fi Doorbell Chime 2, T8028 eufy Doorbell Chime mini; a T8215 leaves out the
  T8028) each keep their stored entry or start as `{enable 0, volume half the range,
  voice_type 0, is_play 0, trigger_type 1}`, the changed chime takes the change
  (`voice_type` 0–9, `volume` 1–26, 1–100 on a T8026 or T8028, `enable`; `is_play` = its
  `enable`), every other entry gets `is_play` 0, stored entries of chimes no longer listed
  are kept first, and every entry goes out in the handler's form (integers, `trigger_type`
  1, the order above). A T8026 or T8028 is written to its repeater first, which the
  library does not send: refused. A T8217 takes at most 7 chimes switched on. When the
  doorbell answers with a receipt only, the write counts once a fresh 6239 holds an entry
  for the chime with the written `enable`, `volume` and `voice_type` (in the handler's
  form; `is_play` is a one-shot the doorbell may clear after playing, and `chime_mac` and
  `trigger_type` are not compared). The read leaves `encrypt_key` out.

## Parameter dump **[verified]**

**Request.** A GCM frame of type `0x044F` on DRW channel 0, subheader
`08 <ctr> FF 08 00 00` (dev_type `0xFF` = station). The plaintext is the fixed 8 bytes:

```
ff 00 00 00 87 03 00 00        # u32le 0xFF, u32le 0x387 (903)
```

Over WebRTC the second value is 933 and the subheader channel 0
([rtc-signaling.md § Station link](rtc-signaling.md#station-link)).

It is a pure read. The station answers the first query of a session. If nothing
arrives within about 2 s, send it again.

**Receipt.** The station first answers on the request channel (0) with one `0x044F`
frame, subheader `08 00 FF 00 01 00`, whose body is 132 zero bytes. It carries the
GCM tag but is not ciphertext — do not try to authenticate it: it is the
[command receipt](#command-receipt-verified) with code 0. **[verified]**

**Response.** One or more `0x044F` frames on DRW channel 2, under either cipher tag.
About 300 params for a station with three sub-devices, about 19 KB in about 23
chunks:

```json
{"params": [{"dev_type": 255, "param_type": 1224, "param_value": "1"},
            {"dev_type": 0,   "param_type": 1101, "param_value": "92"}, ...],
 "db_bypass_str": [{"channel": 2, "device_sn": "<camera>", "param_type": 2730,
                    "param_value": "<base64 of the param's string>"}, ...],
 "main_sw_version": "3.8.7.4", "sec_sw_version": "1.4.0.8", "hb_bind_type": ..., "app_cloud_encrypt": ...}
```

- `param_value` is a **string** (ints as decimal text, some values base64).
- **`db_bypass_str` [verified].** A second list with a paired device's own params, keyed
  by `channel` (and `device_sn`), each value base64 of the param's own string. On a
  HomeBase 3 (fw 3.8.7.4) a paired T8170 (fw 3.3.5.4) has 52 entries here and none of
  them in `params`: among them 2730 and 2731 (streaming and recording quality, base64
  JSON `{"mode_0":{"quality":q},"mode_1":{…},"cur_mode":0}`), 6243 (view mode), 6015,
  6248, 6287. 2730 follows a 1350/2730 write in the next dump. The eufy app reads both
  lists; the library files these under the channel, base64-decoded once, and keeps a
  `params` value of the same id in the same object. The T8160s on that station have no
  entries.
- **Keys the library does not read (library).** Any other top-level key is kept as
  received (`ParamDump.unread`, `ParamDump.received`), logged once per session at INFO
  and listed in `StationSession.unread_dump_keys`; `eufy-security status --received`
  prints the dump's objects as decrypted.
- **Group by `dev_type`.** The same `param_type` appears once per device (three
  batteries, for example), so flattening loses data.
- **A device that is its own station labels its values as it likes.** A T8170 (fw
  3.3.5.4) answers the same query with one frame whose every entry carries `dev_type` 48,
  its cloud `device_type`, guard mode 1224 included, and no 255 block [verified]. A T8442
  (fw 2.1.0.2) labels its one block `1000` instead of its cloud `device_type` 46, a T8026
  `6` instead of 600, and a T8360 sends one object with the labels `0` and `1000`
  [reported]. No label has a meaning of its own there: the eufy app gives a paired device
  the entries on its channel, takes everything left as the station's own, and lets the last
  entry of an id win [declared: eufy app].
- **Filing (library, `params.OwnBlocks`).** On a station whose cloud `parent_sn` is its own
  serial, every label but the channel of a device paired to it is its own (one exception
  below). The values go under 255 and under the device's channel, so the station's and the
  device's readers see the same ones. 255 wins under 255 and any other label under the
  channel; between those others the last entry of an id wins (the app keeps one value, the
  last). A read is complete once a value of its own came under another label than 255 and
  every paired channel has reported; with 255 entries only it waits for the rest as on a hub.
- **A device the list does not name yet (library).** The app knows a newly paired device at
  once, the library up to an hour later. So in one object with a label that is surely the
  station's (255, its cloud `device_type`, or a number no channel can have, such as 1000),
  another number from 0 to 254 that is not the station's own channel keeps its own block; a
  `db_bypass_str` entry on such a channel always does. While that block reports a mode's
  actions, no mode table is written.
- `ParamDump.relabelled` names the labels filed as the device's own that are neither 255 nor
  the cloud `device_type`, and the session logs each once (`parameter block labelled 1000
  filed as the device's own`). A hub's labels are its paired devices' channels, so none of
  this applies to it.
- The dump is complete for the station once `dev_type 255` includes 1224. Keep
  listening about 1 s longer for sub-device blocks — unless every paired channel has
  already reported: on a HomeBase 3 the sub-device blocks ride in the same frame as
  the station's, so a client that knows the paired channels can return at once.
- Diff successive dumps to derive changes. A dump that arrives without a request is
  a parameter-change push ([events.md](events.md)).
- **Completion (library).** A read completes when it returns. A dump nobody asked
  for completes as soon as the station block and every paired channel have arrived,
  else `PARAM_SETTLE` (1 s) after its last frame. Each completion rebuilds
  `Station.state`, and `StationStateChanged` is emitted when it differs from the
  last one emitted.
- **Vanished blocks (library).** Parameters merge across dumps, and a block that
  arrives without some parameter keeps its earlier value (a push may be partial). A
  device block is dropped only when a read that waited for at least every paired
  channel completes without it; a read-back of one channel drops nothing.
- **Sub-device serials (library).** A channel's serial comes from the cloud device
  list only; the dump carries none. A channel the list lacks (a device paired since it
  was fetched) or one two cloud devices claim has no serial.

| param | dev_type | meaning |
|---|---|---|
| 1224 `ALARM_MODE` (app enum `SET_ARMING`) | 255 | **selected guard mode**, 2 = Schedule (see Arming). 1148 is **not** guard mode: it is a sub-device's Custom 1 action mask (eufy app `GET_CUSTOM1_ACTION`). |
| 1151 `GET_ALARM_MODE` | 255 | **effective** mode: equals 1224 except while Schedule is selected |
| 1239 `GET_AWAY_ACTION`, 1225 home, 1148–1150 custom 1–3, 1177 off | sub-device | per-mode action mask of the device; written by `SET_ALL_ACTION` (below) |
| 1166–1170 / 1171–1175 | sub-device | alarm / leaving delay per mode; written by `SET_ALL_ACTION` (below) |
| 1072 | 255 | cross-camera tracking camera selection: base64 JSON list of camera serials; absent = all the station's cameras, unknown serials are ignored **[declared]**. Not the paired-device list |
| 1073 | 255 | cross-camera tracking groups, base64 JSON **[declared]** |
| 1102 `SDINFO`, 1190 eMMC % | 255 | storage. 1189 (app enum `GET_HB_HD_PERSENT`) stays 0 with an internal SSD attached and 6 % used — it does not track that disk; use the storage record ([Storage](#storage-1307-verified)). 1102 is one integer no handler decodes (`StationState.sd_info`) |
| 1135 `GET_TFCARD_STATUS` | 255 | storage status code; `StationState.storage_ok` when the station model's grouping puts it in group 0, the group the app shows as normal ([SD card or eMMC](#a-devices-sd-card-or-emmc-1144-get_sd_info_ext-verified)) |
| 5006–5012 | 255 | subsystem version strings; no vendor code names the subsystems |
| 14000 | 255 | ISO country code |
| 1101 `BATTERY_VALUE` (app enum `GET_BATTERY`), 1138 battery temp | sub-device | battery; 1138 in °C by its range. Some models read the level from other parameters (6001 too) or read some raw values as no level (0 and 255): the model's settings file names them (`battery`, [models-schema.md](../reference/models-schema.md#top-level)) **[declared]**. A lock without a camera reads 6001 first on its own ([locks.md](locks.md#battery-level)). A model whose thing description declares no `battery_value` (a siren, a keypad, most stations) has no level, whatever its block reports: the eufy app shows none **[declared]**. The T8970 siren's 1101 reads as a voltage, 2.56 V + 0.01 V per unit (`battery_voltage`, [reported by users](../reference/hardware-verification.md#reported-by-users)) |
| 1142 `GET_WIFI_RSSI`, 1141 sub-GHz RSSI | sub-device | signal |
| 1113 `GET_IRMODE` | camera | night vision currently on |
| 1191 working days, 1192 PIR count, 1193 record count | camera | the app's power-manager figures since the last USB charge |
| 2111 `BATTERY_STATUS` | camera | charging source: 0/2 not charging, 1 USB, 3 AC, 4 built-in solar, 5 USB + built-in solar, 6 or 8 external panel, 7 or 12 external + built-in (per-model thing descriptions), 20 a connected panel (handler `is_connected_solar_panel`). The app's command table names the id `SUB1G_REP_UNPLUG_POWER_LINE`. Parameter ids and XZYH frame types are separate namespaces: frame type `0x083F` (2111, seen when a session ends, [p2p-transport.md](p2p-transport.md#frame-types)) only shares the number |
| 1309 `SOLAR_INTENSITY` | camera | raw solar input; 0 without light or panel |
| 1509–1513 | sub-device | per-mode siren action (Away, Home, Custom 1–3; named by the app) |
| 1601 `MOTION_SENSOR_BAT_STATE` | motion sensor | low-battery flag (handler `sensor_is_low_power`) |
| 1605 | motion sensor | epoch ms of the last PIR trigger |
| 1609 | motion sensor | raw PIR sensitivity; the handler maps only 0–2 |
| 3100 | camera | 30-day battery history |

Names for every id: `src/eufy_home_security/devices/command_types.py`.

## Event database (1306) **[verified]**

```json
{"account_id": "<owner user id>", "cmd": 1306, "mChannel": 255, "mValue3": 0,
 "payload": {"cmd": 10000, "table": "history_record_info", "transaction": "<ms>",
   "payload": {"count": 100, "device_info": [{"device_sn": "T8160XXXXXXXXXXX"}],
     "start_date": "20260101", "end_date": "20260107", "start_time": "20260101000000",
     "start_id": 0, "end_id": 1, "need_ai": 1, "update_time": 0, "alarm_id": 0,
     "event_type": 0, "detection_type": 0, "ai_type": 0, "flag": 0,
     "res_unzip": 1, "storage_cloud": -1}}}
```

- **`start_id`, `end_id`, `need_ai`, `update_time` and `alarm_id` are mandatory.**
  Without them the station never answers at all, which looks exactly like a rejected
  `account_id`.
- **Query verb.** `10000` returns rows. `10017` (the app's QUERY_LOCAL) answers
  `-6006 ERROR_NO_SUPPORT`. `10006`, `10009` and `10011` answer `SUCCESSFUL` with no
  rows. `10013` returns the per-device event counts and newest still paths.
- `device_info` may list the station serial as well as cameras; the paired serials
  come from the cloud device list.
- **Reply:** `0x051A` with `{"cmd": 10000, "count": n, "data": [...], "mIntRet": 0, "msg": "SUCCESSFUL"}`.
  `data` is the string `"[]"` when empty.
- Row fields include `device_sn`, `start_time`/`end_time` (local-time strings),
  `video_type`, `storage_path` (`.zxvideo`), `thumb_path`, `crop_path`. Rows with
  empty paths are **station** events (arming, alarms). Their details are a JSON
  string in `str_extra` carrying the push `msg_type` ([events.md](events.md)).
- **Station-wide event summary (verb `10013`):** the database request carries
  `{"cmd": 10013, "table": "history_record_info", "transaction": "…"}`, with no
  device or date filter. The `0x051A` reply lists items in `data`, each naming
  `device_sn` (sometimes empty on a standalone T8170), optionally `sensor_id`,
  and a `payload` with `event_count` and `crop_hb3_path`. The count is the
  device's retained history rows of all kinds, including arming and sensor events
  and rows without video; it is not the count of new events. Deletion and
  retention rotation are unverified. `StationSession.async_event_summaries`
  and `Station.async_event_summaries` return every item, with an empty still path
  read as None. The existing single-device summary uses the same parser.
  A reply without rows (`data` empty, null or missing) is not a zero count: the
  database is not ready **[declared: app]**, so the query is resent within its
  timeout. An item without `event_count` counts 0 **[declared: app]**. Non-zero codes
  raise the typed command error; `-1008` means the storage was removed
  **[declared: app]**. On a standalone T8170 this command
  can answer even when the history list does not.
- **History calendar (verb `10008`):** the app sends
  `{"cmd": 10008, "table": "history_record_info", "payload": {"start_date": "YYYYMMDD", "end_date": "YYYYMMDD"}}`
  plus the usual transaction. Both bounds are inclusive. The `0x051A` reply
  echoes the transaction and lists active dates in `data`, as items
  `{"days": "YYYYMMDD", "count": 1}`. The count is an activity flag, not the
  number of recordings. The request names no camera; it describes all history
  rows kept by the station, including days with non-video events.
  The days are the station's own calendar days.
  `Station.async_list_history_dates` returns sorted calendar dates, reads a
  successful reply without dates as none (`data` an empty list, the string
  `"[]"`, empty, null or missing), rejects a reversed range before sending, and
  raises typed errors on rejection or timeout. The library accepts numeric
  transaction echoes and replies without a transaction, as for history pages. An
  unanswered query is resent every two seconds within the timeout, accepting a
  reply to any of the sent transactions. Verified on a HomeBase 3, reported on a
  HomeBase 2; standalone cameras remain declared by the app, not verified.
- **History list (verb `10011`), as the app sends it:** no `device_info`,
  `mChannel` 255, `start_date` = the day, `end_date` = the next day, `count` 30 for the
  first page and 50 for the next, `start_id` 0 and then the previous reply's `end_id`,
  `end_id` 1. The reply (`0x051A`, ECB) names `cmd` 10011, echoes `transaction`, and
  carries `start_id` / `end_id` = the newest and oldest `record_id` of the page. Rows
  come newest first; a page asked from `start_id` repeats that row first. A page
  shorter than `count` is the last. `record_id` is the day (`YYYYMMDD`) followed by a
  five-digit counter.
- **History list for other stations (verb `10017`), as the app sends it [declared: app;
  verified on a HomeBase 2]:** the app sends 10011 to a station of its HomeBase 3 group
  (T8030, T8025, T8040, T8N00, T9000, T7000) and otherwise the station's
  thing-description property `query_event_list_cmd` (declared, 10011, only by those six;
  absent, so the default 10017, for every other model: a HomeBase 2, a Wi-Fi Bridge &
  Doorbell Chime, a standalone camera); any value but 10011 takes the 10017 path. For
  10017 it sends
  `{"table": "history_record_info", "cmd": 10017, "payload": {"count": 20, "start_date",
  "end_date", "start_time": "0", "event_type": 0, "ai_type": 0, "storage_cloud": -1,
  "trigger_type": 0, "detection_type": 0, "flag": 0}}`, station-wide: no
  `device_info`, for its history list and for a single camera's screens alike (a
  camera's events, playback, download). The app asks for every device's rows of the day
  and picks the camera's rows from the answer, newest first by `start_time`; a 10011
  query has no device field either. Its sensor screens (a motion, entry, water or smoke
  sensor's events) send one query on a station outside the HomeBase 3 group, that is a
  10017 station: `"device_info": [{"device_sn": "<the sensor>"}]`, `count` 100,
  `start_date` the first day of the range and `end_date` the day after its last (15 days
  back to today), `start_time` `"0"`, never paged; they add the cloud's event list of the
  sensor to the answer. Whether a 10017 station answers every day of such a range, in
  which order, and whether it honours `count` 100 (a HomeBase 2 was seen to accept 50)
  is unmeasured, so the library does not send that form. A camera-specific listing (the
  session's `device_sn`: `async_list_history` behind `async_list_recordings`, a
  detection's recording match; `async_list_history_by_day` behind
  `async_list_recordings_page`; `async_find_history_record` behind a lookup by `ref`,
  with the ref's camera) and `async_camera_image` name the camera in `device_info` on a
  station with a recorded camera filter, a HomeBase 2 (*Camera filter on a HomeBase 2*
  below). Other camera queries ask station-wide, as the app's camera screens do; a
  sensor's own list under 10017 names it in `device_info`, as the app's sensor screens
  do, and its days are paged like any other day's. 10011 queries and listings without a
  device are station-wide. The library picks the requested device's rows from every
  answer. The cloud's event list is not added. A HomeBase 2 applies a `device_info`
  filter [reported] (fewer pages, [reported by
  users](../reference/hardware-verification.md#reported-by-users)); whether other 10017
  stations do is unmeasured, and the library names no camera there.
- **Stations the app never asks for local events [declared: app]:** a smart safe, a
  smart lock without a camera, a smart drop and a tracker (the generated
  `NO_LOCAL_EVENTS` list, `lists_local_events`); the app shows the cloud's event list
  for them. The library sends them no history query: listing, `async_history_record`
  and `async_find_history_record` raise `UnsupportedError` before anything is sent, as
  `Station.async_history_record` does on a standalone device. Every hub (each kind-station
  product and each station the app addresses as a hub) keeps its list.

  The app pages from the previous page's oldest `start_time`, separators stripped
  (`YYYYMMDDHHMMSS`), with a count of 20 and keeps rows by `record_id`. A strictly older
  cursor can therefore omit unseen recordings tied at the boundary second.
  The library's own paging rule asks from one second after the oldest start (T+1),
  deduping by `record_id`. It retains the logical page size (20 by default) while
  full pages yield new identities. When a full page yields no new identity, it retries
  at the same cursor with the logical size plus the number of known boundary identities
  (also the cursor second's identities when an inclusive cursor has been observed).
  After progress it returns to the logical size. A short page ends the day; a malformed
  full page or a full page that cannot progress ends the day with a WARNING, retaining
  the received rows. A station that silently caps a larger request may still hide rows
  when a same-second crowd fills its capacity. A boundary at 23:59:59 uses the next day's
  `000000` cursor with the original `start_date`; this rollover is tested synthetically,
  not measured on hardware. The overlap rule is based on a contributor's HomeBase 2
  measurements [reported], not an app rule; inclusive cursors and capped responses are
  exercised synthetically. Other 10017 hardware remains unmeasured.

  The app's per-query timeout is the thing
  property `device_query_event_timeout` (default 13 s), `device_query_event_retry_time`
  (default 2) retries; result codes `-1008` (storage removed) and `-118` (no card) mean
  "no database" and end the listing. The library takes the reply like a 10011 page
  naming `cmd` 10017; a HomeBase 2 answered in that shape, paged by `start_time`,
  station-wide ([hardware
  verification](../reference/hardware-verification.md#homebase-2-t8010-main-firmware-3426h-with-t8910-motion-sensor-fw-2011))
  and with `device_info` ([reported by
  users](../reference/hardware-verification.md#reported-by-users)); for every other
  10017 station the reply is declared. `async_list_history` picks the verb by the
  station's model (`history_query_verb`), from generated data: each product's
  `query_event_list_cmd` default and the HomeBase 3 group
  (`devices/_history_verb_data.py`, `scripts/gen_history_verb.py`).
- **One day per query.** Asked with 10011 for day D to day D+1, a HomeBase 3 returned
  only D's rows; asked for D+1 to D+2, or D+1 to D+1, D+1's. Whether it reads only
  `start_date`, or treats `end_date` as exclusive unless it equals `start_date`, is
  open — the app's one-day window satisfies both; a range of more than one day was never
  asked, on either verb. The library therefore asks one day at a time, newest day first,
  and pages each day, a sensor's list included: `async_list_history(start, end,
  count=None, page_size=50)` includes both dates and returns records newest first,
  up to `count`; `async_list_history_by_day` gives each row with the day its query
  named. `before=<record_id>` pages from that row in its day: the day the id carries,
  else `before_day` (a HomeBase 2's sequential ids carry none). Under 10017 the day is
  then paged from its newest row and the rows from that id up are left out.
- **Camera filter on a HomeBase 2 [reported].** The app's camera screens ask
  station-wide on every station. On a HomeBase 2 the library names the camera in
  `device_info` instead, its own choice from a user's benchmark: on a HomeBase 2 with
  seven cameras (firmware not stated), one camera's seven-day listing took 2–7 queries
  and 1.3–4.4 s with the camera named, against 12–72 queries and 8.5–53.4 s
  station-wide, with the same recordings ([reported by
  users](../reference/hardware-verification.md#reported-by-users)). The stations it
  applies to are data (`devices/history_filter.py`, `native_camera_history_filter`). The
  library still picks the camera's rows from every answer. When an answer to a query
  naming a camera carries a row of another device, the library logs a WARNING and from
  then on asks that station's camera queries station-wide, for as long as the station's
  session lives (until the client builds the station again): every day walk naming a
  camera that is still reading starts its day again station-wide at its next page and
  drops the rows it had kept of that day, and a lookup by `ref` that has not found its
  row asks again station-wide. An empty answer, a row without `device_sn` or a failed
  query leaves the filter on. A sensor's list keeps naming the sensor. A HomeBase 3 on
  firmware 3.8.9.4 (one station) showed no such filter: 10011 with `device_info`
  returned the same pages as without, other cameras' and the station's rows included,
  and 10017 got no reply ([hardware
  verification](../reference/hardware-verification.md#homebase-3-t8030-main-firmware-3874-with-eufycam-3-t8160-fw-3430-and-a-t8910));
  the HomeBase 3 group stays station-wide and shares day walks.
- **Shared day walks [declared: app].** The app fetches a station day one fetch at a
  time per station and day: a request for a day whose fetch has not had its first page
  yet, and began less than 8 s ago, is dropped in favour of the running one; a request
  after that starts the fetch over; nothing keeps a fetched day from being fetched again
  (its screens ask on every open, the newest day always anew). The library does the same
  per station session for every request that walks days (`async_list_history`,
  `async_list_history_by_day` and what calls them: recording listings and pages, a
  detection's recording match, `async_camera_image`'s day scan; 10011 and 10017 alike):
  a request for a day whose walk of the same pages (the same verb, page size,
  `device_info`, under 10011 start cursor, and `timeout`) waits for its first page, less
  than `HISTORY_JOIN_WINDOW` (8 s) after it began, reads that walk's pages instead of
  sending its own. A later request walks the day again and the running walk goes on for
  its readers (the app cancels it; the library cannot take the pages from callers
  already reading them). The app's other form, an unconditional restart for the newest
  day, has no counterpart: a joiner before the first page gets the same answer a restart
  would. The walk asks a page when its furthest reader needs it, so each reader still
  stops at its own `count` or `stop`; a request with another `timeout` walks on its own,
  so each request's queries run under its own bound; the walk's error
  (`DeviceTimeoutError`) is raised to every reader, and the next request walks again; a
  cancelled reader leaves the walk to the others, and the last one leaving cancels the
  page still asked. So listings started together under the same `device_info`
  (station-wide, or the same camera on a HomeBase 2) cost one walk per day; a walk
  naming a camera is never shared with a station-wide one. Listings one after another
  cost a walk each, as the app's camera screens do. A lookup by `ref` and
  `async_history_record` ask one page by an id or time cursor, not a day walk, and are
  not shared.
- **Every page carries other tables** in `data` next to the `history_record_info`
  wrapper: the AI crops, relations and head positions of that page's records, and the
  whole `person_basic_info`, `face_feature_info` and `reid_feature_info` libraries
  (hundreds of rows on every page). Only the `history_record_info` wrapper holds
  history rows.
- **A firmware update clears the event database.** An empty result after an update
  is expected, not a query failure.

## Image fetch (1308) **[verified]**

```json
{"account_id": "<owner user id>", "cmd": 1308, "mChannel": 255, "mValue3": 0,
 "payload": [{"file": "/zx/hdd_data0/Camera00/<...>/snapshort.jpg"}]}
```

Reply: `0x051C`, ECB-tagged, `{"file": "<path>", "content": "<base64>"}`. The base64
is **URL-safe** and may be unpadded. Content and formats: [media.md](media.md).

## Storage (1307) **[verified]**

### Which station answers which storage query **[declared: app]**

Each station handler of the app builds its own `get_storage_info` request
(`storage_info.storage_query`, table `STORAGE_QUERY_BY_MODEL`):

| station | query |
|---|---|
| T8030 (HomeBase 3), T8025, T9000, T8N00, T7000 | `1307` / `11001` (this section) |
| T8040 | `1307` / `11020`, the disk list ([below](#disk-list-1307--11020-declared-app)) |
| T8010 (HomeBase 2), listed `main_sw_version` ≥ 3.3.7.7 | `55000` ([below](#homebase-2-storage-55000-declared-app)) |
| T8010 on older firmware, T8001, T8002, T8020, T8023 | `1144` ([below](#a-devices-sd-card-or-emmc-1144-get_sd_info_ext-verified)) |
| T8024 | none |
| a standalone device not listed | `1144`; any other station not listed: `1307` |

Versions compare as the eufy app compares them: dot-separated parts as numbers, a part
that is not a number (`6h`) counting as 0. Sent to a HomeBase 2 or a T8023, the `1307`
query is refused with receipt −1 and no record **[reporter logs]**. The app's request
client waits 30 s for a reply and ends the wait at a non-zero receipt; the library's
`STORAGE_TIMEOUT` is the same.

### The record (1307 / 11001)

The app's HDD screen, reproduced by the library (read-only), with the handler's
parameters:

```json
{"account_id": "<owner user id>", "cmd": 1307, "mChannel": 255, "mValue3": 0,
 "payload": {"cmd": 11001, "version": 0, "mChannel": 255}}
```

A HomeBase 3 answers it as it answers `{"version": 1, "cmd": 11001}` **[verified]**.

Receipt 0, then a `0x0547` in about 0.2 s: `{"cmd": 1307, "payload": {"cmd": 11001,
"mIntRet": 0, "old_storage_label": "", "cur_storage_label": "", "body": {...}}}`.

| `body` field | meaning (all sizes **MiB**) |
|---|---|
| `storage_days`, `storage_events` | days and event records kept |
| `format_transaction`, `format_errcode` | the id of the last format request and its error (0) |
| `hdd_info.device_module`, `serial_number`, `disk_path`, `hdd_type` | the attached disk (`/dev/sda`, a SATA SSD: `hdd_type` 1) |
| `hdd_info.disk_size_1024` | disk size — the app's total (476940 MiB = 465.76 GiB) |
| `hdd_info.disk_size` | nominal size: the label size in GB x 1024 (512000 for this 500 GB disk) |
| `hdd_info.system_size`, `system_size_data` | reserved system areas |
| `hdd_info.video_used`, `video_size` | recordings used / recording capacity |
| `hdd_info.disk_used` | file-system use: `video_used` + about 633 MiB |
| `hdd_info.cur_temperate` | disk temperature, °C |
| `hdd_info.health`, `work_status` | 0 = healthy / idle |
| `hdd_info.parted_status` | 1 ready, **2 formatting** |
| `hdd_info.hdd_label` | file-system label; changes on every format |
| `move_disk_info` | an external disk (empty when none) |
| `emmc_info` | the built-in eMMC: `disk_nominal`, `disk_size`, `system_size`, `disk_used`, `data_used_percent`, `swap_size`, `video_size`, `video_used`, `data_partition_size`, `eol_percent` (wear), `work_status`, `health` |

**The app's "used" figure** is `system_size + system_size_data + video_used`, divided
by 1024 and labelled GB: 8065 + 18819 + 2237 = 29121 MiB → "28.44 GB", and after a
format 26884 MiB → "26.25 GB". Its total is `disk_size_1024 / 1024`.

**Library API.** `await station.async_get_storage()` (or the session's) sends the read
under the command lock and returns a `StorageInfo`; a non-zero `mIntRet` raises
`CommandRejectedError`, a reply without `body` `ProtocolError`, silence
`DeviceTimeoutError` after `STORAGE_TIMEOUT` (30 s). A non-zero command receipt raises
at once (`CommandRejectedError`, `CommandUnsupportedError` for -108). The reply is matched by `cmd` 1307 with inner `cmd` 11001 under
either cipher (a fresh session gets it under ECB). `station.storage` holds the last
record (None until one arrives), and the answer and every unsolicited GCM record —
another client's query, the push after a format — whose parsed value differs from the
last one emit `StorageChanged(station_sn, storage)`.

| `StorageInfo` | from |
|---|---|
| `storage_days`, `storage_events`, `continuous_video_hours` | `storage_days`, `storage_events`, `con_video_hours` |
| `format_transaction`, `format_error` | `format_transaction` (`""` → None), `format_errcode` |
| `disk: DiskInfo \| None` | `hdd_info` |
| `external: DiskInfo \| None` | `move_disk_info` (`disk_path`, `disk_size`, `disk_used` only) |
| `emmc: EmmcInfo \| None` | `emmc_info` |
| `formatting` | any disk formatting |

`DiskInfo` and `EmmcInfo` are both a **`StorageMedium`**: the same fields and derived
figures, so a consumer reads a disk and the eMMC alike. A figure a record does not
carry is None (a disk record has no wear, an eMMC record no temperature, path or
serial). The keys `hdd_info` and `emmc_info` name alike are read by one parser, so a
field one record gains later is not lost.

| `StorageMedium` (MiB unless noted) | `hdd_info` (`DiskInfo`) | `emmc_info` (`EmmcInfo`) |
|---|---|---|
| `size_mib` / `size_gib` | `disk_size_1024` — the app's total | `disk_size` |
| `nominal_size_mib` (the label size in GB x 1024, MiB: 512000 for a 500 GB disk) | `disk_size` | `disk_nominal` |
| `used_mib` / `used_gib` | `system_size + system_size_data + video_used` — the app's "used" | `disk_used` |
| `system_mib` | `system_size + system_size_data` | `system_size` |
| `free_mib` / `free_gib` | `size_mib - used_mib` | same |
| `used_percent` (float) | `used_mib` of `size_mib`, one decimal | `data_used_percent` (the app's and param 1190's figure; 20 against a computed 19.2 on the one station seen), else computed |
| `station_used_percent` | `data_used_percent` if present | `data_used_percent` |
| `recordings_used_mib` / `_gib`, `recordings_capacity_mib` / `_gib` | `video_used`, `video_size` | same |
| `filesystem_used_mib` | `disk_used` | `disk_used` |
| `data_partition_mib`, `swap_mib` | `data_partition_size`, `swap_size` if present | same |
| `wear_percent` | `eol_percent` if present | `eol_percent` (life used, 0-100) |
| `temperature_c` | `cur_temperate` (°C) | `cur_temperate` if present |
| `health` / `healthy`, `work_status` | `health` (the app flags 1, 2, 3 as a fault; `healthy` is False for those), `work_status` (0 idle) | same |
| `status_group`, `state`, `usable` | None: this record carries no such status (nor does `55000`) | same; set only on a `1144` record ([below](#a-devices-sd-card-or-emmc-1144-get_sd_info_ext-verified)) |
| `parted_status`, `ready`, `formatting` | `parted_status` (1 ready, 2 formatting) | same, if present |
| `model`, `disk_type`, `path` | `device_module`, `hdd_type`, `disk_path` | same, if present |
| `serial`, `label` | `serial_number`, `hdd_label` — left out of `repr`; redact them in logs | same, if present |

An external disk (`move_disk_info`) is a `DiskInfo` with `size_mib` = `disk_size` and
`used_mib` = `disk_used`. GiB figures are rounded to two decimals, like the app.

Every field is validated on its own: a missing, non-integer or out-of-range value
(negative sizes, percentages above 100, temperatures outside −40…150 °C) becomes None
and the rest still parses; `used_mib` is None when one of its terms is. **No disk:**
`disk` is None when `hdd_info` is missing or has neither a size nor a device path, and
`external` is None unless `move_disk_info` names a path or a size. That rule follows
the record's shape; a station without an internal disk, and any external disk, have
not been seen.

### Disk list (1307 / 11020) **[declared: app]**

A T8040's handler asks the disk list (`APP_CMD_GET_DISK_INFO`) instead of the record;
with no disk named, as the app's storage screen asks it:

```json
{"account_id": "<owner>", "cmd": 1307, "mChannel": 255, "mValue3": 0,
 "payload": {"cmd": 11020, "version": 0, "body": {}, "transaction": "<request id>"}}
```

in a 1350 frame to the station (header channel 255), as the record's query above.

The answer is a `0x0547` `{"cmd": 1307, "payload": {"cmd": 11020, "code": 0, "body":
{"disks": [...]}}}`, `body` an object or a JSON string. Each `disks` entry describes one
medium with its sizes in **bytes** (`dev_name`, `dev_path`, `serial`, `model`, `type`,
`bus_type`, `capacity_1024`, `capacity_1000`, `used_size`, `available_size`,
`sys_data_size`, `video_data_size`, `temperature`, `label`, `health`, `status`, ...).
`station.async_get_storage()` on a T8040 sends it (the session's `async_get_disk_list()`)
and returns the same `StorageInfo`, sizes turned into MiB (rounded down): the entry whose
`type` is `EMMC` is `emmc`, the first other entry `disk`. `disks: []` is a station
without media (both None); a reply without a `body` raises `ProtocolError` (the app shows
no disk then). An older firmware answers without a `disks` list (or with it null):
`{"totalSpace", "freeSpace", "videoSpace", "sysSpace", "status"}`, sizes in MiB (a number
or a numeric text, at most 2^40 like every size); a positive `totalSpace` is read as the
app maps it, one eMMC with `size_mib` = `totalSpace`, `used_mib` = `totalSpace −
freeSpace` (never below 0), `recordings_used_mib` = `videoSpace`, `system_mib` =
`sysSpace` and `work_status` = `status` (the raw code; the app shows 0 as normal, 1, 4
and 22 as an error). Any other body raises `ProtocolError`, where the app shows no disk.
The app's storage screen shows that first disk when the station works in its single-disk
mode; with several disks it adds them up per work mode (a sum, the smaller of a mirror, a
security / photo split), read with a separate storage-mode query the library does not
send, so a station with several disks reports its first disk only.

| `StorageMedium` field | from a `disks` entry |
|---|---|
| `model`, `path`, `label`, `serial` | `model`, `dev_path`, `label`, `serial` |
| `size_mib` | the total the app's storage screen shows, bytes / 2^20: a disk's `capacity_1000` (its single-disk view), the eMMC's `capacity_1024` (its local card); the screen divides by 2^30 and labels it GB, so `size_gib` is its figure |
| `nominal_size_mib` | `capacity_1000` (the label size in bytes) x 1024 / 10^9: the label size in GB x 1024, as the record's `disk_size` (500e9 → 512000) |
| `used_mib`, `system_mib`, `recordings_used_mib` | `used_size`, `sys_data_size`, `video_data_size` |
| `temperature_c` | `temperature` |

Unknown (None) on this form, as the reply has no counterpart: the record-level
`storage_days`, `storage_events`, `continuous_video_hours`, `format_transaction`,
`format_error`, `body_version` and `external` (a second disk is not reported), and per
medium `disk_type`, `health`, `work_status` and `parted_status` (the entry's type,
health and status are texts the library does not grade), `wear_percent`,
`station_used_percent`, `recordings_capacity_mib`, `filesystem_used_mib`,
`data_partition_mib`, `swap_mib` and `status_group`; so `healthy`, `formatting` and
`ready` read None. A non-zero `code` raises `CommandRejectedError`, a reply without a
`body` `ProtocolError`, silence `DeviceTimeoutError` after `STORAGE_TIMEOUT`, as for the
record. Not verified on hardware.

### HomeBase 2 storage (55000) **[declared: app]**

A HomeBase 2 from firmware 3.3.7.7 is asked `APP_CMD_GET_HUB_STORAGE_INFO` (55000):

```json
{"account_id": "<owner user id>", "cmd": 55000, "mChannel": 255, "mValue3": 0,
 "payload": {"account_id": "<owner user id>", "type": 1, "value": 0}}
```

The answer is a `0x0547`:
`{"cmd": 55000, "hdd_exist": 1, "emmc_status": 0, "usb_status": 0, "payload":
{"emmc_total", "emmc_free", "hdd_total", "hdd_free"}}`. The sizes are numbers in **MB**
(the app shows them as MB, or ÷1000 as GB). The app shows a medium whose status is 1 or
26 as empty (free = total) and a disk only when `hdd_exist` is 1.

These statuses are not grouped like the `1144` status: the app reads `emmc_status` and
`usb_status` only as empty (1 or 26) or not, and its storage summary for this record
says "no storage" when both totals are 0 and "normal" otherwise, without reading either
status. The codes are not the `1144` codes (there 1 and 26 fall into group 10), so the
library gives this record no `status_group`, `state` or `usable` (None); `work_status`
keeps the raw code.

**Library API.** `station.async_get_storage()` sends it on such a station
(`session.async_get_hub_storage()`), and returns a `StorageInfo` with `emmc` and, when
`hdd_total` > 0 and `hdd_exist` is 1 (or absent), `disk`: `size_mib` = total, `used_mib`
= total − free (0 for status 1 or 26), `work_status` = `emmc_status` / `usb_status`.
The sizes keep the station's MB in the `*_mib` fields, as the `1144` figures do. Not
verified on hardware: the reply's exact layout comes from the app's parser.

### A device's SD card or eMMC (1144 `GET_SD_INFO_EXT`) **[verified]**

A standalone camera (a T8170, a T817L) does not answer the HomeBase storage record (1307 /
11001). Its handler's `get_storage_info` recipe resolves, for a non-station device, to
a bare **`GET_SD_INFO_EXT`** command (app enum `SDINFO_EX`) — an XZYH frame of type **1144 (`0x0478`)** with an empty
body (`msgType 10`, no JSON). The camera answers with a frame
of the **same type on channel 0**, GCM-tagged but **clear** (like a command receipt),
whose 12-byte body is three little-endian `int32`:

| offset | `int32` | meaning |
|---|---|---|
| 0 | status | the medium's status code, grouped as below |
| 4 | total | total size; 0 when the device reports no size (no card) |
| 8 | free | free size |

The app reads the status through a grouping table in each product's handler
**[declared: app]**: each code falls into a display group, a code the table does not
list into group 1. The groups whose meaning the app names are 0 (in use, no prompt), 2
(its "no SD card" prompt) and 4 (its "SD card corrupted" prompt); the others are not
normal, their meaning is not named here. The tables differ between products, so the
library groups each device's status by its own model's table, generated from the
model's handler into its settings file (`sd_status_groups`,
[models-schema.md](../reference/models-schema.md);
`devices.model_settings.sd_status_groups`), which says which of these applies:

- **A table read from the answer** (`from` `answer`): the handler's parse of the answer
  groups its status. The tables differ in a few codes: the T8170 groups 30 as 0 and
  leaves 33 out (group 1), the T8030 groups 33 as 22, the T8115 leaves 29, 30, 31 and 33
  out.
- **The status parameter in place of the answer's status** (`param`, e.g. on the
  T8600): whenever the device lists `1135` (`APP_CMD_GET_TFCARD_STATUS`) with a value,
  that value is grouped instead (an empty value keeps the answer's status; a value that
  is no decimal code falls to group 1). The library does the same with the device's
  parameters as last reported (the station's over the cloud's copy), and groups the
  answer's status while the device reports none.
- **A table read from the status property** (`from` `status_property`, e.g. on the
  T8160): the handler's parse of this answer reads no status (it reads a field the
  answer does not carry, or there is no parse of it), so the app shows group 1 for
  every answer. The library groups the status by the table the same handler applies to
  the device's status parameter (`1135`), the library's choice: a group that ignores
  the status would report every card as not usable.
- **No table** (no settings file, or a handler that reads no status anywhere, e.g. a
  smart lock): the library's own table (`sd_status_group`, `SD_STATUS_GROUPS`), the
  union of the products' tables, below; the library's choice.

`StationState.storage_ok` groups the station's status parameter (`1135`) by the same
table of the station's model (loaded with its settings, `Station.async_load_settings`;
the library's table until then): normal is group 0.

The library's table:

| group | status codes |
|---|---|
| 0 | 0, 25, 30 |
| 1 | 27, 28, and every code not listed |
| 2 | 4, 31 |
| 4 | 22 |
| 6 | 11 |
| 7 | 5, 6 |
| 8 | 2, 3 |
| 9 | 7, 14, 16, 17, 23 |
| 10 | 1, 9, 10, 12, 19, 20, 26 |
| 11 | 15 |
| 12 | 13, 18, 21 |
| 13 | 8 |
| 18 | 29 |
| 22 | 33 |

The app formats the sizes as **MB** (base 1000, `< 1000` → "MB", else ÷1000 → "GB") and
takes used as `total − free` (this query carries no system-reserve figure). So for the
eMMC, used% = `(total − free) / total`. **Verified** on a T8170: the
reply body was `00000000 e41b0000 c41b0000` = `[0, 7140, 7108]` (a ~7.14 GB eMMC, 32 MB
= 0.4 % used); sent as a plain `1307` command object instead the camera answered receipt
code −1. The field order is by observation (free never exceeds total, so with status 0
`[status, total, free]` is the only consistent reading of `[0, 7140, 7108]`). A T817L
(microSD, no eMMC) answered every query within ~10 ms with `[4, 0, 0]`: status 4, group 2,
no size **[verified: the answer; the card's state not checked]**.

The app sends the same query to an older HomeBase 2 and to the T8001, T8002, T8020 and
T8023 (see the table above); its layout there is not verified.

**Library API.** On a standalone camera and those stations `station.async_get_storage()` sends this query
instead (`session.async_get_sd_info()`): a bare `1144` frame, its answer bound by frame
type on channel 0 and parsed from the 12-byte body. Any 12-byte answer is final,
whatever its content (`[0, 0, 0]` included: `state` `normal`, `usable` False); a frame
with a shorter body is not an answer. The answer is the command's data, not a command
result: it is not counted in `SessionStats.receipts_by_code`, as the eufy app reads it
with this command's own reader. Unanswered, the query is resent every 2 s
(`SD_INFO_RESEND`) and raises `DeviceTimeoutError("no SDINFO_EX answer within 15s")`
after `SD_INFO_TIMEOUT`. It returns a `StorageInfo` with only `emmc` set: an `EmmcInfo`
(`size_mib` = total, `used_mib` = `total − free`, `work_status` = the raw status code,
`status_group` = its group in the model's table, above), whose `used_percent` is the
figure the eMMC diagnostic shows. `state` names the group (`MediumState`: `normal`,
`no_card`, `corrupted`, or `other`), and `usable` is True only for group 0 with a size.
A total of 0 or less leaves the sizes and `used_percent` None and `usable` False; a
status that is not normal with a size keeps its figures (`[22, 8000, 3000]`: 62.5 %
used, `usable` False). `status_group`, `state` and `usable` are None on the `1307` and
`55000` records. It
is kept as `station.storage` and emits `StorageChanged` like the HomeBase record. The
passive `emmc_used_percent` state field is HomeBase param 1190 (`GET_HB_EMMC_PERSENT`)
only; a standalone camera has no such param, so read its eMMC use from `storage.emmc`.

**Format** (a destructive write, verified once from the app):

```json
{"cmd": 1307, "payload": {"cmd": 11003, "version": 0,
 "body": {"media_type": "hdd", "transaction": "<id>"}}}
```

The station answers after about 4 s with `{"cmd": 1307, "payload": {"cmd": 11003,
"old_storage_label": "<label>", "cur_storage_label": "", "body": {"media_type": "hdd"}}}`.
The storage record then shows `format_transaction` = the request's id and
`parted_status` 2; about 60 s later `parted_status` 1, a new `hdd_label`,
`video_used` 0, and fewer `storage_events`. The station **pushes** that final record to
every open session unasked.

`1082` (`NOTIFY_MIGRATION_STATUS`, payload `{}`) is sent by the same screen and
answers `{"devices": [], "code": 0, "HB3SN": "<station>", "DID": "", "SN": "", "type": 0}`.

Replies to one client's storage and 1082 requests reach **every** session on the
station, so a passive session sees another client's queries.

## Mode actions, delays and schedule (app writes) **[verified]**

Captured from the eufy app. These travel as GCM frames whose **frame type
is the command id** with a JSON body — not as a command object — and each is answered
by a receipt (code 0) and no `0x0547`.

**`SET_ALL_ACTION` (1255, frame `0x04E7`)** replaces one mode's whole action table:

```json
{"account_id": "<owner>", "mode_id": 1,
 "devices": [{"device_channel": 16, "action": 0}, {"device_channel": 1, "action": 1}, {"device_channel": 0, "action": 1}],
 "count_down_alarm": {"channel_list": [1, 0], "delay_time": 30},
 "count_down_arm": {"channel_list": [1], "delay_time": 30},
 "siren_sensor_action": [{"device_channel": 16, "action": 0}, ...]}
```

- `mode_id` is the guard-mode code: 0 Away, 1 Home, 3/4/5 Custom 1–3 **[app]**.
  `devices[].action` lands in the device's per-mode action param
  (1239 for Away). `delay_time` lands in the alarm delay
  (1166–1170) of every channel in `count_down_alarm.channel_list` and the leaving
  delay (1171–1175) of every channel in `count_down_arm.channel_list`; other channels
  keep theirs.
- **`action` is a bitmask** (the app's constants), stored per device per
  mode in 1239 (Away), 1225 (Home), 1148–1150 (Custom 1–3):

  | bit | app name | meaning |
  |---|---|---|
  | 1 | `BIT_RECORD` | record video |
  | 2 | `BIT_ALARM` | the camera's own siren ("sound alarm") |
  | 4 | `BIT_STATION_ALARM` | the HomeBase alarm |
  | 8 | `BIT_NOTIFICATION` | push notification: the device's detection pushes leave the station in this mode (below) |
  | 16, 256 | `BIT_PRAVACY_ON`, `BIT_PRIVACY_ON_NEW` | privacy (camera off in this mode) |
  | 32 | `BIT_MOTION_SENSOR_RESPOND` | respond to the motion sensor |
  | 64 | `BIT_REPORT_MONITOR_CENTER` | report to professional monitoring |
  | 128 | `BIT_LIGHT_ALARM` | light alarm |

  **[verified]** against the station: a camera at 143 (record, notify, camera siren,
  HomeBase alarm, light) raised the camera siren (`0x04B2`), the HomeBase tone
  (`0x04B1`) and its light (`0x0578`) when it triggered in Away, while a camera at 9
  (record, notify) raised nothing. Its bit names are **[app]**.

  Not every device gets every bit as a switch: the eufy app offers the light alarm (128)
  to some cameras only and fewer bits to doorbells and sensors **[app]**. Its per-station
  mode editor decides a camera's light alarm by the cloud `device_type` first (none for 1,
  8, 9, 14 and 15; shown for 19, 23, 24, 26, 49, 301-303 and 311), then by the camera's
  serial: its serial conditions in order, by prefix and, for a few products, by a
  character of the serial (a eufyCam C35 or C37 shows it or not by its seventh character);
  a camera no condition names gets none. The conditions' serials and cloud types are
  generated from the app (`devices.app_models.APP_MODE_EDITOR_SERIALS` and
  `APP_MODE_EDITOR_TYPES`); their order is the library's, and the generator refuses an app
  build whose mode editor branches differently. `devices.settings.mode_action_flags` names
  the bits of each device the same way when it is given the device's serial, as the
  station's writes do; without a serial, or for the serial of a product the generated app
  data does not know (a newer product), it names the light alarm on every camera outside
  the type list. A bit it does not name stays as reported on every write.

  A station can report the mask as a signed byte: on a HomeBase 2 a camera's Home action
  was reported as -119, the byte of 137 (record, notification, light alarm) ([reported by
  users](../reference/hardware-verification.md#reported-by-users)). The eufy app tests
  the bits of the value as reported. The library reads -128..-2 as the unsigned byte
  (value + 256), so it writes 137 back, and a read-back of the same byte in either form
  confirms a write. It refuses -1, which the eufy app reads as no value, a value below
  -128 and one that is not an integer. The app's test of a negative value also finds bit
  256 (`BIT_PRIVACY_ON_NEW`) set, a bit no device's action flags name, which the library
  reads clear: a byte does not carry it. Delays stay non-negative integers.
- **Notification (8) gates the detection pushes [observed: HomeBase 3].** The bit is
  the device's Notification switch in the eufy app's mode editor **[declared: app]**.
  While a mode was in force, the station sent a device's detection pushes (the P2P
  `2037` push and the cloud push alike) only when that device's action for the mode had
  bit 8; with it clear the device still recorded, and nothing was pushed. Observed
  read-only on a HomeBase 3 with two eufyCam 3 (12 of 12 records pushed in a mode at 9,
  none of 214 in a mode at 1) and reported on a second HomeBase 3 with an indoor and a
  battery camera (pushes, P2P included, only after bit 8 was set); not checked by
  toggling the bit. A device a mode's table does not list reads as on, as the eufy app
  reads it **[declared: app]**. Off and Disarmed read the Disarmed table (1177 on
  HomeBase 3, 61306 on pro-alarm models). `Station.detection_delivery` reports it per
  device.
- The table carries every device of the mode, so a client must write back the other
  devices' current actions and the delays unchanged.
- Which bits a device has depends on its type **[app]**: a camera
  (eufyCam 3 is type 19) gets record, notification, camera siren, HomeBase alarm and
  light; a motion sensor (type 10) notification, HomeBase alarm and respond (32); every
  device the monitoring-centre report (64). The privacy bits belong to indoor cameras.
- **A camera or doorbell that is its own station** (no HomeBase) takes the same body with
  its own entry alone, on its own channel (0) **[declared: app; not seen accepted by a
  camera]**. It stores the masks in its own 1239/1225/1148–1150. Record (1) and
  notification (8) mean the same there; the other bits do not: there is no HomeBase alarm,
  the camera's own alarm is bit 4 (bit 2 on some indoor cameras) and the light alarm bit
  32. The app offers no entry or exit delay on it. The library names `record` and
  `notification` there (`mode_action_flags(..., own_station=True)`), keeps every other bit
  as read and refuses the other flags and the delays; the products it writes to are in
  [devices.md](../reference/devices.md#per-mode-actions-of-a-camera-that-is-its-own-station).
  Those the app reaches only over WebRTC are not among them. All a camera on its own reports
  is one device's, so any frame of its dump, or a push, looks like a whole answer: before a
  write the library waits up to a second for the mode's four parameters (action, both
  delays, siren trigger). It refuses the write when an action the camera reported before
  does not come, or when a delay or the siren trigger does not come that an earlier read or
  the cloud's copy has on. The delays go back as reported; one that no copy has on goes out
  as 0. Some cameras never report the action, and only the device list's `params` have it:
  the library then fetches that list right before the write, starts from the action, delays
  and siren trigger there, takes the camera's zero receipt as the confirmation where no dump
  carries the action, and fetches the list again. It sends nothing without a fresh record of
  the camera, with a siren trigger on, or while the list lacks a delay or siren trigger it
  had on before.
- The delay ids run Home first: alarm 1166 Home, 1167 Away, 1168–1170 Custom 1–3;
  leaving 1171 Home, 1172 Away, 1173–1175 Custom 1–3 **[app]**.
  The app reads a count-down back from the dump as "the channels whose delay for this
  mode is non-zero, at that value", so a delay is **one value per mode**, switched on
  per device.
- `siren_sensor_action` **[app]**: per trigger device, a bitmask of the paired siren
  accessories its trigger sounds in this mode: bit = the siren's channel − 32 on a
  HomeBase 2, − 16 on other stations (a siren on channel 36 of a HomeBase 2 is bit 4,
  value 16); 0 when it sounds none, and all 0 on a station without a siren. The station
  stores each device's mask per mode in that device's params 1509 Away, 1510 Home and
  1511–1513 Custom 1–3, read back as its per-mode siren action (the HomeBase 2 reading
  is [reported by users](../reference/hardware-verification.md#reported-by-users)).
- 1157–1161 (`ARM_DELAY_*`, not in the parameter dump) are, to the app, a base64 JSON
  copy of each mode's table, not a number.
- **The body is the same on every model [app]**; models differ in where the station's
  copy of the table lives after the write (`mode_table_storage`):

  | layout | models | the mode's table after a 1255 |
  |---|---|---|
  | `ACTION_PARAMS` | T8001, T8002, T8010, T8025, a camera or doorbell that is its own station | each device's per-mode params (actions 1239/1225/1148–1150, delays 1166–1175); for some cameras on their own only in the cloud's copy |
  | `HB3_TABLES` | T8030 | the devices' params, and the whole table in 1158 Away, 1157 Home, 1159–1161 Custom 1–3, 1177 Disarmed |
  | `PRO_ALARM` | T8020, T8023, T8024, T8026 (and the T8N00/T9000, not supported) | the devices' params, and the whole table in 61301 Away, 61300 Home, 61307–61309 Custom 1–3, 61306 Disarmed |

  The eufy app reads the `PRO_ALARM` models' tables from the devices' params; the
  library does the same and falls back to the stored copy where no device reports the
  mode (see [Station configuration params](#station-configuration-params-app)).
- 1177 (`GET_OFF_ACTION`) is the Off mode's action param; the Off mode has no delay ids
  and the library writes no table for it.

**Library write path [verified].** A mode-table setting (the
`camera_action_<mode>`, `doorbell_action_<mode>`, `sensor_action_<mode>`,
`alarm_delay_<mode>` and `leaving_delay_<mode>` settings) is written by
`Station.async_set_setting` / `async_set_mode_action`, never as a frame of its own:

1. Read a fresh parameter dump that includes every paired channel; a paired channel
   missing from it refuses the write (a table without it would drop it).
2. Build the mode's table from it (`p2p.mode_actions.mode_table_from_params`): every
   sub-device block that reports the mode's action param is a device of the table;
   an unreported delay counts as 0. On a `PRO_ALARM` model whose devices report none,
   the table is the station's stored copy (61300–61309: the dump, else the library's own
   last write, else the cloud list); with neither, the write is refused.
3. Apply the one change. An action replaces that device's mask (named flags only
   change their bit). A delay follows the one-value-per-mode rule: **non-zero** sets the
   value on the target **and on every device whose delay for that mode is already on**
   (the count-down lists them all); **zero** turns the target off and leaves the others.
   When no device keeps it on, the target is listed with `delay_time` 0 so the station
   writes the 0; otherwise the target is left out of the list, and the station writes 0
   into every device of the table that the list leaves out [verified].
4. Refuse before sending (`UnsupportedError`) when the setting does not apply to the
   target's device kind, when a device of the table is of a kind without catalogued
   actions (not a camera, doorbell or sensor; it may be a siren accessory: the library
   always sends `siren_sensor_action` 0 and would clear its triggers), or when the
   count-down the table must carry unchanged has devices at different non-zero values
   (one table cannot carry two).
5. Send it (`StationSession.async_set_mode_table`, frame type 1255, no resend). A
   non-zero receipt raises `CommandRejectedError`; a zero receipt is not success: every
   action and every listed or turned-off delay is read back, and a value that does not
   hold after three reads raises `CommandNotAppliedError`. A table built from a stored
   copy is confirmed against that param instead: a fresh dump carrying it must hold the
   table; where the dump lacks it, the zero receipt confirms the write and the sent body
   (base64) is filed as the param's value until the cloud's copy changes. A stored copy
   that names a siren-accessory trigger (`siren_sensor_action` non-zero) refuses the write.

The library's 1255 write is proven on a HomeBase 3 with two eufyCam 3 and a motion
sensor: every delay of Home, Away and Custom 1 on a camera and the Home delays on the
sensor were written, read back from an independent dump and restored, each moving only
its own parameter; the one-value-per-mode rule held with two devices; action masks were
written and restored on a camera and the sensor. The delays are proven for those
modes; Custom 2 and 3 (no table on this station) are not, and the action flag names
come from the app and are unproven. See the verification log's mode-table row.

**`SET_JSON_SCHEDULE` (1254, frame `0x04E6`)** replaces the whole weekly schedule:

```json
{"account_id": "<owner>",
 "schedules": [{"week": 1, "start_h": 7, "start_m": 50, "end_h": 17, "end_m": 10, "mode_id": 3}, ...]}
```

`week` 0–6, one row per slot, slots covering each day. Every edit in the app resends
the full table (27 rows for a Monday–Friday three-slot plan), so a delete that picks
the wrong row silently drops it. Selecting the schedule sets param 1224 to 2.

**Hub speaker volume (1235, frame `0x04D3`)**: 132-byte body `u32le value ‖
char[128] owner account id`. The app's slider maximum sent 26.

**Hub alarm tone (1281)**: a command object `{"type": <n>}`.

**Stop the alarm (1202, frame `0x04B2`)**: an 8-byte body `u32le 1, u32le 0`. The
app sends it from the live view it opens on an alarm; the station stops the siren and
light and reports `0x04B1` = `[16, 0]` on channel 255 ([events.md](events.md#alarm-over-p2p)).

## Station actions **[verified: T8030; declared: app]**

Explicit calls, not settings (`Station.async_restart`, `async_trigger_alarm`,
`async_stop_alarm`). Per-model support and the restart request come from
`devices/station_config_support.py` (`config_support`, `restart_command`); a model graded
*unknown* there is refused before anything is sent. All three are verified on a HomeBase 3
(T8030) and declared on the other models.

| action | wire | success |
|---|---|---|
| restart | ECB station scalar 1034 (`HUB_REBOOT`), value 0, header channel 255 | the 1034 result frame with code 0; the station then drops the session while it boots |
| sound the alarm | command object cmd 1201 (`SET_TONE_FILE`), `mChannel` 0, payload `{"time_out": 30, "user_name": <name>}` | a `0x0547` reply naming 1201 with code 0, or an alarm-tone frame (`0x04B1`) after the send showing the siren on |
| stop the alarm | the same with `"time_out": 0` | as sound, the alarm-tone frame showing the siren ended |

`time_out` is the siren's duration in seconds; the app sounds it for 30
(`SOUND_ALARM_SECONDS`). The station also reports the siren in its `0x04B1` alarm frames
([events.md](events.md#alarm-over-p2p)); a HomeBase 3 acknowledges 1201 without a reply,
so that frame is its answer. A reply with a non-zero code is a rejection; an ACK without
a reply (or, for the siren, the frame) is not success. The models per action are in
[devices.md § Station configuration](../reference/devices.md#station-configuration).

## Device siren **[declared: app]**

A device's own siren or light (`Station.async_trigger_device_alarm`,
`async_stop_device_alarm`, choices from `device_alarms`) is sent as the model's handler
sends the thing-model property `set_alarm_type`, per connect type
(`devices/_device_alarm_data.py`, generated by `scripts/gen_device_alarm.py`). Where the
thing description has a `set_alarm_type__v<n>` whose `read_conditions` pass for the
device's station (a `parent_sn` pattern), the app reads that one. The choices are the
property's enum without the HomeBase-alarm choice (3): 0 sound only, 1 light only, 2
sound and light; the default is the enum's default. Choices whose start and stop requests
are the same are one choice on the wire. The app lists each of them; the library offers
one: the default where it is among them, else the first.

Each model's handler picks the command per request and per connect type: the start
and the stop of one choice may use different commands (a standalone camera that starts
with 1201 and stops with 1202), and a device behind a station may use 1201. A request is
confirmed by the command it was sent with:

| request command | wire | success |
|---|---|---|
| 1202 (`SET_DEVS_TONE_FILE`) | command object cmd 1202, `mChannel` = the device's channel, payload `{"channel": <ch>, "type": <t>, "time_out": 30, "user_name": <name>}`; stop: `time_out` 0 (and the handler's stop `type`) | a `0x0547` reply naming 1202 with code 0, or a device-siren frame (`0x04B2`) on that channel after the send reading on for a start, off for a stop ([alarm over P2P](events.md#alarm-over-p2p)) |
| 1201 (`SET_TONE_FILE`) | cmd 1201 with the handler's payload, `mChannel` = the device's channel (0 for a HomeBase's own siren) | a `0x0547` reply naming 1201 with code 0, or an alarm-tone frame on any channel after the send showing the alarm on or ended, as [sound the alarm](#station-actions-verified-t8030-declared-app) |
| an accessory's 1826 (`SIREN_SENSOR_ALARM_TEST`); stop 1871 (`SIREN_SENSOR_MANUAL_STOP_ALARM`) or 61017 (`DEV_SIREN_STOP_ALARM`) | the command as a 1350 write, `mChannel` and the frame's channel byte = the device's channel, payload = the handler's params (`{}`) plus `transaction`, and no top-level `transaction`: `{"account_id": <owner>, "cmd": 1826, "mChannel": <ch>, "mValue3": 0, "payload": {"transaction": "<ms>"}}` | the app's result for this request: receipt code 0 (`DELIVERED`); a `0x0547` reply naming the command with code 0, or a device-siren frame on that channel in the asked state, arriving before the receipt: `APPLIED` |

A device-siren frame confirms a 1202 request as the device's state reads it ([device
alarm state](events.md#device-alarm-state), `AlarmFrame.state`): on a camera's channel by
its time left too, so `[10, 0]` and `[16, 5]` confirm nothing; on the channel of a model
the app files under its Sensor category (the T870G sensor) by its type alone, so
`[10, 0]` confirms a start and `[16, 5]` a stop, as either sets the state.

A HomeBase's own serial offers sound only where the app's three choices all send the
same station siren request (the T8025, T8030 and T8040); it is the station siren of
[sound the alarm](#station-actions-verified-t8030-declared-app), refused where that is.
A siren accessory whose handler sends the same alarm test for sound, light and both (the
T8970, T90R0, T90G0 and T90S0) offers sound only as well: the app lists sound, light and
both; the library offers one.

`type` is the handler's per-choice alarm type (10 sound, 22 light, 23 sound and light on
most models; 4 on some). A handler 1350 wrapper is sent as its sub-command, as every
1350 write, whatever the command; a handler may name only 1201 and 1202 without the
wrapper, and the generator fails on any other request form. A choice whose start
request equals its stop request (a flood sensor whose handler sends its manual stop,
1872, either way) starts nothing and is not listed.

Accessories start with 1826 and stop as their handlers do, behind every station kind:
the T8970 siren and the T8920 water and freeze sensor with 1871; the T90R0 indoor siren,
the T90G0 glass-break sensor and the T90S0 smoke sensor with 61017. The class is read from
the data: a device whose start requests use neither 1201 nor 1202
(`DeviceAlarms.alarm_test`; per device as the station reaches it,
`Station.device_alarm_test`).

**The accessory alarm is the app's alarm test**, a short sound of the accessory alone
(about 5-6 s; the station ends it by itself and reports a device-siren frame `(0, 0)` on
the accessory's channel, the test ended). No duration is sent, and the app and the library
send it once. Its stop (1871 or 61017, on the accessory's channel) ends only that test. An
alarm the station runs (the HomeBase's alarm, a camera's alarm, a mode's or an
automation's alarm) is ended by `Station.async_stop_alarm` (1201 with `time_out` 0), by
the camera's own stop (`async_stop_device_alarm` on the camera: 1202 with `time_out` 0 on
its channel), or by a mode change; never by an accessory's stop.

**Result.** The app completes these requests on the station's receipt: receipt code 0 is
the app's result for this request; on a GCM session only a receipt that names the
accessory's channel in its subheader byte 2 counts ([command
receipt](#command-receipt-verified)). The library returns it as `DELIVERED` (the station
took the test; its sound is not confirmed by a frame) at once, a departure from "an ACK is
never success" made for these requests only; a receipt with a non-zero code raises as
every command's does (`CommandRejectedError`, -108 `CommandUnsupportedError`), and an ACK
without a receipt raises `CommandNotAppliedError`. A `0x0547` reply or a device-siren
frame in the asked state that arrives before the receipt returns `APPLIED`; such a
`0x0547` sets the test's state as the receipt would. `device_alarm_on` reads the test on
from the start's receipt until the station's off frame on that channel, the stop's
receipt, or `ALARM_TEST_EXPIRY_S` (15 s), also when the call is cancelled after the
receipt; `DeviceAlarmChanged` marks these changes `alarm_test`. A state a siren frame set
(an automation's alarm on the accessory, reported with no time left and read by its
type, [events.md § Device alarm state](events.md#device-alarm-state); a mode's alarm,
type 58 in the app, is read the same way) stays with
the frames: a test start keeps its countdown, and the stop's receipt leaves it on until
the station's off frame on that channel. A siren frame on during a running test takes
the state over the same way, announced by a `DeviceAlarmChanged` that stays on with
`alarm_test` False.

A contributor reported on a HomeBase 2 (T8010) with a T8970 that 1826 sounds one short
alarm test and 1871 stops a sounding test, both on the siren's channel, each answered with
receipt 0 and no `0x0547`, and the off frame `(0, 0)` on the siren's channel after the test
([reported by users](../reference/hardware-verification.md#reported-by-users), not
verified by us). Other stations and the other accessories: not verified on hardware. A log
of a trigger and a stop with wire dumps shows what a station sends (the CLI's
`eufy-security -vv --wire device-alarm trigger --device SN`, then `stop`;
[debug logging](../how-to/debug-logging.md#wire-dumps), [CLI](../reference/cli.md)).

**Managed alarm (library, opt-in).** The station has no sustained alarm for these
accessories. `Station.async_start_managed_alarm(device_sn, duration, interval=3.0)`
repeats the alarm test: the same start request every `interval` seconds (1.5 to 10;
`MANAGED_ALARM_INTERVAL_S`, `MANAGED_ALARM_MIN_INTERVAL_S`,
`MANAGED_ALARM_MAX_INTERVAL_S`) counted from the first start by the clock, while
`duration` (at most `MANAGED_ALARM_MAX_DURATION_S`, 180 s) runs, then the stop request
once at its end. The duration is a hard bound: no start goes out after it, a start still
waiting for its result then is given up, and a start time that a slow start ran past is
skipped, not sent late. No other request is sent and no new form: each is the alarm test's
own, with its result rule above, one at a time. It is offered wherever
`Station.device_alarm_test` is True. A start that fails (a non-zero receipt, no receipt,
no ACK) or a session that goes down ends it with one stop tried; nothing is resent after a
reconnect. A user reported on a HomeBase 2 with a T8970
that starts at spacings of 1.5 to 6 s were each answered with receipt 0, that the sound
had audible gaps at every spacing (2 s worse than 3 s), that a start during a running
test was followed by no off frame, and that the final stop cut the sound and was followed
by the off frame `(0, 0)` within about 1.3 s ([reported by
users](../reference/hardware-verification.md#reported-by-users), not verified by us).

## Station configuration params **[app]**

A station keeps its mode list, schedule, stored mode tables and cross-camera tracking
choice as parameters whose value is the base64 of a compact JSON document. On a
HomeBase 3 the cloud device list carries 1254, 1256 and 1157–1159, and the parameter
dump carries 1072, 1073 and 1257 (shapes seen on hardware).
Codec: `p2p/station_config_codecs.py` (pure); absent or blank means "not set".

| param | holds | JSON |
|---|---|---|
| 1256 `SET_CUSTOM_MODE` | the mode list | `{"account_id", "mode_id", "modes": [{"detail", "iconType", "mode", "mode_action", "title"}], "operate_type"}` |
| 1254 `SET_JSON_SCHEDULE` | the weekly schedule | `{"account_id", "schedules": [{"end_h", "end_m", "mode_id", "start_h", "start_m", "week"}]}` |
| 1257 `SET_SCHEDULE_DEFAULT` | the mode outside every slot | a plain integer, not base64 |
| 1157 Home, 1158 Away, 1159–1161 Custom 1–3, 1177 Disarmed | a mode's whole action table (HomeBase 3) | the 1255 body above |
| 61300 Home, 61301 Away, 61307–61309 Custom 1–3, 61306 Disarmed | a mode's whole action table (pro-alarm models: T8020, T8023, T8024, T8026, T8N00, T9000) | the 1255 body above, as sent |
| 1072 | cameras chosen for cross-camera tracking | `["<serial>", ...]`; absent = every camera of the station |
| 1073 | cross-camera tracking groups | `[{"value": ["<serial>", ...]}, ...]` |

**Mode list (1256).** Home (1), Away (0) and Disarmed (63) always exist and the app
shows them as "Home", "Away" and "Disarmed" whatever the list says; Custom 1–3 (3, 4,
5) exist only when listed, under their `title`; an entry for Off (6) makes the app offer Off,
and a write keeps it. A write is a frame of type 1256 whose
body is the same document, stored as-is: `operate_type` 100 adds (the list with the new
entry), 101 deletes (the list without the mode), 102 modifies (the list with the entry
changed); `mode_id` names the mode concerned. The written list never carries Disarmed.
An added entry has `mode_action` = `mode << 24 | 9` (record and notification) and
`detail` "" unless given. The codec refuses (`ValueError`): deleting or modifying a
built-in mode, a fourth custom mode, a title that is empty or longer than 30
characters after trimming or already used by another mode, a `detail` over 60
characters, and deleting a mode the schedule uses.

**Schedule (1254).** `week` 0 is Sunday; a slot runs from `start` up to `end` within one
day. A slot that runs to midnight ends at 23:59 as the app stores it (its whole day is
00:00–23:59, and it stores a slot over midnight as one to 23:59 and one from 00:00 on the
next day); it reads an end of 24:00 as 23:59 too. The codec reads both as an end of
midnight (`ScheduleSlot.end` 00:00, `ends_at_midnight`) and writes it as 23:59, so the
app's form round-trips unchanged; this is **[declared]** from the app, not tested on a
station. A write (frame type 1254) carries the whole table. The codec requires `start`
before `end`, no two slots of a weekday sharing a minute, and a slot mode (and the 1257
default) among Away, Home, Custom 1–3 and Disarmed.

**Stored mode tables.** The same keys and key order as the 1255 body. The codec reads
a count-down as the app does (each listed device of the table at `delay_time`, the
others at 0) and turns a table into the `mode_actions.ModeTable` a 1255 write
starts from; Disarmed has no 1255 table. A pro-alarm model's 613xx value is the base64
of the compact 1255 body exactly as sent (`decode_pro_alarm_mode_table`,
`encode_stored_mode_table`); a table written from the app's newer settings pages may
also carry `auto_camera_action`, `count_down_pro_alarm` and `method`, which the codec
ignores. Example (Home, 61300, decoded):

```json
{"account_id": "<owner>", "mode_id": 1,
 "devices": [{"device_channel": 1, "action": 9}, {"device_channel": 0, "action": 143}],
 "count_down_alarm": {"channel_list": [0], "delay_time": 30},
 "count_down_arm": {"channel_list": [1, 0], "delay_time": 60},
 "siren_sensor_action": [{"device_channel": 1, "action": 0}, {"device_channel": 0, "action": 0}]}
```

**Cross-camera tracking (1072, 1073).** A write is a 1350 command object on channel
255 whose `cmd` is the param and whose `payload` is the whole list (the serials, or the
`{"value": [...]}` groups); the station stores its base64. The app offers every device
paired to the station except its sensors, keypads and sirens (serial prefixes T8900,
T8910, T8920, T8931, T8960, T8970, T870G, T90C0, T90E0, T90F0, T90G0, T90K0, T90M0,
T90P0, T90R0, T90R1, T90S0; the product handlers drop the same prefixes, T870G aside,
when they read 1072); the library takes the catalogued cameras and doorbells among them
(`devices.cross_camera_candidate`) **[declared]**.

**Library writes [app].** `Station.async_create_custom_mode` / `async_rename_custom_mode` /
`async_delete_custom_mode` send 1256 and `async_set_schedule` 1254 as frames of their own
type with the document as the body, each answered by a receipt; the 1257 default goes as
an ECB scalar (`u32le mode ‖ char[128] owner account id`). The cross-camera calls send
the 1350 lists above. A write is confirmed by a fresh parameter dump where it carries the
param; on a HomeBase 3 the dump lacks 1256 and 1254, so a zero receipt confirms them and
the library files the written value as its own until the cloud's copy changes.
Verified on a HomeBase 3 (fw 3.8.7.4) for 1256, 1254, 1072 and 1073: written,
confirmed, checked in the eufy app and restored; the 1257 write is declared.

**JSON style.** The codec writes compact JSON (`,` and `:` without spaces), non-ASCII
as UTF-8, `<` `>` `&` `=` `'` U+2028 U+2029 as `\uXXXX`, keys sorted in 1256 and 1254,
the 1255 order in mode tables, and standard padded base64: the style of the values
the station stores, which therefore round-trip byte for byte.

## Recording triggers

HomeBase 3 fw 3.8.7.4, eufyCam 3 (T8160). The station starts a camera recording only on
its own events. No client command records directly. A clip comes from one of these
paths:

| path | what starts the clip | status |
|---|---|---|
| detection | the camera's detection, when the record bit (value 1, `BIT_RECORD`) of its action mask for the mode in force is set ([Mode actions](#mode-actions-delays-and-schedule-app-writes-verified)) | **[verified]** that detections record with masks 1 and 9. The effect of the record bit on its own is **[open]** |
| automation rule | a station-held rule (1278) whose trigger fires, with a RECORD action on the camera | **[verified]** with a hub-alarm trigger |
| continuous (24/7) | 6010 enable, 6011 time type, 6013 schedule, sent in the 1700 wrapper | **[app]**: only the T8170 handler registers these ids; the T8160 and T8030 handlers do not |

**No direct record command [verified negative].** Each of these was sent to a T8160 on
channel 1 in Away and no recording row appeared in the event database within 150 s:
- 1202 camera siren `{channel, type 10, time_out 10}`, stopped after 5 s. The siren
  sounded.
- 1201 hub alarm `{channel, type 0, time_out 5}`. The hub siren sounded.
- Bare 1009 held for 20 s, then bare 1010. These are `START/STOP_FIXED_RESOLUTION`
  (`live_record_set`), a live-picture setting despite the app enum's `START_RECORD` name.

The app's handlers have no "record now" identifier for the HomeBase, the T8160
or the T8170 **[app]**.

**Automation list (1278, `device_linkage_mode`) [verified].** A command object with
cmd 1278 on `mChannel` 255 whose payload is the whole rule list as a JSON array. The
handler frames it as 1350 / sub 1278. A write replaces the whole list, so it must carry
the existing rules. The station answers with a receipt of 0 and no `0x0547`, and applies
the list at once. The cloud copy of 1278 (base64, in the device list) changes only when
the app uploads it, so it is not a read-back. Verify a restore by behaviour: fire the
trigger and confirm that the removed rule no longer records.

```json
[{"automation_id": <int>, "automation_name": "<text>", "automation_enable": 1,
  "automation_trigger": [{"device_sn": "<sn>", "device_type": <type>, "trigger_mode": <BCTriggerMode>}],
  "automation_action": [{"device_sn": "<sn>", "device_type": <type>, "action_mode": <BCActionMode>}]}]
```

- `trigger_mode` (BCTriggerMode) **[app]**: 0 close, 1 open, 2 motion (camera detection
  and motion sensor), 3 HomeBase alarm, 4 delayed HomeBase alarm, 5 doorbell press,
  6 water, 7 smoke, 8 temperature, 16 sound, 32 recognition, 64 lock, 65 lock error,
  66 unlock, 144/145 cloud motion, 149 glass break, 150 tamper. Only 3 is
  **[verified]**.
- `action_mode` (BCActionMode) **[app]**: 1 RECORD, 2 device alarm, 4 HomeBase alarm,
  8 push, 64 call 911, 256 privacy, 512 quick response, 1024 camera on/off, 2048
  doorbell lock, 4096 light lock, 8192 PTZ record, 65536 light effect. Only 1 is
  **[verified]**.
- The app's extended rule shape **[app]** adds `trigger_config` (camera detection:
  `{detectValue, other}` with bits human 3, vehicle 4, pet 8, take-package 512,
  package 1536, motion 32768), `action_config`, and `automation_time`
  `{repeat, from, to}` (the window in which the rule is active). The rule the station
  holds on fw 3.8.7.4 has the shape shown above.
- **Which triggers and actions a device offers [app].** A device takes these from its
  thing-model property `automation_config` (`{"trigger": [...], "action": [...]}`, in
  the app's own codes, not BC codes): T8030 triggers 3/4 (HomeBase alarm, delayed alarm)
  and has no actions; T8160 on a HomeBase 3 has trigger 12 (its own detection) and
  actions 0/3/6 (camera on/off, RECORD, alarm); T8170 has trigger 12 and actions 0/4/6,
  where 4 is PTZ record. A motion sensor (T8910) only triggers. A sensor has no record
  bit in its mode action mask, so a rule is the only way for it to cause a clip.
- **Where a rule runs [app].** If the trigger device is on a HomeBase, the rule is
  written to that station's 1278 and the station runs it (no cloud, no app). If the
  trigger device is standalone, the app stores the rule in the cloud
  (`app/automation/insert_automation_link_setting`).
- **Clip length [verified].** The RECORD action carries no duration: its
  `action_config` is always `{}`, and PTZ record's config chooses a preset position. A
  hub-alarm-triggered RECORD clip was a fixed 10–12 s in five runs, whatever the
  settings: `clip_length` (1249) 60 or 20, `power_mode` (1246) 1 or 2, alarm
  `time_out` 5 or 15 s. The clip started 1–2 s after the alarm, and its
  event-database row appeared 20–35 s after the alarm, carrying the rule's
  `automation_id` and `trigger_type` 1. `clip_length` sets the camera's own detection
  clip, not this one.

**On-demand recording [verified].** Install a rule with HomeBase-alarm trigger (3) and
RECORD action (1), then send 1201 `{channel, type 0, time_out n}`. This records every
time, but it costs:
- the hub siren (the minimum volume, 1 of 26, is still audible),
- the station's alarm state (`triggered` over FCM),
- a fixed 10–12 s clip.

The siren-free triggers this hardware offers (camera detection, sensor motion) need
something to move in view. A client cannot fire them.

**[open]**
- Clip length when one camera's detection triggers RECORD on another camera, and whether
  the target camera's `clip_length` applies.
- Whether clearing the record bit (1) of the Away mask stops the clip while the push still fires.
- A second 1201 during a clip: in one session, 1201s sent after a stop (`time_out` 0)
  were acknowledged and ignored, while a fresh session worked.
- Whether a command id unused by the app would start a recording. None has been
  probed.

## GET commands: not served **[verified]**

The app's `APP_CMD_GET_*` ids sent as a command object with an empty payload, on
`mChannel` 255 and 0, all return receipt −108 and nothing else — no `0x0547`
result and no parameter push (HomeBase 3, fw 3.8.7.4): 1101
`GET_BATTERY` (handler `BATTERY_VALUE`), 1107 `GET_ARMING_INFO`, 1108 `GET_ARMING_STATUS`, 1126
`GET_HUB_TONE_INFO`, 1128 `GET_HUB_NAME`, 1131 `GET_DEV_STATUS` (handler `DEVICE_STATUS`), 1137
`GET_HUB_POWWER_SUPPLY`, 1140 `GET_HUB_LOGIG` (handler `GET_HUB_LOGIN`), 1151 `GET_ALARM_MODE`, 1152
`GET_DEVICE_PING`, 1164 `GET_DELAY_ALARM`, 1176 `GET_HUB_LAN_IP` (handler `GET_IP_ADDRESS`), 1177
`GET_OFF_ACTION`, 1239 `GET_AWAY_ACTION`, 1265 `GET_WAN_MODE`, 1268
`GET_WAN_LINK_STATUS`, 1274 `GET_DEVS_RSSI_LIST`, 61025 `GET_DELAY_PRO_ALARM`.

The parameter query with its second `u32le` changed from 903 to a single id (1158,
1140, 1235, 1254) or 0 got no parameter reply either, and the subheader dev_type (255, 0, 1 or 16)
is ignored: each returns the same full dump, with no parameter added. **So the
parameter dump is the only local read.** The app agrees **[app]**: its P2P commands
have only the 1103 query as a read and
only SET shapes for the parameters the dump lacks (1235 as a value, 1254 and 1256 as
JSON). Those values reach the app through the cloud device list.

Their ids (1157–1159, 1235, 1254, 1256, 1278) are SET commands. Never send one as
an empty "read": the station may take it as a write.

## Device ping (1152) **[declared: app]**

A station can ping the client with a frame of type 1152 (`GET_DEVICE_PING`, 8 bytes) on the
notify channel: DRW channel 2 over P2P, a NOTIFY message over the WebRTC link. The eufy app
answers every such ping, for every model, with its own 1152 in the ECB channel + value form
([Frame forms](#frame-forms)): header channel 0, body `u32 0, u32 0, char[128] owner id`,
queued behind its other commands; the station's result comes back as a 1152 frame on
channel 0. A T8420 pings about every 25 s and closes the session one interval after its third
unanswered ping **[observed in a user's log]** ([p2p-transport.md § Keepalive and
liveness](p2p-transport.md#keepalive-and-liveness)). Whether a station answers the 1152 with
a result at all is not known. Not verified on hardware: none of the stations the library is
tested on sends 1152.

The library answers the same way, on the link the ping came on:

- Through the command lock, as any command, so the answer's result binds to it and never
  to another command's. The commands queued before it delay the answer, each by at most its
  own timeout; an answer without a result holds the lock for its result wait (20 s).
- At most one answer in flight: pings that arrive before an answer goes out share it, and a
  ping that arrives after it gets one more answer, once the first one ends.
- It never connects. A ping that comes during the handshake (with the CONN_INIT answer,
  while the credentials load) is answered once the session is up, and dropped when that
  connect fails. A link that goes (a teardown, a loss, `async_close`) ends an answer in
  flight or owed. For an on-demand station the answers are not use: the idle close still
  closes a session the station keeps pinging.
- A failure (no result, a refusal, a link gone before the send) is not raised: it is counted
  and logged at DEBUG, once per 5 minutes per error class (`device ping answer taken without
  a result` for an answer the station acknowledged without a result, `device ping answer
  failed: <error class>: …` for the others).
- `SessionStats.device_pings_received` counts the pings, `device_pings_answered` the
  answers taken with result 0, `device_ping_answers_failed` the failed ones.

A 1152 frame on the request channel is the result of the client's answer and is never taken
as a ping. A 1152 sent as a command object (above) is not served.

## The 1700 wrapper: a standalone device's commands **[verified]**

A standalone device takes many commands inside XZYH type `0x06A4` (1700
`DOOR_BELL_PAYLOAD`, app enum `DOORBELL_SET_PAYLOAD`), GCM, on the device's own channel
(normally 0, [p2p-transport.md](p2p-transport.md#subheader)): `{"commandType":
<sub-command>, "data": {…}}`. It answers with a receipt of type `0x06A4` and, for a query,
a 1351 notify whose `cmd` is the sub-command. Which command a device takes this way comes
from the app's handler for its model ([thing-models.md](../reference/thing-models.md)).
The app's request client puts the request's `transaction` (epoch milliseconds as a
string) into `data` as its last member; the library sends the wrapper without one
**[declared: app; the library's form verified on a T8170]**.
Where the app reaches the device over WebRTC
([media.md](media.md#webrtc-or-p2p-declared-eufy-app)) it sends these commands over WebRTC
too, and the library sends none of the live, pan/tilt, preset or zoom ones there
(`Station.live_support` and `Station.ptz_support` grade them `UNKNOWN`). Verified on a
T8170 (firmware 3.3.5.4, reached over P2P):

| sub-command | body `data` | answer |
|---|---|---|
| 1000 start live stream | see [media.md](media.md#standalone-device-open-17001000-stop-bare-1004-ping-1139-verified) | the stream |
| 6034 preset query | `{"value": 0}` | notify `{"cmd": 6034, "payload": {"points": [{"index", "enable", "zoom", "isdefault"} × 10]}}` |
| 6035 go to preset | `{"value": <slot>}` | receipt; 6203 `{"dstZoom": …}` about 2 s later; the camera stands still within 7 s |
| 6030 pan/tilt one step | `{"cmd_type": 1, "rotate_type": 1-4, "zoom": 1, "ivalue": -1}` | receipt only; the camera moves one fixed step and holds |
| 6032 store preset | `{"value": <slot>, "settingstate": 0}` | receipt only; confirm with a 6034 read |
| 6033 delete preset | `{"value": <slot>}` | receipt only; confirm with a 6034 read |
| 6097 preset picture | `{"value": <slot>}` | notify `{"cmd": 6097, "payload": {"index", "data"}}`; `data` is the slot's stored JPEG in URL-safe base64, empty for an empty slot |

**Pan/tilt (6030)** is a **step, not a drag**: each send moves the camera one fixed
amount and it then stands still, so there is no stop command — the app's pad sends one
6030 per press. `rotate_type` is **1 left, 2 right, 3 up, 4 down**, named as the
camera turns (the view follows) **[verified, T8170]**, measured by correlating keyframes
*within one held live stream*: the camera returns to its default preset about 7 s after its last traffic,
so a turn compared against a freshly opened stream reads back as no movement at all.

**Storing a preset (6032)** is receipt-only and **silently does nothing when the camera
is full**: a T8170 keeps **at most 5 slots** of the ten indices the 6034 read reports,
and a store beyond that is receipted exactly like one that worked. Only a 6034 read-back
distinguishes them; 6033 frees a slot and the next store then takes
**[verified, T8170]**.

**A preset command sent while the camera is still moving is rejected with receipt
code 1** — a 6034 read right after a 6032 store got code 1 and the same read succeeded
seconds later. Code 1 here means "busy", not "bad command" **[verified, T8170]**. The
library resends it over P2P once, at once, as it does every command whose result is 1 to
20; over WebRTC the code reads as success
([What counts as success](#what-counts-as-success)).

**6249 `device_thumbnail_path` is a HomeBase (T8030) command, not a camera one**: it is
`cmd 1350 / subCmd 6249` (notify `1351/6249`) in the T8030 handler and absent from the
T8170 and T8160 handlers. A standalone camera's `device_thumbnail_path` is the 10013
event-count query instead.

**Set the default preset** — the slot the camera returns to on its own when idle — is
**not** a 1700 command but a **1350** command object (`CMD_TRANSFER`, cmd 6242
`COMMAND_APP_SET_DEFAULT_POSITION`, on channel 0): `payload {"index": <slot>,
"settingstate": 0}`. The camera answers a receipt only (no result frame); the new
default shows up as `isdefault` in a following 6034 read. `settingstate` is 1 to confirm
a slot the camera first refuses with code −502 (the app's "set anyway?" dialog). The
app follows the write with a 6035 turn to the slot and a 6097 picture; the library sends
the turn and re-reads 6034 **[verified, T8170]**. The camera then returns to
that slot by itself after any manual turn, preset capture or tracking, once it goes idle
(verified: turned to another preset, it was back at the default after a 90 s sleep).

**Picture zoom** is a **1350** command object too (`CMD_TRANSFER`, cmd 6203
`COMMAND_DUAL_CAMERA_ZOOM`, the handler's `set_picture_zoom`, on the camera's channel, which
subheader byte 2 names as well): `payload
{"x": 0, "y": 0, "w": 0, "h": 0, "offset": false, "orgZoom": 0, "dstZoom": <zoom>}`, the
centre zoom (`offset` true zooms into the x/y/w/h window instead; not used). `dstZoom` is
the factor, a float. The camera receipts it and echoes the payload in a 1351 notify
`{"cmd": 6203, …}` within 0.1 s; the picture follows within 3 s, in a running stream too.
It also reports its zoom unasked, as notify `{"cmd": 6203, "payload": {"dstZoom": z}}`
(ECB, channel 2), after each live open and about 2 s after each go-to; `z` 0 and 1 both
mean 1x **[verified, T8170]**:

- `dstZoom` below 1 gives 1x, 1–12 give the zoom asked for within 10 %, and beyond that
  the camera stops at about 14x.
- From 2.5x up the picture is streamed at 2304×1296 instead of 2880×1616; 2x and less
  keep 2880×1616.
- The zoom does not last: a go-to sets the slot's own stored zoom, and a reopened view
  and the idle return are at 1x.
- In dual view (6243 = 12) the eufy app offers it only where the product's data does not
  tie it to the view mode: the thing description's available conditions of
  `set_picture_zoom` (`view_mode` = Single) and the view-mode property its player
  configuration names (`player_model_config` `config.switchLandscape`, read as dual
  when `view_mode` is Dual). The T8170, T8170E, T8180, T8416 and T8425 zoom only in single
  view; the T7100, T8172, T8172E, T8174, T8E00 and T8E00E in dual view too, with the same
  command **[declared: eufy app]**. The library follows the same data
  (`devices.ptz.zoom_view_gate`) and reads `view_mode` through the product's own read
  rule (an empty 6243 is Dual on a T8170, T8170E and T8180, Single on a T8425) and
  refuses a value that rule cannot read. A view mode not yet reported reads as not dual,
  as in the app, and so does one without a read rule: the T8416's `view_mode` is
  write-only, the camera never reports a view mode the library reads, and its zoom is
  sent in every view. A product without the data keeps single view.
- A camera that lists lenses (9240; of the zoom products the T7100, T8E00 and T8E00E
  declare the list) gets no zoom while its open live view shows the fixed lens alone
  (stitch mode single, lens 0: `LensView.MAIN`); every other layout zooms, and with no
  live view open this rule refuses nothing **[declared: eufy app]**. With several views
  open on the channel, the library reads the one opened last among those still open.
  `Station.zoom_refusal` answers whether the library refuses a zoom now and why, with no
  I/O (`ZoomRefusal`: no zoom, dual view, an unreadable view mode, the fixed lens
  alone), from the decision `Station.async_set_zoom` refuses with (`ZoomRefusedError`,
  same `reason`); nothing is sent then.
- The app offers the zoom levels of the player configuration's `config.pictureZoomItems`
  (the T8180: 1x, 3x, 5x), else 1x and 3x, in every view where it offers zoom
  **[declared: eufy app]**; `devices.ptz.zoom_levels`. The library accepts up to the
  largest of them, and 1–12 on the T8170, whose range is verified on hardware (not on
  the T8170E, which shares its serial prefix).
- Behind a HomeBase 3 the same command reaches a paired T8170 when subheader byte 2
  names the camera's channel ([p2p-transport.md](p2p-transport.md#subheader)); the camera
  echoes it on that channel and zooms as standalone (`dstZoom` 4 → 3.95x, 8 → about
  7.7x). With byte 2 at 0 the HomeBase answers receipt −108 **[verified, T8170 behind a
  HomeBase 3]**.
- A 6030 step with `zoom` 1 turns the camera the same angle at any picture zoom, so the
  view moves as many times further as the picture is zoomed; the app's pad sends the
  picture's zoom there for a finer step.

## Garage doors (1700 / 7500) **[declared: app]**

A garage-door camera (the models whose settings file carries `garage`,
[models-schema.md](../reference/models-schema.md#top-level)) drives up to two doors, the
app's A and B (the library's 1 and 2). Its handler reads three parameters, the ids the
`garage` block names (7500, 7501, 7502 on every bundled model):

| parameter | bits |
|---|---|
| door state (7500) | 1 door 1 open, 2 door 1 closed, 4 door 2 open, 8 door 2 closed, 16 door 1 unknown, 32 door 2 unknown. The handler reads a door's unknown bit first, then open, then closed; none of them is unknown |
| motors (7501) | 1 door 1, 2 door 2: a motor is bound |
| sensors (7502) | 1 door 1, 2 door 2: a sensor is bound; 4 door 1, 8 door 2: calibrated (the app's door card) |

The door command is the [1700 wrapper](#the-1700-wrapper-a-standalone-devices-commands-verified)
with sub-command 7500 on the camera's channel: `{"commandType": 7500, "data": {"type": t,
"user_name": <account nickname>, "source": 0, "disable_push": 0, "cmdType": 0}}`, `t` 0
close door 1, 1 open door 1, 2 close door 2, 3 open door 2, 4 / 5 operate door 1 / 2 (the
app sends operate when the door's state is unknown: the motor runs whichever way it moves
the door). The receipt only says the camera took it. The door reports its new state in a
`0x0547` notify `{"cmd": 7500, "payload": {"door_id": d, "type": <state bits>,
"notify_tag": …}}` ([events.md](events.md#other-station-initiated-frames)); the app waits
for that report (up to 300 s), shows the door opening or closing until it arrives, and
ends the wait on it whatever state it carries, keeping its bits as the door-state
parameter. The app offers only the opposite of the door's reported state. The library
(`Station.async_open_garage_door`, `async_close_garage_door`) reads the parameters before a
command and sends nothing to a door that reads the asked state or whose read fails
(`DoorStateReadError`); it waits as long, ends the wait on the commanded door's notify (one
naming the other door is taken and the wait goes on; one without `door_id` counts for both)
and keeps the notify's bits as the held parameter 7500: it returns when the report is the
asked state and raises `DoorNotMovedError` with the reported state otherwise (an operate
command waits for a known state). A parameter report of the asked state also ends the wait.
When the call is cancelled after the camera took an open or close, the door reads opening
or closing until a report of that door or of a new state, at most 300 s
(`GARAGE_CONFIRM_TIMEOUT`) after the take (then its last report again, as the app's wait
ends), and meanwhile the next open or close of that door is sent whatever the last report
says.

## Quick responses (1350 / 6237, ECB 1706) **[declared: app]**

A doorbell's quick responses are short recorded messages the doorbell plays to a
visitor. The eufy app reads the list the device holds and plays one by its id; the
library sends both as the device's handler does. Neither is verified on hardware.

**Which devices.** The app offers the play action (`play_quickresponse_p2p`) where the
device's thing description declares it and the action's `available_conditions` pass (any
`__v` variant counts); for some doorbells they name the station kinds and each one's
lowest firmware (a T8210 behind a HomeBase 3 from 3.8.2.8, behind a HomeBase 2 from
3.4.1.8, …), so such a doorbell on its own, or behind an older station, gets none.
The library sends it only where the handler builds the 1706 form below and the app
reaches the device over P2P ([media.md § WebRTC or P2P](media.md)); a device the app
reaches over WebRTC is refused. The list action (`get_quickresponse_list_p2p`) follows the
same rule and is absent on some doorbells, which then play a response by id only. The
per-product table is generated (`devices/_quick_response_data.py`,
[regenerate-models.md](../how-to/regenerate-models.md)); `Station.quick_response_support`
and `quick_response_list_support` answer it with the reason.

**List.** A 1350 command of `cmd` 6237 with an empty `payload`, on the device's channel
in the header and `mChannel`. A doorbell on its own is the station itself and takes the
station's command channel, as every 1350 command to it: its own `device_channel` (-1
when the cloud gives none, 255 in the header). A HomeBase-class station's own command
channel is 255; a doorbell behind it is named by its device channel. The station
receipts it (a non-zero receipt code raises as for any 1350 command) and answers with a
1351 notify of `cmd` 6237:

```json
{"cmd": 6237, "payload": {"voice_list": [{"voice_id": 3, "voice_name": "...", "voice_path": "..."}]}}
```

A notify of `cmd` 6237 whose integer `mChannel` names another channel (neither the one
asked nor its low byte) answers another doorbell's query and is skipped; one without an
integer `mChannel` is taken (the device's form is not measured). No `voice_list`, `null`
or `[]` is no responses. Most handlers read `voice_id` as an
integer (a number, or a text of digits); one passes it on as reported. The app then reads
each entry as a 32-bit integer id with a text name and path, and shows no list at all
when one entry fails that; the library does the same (no responses and one warning) and
also refuses an entry without an id. Only `voice_id`, `voice_name` and `voice_path` are
read.

**Play.** The ECB scalar 1706 (channel + value form, [above](#frame-forms)): `[u32
channel][u32 voice id][char[128] account id]`, header channel the device's channel (a
standalone device: its own). The voice id is any 32-bit integer; the app sends only ids
from the list. The station's result code is the only confirmation: 0 = taken (the
library returns), -103 / -104 / another code raise. Nothing reports that the doorbell
played the response.

## Result codes

| where | code | meaning |
|---|---|---|
| ECB scalar reply | 0, −103, −104, −106, −110 | see [session-crypto.md](session-crypto.md) |
| JSON reply | `mIntRet` 0 / `msg` `"SUCCESSFUL"` | success |
| JSON reply | `-6006` | ERROR_NO_SUPPORT (unsupported query verb) |
| 132-byte receipt | 0 / −108 | taken off the queue / command not handled ([receipt](#command-receipt-verified)). `1051` (`STOP_DOWNLOAD_VIDEO`, app enum `DOWNLOAD_CANCEL`) is −108 **[verified]**. |
| 132-byte receipt | −204 | the station could not wake the camera (live open) **[verified]** |
| 1700 receipt, preset commands | 1 | the camera is still moving; the same command succeeds once it stops **[verified, T8170]** |
| media / download | −104 | INVALID_ACCOUNT: the owner-id gate (`AccountRejectedError`) |
| talkback start receipt (1005, 1700/1001; P2P or WebRTC) | −114 | DEV_BUSY: another client is talking to the camera (`TalkbackBusyError`) **[declared, app]** |
| (none) | — | silence after an ACK: wrong `account_id`, or a database query missing its paging fields |

## Motion sensor walk-test operations

**[Declared: eufy app command forms; reported by a contributor on T8910 fw 2.0.1.1 behind HomeBase 2]**

The walk-test capability follows the model's two test actions and its
`sensor_motion_trigger_time` property (T8910 and T90M0). The 1612
confirmation has been reported on T8910 only.

| Operation | Wire form | Confirmation |
|---|---|---|
| Enter walk-test | 1350 command, sub-command 1613, `mValue3=0`, payload `{"channel": channel}` | Fresh 1612 work-mode notification with `workmode: 1` |
| Exit walk-test | ECB channel/value scalar 1610, value `0` | Fresh 1612 work-mode notification with `workmode: 0` |

The frame addresses the paired sensor's channel; a scalar carries channels 0 to 50 and 255,
any other raises `DeviceChannelError` before it is sent. Walk-test operation was tested in
Disarmed, Home and Custom modes. It does not depend on the React to motion setting.

Other station families remain uncharacterised.

See [parameter notifications](events.md#parameter-notifies) and
[hardware verification](../reference/hardware-verification.md).
