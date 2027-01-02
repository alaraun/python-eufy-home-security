# Debug logging

## Logger tree

Loggers follow the module path, so one subsystem can be turned up on its own:

| Logger | What it covers |
|---|---|
| `eufy_home_security` | everything |
| `eufy_home_security.cloud.api` | every HTTP call (URL, headers, body, status, API code, ms, response); the login flow step by step (cached session, password source, key exchanges, the account check and whether the login wraps the password or its SHA-256, challenges, token), owner id and cipher keys, push-token upload, local hold-offs |
| `eufy_home_security.storage` | session cache loaded / saved (sections, never values), version or account changes |
| `eufy_home_security.client` | the P2P credentials handed to each station; a cloud push dropped for a device the account does not serve; a standalone camera's or lock's push that names no device, read as that device's; a guard-mode push dropped because it is dated before the station's own report of another mode, and the station asked |
| `eufy_home_security.identity` | which account serves a station shared between accounts |
| `eufy_home_security.p2p.discovery` | LAN probe searches and who answered |
| `eufy_home_security.p2p.transport` | bind, LAN_SEARCH / PUNCH_PKT / P2P_RDY, the rendezvous request and each PUNCH_TO punched, every DRW chunk and ack, retransmits, keepalive (sampled), CLOSE, link down |
| `eufy_home_security.p2p.xzyh` | duplicate and out-of-order chunks (sampled) |
| `eufy_home_security.p2p.broadcast` | a shared live stream's subscribers falling behind, resolution changes, resize grace |
| `eufy_home_security.p2p.encoder` | a video frame dropped before muxing because it does not start with a start code (WARNING, once per 5 minutes per stream) |
| `eufy_home_security.p2p.session` (and its submodules) | handshake steps and keys, every request (label, resends, reply time), command-lock waits, parameter changes, guard mode, camera pushes and their record binding, still fetches, trigger frames, media streams (see [Tracing a detection](#tracing-a-detection)), a recipe's notify naming another channel than the one asked, skipped (`recipe get_quickresponse_list_p2p: skipped a notify for channel 2 (asked 1)`), a failed answer to a station's device ping (once per 5 minutes per error class) |
| `eufy_home_security.devices.td` | thing-description properties skipped or units dropped while reading a cloud TD |
| `eufy_home_security.devices.lock_settings` | a lock setting in the device list whose value cannot be read: the parameter's number, never the value |
| `eufy_home_security.station` (and its submodules) | event thumbnail source and history lookup outcome; a cloud `device_channel` outside −1 to 255, taken as none for the commands to that station (`station.base`, WARNING once per device and value per 5 minutes); lock commands (`station.lock_control`): a skipped answer to another request, an unreadable status report, each 1940 status report (state code, its code, whether it came before the lock accepted the command that waits), each 1955 status report of a 1961 lock (state code, trigger, whether it is about the command that waits), each 1911 status report of a T8500 or T8510 (state code, its code, the frame's channel, whether it came before the lock accepted the command that waits), and a 1955 or 1911 one that is dropped (once per lock per 5 minutes; under the station's serial, with the channel, when that names no such lock), a resend after a sequence report, the lock's answer by its code, the notifies of a Bluetooth lock's command (command, `lock_cmd`, `err`, `seq_num`, channel); lock state (`station.locks`): a push dropped as older than the lock's state, a push of another state dated no later than the lock's last report, or a device list's copy of another state kept out because it is dated before an open reading by 30 s or less (both times and sources: their order is unknown; once per lock and kind per 5 minutes); quick responses (`station.quick_response`): a list the eufy app would show as empty, read as no responses (WARNING once per device per 5 minutes) |
| `eufy_home_security.events` | de-duplication drops and enrichments, stale guard and alarm pushes |
| `eufy_home_security.push.fcm` | GCM checkin, Firebase install, GCM register, the MCS socket (connect, login, heartbeats, acks, resets), every push received and every drop decision |
| `eufy_home_security.mqtt` (and its submodules) | MQTT devices selected, broker connects, losses and reconnects (a repeated connect or certificate failure at WARNING once per 5 minutes, DEBUG in between), refused topics, a failing message listener (once per 5 minutes), the socket of a failed connect that could not be closed (WARNING once per 5 minutes), a certificate drop the store could not save (WARNING once per 5 minutes), a DISCONNECT that fails on a stop (DEBUG, with its traceback), a client stop that failed (WARNING, from the account), each command published (sequence and redacted serial), dropped messages (sampled); the certificate request itself logs under `cloud.api`, its PEMs masked, and never logs in (a cloud error of it, `NoCachedSessionError` included, is the repeated certificate failure above and a `CloudProblem`). `aiomqtt` logs each MQTT packet under its own `mqtt` logger, outside this tree and **not redacted** (the client id carries the account's user id and the install id); lock commands (`mqtt.locks`): an unreadable answer or status report, each status report (state code, its code, whether it came before the lock accepted the command that waits) |
| `eufy_home_security.rtc` (and its submodules) | the WebRTC path (a station served over it with `rtc=True`): the station link's connects, closes and dropped frames; the signaling client's server choice, logins, LOGIN resends, packets it drops (unknown sender, undecodable, for no open call), a socket error; the answers to each data or live CALL with their times (DEBUG: `RTC CALL (kind 5) answered: 100 after 81 ms, 200 after 152 ms`, `nothing` when none came; the 100s after the first are left out, and `, copies of the CALL sent: 3` ends the line when the CALL was sent again); a CALL without a 100 and what follows from it; a CALL given up without the device's answer (DEBUG: `RTC CALL (kind 5) got no answer from the device within 20 s (100 after 81 ms, copies of the CALL sent: 16), placing a new one`); the session's data channel coming up, a loss and its cause, what an ended link counted (DEBUG: `RTC link ended (not_connected): up_s=8, ended_by=silent, checks_sent=1, checks_answered=1, since_answer_s=3, packets=5, since_packet_s=8, pair=host/host, own_address=False, messages={}, refused=0`, the numbers of `last_attempts`: [rtc-signaling.md § Session](../protocol/rtc-signaling.md#session)), ICE counts that could not be read, a failed reconnect, data-call restart, or re-login or signaling reset after a CALL refused with 480 (WARNING once per 5 minutes across them, DEBUG in between), a failing consumer callback (server record, connect step or connection; WARNING once per 5 minutes, DEBUG in between), a live call's re-login after a 480 that failed before its reset and the live streams a 480 ends (DEBUG; a failed reset is raised to the live open), an ignored ICE candidate; dropped command-channel frames and data-channel messages (unread queue full, task bound reached, an oversized video frame: each once per 5 minutes), a resend given up, a failed send (a failed heartbeat at WARNING once per 5 minutes, DEBUG in between), a data channel that ended (a dead link included; the client's heartbeats on it are not logged), a command that came back unopened (once per 5 minutes), how the data call's answer carried `crypto_key` / `crypto_iv` and whether its `sdp_info` repeats the client's key and IV (words only: `RTC answer: crypto_key absent, crypto_iv absent, sdp_info key repeated, sdp_info iv repeated (data call)`; `(live call)` for a live view), a device INFO that carried `sdp` / `crypto_key` / `crypto_iv` (on the data call or a live call: once per 5 minutes per station and call kind; the call keeps its key); the diagnostics' probe hang-up that could not be sent; live media dropped by the receiver (a packet that does not read as RTP, each reason on its own: shorter than an RTP header, another RTP version, a cut header or extension, padding longer than the packet, with the packet's payload type and size; a parameter set that does not open, with its NAL type and size; a video frame or an audio payload whose trailer names another channel, with both channels; audio or a keyframe that does not open, a keyframe without its parameter sets or its first slice: DEBUG, each kind once per call, once per 5 minutes on a longer one); a live call's receive counts when the live view closes (INFO, one line naming the station and the camera's channel: `T8030***2345: RTC live call on channel 1 ended: read as sealed, 1200 packets, 1130 media, 70 heartbeats, 0 frames, rtcp 4, audio 230, parameter_sets_failed 10, keyframes_incomplete 5, dropped_before_keyframe 295; pt99 ssrc#1: 900 packets, 900 with a NAL header, NAL types 1:295 5:5 7:5 8:5, 64-1214 bytes; …; audio: 230 AAC-ELD (not delivered)`, the counts, and which layer each names, as in [rtc-signaling.md § Receiving](../protocol/rtc-signaling.md#media-plane); its end says which audio came: [Sound of a live view](#sound-of-a-live-view)); a talk on a live call when it ends (INFO: `T8030***2345: talkback on channel 1 ended: 120 audio packets sent (18240 bytes), the device reported receiving the client's audio`, or `the device had reported none of them yet`: [Talkback](../protocol/rtc-signaling.md#talkback-app)) |
| `eufy_home_security.wire.p2p` / `.wire.cloud` / `.wire.rtc` | hexdumps of every datagram (P2P; WebRTC signaling); the full decoded P2P JSON of every command sent and notification received; raw cloud request and response bodies (identifiers masked like everywhere else, see [Redaction](#redaction)) |
| `eufy_home_security.secrets` | a switch, not a log source: see [Secrets](#secrets-the-full-auth-flow) |

At DEBUG the P2P loggers log every chunk of a parameter dump; raise
`eufy_home_security.p2p.transport` to INFO for a quieter log that still shows every
request and event.

```python
import logging

logging.basicConfig(level=logging.INFO)
logging.getLogger("eufy_home_security.p2p").setLevel(logging.DEBUG)
```

## Wire dumps

The `wire` loggers are held at WARNING even when the package is at DEBUG — a
parameter dump alone is hundreds of lines. Turn them on explicitly:

```python
from eufy_home_security import set_wire_logging

set_wire_logging(True)
```

The CLI does the same with `--wire`. Put `-vv --wire` before the command and send
stderr to a file; for example, one start and one stop of a device's own alarm, with every
datagram the station sent in between:

```sh
eufy-security -vv --wire device-alarm trigger --device SN 2> alarm-trigger.log
eufy-security -vv --wire device-alarm stop --device SN 2> alarm-stop.log
```

Such a log carries no secret or identifier (see [Redaction](#redaction)) unless
`--secrets` is given.

## Redaction

By default no log line, wire dumps included, carries a secret or an identifier:

| what | shown as |
|---|---|
| the account password, e-mailed verification codes, captcha answers and captcha ids, the password's ECDH wrap, a device's HomeKit setup code and setup link (`setup_code`, `setup_id`), its P2P license, a quick-login credential (`login_id`) | `***` (no tail, no length) |
| tokens, keys, ECDH secrets | `***cdef` |
| serials | `T8030***2345` (model prefix and last four) |
| account and user ids, user names, nicknames and pictures (`avatar`), e-mail addresses, device, station and house names, a house's address and coordinates, DIDs, MAC addresses, house and family ids, the disk serial and label, the `cpuid`, `openudid`, the FCM `android_id` and message ids, the cloud `key_ident` of a session or a login challenge, media paths | `***` plus the last four characters, or only stars for a short value |
| public IP addresses | `***` plus the last four characters |
| private, loopback and link-local IP addresses, host names | in full: they show which network path was taken |

The rules:

- A logged JSON body (a cloud request or response, a P2P command or notification, a
  push) is masked by key: `CREDENTIAL_KEY_PARTS` and `SENSITIVE_KEY_PARTS` for secrets
  (a key that contains the word, case ignored) and `IDENTIFYING_KEYS` for identifiers
  (case, `_` and `-` ignored), all in `_logging.py`. Its house-location keys
  are the public `LOCATION_KEYS`, plus keys whose last word is `address`, `addr` or
  one of its coordinate words (`gps_latitude`, `sw_lat`, `neLng`);
  `redact_location` drops them from a value shown outside the logs. A string that holds
  a JSON object, or base64 of one (a stored light setting with the house's coordinates),
  is decoded and masked the same way. Any serial, 40-hex account id or e-mail address or
  station media path (`/zx/…`) left inside a string is redacted too.
- The body of a refused answer, and every raw answer body in the wire dump, is masked by
  key and also by shape: eufy can quote the request's token in a message. Any run of 16 or
  more token characters with a digit in it is shown as `***`, wherever it stands in the
  JSON or in an error page. Codes and structure stay readable, and `trace_id` when it is
  32 lower-case hex digits or a UUID. An encrypted `data` is shown as its length
  (`<3412 chars>`); its content is in the line of the decoded answer.
- The device, house and invitation lists (`get_devs_list`, `get_house_list`,
  `get_house_invite_records`, `get_invites`) are logged as entry counts
  (`<3 house_infos>`); the full answer goes to the wire logger only.
- A captcha picture (the `item` of a `passport/generate/captcha` answer) is logged as its
  length only (`<image 3412 chars>`), with the secrets switch too.
- A hexdump stars out serials, DIDs (struct and text form), 40-hex account ids and the
  values of clear JSON members under a secret or identifying key in place, so its
  offsets stay valid. The rest is encrypted traffic or protocol bytes.
- A settings write in a frame of its own type logs its body masked the same way: the
  string frame (`tx string cmd 1414 ch0 number 1: {"lat": "******", "lng": "*******"}`,
  a floodlight's dusk-to-dawn location, one star per character) and the JSON-text frame
  (`tx JSON frame 1271 ch1 (76 bytes): {"account_id": "***4567", "snooze_time": 1800}`).
  The wire logger's frame line of a body that is no JSON object (the string frame's 261
  bytes, coordinates and owner id included) is a hexdump, masked as above.
- Parameter values that identify the house (device and station names, the
  cross-camera tracking serials, the LAN address, the station's Wi-Fi MAC address) are redacted in the parameter lines (below); a value
  holding a JSON object, as text or base64, is shown with its identifying members masked.
- Exception messages carry no serial, DID, record id or path.

Everything above but the captcha picture is logged in full only with the secrets switch
([Secrets](#secrets-the-full-auth-flow)). The CLI's own output (tables, status, events)
is not a log: it shows full serials; add `--redact-serials` before sharing it.

## Parameter lines

Every line that names a parameter or a command (a parameter change, a command sent,
its receipt and result, an ECB setting write, an alarm frame, a failed read-back) says
what the id means after a ` / `:

```
T8030***2345: param ch0/1167: '0' → '30' / alarm_delay_away (Alarm (entry) delay after this device triggers, Away mode): 0 s → 30 s
T8030***2345: param ch0/1239: '143' → '9' / camera_action_away (What this camera does when it triggers in Away mode): -camera_siren -light_alarm -station_alarm (143 → 9)
T8030***2345: param ch255/1224: '1' → '0' / guard_mode (selected guard mode): home → away
T8030***2345: param ch0/1101: '87' → '86' / battery (battery level): 87 % → 86 %
T8030***2345: param ch0/1217: '*****' → '****' / device_name (device name): ***** → ****
T8030***2345: param ch1/1309: '5' → '6' / solar_intensity (solar input): 5 → 6
T8030***2345: param ch1/1201: '5' → '6' / SET_TONE_FILE? (the app's name, meaning unknown)
T8030***2345: param ch1/4242: '5' → '6' / unknown
T8030***2345: cmd 1210 ch0 value3=0 / SET_PIRSENSITIVITY? (the app's name, meaning unknown)
```

The description comes from, in order:

1. The per-mode settings of the station's mode tables: the key, the first clause of its
   description, flag changes as `+added -removed`, and the unit. When the channel's
   device kind is not known yet, every setting that fits a sub-device is listed, joined
   by `|`.
2. The parameters the library reads into device state (battery, signal, online
   status, guard modes, firmware, names, storage use and status, last PIR event,
   charging source, solar input, battery temperature, the power-manager counters,
   per-mode siren actions, a sensor's low-battery flag and PIR sensitivity). A battery
   parameter reads as `battery (battery level)` in % only on a device whose model reads
   its level from it (`SubDeviceState.battery`); elsewhere 1101 is `battery (battery
   value)` without a unit (a siren's, a keypad's or a station's raw value).
3. The app's name for the id, marked `?`: a lead from the app, not an established
   meaning.
4. `unknown`.

`eufy_home_security.devices.param_info.param_info(param_id, channel, scope, battery)`
gives the same description to a consumer (`battery`: the device's
`devices.model_settings.battery_reads`).

## Tracing a detection

At DEBUG the library logs one line per decision on the way from a camera push to an
image, with no serial (only `T8160***7890`), media path, record id, unique id or name:
the full payloads are on the wire logger only. In order:

| line | logger | what it says |
|---|---|---|
| `camera push 18:3102 under gcm from T8160***7890 ch0` | `p2p.session` | `msg_type:event_type`, the frame cipher (`gcm` authenticated, `ecb` forgeable on the LAN), device, channel, `push_count` when present |
| `push binding: record_id present, attached 1 record(s) / 1 crop(s); bound thumb False, video True, crop False; rejected none` | `p2p.session` | whether the push's attached records were its own (usually not on fw 3.8.7.4), and which fields failed validation (names only) |
| `notify 1350 (payload cmd 6250) ch3: not used by the session itself` / `notify that cannot be read` | `p2p.session` | a `0x0547` frame that is no push, no answer a request of the session took, no parameter notify and no storage record: its command numbers (`?` for none), never its content, and the channel it names. A lock's answer or report shows here too, also while a lock command waits for it, and so does a garage door's or zoom report: the lock, garage door and zoom controls read them, not the session. The second line: no key opens it, or it holds no JSON |
| `dropping a p2p copy of 18:3102 from T8160***7890: duplicate, seen 1.2s ago` / `admitting a cloud copy as an enrichment (new kind)` | `events` | the de-duplication decision (`duplicate`, or `repeat` for `push_count > 1`; an enrichment names what is new: `media path`, `picture`, `kind`) |
| `event thumbnail: history record found in 0.41s` | `station` | the history lookup: `found`, `none`, `another camera's`, `no thumbnail yet`; or `from the push's bound path` |
| `recording of a detection of T8160***7890: recording, row 2026091600004, offset -2.0s`, `... not_listed, row None, offset -10.3s, ended -2.3s` | `station` | one look for a detection's recording (`async_recording_for_detection`, and each re-list of `async_wait_recording_for_detection`): `settled`, `recording` or `not_listed`, the matched row's `record_id` (None without one) and its start minus the event's time in seconds (None when the event's `record_id` named its row; for `not_listed` the camera's nearest listed recording, before or after the event, None when none is listed: hours off means a clock read in the wrong zone). A `not_listed` line naming that nearest recording adds its end minus the event's time (`ended ?`: the row has no end), so a clip that ended before the event shows its length against the event's delay |
| `recording of a detection: listing failed (<the error>); asking again in 15s` (INFO) | `station` | a failed look of `async_wait_recording_for_detection` (a `CommunicationError`), asked again within the 180 s bound; once per 5 minutes per camera |
| `image fetch sent` / `image fetch bound: jpeg, 34012 bytes in 0.38s` / `image fetch: no reply within 12s` / `discarded a late image reply, 13.1s after its request` | `p2p.session` | the 1308 still fetch |
| `history of <day>, page 1: 20 row(s), 20 new, 20 kept; asking the next` / `… last page (short page)` / `history of <day>, page 1 (shared): …` / `history of <day>: joining the walk asked 0.2s ago` | `p2p.session` | one line per history page each request reads: its rows, those not seen before, those the caller's filter kept, and why the day ends (`short page`, `enough rows`, `older rows not wanted`: the caller's `stop` ends the walk there, `no start_time to page from`, `incomplete start_time data`, a local pagination anomaly (WARNING, see below), `no new cursor`, `page limit`: 1000 pages, with a WARNING); a request that joins another one's walk of the day says so once, and every reader of a page after its first marks it `(shared)`, so the pages asked are the lines without the mark (a page asked again after a timeout is one line, its resend an INFO line of its own; a page cancelled when its last reader leaves was sent but has no line; [commands.md](../protocol/commands.md#event-database-1306-verified), *Shared day walks*) |
| `local history continuation count 40 (20 logical, 20 overlap)` | `p2p.session.history` | a full 10017 page added no new recording identity; the day walk retries at the same cursor with the logical page size plus known overlap identities; normal progression returns to the logical size |
| `local history pagination stopped: <reason>` (WARNING) | `p2p.session.history` | a 10017 day ends with the received rows, for missing or incomplete `start_time` data, invalid timestamp, no stable identity, response exceeding the requested count, rows beyond the cursor, changed identity timestamp, backwards movement or no progress after permitted expansion; shared readers retain their rows and can continue to older days |
| `native camera history filter returned another device's rows; using station-wide history for subsequent camera walks and lookups` (WARNING) | `p2p.session.history` | an answer to a history query naming a camera (a HomeBase 2's camera filter) carried another device's row: from then on the station's camera queries ask station-wide, every day walk naming a camera that is still reading starts its day again station-wide at its next page, and a lookup by `ref` that had not found its row asks again station-wide; once per station session ([commands.md](../protocol/commands.md#event-database-1306-verified), *Camera filter on a HomeBase 2*) |
| `no trigger_frame of T8160***7890 in 7 day(s) of history: 27 record(s) read, 25 of the camera; devices …; device types …; skipped …; storage_path shapes …; fields of the camera's records …` | `station` | a camera image lookup that found no usable row: the rows read, the camera's, per device (redacted) and device type, why each was skipped (`other device`, `no device`, `no storage_path`, `storage_path of another shape`), the rejected paths' shapes (under `/zx/` or `/media/` the masked layout: digit runs as `N` or `N{k}`, letter runs kept only when they are one of a fixed list of storage words (`media`, `mmcblk`, `Camera`, `event`, `snapshot`, `thumb`, `jpg`, `dat` and the like, exact case), every other letter run as `a`, `_ - .` kept, anything else `?`, at most 8 parts and 120 characters, e.g. `/media/mmcblkNaN/CameraNN/event/N{8}/N{14}_snapshot.jpg`; no serial, stamp, record id, name, label or e-mail address survives it; other paths by root directory and extension only; a HomeBase 2's `.dat` recordings under its `/media/mmcblk0p1/CameraNN/` directories and plain-name `.jpg` stills under `/media/` are accepted, see [media.md](../protocol/media.md#native-recording-commands-on-10017-stations)), and the field names the rows carried; once per 5 minutes for the same counts. On station-wide camera queries, other devices in the tally and `other device` skips are expected. HomeBase 2 names the camera, but the scan still counts every fresh returned row, including other devices if the station ignores the filter |
| `CONN_INIT reply (36 bytes, version 1, encryption 0) names cipher 40` / `the CONN_INIT reply (36 bytes) holds no RSA key block; the session runs under the static key, as in the eufy app` / `CONN_INIT reply refused (5000 bytes, version 1, encryption 0, cipher 40): longer than 4096 bytes` | `p2p.session.link` | the shape of each CONN_INIT reply (no key bytes) and what the session did with it ([session-crypto.md](../protocol/session-crypto.md#reply-length-declared-app)) |
| `T8030***7890: the connection to this station had an encryption key of its own before and now has none: it still works, but anyone in the home network could read or imitate it. …` (WARNING) | `client` | a station whose earlier sessions had a key of their own now runs under the static key; once per start until it has its own key again (`stats().own_key_lost`). The `CONN_INIT reply …` line of the same connect and the `… runs under the static key` or `AES-128-ECB session key … (the static key)` line say why ([session-crypto.md](../protocol/session-crypto.md#static-key-rsa-sessions-declared-app)) |
| `cipher 42's key fails the CONN_INIT tag check; cipher 77 opens it (1 other held key tried)` / `cipher 42's key fails the CONN_INIT tag check; none of 3 other held keys opens it` | `p2p.session.link` | after the re-fetched key failed the reply's ECIES tag check: which other ECC key the client holds (any station's cache), by cipher id, opens the reply; the named id itself when an earlier copy of that cipher's key does (cipher ids only, no key bytes; reported only, the session does not use that key without a key override; once per finding per 5 minutes; [session-crypto.md](../protocol/session-crypto.md#conn_init-establishing-the-session-key-verified)) |
| `key override stored: the station names cipher 42, cipher 77's key opens its reply` (INFO) / `key override dropped: the named cipher's key opens the session` (INFO; or `the station names cipher 55`, `cipher 77's key does not open the reply either`, `the station has another owner`, `removed on request`) | `client` | the opt-in key override of a station was stored or ended, by cipher ids ([session-crypto.md](../protocol/session-crypto.md#key-override-the-librarys-own-opt-in)) |
| `cipher 42's key fails the CONN_INIT tag check; the key override opens it with cipher 77's` | `p2p.session.link` | a handshake that ran on the key override |
| `dropping a P2P_RDY datagram from <station address>:30001 (session peer port 30000)` | `p2p.transport` | a datagram from the station's address on another port than the session's: dropped and counted (`wrong_port_drops`), its PPPP message type named (throttled per port) |
| `trigger frame on channel 1: short-lived session open in 0.62s` / `… closed after 1.40s, 221961 bytes` | `p2p.session` | the trigger frame's second session |
| `guard mode write waited 2.95s for the command lock` | `p2p.session` | a wait of 50 ms or more behind another request (label: `image fetch`, `history query`, `parameter read`, `guard mode write`, `command`, `media open` …) |
| `opening live media (cmd 1003) on channel 0` / `media (cmd 1003 ch0) closed after 4.2s; 0 frame(s) dropped for a slow reader, 0 skipped waiting for a keyframe, 0 quiet gap(s); audio: 63 AAC-LC` | `p2p.session` | live and recording streams (never one line per frame); the second line once per stream, at every end: closed by the client, the station's end-of-playback frame (after `ended by the station`) or the idle timeout (after `quiet for 28.0s; ended` for a live stream, whose held frame went out at the wait; `quiet for 3.0s; delivering its last frame` for a playback, or a live stream whose idle timeout is shorter than the wait); the `audio:` part is a live view's only ([Sound of a live view](#sound-of-a-live-view)), and ends its `media (cmd 1003 ch0) failed: …` line too |
| `media (cmd 1003 ch0) quiet for 3.0s; waiting for media up to 25.0s more` / `media (cmd 1003 ch0) resumed after 7.4s quiet` | `p2p.session` | a live stream's quiet gap: its held frame is delivered and the stream stays open; the second line when media comes back |
| `live stop answered after 0.3s` / `no receipt for the live stop within 20.0s; going on` (INFO the first time in a session, then DEBUG) | `p2p.session` | the session's next command waited for the live stop's (1004) receipt; the second line: it waited the whole 20 s (a station that does not answer its stop) |
| `media (cmd 1003 ch0): dropping a picture of more than 8388608 bytes; video resumes at the next keyframe` (WARNING) | `p2p.session.media_stream` | a frame sent in parts grew past the bound; once per 5 minutes |
| `frame 0x0546 dropped` / `WebRTC frame 0x0546 dropped` (ERROR, with a traceback) | `p2p.session.link`, `rtc.link` | reading one frame raised: it is dropped, the frames behind it and the connection go on; once per 5 minutes and frame type |
| `playback control 2 (ended)` / `media (cmd 1025 ch0) ended by the station after 6.1s` | `p2p.session` | a recording's end-of-playback frame (`0x0402`) and its value: `paused`, `ended`, `dropped`, `unknown`, or `None (undecodable)` when no key the session holds reads it; without `ended by the station` the stream closed at the idle timeout |
| `T8010***2345: media (cmd 1025 ch1) is end-to-end encrypted under cipher 7; fetching its key` / `dropping e2e video records: …` | `p2p.session.media_stream` | a recording opened by path alone, found end-to-end encrypted under an owner's cloud cipher the session holds no key for: the key is fetched once per session while the recording's records are held ([media.md](../protocol/media.md#end-to-end-encrypted-recordings-app)); the warning (once per variant and stream) names records a started stream cannot decode, the reason after the colon |
| `rx frame 0x0518 ch2 …` / `media (cmd 1024 ch1) end-of-download frame after 4.2s; ending after 0.5s quiet` | `p2p.session` | a download's end-of-download frame (`0x0518`); the stream ends once no media followed for the drain gap, logged as `quiet for 0.5s; delivering its last frame` (that line is the drain settle here, not the idle timeout). A download without it ends 15 s after its last frame |

`RecordNotFoundError` messages name the outcome, never the record id, so a consumer can
log them as they are.

### Sound of a live view

A live view (P2P or WebRTC, never a recording) logs one DEBUG line when the kind of its audio
is first known, and again only when the kind, or whether it is delivered, changes. At most 8
such lines per view: the eighth ends with `; further changes are not logged`. Each is led by
the view: `T8410***2345: media (cmd 1003 ch0)` from `p2p.session.media_stream`, or
`T8030***2345: RTC live call on channel 1` from `rtc.live_media`.

| Line, behind the view's name | What it says |
|---|---|
| `audio is AAC-LC: delivered` | the library hands the sound on; a view without sound is then the player's or its connection's, or the camera records silence |
| `audio is AAC-ELD: not delivered, the view stays silent while the camera sends it` | a format the library does not carry |
| `audio is AAC-LC (48000 Hz x2): not delivered, the view stays silent while the camera sends it` | WebRTC only: AAC in another format than 16 kHz mono AAC-LC, or a frame cut short |
| `audio is other (g711, stream type 0): not delivered, the view stays silent while the camera sends it` | P2P only: another codec; in brackets the record's variant as in `media_frames_by_variant` and the stream type its header names |
| `audio is other (aac, stream type 0): delivered as it came, a player may not play it` | P2P only: a record marked as AAC-LC whose body does not begin as AAC-LC |

The line that closes the view (`… closed after …` and `… failed: …` over P2P, `… ended: …` at
INFO over WebRTC) ends with what came, counted in records (WebRTC: packets, repeated ones
included):

| End of the line | What it says |
|---|---|
| `; audio: none` | no audio came for this view; when a picture came, the camera sent none: its microphone may be off |
| `; audio: 1850 AAC-LC` | delivered; over WebRTC `audio_frames` on the same line counts the frames handed on, less than the packets when they came repeated or late |
| `; audio: 412 AAC-ELD (not delivered)` | received, not delivered |
| `; audio: 1850 AAC-LC, 3 dropped` | 3 more came and were dropped: over P2P before the first picture, while the reader was behind, undecodable, or marked as not to be played; over WebRTC before the first picture or while no video came, not opened, too short, or with a trailer that names another channel |

## Secrets: the full auth flow

To follow a login or a session handshake byte for byte — the password sent, the
auth token, ECDH public keys and shared secret, cipher keys, P2P session keys, FCM
credentials — turn on the `eufy_home_security.secrets` switch. Every value that is
otherwise redacted, identifiers included, is then logged in clear, in the same debug
lines:

```python
from eufy_home_security import set_secret_logging

set_secret_logging(True)
```

The CLI does the same with `--secrets` (combine with `-vv`). In Home Assistant:

```yaml
logger:
  logs:
    eufy_home_security: debug
    eufy_home_security.secrets: debug
```

Like the wire loggers, the switch is independent of the package level, so
*Enable debug logging* never exposes the account. A log taken with it on gives
full access to the account and the station: never share it.

## Home Assistant

The integration's `manifest.json` lists the package:

```json
"loggers": ["eufy_home_security"]
```

so *Enable debug logging* on the integration page raises the whole tree to DEBUG
(wire dumps stay off). For a narrower view use `configuration.yaml`:

```yaml
logger:
  logs:
    eufy_home_security.p2p.session: debug
```

## Reading the signals

- `no LAN discovery reply` once after a reconnect is normal: the station ignores
  the first search after a session closes, and discovery retries.
- `P2P session established via <address> (lan)` / `(rendezvous)` (INFO) says where the
  station answered and which way the link came up. `rendezvous via 3 of 3 server(s)`,
  `PUNCH_TO <address>; punching it` and `PUNCH_PKT from <address> (…, rendezvous)` trace
  a connect through the servers; a public address is starred. A punch answered from an
  address in the host's own networks logs `lan`: that station is on the host's LAN
  (the setup probe's `punch probe: PUNCH_PKT from …` reads no host networks and labels
  any punched address `rendezvous`).
- `PUNCH_TO <address> is on this host's network; punching it after 2.5s unless the LAN
  search is answered first`: the on-link grace of a held station. A link that follows
  from that punch is a LAN one whose LAN reply was blocked (`stats().lan_reply_blocked`):
  a firewall on this host drops the station's replies to the search.
- `no LAN discovery reply from <hosts> and no punch through N rendezvous servers within
  Ns` names what an unanswered connect sent; without the `and no punch …` part, no
  rendezvous request went out on that attempt (a held station's LAN-only first attempt,
  logged as `LAN discovery only on this attempt (no rendezvous servers, or no DSK held)`;
  no session key; or no server name resolved: check DNS and outbound UDP 32100). The
  setup probe's own failure reads `no punch through N rendezvous servers within Ns`.
- Without a debug log, `station.stats()` still has the last connects and commands of each
  station with their results and times, as a Home Assistant diagnostics download does
  ([home-assistant.md § Last connects and commands](home-assistant.md#last-connects-and-commands)).
- `acknowledged … but never acted on it` means the station dropped a command —
  almost always an `account_id` that is not the station owner's.
- `replied under GCM, not ECB` means a firmware moved a setting to the
  payload-object path; the model's settings file needs regenerating
  ([regenerate-models.md](regenerate-models.md)).
- `parameter probe unanswered in Ns; re-establishing` is the liveness check doing its
  job: the link was up but the encrypted session was not.
- `rx frame 0x0480 ch2` about every 25 s is a station's device ping (a T8420's); the client
  answers them with `tx ECB scalar cmd 1152 value 0 ch0`. `device ping answer taken without
  a result` is an answer the station acknowledged without a result, `device ping answer
  failed: <error class>: …` one it refused or the link took down (`p2p.session`, DEBUG, once
  per 5 minutes per error class); `stats()` counts pings, answers and failures
  ([commands.md § Device ping](../protocol/commands.md#device-ping-1152-declared-app)).
- `Unexpected message ID "<n>" in on_subscribe callback` (ERROR with a `KeyError`
  traceback, from `aiomqtt`'s `mqtt` logger; `on_unsubscribe` likewise) right after an
  MQTT client stop or reconnect is harmless: the client stopped waiting for a SUBSCRIBE
  before the broker's answer arrived, and `aiomqtt` logs that late answer. `<n>` is the
  request's packet id.
