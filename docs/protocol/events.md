# Events

A station reports what happens at the house on two independent channels:

| | local P2P push | cloud push (FCM) |
|---|---|---|
| transport | the PPPP session already held | Firebase Cloud Messaging from the eufy backend |
| needs internet | no | yes |
| latency | about 1 s **ahead** of the cloud, about 3 s behind the trigger **[verified]** | about 1 s behind local **[verified]** |
| camera detections | HomeBase 3 **[verified]**, with on-disk video, thumbnail and crop paths; none seen from a HomeBase 2 (`Station.local_events`) | yes (same inner JSON), with `pic_url` |
| sensor events (a motion sensor's `msg_type` 14) | not seen from any station (`Station.local_detections_for`); a sensor's last PIR time (param 1605) is in the parameter dump | yes |
| guard-mode changes | changes over P2P, from the app and from a schedule announced by `0x047F` **[verified, fw 3.8.7.4]**; keypad changes **[open]** (poll the parameter dump); no arming push (msg_type 9) over P2P | **pushed**, decoded within about 1 s **[verified]** |
| parameter changes (battery, settings) | pushed as dumps, plus polling | no |
| stills | 640×360 thumbnail, crop, 4K from the recording ([media.md](media.md)) | encrypted `pic_url` thumbnail **[app]** |
| off-LAN | through a session over the rendezvous servers ([p2p-transport.md](p2p-transport.md)) | yes |

Code: `src/eufy_home_security/p2p/notify.py` (P2P push decode), `p2p/alarm.py`
(alarm frames), `p2p/params.py` (dumps), `p2p/session/` (probe and supervision),
`src/eufy_home_security/push/fcm.py`, `push/decode.py` and `push/const.py` (FCM),
`events.py` (ordering, alarm tracking, de-duplication).

## Local P2P push **[verified]**

### No subscription

Any established session receives pushes. A client that sent nothing after
CONN_INIT, and a second client connected at the same time, both received the same
event in the same second. The app sends `START_REC_BROADCASE` (900) **[app]** and the
1139 ping ([p2p-transport.md](p2p-transport.md#frame-types)), but a HomeBase 3 requires
neither. Keep the session alive with ALIVE ([p2p-transport.md](p2p-transport.md)).

### Frame

```
XZYH 0x0547 (NOTIFY_PAYLOAD), cipher tag 0x08 or 0x01, decrypted:
{"cmd": 2037, "payload": "<JSON object serialized as a STRING>"}
```

- `cmd` 2037 (`CAMERA_PUSH_NOTIFY`) is the **only** thing that separates an event
  from a command result on this frame type.
- `payload` is double-encoded: parse the outer JSON, then parse the string.
- The same event arrives under GCM or ECB depending on the client (see
  [session-crypto.md](session-crypto.md)).
- The decoded `SecurityEvent` carries the frame's cipher as `frame_cipher`.
  `authenticated` is True under GCM (the tag proves the station sent it) and under an
  RSA session's key (`session_ecb`), and False under the static ECB key (derivable on
  the LAN), including an RSA session whose key is the static key. An ECB push is still
  delivered. Neither proves freshness: station → client frames carry no seq, so a
  GCM frame can be replayed within one session.
- A cloud push has `frame_cipher` None and counts as authenticated (TLS from
  eufy's servers).

### Payload

The inner object is the same object the backend relays over FCM (long-key form):

```json
{"msg_type": 18, "event_type": 3102,
 "device_sn": "T8160XXXXXXXXXXX", "name": "<camera name>", "channel": 1,
 "create_time": 1700000000000, "trigger_time": 1700000000000,
 "file_path": "/zx/hdd_data0/Camera01/<YYYYMM>/<YYYYMMDDhhmmss>/<...>.zxvideo",
 "pic_url": "", "pic_filepath": "", "push_count": 1, "notification_style": 1,
 "storage_type": 1, "session_id": "...", "unique_id": "...", "record_id": 0,
 "rec_content": [{"account": "<owner user id>", "device_sn": "T8160XXXXXXXXXXX",
                  "station_sn": "T8030XXXXXXXXXXX", "device_type": 19,
                  "start_time": "YYYY-MM-DD hh:mm:ss", "end_time": "...",
                  "storage_path": ".../<...>.zxvideo", "thumb_path": ".../snapshort.jpg",
                  "trigger_type": 4, "video_type": 2, "frame_num": 351}],
 "pic_content": [{"crop_path": ".../<...>.jpg", "detection_type": 1, "person_id": 0,
                  "bbox_ul_x": 0, "bbox_ul_y": 0, "bbox_bd_x": 0, "bbox_bd_y": 0}]}
```

| field | use |
|---|---|
| `trigger_time` / `create_time` | **epoch milliseconds**. Use `trigger_time` as the event time, not arrival time. Both decoders take `SecurityEvent.event_time_ms` from them (`trigger_time`, else `create_time`; for a value outside the millisecond range the cloud decoder takes `event_time`, see *Which time* under [De-duplication across channels](#de-duplication-across-channels)). |
| `unique_id` | the id of the recording the push belongs to, identical on the P2P and the FCM copy: `SecurityEvent.unique_id` (printable ASCII, at most 64 characters) and the de-duplication key. A HomeBase 3 sends a doorbell press under the `unique_id` (and `record_id`) of the detection that opened the recording, with the press's own `session_id` |
| `record_id` | the occurrence's event-database row (`SecurityEvent.record_id`; `0` = none): binds the attached records |
| `device_sn`, `name`, `channel` | the camera. Trust these top-level fields for the event itself. |
| `file_path` | the event's recording, for the 4K trigger frame ([media.md](media.md)) |
| `rec_content[].thumb_path` | the fetchable 640×360 thumbnail (`pic_url` and `pic_filepath` are empty locally) |
| `pic_content[].crop_path` | the detection crop |
| `rec_content[].account` | **the owner account_id**, the id the station accepts commands from. On an authenticated (GCM) push whose stamps all differ from the id the session sends (case-insensitively), the session emits `AccountMismatch(station_sn)` once per connection. It never logs either id in clear and never adopts the stamped id. ECB pushes are not checked, and neither are cloud pushes: a remote station gets no commands. |

- `rec_content` and `pic_content` are attached database records and **may describe an
  earlier event**, even on another camera **[verified]**: a Camera01 event
  arrived with a `rec_content` record and a `pic_content` crop of Camera00 hours
  earlier, and in all seven detections captured on fw 3.8.7.4 the attached records'
  `record_id` was an earlier event's while the push's own `record_id` named the new
  clip. The library never takes the event's device, station or time from them.

### Binding the attached records

A record is **bound** to the push when its `record_id` equals the push's `record_id`.
A push without a `record_id` (older firmware) falls back to the rules marked *no
`record_id`*.

| field | taken from | rule |
|---|---|---|
| `station_sn` | the session | always the session's station; `rec_content[].station_sn` is ignored |
| `thumb_path` | the bound `rec_content` entry | None when none is bound. *No `record_id`:* the first entry whose `device_sn` equals the top-level `device_sn` |
| `video_path` | top-level `file_path`, else the bound record's `storage_path` | |
| `crop_path` | the bound `pic_content` entry | None when none is bound. *No `record_id`:* `pic_content[0]`, kept only when its `CameraNN` directory equals the one in `video_path`, or, when neither path has one, when the `rec_content` binding matched **[inferred]** |

When nothing is bound (the usual case on fw 3.8.7.4), take the thumbnail from the history
row (1306/10011) of the push's `record_id`, whose `thumb_path` is in the new clip's folder. The library does this in
`Station.async_event_thumbnail` ([media.md](media.md#stills-1308-verified)).

### Validating untrusted fields

A push is the station's, and under ECB anyone's on the LAN. Its paths become command
payloads (a still fetch's `file`, a playback's `filepath`), so both decoders check them
before lifting. A value that fails is dropped (None) and its field name is listed in
`SecurityEvent.rejected_fields`; the rest of the event is still delivered.

| check | rule |
|---|---|
| media path | starts with `/zx/`; ends in `.jpg` (thumbnail, crop) or `.zxvideo` (recording); at most 256 characters; printable ASCII; no `..` |
| event time | in epoch **ms**, within 2020-01-01 .. 2100-01-01, and at most 600 s ahead of the host clock. A time ahead of the clock is logged once (a wrong host or station clock). |
| names | `device_name`, `person_name` and `user_name` are cut to 64 characters |

An attached record that is merely unbound is not a rejection: its fields are None and
`rejected_fields` does not name them.
- **The same event can be announced again** (`push_count` > 1), and with cloud push
  on, every detection also arrives over FCM. See
  [De-duplication across channels](#de-duplication-across-channels).
- **There is no "cleared" edge.** The station announces a detection, never its end.
  Hold a binary state on and drop it on a timer (10 s matches the observed pattern).

**`msg_type`** (subsystem), the app's push enum **[app]**, values marked with `*` seen live:

| | | | |
|---|---|---|---|
| 1 SECURITY_EVT | 2 TFCARD | 3 DOOR_SENSOR | 4 CAM_STATE |
| 5 GSENSOR | 6 BATTERY_LOW | 7 BATTERY_HOT | 8 LIGHT_STATE |
| 9 ARMING `*` | 10 ALARM | 11 BATTERY_FULL | 12 REPEATER_RSSI_WEAK |
| 13 UPGRADE | 14 MOTION_SENSOR | 15 BAT_DOORBELL | 16 ALARM_DELAY |
| 17 HUB_BATT_POWERED | 18 INDOOR `*` (cameras paired to a HomeBase 3, baby cameras) | 19 SMARTLOCK | 20 LOCK (a temperature alarm on a baby-care or pet push) |
| 21 BBM_SOCK | 22 DOOR_STATUS | 23 HHD | |

**`event_type`** (detection): 3101 motion, **3102 person** `*`, 3103 doorbell press,
3104 crying, 3105 sound, 3106 pet, **3107 vehicle** `*`, 3108–3110 dog / lick / poop,
**3111 identified person** `*`, 3112 stranger.

**Product lines.** A cloud push names its product line in `app_tab`
(`SecurityEvent.product_line`: `ProductLine.SECURITY`, `BABY_CARE`, `PET`; None over
P2P). The eufy app reads a few codes differently on baby-care and pet pushes **[app]**:

| product line | code | the app's meaning | security meaning |
|---|---|---|---|
| baby care | `event_type` 3107 / 3108 | the baby leaving / entering the safety zone | vehicle / dog |
| pet | `event_type` 3103, 3107 | the pet moving | doorbell press, vehicle |
| pet | `event_type` 3111 / 3112 | barking / a new pet diary entry | identified person / stranger |
| baby care, pet | `msg_type` 20 | a temperature alarm | LOCK |

On such a push `SecurityEvent.detection` (or `message_type`) is None, `event_type`
(`msg_type`) keeps the wire value and `SecurityEvent.product_line_meaning` names the
app's meaning (the table is `PRODUCT_LINE_MEANINGS` in `eufy_home_security.events`).
Every other code of these lines either means the same as on a security push (3101 motion,
3102 person, 3104 crying, 3105 sound, 3106 pet, and on a pet push 3108–3110 dog / lick /
poop) or is no member of the enums (temperatures, care areas, the sock's codes): no
detection, the code raw. Over P2P a baby or pet camera's codes keep the security meaning
(the frame names no product line).

**Doorbell press.** A 3103 comes from a video doorbell or a video smart lock, with the
pressed device's own serial as `device_sn`; the eufy app shows both as a ring (ring
notification, live view on answer) **[app]**. Which models ring is
`Capability.DOORBELL_RING` (see `devices/capabilities.py`): a doorbell by its kind, a video
lock by its app product category `VideoSmartLock`. A video lock's press is not seen on
hardware.

**Detection kind** (`SecurityEvent.detection`). Most pushes use `event_type` as an
enum. For a `msg_type` 1 (SECURITY_EVT) push, the eufy app takes the kind from
two side fields first **[app]** (`PUSH_KIND_EVIDENCE`, declared; not seen on hardware):

| condition, in order | kind |
|---|---|
| `person_name` (short key `f`) set | identified person (3111) |
| `fetch_id` (short key `i`) empty | the `event_type` when it names a kind (the list above), else motion on the short form (`a`) |
| `fetch_id` `3107`, or `event_type` 3107 | vehicle |
| `fetch_id` `3106`, or `event_type` 3106 | pet |
| any other `fetch_id` (a face id) | person, or the `event_type` when it already names a person (3102, 3111, 3112) |

`event_type` stays the wire value. The app applies this rule to the short form only (the
message type in `a`, `SecurityEvent.short_form`) and shows motion for such a push without a
`fetch_id`; the library keeps a catalogued `event_type` there, so a pushed 3102 stays a
person, and reports motion when the push names no kind (no `event_type`, or a code outside
the list above), such as a push carrying only `a`, `c`, `k`, `n`, `s` and `t`. A long-key
push (`msg_type`) without a kind reports none. A `fetch_id` that fails its check
(`rejected_fields`) is not empty: such a push keeps its `event_type`, so without a
catalogued one it reports no kind.
A camera paired to a HomeBase 2 is reported this way: a 3101 push with a face id is a
person. `SecurityEvent.detection_evidence` names the grade of the kind an event reports.
A doorbell press (3103) stays a press whatever `fetch_id` and `person_name` say, as the
eufy app's lock and doorbell push paths take a press from the `event_type` alone **[app]**.
A `msg_type` 1 push whose `event_type` sets a lock's state
([Lock pushes](#lock-pushes-declared-app)) reports no kind, whatever those two fields say.

A `msg_type` 14 (MOTION_SENSOR) push is motion whatever its `e` field says, as the eufy
app shows it; `e` (opened / closed) is read only on a `msg_type` 3 entry-sensor push.
Like a camera detection, it has no cleared edge (see the notes above).

**`notification_style`**: 1 text, 2 thumbnail, 3 both.

### Push pictures

A cloud detection push carries no picture bytes. It can name two pictures
(`SecurityEvent.picture_sources`, `PushPictureSource`), both fetched without waking a
camera, the face first as the eufy app does **[app]**:

| source | named by | fetched by |
|---|---|---|
| `FACE` | a `msg_type` 1 push's face id: `fetch_id` (`i`) other than `3106`/`3107`, read as hex (`SecurityEvent.face_id`) | the cloud's face record ([cloud.md](cloud.md#face-records)), then its `face_url`: a small crop of the face |
| `PIC_URL` | `pic_url`, https | a GET of the URL (the app's large notification picture) |
| `PIC_URL` | `pic_url`, a station path (`/zx/….jpg`) | a still fetch on the station's session ([media.md](media.md#stills-1308-verified)); only for a station served locally |

A cloud push's `pic_url` is read as a comma-separated list of pictures **[app]**;
`SecurityEvent.pic_url` is its first non-blank item.

`EufySecurity.async_push_image(event, source=None)` returns a `PushImage` (`data`,
`content_type`: JPEG, PNG or WebP, `face_id` of a face image). Without `source` it tries
the named sources in that order and returns the first that works. A push that names
neither (a HomeBase 2 motion push without a face id, an empty `pic_url`) has no picture
of its own: the app shows text only. A cloud picture in the eufy V1 or V2 format
([media.md](media.md#stills-1308-verified)) is decoded with a DID from the cached device
list (the device in the picture's header, then its station; no cloud call). A V8 picture
(the account uses Video Encryption) raises `VideoEncryptedPictureError`, an
`UnsupportedError`; any other picture that is no JPEG, PNG or WebP raises
`UnsupportedError`, with its format and size in the debug log.

### Station pushes: arming and alarm

`msg_type` 9 (ARMING), 10 (ALARM) and 16 (ALARM_DELAY) describe the station, not a
device: `SecurityEvent.scope` is `station` for them and `device` for everything else.
Both decoders lift the same fields from the inner payload:

| payload field | `SecurityEvent` field | meaning |
|---|---|---|
| `arming` | `guard_mode` | the **selected** guard mode (2 while Schedule is selected); over P2P only from an authenticated frame (see below) |
| `mode` | `mode` | the mode **in force** (a schedule slot's mode while Schedule is selected) |
| `type` | `alarm_type` | the alarm cause, on msg_type 10 and 16 only. On FCM the **outer** `type` is the device type and is never used here. |
| `alarm_delay` | `alarm_delay` | seconds |
| `user` | `arming_user` | who armed, as a code |
| `user_name` | `user_name` | whatever the arming client sent; **not authenticated** |
| `person_name` (short key `f`); `nick_name` on event 3111 and on a lock push in `PUSH_USER_EVENTS` | `person_name` | the identified person, or the lock's user. On a lock push whose `event_type` is 259, 260, 261, 264, 266-271, 530, 531 or 538, `nick_name` is the user of the lock **[app]** and is lifted as `person_name` when `person_name` is empty; on any other event but 3111 it is not lifted (the app's doorbell notification also shows it on 3112, which stays a stranger here) |
| `push_count` | `push_count` | |

Derived properties, which apply the authentication rule of the frame:

| property | rule | evidence |
|---|---|---|
| `alarm_phase` (one push; the alarm's state is [`AlarmChanged`](#alarm-lifecycle)) | msg_type 10 → `triggered`, or `stopped` when `alarm_type` is 15 keypad / 16 app / 17 HomeBase **and** the event is authenticated (an unauthenticated stop is None, `alarm_type` still set), None for `alarm_type` 0 or 1 (the other off types of [alarm over P2P](#alarm-over-p2p): the eufy app reads such a push as neither a start nor a stop). A cloud msg_type 10 push without `alarm_type` is `stopped` when its message text (outer `content`) contains `turned off` (case-sensitive), else `triggered`, as the eufy app reads it on every product line **[app]**; msg_type 16 → `delay` | msg_type 10 **[verified]** over FCM: `alarm_type` 3 and 25 at a trigger, **16 when stopped from the app** (device = the station, channel 255). msg_type 16 not captured (no delay was configured). Over P2P no msg_type 10 push exists: see [Alarm over P2P](#alarm-over-p2p). |
| `arming_source` | msg_type 9 and authenticated only: `user` 1 → `keypad`, 5 → `key_fob`, any other code → `app`; None without a `user` | **[app]**. Captured FCM arming pushes: `user` 2 from the app and a P2P client; **`user` 0 with `user_name` "Eufy Security" from a schedule slot** — which the rule above maps to `app` |

The enum members carry this grading in code (`PushMessageType.evidence`,
`DetectionType.evidence`, `AlarmStopSource.evidence`, `ArmingSource.evidence`).

- **Over P2P these pushes are not sent [verified fw 3.8.7.4].** Across alarms,
  app stops, app arms and schedule changes, no msg_type 9, 10 or 16
  arrived on any P2P session: the station reports the same facts with `0x047F` and
  the alarm frames below. The P2P decoder's lifting of these fields is a **dormant
  path**, kept so a firmware that sends them passes the same rules: it takes
  `guard_mode` only from an authenticated (GCM) frame (under ECB it is None and listed
  in `rejected_fields`), and guard modes from both channels pass one ordering rule
  ([Guard-mode ordering](#guard-mode-ordering)).
- An alarm stop can be replayed (neither channel proves freshness). Order stops and
  triggers by `event_time_ms`, compared at **second** granularity, because FCM times
  are seconds.

### Alarm over P2P

**[verified, fw 3.8.7.4]** Every open session receives these GCM frames on DRW channel 2
(a frame of these types on channel 0 is a command's result, not state). The light frame
also arrives under the static key (16 bytes) right after an ECB 1400 write, reading 0
whether the write switched the light on or off in every observed run; it is filed into
param 1400, as the eufy app files the light notify, and the write's own value replaces it
once the write's result arrives (after these frames), until the next dump. It has also come
under the static key unasked, before the session's first parameter read
([session-crypto.md](session-crypto.md#station-state-under-any-encryption-declared-app)). What that 0
means is not established. The subheader's byte 2 is the channel (255 = the station). Bodies
are u32le values.

| frame (cmd) | body | meaning |
|---|---|---|
| `0x04B1` (1201 `SET_TONE_FILE`) | `[event_type, seconds]` | the station's alarm tone: `[3, 30]` on the triggering camera's channel starts a 30 s alarm; `[0, 0]` ends it; **`[16, 0]` on channel 255 = stopped from the app** |
| `0x04B2` (1202 `SET_DEVS_TONE_FILE`) | `[event_type, seconds]` | the device's siren: on a camera's channel `[25, 30]` on, `[0, 0]` off; on a siren accessory's channel `[53, 0]` while an automation sounds it (reported on a HomeBase 2), `[0, 0]` off |
| `0x0578` (1400 `FLOODLIGHT_MANUAL_SWITCH`, app enum `SET_FLOODLIGHT_MANUAL_SWITCH`) | `[0 \| 1]` | the camera's light: 1 on during the alarm; also 0 at each detection and periodically |
| `0x047F` (1151) | u64le mode | the effective guard mode |
| `0x048C` (1164 `GET_DELAY_ALARM`) | `[alarm_type, seconds]` | the alarm delay: `[6, 30]`, the alarm sounds in 30 s; on channel 255, not the trigger's ([Alarm delay](#alarm-delay)) **[declared: app]** |

The station's history records the same alarm as `msg_type 10` rows with
`event_type` 3 and 25 (`str_extra`), matching the tone values. Timeline of one alarm:

| t | frames |
|---|---|
| detection | `0x0578` ch1 = 0, then the `2037` push about 2 s later |
| trigger (+1.3 s) | `0x04B1` ch1 `[3, 30]`, `0x04B2` ch1 `[25, 30]`, `0x0578` ch1 = 1 |
| 30 s later, if not stopped | `0x04B1` ch0 `[0, 0]`, `0x04B2` ch1 `[0, 0]` |
| app stop | `0x04B2` ch1 `[0, 0]`, `0x04B1` ch255 `[16, 0]`, `0x04B2` ch1 `[0, 0]`, `0x0578` ch1 = 0 |
| disarm during the alarm | `0x04B1`/`0x04B2` `[0, 0]` on each channel, `0x047F` = 63; the siren stops |

Arming and disarming also send `0x04B1`/`0x04B2` `[0, 0]` on each channel next to the
`0x047F`.

**What the library does with them.** The session decodes the three frames under any
encryption, like the other state frames (see
[station state under any encryption](session-crypto.md#station-state-under-any-encryption-declared-app)),
caches the first value per `(channel, param)` — the tone's or
siren's event type, the light state — and emits `ParamChanged` when it moves. A tone or
siren frame reads off for the event types 0 (ended), 1 (stopped by the device), 15, 16
and 17 (stopped from a keypad, the app, the HomeBase) and on for any other, as the eufy
app reads them. The tone frame (1201) also drives `AlarmChanged`, on transitions only:
an event type that reads on starts the alarm (`duration_s` from the seconds), one that
reads off ends it, `[16, 0]` with `stop_source` `APP`. The siren frame (1202) drives
[`DeviceAlarmChanged`](#device-alarm-state).

### Alarm delay

**[declared: app]** When a trigger starts the station's alarm delay (an entry sensor's
door opened while armed, with a delay configured for the mode), the station sends
`0x048C` (1164 `GET_DELAY_ALARM`), u32le `[alarm_type, seconds]`, under the same
encryption as the alarm frames. `seconds` is the time until the alarm sounds (above 1000:
milliseconds); alarm type 6 is "a sensor triggered". An off type (0, 1, 15, 16, 17, as for
the tone) with no time left ends the delay.

The frame is station-wide: on a HomeBase 3 its subheader byte 2 is 255, not the
triggering sensor's channel, and nothing in it names the trigger. The sensor's parameter
notify ([Parameter notifies](#parameter-notifies), cmd 1829 with its door state) came
within 30 ms before it, and the alarm tone (`0x04B1`, `[6, 30]` on the sensor's channel)
about 30 s later. No end frame was seen when the delay ran out into the alarm.
The tone can arrive just after `at + seconds` (up to about 0.1 s later in the HomeBase 3 logs seen), so
a consumer expires its pending state a little after `seconds` (a grace of about 2 s), not
exactly at it.

The session caches the alarm type as param 1164 of the frame's channel (`ParamChanged`)
and emits `AlarmDelayChanged(station_sn, delaying, channel, alarm_type, seconds, at,
authenticated)` with that channel, `authenticated` saying whether the frame came under GCM:
a start for every frame that starts a countdown (a second trigger restarts
it), an end only after a start. An alarm that starts (`AlarmChanged`) ends the delay
without an end event; a disarm in time ends it as the station reports it. The library
does not infer the triggering device.

### Device alarm state

`Station.device_alarm_on(device_sn)` and `DeviceAlarmChanged(station_sn, device_sn, on,
alarm, event_type, alarm_test, at)` give a device's own alarm (the eufy app's alarm button), for
every device whose `device_alarms` is not empty **[declared: app]**. Which frame reports
it follows the command the model's handler sends for it
([commands.md § Device siren](commands.md#device-siren-declared-app)):

| alarm request | state from | channel |
|---|---|---|
| 1202 `SET_DEVS_TONE_FILE`, or an accessory's 1826 | the siren frames (`0x04B2`), counted down (a sensor-category model's read by type); for an accessory's alarm test also the library's own start and stop receipts (on until the off frame `(0, 0)`, the stop's receipt or `ALARM_TEST_EXPIRY_S`; a stop's receipt never ends an on state a siren frame set) | the device's |
| 1201 `SET_TONE_FILE` | the station's alarm (`AlarmChanged`, `Station.alarming`) | any: the tone's start and end may name different channels |

- None before the first report, for a paired device without a channel and after
  `async_close`; a parameter dump does not set it (the eufy app takes the siren state
  from the frames only).
- On a camera's channel a siren frame sets the state as the eufy app counts it down
  (`AlarmFrame.alarm_state`): on for an on type with time left (`values[1]`, read as
  milliseconds above 1000), off for an off type with none; `[10, 0]` or `[16, 5]` change
  nothing. An on state reads off (`event_type` None) when its time left plus
  `SIREN_EXPIRY_MARGIN_S` (2 s) passes without another counted frame on that channel;
  the countdown runs on while the session is down, `async_close` cancels it.
- On the channel of a model the eufy app files under its `Sensor` product category
  (`frames_read_by_type`), such as the T8970 siren, the app does not read the time left,
  and neither does the library: an on type reads on with its event type (a siren an
  automation sounds is reported `[53, 0]`; the app names 58 for a mode's siren alarm),
  an off type reads off whatever the seconds. The on state's time left is
  `ACCESSORY_ALARM_WINDOW_S` (25 s, the app's window for it), plus the margin; the
  station's own alarm end (`0x04B1` `[16, 0]` on 255) does not end it, the station
  reports the siren's `[0, 0]` on its channel after it. A device alarm request on such a
  channel is confirmed by the same reading (`AlarmFrame.state`).
- A 1201 device follows `Station.alarming`, which has no countdown: it stays on until
  the next `AlarmChanged`.
- One event per transition, plus the takeover of a running alarm test below; before its
  first report a device counts as off, so the `[0, 0]` frames of an arm or disarm emit
  nothing. A change of the station's alarm emits one event per 1201 device of that
  station.
- `alarm` is the choice whose start request sends the reported event type (10, 22, 23
  … per model), None for any other type (25: a detection's siren) and when off.
- The frames do not say which client sounded a manual alarm (the library and the app
  send the same request), so the event carries no source.
- `alarm_test` is True for a change that comes from an accessory's alarm test this
  library sent rather than from a frame: its start's receipt (on: the short test is
  running, not a siren sounding for an alarm), its stop's receipt and its expiry (off);
  a `0x0547` reply that answers the start or stop before its receipt counts as that
  receipt. The receipt sets the state even when the call is cancelled after the station
  took the request. An off frame `(0, 0)` that ends the test, and every frame-driven
  change, carry False. An on frame during the test takes the state over: it stays on and
  is announced once more, with `alarm_test` False and the frame's `event_type` (the one
  event that does not change `device_alarm_on`), so while the station is open the last
  event's `alarm_test` is the current one (its close clears the state without an event).
  A test started while a frame holds the state on changes nothing and emits nothing.

### Managed alarm

`ManagedAlarmChanged(station_sn, device_sn, on, reason, error, at)` reports the library's
managed alarm (`Station.async_start_managed_alarm`, [commands.md § Device
siren](commands.md#device-siren-declared-app)): on once its first alarm test start was
taken, off once when it ended, after its final stop was sent or tried. One that ends before
its first start was taken emits neither: its start call raises instead. `reason`
(`ManagedAlarmEnd`) is `duration` (its time ran out), `stopped` (`async_stop_managed_alarm`,
the device's own `async_stop_device_alarm`, or the start call cancelled after the on event),
`failed` (a start failed or the session went down) or `closed` (`Station.async_close`, no
stop sent); None when on. `error` is the error that ended it (a start's, the session's) or
the final stop's (`StationUnreachableError` when the station closed before that stop's
result), None without one. It comes from the library, not from a frame, and is apart from
`DeviceAlarmChanged`, which reports each alarm test of the run as it starts and ends.
`Station.managed_alarm` holds the running one (None when none runs).

### Alarm lifecycle

`AlarmChanged(station_sn, alarming, channel, event_type, duration_s, stop_source,
source, at, event_time, authenticated)` is the alarm's state, from both channels. `at` is
when the library saw the change (UTC, the host clock; not part of equality), `event_time` the
push's own time (`SecurityEvent.event_time_ms`), None for a tone frame or a disarm.
`authenticated` (not part of equality) says whether the frame or push behind the change
proves its origin and the state
([session-crypto.md](session-crypto.md#station-state-under-any-encryption-declared-app)):
True for a tone frame under GCM and for a cloud push, False for any other tone frame (all of
an RSA session's), and for a disarm the flag of its `GuardModeChanged`. `EufySecurity`
passes both through one account-wide `AlarmTracker` (`events.py`), so each alarm is one start and one end.
`Station.alarming` and `Station.last_alarm` hold the station's current state, set before
the event is emitted:

| input | effect |
|---|---|
| P2P tone frame (above) | applied at once, stamped with the host clock |
| FCM msg_type 10, `alarm_type` 3 or 25 | starts the alarm (`event_type` = `alarm_type`) |
| FCM msg_type 10, `alarm_type` 15 / 16 / 17, authenticated | ends it, with `stop_source` |
| FCM msg_type 10 without `alarm_type` | ends it when its text (`content`) contains `turned off` (`stop_source` None), else starts it |
| a guard-mode change whose mode in force is disarmed | ends it (`stop_source` None) |

- A push that repeats the state already known emits nothing: the cloud copies of a P2P
  trigger (3 and 25) and of an app stop (on the camera's channel and on 255).
- A push more than 300 s old, or older than the station's last transition (a late
  trigger arriving after the alarm ended), is ignored; so is an unauthenticated push.
- A tone frame is applied under any encryption, an end included. One that repeats the state
  emits nothing and leaves `Station.last_alarm.authenticated` as it was, whatever it proves
  itself; the other fields of `last_alarm` become the repeat's.
- The `SecurityEvent` of each alarm push is still delivered, with `alarm_phase`.
- **Cloud only:** an alarm that times out sends no push, so without a P2P session it
  stays on until a stop push or a disarm.

### Parameter notifies

**[declared: app]** Between dumps a station reports some parameter changes as a `0x0547`
JSON notify about the device subheader byte 2 names (255 = the station). The eufy app
writes each value into that device's parameters, so every status a handler reads from
them (an entry sensor's door and tamper state, a smoke sensor's status mask in 1823, a
battery warning) moves at once:

| JSON | parameters set |
|---|---|
| `{"cmd": 1829, "payload": {"params": [{"dev_type": d, "param_type": t, "param_value": v}, …]}}` (a sensor's status list, values as strings on a HomeBase 3; `params` also as a JSON string of the list, or the list written `key=value`) | each `t` := `v` |
| `{"cmd": 1550, "payload": {"status": s}}` (an entry sensor's door: 1 open, 0 closed) | 1550 := `s` |
| `{"cmd": t, "payload": {"type": "updateCameraInfo", "value": v}}` | `t` := `v` |

The eufy app declares a motion sensor's walk-test mode notification as
`{"cmd": 1612, "payload": {"workmode": s}}`, where `s` is 1 for enabled and 0 for
disabled **[declared]**. This notification was observed on a T8910 behind a
HomeBase 2 **[reported by a contributor]**. The frame subheader identifies the
sensor channel. Other work-mode values are not interpreted.

What the library does with them:

- The session takes them under any encryption, like the other state frames, and files
  each value on the block of the device subheader byte 2 names. On a standalone device a
  notify about one of its paired devices' channels goes to that device, any other to the
  standalone device's own block, whichever channel the frame names. A status list item's
  `dev_type` names the same device; one that differs is logged once per notify kind and
  session, and the value is still filed by the subheader. An int value is filed as its
  decimal string, as a dump's.
- Each value that moved emits `ParamChanged` with `source` `notify` (also a parameter's
  first value: the station sent it because it moved), then the dump listeners run, so a
  `Station` emits `StationStateChanged` when its state changed and `Station.state` and
  every setting read see the value at once.
- **Ordering:** the station's own reports apply in arrival order. The next dump is the
  station's newer state and replaces a notified value, as it replaces any older one; a
  cloud snapshot replaces it only when the snapshot's `update_time` is later than the
  notify's arrival. A station setting's `setting_source` reads `notify` while its value
  is a notify's.
- An item without an id or a usable value (an object, a float, a boolean) is left out;
  the rest of the list applies. One debug line per notify kind and session says so.
- HomeBase 3 cameras send `updateCameraInfo` for param 60012 at each stream open; it is
  filed like any other value. A value holding JSON is logged with its identifying fields
  (network names, addresses; also by a key's last word, such as `ap_ssid` or `ap_ip`)
  masked.

### Other station-initiated frames

| frame | meaning |
|---|---|
| `0x044F` without a request | parameter-change push: a full or partial dump, to diff against state **[verified]**. The library emits `ParamChanged` per frame and one `StationStateChanged` once the dump completes, if the state changed ([commands.md](commands.md)) |
| `0x0547` cmd 1829 / 1550 / 1612 / `updateCameraInfo` | parameter notifies: single values between dumps ([Parameter notifies](#parameter-notifies)) |
| `0x048C` (1164) | the alarm delay ([Alarm delay](#alarm-delay)) |
| `0x051A` | "new rows in the event database". Pull with a 1306 query. |
| `0x047F` | guard mode in force after any change (see below) |
| `0x04B1`, `0x04B2`, `0x0578` | alarm tone, siren and light ([Alarm over P2P](#alarm-over-p2p)) |
| `0x0408` (1032) | Wi-Fi RSSI (`[-61, 0]`) of a camera while it streams |
| `0x0547` cmd 6246 | live viewers of a camera: `{"num": 1}` when a stream opens, 0 when it closes — every session sees another client's live view |
| `0x0547` cmd 7500 | a garage door's new state, `{"cmd": 7500, "payload": {"door_id", "type": <state bits>, "notify_tag"}}` **[declared: app]**; the library emits `GarageDoorChanged` per door that changed ([commands.md](commands.md#garage-doors-1700--7500-declared-app)) |
| `0x0547` cmd 1307 / 1082 | storage records and 1082 answers, including those requested by another client ([commands.md](commands.md#storage-1307-verified)). The library keeps each GCM 11001 record and emits `StorageChanged` when it differs from the last |
| `0x0402` (1026) | first byte `02` when a recording playback ends, GCM-tagged or under the static key ([media.md](media.md#recording-playback-1025-and-download-1024-verified)) |

## Guard mode announcements

- **Changes made over P2P are announced [verified, fw 3.8.7.4].** Each real change
  (Custom 1, Disarmed, Away) made through a P2P session emitted a `0x047F` report under
  GCM about 1 s before the matching cloud push, and a separate, passive session on the
  same station received it too. The library emits it as `GuardModeChanged` with source
  P2P and origin `REPORT`. Setting the mode already in force sends no report.
- **Changes from the app and from a schedule are announced too [verified, fw
  3.8.7.4, eufy app].** Three app arms/disarms each produced one `0x047F` on the
  library's sessions within a second, and each schedule slot boundary produced one
  with the **slot's** mode (the effective mode — never 2). On fw 3.8.6.0 app arms
  produce no report. Keypad changes are untested.
- **A schedule is two values.** Selecting Schedule changes param 1224 to 2 and sends
  no `0x047F`; the slot's mode then arrives as `0x047F` and in param 1151. The cloud
  push for each boundary carries `arming` 2 and `mode` = the slot's mode. The library
  keeps both (next section).
- **Poll.** The parameter dump always carries station param 1224, whoever changed
  the mode and by whatever path. It stays the safety net for any path that sends no
  report. End-to-end latency is one probe interval (observed 5–7 min at a 300 s
  interval).
- **Treat unsolicited traffic as a cue.** The station does push other parameter
  changes unsolicited; on fw 3.8.7.4 a P2P-made change sends the `0x047F` report
  above. Re-probing shortly after any unsolicited dump, or after a data frame that
  yields nothing, is cheap and can shorten the latency for changes that send no
  report. Unsolicited dumps are not emitted on a fixed schedule, so do not design
  the latency around them.
- The station's own event database gets an `ARMING_EVT` row within about 2 s of a
  change ([commands.md](commands.md)). That row is the fastest local confirmation,
  but it too must be queried.
- For sub-poll latency on changes that send no `0x047F`, take guard mode from **cloud
  push** and everything else from the probe.

## Selected and effective mode

| value | P2P | cloud push | library |
|---|---|---|---|
| **selected** (what the user chose; 2 = Schedule) | param 1224 | `arming` | `GuardModeChanged.mode`, `StationState.guard_mode`, `StationSession.guard_mode` |
| **effective** (in force; a slot's mode under Schedule) | param 1151, `0x047F` | `mode` | `GuardModeChanged.active_mode`, `StationState.active_mode` (1151, else `guard_mode`), `StationSession.active_mode` |

- `GuardModeChanged` is emitted once when **either** value changes, so a schedule
  boundary is one event: `mode` stays `SCHEDULE`, `active_mode` moves.
- A `0x047F` report moves only the effective mode while Schedule is selected, and the
  session cues a parameter read, because leaving Schedule for the slot's own mode (from
  the app) sends the same report. Outside Schedule, or before the selection is known,
  the selected mode follows the report. A report of the mode the session's own arm asks
  for is that arm's.
- A cloud arming push is `GuardModeChanged(mode=arming, active_mode=mode, origin=PUSH)`; a push
  without `mode` takes `arming` as the effective mode outside Schedule, else the last one
  known.
- `async_set_guard_mode(GuardMode.SCHEDULE)` is confirmed by reading param 1224 back:
  the report that follows the arm carries the slot's mode, never 2.

## Guard-mode ordering

Guard mode reaches `EufySecurity` three ways: a cloud arming push, a P2P arming push,
and the station's own state over P2P (a `0x047F` report, a parameter dump, the
read-back of an arm). One account-wide rule (`GuardModeTracker` in `events.py`) orders
them per station:

- **A push** is dropped, event and all, when its event time is more than 300 s old or
  falls in an earlier second than the station's stamp. An admitted push moves the stamp
  to its event time. A push without an event time is delivered.
- **A report** is never dropped. It moves the stamp to 30 s before it was received:
  the push for the same change (about 1 s later, in whole seconds, from another clock)
  still passes, while a push about an earlier change cannot move the mode back.
- **Inside those 30 s the station's own report stays.** A push dated before the last report
  over P2P (not the device list's copy) that changed the mode in force, and that names another
  one, is dropped too, and the session reads the station's parameters 2 to 3 s later, or when
  the station is connected again if the link is down: a change the station did not report
  itself then arrives as a report, without the push's `SecurityEvent`. A push dropped as older
  than that is asked about the same way. Without a held session that is up and whose dump
  carries both modes (a station reached on demand, one that is down), the push may be the only
  word of a change, so it is taken. The selected mode does not count: `0x047F` names only the
  mode in force, an arm to Schedule only the selection, and the push of the same change
  completes it. The eufy app shows the mode the station reports and takes a push as a cue to
  read again.
- **`GuardModeChanged`** is emitted only when the pair (`mode`, `active_mode`) differs
  from the last one emitted for that station. A change seen on both channels is emitted once, with the
  source of the channel that delivered it first; the `SecurityEvent` of each arming
  push that passes is still delivered.
- **`GuardModeChanged.authenticated`** speaks for the mode in force, not for the selected
  one. It is True when a frame or push of proven origin named that mode: a `0x047F` report
  under GCM, a dump or notify under GCM or an RSA session's own key, a push that sets a mode,
  the cloud's copy of the parameters. A selected mode other than `SCHEDULE` names it too. It is
  False when `SCHEDULE` came alone (param 1224 without 1151, or a push without `mode`): the
  mode in force is then the one held before, from any frame. It is False for the result of
  this client's own arm (a station's report that comes before it has made the change
  already).
- **`GuardModeChanged.origin`** says which of the two it came from:
  `GuardModeOrigin.REPORT` (the station's own state, over P2P or as the device list's
  copy of its parameters) or `GuardModeOrigin.PUSH` (an arming push, cloud or P2P,
  emitted right after its `SecurityEvent`). `source` stays the channel, so a P2P arming
  push is `source=P2P, origin=PUSH`.
- Stamps only move forward and persist in the session cache (`push.guard_event_ms`),
  so a push redelivered after a restart is still ordered. The last mode is not
  persisted: the first mode after a start is always emitted.

The P2P arming push is a **dormant path**: the station sends none over P2P (verified,
fw 3.8.7.4), so in practice a push is always the cloud's.

## Liveness and supervision **[verified]**

- An idle house sends nothing, and the station answers ALIVE even when the session
  is dead. A monitor watching packets reports "alive" forever on a deaf session.
- **Probe at the application level**: send the parameter dump request when no dump
  has been read for `probe_every` (library default 300 s). If no dump arrives within
  `stale_after` (30 s), tear down and back off before reconnecting (with discovery
  retries). A fresh connection is probed at once, and the failure count resets only
  after a probe succeeds, so a station that completes the handshake but never answers
  backs off instead of cycling at the minimum delay.
- **`ConnectionChanged(connected=True)` means the session answered**, not just that
  the handshake completed: it is emitted once per connection, after the first
  successful parameter read. `connected=False` follows only a `True` that was
  announced. A bare `async_connect()` emits nothing, except on a station reached on
  demand, which holds no supervised session: there a connect that fails on the key (a
  `HandshakeError`, `CipherUnavailableError` or `CipherKeyMissingError`) records it in
  `last_error` and emits `connected=False` once per outage, and the next handshake that
  succeeds clears it and emits `connected=True`. A sleeping or unreachable station
  reports nothing.
- **Background cloud failures are account events.** When a credential refresh, the
  push-token upload or the MQTT certificate request of an account given to `use_mqtt()`
  (which never logs in, [mqtt.md](mqtt.md)) hits a cloud error, `EufySecurity` emits one
  `CloudProblem` per error type until the next successful cloud call or login. Such an error is
  delivered only there: the station's `ConnectionChanged` carries
  `cause=CREDENTIALS_UNAVAILABLE` with `error=None`. The library's own cipher-refresh
  cooldown (`RefreshCooldownError`) is not a cloud problem and stays on
  `ConnectionChanged.error`. A re-fetched cipher key emits `CredentialsRefreshed` when the
  fetch returned the key the station's handshake uses (none for an RSA station left on
  its static key); a
  key rejected again is `ConnectionChanged(cause=KEY_REJECTED)` with
  `error=KeyRejectedError` (whose own `cause`, a `KeyRejectedCause`, says how the key
  failed) until the key-refresh latch lifts ([cloud.md](cloud.md)). A later rejection
  with another `KeyRejectedCause` in the same outage is emitted again.
- **Diff the first dump after a reconnect against state kept from before.**
  Re-seeding from it would swallow exactly the change that happened while the
  session was down.
- Schedule the probe from the last successful parameter read, never from "last data
  received". Media, fetches and pushes are data too: a camera streaming for hours
  would otherwise postpone the guard-mode poll for hours.
- One long-lived monitor session per station, plus short-lived sessions for fetches,
  at most one at a time (the session budget, [p2p-transport.md](p2p-transport.md)).

## Cloud push (FCM)

### Registration **[verified]**

The app uses FCM as its only push transport **[app]**. A headless client registers
**as the Android app**, not as a web-push client:

| step | what | detail |
|---|---|---|
| 1 | Android checkin | Google checkin with a synthetic, persisted `androidId` and security token. Profile fields (IMEI, MAC) are derived from the install's own `openudid` so that each install is a distinct, stable device. |
| 2 | Firebase Installations | project `batterycam-3250a`. The API key is restricted to the app, so the request must send `X-Android-Package: com.oceanwing.battery.cam` and `X-Android-Cert: <app signing cert SHA-1>`. Constants: `push/const.py`. |
| 3 | `c2dm/register3` | as the app package, sender `348804314802`, with the installation auth. The result is the FCM token. |
| 4 | eufy registration | `POST app-push-{region}-pr.eufy.com/app/push/register_push_token`, body `{"token": T, "is_notification_enable": true, "voip_token": T}`. MegaCrypto-encrypted and signed with the ordinary eufy.com identity, not the security realm ([cloud.md](cloud.md)). There is no platform field: `os-type: android` selects FCM. |
| 5 | MCS | hold the socket to `mtalk.google.com:5228`. Messages arrive as plain `app_data` key/value pairs. |

- A web-push registration fails twice over: the Installations call is rejected
  without the Android headers, and web-push payloads arrive ECE-encrypted instead of
  as plain `app_data`.
- **Re-register the token with eufy on every start.** There is no unregister
  endpoint, and a token the backend dropped simply stops receiving. The call costs
  one signed POST on a cached session.
- `androidId` (Google's) and `openudid` (eufy's) are separate identities. Mint both
  per install and never reuse another install's. Several registrations on one
  account (the phone plus headless clients) all receive pushes.
- The MCS socket is long-lived, with heartbeats of 60 s from the
  server and 120 s from the client.
- The upstream FCM client gives up after repeated connect failures and does not
  retry on its own. The listener therefore supervises it: when the client stops
  listening it is rebuilt from the stored credentials, with a back-off that starts
  at 5 s and doubles to a cap.
- A checkin that fails for a network reason or a 5xx keeps the stored device and
  raises. Only an explicit rejection registers a new `androidId`, because every new
  device orphans the tokens registered for the old one.
- Registration errors are typed: network failures, timeouts and 5xx/429 are
  `CommunicationError`, rejections and malformed replies `CloudApiError`. The whole
  start is bounded by a 60 s deadline.

### Message **[verified]** (fields) / **[app]** (full list)

| outer key | meaning |
|---|---|
| `payload` | the event body: base64 (URL-safe or standard, padding optional) of NUL-terminated JSON, **not encrypted**; text starting with `{` is read as JSON itself **[app]**. Parsed strictly with bounded nesting; a body that does not decode lifts no event field |
| `doorbell` | a video doorbell's event body **[app]**: when non-empty it is read instead of `payload`, in the same two encodings. Its fields are strings (`"event_type": "3103"`), read like the payload's |
| `span_id` | **redelivery key**, lifted as `SecurityEvent.push_id`. The backend redelivers on reconnect and re-registration. The app keeps a 1000-entry ring; the listener keeps its own. It never matches the P2P copy of the same event: see [De-duplication across channels](#de-duplication-across-channels). |
| `app_tab` | the handler the eufy app hands the message to **[app]**: `eufy_security` (security), `eufy_care` (baby care: baby cameras, sock) and `eufy_pet` (pet cameras) carry the event body below and are kept; `eufy_home` (robot vacuums) and `eufy_life` (eufy Life products: scales, lights and others) belong to other product lines and are dropped. A message without `app_tab`, or with another value, goes to the security handler, as in the eufy app, and is kept. Lifted as `SecurityEvent.product_line` (see **Product lines** above). |
| `type` | **device** type, not event type. ≥ 10100 = account-level server push (device removed, invitation, alarm notify). These decode raw-only: no fields are lifted. A message with a `doorbell` body is a video doorbell's push (device type 5) whatever its `type`, never a server push **[app]**. |
| `event_type` | detection, same 31xx enum as local |
| `station_sn`, `device_sn` | an empty `device_sn` falls back to the inner `device_sn` (short key `s`); a push naming neither from a standalone camera (its own station) is the camera's: the client sets its `device_sn` to the station serial, as the eufy app does |
| `event_time`, `push_time`, `server_receive_time` | epoch, **seconds or milliseconds**: multiply by 1000 when < 10¹⁰ (10 digits or fewer). Every captured `event_time` was seconds (10 digits). The time checks above run after this conversion. |
| `message_id`, `trace_id`, `push_type`, `event_level`, `title`, `content`, `origin`, `push_control` | metadata and pre-rendered text; `content` tells the stop of an alarm push without `alarm_type` (see `alarm_phase` under [Station pushes](#station-pushes-arming-and-alarm)) |

**Inner payload.** Newer firmware uses the long names of the local payload. Older
firmware uses single letters, and **one payload has been seen mixing both**, so map
short keys onto long ones instead of choosing a dialect:

| short | long | short | long |
|---|---|---|---|
| `a` | msg_type | `t` | event time, **seconds** |
| `s` | device/station serial | `m` | online "0"/"1" |
| `c` | channel | `e` | sensor open "1" |
| `n` | name | `k` | cipher id (thumbnail key) |
| `p` | clip file | `f` | person name |
| `i` | fetch/face id (hex), `SecurityEvent.fetch_id` | `j` | sense id (hex) |

`fetch_id` must be 1-16 hex digits, and `session_id` printable ASCII without spaces (at
most 64 characters); anything else is listed in `rejected_fields`. The push listener's
debug line (`push event: …`) names the kind and whether the push carries a face id (by its
length only), a person name, a `pic_url` (`https`, `station` or `other`) and a
`session_id`, with the `push_count` and the outer field the body was read from (`body
doorbell`, `body payload`, or `body none` without either). Its device is the one the push
names: a standalone camera's push that names none shows `device None` there, and the
client's debug line `push names no device: read as standalone camera …` or
`… lock …` follows when it sets that device's serial.

**Redelivery.** Because the token is re-registered on every start, old messages
come back after a restart. The listener persists its dedupe ring (span ids with
first-seen times, expiring after 7 days) in the session cache. A redelivered or
out-of-order arming push is dropped by the [guard-mode ordering](#guard-mode-ordering),
so it never overrides a newer mode.

**Guard mode.** An arming push has `msg_type` 9 (`a: 9`) with `arming` (the guard
mode) and `mode` (the mode in force), plus `alarm`, `alarm_delay`, `user_name`, and
a `rec_content[]` record whose `account` is the owner id **[verified]**. The
top-level `user_name` is whatever the arming client sent. The `user_name` inside
`rec_content[].str_extra` is station bookkeeping (it can read `admin` for the same
event). Neither is authenticated. An arming push whose event time is rejected
(implausible or far ahead of the clock) does not lift `guard_mode` either, since it
cannot be ordered; both names are then in `rejected_fields`. The fields and the
properties derived from them are described under
[Station pushes](#station-pushes-arming-and-alarm).

### Lock pushes **[declared: app]**

A smart lock's push carries its `event_type`; the eufy app sets its lock card from it.
The library does the same for a device graded `lock` (`Station.note_lock_push` for a lock
of one of the client's stations, called for every delivered push; the client's own reading
for a listed lock no station of the client serves), emitting `LockStateChanged` with
`source` `push`:

| `event_type` | state |
|---|---|
| 257-261, 269, 270, 530, 532, 538, 549, 550, 562 (unlocked: by hand, automatically, by code, fingerprint, app, temporary code, NFC, palm, one key, face, Matter) | `unlocked` |
| 262-268, 271, 531, 533, 551, 552, 561 (locked by the same methods, the keypad, automatically) | `locked` |
| 517, 519 (mechanical fault) | `jammed` |
| 516 (the lock went offline) | `unknown`: the app sets a code its card shows as its fault state; the library does not call an offline lock jammed |

A lock push can name the user in `nick_name` when the eufy app names a user: a code,
fingerprint, app, temporary code, NFC, palm or face (`event_type` 259, 260, 261, 264,
266-271, 530, 531, 538; `devices.locks.PUSH_USER_EVENTS`). Both decoders lift that into
`SecurityEvent.person_name` when `person_name` is empty, the same field an
identified-person detection uses. An automatic lock, a turn by hand, the keypad, one key,
Matter, a jam or an offline report names no user, even when the payload carries
`nick_name`. The push still names no detection (`SecurityEvent.detection` is None),
whatever `person_name` says.

`SecurityEvent.lock_method` is how that push says the lock was locked or unlocked, a
`LockMethod` (`devices.locks.PUSH_METHODS`). Unlock and lock of one method share the
name: `manual` (one key too, 532 and 533, as the app's notification words it),
`automatic` (258 and 265), `passcode`, `fingerprint`, `app`, `temporary_passcode`, `nfc`,
`palm`, `face`, `matter`; 263 is `keypad` (one tap on the lock). Any other event has
`lock_method` None, 516, 517 and 519 included.

Other lock pushes (low battery, a door left open, tamper) set no state. A lock's own status
report (over its station after a lock command, or over the MQTT broker,
[mqtt.md](mqtt.md#lock-commands); one of a lock of the [1961](locks.md#1961-json) or
[1911](locks.md#1911-a-ble-frame-through-the-station) form also without a command) sets it
with `source` `lock`
([locks.md](locks.md#commands)). Between them the lock state comes from its lock-state
parameter (1912 behind a station, 6000 for a lock that is its own station; the `lock` block
of its settings file), from a dump, a parameter notify or the device list's copy. A lock no
station of the client serves (a Wi-Fi lock without a P2P id, a lock behind a station this
client does not run) has the same reading, kept by the client from the device list's copy,
its pushes and its MQTT status reports. The cached device list keeps its last reading taken as
that copy, with the reading's own time (the eufy app writes each status into its record), as
it keeps that of a lock that is its own station reached on demand, so a restart reads the
same state: also an unlocked reading taken or kept over a later dated locked report. Only a
cached value dated after everything the reading knows, and not ahead of the client's clock,
stays instead. A push state without a code is kept as the app's code for it: `jammed` as 5
(`intermediate`), offline as 0 (`initial`). Whether the order of two reports was unknown is
not kept. The client fetches the list once at start
(beside the stations' start) when no list was fetched in this run, then on the cloud-state
interval. Whether such a lock's broker connection is up arrives as `MqttConnectionChanged`
([mqtt.md](mqtt.md#the-client)), and whether eufy lists the lock as online as
`DeviceOnlineChanged` (`EufySecurity.device_online`, [cloud.md](cloud.md#online-status);
[which pushes](#pushes-that-say-a-lock-is-online) say so). Every source feeds one reading
per lock, and the newest report wins, with the guard mode's bounds:

- a push (dated by its event time, by its arrival without one) is dropped when it is more
  than 300 s old, older than the last push taken for that lock, or more than 30 s older
  than the lock's last status report or dated parameter report (its arrival over P2P or
  MQTT, the cloud's upload time of its copy). The order of that last report and a push of
  another state dated no later than it is unknown, as they are dated by two clocks. Such a
  push is taken, unless it says locked and the report an open state (any but locked,
  locking and privacy mode): then the reading stays and nothing is emitted, so a lock push
  dated before that report does not show an open door locked (one dated after it does,
  also when only its clock runs ahead). Either way, until a report that settles it (a
  later push, a push of the report's state, the lock's own report, a parameter report
  taken), the push neither ends a command's wait for its state, nor does the reading stand
  for a report the lock did not send. A push dated before a command was sent does not end
  that command's wait either ([locks.md](locks.md#commands));
- the lock's own status report (dated by its arrival) is always taken, and its code
  becomes the lock's last value;
- a parameter report is taken when its value differs from the lock's last value and it
  arrived after the lock's last status report, and also when it repeats the value but dates
  from after the push or status report the state came from (a dump taken after a push
  replaces it), or comes from the station while the state is the device list's copy or the
  last value is a copy that was kept out (until the next push or report taken). A
  push-only state (`jammed`) therefore lasts until the next such report. A changed value
  from the device list's copy dated more than 30 s before the lock's reading is about an
  earlier state and is dropped. One dated up to 30 s before it, or at the same time as a
  push or the lock's own report, is of unknown order: it replaces a closed reading
  (locked, locking, privacy mode) and never an open one (also not when it dates from after
  the reading but before an open last report). A reading it leaves in place stays without
  an event, and when the two name different states it does not stand for a report the lock
  did not send until the next report taken. So when the lock really was locked again but
  that push or copy is dated earlier (clocks that differ, or a dump that still held the
  earlier value), it reads unlocked until its next push, report or dump, or a copy with a
  later upload time; the same copy listed again changes nothing. A copy without an upload
  time never replaces a dated reading (it is taken only while every reading the lock has
  is undated). While a lock command is out, a copy undated or dated before its send, a
  dump or notify that came in before the send, or a dump that repeats the value the
  station had reported on the current connection by then, does not end its wait, nor the
  `locking` or `unlocking` it left;
- after the offline push (516) a dump that says the lock is locked, locking or in privacy
  mode is not taken while the same station lists the lock as offline (its 1131 is a number
  other than `1`): the value may date from before, and the bolt can have been turned by hand
  since.
  The lock reads `unknown` until a push, a notify or its own report names a state, or a dump
  that lists it as online or gives another state. Once the station lists it as online, its
  value is taken, also when it only repeats the old one; whether that value is fresh then
  is not known.

### Pushes that say a lock is online

A push only the lock itself can have caused ends its offline reading
(`EufySecurity.device_online`). This is the library's rule: the eufy app has none, and it has
not been seen on a device.

| push | says the lock is online |
|---|---|
| unlock, lock, mechanical fault (the first three rows [above](#lock-pushes-declared-app)) | yes |
| a kind of `SecurityEvent.detection`: a ring, motion, a person, a pet, a vehicle, crying, a sound | yes |
| an `event_type` the library does not name, also where `detection` takes a kind from the other fields | no: eufy's servers may have sent it |
| low battery | no: eufy's servers hold a copy of the level, so it may not come from the lock |
| tamper and other lock alerts | no: the library does not name their codes |
| 516 (the lock went offline) | no: it only makes the client fetch the device list |
| arming, alarm, account, invitation and firmware messages | no |

The push counts from its event time, taken up to 30 s later as the two clocks differ, so one
delivered late or once more does not bring back a lock that a later list has offline. Without
an event time it counts from its arrival, except a further copy (`enriches`), which then does
not count. It counts for the device it names; one that names none is about its station, so it
counts for a lock that is its own station and never for a lock paired to one.

## De-duplication across channels

With cloud push on, a detection arrives twice, once per channel, and the station can
announce it again (`push_count` > 1). The cloud's `span_id` exists only on FCM, but the
inner payload of both copies carries the same `unique_id`. `EufySecurity` passes every `SecurityEvent` from both
channels through one `EventDeduplicator` per account before emitting it
(`EufySecurity(deduplicate=False)` turns this off). The ring outlives session
reconnects. It holds at most 256 keys, each for one hour.

**Key.** `kind` is `detection` for a camera detection (motion, person, pet, vehicle,
identified person, stranger, and a pet camera's dog, lick and poop) and the `event_type`
for anything else, so pushes that classify one detection differently (a motion push,
then the same detection with a face id or as 3102, a pet push then a dog push) are one
occurrence. The kind is read as on a security push whatever the product line, because
only the cloud copy names the line (*Product lines* above): the P2P and cloud copies of
a pet camera's 3107 get one key. A line code that names no detection (a baby camera's
3107 and 3108, leaving and entering the safety zone; a pet camera's 3107 moving, 3111
barking, 3112 diary entry) is therefore keyed as a detection too: in the session or
under the `unique_id` of the recording's detection, or in the same second as a detection
push, it can be absorbed into that detection (an enrichment, or dropped). Every other
kind (a doorbell press, crying, a sound, a code no enum names) is an occurrence of its
own, also under the `unique_id` or `session_id` of a detection, keyed by its session
alone as the eufy app's notification ids are for a HomeBase 3's devices (its doorbells
included) and on the care lines: one notification per session, whatever kind it names (a
baby camera's crying and sound in one session are one notification; a standalone
doorbell's own path also adds the event type) **[app]**. A standalone doorbell's pushes
(a `doorbell` body, without `unique_id` and `session_id`) are keyed by time in the
library. Within such an occurrence the kinds of their own are not ranked, as the app
ranks none: the app shows every push of a session as a notification of the push's own
kind (a press with the ring sound chosen by `event_type` 3103), replacing the session's
notification and alerting again on the baby and pet lines **[app]**; on a HomeBase 3's
devices it replaces the shown notification's text without a new alert **[app]**. The
first push of each `event_type` in an occurrence is delivered as its own alert, with
`enriches` False, in any order (on a HomeBase 3's devices that alert is the library's
rule): a baby camera's crying after its sound, its sound after its crying, a press after
a sound and a sound after a press (a code no enum names follows the same rule, the
library's own); the other copies of that push and its `push_count` > 1 repeats are
merged as usual, also a `push_count` > 1 push of the kind under its own `unique_id` at
its event time. One `dedupe_key` can therefore carry several events with `enriches`
False. `SecurityEvent.dedupe_key` = `unique:<unique_id>` for a detection when the
payload carries a `unique_id`, and `unique:<unique_id>:own:<session_id>` for another
kind (`unique:<unique_id>:<kind>` without a `session_id`), so a press in a new session
of one recording is another occurrence while the two channels' copies of one press still
match; else `session:<device_sn>:<session_id>` when it carries a `session_id` (`:own`
appended for another kind); else `device_sn:event second:kind`. The last compares the
event time in **seconds**, because a cloud time without an inner time is whole seconds
while P2P `trigger_time` is milliseconds.

**Several pushes per detection [app].** The eufy app treats the pushes of one session
(`session_id`), or with one `event_time`, as one notification and lets the later one
replace it: its text, so its kind, and its picture. A second push for the same clip
(`file_path`) with a `pic_url` is dropped, and a `push_count` > 1 push is shown silently.
The library keeps one occurrence and admits a later copy as an enrichment when it adds a
kind (below); it does not reproduce the app's "latest wins" for a less specific kind.

**Which time [verified].** For a detection the FCM *outer* `event_time` runs about 3 s
later than the inner payload's `create_time`, so a key built from the outer time lands
in a later second than the P2P copy's and misses it. The inner payload of both copies is
byte-identical and carries
`create_time`/`trigger_time` in ms plus the recording's `unique_id`, `record_id` and
`session_id`. The cloud decoder therefore takes `event_time_ms` from the inner
`trigger_time`/`create_time` when present, and the outer `event_time` only otherwise
(arming and alarm pushes carry no inner time). An inner time outside the plausible
millisecond range (a `doorbell` body's `create_time` has no declared unit) yields to the
outer or inner `event_time` when the push has one; that one is seconds or milliseconds
by its length (more than 10 digits = ms) **[app]**.

**Attached records.** A copy's `thumb_path`/`crop_path` come only from records bound by
`record_id` ([Binding the attached records](#binding-the-attached-records)).

| copy | outcome |
|---|---|
| station scope (msg_type 9, 10, 16) | always delivered: an alarm stop can reuse its alarm's time |
| no device or no event time | always delivered |
| key not seen, or forgotten | delivered, a `push_count` > 1 repeat too (its first copy may have been lost while a channel was down) |
| key seen, the copy names a kind of its own (not a detection), and its `event_type` was carried by no earlier copy (another kind of its own came first in its session) | delivered as new, `enriches` False: that kind's own alert (a ring for a press, crying after a sound) |
| key seen, and the copy carries a media path (`thumb_path`, `crop_path`, `video_path`) no earlier copy had | delivered as an **enrichment**: `SecurityEvent.enriches` is True. Typically the P2P copy, with the thumbnail and crop, after the cloud copy. Update the occurrence already shown; do not count a new detection. |
| key seen, and the copy names a picture source (`SecurityEvent.picture_sources`) no earlier copy named | delivered as an enrichment: fetch the push picture again ([Push pictures](#push-pictures)) |
| key seen, and the copy's `detection` was not delivered yet and is at least as specific as the most specific so far (motion < person, pet, dog, vehicle < stranger < identified person) | delivered as an enrichment: update the occurrence's kind (motion becomes person), do not count a new detection |
| key seen, nothing new | dropped; counted in `dropped_repeats` when `push_count` > 1, else `dropped_duplicates` |

The push listener also drops FCM redeliveries by `span_id` (`SecurityEvent.push_id`)
before anything reaches the deduplicator.

## Choosing a channel

| need | use |
|---|---|
| camera detections on the LAN | local push where `Station.local_events` is verified: sooner, richer paths, no internet |
| camera detections of any other station (a HomeBase 2) | cloud push; the push names no recording, so find it with `Station.async_wait_recording_for_detection` (matched by camera and time, see the [HA guide](../how-to/home-assistant.md#the-recording-of-a-detection-that-names-none)) |
| guard mode, within seconds | cloud push (`arming`) |
| guard mode, authoritative | parameter dump (station 1224) |
| batteries, RSSI, storage, settings | parameter dump + local change pushes |
| anything while the station is unreachable | cloud push |
| history and backfill | event database query (1306), or the cloud `app/events/list` API **[app]** |

The AWS IoT MQTT topics (`cmd/eufy_security/<PN>/<SN>/{req,res}`) carry the same
envelope, but carry no camera event traffic, and no arming path exists
over MQTT or REST **[app]**. Arming is P2P only.

## Camera activity counters (observed, not individual detections)

`StationActivity` watches the **existing** station parameter snapshots. A camera's
`detected_events` (parameter **1192**) increasing emits `DetectedEventsCounted`, while
`recorded_events` (parameter **1193**) increasing emits `RecordedEventsCounted`. These
observations cause **no additional station requests**, cloud reads or
recording-history queries. The two counters are independent; recordings need not
match detections 1:1.

Counters are observed only when a parameter snapshot is processed: a consumer's
`Station.async_update()`, the session's liveness read (every 5 minutes by
default), a dump or notify sent by the station, or, for an on-demand station,
a woken read or cloud device-list refresh. In hardware tests so far, no station
sent these counters unprompted. An event therefore arrives at the first read
after a trigger, potentially up to one polling interval later. Counter steps
between reads merge into one observation. The counted events from a read are
emitted before that read's `StationStateChanged`.

The first positive counter value after startup, after an actual station link loss
(not a normal on-demand idle close), after a device disappears or is explicitly
offline, or after a counter becomes unavailable
establishes a baseline. Known non-camera models are excluded; uncatalogued
devices can also emit events if their activity counters increase. An absent
online flag (`online=None`) is unknown, not offline; an
explicit offline report (`online=False`) excludes the device. Zero never establishes a new baseline. When a positive baseline exists,
zero holds it until the next positive reading. Recovery at or above the held
value reports only the difference; recovery below it is treated as a reset
to zero and reports the new count. A decrease without an intervening zero
rebaselines without emitting an event.

This avoids false cumulative-count bursts and preserves activity across
temporary zero dips. Initial zero-to-positive transitions are deliberately
not counted, including on new cameras. A genuine reset followed by a rise
to or above the held value cannot be distinguished from a temporary dip. A jump by N emits
**one observation with `count=N`**, not N invented timestamps. `observed_at` is
the UTC time the host noticed the counter
change, not the time of any particular motion or recording.

These events are **counter-derived only**. Counter 1192 includes camera
triggers subsequently discarded before an accepted detection or recording;
`DetectedEventsCounted` does not assert that an accepted detection occurred.
Counter 1193 increments reflect the station's Recorded Events statistic, not
proof of a completed or playable clip. Existing P2P/FCM detection pushes remain
`SecurityEvent` events and never generate a counted-events fallback.

A rise in 1193 is evidence that the station's recording *counter* increased; it is
**not** proof that a media file is finalised, browsable or downloadable. It carries
no clip id or path. Counter reporting can vary by model and firmware. HomeBase 2
counter changes with notifications disabled have been observed. See the
[hardware-verification matrix](../reference/hardware-verification.md) for
tested models; do not assume identical reporting on other devices or firmware.

## Motion sensor activity

**[Reported by a contributor: T8910 behind HomeBase 2]**

React to motion must be enabled in the eufy app for local motion activity.
Push notifications are not required.

Parameter 1605 contains the last PIR motion timestamp in epoch milliseconds
(`SubDeviceState.pir_event_ms`). It advances during normal operation, including with
notifications and the status LED disabled. No walk-test mode is required.

For models declaring `sensor_motion_trigger_time`, `StationActivity` observes
advances of the reported timestamp and emits `MotionActivity` with `station_sn`,
`device_sn`, `event_time_ms` and `observed_at`. Existing parameter reads,
parameter notifications and cloud device-list values for paired sensors
share the same observer. No additional polling, station requests or cloud reads
are required; cloud notifications are not a prerequisite.

The first usable reading and the first fresh reading after reconnect or rebuild
establish baselines without emitting. Duplicate, zero, missing and backward times
neither emit nor replace the last usable baseline. A missing or explicitly offline
device establishes a new baseline on return.

This is a library-derived observation of the sensor's latest reported motion,
not an eufy detection notification or an occupancy state. It cannot count motion
occurrences between reads. Hardware observations are listed in the
[hardware-verification matrix](../reference/hardware-verification.md).
