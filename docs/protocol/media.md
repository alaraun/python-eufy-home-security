# Media

Three ways to get pixels from a camera behind a HomeBase 3, cheapest first:

| source | command | result | wakes a battery camera |
|---|---|---|---|
| event thumbnail or crop | 1308 image fetch | 640×360 JPEG (about 34 KB), crop JPEG | no |
| event recording | 1025 playback or 1024 download | the recorded HEVC + AAC stream. Its first keyframe is the 3840×2160 trigger frame. | no |
| live stream | 1003 start / 1004 stop | live HEVC 3840×2160 at 25 fps + AAC | yes |

Code: `src/eufy_home_security/p2p/media.py` (payload builders, frame parsing,
keyframe decrypt, `MediaDecoder`), `p2p/session/` (open, stop in `media_slot.py`;
`MediaStream` in `media_stream.py`: receive), `p2p/messages.py` (image request and decode).

## Library API

```python
async with await station.async_open_live(channel=0) as stream:  # or device_sn=
    async for frame in stream:  # MediaFrame(kind="video"|"audio", data, is_keyframe, timestamp_ms)
        ...

stream = await station.async_open_recording(storage_path, channel=1)  # ends by itself
frame = await station.async_trigger_frame(storage_path, channel=1)  # first keyframe
# Third keyframe instead of the default first.
frame = await station.async_trigger_frame(storage_path, channel=1, keyframe_number=3)
frame = await station.async_event_trigger_frame(event, trailing_frames=8)  # + P-frames
frame = await station.async_event_trigger_frame(event, keyframe_number=3)
image = await station.async_preset_image(device_sn, preset=1)  # pan/tilt: turn, settle, keyframe
```

- **Trigger frames use a short-lived session.** `async_trigger_frame` (and
  `async_event_trigger_frame`, and `async_snapshot(recording=...)`) opens a second
  `StationSession` to the same station with the same credential provider, plays the
  recording (1025) there, takes a keyframe and closes that session in all
  cases: its CLOSE stops the station within about 5 ms (below).
  `async_trigger_frame`, `async_event_trigger_frame` and `async_snapshot` with a
  `recording` return the `keyframe_number`-th keyframe (1-based, default 1) plus up to
  `trailing_frames` P-frames, never past the next keyframe. If fewer keyframes exist,
  they return the last one's picture group. Each later keyframe plays one more picture
  group while holding the station's trigger-frame lock; requesting past the end plays the
  whole recording. `async_camera_image` takes `keyframe_number` for `TRIGGER_FRAME`;
  `async_event_image` returns the first keyframe. The station's long-lived session
  is never flooded by the rest of the recording and never waits for it to drain.
  - The short-lived session binds an **ephemeral local port**, also when the station's
    session pins one: the pinned port is already bound. A firewall that admits only
    the pinned port makes its discovery fail (`StationUnreachableError`).
  - One short-lived session per station at a time; concurrent calls queue. It is
    counted in the station's session budget below, so live streams never take its
    place.
  - `SessionStats.trigger_frame_sessions` counts them.
  - `async_event_trigger_frame` takes the camera from the event's `device_sn` when it
    is paired to the station, else from its `channel`, and raises `UnsupportedError`
    for an event without `video_path`, of another station, or naming no camera.

- A session carries **one media stream at a time**; a station serves several at
  once, one per session **[verified]**: a HomeBase 3 streamed six cameras' live views
  on six sessions at full rate, and a T8170 four views on four sessions.
- **Live on a HomeBase: an extra session per concurrent stream.** The first live open
  takes the station session's slot. While that slot holds any stream (another camera,
  the same camera, a recording), `async_open_live` connects an extra session to the
  station (same credentials, learned address, an ephemeral local port, one handshake of
  about 0.5 s), opens live there, and the stream's end (close, failure, first-frame or
  idle timeout, an unread stream reclaimed) closes that session with a PPPP `CLOSE`.
  - **The session budget** (`StationSession.max_sessions`, default
    `DEFAULT_STATION_SESSIONS` = 6, from `MIN_STATION_SESSIONS` = 2 to
    `STATION_SESSION_LIMIT` = 9): the station session, one trigger-frame session and
    `max_sessions - 2` extra live sessions, so `max_sessions - 1` live streams (5 by
    default). The default leaves 3 of a HomeBase 3's 9 sessions to the app and other
    clients; at 9 nothing is left, and the station CLOSEs someone's session when another
    client connects. Past the budget, `LiveStreamLimitError` (a `CommunicationError`,
    `limit` = `max_sessions - 1`) at once, nothing sent; with `wait=True` the open waits
    for the slot or an extra session to free, for at most `first_frame_timeout`, then
    raises it. The budget can change at any time: lowering it ends no stream, raising it
    serves waiting opens at once.
  - A live still (`async_snapshot` without a recording) and a preset capture are live
    opens and take the same route: beside a live view they run on an extra session
    **[verified, HB3: stills of the viewed camera and of another camera]**. A camera
    streamed over a WebRTC live call takes its live still from the call instead
    ([rtc-signaling.md § Live view](rtc-signaling.md#live-view-app)).
  - The wake backoff (`CameraWakeError`, `wake_backoff_left`) is shared: a wake
    failure on an extra session refuses the next open of that camera on any session.
  - `SessionStats.extra_live_sessions` counts them, `extra_live_sessions_open` is the
    number open now; their own media counters are not included.
  - Closing the station session closes its extra sessions.
  - A standalone camera (one camera, 4 sessions in all) and recordings, trigger frames
    aside, keep the one slot: a second open raises `CommunicationError`, or waits.
- With `wait=True` (on `async_open_live`, `async_open_recording`, `async_snapshot` and
  `async_preset_image`; `async_camera_image(…, LIVE)` waits unless given `wait=False`) an
  open that needs the busy slot instead waits for it, for at most `first_frame_timeout`,
  then drains as below. The wait holds no lock: commands and parameter reads issued
  meanwhile go out at once. Closing a live stream sends its stop (1004), and the session's
  next command (the next open included) goes out only after the stop's receipt, at most
  20 s after the stop (`MEDIA_STOP_RECEIPT_WAIT`): the eufy app sends one command to a
  device at a time, each after the previous one's result **[declared: app]**. Device-ping
  answers do not wait. On an RSA session the receipt is the result of the stop's own send,
  and a stop not answered within the wait no longer awaits one: if its result still comes
  later, it is taken for the result of the next send of the stop's frame type, as on a GCM
  session. A GCM receipt names no send, so there a late receipt of an earlier command of
  the stop's frame type (on a HomeBase 3 most commands are 1350s) ends the wait too.
  Measured: a HomeBase 3 answers its cameras' stops, the 1350 command and the bare 1004
  alike, with a receipt of the same type within 7-35 ms, a standalone T8170 answers its
  bare 1004 with a receipt of the same type, and a standalone T8203 doorbell answered its
  bare 1004 after about 3 s (one sample). Not measured: a HomeBase 2's bare 1004, a
  T8025's stops and the other standalone devices; one that never answers holds the next
  command the whole 20 s, logged at INFO once per session (`no receipt for the live stop
  within 20.0s`). A live or preset image of a pan/tilt camera reads the preset slots
  (6034) on its stream before closing it, as the eufy app reads them with its live view
  open, so the image waits for no stop of its own; the next command after it does. Closing
  a recording sends nothing: no command stops a playback, and `STOP_DOWNLOAD_VIDEO` (1051,
  app enum `DOWNLOAD_CANCEL`) would stall the session's command queue (below).
- **A closed recording keeps flowing.** Channel-1 frames carry no stream id, and
  nothing but closing the session stops a playback. A recording opened with
  `async_open_recording` and closed early on the station's session therefore still
  arrives to its end (a live stream's in-flight frames too), so before sending the
  next open the session waits until channel 1 has been quiet for 0.5 s (at most 5 s).
  Trigger frames never need this wait: their session is closed instead. The wait
  does not block other requests on the session: commands issued meanwhile go out
  at once, and the open re-checks for quiet before it sends. As a
  backstop, a stream pins the wrapped key of its first keyframe that decrypts to
  Annex-B and drops keyframes wrapped under any other key. Before that first
  keyframe, a keyframe that does not decode under the stream's RSA key (see
  [keyframe decryption](#keyframe-decryption-verified)) is dropped the same way,
  logged at DEBUG; it is a WARNING only when no keyframe decodes by
  `first_frame_timeout`. A keyframe with the pinned wrapped key that still does not
  decrypt to Annex-B is the rest of the keyframe before it when that one is still held
  ([frames in parts](#frames-in-parts-app)); otherwise it is corrupt
  and logged as a WARNING (`media_keyframes_rejected`; its shape in
  `media_rejected_keyframe` with `since_keyframe_ms`, the stream's `channel`, `gap_ms`
  since the previous video record and that record's `previous_outcome`).
- Video and audio are delivered from the first keyframe on, video already
  decrypted: Annex-B in the camera's codec (HEVC or H.264, `MediaFrame.codec`, read
  from the keyframe's picture) that a decoder accepts as is, each frame whole and
  starting with a start code ([frames in parts](#frames-in-parts-app)). Audio is ADTS
  AAC.
- A slow reader does not stall the session: past 250 buffered frames (video and
  audio together; more after an [end-to-end key fetch](#end-to-end-encrypted-recordings-app)),
  new frames are dropped, video until the next keyframe, and
  counted in `stream.dropped` (`media_frames_dropped_for_reader`). A keyframe that
  does not decode, a frame with no NAL unit or a part whose frame already went out skips
  video to the next keyframe, counted in `stream.skipped`
  (`media_frames_skipped_for_keyframe`). A stream nobody reads (full and dropping, or
  past its deadlines) is reclaimed by the session: slot freed, stop sent. A reader that
  sends a bounded command before it closes the stream keeps it open meanwhile
  (`MediaStream.keep_open()`), and such a stream is not reclaimed (frames past the bound
  are still dropped): a live or preset image reads the preset slots that way.
- **A live stream waits through a quiet gap**, as the eufy app's player does
  **[declared: app]**: after 3 s without a frame (`MEDIA_LIVE_WAIT`) its held last frame
  is delivered and the stream stays open (the app shows its loading state then);
  `stream.stalls` counts such gaps. It ends only after 28 s without a frame
  (`MEDIA_LIVE_IDLE_TIMEOUT`, the app's 25 s on top of the wait), then like any idle end
  (`stream.ended`, stop sent). The library sends nothing extra during a gap: the 1139 ping
  to a standalone device goes on at its own rate. A record without a start code that
  arrives after the gap cannot join the frame already delivered: video resumes at the next
  keyframe. A recording (1024, 1025) has no such wait: a pause keeps its held frame, whose
  later parts still join it, up to its idle timeout (below).
- A recording ends on the station's **end-of-playback frame** (`0x0402` = 2, GCM-tagged
  or under the static key, below): the frames already queued are delivered, then
  iteration stops. Only a recording
  that has delivered its first keyframe takes it, because the frame carries no stream
  id and an earlier playback's end can arrive just after the next open. Without one
  (a lost frame) the stream ends after 3 s without a frame
  (`idle_timeout`); its last frame, still held ([frames in parts](#frames-in-parts-app)),
  is delivered then. A HomeBase 3 sends no end-of-playback frame after a 1024 download.
- A download (1024) ends on the station's **end-of-download frame** (`0x0518`, below)
  once no media has arrived for 0.5 s (`MEDIA_DRAIN_GAP`), so frames still in flight
  are delivered first; only a download that has delivered its first keyframe takes it.
  Without one it ends after 15 s without a frame (`MEDIA_DOWNLOAD_IDLE_TIMEOUT`, the
  eufy app's limit for a download without progress): a station can pause a download for
  more than 3 s and then send the rest. `MediaStream.end_frame` tells an end frame
  (either kind) from the idle wait.
- No frame within `first_frame_timeout` (25 s live, the eufy app player's limit; 10 s
  recording) raises
  `CommandNotAppliedError` when the station acknowledged the open, the owner-id
  case, and `DeviceTimeoutError` when it did not. Frames that arrive without a
  keyframe that decodes raise `ProtocolError`. A reply with a non-zero code raises
  `CommandRejectedError` (`AccountRejectedError` for −104).
- A HomeBase live open answered with a wake-failure receipt (−204, below) raises
  `CameraWakeError` at once, and the session refuses further live opens of that
  channel for `WAKE_BACKOFF` (60 s, 300 s, 900 s), raising `CameraWakeError` with
  `retry_after` and sending nothing.

## Stills (1308) **[verified]**

Request and reply shapes: [commands.md](commands.md). Paths come from an event push
(`rec_content[].thumb_path`, `pic_content[].crop_path`) or from event-database rows.

- Reply `0x051C`, ECB-tagged: `{"file": "<path>", "content": "<URL-safe base64>"}`.
- On HomeBase 3 the content is a **plain baseline JPEG**, 640×360 for thumbnails.
- A T8170 standalone camera (fw 3.3.5.4) answers in clear JSON under the ECB tag, and
  its stills are **V1** (below), 640×360 once decoded **[verified]**.
- Check the magic before decoding anyway. The app's image loader recognises
  header-encrypted variants, for stills and for the pictures a detection push names
  (an https `pic_url`, a face crop) alike **[app]**:

| first bytes | variant | encryption | key | library |
|---|---|---|---|---|
| `ff d8` | plain JPEG | none | — | as is |
| `eufysecurity` | V1 | AES-128-ECB over the first 256 bytes | first 16 chars of the check code `p2p.media.pic_check_code(sn, p2p_did, code)` | decoded **[verified]** |
| `v2_eufysecurity` | V2 | AES-256-GCM over the first 256 bytes, AAD `eufy security` | the full 32-char check code as ASCII | decoded **[declared]** |
| `v8_eufysecurity` | V8 | AES-256-GCM over the whole body | a per-image key wrapped to the account's Video Encryption key, which only the eufy app holds | `VideoEncryptedPictureError` (push pictures and the station's thumbnail calls) |

`p2p.media.decode_still(data, dids)` is the one dispatch: V1 and V2 decoded, V8
refused, any other bytes returned as they are. `dids` maps the serial in the header to
the P2P DIDs to try, in order.

**The V1 header** is `eufysecurity:<serial, 16>:<code, 10 digits>:<body>`: serial at
bytes 13–28, code at 30–39, body from 41. The first 256 body bytes are AES-128-ECB
(no padding); the rest is clear JPEG.

**The check code** (`p2p.media.pic_check_code`) **[verified]**: its output decoded a T8170 still to the camera's picture.
With the DID `PREFIX-NNNNNN-SUFFIX`:

1. `s` = a sum over the DID's number `n` (hex digits): `n0 + n1 + n3 + (n3 if n3 < 5
   else 0) + n5` for a 6-digit number; `n0 + n5 + n6 + (n6 if n6 < 5 else 0) + n8` for
   a 9-digit one; `100` otherwise.
2. `base` = the serial from index `(last serial char as hex) mod 10`, then `str(s)`.
3. `seed` = upper-case hex MD5 of `str(1000 − s) + str(int(code[2:10]))`.
4. `d` = SHA-256 of `"01" + base + seed`. For `i` in 0..31, with `next` = `d[i+1]`
   (for `i` = 31: `d[10]`, already rewritten): at even `i`, `d[i] = (d[i] + next) mod
   256` unless `d[i] ≥ 0x7D` and `next > 0x7C`; at odd `i`, `d[i] = |d[i] − next|` when
   `d[i] > 0x7E` or `next ≥ 0x7F`.
5. The code is `d[16:32]` as upper-case hex (32 characters); V1's key is its first 16
   characters as ASCII.

**The V2 header** **[declared]** is `v2_eufysecurity`, then the serial at bytes 16–31,
the code at 33–42, the GCM nonce at 44–55 and tag at 57–72, body from 74; the bytes
between the fields are not read. The first 256 body bytes are AES-256-GCM (AAD `eufy
security`) under the full 32-character check code as ASCII; the rest is clear. A wrong
DID fails the tag. Not verified on hardware.

In the library, `async_fetch_still(path)` returns a `Still(path, data, format)`.
`format` is a `StillFormat` (`JPEG`, `V1`, `V2`, `V8`, `UNKNOWN`) read from the magic,
with the `v8_`/`v2_` prefixes checked before the bare `eufysecurity`. A V1 or V2 still
is decoded with the session's DID (`media.decode_still`): `data` is then the picture
and `format` stays as it came. `is_image` is true when `data` is a JPEG; any other still is
returned, not raised, and is not a picture. `async_fetch_image(path)` returns the same
bytes without the label.

**An event's thumbnail.** `await station.async_event_thumbnail(event)` returns the
`Still` of the push's `thumb_path` when the push carried one bound to the event.
Otherwise it reads the event's history row by `record_id` in **one query**: the day is
the id's first eight digits, and a page asked with `start_id` = the id and `count` 2
starts with that row. It then fetches the row's `thumb_path`. On fw 3.8.7.4 the push's
attached records describe an earlier event ([events.md](events.md#binding-the-attached-records)),
so the history row is the usual source. Raised before anything is sent:
`UnsupportedError` for an event of another station, or one with neither a
`thumb_path` nor a `record_id` whose first eight digits are a real calendar day
(`messages.record_id_day`; an id such as `2026139900001` counts as none). After the query: `StillNotWrittenError`
(a `RecordNotFoundError`) when there is no such row or its `thumb_path` is missing;
`RecordNotFoundError` when the row names another camera or its `thumb_path` fails the
media-path rules. **The row itself comes late
[verified]:** 3.8 s after a detection's trigger there was no row; 42 s after there was,
already with its `thumb_path`, while the clip was still recording. An early miss
succeeds on a later retry.

## Choosing an image source

`eufy_home_security.images` names the three sources of the table at the top as
`ImageSource` (`THUMBNAIL`, `TRIGGER_FRAME`, `LIVE`) and describes each in
`IMAGE_SOURCES` (`ImageSourceInfo`: resolution class, content type, whether it wakes the
camera, whether it needs a recording, whether it rides the link's media, typical time,
verification status). `Station.image_sources(device_sn)` lists the sources the station
serves for the camera, from one decision that also refuses the others before anything is
sent: no `TRIGGER_FRAME` on a standalone device, no `LIVE` where the live open is
refused, and neither of the two (`needs_media`) where the session's link carries no media
(`StationSession.carries_media`: False on a WebRTC station link), except a `LIVE` that
comes from a WebRTC live call.

- `Station.async_event_image(event, source)` → `CameraImage`: the thumbnail
  (`async_event_thumbnail`, JPEG only: an obfuscated still raises `UnsupportedError`,
  `VideoEncryptedPictureError` for a V8 still),
  the trigger frame (`async_event_trigger_frame`, HEVC), or a live keyframe of the
  event's camera (HEVC). The camera is the event's paired `device_sn`, else its paired
  `channel`.
- `Station.async_camera_image(device_sn, source, days=7)` → `CameraImage`: without an
  event. For `THUMBNAIL` / `TRIGGER_FRAME` it lists the history one day at a time, today
  first (the date in the station's time zone, the host's where it is not known; HomeBase 2
  names the camera, other hubs ask for all rows, see
  [commands.md](commands.md#event-database-1306-verified)), takes the newest row of that
  camera whose `thumb_path` (`.jpg`, or a HomeBase 2's `.jpg` under `/media/`) or
  `storage_path` (`.zxvideo`, or HomeBase 2's validated `.dat` recording paths) passes
  the media-path rules (the page holding it is the last one asked), and fetches or plays
  it; `record_id` and `recorded_at` (the
  row's `start_time`) identify the event, and `started_at` is that time with an offset: the
  row's own, else the station's zone's, else the host's (a standalone camera's still has
  none beside the time in its file name). No such row in `days` days raises
  `RecordNotFoundError`, whose message counts the rows read,
  the camera's and why the camera's were skipped (a DEBUG line adds the devices, path
  shapes and fields; see `docs/how-to/debug-logging.md`). A thumbnail that is not a
  plain JPEG raises `UnsupportedError` (`VideoEncryptedPictureError` for a V8 still, as
  `async_event_image`). `LIVE` takes a live keyframe.

- The content must be strict URL-safe base64 (padding optional, ASCII whitespace
  ignored), non-empty and at most 1 MiB decoded, or the fetch raises `ProtocolError`.
- Requests carry no correlation id, but the reply is exactly `{"file", "content"}`
  and `file` echoes the requested path **byte for byte**, for thumbnails and crops
  alike **[verified]**. The library binds a reply to its request by
  `file`: a reply naming another path is counted (`still_file_mismatches`), logged at
  debug level with the paths redacted, and ignored. The switch is
  `BIND_STILL_REPLY_TO_PATH` in `p2p/session/__init__.py` (on).
- Late replies are discarded. Fetches are serialised, so when a fetch times out its
  reply is owed for 30 s: a 1308 reply naming an owed path, or the next one naming
  no path at all, is taken as that late answer and discarded (`still_late_replies`),
  whether it arrives with no fetch outstanding or during the next one. A reconnect
  forgets owed replies.

The legacy `SNAPSHOT` command (1028) exists in the enum but is untested **[open]**.

## Live stream

### Open (1003) **[verified]**

Sent as a GCM command object on DRW channel 0, with the XZYH subheader
`08 <ctr> <camera channel> 08 0a 00`:

```json
{"cmd": 1003, "mChannel": <camera channel>, "account_id": "<owner user id>",
 "mValue3": 1003, "mValueStrSub": "<owner user id>", "mValue5": 0,
 "payload": {"streamtype": 0, "camera_type": 0, "entrytype": 0,
   "accountId": "<owner user id>",
   "chn_list": [{"cameraType": 0, "chn": <camera channel>, "index": 0, "sensor": 0}],
   "ClientOS": "ANDROID", "station_video_type": 0, "audio_chn": 0,
   "pip_cord": "", "stitch_mode": 1,
   "key": "<RSA-1024 modulus, 256 hex chars, UPPERCASE>", "extValue": 1000},
 "transaction": "<epoch ms>"}
```

- `mValue5` is 0, or 5 for a product whose handler sends 5 there (`station_v5` in
  [Which open a device gets](#which-open-a-device-gets-declared)); the rest of the open
  is the same **[declared: eufy app]**.
- **The station picks the camera from the subheader, not the JSON
  [verified].** Byte 2 names the camera's channel, as on every command the app sends
  (it copies `mChannel` there; byte 4 is `0x0a` on the live open only). With byte 2 = 0,
  a HomeBase 3 streamed its channel-0 camera for `mChannel` and `chn` 1. With byte 2 = 1,
  it streamed the channel-1 camera.
- The station tags each media frame (`0x0514`, `0x0515`) with the streaming camera's
  channel in subheader byte 2, and the `0x0408` RSSI and 6246 viewer frames too. A live
  `MediaStream` drops frames tagged with another channel (`other_camera_frames`) and
  fails with `ProtocolError` when 25 of them arrive before a frame of its own camera.
  So a consumer never receives another camera's view. The eufy app checks the tag only
  on a HomeBase (serial `T80…`) **[declared: app]**, and so does the library
  (`StationSession.tags_live_camera`): a standalone device's tag is not its channel (a
  T8442 and a T8200 tag the video of channel 0 with 1 **[reporter log]**).
- `key` is the **public modulus of an RSA-1024 key pair the client mints for this
  stream** (exponent 65537 implied), or a P-256 public key (see
  [media key](#media-key-rsa-or-ecc-verified)). The station wraps the stream's AES key to it.
- `extValue`, `chn_list`, `stitch_mode` and `pip_cord` belong to the app's T8030
  (multi-camera station) branch. The app sends them even for a single camera, and only
  to a T8030 (see [other stations](#other-stations-homebase-2-open-1003-stop-bare-1004-declared)).
- The owner `account_id` is required. A shared member's session streams when it
  sends the owner id.
- **Stop** is the camera handler's `close_live_stream`
  ([which stop](#which-stop-a-device-gets-declared)), subheader byte 2 = the channel:
  either a 1350 command object
  `{"account_id": "<owner user id>", "cmd": 1004, "mChannel": <camera channel>, "mValue3": 0,
  "payload": {"channel": <camera channel>}}`, without `mValueStrSub`, `mValue5` or
  `transaction` (`recipes.close_live_stream_station`), or a bare GCM frame of XZYH type
  `0x03EC` (1004) whose body is the channel as `u32le`. A HomeBase 3 answers both with a
  receipt of the frame's own type (code 0) within 7–35 ms, and its media ends within about 40 ms of
  the stop **[verified]**. The station also stops on the media envelope above with `mValue3: 1004`
  and payload `{"accountId": "<owner user id>", "chn_list": [{"chn": <camera channel>}]}`
  **[verified, not used]**.
- Camera wake to first frame took about 1.9–2.5 s on a T8160 (battery camera).
  Opening a live stream costs camera battery.
- **A camera the station cannot wake: receipt −204 [verified].** The open is not
  receipted with 0. About 12.3 s after it the station sends one channel-0 `0x0546`
  receipt with code −204 (`XM_WIFI_WAKEUP_FAIL` in the app's error table), and no
  frame follows. The station itself stays up and answers parameter reads meanwhile, and
  its dump still reports the camera online with its battery and RSSI; the other camera
  of the same station streams. A T8160 answered every open from two clients this way
  for 5 h while its dump showed nothing different from when it streamed; the cause is
  not known **[open]**. −203 (`XM_WIFI_DISCONNECT`) and
  −205 (`XM_WIFI_TIMEOUT`) are taken as the same failure **[declared, from the app's error
  table]**.
- The live resolution is not fixed: 3840×2160 at 25 fps (daylight),
  2304×1296 at about 15 fps (night) and **3840×2160 at about 17 fps (dusk, both
  T8160)** with the same open. Resolution and frame rate change
  independently; what selects them has not been isolated **[open]**.
- While a camera streams, every session receives `0x0547` cmd 6246 `{"num": <viewers>}`
  and `0x0408` (1032) frames carrying the camera's Wi-Fi RSSI.

### Other stations (HomeBase 2): open 1003, stop bare 1004 **[declared]**

Behind a station other than a T8030 the app opens a camera with its handler's
`openLiveStream1350` recipe (T8113, T8142, T8140 on a T8010 identical): the same
command object and subheader as above, with the payload

```json
{"streamtype": 0, "camera_type": 0, "entrytype": 0, "accountId": "<owner user id>",
 "chn_list": [], "key": "<RSA-1024 modulus, 256 hex chars, UPPERCASE>", "ClientOS": "ANDROID"}
```

- No `extValue`, `stitch_mode`, `audio_chn`, `station_video_type` or `pip_cord`, and an
  empty `chn_list`: the station takes the camera from the subheader.
- **Stop** is the handler's `close_live_stream`: a bare GCM frame of type `0x03EC`
  (1004) whose body is the channel as `u32le`, the channel in subheader byte 2; behind a
  T8025 most handlers send the 1350/1004 command object of a
  [HomeBase 3](#open-1003-verified) instead ([which stop](#which-stop-a-device-gets-declared)).
- **The key is RSA.** The app offers its ECC key only when the station's ability
  parameter 1103 is 128 or more; a HomeBase 2 reports −43, so it gets the RSA modulus
  even though it speaks the v8 session handshake. Media arrives on DRW channel 1 as on a
  HomeBase 3, in one of the protections of [media protection](#media-protection-by-subheader-app).
- The connection is P2P: a T8010's thing description has no WebRTC properties.
- The library sends this open to every station whose serial is not a T8030's
  (`StationSession.homebase3`), and the handler's stop. Not verified on a HomeBase 2.

### Which open a device gets **[declared]**

The open is the device's own handler's (`open_live_stream` in its `<PN>Handle.mix.js`),
and it depends on how the device is reached. `scripts/gen_live_open.py` runs every
cached handler standalone and behind each station kind and records which library open
reproduces it (`devices/_live_open_data.py`, `devices.live_open`). From the eufy app's
handlers (104 products with a live open):

| handler's open | standalone | behind a HomeBase 2 / 3 / T8025 |
|---|---|---|
| 1700/1000 with `extValue` (`single`) | 5 products | — / 2 / 2 |
| 1700/1000 without `extValue` (`single_no_ext`) | 68 | 23 / 24 / 23 |
| 1350/1003 command object, plain payload (`station`) | 1 | 69 / 66 / 67 |
| the same with `mValue5` 5 (`station_v5`) | 1 | 1 / 1 / 1 |
| 1350/1003 multi-camera payload (`nvr`, `nvr_lens`, `nvr_view_mode`) | 6 | 10 / 10 / 10 |
| bare 1003 with `cryptoKey` (`bare`) | 13 | 1 / 1 / 1 |
| another open, or one that depends on the firmware version | 10 | — / — / — |

Behind a HomeBase 1 and the T8021–T8024 the handlers send what they send behind a
HomeBase 2; behind a T8020 one product sends its 1700 open instead of the station open.

Behind a NVR, a T9000, a T7000 or a HomeBase 4 the app streams every device over WebRTC,
and the library sends no P2P open there; the opens the handlers build for WebRTC are in
[rtc-signaling.md § Live view](rtc-signaling.md#live-view-app).

The library sends the recorded open: on the device's own session every one; behind a
station of any kind `station` and `station_v5`, and a 1700, bare 1003 or multi-camera
open where the handler's stop there is one the library sends, as the eufy app sends them
on the station's session whatever the station (1700:
[below](#wi-fi-camera-behind-a-homebase-open-17001000-on-the-homebases-session);
bare 1003: [below](#bare-open-1003-with-the-stream-key-declared); multi-camera:
[below](#multi-camera-open-13501003-with-the-view)). A device the eufy app
streams over WebRTC ([WebRTC or P2P](#webrtc-or-p2p-declared-eufy-app)) gets none,
whatever its open and whatever its model's grade (a T8170 verified at firmware 3.3.5.4 is
routed over WebRTC from 3.4.0.0). Either refusal raises `UnsupportedError` before
anything is sent, and `Station.live_support` grades the device `UNKNOWN` with the same
reason: grade and refusal are one decision, so are `Station.image_sources` (no `LIVE`),
`Station.preset_image_support` and `Station.live_route` (`NONE`). The exception is a
device, behind a station or on its own, whose handler's open and stop over WebRTC
the library builds, with the consumer's opt-in (`EufySecurity(..., rtc=True)`, the `rtc`
extra): its live view opens over WebRTC, each command on the call the station's command
rule picks (`DECLARED`, [rtc-signaling.md § Live view](rtc-signaling.md#live-view-app)),
and its live image and live snapshot are taken there too (`Station.live_route`
reads `RTC_CALL`). Behind a station reached only over WebRTC, and on a device
that is its own such station, that call shares the station's login, one at a
time ([rtc-signaling.md](rtc-signaling.md#behind-a-webrtc-only-station-app)).
A product the table does not list gets the defaults: `single` standalone, `station`
behind a station.

### Which stop a device gets **[declared]**

Behind a station the stop is the handler's `close_live_stream` under that station kind,
which the generator records next to every open there (`LIVE_STOP`,
`devices.live_open.live_stop`): a 1350 command object of cmd 1004 naming the channel
(`{account_id, cmd 1004, mChannel, mValue3 0, payload {channel}}`, see
[open 1003](#open-1003-verified)) or a bare 1004 whose body is the channel. The library
sends either form as the handler builds it, to every station kind. It depends on the
handler, not on the open. For the station opens (`station`, `station_v5`):

| station kind | 1350/1004 | bare 1004 |
|---|---|---|
| HomeBase 3 (T8030) | 54 products | 13: T6310, T7000, T7100, T8115, T8200, T8201, T8203, T8220, T8221, T8222, T8352, T8354, T8790 |
| T8025 | 55 | the same 13 |
| HomeBase 1 and 2, T8020–T8024 | none | every product (69–70) |

The 1700, bare 1003 and multi-camera opens behind a station follow the same record
([below](#wi-fi-camera-behind-a-homebase-open-17001000-on-the-homebases-session)). Where
the table holds no stop (a product it does not list), a HomeBase 3 gets the 1350/1004
and every other station the bare 1004. Both forms are verified behind a HomeBase 3 after
a station open (receipt of the same type within 20 ms, media stopped); no stop is verified
behind a T8025 or a HomeBase 2.

### WebRTC or P2P **[declared: eufy app]**

The eufy app decides per device, for live view, talkback and commands alike, from the
`is_connect_webrtc*` properties of the thing descriptions; `devices.webrtc` evaluates the
same rule for every device (`app_uses_webrtc`, `Station.app_uses_webrtc`), from data
`scripts/gen_webrtc_routing.py` generates (`devices/_webrtc_routing_data.py`).
`Station.app_uses_webrtc` reads the firmware of the device list the client applied last:
the station's own record and its paired devices' from every list (`async_discover`,
`async_refresh_cloud_state`).

1. A device paired to a station on the account reads the station's `is_connect_webrtc`
   first: no such property or 0 means P2P; 2 means WebRTC; 1 means P2P unless the station
   itself is routed over WebRTC (step 2), and then the device's own value decides.
2. A device's own value (a station's or a standalone device's too): no such property
   means P2P; above 0 means WebRTC, except that 1 with an
   `is_connect_webrtc_sub_device_list` means WebRTC only when a product code in that
   list is paired to it.
3. A property is present when a property whose name starts with it has passing
   `available_conditions`. Its value is the default of its `__v` variant whose
   `read_conditions` pass with the most conditions (the first of equals), else of the
   base property; it reads as 0 (an empty list) when the chosen property's
   `read_conditions` fail. `true`/`false` read as 1/0.
4. A condition list passes when every condition of one group passes. Firmware
   conditions compare the device's (`device_version`) or its station's
   (`parent_version`) firmware as the app compares versions: dotted fields as numbers,
   trailing letters dropped, a missing field or version as 0, so an unknown firmware is
   below every bound. Serial conditions (`device_sn`, `parent_sn`, the device's own
   serial when it has no station) match a pattern anywhere; an empty pattern or serial
   passes. `sdk_version` conditions compare a fixed version of the app itself.

What the thing descriptions declare, read through that rule:

| station or device | routed over WebRTC |
|---|---|
| T9000, T8N00, T7000, T8040 | the station and every device paired to it (value 2) |
| HomeBase 3 (T8030) | firmware 3.7.4.3 to 4.1.9.999 (both included), when a product of its sub-device list is paired: T8223, T8224, T8215, and from 3.8.5.1 also T8L60, T8180, T8174, T8217, T85M1, T8532, T8404; outside that range, and from 4.2.0.0 (its 2 needs an app SDK version the app does not have), P2P |
| HomeBase mini (T8025) | firmware 4.0.8.0 and later, the same way with its own lists |
| T8223, T8224, T8174, T8217, T8L60 | standalone, and behind a station that allows it (steps 1–2) |
| T8215, T8180, T8172, T8172E | standalone, and behind a station other than a HomeBase 3 that allows it; T8215 and T8180 also behind a HomeBase 3 from its firmware 3.7.4.3 |
| T8404 | standalone, and behind a station other than a HomeBase 3 or HomeBase mini that allows it; behind a HomeBase 3 from its firmware 3.8.5.1, behind a HomeBase mini from its firmware 4.0.8.3 |
| T8532, T85M1 | from their own firmware 2.0.0.0, standalone or behind a station that allows it |
| T8170 | from its firmware 3.4.0.0, standalone or behind a station other than a HomeBase 3 that allows it, unless the 7th character of its serial is `2` |
| any other product (HomeBase 2 and its cameras, …) | never |

A device with no thing description in the generated data reads as having no such property
(P2P).

A device that is its own station (a HomeBase, a camera on its own) is reached **only**
over WebRTC (`app_webrtc_only`) when its own `is_connect_webrtc` reads above 0: the eufy
app connects such a station over WebRTC alone and never over P2P, except that a station
with an `is_connect_webrtc_sub_device_list` (the HomeBase 3 and the HomeBase mini, the
only products that declare one) keeps its P2P connection at 1, beside WebRTC for the
paired products its list names. By the data that is the T9000, T8N00, T7000 and T8040, and
on their own the T8172 and T8172E (eufyCam S4), T8174 (eufyCam E52), T8180 (SoloCam E50),
T8215 (Video Doorbell S4), T8217 (Video doorbell C45), T8223 (C31), T8224 (C30), T8404
(Window Camera E10), T8L60 (TrackLight Cam S1), the T8532 and T85M1 locks from their
firmware 2.0.0.0, and the T8170 in its window above. The library serves such a station
over its WebRTC link with the opt-in (no media but the live view of its cameras or of
the device itself), its P2P id taken as given ([rtc-signaling.md § Station
link](rtc-signaling.md#station-link)), else leaves it out
with every device paired to it (`SkippedDevice` reason `rtc_unavailable`, or `webrtc_only`
without the signaling inputs); the T8532 or T85M1 left out this way still has its lock
served over MQTT ([mqtt.md](mqtt.md#which-devices)). The app sends a routed device's
pan/tilt, preset and zoom commands over WebRTC too, and none of them has been tried over
P2P on a routed device, so `Station.ptz_support` grades each of the three it would send
`UNKNOWN` there with the route as the reason, and the calls refuse before sending
([commands.md](commands.md#the-1700-wrapper-a-standalone-devices-commands-verified)). The
app's one exception, a T8223 or T8224 behind a HomeBase 3 or HomeBase mini, when the
station's own `is_connect_webrtc` reads 1, keeps every command but the live-stream ones on
P2P; neither model declares pan/tilt, so no grade depends on it. The library still sends a
routed device's other commands (settings) over P2P; whether it acts on them is not
observed. A HomeBase 3 at 3.8.7.4 answers a P2P open for a T8170 (verified), which the
rule routes over P2P there; P2P on a NVR or a T9000 is not observed.

### Wi-Fi camera behind a HomeBase: open 1700/1000 on the HomeBase's session

Where a product's handler keeps its 1700/1000 open behind a station (T8400, T8410 behind a
HomeBase 1, 2 or 3 and the T8020–T8025, T8600 behind a HomeBase 3, …;
`devices/_live_open_data.py`), the open is the standalone frame below, sent on the
**station's** session, whatever its kind (a HomeBase 2 or 3, a T8025, a HomeBase 1, the
T8020–T8024):

- XZYH `0x06A4`, subheader `08 <ctr> <channel> 08 <id> 00` with the camera's HomeBase
  channel in byte 2; the body is the standalone JSON with `mChannel` = that channel.
  Byte 4 is 0 for the open without `extValue` (`single_no_ext`) and `0x0a` with it.
- The receipt is a `0x06A4` frame on DRW channel 0; a non-zero code fails the open at
  once (`CommandRejectedError`, `CameraWakeError` for a wake failure). Receipts name no
  command, so the library takes a `0x06A4` receipt as the open's only while no other 1700
  command is waiting for one.
- Media arrives on the HomeBase's DRW channel 1, tagged with the camera's channel in
  subheader byte 2, keyed as for any HomeBase child; no 1139 ping is sent.
- **Stop** is the handler's `close_live_stream` under that station kind, recorded next to
  the open (`LIVE_STOP`): a 1350 command object of cmd 1004 naming the channel, or a bare
  1004 whose body is the channel. Behind a HomeBase 1 or 2 or a T8020–T8024 every handler
  sends the bare 1004; behind a HomeBase 3 or a T8025 it depends on the product.

**[verified]** for the relay itself: a HomeBase 3 at 3.8.7.4 took this open (without
`extValue`) for a paired T8170 on channel 2 — receipt 0 once the camera had woken
(2.7 s), video tagged 2 from 3.3 s with media byte 4 = 0 (a 1003 open's media carries
`0x0a`), the usual 1280×720 → 1920×1080 → 2880×1616 ramp — and stopped it on the
1350/1004 stop with no record after. **[declared]** for each product whose handler sends
it: none of them has been tested, nor any station kind but the HomeBase 3.

### Multi-camera open: 1350/1003 with the view

Where a product's handler sends the multi-camera open (T8172, T8215, T8532, T85M1 and
others; `nvr` / `nvr_lens` / `nvr_view_mode` in `devices/_live_open_data.py`), the library
builds it as the app does, in three steps (`devices.live_view`,
`recipes.open_live_stream_nvr`):

1. **Lenses.** The camera's parameter 9240 lists its lenses as JSON
   (`[{"type":1,"id":0},{"type":1,"id":1}]`; id 0 the fixed lens, 1 the moving one; a
   missing field reads 0, other keys are ignored). An empty or absent value, or one that
   does not decode as a whole, lists none. As in the app, the value is the station's
   value when it reported one, else the cloud's snapshot of the device (`Station.lenses`;
   a station value that does not decode lists none, even when the cloud's would). Some
   stations report the list for a camera whose cloud snapshot has none. Before the open
   of a camera sent a layout (behind a HomeBase 3) whose parameters the session does not
   hold, the station's parameters are read, at most once per channel per connection;
   concurrent opens of the camera wait for that one read. The read waits up to 3 s
   (`station.LENS_READ_TIMEOUT`): one the station answered, or left unanswered, counts
   for the connection; one that could not reach the station, or was cancelled, is
   repeated at the next open. A failed read leaves the cloud's list, or none. After
   `Station.async_start` the parameters are held. A debug line before the open names the
   list's source and length (`lens list station (2)`), and
   `Station.stats().lens_lists_by_channel` holds both per camera channel.
2. **View.** The app's live page opens with every lens stacked (`stitch_mode` 5) when the
   camera lists lenses, else on the fixed lens (`stitch_mode` 1); `Station.async_open_live`
   takes another layout as `lens_view` (`LensView`: `main`, `sub`, `stacked`, `pip`).
   `chn_list` names one entry per lens shown: `{"cameraType":0,"chn":<channel>,"index":<0
   for the fixed lens, else 1>,"sensor":<lens id>}`; a one-lens view names that lens, a
   layout of several without a lens list names the fixed lens alone. Picture in picture
   (`stitch_mode` 7) adds `station_video_type` 9 and the inset `pip_cord`
   `{"x1":650,"y1":700,"x2":950,"y2":900}` (thousandths of the picture, the app's default).
3. **Body.** A command object in a `0x0546` frame, subheader byte 4 `0x0a`:
   `{cmd 1003, mChannel, account_id, mValue3 1003, mValue5 0, payload {accountId,
   streamtype 0, camera_type, entrytype 0, stitch_mode, chn_list, key, ClientOS,
   cameraType 0, …}}`, without `mValueStrSub` or `transaction`. To a HomeBase 3 the
   payload also carries `extValue` 1000, `audio_chn` (the channel) and `pip_cord` (`""`
   outside picture in picture), as the app's player adds them there; elsewhere `stitch_mode`
   is 1 and `chn_list` empty. `camera_type` is 0, except for a one-lens view of the moving
   lens on products whose handler names it (`nvr_lens`: 1), to a HomeBase 3 and on a live
   call ([which products](rtc-signaling.md#live-view-app)).

**View mode.** Wherever the payload carries the view's fields (to a HomeBase 3, and on
every live call), the app's player also adds `view_mode`
(`devices.live_view.player_view`): -1, the default, except on the serial prefixes the app
lists in its own code (`APP_NO_VIEW_MODE` in `devices/app_models.py`, generated: T8172, so
the T8172 and T8172E), which get none. A device whose `is_support_multi_live_stream` reads
true (a thing-description property, read as the WebRTC route properties are: the T8172,
T8172E and T8174 behind a T8N00, T9000, T7000 or T8040, the T8404 behind a T8N00 or T9000,
the T8172, T8172E and T8404 from firmware 0.0.6.0; stations the eufy app reaches only over
WebRTC) opens its layout as one lens
(`stitch_mode` 1, `chn_list` kept) named by `view_mode`: the fixed lens alone 0, the
moving lens alone 1, stacked with the fixed lens on top 12 (the moving lens on top 13),
picture in picture by `station_video_type` (0: 0, 1: 1, 5: 9, 9: 5, else -1); an empty
`chn_list` reads -1 for one lens and 12 stacked, and a layout of several lenses none of
which is at index 0 is refused (`UnsupportedError`). Some handlers add `view_mode` -1
themselves where the input names none, or 0 (the T8217's): behind a station other than a
HomeBase 3, where the player sends no view, that open carries `view_mode` -1
(`nvr_view_mode`); behind a HomeBase 3 and on its live call the player's -1 is already
there, and the open is the plain one (`nvr`). **[declared]** (eufy app).

Media is one stream on the camera's channel, as for any HomeBase child: the station
composes the layout. The stop is the handler's (`LIVE_STOP`): behind a HomeBase 3 or a
T8025 a 1350 command object of cmd 1004 or a bare 1004, per product; behind a HomeBase 1
or 2 or a T8020–T8024 a bare 1004.

**[verified]** for the body without `view_mode`: a HomeBase 3 at 3.8.7.4 took it for its
single-lens T8170 (channel 2) and T8160 (channel 1) in layouts 1, 5 and 7, receipt 0 and
video tagged with the channel from 1.4 to 3.6 s, the same picture in every layout, and
stopped it on the 1350/1004 `{channel}` stop. **[declared]** (eufy app) for the
`view_mode` -1 the open carries, which no HomeBase 3 has been sent, and for every product
that sends the open: no camera with a lens list has been tested, and a HomeBase 2 has not
been tested.

### Standalone device: open 1700/1000, stop bare 1004, ping 1139 **[verified]**

A standalone camera (its own station, e.g. the T8170 Battery SoloCam) takes the 1003
open (receipt code 0) but never streams. The app, and the library, open it with the
standalone recipe (see [thing-models.md](../reference/thing-models.md)): a GCM frame of
XZYH type **`0x06A4` (1700)**, subheader `08 <ctr> <channel> 08 0a 00`, body

```json
{"commandType": 1000,
 "data": {"cmd": 1000, "mChannel": 0, "account_id": "<owner>", "mValueStrSub": "<owner>",
          "mValue3": 0, "mValue5": 0, "restore": 0, "video_type": 12,
          "encryptkey": "<RSA-1024 modulus, 256 hex>", "entrytype": 0, "accountId": "<owner>",
          "camera_type": 0, "ivalue": 1, "extValue": 1000, "streamtype": 0}}
```

- Stop: a bare GCM frame of type `0x03EC` (1004), body four zero bytes. Both get a
  receipt of their own frame type on channel 0.
- Before the first frame the camera sends 1351 notifies 6203 `{"dstZoom": …}`, 6445
  `{"result": 5}` and 6258 `{"module": "live_stream", …}`.
- **Ping.** The app sends an empty XZYH `0x0473` (1139 `PING`) frame, subheader
  `01 <ctr> FF 00 00 00`, every 3 s for its whole session; the camera answers each on
  channel 2. Unpinged, a T8170 ends a live stream about 10 s after the open and then
  answers nothing, so the link times out; pinged, it streamed for the whole 45 s tried.
  The library pings a standalone device while one of its streams is open
  (`MEDIA_PING_INTERVAL`), and not otherwise, so the camera still sleeps after use.
- **Stale first keyframe.** Woken again, a T8170 may start a stream with the last
  keyframe of its previous one (minutes old), followed about 0.2 s later by a fresh
  one; without a replay the first keyframes are about 2 s apart. A live snapshot
  therefore prefers a keyframe that follows the first within 0.5 s.

### Bare open: 1003 with the stream key **[declared]**

Where a product's handler opens live view with a bare 1003 carrying `cryptoKey` (the
`bare` rows above: on its own, e.g. the T8203 doorbell and the T8150 4G camera, and
behind a HomeBase for the T8530 lock; `devices/_live_open_data.py`), the open is an XZYH
frame of type **`0x03EB` (1003)** with no JSON, as the eufy app sends it:

- Subheader byte 2 is the channel and byte 4 is `0x0a`, as on the station open above.
- The body is the channel as `u32le` (0 on the device's own session, the camera's
  channel behind a station), then the stream key (the 256-character RSA-1024 modulus)
  and a NUL: 261 bytes. A key of another length (an ECC public key, 128 characters) is
  left out and the body is the channel alone.
- The receipt is a `0x03EB` frame on channel 0; a non-zero code fails the open at once
  (`CommandRejectedError`, `CameraWakeError` for a wake failure).
- On its own session the device is pinged (1139) as a standalone device below, and the
  stop is a bare 1004 of four zero bytes. Behind a station the open goes on the station's
  session, gets no ping, and stops as its handler's `close_live_stream` there
  (`LIVE_STOP`: a bare 1004 carrying the channel behind a HomeBase 1 or 2 or a
  T8020–T8024, the 1350/1004 command object behind a HomeBase 3 or a T8025).

On a standalone T8203 (firmware 2.1.0.6) a user reported live view with this open on a
session with an ECC key (byte 4 `0x0a`, the channel alone as the body), and users
reported an earlier form with the RSA key (byte 4 0, no NUL); see [hardware
verification](../reference/hardware-verification.md#reported-by-users). The form with
the RSA key (261 bytes) has not been reported.

### Frames

- Media arrives on **DRW channel 1**. Each record's XZYH type is the media command id.
  **ACK every chunk immediately** or the station stops streaming.
- A 132-byte `0x0546` frame arrives on channel 0 during the open: the command
  receipt, code 0 ([commands.md](commands.md#command-receipt-verified)). It is not
  ciphertext and not needed: the key rides inside each keyframe.

| XZYH type | cmd | content |
|---|---|---|
| `0x0514` | 1300 VIDEO_FRAME | H.265 / HEVC Annex-B, up to 3840×2160, ~15 fps (T8160) |
| `0x0515` | 1301 AUDIO_FRAME | AAC-LC ADTS, 16 kHz, mono, about 24 kb/s |

**Video frame payload:**

```
off  0..3    datalen u32le
off  4       keyframe flag: 0x01 = keyframe (VPS/SPS/PPS + IDR), 0x00 = P-frame
off  5       codec: 0x01 = H.265/HEVC, 0x00 = H.264                                            [verified]
off  6..9    frame counter u32le; the high 16 bits are a stream tag on a HomeBase 3
             (0x000f0000 seen), so compare `counter & 0xFFFF`                                  [verified]
off 10..11   width u16le                                                                       [verified]
off 12..13   height u16le                                                                      [verified]
off 14..17   stream clock in ms u32le                                                           [verified]
off 18..21   constant tail (a0 01 00 00 on a HomeBase 3, zero on a T8170)                      [open]
off 22..     body: datalen bytes on a P-frame; on a keyframe the rest of the record,
             datalen + 129 (the wrapped-key prefix, below)                                     [verified]
```

The codec byte matches the read-only `support_video_codec` property of the thing
description (`0:H264, 1:H265`). It is not always the codec of the picture: an eufyCam 2C
Pro behind a HomeBase 2 (fw 3.4.2.6h) names HEVC and streams H.264 (SPS `0x67`, P-slices
`0x41`) [reporter's diagnostics]. A stream therefore takes its codec from the first NAL
unit of each keyframe that opens a picture group (an HEVC VPS/SPS/PPS or IRAP picture of
layer 0, an H.264 SPS or IDR), and falls back to byte 5 when none does
(`media.picture_codec`); the muxer declares that codec.

A camera can **change codec mid-stream**: a live stream can open with a short picture
group in one codec and go on in the other, the header byte switching with the picture. A
transport stream declares its codec once, in its PMT, and consumers do not follow a change
inside one stream, so a keyframe of another codec than the stream's ends the muxed stream
there; `StreamBroadcast` starts a new one at that keyframe on the open camera stream, kept
open for a reconnect only when viewers were attached (`ended_by_codec_change`,
`docs/how-to/home-assistant.md`). Frames whose header names the next codec before its
first keyframe are dropped; a keyframe whose NAL units name no codec takes its header's
codec when that changed. A live capture ends at the change (one clip, one codec) and is
marked `ended_early`; so do a stored recording's play and download unless the caller
passes `on_section`. With it they go on: the keyframe of the new codec starts a new
**section** of the clip, a transport stream of its own (its own PAT and PMT, the PMT
version raised by one per section, continuity counters starting again at 0, the same PIDs
and camera clock), as the eufy app's player switches its decoder at that keyframe and its
download starts a new file there **[declared: app]**. A reader opens a new demuxer at each
section. `on_section` gets each `ClipSection` (index, codec, width, height, byte offset,
start in seconds) before the section's first byte, and `MediaClip.sections` lists them;
every frame of every section counts toward the record's `frame_num`. Recordings of an S4
(T8172) were seen to change from HEVC to H.264 midway (stream sizes seen: 2688x3040 HEVC,
960x1080 H.264). `SessionStats.media_codec_changes` counts the changes as `"hevc->h264"`.

Empty NAL units (a start code followed by another or by the end of the frame) are
removed before muxing, and a frame left with none is dropped with the video waiting for
the next keyframe: a consumer's parser may index into an empty unit. Likewise no video
is muxed without a start code: a consumer that reads only the NAL units after a start
code (go2rtc) finds such an access unit empty. `TSMuxer.video` raises `ProtocolError` for
one, and `StreamEncoder` drops it with a WARNING (once per 5 minutes per stream).

**Audio frame payload:**

```
off  0..3    datalen u32le
off  4       zero in every capture                                                             [open]
off  5       stream type: 0 AAC-LC (zero in every capture), 7 AAC-ELD                          [declared]
off  6..7    counter u16le — NOT a frame index on every station (see below)                    [verified]
off  8..11   stream clock in ms u32le, the SAME clock as the video header                      [verified]
off 12..15   the same constant tail as the video header                                        [open]
off 16..     one clear ADTS AAC frame, datalen bytes (the ADTS frame-length field equals datalen)
```

Audio is not encrypted. Concatenating bodies gives a playable `.aac`.

#### Timestamps **[verified]**

Both headers carry **one millisecond clock**, so the two tracks need no separate
anchoring: a muxer can use the header stamp directly (×90 for 90 kHz MPEG ticks, an
exact integer ratio). The clock is free-running from an arbitrary origin — station
uptime, not wall clock — and does **not** restart per stream, so only differences are
meaningful. Over a 20 s HomeBase 3 capture the audio stamps advanced 16 844 ms across
264 frames: **64.0 ms per frame**, exactly one AAC-LC frame (1024 samples at 16 kHz).

The audio `counter` is not portable. On a T8170 it steps +1 per frame alongside a
+64 ms stamp; on a HomeBase 3 it ticks about every 40 ms, so it advances by 1 or 2 per
64 ms frame. **Use the timestamp, never the counter, for timing.**

#### Resolution changes mid-stream **[verified]**

A live stream does not stay at one size. It always begins at the sensor's full
resolution and steps down to the configured streaming quality, each step arriving on a
keyframe with fresh parameter sets. Measured on a T8160 (30 s holds):

| streaming quality | timeline |
|---|---|
| medium | 3840×2160 → **1920×1080 at t+0.62 s** (13 frames at 4K, then 416) |
| low | 3840×2160 → 640×360 at t+0.29 s → 960×540 at t+4.13 s → **1280×720 at t+7.55 s** |

Consumers must therefore follow the per-frame `width`/`height` rather than trusting the
first frame, and anything that muxes the stream must re-emit parameter sets at every
keyframe. See [streaming quality](#streaming-quality-verified) for the setting itself.

A T8170 also changes size **after** the ramp, when the picture zoom (6203) crosses 2x:
measured on held streams, 2880×1616 → **2304×1296** about 1.5 s after a zoom to 3x, and
back on the return to 1x. The first frame at the new size can be a P-frame (one frame,
67 ms, before the keyframe); the return arrived on a keyframe. The same at
`live_streaming_resolution` 1080p: 1920×1080 → 2304×1296 → 1920×1080, the change on a
keyframe. Neither of the candidate "fixed size" controls prevents it:

| control, sent during the stream before the zoom | receipt | size under zoom 3x |
|---|---|---|
| `live_streaming_resolution` (2730) = 1080p | read-back 2 | changes (1920×1080 → 2304×1296) |
| bare 1009 `START_FIXED_RESOLUTION` (app enum `START_RECORD`; handler `live_record_set`) | code 0 | changes (2880×1616 → 2304×1296) |
| `fixed_resolution` 1700/1018 `{"open": 1}` | code 0 | changes (2880×1616 → 2304×1296) |

### Keyframe decryption **[verified]**

P-frames are clear HEVC. A keyframe encrypts only a short header prefix:

```
body[0:128]     RSA-1024 PKCS#1 v1.5 ciphertext of the 16-byte AES-128 key
                (to the modulus sent in 1003; the same for every keyframe of the stream)
body[128]       1-byte marker (0x00)
body[129:257]   AES-128-ECB ciphertext of the first 128 bytes of the frame (8 blocks,
                no IV, no chaining): VPS, SPS, PPS and the slice header
body[257:]      the clear rest of the frame (HEVC or H.264)
```

```
aes_key = RSA_PKCS1v15_decrypt(client_priv, body[0:128])
frame   = AES128_ECB_decrypt(aes_key, body[129:257]) ‖ body[257:]      # Annex-B
```

- Concatenate decrypted keyframes and clear P-frames in order to get a playable
  `.hevc` or `.h264` elementary stream. Mux with the AAC track, or decode one keyframe to a JPEG.
- A body shorter than 257 bytes cannot carry the prefix. Pass it through unchanged.
- **A keyframe wrapped for another key rarely fails the unwrap.** OpenSSL 3.2 and
  later use implicit rejection for PKCS#1 v1.5: decrypting with the wrong private
  key returns a pseudo-random plaintext of random length instead of an error
  (measured: 18 of 20 wrong-key unwraps returned 6-117 bytes on OpenSSL 4.0.1). The
  real guards are that the unwrapped key is exactly 16 bytes and that the decrypted
  prefix starts with an Annex-B start code; the second catches the wrong key that
  unwraps to 16 bytes by chance (about 1 in 100). A key that fails either check is
  never kept as the stream key.
- This is the app's own `aes_decrypt` (whole-block AES-ECB) applied to a fixed
  128-byte prefix. With a longer prefix the clear tail decodes as garbage.
### Frames in parts **[app]**

The eufy app's live player holds each video frame until the next one arrives. A record
whose data, after its decrypt, does not start with an Annex-B start code is appended to
the held frame instead of starting a new one; the next record that does start with one
sends the held frame to the decoder. A camera can so send one frame in several records:
a keyframe's parts each carry the keyframe flag, the same wrapped key and their own
encrypted first 128 bytes; a P-frame's later parts are clear and carry no keyframe flag.

The library does the same: every video frame is held until the next decoded video
record, and a record that does not start with a start code while a frame is held is
joined to it (shape outcome `continuation`; counted in `media_keyframe_continuations`
for a keyframe-flagged part, in `media_pframes_without_start_code` for any other). Empty
NAL units are removed from the joined frame, so a start code at the end of a part that
another part follows is kept; one at the end of the last part is removed. As in the app,
a video record ends the hold; on a live stream its wait ends it too (`MEDIA_LIVE_WAIT`,
3 s without a record, see the quiet gap above): the held frame and the audio behind it
are delivered and the stream stays open. Audio that arrives meanwhile is queued behind
the held frame, and records dropped before decoding (another camera's on a HomeBase,
another stream's keyframe, video skipped while waiting for a keyframe) leave it held. A
frame no video record follows is delivered when the stream ends, by the station's end
frame or at the idle timeout, and `MediaStream.ended` is True from then on. At the idle
timeout the queue is empty, so only the held frame and the audio behind it are read
after that; at the end frame, the frames queued before it too. A frame is so read later
than it arrived, by up to the live wait or the idle timeout: `MediaFrame.received_at` is
when the stream took its first record, and a reader that times its frames (a pan/tilt
preset image waiting for the camera to settle) judges a frame by it.

Where the library differs from the app, it does so to keep every delivered frame decodable:

- A keyframe-flagged part joins a held keyframe only; after a P-frame it is a keyframe
  that did not decrypt (`media_keyframes_rejected`).
- Once video was lost after the held frame (a record that did not decode, another
  stream's ECC record, a full queue),
  a part may be the lost record's rest: it is not joined, and a held P-frame is dropped
  with the video up to the next keyframe rather than delivered truncated (counted in
  `media_frames_skipped_for_keyframe`, or `media_frames_dropped_for_reader` for a full
  queue). A held keyframe is kept.
- A part whose frame already went out (audio records filled the hold first) is dropped
  (shape outcome `part_dropped`, counted in `media_pframes_without_start_code`) and video
  skips to the next keyframe (`media_frames_skipped_for_keyframe`), so no delivered frame
  lacks a start code. A part that makes its frame larger than 8 MiB is dropped the same
  way, with the frame (`MEDIA_PICTURE_BYTES`, the library's own bound; a WARNING once per
  5 minutes). A part that arrives while video waits for a keyframe is skipped
  with it and counted only in `media_frames_skipped_for_keyframe`.

Expected on HomeBase 2 cameras, whose diagnostics show keyframe-flagged records without a
start code under the keyframe's own wrapped key and with its stream time, and non-keyframe
records without a start code; not verified on hardware.

### Media key: RSA or ECC **[verified]**

The open's `key` field decides how the station protects the stream; the rest of the
open is the same.

| offer | `key` | keyframes | P-frames | audio |
|---|---|---|---|---|
| RSA | RSA-1024 modulus, 256 hex chars | `rsa_prefix` (above) | clear | clear |
| ECC | P-256 public key `X ‖ Y`, 128 hex chars | `ecc`: AES-256-GCM | clear | `ecc`: AES-256-GCM |

- **Which one the app offers** **[app]**: ECC when the camera's cloud param 1103
  (`CAMERA_INFO`) is 128 or more, RSA otherwise (a HomeBase 2 reports −43; none of the
  verified devices carries 1103). The client mints a fresh key pair per open.
  `Station.async_open_live` offers what the app would; `media_key=MediaKeyType.ECC`
  forces ECC.
- **ECC video record:**

  ```
  off   0..21    the video header (above)
  off  22..150   ECIES-wrapped AES-256 key (129 bytes, as the CONN_INIT session key:
                 33-byte compressed ephemeral key, 16-byte IV, 48-byte AES-128-CBC
                 ciphertext, 32-byte HMAC-SHA256 tag; plaintext 32 bytes)
  off 151..166   GCM tag
  off 167..178   GCM IV (12 bytes)
  off 179..      AES-256-GCM ciphertext of the whole frame, AAD b"eufy security"
  ```

- **ECC audio record:** the 16-byte audio header, the GCM tag (16), the IV (12), then
  the ciphertext of the ADTS frame, under the key of the stream's video records.
- Verified on a HomeBase 3 with a T8160 as an offer the station accepted: keyframes and
  audio arrived as above, P-frames clear, the picture decoded cleanly
  ([hardware verification](../reference/hardware-verification.md)). Not observed on a
  station that asks for ECC itself.

### Media protection by subheader **[app]**

The app's media receiver does not look at the keyframe flag to choose a decrypt: it
reads the record's XZYH subheader, byte 0 the **media version** `v` and byte 3 the
**encrypted flag** `e`, first match wins:

| condition | variant (`VideoVariant`) | header | body | library |
|---|---|---|---|---|
| `v` 8; `v` 9 on a live stream | `ecc` | 179 B | AES-256-GCM ([media key](#media-key-rsa-or-ecc-verified)) | decoded on an ECC stream |
| `v` 9 on a recording | `ecc` | 179 B | AES-256-GCM under the user's [PIN key](#end-to-end-encrypted-recordings-app), byte 3 its key id | refused (`PinProtectedKeyError`) whatever key the open offered |
| `v` 4 or 5, `e` ≥ 2 | `e2e` | 151 B | AES-256-GCM, [end-to-end](#end-to-end-encrypted-recordings-app); the app plays it from recordings only | decoded from a recording under a cloud cipher; refused live and under the PIN key |
| `v` ≥ 3, `e` = 1 | `rsa_v3` | 22 B | clear | decoded |
| `v` ≠ 0, `e` ≠ 0 | `rsa_prefix` | 22 B + 129 B prefix | [keyframe decryption](#keyframe-decryption-verified) | decoded |
| otherwise | `plain` | 22 B | clear | decoded |

- A HomeBase 3 sends keyframes as `v` 1 `e` 1 (`rsa_prefix`) and P-frames as `v` 1
  `e` 0 (`plain`) **[verified]**; a T8170 uses `v` 2.
- Byte 4 is the session id the live open carried (`0x0a`).
- A clear record without the keyframe flag starts a picture group when its first NAL
  unit is an IDR picture or a parameter set (HEVC 0x26, 0x28, 0x2a, 0x40, 0x42, 0x44;
  H.264 0x65, 0x67, 0x68, 0x27), the app's keyframe test.
- **Audio:** `v` 0 is dropped; subheader byte 5 = 3 marks floodlight audio (`v` 1 G.711
  A-law, `v` 2 AAC); `v` 8/9 and `v` 4/5 with `e` ≥ 2 are encrypted as video (a
  recording's `v` 9 audio, under the PIN key, is dropped); otherwise version 1 is AAC-LC
  and a later version names its stream type in header byte 5 (0 = AAC-LC, 7 = AAC-ELD).
  The library delivers AAC-LC only (`AudioVariant`); `MediaStream.live_audio`
  (`LiveAudio`) says what the latest audio record carried, and the
  [debug log](../how-to/debug-logging.md#sound-of-a-live-view) names it per live view.
- A stream whose video arrives in a variant its key does not decode (`ecc` on an RSA
  stream, `rsa_prefix` on an ECC one, `e2e` on a live stream) before its first keyframe
  fails with `UnsupportedError` naming the variant; a recording's `v` 9 record fails it
  with `PinProtectedKeyError` instead, on an RSA stream too.
  `SessionStats.media_frames_by_variant` counts every media record received by
  `"video:<variant>"` / `"audio:<variant>"`; audio of another stream type than AAC-LC with
  that type (`"audio:other:7"`).
- **Diagnostics of a stream that plays no picture.** `SessionStats` also carries
  `media_video_codecs` (video records by the codec header byte 5 names; `"code:<n>"`
  for a code the library does not know, which a muxer takes as HEVC, logged once per
  stream), `media_first_records` (the latest stream's first 12 video records:
  variant, subheader bytes, keyframe flag, codec, lengths, size, the first 5 body
  bytes as delivered, and what the stream did with each), and
  `media_codec_overrides` (keyframes whose picture is another codec than their header,
  as `"hevc->h264"`), `media_codec_changes` (keyframes whose picture is another codec
  than the stream's keyframe before), `media_empty_nals` and `media_frames_without_nal`,
  `media_keyframes_rejected` with `media_rejected_keyframe`: a keyframe that did not
  decrypt to Annex-B, with `probe` naming the body layouts that do start with a start
  code (`raw@<n>`: clear from offset n; `ecb@<n>`: one 128-byte ECB run from n under
  the stream key; the layout above is `ecb@129`), the stream's `channel`, `gap_ms` and
  `previous_outcome` of the video record before it. `media_frames_skipped_for_keyframe`
  counts the video lost to such rejections (a picture that freezes), apart from
  `media_frames_dropped_for_reader` (a slow consumer; also frames dropped while a reader
  that keeps its stream open sends a command, such as a busy preset re-read), and
  `media_pframes_without_start_code` the non-keyframe records without a start code (the
  later parts of a frame sent in several records, joined to it or dropped; an empty
  record counts too; see [frames in parts](#frames-in-parts-app)). No key material is kept. An extra
  live session's media counts into its station session's figures.

### End-to-end encrypted recordings **[app]**

A station can store a camera's recordings end-to-end encrypted: subheader version `v` 4
or 5 with byte 3 `e` ≥ 2, or version 9 on a recording
([above](#media-protection-by-subheader-app)). Byte 3 is then the **key id**, and the
record names one of two key types (`E2EKeyType`):

| `v` | `e` | key type | key | library |
|---|---|---|---|---|
| 4 | ≥ 10 | `PIN` (4) | the user's end-to-end key pair, protected by the PIN of the app's video encryption | `PinProtectedKeyError` |
| 4 | 2–9 | `CIPHER` (5) | the station owner's cloud cipher `e` | decoded |
| 5 | ≥ 2 | `CIPHER` (5) | the station owner's cloud cipher `e` | decoded |
| 9 | any | `PIN` (4) | the same PIN-protected key pair, key id `e`; a record with `e` below 2 uses the key of the recording's latest `v` 9 record that names one | `PinProtectedKeyError` |

- **Video record** (`v` 4 and 5; a `v` 9 record has the [ECC
  record](#media-key-rsa-or-ecc-verified)'s layout): the 22-byte video header, the
  wrapped key (129 bytes), the 16-byte GCM tag, then the AES-256-GCM ciphertext of the
  whole frame (AAD `b"eufy security"`). The header's `datalen` counts tag and
  ciphertext. For a cloud cipher the first 128 bytes of the wrapped key are RSA-1024
  (PKCS#1 v1.5) under the cipher's `private_key` (`app/cipher/get_ciphers` with the
  cipher id, the station owner's account and the station); for the PIN key all 129 are
  an ECIES wrap as the ECC media key's.
- The wrapped key decrypts to a **47-character key string**, ending at its first NUL
  byte: the AES-256 key is its first 32 bytes, the 16-byte IV its last 16 (byte 31
  belongs to both). A string of another length does not decode, and neither does a
  record whose key string fails its GCM tag before any record under that wrap passed
  it: an RSA unwrap under another key can come out at 47 bytes, so the library drops
  such a record as wrapped for another key. A tag failure under a key string that
  already decoded a record is a corrupt record (`ProtocolError`).
- **Audio record:** the 16-byte audio header, then `datalen` bytes: GCM tag and
  ciphertext under the key string of the recording's latest video record. Before the
  first video record, audio is dropped.
- **History rows:** the row's `cipher_id` names the same key: above `0xFFFFFF`, its top
  byte is the key type (4 or 9 the PIN key, 5 a cloud cipher; another type names no
  end-to-end key) and its low byte the key id (`HistoryRecord.cipher_id`,
  `HistoryRecord.e2e_key`, `E2EKey.from_cipher_id`). As the app's player does, a
  recording played or downloaded from its row (`Station.async_play_recording`,
  `async_download_recording`, and the trigger frame `Station.async_camera_image` plays
  from its row; the session methods' `e2e_key`) has the key before
  anything is sent: a cloud cipher's key is fetched first, so no record waits for it; the
  PIN key is refused (`PinProtectedKeyError`). A cloud failure during that fetch raises
  `CommunicationError` naming the cipher (the cloud's error chained; a `CloudError` is
  also reported as a `CloudProblem`) with nothing sent, and the next request fetches
  again. A request refused anyway fetches no key and opens no session; the refusals come
  in this order: a standalone device's download or play, a path that is not a
  recording's (or a native `.dat` path on a 10011 station), a closed session, the PIN key.
- **What the library does.** A session fetches each cloud cipher's key once
  (`E2EKeyProvider`; `EufySecurity` supplies it) and keeps it for its later recordings;
  recordings that need it at the same time share one fetch.
  A recording opened by path alone holds the records of a cloud cipher it has no key for
  while it fetches the key, then decodes them in order and queues every one, past the
  media queue's 250 frames too (nothing read them meanwhile). Records arriving after
  that queue behind them: the queue takes 250 frames more than the replayed frames the
  reader has not reached yet, so a reader that keeps up with the station loses none,
  and the queue never holds more than the replayed records plus 250 frames. It holds up
  to 32 MiB, the frames still queued when the fetch starts included, so the holds of
  several ciphers do not stack up in an unread queue: from the first record that does not
  fit, nothing more is held until the key arrives, and video resumes at the first
  keyframe after it. A cipher without an RSA key, a key that does not parse, or a fetch
  still running when the recording's first-frame wait (10 s) runs out ends the stream
  with `EndToEndEncryptedError` (an `UnsupportedError`) naming the cipher. A cloud
  failure during the fetch ends it with the `CommunicationError` a fetch before the open
  raises (the cloud's error chained, also reported as a `CloudProblem`), and the next
  open fetches again. On a stream that already delivered video, a further cipher whose
  key cannot be had is not fetched again: its records are dropped (one warning) and video
  resumes at a keyframe the stream decodes. A record of the PIN key (`v` 4 with key id
  10 or more, or `v` 9) before the stream's first keyframe ends the stream with
  `PinProtectedKeyError`; after it, such records are dropped, logged with a warning at
  most once every five minutes. The key needs the user's PIN, which the library neither
  asks for nor stores. A live stream decodes no end-to-end record, as the app plays them
  only from recordings.
- **The key id of a `v` 4 or 5 record is the library's choice.** The key type follows
  the eufy app's current playback path (the table above); the key id is the record's
  byte 3 (from a row: its low byte). For these versions the app's current path takes no
  key id from the record, and its older path, which takes byte 3, treats version 4 with
  key id 2–9 as not end-to-end encrypted, so this combination is the library's own. A
  `v` 9 record's key id is its byte 3, as the app's playback path takes it.
- Not tested on hardware: the key-type rule and the layouts come from the eufy app, the
  key id as above.

## Streaming quality **[verified]**

What the eufy app calls **Streaming Quality** (the thing description's
`live_streaming_resolution`, access mode RW) picks the resolution a live stream settles
at. It does **not** change the codec on the cameras the table below was measured on
(HEVC at every value); other cameras stream H.264, and a camera can change codec within a
live stream (see [Frames](#frames)).

The value is read back from **param 1705** (`STREAMING_QUALITY_OTHER`, app enum `BAT_DOORBELL_VIDEO_QUALITY`). Param 1020 is a
decoy — it reads `0` on a HomeBase 3 while the real setting is 10. The app's parser
selects its value table by `param_value >= 5`; on a HomeBase 3 that is:

| app label | wire value | steady-state size | bitrate |
|---|---|---|---|
| Auto | 5 | 2304×1296 | ~1290 kb/s |
| Low | 6 | 1280×720 | ~425 kb/s |
| Medium | 7 | 1920×1080 | ~523 kb/s |
| High | 8 | 2304×1296 | ~659 kb/s |
| Ultra 4K | 10 | 3840×2160 | ~2280 kb/s |

The write is a **legacy ECB scalar on command 1705 at the camera's own channel**, not a
payload-object command: every command object shape — 1705, 1205, 1020 and 2730, with and
without `channel`, either `value3` convention — is refused with receipt code `-108`
(`NOT_HANDLED`). Channel 255 gives `-106` (`NOT_FIND_DEV`), so it is per-camera and not a
station setting.

A T8170 exposes the same setting with its own labels (`0:Auto, 1:3K HD, 2:Full HD(1080P),
6:HD(720P)`). Recording quality is a separate parameter (**1286**,
`APP_CMD_SET_RECORD_QUALITY`).

On seven doorbell models the same number also holds the video encoding format, so 5-8 are
not a table of their own there: see
[commands.md § Doorbell video quality](commands.md#doorbell-video-quality).

Whatever the setting, a stream still starts at full sensor resolution and steps down; see
[resolution changes mid-stream](#resolution-changes-mid-stream-verified).

## Recording playback (1025) and download (1024) **[verified]**

### JSON recording commands on the 10011 family

```json
{"account_id": "<owner user id>", "cmd": 1024, "mChannel": <event channel>,
 "mValue3": 1024,
 "payload": {"filepath": "<file_path from the event, .zxvideo>",
             "key": "<RSA-1024 modulus, UPPERCASE hex>"}}
```

- `RECORD_VIEW` (1025) is what the app sends to play a recording. Same payload,
  `cmd` and `mValue3` 1025. On HomeBase 3 fw 3.8.7.4 both commands returned
  **byte-identical** video and audio for the same recording.
- Frames come back on DRW channel 1 as `0x0514`/`0x0515`, identical in format and
  keyframe crypto to live video.
- The whole recording arrives faster than real time: a 20 s recording (324 frames
  of 3840×2160 at about 16 fps, 6.0 MB, plus 20.2 s of AAC) took about 7 s, and a 36 s
  one (1068 frames, 10.6 MB) 6.1 s, with no frame lost and no decode error.
- **End of playback [verified].** About 0.5 s after the last frame of a 1025
  playback the station sends `0x0402` (1026 `RECORD_PLAY_CTRL`) on DRW channel 2: playback
  ended. It is the end signal a client can use instead of waiting for silence. The value
  is the body's **first byte** [declared, eufy app]; the bytes after it are ignored.
  The station sends it in either form, read like any station state
  ([session-crypto.md](session-crypto.md#station-state-under-any-encryption-declared-app)):
  - GCM-tagged, the 5-byte body `02 00 00 00 00` in clear (0.51 s after the last frame)
    **[verified]** (HomeBase 3 fw 3.8.7.4). Whether the 5 bytes are the body as sent or a
    GCM plaintext is not settled, so a GCM body of at most 8 bytes is taken as is and a
    longer one decrypted under the session key.
  - ECB-tagged, one 16-byte block under the static key (encryption type 1)
    **[verified]** (HomeBase 3 fw 3.8.8.0): its first byte read 2 and the playback ended
    right after it with every frame delivered; decrypted under the key its encryption
    type names, as an alarm frame.
  - On an RSA session: clear (encryption type 0) as is, type 2 under the session key,
    any other type under the static key.

  | value | meaning [declared, eufy app] | effect on the stream |
  |---|---|---|
  | 1 | paused | none |
  | 2 | ended: every frame was sent | ends it after the queued frames |
  | 3 | dropped | none |

  `decode_record_play_ctrl` (`p2p/media.py`) decodes it; the session logs
  `playback control 2 (ended)` at DEBUG (`(unknown)` for another value, `None
  (undecodable)` for a frame it cannot read).
- **Download frames.** A 1024 download on a short-lived session was followed by
  `0x0517` (1303 `CONVERT_MP4_OK`, a 16-byte ECB block whose first u32 varies and
  whose third is constant) and `0x0518` (1304 `DOWNLOAD_FINISH`, app enum
  `DOENLOAD_FINISH`, empty) **[observed]**. The eufy app takes `0x0518` as "the
  station has sent the whole recording" and keeps the file once its own queue is empty;
  a download that goes 15 s without progress and without it is a failure there, and the
  file is deleted **[declared: app]**. The library ends a download on it (above);
  `0x0517` is not read. A HomeBase 3 sends `0x0518` 1.1-1.4 s after the last media frame
  **[verified]**, later than the 0.5 s drain gap before the next open on the same session:
  after a download closed early, its `0x0518` can reach the next download on that session
  and end it at its first pause. `Station.async_download_recording` and the CLI open a
  session per download, so only a caller that reuses one session for several
  `async_open_recording` downloads can meet it.
- **A download's completeness.** `Station.async_download_recording` returns a
  `MediaClip` whose `end_frame` says whether `0x0518` ended a 1024 download (None for a
  playback). `complete` is false, with `incomplete_reason`, when the clip was cut
  (`ended_early`), holds fewer video frames than the history record's `frame_num`
  (`missing_frames`), or is a download that went quiet without `0x0518` and has no
  `frame_num` to check (`no_end_frame`). A download that went quiet without it but holds
  every frame the record counts is complete.
- The **first keyframe is the trigger moment** at full resolution: it arrived 0.4 s
  after the request and decoded to a 3840×2160 JPEG of about 1.7 MB.
- It does not wake the camera: the recording is on the station's storage.
- A −104 (INVALID_ACCOUNT) reply means the `account_id` is not the owner's
  (`AccountRejectedError`).
- **No stop command ends a playback [verified].** On HomeBase 3 fw 3.8.7.4:
  - `STOP_DOWNLOAD_VIDEO` (1051) is **rejected**: receipt −108 about 11–12 s after it was
    sent, and like any rejected command it holds the session's command queue until
    then ([commands.md](commands.md#command-receipt-verified)). Do not send it.
  - `PLAY_BACK_EVENT_STOP` (1055, payload `{"filepath"}`) changed nothing: the rest of
    a 6 MB recording kept arriving for about 3.6 s, as with no stop at all.
  - `RECORD_PLAY_CTRL` (1026) with the app's stop payload `{"type": 2, "frame": 0}`
    (`type`: 1 pause, 2 stop, 3 drag with `frame` = the seek position), sent 1 s
    into a 36 s playback, changed nothing: all 1068 frames arrived.
- **Closing the session stops it [verified].** The station stops sending to a session
  within about 5 ms of its CLOSE (in-flight datagrams only), and closing a short-lived
  second session mid-playback left the main session's parameter reads at 0.05 s. To
  take one frame of a recording without waiting for the rest, open it on a short-lived
  session and close that session. The library does this for trigger frames
  ([Library API](#library-api)).
- Media opens are more sensitive to the session budget than commands: a clip
  download still worked with idle extra sessions open, where a live open starved.
- What makes the station record a clip in the first place (detection mask, automation
  rules, and no direct record command) is in
  [commands.md](commands.md#recording-triggers).

### Native recording commands on 10017 stations

For stations whose history query is `DB_QUERY_LOCAL_EVENTS` (10017), the
app selects native `RECORD_VIEW` (1025) to play or `DOWNLOAD_VIDEO` (1024)
to download, based on the station family rather than the filename. The
ECB command body is five zero bytes, followed by the recording path and
owner account ID, each encoded as printable ASCII and NUL-padded to 128
bytes. It is encrypted using AES-128-ECB under the station's static key;
the six-byte subheader is `[01, 00, channel, 01, 00, 00]`. No new
per-open media key is offered: the station wraps its stream key to the
owner account's ECC key, which must be valid before sending.

Two HomeBase 2 path shapes were observed under
`/media/mmcblk0p1/CameraNN/`: `YYYYMMDDHHMMSS.dat` and a prefixed
`A123_YYYYMMDDHHMMSS.dat` variant. Both paths are validated. For a
syntactically valid path that is no longer on the station, the station
sent no media frames or rejection; the open reached the first-frame
timeout with `CommandNotAppliedError`.

A HomeBase 2's history rows name `.jpg` thumbnails (`thumb_path`) under `/media`
**[reported: root and extension only]**. The eufy app fetches every row's
`thumb_path` as it is with the still fetch (1308), whatever the station **[app]**.
The library accepts such a still when it has two or more parts below `/media/`, each
of plain names (ASCII letters, digits, `_`, `-`) joined by single dots, the last
ending in `.jpg`, at most 256 characters (`events.is_station_still_path`), and fetches
it like a `/zx/` still. That layout is the library's rule, not an observed one: a
rejected path's masked layout is logged (see
[debug-logging.md](../how-to/debug-logging.md)). The full name layout and a 1308
fetch of one through the library are not verified.

## Talkback **[declared: eufy app]**

The eufy app offers talkback (its talk button) on every device whose thing description
declares the `start_intercom` action, where that action's `available_conditions` pass
(most name the account's country). The library keeps this per product in a table
generated from the thing descriptions and handlers (`devices/_talkback_data.py`, see
[regenerate-models.md](../how-to/regenerate-models.md)); `Station.talkback(device_sn)`
reads it for a paired device and `Station.talkback_support(device_sn)` grades it.
The library sends AAC-LC on an open live view. Over P2P that is in full duplex once the live
view receives AAC-LC, in half duplex (push-to-talk) unless the live audio is AAC-ELD; over
WebRTC in both modes unless it is AAC-ELD, which refuses talkback to a camera that sends it
for as long as its microphone is on.

- **Route:** as the live view's ([WebRTC or P2P](#webrtc-or-p2p-declared-eufy-app)).
- **Start and stop:** the handler's `start_intercom` and `stop_intercom` per connect
  type. Three starts occur: a bare 1005 (`START_TALK_BACK`), a 1005 with `{"value": 0}`
  (the T8210 and others, standalone and behind any station) and a 1700 with
  `commandType` 1001 (most products on their own, a few behind a station); the stops are
  a bare 1006 (`STOP_TALK_BACK`) or a 1700 with `commandType` 1002. The bare 1005 and
  1006 bodies carry the camera channel as u32le, including starts whose recipe supplies
  `value`. On P2P the app sends the start and opens the speaker once the command
  succeeds. It closes the speaker before the stop. A product whose `sdk_model_config`
  sets `mediaConfig.skipIntercomCmd` (the T8420) gets neither command over P2P, both
  over WebRTC.
- **Mode and codec:** `video_intercom_duplex` 0 is full duplex, 1 half duplex
  (push-to-talk); `video_intercom_audio_type` 0 is AAC-LC, 1 AAC-ELD, 2 PCM. A missing
  property reads 0; the `__v` variants and conditions are read as for the routing
  properties. The app reads the audio type in half duplex over P2P only, where 2 forces PCM
  and 0 or 1 follow the live stream's audio.
- **Talk button checks:** the app's bottom-menu talk button starts nothing while the
  device's `speaker_on_off` or `microphone_on_off` reads off ("audio is disabled"); its
  hold-to-talk button does not check them. A switch reads the device's last reported
  value, from P2P or the cloud's copy; one never reported reads the model's default from
  its thing description, off on a few models (a blocker until the device reports on); a
  switch the model does not have reads on. `Station.talkback_blockers(device_sn)` names
  them. The start and stop commands do not check them.
- **Full-duplex audio over P2P:** the app encodes as the live stream's audio: AAC-LC
  (live audio codec 0) as below, AAC-ELD (7) as AAC-ELD, any other codec not at all
  (nothing is sent); every frame carries audio type 0. For AAC-LC: the client's
  microphone at 16 kHz mono, 32 kbit/s, one 1024-sample frame per `AUDIO_FRAME`, each
  behind a 7-byte ADTS header `FF F9 60 40 …` (MPEG-2 id, no CRC, LC, 16 kHz, mono) that
  carries the frame length; a frame over 640 bytes (header included) is dropped.
- **Half-duplex audio over P2P:** the same commands and encoder as full duplex. The app
  starts from the declared audio type (0 AAC-LC, 1 AAC-ELD) and switches to the live
  stream's audio while that is AAC-LC (stream type 0) or AAC-ELD (7), checking once a
  second; with no live audio (the camera's microphone off, or none yet) it encodes the
  declared type. A declared 2 sends raw PCM (the T8420, which also skips both commands).
  A frame goes out only when it is longer than 10 bytes and at most 640 (header
  included); each carries the encoder's audio type (0 for AAC-LC). The library sends
  `P2P_HALF_FORMAT` for a product that declares AAC-LC and refuses to start while the
  live audio is AAC-ELD; it has no AAC-ELD or PCM sender.
- **Push-to-talk:** in half duplex the app talks while its button is held: the start on
  press, audio while held, the stop on release. It mutes its own playback of the live
  audio from the start to the stop and restores the previous mute state after; no
  command mutes the camera. Its newer hold button stops by itself 60 s after the start
  succeeded (`HALF_DUPLEX_TALK_LIMIT`; the library does the same); the older bottom-menu
  button sends the start only after a 500 ms hold. A start refused with -114
  (`DEV_BUSY`) means another client is talking (`TalkbackBusyError`). The app sends the
  stop after a refused start too, and so does the library, in both modes.
- **Over WebRTC** the audio goes out on the live call and each command on the call the
  station's rule names: [rtc-signaling.md § Talkback](rtc-signaling.md#talkback-app).
- **Outbound frame (reported):** The [Home Assistant prototype
  run](../reference/hardware-verification.md#reported-by-users) sent `AUDIO_FRAME` on
  DRW channel 1 and named the live camera in subheader byte 2. Its clear 16-byte audio
  header had the inbound layout (**Audio frame payload** above) with bytes 4 and 5 zero:
  ADTS length (u32le), two zero bytes, the frame counter (u16le), the timestamp in
  milliseconds (u32le) and four zero bytes. The library builds this header with the
  parser's layout in `p2p/media.py` and sends audio type 0 only, as bytes 4 and 5 zero;
  where a non-zero audio type would go is not traced **[open]**. The speaker paces
  access units on the live session, drops frames outside the format's size limits
  (oversized ones, and in half duplex the undersized ones; a dropped frame takes no
  counter or timestamp step), and discards its outstanding audio retries before sending
  stop.

## Proven and not proven

| item | status |
|---|---|
| thumbnail/crop fetch, plain JPEG on HomeBase 3 | **[verified]** |
| thumbnail fetch (1308) of a HomeBase 2 history row's `thumb_path` | **[app]**, not verified |
| live open, reassembly, keyframe decrypt, playable HEVC + AAC | **[verified]** (T8160 on HomeBase 3) |
| recording download (1024), 4K trigger frame | **[verified]** |
| recording playback (1025), identical output to 1024 | **[verified]** |
| whole-recording receive through the library, ends on the end-of-playback frame, else on silence | **[verified]** |
| download (1024) ends on the end-of-download frame (`0x0518`), else after 15 s of silence | **[declared: app]**; ending on `0x0518` after a 1024 download **[verified]** (HomeBase 3, JSON command); native 1024 untested |
| stream stop (1004) | **[verified]** (sent; the stream ends) |
| download cancel (1051), playback stop (1055), play control stop (1026) | **[verified]** not to stop a 1025 playback; 1051 is rejected (−108) |
| stopping a playback by closing its session | **[verified]** (station silent within about 5 ms) |
| end-of-playback frame (`0x0402` = 2) | **[verified]** GCM-tagged (HomeBase 3 fw 3.8.7.4); **[verified]** under the static key (HomeBase 3 fw 3.8.8.0) |
| V1 encrypted stills (key from `gen_pic_code_v1`) | **[verified]** (T8170) |
| V2/V8 encrypted stills | **[app]**, not decoded |
| ECC media key: AES-256-GCM keyframes and audio | **[verified]** as an ECC offer to a HomeBase 3 (T8160); not seen on a station whose param 1103 asks for it |
| legacy snapshot (1028) | **[open]** |
| talkback offered, route, start/stop, mode, codec ([Talkback](#talkback-declared-eufy-app)) | **[declared: eufy app]**, generated per product |
| talkback (outbound AAC-LC over P2P), full duplex | **[declared: eufy app]**; prototype [reported by a user](../reference/hardware-verification.md#reported-by-users) on a T8210 behind HomeBase 3 |
| talkback, half duplex (push-to-talk) over P2P | **[declared: eufy app]**, not verified on hardware |
| talkback over WebRTC, both modes | **[declared: eufy app]**, not verified on hardware |
| cameras on other stations (HomeBase 2 open, stop, media variants), H.264 variants | **[app]**, not observed |
| the handler's stop after a station open behind a HomeBase 3 (bare 1004, 1350/1004 `{channel}`): receipt of the same type, media stopped | **[verified]** (T8170, HomeBase 3 3.8.9.4) |
| any stop behind a T8025 (1350/1004 for most products) | **[declared: app]**, not observed |
| 1700, bare 1003 and multi-camera opens behind a station other than a HomeBase 3 (HomeBase 1 and 2, T8020–T8025) | **[declared: app]**, not observed |
| standalone live open (1700/1000), bare 1004 stop, 1139 ping keeping it streaming | **[verified]** (T8170) |
| bare live open (1003 with the stream key), standalone and behind a station | **[declared]**; reported by users on a standalone T8203: the ECC-key form, and an earlier RSA form |
| video header width, height, stream-relative ms time | **[verified]** (T8170); no wall clock |
| video header bytes 18..21, audio header bytes 4 and 12..15 | **[open]** |
