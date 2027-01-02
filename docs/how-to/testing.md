# Testing an integration against the real library

`eufy_home_security.testing` ships supported test doubles, so code built on the library
(a Home Assistant integration) can test end to end against the real client instead of
mocking it. The library itself never imports this package; import it from a test suite
only.

What it proves that a boundary mock cannot: a warm restart makes no cloud call (beyond
the one list fetch for a station reached on demand or a lock no station serves), one
session serves a poll, a snapshot and an arm, and a push reaches an entity.

## What it provides

| Name | What it is |
|---|---|
| `SYNTHETIC` | The synthetic identities the doubles use: station and camera serial, P2P id, keys, owner id, e-mail, password, a documentation-range address. Never a real identifier. |
| `FakeStation` | A HomeBase speaking PPPP/XZYH on loopback: discovery, handshake, parameter dumps, arming, settings, camera pushes, images, media. `await start()` binds it, `stop()` silences it. |
| `FakeCloud` | The eufy cloud answered below the HTTP envelope. The real client's session cache, hold-offs, login budget and owner-id rules still run. |
| `warm_store(email=, cloud=, country=, region=, scan_regions=)` | A `MemoryStore` holding the cache document as after one login, written by the library's own cache writers. |
| `build_eufy_security(email=, store=, cloud=, stations=)` | A real `EufySecurity` wired to the fakes at the cloud-HTTP and discovery-port seams. |
| `testing.mqtt.make_mqtt_pki()`, `testing.mqtt.FakeMqttBroker(pki)` | A throwaway CA and client certificate, and a loopback MQTT 3.1.1 broker over TLS that requires that certificate. `FakeCloud(mqtt_answer=pki.register_answer())` issues it as the account's MQTT certificate; give `EufyMqttAccount` (or `EufyMqttClient`) the broker's `port` and `server_ca_pem=pki.ca_pem`. The broker records `connects`, `subscriptions` and `published`, refuses `refused_topics`, refuses every CONNECT while `connack_code` is not 0, holds the CONNACK `connack_delay` seconds (`None`: never answers), leaves QoS 1 publishes unacknowledged while `publish_acks` is False, holds each PUBACK `puback_delay` seconds, counts its `open_sockets`, delivers with `send(topic, payload)` and drops every client with `drop_connections()`. Needs the `mqtt` extra on the client side. |
| `FakeLock(serial=, channel=, ...)` in `FakeStation.locks[channel]` | A smart lock behind the fake station: answers the 1940, 1961, 1930 and 1911 lock commands with the station's `result_code` (-151: sequence refused) and its own `answer_code`, then reports the new state (or `move_to`) unless `report` is False. `mismatch_first` sends an answer to another request first, `seq_report` a sequence report with a -151, `seq_after_answer` one right after the answer, `answer` False keeps it silent, `result` False has the station only acknowledge a 1961 command, `status_1955` True has a 1961 lock report its state in its 1955 notify instead of a parameter dump, and `send_status()` sends that notify at any time; `status_1911` True and `send_status_1911()` do the same for a 1911 lock (`status_code` its code, `body` another body; `status_1911_payload()` its payload); `received` records each decrypted command, `names` its sender name and `user_ids` the user id it names, `public_keys()` feeds `FakeCloud.lock_public_keys`. |
| `FakeQuickResponses(channel=, voice_list=, ...)` in `FakeStation.quick_responses[channel]` | A doorbell's quick responses behind the fake station: answers the list query (1350 / 6237, empty data, the channel in header and body) with receipt `list_receipt_code` and a 1351 notify carrying `voice_list` as given (`answer_list` False: none; `prelude`: other notifies first; `prelude_receipts`: receipts of other frame types first; `answer_channel`: the notify's `mChannel`, the doorbell's channel by default, None for none; a channel of -1 is 255 in the header), and the ECB 1706 play with `play_code`; `queries` counts the list queries, `plays` records each voice id. Every other quick-response form is answered with nothing and recorded in `FakeStation.quick_response_refused`, which a test that sends only the library's forms asserts empty. |
| `testing.mqtt.FakeMqttLock(broker=, serial=, product_code=, owner_user_id=)` | A Wi-Fi lock on `FakeMqttBroker`: `attach()` adds it to the broker's `publish_hooks`; it takes only the eufy app's lock message (the layout in [mqtt.md § Lock commands](../protocol/mqtt.md#lock-commands), keyed and named by `owner_user_id`, the key user id) and records anything else published to its topic in `refused` (with the reason) without answering, so a test asserting `refused == []` catches another form; it answers each command in a device message on its response topic and reports its state, with the same `answer_code`, `move_to`, `report`, `mismatch_first`, `answer` and `received`; `users` records each command's sender entries (user id, short user id), `names` its sender name; `status_code` sets the status report's code, `report_first` sends the report before the answer; `answer_cmd` (8) and `answer_dev_sn` (None: the lock; `""`: none) shape its messages. |
| `testing.rtc.FakeRtcServer(...)` | eufy's WebRTC signaling server and a station behind it on loopback, for the WebRTC session. `await start()` binds it (`port`), `close()` stops it. It answers DISCOVER, LOGIN (key exchange with the real crypto; the 401 carries the server's own time as its packet id, `clock_offset` seconds ahead of the host's, 5 by default; a login that reuses a saved session key is answered 200 and every CALL after it refused with 480 and no 100, as eufy's server does), a MESSAGE and a CALL (100, then the device's 200 with `DEVICE_INFO`, `request_id`, `transport_caps`, `crypto_key`, `crypto_iv`; `answer_extra` adds or replaces any field). The answer's `sdp_info` repeats the client's own content key, IV and ICE credentials, as a HomeBase 3's does; `echo_key=False` / `echo_iv=False` put `device_info`'s key or IV there instead, which no side uses, and `echo_ice=False` its ICE credentials, which ICE then connects with (`answer_info`: the `sdp_info` sent). The station keys the call as the client does: the client's own key and IV (`call_info`), or `crypto_key` / `crypto_iv` when set. A copy of a CALL it answered is answered again as the same call (a HomeBase 3 does so too, without the 100). It also trickles the device's candidate and answers each client INFO with a 200 that repeats it, which acknowledges a candidate (`echo_infos=False`: an INFO `file_candidate_ack` instead); `ice_factory` gives `RtcSession` an in-memory ICE connection behind which the station echoes data-channel messages. `idle_close=N` ends a data channel on which the client sent nothing for N seconds, heartbeats included, as a HomeBase 3 does (None, the default: never). Scripts: `call_reply` (`answer`, `trying`, `busy` (486), `unavailable` (480), `declined` (100, then 480), `hangup`, `silent`), `kind_replies` (the same per CALL kind), `pbsdp` (an answer blob), `unasked` (messages the station sends once a data channel is up), `heartbeat_every` (the interval of the station's own heartbeat message: 2 s, the first as the channel comes up; None: a station that sends nothing by itself, so a connect ends after 8 s), `udp_calls`, `lose_calls` (that many CALL packets, copies included, get the server's 100 and do not reach the station), `ignore_calls` (the station never answers the first that many CALLs, whatever their copies), `refuse_login`, `drop_logins`, `drop_discovers`, `answer_repeats`, `ice_connects`, `ack_candidates`, `ack_only`, `server_addr`, `hang_up()`, `break_link()`, `send_candidate()`, `send_info()`; `received` holds every packet with its attachment decrypted (`placed_calls()` the first packet of each CALL, its copies left out; `call_kinds()` the kind of each of those; `open_call_ports()` the private CALLs whose client socket is still open: a private call ends with no HANGUP), `device_received` every message the station's data channels got but the client's heartbeats, which are in `heartbeats` and get no answer; `refused` lists the client's packets whose header a station would not take (a CALL's mode, an INFO's sub_id, an ACK's or HANGUP's sub_id, a MESSAGE answer from another socket) and its data-channel messages behind the link header of the other kcp_type (`device_info` with `data_channel=False` makes a kcp_type-1 station: bare KCP segments, the 20-byte header), which the fake ignores (assert it empty). `rtc_config()` builds the matching config. Needs no extra. |
| `testing.rtc.FakeRtcStation(serial=, sealed=, dump_on_connect=, message_len=, ack_version=, empty_acks=, return_unopened=, live_device=, command_channel=)` | A `FakeRtcServer` whose station answers the client's data-channel commands in the eufy app's forms: `station` is a `FakeStation` (its `params`, `rows`, `guard_mode`, `reply_to_settings`, `push_camera_event()`, `send_param_dump()` as over P2P); an acknowledgement goes back as a clear COMMAND message (header byte 0x0a `ack_version`, default 1, a code alone zero-filled to 132 bytes, as a HomeBase 3 sends it; `empty_acks` sends a code-0 one without a body), anything else as a NOTIFY message sealed under the call's media key (`key`: the answer's `crypto_key` when non-empty up to its first NUL, else the client's own from its CALL, as the client keys it; none before a data channel is up); `sealed=False` speaks clear frames both ways (list the station with a firmware that takes clear commands, such as 4.0.9.9 for a T9000); `message_len` cuts a longer frame into several messages (120,000 bytes, the eufy app's own cut); `return_unopened=True` hands each sealed command back unopened as its acknowledgement (recorded in `returned`). It takes a command only with header byte 0x0b 0, sealed as `sealed` says, an empty body in clear, a string command with its zero-filled key field. `commands` records each command taken (frame type, subheader device type, plaintext), `command_headers` its 16-byte header; any other form, or another message type, lands in `refused`; `live_device` (a `FakeLiveDevice`) serves its live call; for a device that is its own station set `serial` and `command_channel` (its own channel), and a 1700 live open or bare live stop on the data channel reaches `live_device` too; a sealed 1103 or 1350 that does not open under the call's key is also refused with a HomeBase 3's code (-104, -5) in an acknowledgement with header byte 0x0a 10. Give the client `EufySecurity(..., rtc=True, _rtc_options={"ice_factory": fake.ice_factory, "signaling_port": fake.port})` and a device-list entry for `serial` with `p2p_license=LICENSE` and `signaling_servers=["127.0.0.1"]`. Needs no extra. |
| `mode_list_params(titles, icons=)`, `schedule_params(slots, default=)` | A station's mode list (1256) and weekly schedule (1254, with the 1257 default) as `{param: value}`, encoded by the library's own codecs. |

## A test

```python
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeStation,
    build_eufy_security,
    warm_store,
)


async def test_warm_start_needs_no_cloud() -> None:
    station = FakeStation()
    await station.start()
    cloud = FakeCloud.for_stations(station)  # lists it, with its owner id and key
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        stations={station.serial: station},
    )
    try:
        await eufy.async_login()
        await eufy.async_discover()
        assert await eufy.async_start(push=False) == {}
        station.push_camera_event()  # arrives through eufy.subscribe
    finally:
        await eufy.async_close()
        station.stop()
    assert cloud.calls == []
```

## Controlling the fakes

- **Cloud answers.** `FakeCloud` fields are live: change `devices`, `owner_ids` or
  `cipher_keys` between steps. `cipher_ids_held` limits the cipher ids the cloud holds
  a key for (None: any); a request for another id gets the empty answer, which the
  library raises as `CipherUnavailableError`. `misfile_key(station, cipher_id)` files a
  station's own key under another cipher id than it names, so its handshake is rejected
  until `async_enable_key_override`. Set `login_error` to the error a password login meets,
  and `call_errors` to the errors the next other requests meet, in order. `enc_text` is
  what the account check every login sends first answers (`"sha2"`: the login wraps the
  password's SHA-256; None: the password as given); the checks are counted in
  `account_checks`, are not listed in `calls` and take no `call_errors` entry.
- **Cloud refusals.** `FakeCloud.refusal(status, code, message, retry_after=)` is an HTTP
  answer: served from `call_errors` or `login_error`, it runs through the library's own
  answer handling, so a 401 with the takeover code latches the session, another 401 costs
  one login and a retry (on a session that is not accepted yet, `docs/protocol/cloud.md`:
  `SessionRejectedError` and no login; as `login_error`: `LoginRefusedError`), a 463 one
  key exchange and a retry, and a 429 starts the request hold-off (the longer of one hour
  and its `Retry-After`). A `RateLimitedError` (or `LoginLimitedError`) whose `code` is a
  throttle body code (`26145`, `100028`, …) or 429 is that answer too: the library's
  hold-off for the code starts and the library's error is raised. One without such a code
  holds off for its own `retry_after`. Either way
  `async_cloud_status()` reports the hold-off and later calls are refused locally.
- **Account ids.** A login answers `user_id` and `ap_cloud_user_id`; set the latter to test
  an account whose ids differ (None: the same id). As eufy's gateway does, the fake refuses
  a request whose `gtoken` is not of `user_id` with HTTP 401 and lists its path in
  `gtoken_refusals`, not in `calls`.
- **Cloud requests.** `calls` lists each request that reached the cloud, in order:
  `"login"`, `"devices"`, `"owner:<serial>"`, `"cipher:<serial>"`, `"dsk:<serial>"`,
  `"push_token"`, `"things"`, `"houses"`, `"house:<house_id>"`, `"house_invites"`,
  `"device_invites"`, `"security_stations"`, `"security_devices"`, `"last_login_code"`,
  `"client_country"`, with serials redacted. A request to a region other than
  `FakeCloud.region` has `@<region>` appended (`"login@us"`, `"devices@us"`). A cached
  answer adds nothing.
  `cipher_ids_requested` lists the cipher ids those `get_ciphers` requests named.
- **Cold or warm.** A `MemoryStore()` is a cold start (one login, one device list, one
  key per station); `warm_store(...)` is a restart. Pass it the `country`, `region` and
  `scan_regions` the client gets (Home Assistant: `country=hass.config.country`): a
  store made for another login country tries the new one beside it on start (one login).
  `call_errors` and `login_error` are left for the client. Reuse one store across two
  clients to test a restart with whatever the first client cached.
- **Stations.** Pass started fakes keyed by serial. They are reached on loopback and
  must share one discovery port, so use one `FakeStation` per client. A stopped fake is
  an unreachable station: `async_start()` returns its error.
- **Station behaviour.** `FakeStation` fields shape it: `params` (the parameter dump),
  `guard_mode`, `schedule_mode` (the slot mode a selected Schedule puts in force),
  `images` (stills by path; a path not in it gets no reply, so the fetch times out, and
  `image_requests` lists every path asked), `answer_params`, `answer_conn_init`,
  `conn_init_payload` (a CONN_INIT reply sent as given, any length), `params_cipher`,
  `recording_frames`,
  `unhandled_commands` (answered with receipt −108), `playback_end_delay`, `download_end_delay`,
  `download_finish_early`, `recording_pause`, `recording_stops_after`,
  `playback_end_cipher` (`FrameCipher.ECB`: the end frame under the static key, as a
  HomeBase 3 sends it),
  `ignore_searches` (LAN searches left unanswered) and `answers_punch` (a client's punch
  on `session_port` is answered with the station's `PUNCH_PKT`, as a rendezvous punch is).
  A standalone fake (a T8170 serial, `cipher_id=98`, `receipt_len=STANDALONE_RECEIPT_LEN`)
  answers the 1700 recipes: `preset_points` (the 6034 answer), `preset_gotos`,
  `doorbell_payloads`, `bare_stops` and `pings` record what arrived, and
  `live_ends_unpinged_after` ends a live stream that gets no ping, as the camera does.
  Its one block in `params` is labelled with the cloud device type
  (`params={30: {1224: "1", 1225: "1", 1239: "9"}}` for a T8400 with its own Home and Away
  actions); a mode table (1255) that names its `own_channel` (0) lands there.
  `own_labels=(0, 1000)` sends the blocks of these labels in one object and in this order, as
  a T8360 does (`params={0: {1101: "64"}, 1000: {1013: "1"}}`); the last one is then the
  block a mode or a mode table lands in. Any other block of `params` follows in a frame of
  its own. `own_labels=(30, 3)` with no device listed on channel 3 plays a T8400 with a
  paired device the list does not name yet.
  Give the block the mode's delays and siren trigger too (1166, 1171 and 1510 `"0"` for
  Home): a write waits a second for those a camera does not report.
  `cloud_only_params={1225, 1239}` leaves parameters of that block out of the dump, as some
  cameras on their own do. List the camera with `station_device(serial, standalone=True)`
  and call `FakeCloud.upload_params(station)` to put their values into the cloud's copy, at
  the start and again after a write or a change made "in the app"; until then the copy keeps
  the old value.
  `mode_table_receipt_code` makes a fake refuse a mode table and `apply_settings=False`
  answer it without applying it; `mode_tables_received` lists every table sent.
  `device_ping_every` has the fake ping each session with 1152 that often, as a T8420 does,
  and close one that leaves `device_ping_close_after` (3) pings in a row unanswered;
  `device_ping_reply_code` is the result it sends for the client's answer (None: none), and
  `device_pings_sent`, `device_ping_replies` and `device_ping_closes` count what happened.
  A garage-door camera fake (a T8452 or T8453 serial) moves its doors when `garage_moves`
  is set: a door command changes the door-state bits (param 7500) and reports them in a
  7500 notify after `garage_report_delay` seconds; with `garage_moves` off the command
  gets its receipt and is dropped. It answers the SD info query (`SDINFO_EX`) by default
  (`SYNTHETIC_SD_INFO`); any other model answers it only when `sd_info` is set.
  `push_camera_event(cipher=...)` sends a camera event under either frame cipher (with
  `unique_id=`, `session_id=` and `trigger_time=` for its payload, such as a doorbell press
  under the `unique_id` of the detection before it), and
  `send_alarm_frame(FrameType.ALARM_TONE_NOTIFY, 3, 30, channel=1)` an alarm frame.
  `tone_frames` answers SET_TONE_FILE with alarm-tone frames, and `rule_sirens` (siren
  channels) adds the device-siren frames `[53, 0]` and `[0, 0]` a station reports for a
  siren its automation sounds with the alarm.
  `rows` are the history rows it lists (`history_queries` records each query);
  `add_detection_recording(device_sn, started_at, seconds, listed_after=0.0)` adds a
  recording in the station's own row shape (a HomeBase 3's; a `.dat` row on a station
  paged by start time, such as a HomeBase 2) that is listed from `listed_after` seconds
  after its start and runs on the host's clock, its end growing until `seconds`: not
  listed, running, then settled, as
  `Station.async_wait_recording_for_detection` sees a cloud-pushed detection's clip. The
  growing end time is an assumption of the fake, not measured: whether a station lists a
  running row's `end_time` as the clip grows, leaves it empty or writes it once at the
  end is unknown (a test that needs another shape sets `rows` by hand).
- **Station configuration.** Seed the guard modes and the schedule a
  `StationConfig` reads with typed helpers instead of hand-built base64:

  ```python
  from datetime import time

  from eufy_home_security import GuardMode, ScheduleSlot, Weekday
  from eufy_home_security.testing import mode_list_params, schedule_params

  station.set_mode_list({GuardMode.CUSTOM_1: "Night watch"}, icons={GuardMode.CUSTOM_1: 6})
  station.set_schedule(
      [ScheduleSlot(Weekday.MONDAY, time(8), time(17, 30), GuardMode.AWAY)],
      default=GuardMode.DISARMED,
  )
  cloud.set_station_params(station.serial, mode_list_params({3: "Night watch"}))
  ```

  `FakeStation.set_mode_list` lists Home and Away and the custom modes named (a custom
  mode left out does not exist on the station); `set_schedule` takes `ScheduleSlot`s or a
  `Schedule`, and `default` sets the mode outside every slot. Both put the values in the
  fake's parameter dump. A HomeBase 3 keeps them in the cloud's copy instead: pass the
  same `{param: value}` to `station_device(params=...)` or
  `FakeCloud.set_station_params(serial, params)`, which the client reads at its next
  device-list fetch (`async_discover(refresh=True)`); `update_time=` dates them.
- **Online status.** `station_device` lists its station online (parameter 1140 `"1"`).
  `FakeCloud.set_online_status(serial, hub_status=, device_status=)` changes 1140 and 1131
  of any listed device from the next fetch on (`"0"` offline, None leaves the status out);
  `EufySecurity.device_online` reads offline after a second fetch 60 s later.
- **Sessions.** Like the real station, the fake holds several client sessions at once
  (a trigger frame opens a short-lived second one): replies go to the session that
  asked, and what a test sends directly (`push_camera_event`, `send_close`) goes to
  every open session. `sessions` counts the open ones, `client_closes` the CLOSEs
  received, and a CLOSE stops that session's streams.
- **Push.** Cloud push (FCM) is not faked: start with `async_start(push=False)`.
- **Other client options.** Extra keyword arguments go to `EufySecurity` as they are.
  The station selection (map or callable) is `include=` (the fakes use `stations=`),
  and `password=` defaults to the synthetic one.

## Timing

The library's waits are sized for real hardware: a command the station does not
answer takes its result wait (`COMMAND_RESULT_TIMEOUT`, 20 s), an unreachable station
three 6 s discovery attempts. A test that meets such a wait on purpose shortens it.

- **All at once:** `testing.short_timeouts()` is a context manager that sets every wait
  in `testing.timeouts.SHORT_TIMEOUTS` to a loopback value and restores them on exit;
  keyword arguments override single values by name. Every value outlasts the fakes'
  loopback answers, so a test that is not about a wait's length runs unchanged with it.
  As a fixture:

  ```python
  @pytest.fixture
  def short():
      with short_timeouts():
          yield
  ```

- **One at a time:** `monkeypatch.setattr` on the module that defines the constant
  (`eufy_home_security.p2p.session.COMMAND_RESULT_TIMEOUT`, `…p2p.pppp.LAN_DISCOVERY_TIMEOUT`,
  `…p2p.broadcast.CAPTURE_START_TIMEOUT`, `…station.READBACK_DELAY`), never on a name
  imported elsewhere. Every call with a `timeout=None` default reads its constant there
  at call time, also when a caller such as `Station.async_set_guard_mode` passes no
  timeout.

| wait | constant | shortened by `short_timeouts` |
|---|---|---|
| discovery attempts, each | `p2p.session.DISCOVERY_ATTEMPTS`, `DISCOVERY_TIMEOUT` | 1 × 2.5 s (a station ignores the first search after a close) |
| pause between discovery attempts | `p2p.session.DISCOVERY_RETRY_DELAY` | 0.05 s |
| CONN_INIT reply | `p2p.session.HANDSHAKE_TIMEOUT` | 2.5 s (outlasts one DRW retransmit, 1.5 s) |
| command result (every frame type); a notify that answers a command; a command object's reply or a guard-mode write's answer after its receipt | `p2p.session.COMMAND_RESULT_TIMEOUT`, `LONG_COMMAND_RESULT_TIMEOUT`; `REQUEST_TIMEOUT`; `COMMAND_TIMEOUT` | 1 s; 1.5 s; 0.5 s (shorter than a retransmit: a test that drops a command frame sets it itself) |
| parameter dump | `p2p.session.PARAM_QUERY_TIMEOUT` | 2.5 s |
| station database query (history page, event count, event list) | `p2p.session.HISTORY_QUERY_TIMEOUT` | 2.5 s (a history page is asked once more after a timeout, so it fails after twice that) |
| guard-mode report, mode-table read-back | `p2p.session.MODE_REPORT_GRACE`, `MODE_TABLE_READBACK_DELAY` | 0.3 s, 0.05 s |
| setting read-back retry | `station.READBACK_DELAY` | 0.05 s |
| read-back of a number two settings share, in all | `station.SPLIT_READBACK_WINDOW` | 0.3 s |
| reconnect back-off | `p2p.session.RECONNECT_BACKOFF` | 0.1 s |
| still download, SD info, storage query | `p2p.session.STILL_FETCH_TIMEOUT`, `SD_INFO_TIMEOUT`, `STORAGE_TIMEOUT` | 1 s |
| first live / recording frame | `p2p.session.MEDIA_LIVE_FIRST_FRAME_TIMEOUT`, `MEDIA_RECORDING_FIRST_FRAME_TIMEOUT` | 2 s |
| the next command's wait for a live stop's receipt | `p2p.session.MEDIA_STOP_RECEIPT_WAIT` | 1 s |
| preset image stream idle, capture start | `station.PRESET_STREAM_IDLE_SECONDS`, `p2p.broadcast.CAPTURE_START_TIMEOUT` | 1 s, 2 s |
| preset turn, pan/tilt step settle | `station.PRESET_SETTLE_SECONDS`, `PTZ_SETTLE_SECONDS` | 0.05 s each |
| default-preset write result | `station.DEFAULT_PRESET_RESULT_WAIT` | 0.1 s |
| full-resolution live image, live open (1700) | `station.FULL_RESOLUTION_TIMEOUT`, `devices.recipes.LIVE_OPEN_TIMEOUT` | 1 s, 2 s |
| live open on a WebRTC live call: all, before the second send | `rtc.media_command.OPEN_TIMEOUT`, `ANSWER_WINDOW` + `RESEND_PAUSE` | 2 s, 1.1 s |
| LAN search (`async_probe_lan`, `async_station_choices`) | `p2p.pppp.LAN_DISCOVERY_TIMEOUT` | 0.5 s |
| rendezvous probe of `async_station_choices`: per station, all | `client.RENDEZVOUS_PROBE_TIMEOUT`, `RENDEZVOUS_PROBE_BUDGET` | 0.5 s, 2 s |

Not shortened, because a test observes their length: `PARAM_SETTLE` (sub-device blocks
following a dump), `MEDIA_IDLE_TIMEOUT`, `MEDIA_DOWNLOAD_IDLE_TIMEOUT`, `MEDIA_LIVE_WAIT`,
`MEDIA_LIVE_IDLE_TIMEOUT`, `MEDIA_DRAIN_MAX` (a stopped stream's leftover
frames), `SETTLE_STATION` and `SETTLE_STANDALONE` (how long a picture size must hold;
a full-resolution image is bounded by `FULL_RESOLUTION_TIMEOUT`), the probe schedule,
and the reprobe and idle-close delays. Set them per test. So is
`p2p.transport.ON_LINK_PUNCH_GRACE` (2.5 s): a test of a station whose LAN replies are
dropped (`FakeStation(ignore_searches=…, answers_punch=True)` behind a routed punch)
links only after it, so set it below the short `DISCOVERY_TIMEOUT` (also 2.5 s) or the
attempt ends first.
