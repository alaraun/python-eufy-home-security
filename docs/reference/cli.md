# `eufy-security` command line

The CLI is a thin wrapper over the library — every command maps onto one or two
public calls — and doubles as the tool for verifying devices.

## Credentials and state

| | |
|---|---|
| account | `--email`, else `$EUFY_EMAIL`, else the account the session cache belongs to — so after one login neither is needed. |
| password | `$EUFY_PASSWORD`, else the password cached by the last successful login, else a prompt — shown only if a login actually happens. A cached password the cloud rejects is forgotten, so the next run asks. **Never a flag** (it would land in shell history and process lists). |
| session cache | `--store PATH`, default `$XDG_CONFIG_HOME/eufy-security/cache.json` (`~/.config/…`), mode 0600. Holds the cloud session, the account password, the install's `openudid`, the device list, and per station the owner's account id, cipher key and the path its last link took — so only the first run logs in, and a station last reached through its rendezvous servers is connected through them from the first attempt. |

Do not pass the password through `export $(...)` word-splitting: quotes added by
`shlex.quote` are kept literally, and every failed login counts toward the cloud's
lock-out. A tiny wrapper that sets `os.environ` and `execv`s the CLI is safer.

## Global options

| option | |
|---|---|
| `--station SN\|NAME` | which station; required when the account has several |
| `--host IP` | the station's LAN address, skipping the broadcast |
| `--local-port N` | pin the selected station's local UDP port so a firewall can admit its replies by destination port (the station's source port changes every session). One port per station: use a different one for each |
| `--country CC[,CC…]` | login country, ISO 3166 code; further comma-separated codes add extra countries (default: the host's IP country; see [cloud.md](../protocol/cloud.md#login-country)); anything but two-letter codes is a usage error |
| `--region eu\|us` | log the login country in on this cloud region (default: its home region; every region while no country is known; see [the guide](../how-to/home-assistant.md#cloud-regions)) |
| `--rtc` | serve a station the eufy app reaches only over WebRTC over the library's WebRTC link: commands, settings, parameters, history and events, no media (needs the `rtc` extra; declared, not verified on hardware). Without it such a station is skipped |
| `--redact-serials` | mask serials in human output, e.g. before sharing it (full by default; log lines are always redacted) |
| `-v` / `-vv` | INFO / DEBUG on stderr |
| `--wire` | hexdumps of every datagram and cloud request (noisy; contains encrypted traffic) |
| `--secrets` | with `-vv`: passwords, tokens, cipher and session keys in clear — the full auth flow. Never share such a log |

## Commands

| command | does | needs |
|---|---|---|
| `discover [--broadcast IP] [--port N] [--timeout S]` | list stations answering a LAN search: `--broadcast` the address searched (default 255.255.255.255), `--port` the UDP port (default 32108), `--timeout` seconds to listen (default 5) | LAN only |
| `login` | log in, answering an e-mailed code or a captcha, cache the session, and print what the network must allow (as `network`) | cloud |
| `network` | probes LAN discovery (no session), then lists each station's address (where it answered, or where the address came from), its local port, whether it answered, and the firewall and fixed-IP advice for it; for a station that did not answer, that it may still connect through its rendezvous servers; for a station whose last link (kept in the session cache) needed a punch because its LAN reply was blocked and that did not answer the probe, the firewall rule that admits the reply, stated once | cloud (cached) + LAN |
| `devices [--rescan-regions]` | the account's devices with their model's support grade and the cloud region that lists each; `--rescan-regions` also asks the regions that listed no devices last time | cloud |
| `invites [list \| accept ID [--code CODE]]` | without arguments (or `list`): the invitations sent to the account that it has not accepted, one row each: `ID` (`H` a home, `D` a device, then the invitation's id; `@REGION` added when the same id is listed more than once; `accept` also takes `ID@REGION` for any row), what it shares, who sent it (an e-mail address masked with `--redact-serials`), whether accepting needs the inviter's code, region. `accept ID` accepts that invitation, as the eufy app does; one that needs a code takes `--code` or prompts for it (surrounding spaces ignored), and a wrong code sends nothing; `--code` for one that needs none is ignored with a note. The shared devices show in the next `devices` | cloud (cached) |
| `mqtt [check] [--device SN]… [--connect [--connect-empty] [--seconds S]]` | the account's MQTT devices (the Wi-Fi locks the eufy app reaches through its MQTT broker; [mqtt.md](../protocol/mqtt.md)) with the answer topic of each; `--device` (repeatable, any case) keeps those in the listing and the subscriptions (the certificate still covers every MQTT device, so the cached one is reused), and a serial that is no MQTT device of the account is a usage error. Without `--connect` nothing is requested beyond the device list. `--connect` fetches the account's MQTT certificate, connects to the broker with it, subscribes the listed devices' answer topics, counts the messages that arrive for `--seconds` (default 10) and disconnects; it **never publishes**. Exit 1 when the broker refused a topic. On an account without MQTT devices `--connect` needs `--connect-empty`, which connects subscribing nothing. Needs the `mqtt` extra | cloud (+ broker with `--connect`) |
| `status [--json \| --raw \| --received]` | one snapshot: guard mode (and the mode in force when it differs), firmware, address, the station's profile parameters (LAN IP, storage use, …), and every paired device with its battery (only for a model whose thing description declares a level, as the eufy app shows one), signal, firmware, charging state (`charging (solar) (CODE)`, `charging (CODE)` or `not charging (CODE)`, CODE the raw param 2111) and `LOW BATTERY` for a device that flags it (param 1601: a sensor, a siren); a device the station reports offline (param 1131) is marked `OFFLINE` and its battery and signal shown as `last` values, since the station keeps serving them. A model not in the bundled data, or with newer vendor data than bundled, gets a line of its own. `--json`: the station's `guard_mode`, `active_mode`, `storage_status`, `subsystem_firmware` and raw `params`, and per device `online`, `offline_code`, `battery`, `battery_temperature`, `low_battery`, `rssi`, `firmware`, `power_source`, `charging`, `solar_charging`, `solar_intensity`, `working_days`, `detected_events`, `recorded_events`, `siren_actions` (by mode) and the raw `params`; `--raw` = every parameter with its name; `--received` = the parameter dump's JSON objects as decrypted, every top-level key included (carries serials and the account id) | cloud + LAN |
| `coverage` | where the model settings and the station's dump disagree, per block: readable settings of the device's model that the device did not report, and parameters the library reads nowhere; also each sub-device's `online` flag. A maintenance lead, not a capability list — see [source-of-truth.md](source-of-truth.md) | cloud + LAN |
| `storage [--json]` | the storage record, read-only, in the eufy app's figures: disk used / total GB (GiB, as the app labels them), free, used %, temperature, health, formatting; eMMC used % and wear; the SD card or eMMC of a device asked `1144` (a standalone camera, the smaller HomeBases) with its state when not usable (`not usable: no_card (status 4, group 2)`); events and days kept. `--json` adds every field in MiB (disk serial and label masked with `--redact-serials`) | cloud + LAN |
| `guard get` / `guard set MODE` | MODE: `away`, `home`, `disarmed`, `schedule`, `geofence`, `custom_1..3` or a code | cloud + LAN |
| `settings [--model PN]` | `--model PN`: the settings of product code PN (any case) from its bundled file, one row each: key (the vendor identifier), kind (`bool`, `enum`, `range`, `string`, `flags`, `other`), values (`value=label` for an enum, `any of member=label` for flags, `min..max step s` for a range), unit, writable (`yes`, or why the library does not write it: read-only, a cloud request, app-local, …) and the setting it applies under (`power_manager_mode = 3`); then, for a camera, doorbell or sensor model, the per-mode delays and actions it carries when paired. A code with no bundled file prints `no bundled settings for PN`. Without `--model`: the per-mode settings (`alarm_delay_<mode>`, `leaving_delay_<mode>`, `camera_action_<mode>`, `doorbell_action_<mode>`, `sensor_action_<mode>`) and which paired devices carry them | nothing |
| `get KEY [--device SN \| --channel N]` | read one setting from a fresh parameter dump: `KEY = VALUE (LABEL) UNIT`, or `unknown` when the dump does not report it; an object setting's VALUE is its JSON text. No target (or `--channel 255`) reads the station's own setting; `--device` or `--channel` (0–50) a paired device's, and a standalone camera's own serial its own. A `--channel` outside 0–50 and 255 is refused before any login; a key the addressed device's model does not have is a usage error | cloud + LAN |
| `set KEY VALUE [--device SN \| --channel N]` | write one setting (the keys `settings --model` lists), addressed as for `get`. The key is resolved on the addressed device's model after discovery and the value validated before anything is sent: an enum takes its value or its label, a bool `true`/`false`/`on`/`off`/`1`/`0`, an object setting the whole object's JSON text as one argument (`'{"enable":1,"time":60}'`; an empty object is refused). An unknown key, a setting the library does not write, a value outside the domain or a wrong target is a usage error. Prints `KEY = VALUE on TARGET: applied` (VALUE as its label when it has one, a bool as `true`/`false`, an object as its JSON text) (the station answered it) or `delivered` (the datagram was acknowledged; the station sends no result for it). Nothing is read back: `get` or `status --raw` shows what the device reports | cloud + LAN |
| `events [--days N] [--table T] [--count N] [--device SN]… [--media-only] [--json]` | the station's own event records (DB verb 10000) from the last `--days` (default 7), at most `--count` (default 100), from table `--table` (default `history_record_info`); `--device` (repeatable) limits them to those devices, `--media-only` keeps records with a file to fetch, `--json` prints the raw records | cloud + LAN |
| `history [--days N] [--count N] [--media-only] [--json]` | the fuller history list across all devices (DB verb 10011: far more rows than `events` — arming audit plus camera detections with their recording/thumbnail paths), newest first: every day from `--days` ago up to and including today, paged like the app; `--days` defaults to 7, `--count` (default 100) caps the records shown | cloud + LAN |
| `persons [--kind people\|faces\|bodies] [--count N] [--json]` | the AI face/person library: recognised people, or their face / body-reID pictures with fetchable paths; `--count` defaults to 200; `--json` prints the raw rows | cloud + LAN |
| `image PATH --out FILE` | a still from the station's disk by its path (from an event or a person picture) | cloud + LAN |
| `live --device SN\|--channel N [--seconds S] [--preset N] --out PREFIX` | record a camera's live video and audio to `PREFIX.hevc` + `PREFIX.aac` for `--seconds` (default 10) from the first frame (wakes a battery camera); `--preset` first turns a pan/tilt camera to that stored slot (with `--device`) | cloud + LAN |
| `recording PATH --device SN\|--channel N [--download] --out PREFIX` | save a stored recording (a history row's `storage_path`) to `PREFIX.hevc` + `PREFIX.aac`, by playback (1025) or with `--download` the download command (1024), which ends on the station's end-of-download frame or 15 s after the last frame | cloud + LAN |
| `snapshot --device SN\|--channel N [--recording PATH] --out FILE` | one full-resolution HEVC keyframe: the camera's next one, or the recording's first (its trigger moment) | cloud + LAN |
| `quick-response [list] --device SN [--json]` / `quick-response play --device SN --voice ID` | a doorbell's quick responses ([commands.md § Quick responses](../protocol/commands.md#quick-responses-1350--6237-ecb-1706-declared-app)): `list` (the default) reads the list the doorbell holds, one row each, id and name (`--json`: `voice_id`, `name`, `path` per response); `play` plays response `ID` (a 32-bit integer, else a usage error) on the doorbell and prints when the station took it (nothing reports the playback). The station serving the device is found from the device list (refetched once when the device is not in it). A device the library sends no quick responses to is refused with the reason before anything is sent | cloud + LAN |
| `monitor [--no-push] [--no-p2p] [--json]` | print events as they arrive until Ctrl+C: `--no-push` skips cloud push, `--no-p2p` the local sessions (not both), `--json` prints one object per line | cloud + LAN |
| `diagnose rtc [SERIAL] [--seconds N] [--probe-kinds] [--out FILE]` | a read-only report of each station the eufy app reaches over WebRTC (or only `SERIAL`, whatever its route): its signaling inputs and routing, DISCOVER and LOGIN, the data-channel CALL's answer (key names, `transport_caps` and its source, `pbsdp`'s field numbers), ICE candidate types, and for `--seconds` (default 60, at most 600) what the station sends unasked on the data channel (type, length and header only; the time to the first guard-mode frame); `--probe-kinds` closes that session, then places one CALL of kinds 1, 3 and 4, hanging each up at once (answer codes only; kind 3 may briefly wake a camera). Sends no command and nothing on the data channel, registers no push token, writes nothing to the account. Writes the redacted JSON to `--out` (default `eufy-rtc-diagnose-<unix time>.json`) and prints a summary; the global `--secrets` also writes the raw values to `<name>.secrets.json` (mode 0600, never through a symbolic link: a link or a file that cannot be written gives an error after the report and summary, exit 1; never to be shared publicly; with `-vv` it also logs secrets in clear, as for every command). The report records the close after the watch as its own outcome. Needs the `rtc` extra; see [diagnose-rtc.md](../how-to/diagnose-rtc.md) | cloud + internet (eufy's signaling servers) |

Numeric options are range-checked: `--days` 1–36500, `--local-port` 0–65535,
and `--count`, `--seconds` and `--timeout` must be greater than 0.

## Exit codes

| code | meaning |
|---|---|
| 0 | done |
| 1 | a library or network error, printed as one line: authentication, unreachable station, command not applied (usually the owner account id), … — or `guard set` read back a different mode than it asked for |
| 2 | usage error |
| 130 | interrupted |

## Verifying a device

`get KEY` (or `status --raw`) before, `set …`, `get KEY` after: the write holds when
the parameter moves and reads back. See
[how-to/add-a-device.md](../how-to/add-a-device.md).

`coverage` first, on a device known to be online: it shows which of its model's
settings this unit actually reports, so a write is never attempted against a parameter
the station does not serve.
