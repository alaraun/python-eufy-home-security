# eufy-home-security

[![PyPI](https://img.shields.io/pypi/v/eufy-home-security)](https://pypi.org/project/eufy-home-security/)
[![Python](https://img.shields.io/pypi/pyversions/eufy-home-security)](https://pypi.org/project/eufy-home-security/)
[![CI](https://github.com/alaraun/python-eufy-home-security/actions/workflows/ci.yml/badge.svg)](https://github.com/alaraun/python-eufy-home-security/actions/workflows/ci.yml)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-support-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/alaraun)

Asyncio Python library and command-line tool for **eufy Security** systems. It talks
to the HomeBase and its cameras directly over the local network, and uses eufy's cloud
for login, keys and push events. Devices the eufy app reaches over WebRTC (opt-in) are the
exception: eufy's servers set up each of those connections and
[may relay it](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/protocol/rtc-signaling.md#direct-or-relayed).
The library is written for a Home Assistant integration, but it has no Home Assistant
dependency and works on its own.

**Home Assistant users:** install the
[Anker eufy Home Security integration](https://github.com/alaraun/homeassistant-eufy-home-security)
through HACS, following its
[installation steps](https://github.com/alaraun/homeassistant-eufy-home-security#installation).
This package is the Python library that integration uses; Home Assistant installs it
automatically, so do not add this repository to HACS.

> **Status: beta, incomplete.** This is a 0.x release. It works day to day on the
> hardware it was developed against, but device coverage is narrow, much of the
> device support is unproven, and the API may change in any release. Do not make it
> the only thing between you and an intruder: keep the eufy app installed.
> Not affiliated with Anker or eufy.

## What it does

- **Local P2P to the station**: guard mode, status (battery, signal, storage,
  firmware), device settings, live video and audio, stored recordings and stills, the
  station's event history, pan/tilt presets, doorbell quick responses and a doorbell's
  MiniBase Chimes (ringtone, volume, switch per chime). Once connected to a station on
  your LAN, commands and state stay on it.
- **WebRTC (optional, `rtc` extra, opt-in)**: stations and cameras the eufy app reaches
  only that way. eufy's signaling server sets up each connection, which then runs directly
  or over eufy's relay, also when the station is on your LAN. Users report live view of
  doorbells behind a HomeBase 3 and of cameras behind a HomeBase Professional S1 working.
  Still experimental: arming over WebRTC, sound and talkback on these views, devices on
  their own, and other stations.
- **eufy cloud** (the `eufy_mega` backend): login with the e-mailed code or captcha,
  the device list, the per-station keys a local session needs, and firmware-update
  notices.
- **Push events over FCM**: guard-mode changes made elsewhere (app, keypad, schedule),
  and events when the host is not on the station's LAN.
- **A session cache**, so a restart needs no login and, for a HomeBase, no cloud call.
- **Per-model settings from eufy's own code**: each product's settings (values, labels,
  units, how to write and read them) are generated from the thing description and
  handler the eufy app downloads, and ship with the library for 168 products.
- **Every product the eufy app names**: the model list (223 serial prefixes, with kind
  and cloud device type) is generated from the app's own tables, so a camera is
  recognised as a camera even when nobody has tested it.
- **Support graded as data**: every model and capability carries *verified* (proven on
  hardware), *declared* (from the eufy app, not proven), *reported* (a user's result on
  their own hardware, not reproduced) or *unknown*, with its source,
  so a consumer can tell what is proven.

- **MQTT transport (optional, `mqtt` extra)**: the client certificate, device selection,
  topics, envelope and an asyncio client for the eufy broker the app uses for its Wi-Fi
  locks, which lock and unlock over it. Declared from the eufy app, not yet tested against
  the broker.

Pure `asyncio` on `aiohttp`, `cryptography`, `firebase-messaging` and `protobuf`: no
Node.js bridge, no add-on. Everything runs on the event loop but for a small thread per
P2P session that only sends keepalives, work handed to worker threads (files, model data,
name lookups), and the optional MQTT extra's broker connect step up to its TLS handshake.

## Status

| area | state |
|---|---|
| HomeBase 3 (T8030) with eufyCam 3 (T8160) | the primary target. Login, local session, status, guard mode, camera settings, live stream, recordings, stills, local and push events are verified on hardware |
| Battery SoloCam (T8170), standalone | guard mode, status, live stream, pan/tilt presets and control, zoom, and settings (write + read-back) verified on firmware 3.3.5.4. The camera sleeps, so each call first wakes it (seconds). From firmware 3.4.0.0 the eufy app streams most T8170 units over WebRTC (the exception: a serial whose 7th character is `2`): with the `rtc` extra and `rtc=True` the library then serves it over WebRTC, live view included (declared); pan/tilt is graded unknown and refused |
| Motion sensor (T8910) | signal, local motion activity, battery voltage and walk-test operations reported on HomeBase 2; of its settings, only the per-mode delays and actions were written in the maintainer's tests; sensitivity and pet setting writes also reported by a contributor |
| HomeBase 2 (T8010)  | local P2P session, recording history, pagination, native playback and download verified on HomeBase 2 (firmware 3.4.2.6h) with eufyCam 2C (T8113); its camera filter (`device_info`) is *reported*: the library sends it for a camera's history there and still checks the returned rows; other eufyCam 2-series models are *declared* |
| other HomeBases and cameras | *declared* only: known from the app, never tested. Every product the app names is in the model list; settings files for 168 products ship with the library, generated from eufy's own code; a product without one is listed read-only from the cloud |
| per-mode actions and delays | readable and writable; the Home, Away and Custom 1 delays are verified by write + read-back, the action flags' names are not checked against the app. On a camera or doorbell without a HomeBase, record and notification only, on the products the [device reference](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/devices.md#per-mode-actions-of-a-camera-that-is-its-own-station) lists as *declared*; no camera has been seen accepting the write |
| firmware updates | reported, never installed |
| smart locks, garage doors | *declared*: lock state and events for every bundled lock model, lock and unlock confirmed by the lock's state on every route the eufy app uses (*reported* working on a T8510 behind a T8021, the rest never tested; a T8500 or T8510 needs the station it is paired to), the battery level of locks without a station and whether eufy lists them as online, the settings the device list names for a lock (auto-lock, wrong-try protection, sound, ...; read-only, *reported* on a T8520), garage-door state and open/close for the garage-door cameras (T8452, T8453) |
| API | not stable: names and signatures may change in any 0.x release |
| packaging | a pure-Python wheel with typing (`py.typed`) on PyPI |

The full picture is in the generated [support matrix](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/devices.md) and
the [hardware verification page](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/hardware-verification.md). A setting comes from
eufy's code, not from a test on hardware: it may be rejected by a device, and the
page names the ones written and read back.

## Requirements

- Python 3.13 or newer.
- A eufy Security account that can see the station: the owner's, or a member it is
  shared with (commands are sent on the owner's behalf).
- For local access, the fastest path is a host on the **same L2 network** as the
  station (discovery is a broadcast). A station on another subnet or at another site
  connects through eufy's rendezvous servers instead (outbound UDP 32100 and a cloud
  session for its key). Login and push work from anywhere.
- If inbound UDP is filtered: a fixed IP and a pinned local port per station.
  `eufy-security network` prints what each station needs.

## Install

```
uv add eufy-home-security                       # the library, in a uv project (or: pip install eufy-home-security)
uv add "eufy-home-security[mqtt]"               # with the MQTT transport (aiomqtt), for Wi-Fi locks
uv tool install eufy-home-security              # the eufy-security CLI on PATH
uvx --from eufy-home-security eufy-security --help   # run once
```

The development version: `uv add "eufy-home-security @ git+https://github.com/alaraun/python-eufy-home-security"`,
or from a checkout `uv sync && uv run eufy-security --help`.

## Usage

### Command line

```
eufy-security login                 # asks for the password and the e-mailed code once
eufy-security status                # guard mode, firmware, storage, every paired device
eufy-security guard set home
eufy-security settings --model T8160 # a model's settings, keyed by eufy's identifiers
eufy-security set detection_sensitivity 4 --channel 0
eufy-security live --channel 0 --seconds 10 --out clip
eufy-security monitor               # print events as they arrive
```

The password is never a flag: it comes from `$EUFY_PASSWORD`, the session cache or a
prompt. Every command is in [the CLI reference](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/cli.md).

Own a station the eufy app reaches only over WebRTC (T8N00, T9000, T7000, T8040, or a
camera or doorbell on its own such as the eufyCam S4 T8172 or the Video Doorbell S4
T8215)? With the `rtc` extra, `--rtc` (or `EufySecurity(..., rtc=True)`) serves its
commands, settings, guard mode, parameters, history and events over the library's WebRTC
link, and the live view and live image of its cameras or of the device itself, one at a
time (no recordings): declared from the eufy app; reading parameters and storage over it is
verified on a HomeBase 3, and users report live view behind a T9000 and a T8N00, not yet of
a device on its own. A camera the eufy app streams over WebRTC behind a HomeBase 3 or T8025
(a Video Doorbell S4 T8215 on HomeBase 3 firmware 3.7.4.3 to 4.1.9.999, or a Video Doorbell
T8223/T8224 there or behind a T8025, for example) opens its live view, and takes its live
image, over a WebRTC live
call with the same opt-in, where the library builds its handler's open and stop (each on
the call the eufy app picks: the live call or the station's data call; declared, and
reported by users to show a picture from a T8215 and a T8223 behind a HomeBase 3, its sound
not yet reported; `station.live_support` says which). A live view over WebRTC, of a device
on its own too, takes talkback where the eufy app offers it (`station.talkback_support`;
declared, not verified on hardware), except while the camera sends AAC-ELD sound, which the
library cannot answer: a T8215 probably does while its microphone is on. Such a view is not
authenticated: [someone on the network path can replace the
picture](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/protocol/rtc-signaling.md#media-plane).
The read-only `eufy-security
diagnose rtc` helps build its support: see
[how-to/diagnose-rtc.md](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/diagnose-rtc.md).

### Library

```python
import asyncio

import aiohttp

from eufy_home_security import EufySecurity, JsonFileStore, LoginChallengeError


async def main() -> None:
    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(
            http, "you@example.com", "password", store=JsonFileStore("~/.eufy-cache.json")
        )
        try:
            await eufy.async_login()
        except LoginChallengeError as challenge:
            if challenge.kind != "verify_code":
                raise
            await eufy.async_login(verify_code=input("code from the e-mail: "))

        station = (await eufy.async_discover())[0]
        state = await station.async_update()
        print(station.name, state.guard_mode, state.firmware)

        await station.async_set_guard_mode("home")  # returns once the station confirms
        await eufy.async_close()


asyncio.run(main())
```

Events from the local session and from push arrive on one stream:

```python
eufy.subscribe(print)
await eufy.async_start()  # local sessions and cloud push, until async_close()
```

Arming returns only after the station confirms it; a setting write returns how far it
got (`CommandOutcome`). A failure raises a typed error from
`eufy_home_security.exceptions`.
The cache file holds the cloud session, the station keys and the account password:
keep it private.

More in [getting started](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/getting-started.md) and, for an integration, the
[Home Assistant guide](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/home-assistant.md).

## Documentation

| | |
|---|---|
| [Getting started](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/getting-started.md) | install, login, arm, settings, events |
| [Home Assistant integration](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/home-assistant.md) | how an integration uses the library: cache, reauth, ids, network, coordinators, events, entities, stills, streaming, errors |
| [Command line](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/cli.md) | every `eufy-security` command |
| [Support matrix](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/devices.md) · [Hardware verification](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/hardware-verification.md) | what is supported, and what is proven on hardware |
| [Add or verify a device](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/add-a-device.md) | how support is declared and proven |
| [Regenerate the settings files](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/regenerate-models.md) · [Settings file schema](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/models-schema.md) | how the per-model settings are generated, and their format |
| [Debug logging](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/debug-logging.md) | loggers, wire dumps, redaction |
| [Testing](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/testing.md) | end-to-end tests with `eufy_home_security.testing` |
| [Thing models](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/reference/thing-models.md) | the app's per-model descriptions and handler recipes |
| [Protocol reference](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/protocol/README.md) | cloud, P2P transport, session crypto, commands, events, media, lock commands, MQTT |

## Contributing

Reports from other hardware help most: `eufy-security status --raw` and
`eufy-security coverage` show what a station reports, and
[add a device](https://github.com/alaraun/python-eufy-home-security/blob/main/docs/how-to/add-a-device.md) explains how an entry becomes *verified*.
Never post serials, credentials or captures from your home; see
[CONTRIBUTING.md](https://github.com/alaraun/python-eufy-home-security/blob/main/CONTRIBUTING.md) and [SECURITY.md](https://github.com/alaraun/python-eufy-home-security/blob/main/SECURITY.md).

```
uv sync
uv run pytest -n auto
uv run ruff check && uv run ruff format --check
uv run mypy
```

## Support

This project is built in spare time and is free to use. If it is useful to you,
donations are welcome. They are voluntary, buy no support or priority, and are not
tax-deductible.

- [Ko-fi](https://ko-fi.com/alaraun)

Donated eufy hardware helps develop future features; please get in touch first.

## License

MIT. eufy and Anker are trademarks of Anker Innovations; this project is not
affiliated with or endorsed by them.
