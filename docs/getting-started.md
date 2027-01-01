# Getting started

## Requirements

- Python 3.13+
- A eufy Security account that can see the station (the owner's, or a shared
  member's — commands are sent on the owner's behalf automatically).
- For local P2P: a host on the **same L2 network** as the station is the fastest
  path (LAN discovery is a broadcast). A station the broadcast does not reach (another
  subnet, another site) connects through eufy's rendezvous servers: outbound UDP 32100
  and a cloud session for its key ([p2p-transport.md](protocol/p2p-transport.md)).
  Cloud login and push work from anywhere.
- If the host or the network filters inbound UDP: a fixed IP for each station (a DHCP
  reservation), and either all UDP from the station allowed, or one pinned local port
  per station (`local_ports=`) allowed. `eufy-security network` prints what each of
  your stations needs. A station on the host's own network whose replies a host
  firewall drops still connects: its rendezvous servers name its LAN address, the
  client punches it, and the link runs over the LAN (`"lan"`) while its
  `Station.lan_path` warns `lan_reply_blocked` until the rule is in place (not verified
  on hardware).
- **Current station/camera firmware.** Current firmware uses the ECIES session
  handshake (CONN_INIT version 8). A device on older firmware that negotiates the legacy
  RSA handshake (CONN_INIT version 1) is supported as *declared*, not verified on
  hardware. When eufy serves no usable RSA key for the cipher (none at all, or one
  lowercased on some accounts), the library runs the session under the static key, as
  the eufy app does. Updating the device's firmware in the eufy app moves it to the
  ECIES handshake. See [protocol/session-crypto.md](protocol/session-crypto.md#rsa-conn_init-declared-app-legacy).

## Install

```
uv add eufy-home-security                            # or: pip install eufy-home-security
uv add "eufy-home-security[mqtt]"                    # with the MQTT transport (Wi-Fi locks)
```

A station the eufy app reaches only over WebRTC (T8N00, T9000, T7000, T8040, or a camera
or doorbell on its own such as the eufyCam S4 T8172 or the Video Doorbell S4 T8215) is
served only on request: install the `rtc` extra (`uv add "eufy-home-security[rtc]"`) and
pass `EufySecurity(..., rtc=True)` (CLI `--rtc`). Its commands, settings, guard mode,
parameters, history and events then run over the library's WebRTC link, and the live view
and live image of its cameras, or of the device itself, over a live call beside it (one at a
time; no recordings); that link is declared from the eufy app; reading parameters and storage
over it is verified on a HomeBase 3, and users report live view behind a T9000 and a T8N00,
not yet of a device on its own. eufy's signaling
server sets it up, and it [may run over eufy's
relay](protocol/rtc-signaling.md#direct-or-relayed). Without the extra
and the opt-in the station is skipped (`eufy.skipped_devices`, reason `rtc_unavailable`);
[how-to/diagnose-rtc.md](how-to/diagnose-rtc.md) shows how to help test it.

## Log in and read a station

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
        for device in state.devices.values():
            print(" ", device.name, device.battery, device.rssi)
        await eufy.async_close()


asyncio.run(main())
```

The store caches the cloud session, the station owner's id, the station's cipher key
**and the device list**, so a warm start needs no cloud call at all — it reads the
cached list and talks to the station over the LAN (a station reached on demand, such
as a battery camera, doorbell or lock on its own, and a lock no station serves take
their state from the device list, so `async_start()` starts one fetch of the list for them).
Force a fresh device list
with `await eufy.async_discover(refresh=True)`. Keep the file private: after a
successful login it also holds the account password, so later runs may pass `None`
and still log in again by themselves when the session expires. `password` may also
be an async callable: it is awaited only when a login really happens and no password
is cached, so an interactive program can prompt just in time. A password eufy refused is
not sent again by itself for the same login countries, also not by the next run:
`AuthenticationError` says so. `async_login(force=True)` sends it once more,
`async_reauthenticate(password)` another one. A damaged cache file is moved aside to
`<name>.corrupt` and the cache starts empty; one that cannot be read, moved aside or
written (its permissions, a read-only or full disk) raises `StorageError`.

## Arm, change a setting

```python
await station.async_set_guard_mode("away")  # returns the mode the station applied
await station.async_set_setting("detection_sensitivity", 4, device_sn=camera_sn)
```

Setting keys are eufy's own identifiers for the model (`station.settings_for(camera_sn)`
lists them, `eufy-security settings --model T8160` prints them). Arming returns once
the station has confirmed the mode. A setting write returns a `CommandOutcome`:
`APPLIED` when the station answered, `DELIVERED` when it only acknowledged the
datagram; the next parameter dump shows the value. Otherwise it raises:

| Exception | Meaning |
|---|---|
| `CommandNotAppliedError` | The station received it and did nothing — usually not the owner's account id |
| `CurrentValueUnknownError` | A `CommandNotAppliedError`: nothing was sent, because the write keeps part of the current value and the device did not report it. Try again later |
| `CommandRejectedError` | The station answered with an error code (`.code`) |
| `AccountRejectedError` | A `CommandRejectedError` with code −104. The station does not accept this account: check in the eufy app that it is shared with this account, or remove and add it again |
| `DeviceTimeoutError` | No answer at all |
| `UnsupportedError` | Unknown setting, not writable (its `note` says why), or the device is not paired to this station |

What each model supports, how well it is proven, and every model's settings are in
[reference/devices.md](reference/devices.md).

## Events

```python
from eufy_home_security import GuardModeChanged, SecurityEvent


def on_event(event) -> None:
    if isinstance(event, SecurityEvent):
        print(event.source, event.device_name, event.detection)
    elif isinstance(event, GuardModeChanged):
        print("guard mode", event.mode, "via", event.source)


eufy.subscribe(on_event)
await eufy.async_start()  # local sessions + cloud push; runs until async_close()
```

Two channels feed the same stream, tagged by `event.source`:

- **P2P** (`EventSource.P2P`) — camera detections straight from the station, about
  a second before the cloud, without internet. Guard-mode reports arrive as
  `GuardModeChanged`, parameter changes as `ParamChanged`.
- **Cloud** (`EventSource.CLOUD`) — FCM push. It carries guard-mode changes made
  elsewhere (app, keypad, schedule) also while no local session is up, and it needs no
  local session at all. A P2P session through the rendezvous servers (a station off the
  LAN) delivers the P2P events as on the LAN.

Run both. Sessions reconnect on their own; `ConnectionChanged` reports it.

## In Home Assistant

- Pass HA's shared session (`async_get_clientsession(hass)`) and a
  `homeassistant.helpers.storage.Store` — it already has the `async_load` /
  `async_save` shape the library expects. Create it with `private=True`, as it holds the
  account password, tokens and station keys: HA's default file is readable by every user
  of the host.
- List `"loggers": ["eufy_home_security"]` in `manifest.json`.
- Map `AuthenticationError` → reauth (but `SessionRejectedError` itself → retry: the login
  passed and its session is kept; with `next_login_in` None offer a new sign-in to its
  `scope`), `CommunicationError` → retry/unavailable,
  `LoginChallengeError` → a config-flow step asking for the e-mailed code (`kind`
  `verify_code`) or for the characters of a captcha picture (`kind` `captcha`: show
  `captcha_image`, answer with `captcha_id` and `captcha_answer`;
  `async_new_captcha()` fetches another picture without a login).

## Command line

The same API as a tool, for trying things out and verifying devices:

```
eufy-security login
eufy-security status
eufy-security guard set home
eufy-security settings
eufy-security monitor
```

`eufy-security --help` lists everything.
