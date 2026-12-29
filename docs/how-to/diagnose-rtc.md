# Help test WebRTC stations: `eufy-security diagnose`

The eufy app reaches some stations only over WebRTC: by its routing data the T8N00,
T9000, T7000 and T8040 stations and some cameras and doorbells on their own (the eufyCam
S4 T8172 or the Video Doorbell S4 T8215, for example), and on some firmware it streams
cameras behind other stations the same way (a T8215, T8223 or T8224 behind a HomeBase 3,
for example). The library serves a station reached only over WebRTC on
request (`--rtc`, the `rtc` extra; verified on a HomeBase 3 for reading
parameters and storage only), and opens the live view of its cameras
or of the device itself, and of a camera streamed over WebRTC behind a
HomeBase 3 or T8025, on the same opt-in (declared; users report a picture from a T8215
and a T8223 behind a HomeBase 3 and from cameras behind a T9000 and a T8N00).
`eufy-security diagnose rtc` checks, on your own station, how far the library's WebRTC
client gets and what the station answers, so that support can be built on facts rather
than guesses. It changes nothing.

A second test, `eufy-security diagnose live-views`, finds out how many live views of different
cameras such a station carries at the same time. It does open live views and wakes cameras: see
[Several live views at once](#several-live-views-at-once-diagnose-live-views). The sections up
to there are about `diagnose rtc`.

## Run it

You need Python 3.13 or newer and [uv](https://docs.astral.sh/uv/). The WebRTC code
comes with the `rtc` extra, in the release named where you were asked to run it (in
place of `<version>`):

```
uvx --from "eufy-home-security[rtc]>=<version>" eufy-security login --email you@example.com --redact-serials
uvx --from "eufy-home-security[rtc]>=<version>" eufy-security diagnose rtc
```

`login` asks for your eufy account's password (and a code eufy e-mails you) and keeps
the session in `~/.config/eufy-security/cache.json` on your machine. It then lists your
stations' local network paths; `--redact-serials` masks their serials there. Share the
`diagnose rtc` summary or file, not the login output. Logging
in with an account that another client of this library (a Home Assistant integration, a
script) already uses ends that client's cloud session; an account the owner shared the
station with avoids that.

`diagnose rtc` takes about a minute per station: it picks every station on the account
the eufy app reaches over WebRTC, prints a summary, and writes
`eufy-rtc-diagnose-<number>.json` in the current directory. Options:

| option | |
|---|---|
| `SERIAL` | only this station, whatever its route (for example a HomeBase 3 whose camera the app streams over WebRTC) |
| `--seconds N` | how long to record what the station sends on its own (default 60, at most 600) |
| `--probe-kinds` | also ask once for each of three older channel kinds and hang each up at once; only the answer codes are kept. Kind 3 asks for a camera's media channel (channel 0), so a camera may wake for a moment |
| `--out FILE` | where to write the report |
| `--secrets` (before `diagnose`) | a maintainer may ask for it privately: writes the raw values to a second file, and with `-vv` also logs secrets in clear; see below |

Without the extra it stops before logging in and prints the install command.

## What `diagnose rtc` does and does not send

It talks to eufy's cloud (log in, read the device list) and to eufy's WebRTC signaling
servers, through which it reaches the station:

1. reads the station's WebRTC settings from the device list and how the app routes each
   device paired to it (nothing is sent);
2. logs in to the signaling server, as the eufy app does;
3. asks the station for its command channel (one call), as the app does when it opens;
4. connects that channel (ICE), directly or over eufy's relay, which it offers only when
   no direct path answers; the station picks;
5. listens on it for `--seconds`, recording what the station sends unasked, then closes
   it; meanwhile it sends the app's empty heartbeat twice a second, without which a station
   may end the channel;
6. with `--probe-kinds`, after closing that channel, logs in again and places one call
   of each older kind, hanging each up as soon as it is answered (or after a few
   seconds). The media-channel kind may briefly wake a camera.

It sends **no command** to the station: no setting, no guard mode, no live view, no
download, nothing but the heartbeat on the command channel. It registers no push notifications,
opens no local (P2P) session and writes nothing to your account. The station sees what it sees
when the eufy app connects and stays idle.

## What its file contains

For each station, per step: whether it worked, how long it took, and the error's type
and code when it did not (never its message). An error in one step or one station does
not stop the others. Then the facts the support needs:

- which WebRTC settings the station's record has, its firmware and WebRTC SDK version,
  its devices' models and channels;
- the station's answer to the call: the names of its fields (a name that is not a plain
  lower-case word shows only as its length), the call type names it echoes when they are
  ones a call carries, its `transport_caps` (the data-channel
  transports it offers) and where it came from, the field numbers of its binary session
  description, the shape of its session description (lengths and flag bytes, not the
  values), and whether the key and IV in it repeat the ones the call sent (`answer_sdp_key`,
  `answer_sdp_iv`: `repeated` or `differs`, never the values);
- the kinds of ICE candidates on each side (host, server-reflexive, relay; the client's
  relay only when it was offered) and the pair that connected;
- for every message the station sent unasked: its type, length, header bytes and
  channel (a message that goes on with an earlier one's frame has a length only); never its
  content. How many encrypted ones the run could open (with the key
  of this connection), and after how many seconds the first one naming the guard mode
  came (the mode itself is not kept; with encrypted messages it could not open, a missing
  time means unknown, not absent). The station's own heartbeats and answers to the client's
  are only counted (`heartbeats`, `heartbeat_answers`), and so are datagrams the run could not
  read (`refused`; 0 on a channel that works). A station that connects but sends no message
  within 8 s fails this step: `ended` is then `silent`, `watched` the seconds it was
  connected and `packets` the datagrams that came from it;
- how long closing the connection took (the run's time limit can end it there);
- with `--probe-kinds`, the answer codes of the older channel kinds.

It does **not** contain your e-mail, password, account or user id, serial numbers (only
the model and the last four characters, as `T8N00***1234`), the station's P2P id or
license, keys, IP addresses (only their kind: private, public, loopback), candidates or
any message content. Read it before you share it: it is plain JSON.

`--secrets` (a maintainer may ask for it privately, never in public) does two things.
It writes the raw values (serial, P2P id and license, contact id, addresses, the
station's full answer, the first bytes of each message) to a second file,
`<name>.secrets.json`, readable by you only, and prints a warning; the report itself stays
the same. It never writes that file through a symbolic link: when the path is a link, or
the file cannot be written, it names the file after the report and the summary and exits
with an error. And, as for every command, with `-vv` it logs passwords, tokens and keys in
clear: never share such a log.

## Several live views at once: `diagnose live-views`

This test opens a live view of one camera after the other on the same station, keeps them open
together and counts what arrives, until the station refuses one, a view ends, no camera is left
or the maximum is reached. Log in first as above, with the same install, then:

```
uvx --from "eufy-home-security[rtc]>=<version>" eufy-security diagnose live-views
```

It checks that it can write the report, says what it will do and how long that takes, and starts
only when you answer `y`; before that nothing is sent. Close every other live view of the
station first (Home Assistant, the eufy app on every phone): each may count towards what the
station carries. Say in your answer whether Home Assistant was running with this station: its
connection to the station can take one of the places too, and the report cannot show that.

1. It logs in with the session `login` keeps and reads the device list. When that session ran
   out, it signs in again, which ends the session of another client on the same account, as
   above; when another client ended it, the command stops and tells you to run `login`. A view
   costs no further request to eufy's cloud: each has a login of its own at the signaling
   server only.
2. It takes each station the eufy app reaches only over WebRTC with cameras it streams that way,
   and opens those cameras in turn, one with a battery last, each once, with its fixed lens in
   the quality the library opens by default.
3. After each new view it counts, for 30 seconds and for every open view, the pictures a second,
   the lost packets and the longest time without a picture.
4. When a camera does not open, it notes the answer, goes on watching the open views, and asks
   once more: for the same camera, at least 20 seconds later, when the station said it is busy
   (code 486), else for the next camera. A second failure ends the opening.
5. With the views still open it asks you to open a camera in the eufy app, for 60 seconds, and
   notes what happens to its own views meanwhile. Whether the app showed a picture only you can
   tell.
6. It closes every view and login, also after an error or Ctrl+C. Ctrl+C during the test writes
   no report; while the file is being written, it may leave it.

It wakes the cameras, and a battery camera loses a little charge. It changes no setting, records
nothing and stores no picture or sound.

| option | |
|---|---|
| `SERIAL` | only this station |
| `--max-views N` | open at most N views together (default 5, at most 6) |
| `--camera SN` | open this camera; repeat it for more, they are opened in that order |
| `--seconds N` | how long to count after each new view (default 30, at most 120) |
| `--app-seconds N` | the time for the eufy app (default 60, at most 300; 0 leaves it out) |
| `--yes` | start without the question |
| `--out FILE` | where to write the report (default `eufy-live-views-<number>.json`) |

It prints a table after each step and one `Result for …` line at the end, and writes the same
facts to the report: the station's and cameras' models, firmware versions and redacted serials
(`T9000***1234`), and per step the answer, the counts of each view and what a view ended with
(the station hung up, it answered 480, no more pictures came, the connection broke off). For each
camera asked, the report also has the answer codes with their time (`answers`; 100 comes from the
signaling server, 200 from the station; a refusal without a 100 before it probably comes from the
server too) and whether the view ran over eufy's relay (`relayed`), where lost packets can come
from the internet connection. It holds no device name, address, account or app id.

The numbers in brackets in the result are the pictures a second of each open view, in the order
they were opened, in the last step with the most views. `got slower` means less than 70 % of
the pictures a second the view had when it opened, `stood still` that no picture came for 5
seconds or longer. `did not connect in time` means that no connection to the camera came up,
whether the station answered or not.

The test does not show what a station does with a live view beside the library's own station
connection, which it does not open, nor how many views run at a higher quality.

## Send it

Attach the `.json` report (not a `.secrets.json`) to the GitHub issue that asked for
it, or open one at <https://github.com/alaraun/python-eufy-home-security/issues> with
your station's model and what the `diagnose rtc` summary or the `diagnose live-views`
result printed (not the `login` output). The command reference is in
[cli.md](../reference/cli.md#commands); the protocol is described in
[rtc-signaling.md](../protocol/rtc-signaling.md).
