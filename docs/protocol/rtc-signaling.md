# RTC signaling and the WebRTC protocol layers

The eufy app reaches some devices over its WebRTC path instead of PPPP: every device
behind a T9000, T8N00, T7000 or T8040 station, and some cameras on their own or behind a
HomeBase 3 or T8025 in a firmware window (`station.app_uses_webrtc(device_sn)` evaluates
the app's rule). `eufy_home_security.rtc` holds that path up to a running data channel:
the signaling wire format and its cryptography, the messages the client sends, the
private call's `sdp_info`, command encryption, the RTCP APP command channel, the data
channel's framing over KCP, RTP depacketizing and the in-frame decryption of a live
call's video ([Media plane](#media-plane)), the asyncio signaling client and session
that bring a station's data channel up ([Client](#client), [Session](#session)), and the
station link that runs a station session's commands over that data channel ([Station
link](#station-link)). These modules carry no public API of their own. A station the
eufy app reaches only over WebRTC is served over the station link only when the consumer
opts in (`EufySecurity(..., rtc=True)`, CLI `--rtc`) and the optional `rtc` extra
(`aioice` 0.15) is installed; otherwise it stays skipped (`rtc_unavailable`, or
`webrtc_only` when its device-list entry lacks the signaling inputs). ICE needs the
extra; everything else runs without it.

Tags as in [README.md](README.md#verification-markers): **[verified]** for what ran
against eufy's signaling server and a HomeBase 3 (T8030, fw 3.8.7.4), **[app]** for what
follows the eufy app without a hardware run.

## Inputs

From the station's device-list entry **[app]**: `signaling_servers` (the first bare
IPv4 entry is the host; a domain entry is never resolved), `p2p_did`, `p2p_license`,
`main_sw_version` (dots removed, as an integer) and `webrtc_sdk_version`. From the
account: the user id and an install-wide app id. `rtc/config.py` `RtcConfig.from_device`
builds the config; an entry without a serial, DID, license or IPv4 host has none, and
`missing_inputs` names what is missing.

Per station prefix the app also decides **[app]**:

| decision | rule (`rtc/config.py`) |
|---|---|
| data-channel KCP framing | `data_channel_kcp_type`: kcp_type 2 (32-byte datagram prefix, 24-byte link header; type 1: neither prefix nor second stream, the older 20-byte link header) unless the prefix is T8223, T8224, T8030 or T8025 below `webrtc_sdk_version` x.1.3, or T8N00 or T9000 below x.1.2 (the first component is not compared); an unreadable version means 1 for T8030 and T8025, else 2 |
| sealed commands | `commands_encrypted`: AES-GCM from firmware 4.1.0.0 on a T9000, 1.0.8.9-1.1.9.9 and from 1.2.0.9 on a T8N00, 3.7.4.3 on a T8030, 3.3.7.6 on a T8223, 3.4.7.6 on a T8224, 1.0.2.2 on a T8172; never on a T8025; always on any other prefix. An unreadable version reads as 0 |

## Transport

UDP to port 5062 on the signaling host **[verified]**. Every datagram is
obfuscated: `u16 8 | u16 len+pad | key[16] | u8 pad | u8 random | packet XOR key |
pad random bytes`, the key fresh per datagram, `pad` random below `0x3d3 - len` (none
for a packet of 978 bytes or more). A receiver also takes a plain packet.

TCP to 5061 or 15061 carries plain packets back to back, transport flag 0x3b = 0; a
receiver reads 0x29 bytes, then the rest of the header (extension length at 0x28) and
the body **[app]**. The client does not use it: the
eufy app repeats a CALL over UDP only.

## Packet

A 60-byte little-endian header, then the body (`rtc/codec.py`):

| offset | size | field |
|---|---|---|
| 0x00 | u16 | tag, 3 |
| 0x02 | u16 | CRC-16/XMODEM over 0x04..0x3c and the body |
| 0x04 | u16 | message type: 1 LOGIN, 2 CALL, 3 ACK, 4 INFO, 5 HANGUP, 6 UPDATE, 7 WAKEUP, 8 REPORT, 9 DISCOVER, 10 PING, 11 MESSAGE, 12 LOGOUT, 13 CONTROL |
| 0x06 | u16 | body length, at most 0x1000 |
| 0x08 | u32 | packet id: the sender's time in seconds |
| 0x0c | u8 | protocol version, 7 |
| 0x0d | u8 | sender kind, 6 (Android) |
| 0x0e | u8 | 1 for a response |
| 0x0f | u8 | mode: 2 on a LOGIN request, 2 on a private CALL, else 0 |
| 0x10 | u16 | response code: 100, 200, 401, 480, 486 |
| 0x12 | u8 | 1 when the attachment is encrypted |
| 0x13 | u8 | flags; bit 0 asks for a new DISCOVER |
| 0x14 | 16 | station serial |
| 0x28 | u8 | extension length, 0x14 |
| 0x29 | u8 | body type: 2 JSON, 3 challenge blob, 4 key exchange, 6 contact, 7 call, 8 message |
| 0x2a | u8 | packet counter, 1..255 per client |
| 0x2b | u8 | route id, one random byte per client |
| 0x2c | u8 | sub-id: the login's (echoed from the last LOGIN 200), the call counter, 1 on INFO |
| 0x39 | 2 | `00 03` |
| 0x3b | u8 | 2 on an obfuscated packet |

A response repeats the request's counter and route, which with the message type pair it
with its request. The 200 to a DISCOVER and to the key exchange also repeat its packet id; a
LOGIN's 401 carries the server's own time there **[verified]**, which differs from the
client's whenever the clocks differ or the second turns in between. The eufy app compares no
packet id of an answer **[app]**. Bodies:

| type | layout |
|---|---|
| 4 key exchange | `blob[0x80] \| u16 len \| blob` |
| 6 contact | `contact_id[32] \| u16 len \| data` |
| 7 call | `u32 channel \| u16 attach_len \| uuid[36] \| contact_id[32] \| u8 no_attach \| u8 0 \| attach` |
| 8 message | `u32 channel \| u16 data_len \| u16 cmd_type \| u16 sub_type \| contact_id[32] \| 4 zero \| data` |

A call attachment and a message's data are JSON text, sealed with the session key
when the header's encrypted flag is set.

## Cryptography

`rtc/crypto.py`. Every sealed field is AES-128-ECB with zero padding. The key for a
packet is the 16-byte secret with its tail overwritten by the decimal of the packet id
taken as a signed 32-bit integer, then cut at the first NUL and padded back to 16
bytes. The LOGIN 401 blob uses the fixed secret `&#%@!_eufy_anker`; everything after
login uses the session key. The session key is 16 characters of `[0-9A-Za-z]`, made
fresh per login and sealed for the server with RSA-1024, PKCS#1 v1.5, exponent 65537,
the modulus a 256-character hex string the 401 blob opens to. A private call's content
key (16 of `[0-9A-Za-z]`) and IV (12), and its ICE username (5 ice-chars) and password
(23), are random strings. The LOGIN key exchange is **[verified]**; the rest is **[app]**.

This protects little against someone who can record the packets. The packet id is in the
header, which is not encrypted, and overwrites the last 10 of the 16 characters, so 6
characters of the session key are all that is secret, the same 6 for every packet of a
login: few enough to try them all. Who finds them reads what the login sealed, the
station identity and the keys of its calls included. The protocol sets the key this way;
a client cannot send anything stronger.

## Sequence

What the client sends is built in `rtc/signaling.py`; `rtc/client.py` runs the
sequence ([Client](#client)).

1. **DISCOVER** to the signaling host, header only. The 200 carries JSON
   `{"server_addr": "<ip>" | "self", "saddrs": [...], "timestamp": n}`: the server to
   log in to (`DiscoverAnswer`) **[verified]** and backup servers, which the eufy app
   adds to the servers it fails over to **[app]** ([Server failover](#server-failover)).
2. **LOGIN**, mode 2, empty body: answered **401** with the server's time as its packet
   id and a body that opens, under that id, to the server's public key. The second LOGIN
   reuses the 401's packet id with a new counter and carries body type 4: the fresh
   session key sealed for the server, then the station identity
   `"<p2p_did>:<p2p_license>"` sealed with the session key. The **200** carries body
   type 6, whose `contact_id` (32 characters) names this client from then on
   **[verified]**. The server also answers 200 to a LOGIN that reuses a saved session
   key and contact id (body type 6, mode 0, one request), but refuses every kind-5 CALL
   placed after it with 480 at once, without a 100 **[verified]** (HomeBase 3). The
   client sends no such login. (The eufy app has a mode 2 form of it, for the
   re-discover flag **[app]**; a CALL after that form is not tested.) A LOGIN without an
   answer is sent again: the first wait is 10 s plus 1-10 s, in whole seconds, each
   further wait three times the previous one, at most 270 s (`login_retry_delays`)
   **[app]**.
3. **MESSAGE**: every request from the server or the device is answered 200 with its ids
   echoed **[verified]**, carrying `eufy_client_dynamic_id`, a random 30-bit id fixed for the
   client's lifetime (`message_answer`) **[app]**. The client sends no MESSAGE itself, as the
   eufy app beside a private call **[app]**. On a HomeBase 3 the data call then held for the
   3 hours measured, and a CALL after them was answered on the same login
   **[verified]**; a login that lapsed is refused with 480 and renewed (§ Session).
4. **CALL** per channel kind, body type 7 with the call's channel, encrypted JSON
   `{"account": md5(channel + user id + time), "ftv": 20, "call_type",
   "eufy_p2p_type", "to": "device", "eufy_from_contact", "eufy_video_format",
   "eufy_network_type": 1, "eufy_app_id"}` (`call_attachment`). A call is answered
   **100** with a TURN relay `{"turn_addr", "turn_port", "turn_user", "turn_password",
   "alt_turn_addr", "alt_turn_port"}` **[verified]**; the app uses only the primary
   relay (`media.TurnServer`) **[app]**. A device that serves a private call answers
   **200** with an `sdp_info`, the relay again, `srflx` and `port`, sometimes
   several times in a row **[verified]**; the client acknowledges each with **ACK** (the
   call body without attachment). 480 and 486 refuse the call (`call_event`). The 100 is
   the signaling server's own **[app]**, so a refusal without one before it comes from
   the server (inferred), and a 100 says nothing about the device. A private CALL is
   sent again until the device's 200, an error code or a hang-up, not until the 100: the
   same packet (uuid, packet id, counter, sub id) on the call's own socket, every 0.5 s
   while the CALL is younger than 2 s, then every second while younger than 15 s; for a
   T8172, T8215, T8223 or T8224 station (the app's own list), once the 100 came, not before
   4 s and then every 2 s **[app]** (`next_call_copy`). A HomeBase 3 now and then leaves a
   CALL unanswered after the server's 100 and answers an unchanged copy of it; a copy of a
   CALL it already answered draws one more 200 and leaves the session as it is
   **[verified]**. The client acknowledges every 200 and uses the first. The answer to a
   kind-5 call may carry `transport_caps` (an integer) or `pbsdp`, base64 of a
   protobuf message whose field 3, sub-field 16 (a varint) holds the same value **[app]**
   (see [Session](#session)).
5. **INFO** carries ICE candidates both ways, with `request_id` first when the device's
   200 carried one (`info_payload`). On a kind-5 call the device trickles
   `{"file_candidate": "a=candidate:…", "file_candidate_num": n}` and sends each again
   about every 200 ms until acknowledged **[verified]**; the client sends its own
   candidates the same way **[app]**. On a media call they travel as `{"candidate": …}`
   **[verified]**. A device INFO is answered 200; on a private call the 200 echoes the
   INFO's attachment, which is the app's acknowledgement of a candidate **[app]**. This
   client also sends an INFO `{"file_candidate_ack": n}` (its own addition; the app only
   reads one). A HomeBase 3 answers the client's INFOs on a kind-5 call with such an echo
   **[verified]**: a 200 with the `file_candidate_num` of an own candidate acknowledges it,
   and nothing else in a response is read **[app]**. The echoed candidate is the client's
   own: as a remote one it would let ICE connect the client to itself, since the device
   repeats the client's ICE credentials. A response on a media call is not read either
   **[app]**; a HomeBase 3's 200 there carries no candidate **[verified]**.
6. **HANGUP** ends a call of a kind that is not private. A private call (kinds 5 and 6)
   ends without one: the client sends a REPORT, closes the call's own socket and forgets
   the call, as the eufy app does **[app]**.
7. **REPORT** on a private call tells the server that the call connected (`c_s` 2, once
   its ICE is up) and that it ends (`c_s` 3, before its socket closes) **[app]**. It is
   encrypted JSON on the call's own socket (body type 7, mode 0, sub id 0), sent twice,
   the second time with `"repeat": 1`, and nothing waits for an answer. The client sends
   `c_s`, `channel_type` (`priv1` or `priv_media`), `ice` 2 on a connected live call,
   `channel_status` (`0x` and one bit per event: 2 the server's 100, 3 the device's 200,
   7 an error code), `call_duration` in seconds and `cur`, the time (`call_report`); the
   state of the app's other channels, its packet counters and error times are left out.
   None goes out for a call without any answer or after a socket error. The connect
   reports of a data call and of a live call to a HomeBase 3 drew 480 or 200, and both
   calls went on **[verified]**; the client reads no answer to a REPORT. Whether the
   server or a station acts on it is not known: after a call dropped before it
   connected, a HomeBase 3 answers the next CALL as fast without it **[verified]**.

| kind | `call_type` | `eufy_p2p_type` | used for |
|---|---|---|---|
| 1 | `cmd` | | the command channel |
| 3 | `call` | `channel_p2p` | media, when the work protocol is not 2 |
| 4 | `call` | `file_p2p` | notifications and files |
| 5 | `scall` | `priv1` | the data channel |
| 6 | `scall` | `priv_p2p` | live media |

A private call (kind 5, 6) has a uuid `"FF00<kind>"` plus 31 hex digits
(`private_call_uuid`), a `token` (the station identity sealed with the session key) and
an `sdp_info`, and travels on a UDP socket of its own **[app]**. `sdp_info` is an
86-byte little-endian struct (`rtc/sdp.py` `SdpInfo`): 2 reserved, a data-channel flag
(byte 2, set for kcp_type 2 on a data call; on a live call the app sets it to 1 and the
client leaves it 0), the crypto type (byte 3, 1), the frame-trailer flag (byte 4, 1: the
device is to end every media frame of the call with a [trailer](#media-plane); the
client always asks for it, the eufy app on every live call that names a content key), a
device-config byte, the ICE username (an 8-byte field) and password (24), a content key
(20) and IV (20), then the audio and video SSRCs as u32; base64 in the encrypted
attachment. The device answers kind 5 and kind 6 with an `sdp_info` of the same shape,
content key 16 bytes and IV 12 **[verified]**. A HomeBase 3's answer to either kind
repeats the client's own content key, IV, ICE username and password **[verified]**.
Which key a call uses: [Command encryption](#command-encryption).

## Client

`rtc/client.py` `SignalingClient` runs the sequence on the event loop: one UDP socket per
client plus one per private call. It **[app]**:

- logs in with the key exchange, every time ([Sequence](#sequence) step 2). The login
  server's record (address, port, the login's round trip, when it was last used or
  failed) goes to `on_server_info`; `config.merge_server_info` keeps a per-station list
  of them as the eufy app does (a report replaces the record with the same address;
  beyond 8 per server type the slowest is dropped);
- sends DISCOVER again after 4 s (the library's own quick repeat for a lost datagram)
  and gives up 16 s later. A connect that fails so is repeated after the session's
  back-off: two per about 21 s at a silent server at first, fewer as the back-off grows
  (the eufy app: one per 20 s); uses its answer only when it names an IPv4 address (a
  name would need a DNS lookup on the event loop); the login server and the answer's
  IPv4 backups are kept as `discovered`;
- logs in to another server on the session's request (`switch_server`);
- answers a packet with the re-discover flag with DISCOVER and a new login at once. An
  idle client moves to the server DISCOVER names once it is logged in there; while a
  call is open it logs in again where it is and keeps the named servers for the
  [failover](#server-failover), as the eufy app does **[app]**. While a call is open the
  flag is answered once, however often it comes and however the login ends (the app
  answers each one); the next flag after that call ended is answered again, and an idle
  client then moves. The app keeps its session key in that login and sends its open
  calls an UPDATE with a changed contact id **[app]**; the client's is a key exchange as
  any other, so a call keeps the key and contact id of the login it was placed on for
  its INFOs and its HANGUP, and a packet of the call that does not open with that key is
  tried with the current one;
- sends a private CALL again on its own socket ([Sequence](#sequence) step 4), to the
  server and with the login it was placed on, also after a login made meanwhile. An error
  code ends the call and its copies; after the device's 200 only a 480 does, any other one
  refuses a late copy and changes nothing;
- drops datagrams from any address but the signaling host and the login server, and
  keeps at most 64 unread events per call (the oldest dropped);
- reports the first socket error (`on_lost`); `close` ends open calls (as above: a
  private call without a HANGUP), closes every socket and fails pending requests with
  `SignalingError`.

Errors: `SignalingError` (`code`: 401 for a refused login), `CallRefusedError` (486 or
480, `code` None for a hang-up before the answer), `DeviceTimeoutError` for a step that
gets no answer, `ProtocolError` for an answer that does not decode. The sequence up to an
ICE-connected data channel is **[verified]** on a HomeBase 3, also with this client (a
kind-5 call).

## Session

`rtc/session.py` `RtcSession` holds one station's link, by station serial **[app]**:

1. DISCOVER, LOGIN. A new client skips DISCOVER and signs in at the server of
   the station's last login when that is at most 23 h old, as the eufy app starts at its
   saved server; the server counts once, so a sign-in that does not succeed there is
   followed by a DISCOVER (`CallFailover.sign_in`, also for the live calls). So is a first
   connect whose CALL got an error code and no 100;
2. a kind-5 CALL on channel 0 whose `sdp_info` byte 2 has bit 0 set when the station's
   kcp_type is 2 and never bit 1. The eufy app also sets bit 1 when it offers QUIC; this
   client runs KCP only;
3. the device's answer: its `sdp_info` (ICE username and password, byte 2),
   its `crypto_key` and `crypto_iv` when they are texts (each, when non-empty up to its
   first NUL, replaces the key or IV of the client's CALL,
   [Command encryption](#command-encryption);
   a call key that is empty up to its first NUL keeps the call, only a sealed command is
   refused; a text that is no UTF-8 fails the answer) and `transport_caps`, read as the
   eufy app reads it: from `pbsdp` when the answer carries a non-empty one (0 when it does
   not decode or lacks field 3.16), and from the JSON `transport_caps` key only when it
   does not (`rtc/sdp.py` `read_pbsdp`, a bounded reader). The data channel runs QUIC when
   bit 1 is set in both the client's byte 2 and `transport_caps`, else KCP; with this
   client's byte it is always KCP (a device that picked QUIC would raise
   `UnsupportedError`);
4. ICE as the controlled side over `aioice` (`rtc/ice.py`: UDP and IPv4 only, the call's
   TURN relay, at most 16 remote candidates), the candidates exchanged as above. The
   client's host candidates go out once the TURN server has allocated a relay address,
   refused, or stayed silent for 5 s; its relay candidate goes out later, under the next
   number, and only when no direct path answers ([Direct or relayed](#direct-or-relayed)).
   Each is sent again until the device acknowledges it, at waits of its own
   (`candidate_resend_delay`) **[app]**: a host candidate after 0.3 s four times, 0.6 s
   three times, then every 2 s; a server-reflexive one after 0.5 s four times, 1 s, then
   every 3 s; the relay candidate after 0.8 s three times, 2 s, then every 4 s. The client
   stops after 50 re-sends (its own bound; the app has none). ICE must connect within 20 s,
   the eufy app's wait. The device does not signal the end of its candidates, and aioice
   fails ICE only after it, so a failed ICE ends at those 20 s as `DeviceTimeoutError`;
5. the KCP data channel over the ICE connection, framed as the answer's byte 2 says (bit
   0: the 32-byte prefix), with the client's heartbeat ([Data channel](#data-channel)).

`start` returns once the data channel is up and otherwise raises the attempt's error with
nothing left running: `MissingDependencyError` without the `rtc` extra (before any
socket), the client's errors above, `DeviceTimeoutError` when ICE does not connect in 20 s
(also when its checks fail: the device does not signal the end of its candidates, so
aioice reports no failure through the session), `CommunicationError` when the session is
closed during the connect (a direct `IceTransport` caller that signals the end of the
remote candidates also gets it for failed checks). A signaling socket error or a hang-up
of the data call during these steps ends them at once with that error (a socket error as
`CommunicationError`). The first `start` gives up with `DeviceTimeoutError` when no
connection is up within 180 s, all steps and retries together (the library's bound: it
covers DISCOVER, both requests of the login, gathering, the 60 s answer wait, ICE and the
station's first message, with a margin; without it a login against a dead
server alone waits 7 to 9 minutes through the LOGIN retries). The cleanup after the
bound runs outside it: closing a TURN allocation on an unreachable TURN server can take
30 s and more. The eufy app has no such bound on its first connect. After that the
session restarts the data call by itself, as the eufy app restarts a private call
**[app]**: a call that fails or is lost (no answer, ICE not up in time, the data channel
or ICE gone, the device's hang-up) ends locally, and the next CALL goes out on the same
login 0.4 s later (two of the app's 0.2 s channel checks), with no growth and no end. A
call refused with another code than 480 (486, busy) ends at once, and the next CALL goes
out 20 s after the refused one (the data channel's connect window). A call refused with
480, one that was answered before too, logs the client in again before the next CALL: at
once, on the same socket and server, unless the last re-login began less than 9 s
before. A skipped or failed re-login (refused, or unanswered within 9 s) is followed, 9
s after it, by a reset: a new socket and a key-exchange login at the same server. The
session stays with a server that takes the login, whatever that answers to the CALLs, so
a station that refuses every CALL with 480 gets about one CALL per 9 s. When two of
these logins in a row fail (a reset whose socket does not open counts as one; after a
skipped re-login there is a second reset), the session leaves the server: it is marked
failed, and 1.5 s later, 19.5 s after the 480 or 28.5 s when the re-login was skipped,
the session signs in at the best other server it knows that has not failed within 60 s,
else where DISCOVER leads (as after a failure streak, [Server
failover](#server-failover)). From then on DISCOVER and the known servers take turns,
the one tried longest ago first, at the back-off below and with 9 s for each login,
until the station answers a CALL with 200. A DISCOVER without an answer therefore never
hides a known server that is back, and a server that takes the login but not the CALL
(480, another refusal, no answer) does not end the search. That is the library's rule,
for a 480 to the CALL, to an answered call and to a live call ([Behind a WebRTC-only
station](#behind-a-webrtc-only-station-app)) alike; the eufy app repeats the reset at
the same server every 9 s for as long as it is in use.
When the signaling socket fails while the data channel is up, the session waits 1 s,
closes everything, waits 0.5 s and signs in again (step 1), as the eufy app does. A
failed sign-in, a signaling socket error during a connect, a station that picks QUIC and
an unreadable answer wait 1.5 s for their first three failures, then twice the previous
wait, at most 64 s (the library's back-off, which restarted CALLs do not advance).
Reconnects after a working connection go on until `close`, with no overall bound.
A station that stays silent is called less often: when three connects in a row ended
with the server's 100 and nothing from the station (`station_silent`), or with a data
channel that came up without a message of the station (`not_connected`, its `link` ended
by `silent`), the session pauses before the next CALL, 3 s after the third, then 6, 12,
24, 48 and at most 64 s. This is the library's own choice; the eufy app has no such
pause. The login stays; a signaling socket lost in a pause leads to a new login after
it. A connection ends the count, and so does a 200 whose data channel does not come up
(ICE fails), an error code (the 480 too) or a hang-up. A connect without a 100, or one
that failed at the signaling, leaves the count as it is and takes its own wait. The
session notices a station that comes back up to 64 s later. A command does not shorten
the pause: it waits for the connection for at most 60 s, as during the back-off above,
so one given shortly before a 64 s pause or in its first seconds can fail with
`StationUnreachableError` although the station is back.
The eufy app restarts its private calls only while the station is in use; the session's
link is wanted as long as it runs, so it restarts until `close`, also when every call
fails at once: a station that hangs up each CALL before its answer, or a local socket
error at ICE or at the call's own socket, gets a new CALL every 0.4 s for as long as it
lasts. The app's 20-29, 50-59 and 100-109 s waits after repeated disconnects apply to
the other call kinds only. Before the first connection a station's supervisor retries a
failed `start` (5, 15, 60, then 300 s), each with a login of its own, so a first CALL
refused with 480 is followed by a new login as well; after it the supervisor's connect
waits for the session's own reconnect (at most 60 s) instead of starting another, so the
two schedules never add up. Every failed or lost connect ends its data call locally (no
HANGUP, see [Sequence](#sequence)). `close` ends the data call and closes every socket
and task, the ICE connectivity checks of a connect still running included. One step is
not waited for: `aioice` cannot break off a TURN allocation, so after a cancel or close
while candidates are gathered it runs on in the background for at most 5 s, and an
allocation the server makes by then is deleted. Commands go over the channel through the
[station link](#station-link).

`on_connection` reports each connection of the session: None once a data channel is up
(the first and every reconnect), and the cause when one is lost, before the reconnect
wait; `close` reports nothing. `link_generation` counts the connections made.

`on_step` reports each connect step as it begins (`ConnectStep`: discover, login, call,
answer, ice, data_channel), with the data call from the answer on, so a caller can tell
which step an error belongs to; `IceTransport.selected_pair()` names the candidate types
of the pair ICE nominated, and each received data-channel message carries its link
header's length (`LinkMessage.header_len`). `rtc/diagnostics.py` reads them for
`eufy-security diagnose rtc` ([how-to/diagnose-rtc.md](../how-to/diagnose-rtc.md)).

`stats()` (`RtcSessionStats`) keeps a connect record from the session's creation:
connects begun and made, the steps the newest connect reached, the data CALLs' answer
codes (the first 64 answers of each CALL counted by code, at most 16 distinct codes,
later ones as `other`), the newest connect's candidate types on each side (`host`,
`srflx`, `prflx`, `relay`, any other as `other`; the client's counted as they go out, so
no `relay` when a direct path was up in time; the device's as they arrive, also those ICE then
rejects), whether its CALL was accepted with a TURN relay (None
while no 100 or 200 arrived), its selected pair's types, the time the newest successful
connect took, and the last error's class and code, how many signaling servers it knows,
logged in to and marked failed, and how the newest answer carried `crypto_key` and
`crypto_iv` (`answer_crypto_key`, `answer_crypto_iv`: `absent`, `empty`, `same` as the
value in the answer's own `sdp_info`, `differs` from it; None before an answer),
whether the key and IV in that `sdp_info` are the client's own (`answer_sdp_key`,
`answer_sdp_iv`: `repeated`, `differs`; None before an answer; a DEBUG line names all
four), and which of `sdp`, `crypto_key` and `crypto_iv` a device INFO on that answered
call carried as a text (`device_info_fields`, no values; a later connect without an
answer leaves these five; such an INFO changes no key on the data call, as in the eufy
app, and is logged at DEBUG once per 5 minutes per station). It holds no address,
identifier or key. The station link hands it to the station session's
`SessionStats.rtc`, adding its own `commands_returned_unopened` and
`commands_answered_positive` ([Station link](#station-link)).

`last_attempts` keeps the newest 10 connects, oldest first and the current one included.
Each has the answers to its newest CALL in order as `[code, milliseconds after the CALL]`
(at most 8: the first of each code before any other, and no 100 but the first, since every
copy of a CALL draws one), `trying_first` (whether a 100 came first), `calls` (how many
CALLs it placed), `copies` (how often those were sent again), `age_s`
(whole seconds from its begin to the snapshot), `link` (below) and `end`, one word:

| `end` | the connect |
|---|---|
| `connecting`, `up` | is under way; holds |
| `lost`, `closed` | was up and lost; was ended by the client (a close, a cancel) |
| `timed_out` | was not up within the start's 180 s |
| `signaling_failed` | failed at DISCOVER, at a login or on the signaling socket |
| `refused_by_server` | its CALL got an error code and no 100: the signaling server refused it (inferred) |
| `refused_by_station` | its CALL got a 100, then an error code: the station refused it (inferred) |
| `hung_up` | was hung up before the station's answer |
| `no_answer` | its CALL got no answer at all |
| `station_silent` | its CALL got the server's 100 and nothing from the station |
| `not_connected` | was answered by the station, but the data channel did not come up, or no message of the station came on it (`link` is then set and ended by `silent`) |

`link` says what the data channel of a connect saw from its ICE connection on, up to the
snapshot while it is up, then as it ended (None for a connect that did not get that far):

- `up_s`: whole seconds the data channel was up.
- `ended_by`, for a link the client did not close: `silent` (nothing came from the station
  any more: [Heartbeat](#data-channel) below), `consent` (the station left the client's ICE consent checks
  unanswered), `hung_up` (the call was ended over the signaling: a hang-up, or a 480),
  `kcp` (the station acknowledged a KCP segment in none of its transmissions), `signaling`
  (the signaling socket failed) or `ice` (another failure of the ICE connection or the
  channel, such as a lost socket).
- `checks_sent`, `checks_answered`: the client's ICE consent checks and those answered.
  `aioice` sends one every 4 to 6 s and waits 0.5 s; a later answer or a refusal counts as
  none, and six in a row end the link. Data does not count as an answer.
- `since_answer_s`: whole seconds from the last answer to the end (or the snapshot); None
  without one.
- `packets`, `since_packet_s`: datagrams received, ICE's own left out (KCP's
  acknowledgements of the heartbeat count), and the same time for the last one.
- `pair`: the ICE pair's candidate types, local first.
- `own_address`: whether the pair's remote address and port are one of the client's own
  candidates: the client is connected to itself. An own address seen through a NAT is not
  recognised.
- `messages`: the station's messages by type: `command` (its receipts), `notify` (its state
  and results), `heartbeat`, `file_data`, `playback`, `other`. On a link that asked
  for the station's state, receipts without a `notify` mean that it took the query and its
  state did not arrive. On a two-stream channel a HomeBase 3 sends a
  `heartbeat` every 2 s, also when no command is sent.
- `refused`: datagrams KCP did not take, on a stream the client does not run or malformed; 0
  on a channel that works. Those shorter than a KCP segment are ignored and not counted: a
  HomeBase 3 sent five of them on every channel measured **[verified]**.

A link ended by `silent` with no `messages` never got a message of the station: 5 or fewer
`packets` were no KCP at all on a HomeBase 3. One with messages is a station that went away.
A link ended by `consent` got KCP datagrams up to its end, but no answer to its checks for
about 30 s. With `own_address` true, it never was the station's link. The checks come from `aioice`'s
public statistics (`IceTransport.link_counts`), read once a second; an injected ICE
connection without that method leaves its numbers None. A DEBUG line gives the same
numbers when a link ends.

A 480 may have other causes than the login before the CALL. Which side sent a refusal is
inferred from the 100 ([Sequence](#sequence) step 4). The CALL step logs the same answers of
a data call and of a live call at DEBUG, with the number of copies; a CALL given up has a
line of its own.

### Unanswered CALL

A CALL the device has not answered (200, an error code or a hang-up) within its window
ends locally, and the client places a new one, with its own uuid, on the same login and
server: no DISCOVER, no login, no server marked failed for it. It does so for the data
call and the live call, with or without a 100, as the eufy app does **[app]**
(`CallFailover.call`). In the app the window is 20 s, and 10 s for a CALL during which the
user acted **[app]**. The client takes 20 s for a session's data call: the session keeps
its link up in the background and does not know whether a command waits for it. For every
CALL of a live view (the live call and the data call placed beside it) it takes 10 s: a
library choice, since somebody waits for the picture. A station that needs longer than the
window to answer each CALL does not connect: every answer comes after its CALL was given
up, and the connect or the open ends with `DeviceTimeoutError`.

The 60 s answer timeout counts from the first CALL and is not extended by a new one: a
silent station gets three CALLs per connect of a session, or six per call of a live view,
before `DeviceTimeoutError`. A session then goes on with the next CALL 0.4 s later, from
the third such connect in a row on after a pause ([Session](#session)). The
answer to a CALL given up is not read: its socket is closed. In the
eufy app the 20 s of a data call run up to the data channel; here ICE has 20 s of its own
after the answer.

### Server failover

The session keeps the login servers it learns, for its life (`rtc/servers.py`
`ServerPool`): the DISCOVER answer's server and up to 16 of its backups (the IPv4 ones; a
name would need a DNS lookup on the event loop), those of a later DISCOVER
too. It keeps at most 68 (a library bound; the app keeps every one).
When a private CALL's server sends no **100** in time, the client acts as the eufy app
does for the data call and the live call alike **[app]** (`rtc/failover.py`
`CallFailover`; a station's live calls keep their own pool, see [Live
view](#live-view-app)):

- the wait for the 100 is 5 s, then 10 s after one unanswered CALL in a row and 20 s after
  two or more (never more than the CALL's [window](#unanswered-call): 20 s, or 10 s on a
  live view's calls); a 100 or the device's answer resets it. No decision falls within 8 s
  of a login or a 100 (the server proved alive) or within 3 s of the last switch;
- the server is marked failed, also when it is the only one, and the next one chosen from
  the others: one that has not failed within 60 s before one that has; among those, the
  higher score (a point per 10 s since its last failure, at most 100, plus a quarter of
  the login round trip's score: 20 up to 10 ms, falling to 15 at 51-100 ms, 10 at 200 ms,
  5 at 500 ms, 0 beyond), the one learnt first on a tie; among recent failures, the one
  that failed longest ago, so with every server failed the session goes round them;
- the client ends the unanswered CALL (its socket closed, no HANGUP), logs in to the
  chosen server with the key exchange and places the CALL again there. After 30 s of
  failures with no login or 100 in between (at most once per 30 s), it sends DISCOVER to
  the signaling host instead, logs in to its answer (when the answer names a server not known
  yet, to the best of all known ones by the rule above) and places the CALL there, unless the
  failed server is the host itself. With one server known, this is the only way on: until
  then the session places its CALL anew on that server at the end of each window, so a
  station whose DISCOVER answer lists no backups discovers again 40 s after the login (the
  waits end at 8 s, the login's alive hold, and at 18 s; the CALL placed at 20 s waits 20 s
  for its 100);
- the answer timeout (60 s from the first CALL) bounds the whole CALL step, the logins
  and DISCOVER of a switch included: what is still running then fails the connect with
  `DeviceTimeoutError`. A switch login the server refuses fails the connect at once; the
  session signs in again on its back-off (see [Session](#session)).

The eufy app's score also weighs when a server was last used and a value of its server
cache; the session does not, and it does not read back the records it reports to
`on_server_info`.

### Direct or relayed

eufy's signaling server carries every login and CALL, so no WebRTC connection comes up
without it. The connection itself, a data channel or a live call, runs on the ICE pair the
station picks: directly between the two sides, or through the TURN relay the CALL's answer
names **[app]**.

The client offers its own relay address only when no direct path answers. This is the
library's own choice: the eufy app always offers its relay, as soon as it is allocated
**[app]**. On the data call, the live call and in `diagnose rtc`:

- the host candidates go out first; the relay is allocated, but its candidate is not sent
  and the client checks nothing through it;
- 1 s after the client's checks began (`RELAY_HOLD`) the relay candidate goes out and its
  checks start, unless a direct pair has answered one of the client's checks by then. In
  that case the client waits on for the station to nominate a pair, until 8 s after the
  begin (`RELAY_LAST`), then offers the relay all the same. A pair of a host candidate of
  the client with any candidate of the station counts as direct here, also with the
  station's own relay address;
- the first pair the station nominates, direct or relayed, carries the connection to its
  end. The other side is closed, and a relay allocation that is not used is deleted;
- a relay candidate that cannot be sent (the signaling client is changing servers) ends
  nothing: the checks through the relay start all the same, and the data call sends it again;
- without a TURN server in the call, or when it gives no relay address, the host
  candidates are all there is.

So a connection that only a relay can carry comes up about a second later than with the
relay offered at once, up to 8 s later when the direct path answers but is not nominated.
The relay candidate's line names no address of the client (`raddr 0.0.0.0 rport 9`). The
client refuses no pair: a station can still pick a relayed one, through its own relay
address or once the client's was offered.

A station on the client's own LAN may pick the relay: 4 of 20 data channels to a HomeBase 3
did, and 2 of 10 live calls (connected, no video asked for); the others were direct
**[verified]**, with a client that offered its relay together with its host candidates.
None changed its pair while it was watched (6 to 8 s for most, 130 s for one over the
relay). `link.pair` of an entry in `last_attempts` names a data channel's pair
(above): `relay` on either side is a relayed connection. A live call's pair is not recorded.

The relay sees both sides' addresses and the size and time of every packet, and can read
what is not encrypted between client and station:

- on a data channel always the 16-byte header of every frame (its type, which for some
  commands is the command itself, its channel and its length), the acknowledgements and the
  heartbeat; also the body of every command to a station that takes commands clear (a T8025,
  and some others below a firmware: [Inputs](#inputs)) and of every notification a station
  sends clear (which stations do is not known);
- on a live call what anyone on the path can read ([Media plane](#media-plane)): the video
  frames between the keyframes, or all video and audio where the frames are not encrypted;
  of the commands on that call the headers, those without a body and the station's answers,
  or all of them where the station takes commands clear. Like anyone on the path, the relay
  can also replace the picture.

The key of a call goes to the station inside the CALL, which is sealed for eufy's signaling
server and not for the station, so that server can read it **[app]**. The same holds for a
key the station's answer names instead.

## Media plane

The app builds a remote SDP from a fixed template for the event path (`sdp.py`
`expand_offer`), filling in the device's ICE credentials and SSRCs. The template is
**SDES, no DTLS**: `a=setup:actpass` and one constant
`a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:<constant>` line for both directions, audio
and video bundled with RTCP muxed **[app]**.

Media is RTP H.265 (payload type 97) or H.264 (99), forward error correction (45, 47;
FlexFEC 125), audio on 111 (AAC) **[app]**. `rtc/media.py` parses RTP (CSRCs, extension,
padding), tells RTCP apart (second byte 192-223, RFC 5761), builds and parses RTCP APP
packets, and depacketizes H.264 (RFC 6184, single NAL units, STAP-A, FU-A) and H.265 (RFC
7798 without DONL: single NAL units, aggregation and fragmentation units) into Annex B
access units with a keyframe flag; a lost fragment drops its NAL unit, a video packet
without a payload only takes its sequence number, and an access unit whose payloads pass 4
MiB is dropped whole.

**No SRTP** **[app]**: the template's `a=crypto` line is negotiated in name only. The eufy
app's player sets SRTP up from it, but hands every RTP and RTCP packet on as it arrived and
sends its own as they are: no decryption, no tag, whatever the product, the station, the
firmware or the answer. A live call is therefore plain RTP and plain RTCP for every device,
and the client reads it so; it has no SRTP and does not try one. A HomeBase 3 sends its
stream heartbeat as plain RTP **[verified]**, and its cameras' video reads as plain RTP in
two users' logs ([hardware-verification.md § Reported by
users](../reference/hardware-verification.md#reported-by-users)).

What that means for security:

- nothing authenticates a media packet. ICE authenticates its own checks with the call's
  credentials, and the client takes datagrams only from the addresses and ports of the
  call's candidate pairs, so an injected packet has to come from the network path or carry
  the station's (or the relay's) address and port as a forged source;
- on an encrypted call the in-frame layer below hides parameter sets, keyframes and audio
  from a listener without the call's key. The other video frames are clear: someone on the
  path can watch the motion in them. On a call without in-frame encryption everything is
  clear;
- the in-frame layer does not stop an injector. The receiver, by the eufy app's rules,
  takes parameter sets and keyframes that are not in the sealed form as they are, also on
  an encrypted call, and a recorded sealed keyframe opens again later in the call. Someone
  who can inject can replace the whole picture without the key: a live view proves nothing
  about what the camera sees;
- the in-frame layer uses one IV for a whole call, which weakens AES-GCM: a listener who
  collects several sealed units learns differences between their contents and can work out
  how to forge a tag. It is no strong protection against someone on the path;
- an injected packet can also disturb the view. One with a sequence number far from the
  others changes nothing (below), but one up to 3000 ahead costs the frames up to a later
  keyframe, and so do two in a row that follow each other anywhere. Sent again and again
  they keep the view dark until it ends as quiet. A single forged frame with an RTP time
  far ahead, on any SSRC, is shown and moves the view's clock: the camera's frames count
  as behind until its next keyframe, and the timestamps stay ahead for the rest of the
  view;
- commands on a live call are RTCP packets on the same connection. A command with a body is
  sealed where the station seals commands ([Command encryption](#command-encryption)); one
  without a body (the bare stop), the acknowledgements and the station's replies are clear,
  so an injector can also forge the answer to a live open or stop.

**Packet order** (`rtc/reorder.py` `RtpReorderBuffer`) **[app]**: as the eufy app's
media receiver does, a video SSRC's packets go to the depacketizer in the order of their
extended index (the 16-bit sequence number carried on past its wraps, each packet's the
one nearest to the highest taken); a duplicate or a packet behind the last one taken is
dropped (counted as `late`, video packets only), and a packet ahead of a missing one is
held until the gap fills. The app has a missing packet sent again (RTCP NACK); the
client does not (it asks for a new keyframe: [Feedback](#feedback-app)), so only
reordering on the path fills a gap: a gap is given up once the first packet held behind
it has waited 0.1 s (library choice), or when more than 512 packets are held (library
bound; the app's packet buffer starts at 512), checked as packets arrive. A complete
keyframe held behind a gap (from a packet that opens an access unit, contiguous through
the marker bit) gives the gap up at once, as the app hands out a complete keyframe; a
complete frame of another kind, or a keyframe led by another NAL unit, waits. A packet
opens an access unit when its first NAL unit (single or first of an aggregation) is an
SPS or an access unit delimiter in H.264, a VPS or a delimiter in H.265. A gap given up
drops the packets before it of the frame it cuts, and the frame of the packet after the
gap when that packet continues a NAL unit (a fragment's middle or end: the frame's head
is lost); a frame, or the rest of the cut one, that goes on from a whole NAL unit is
kept, and a keyframe among them is judged as below (its parameter sets, its first
slice), so a keyframe led by an SEI or a delimiter survives a loss before it, an H.264
keyframe that lost only parameter sets gets those seen before, and a keyframe whose
first slice was lost is not delivered. Every other frame is dropped until the next
keyframe, as the app's receiver waits for a keyframe when a frame's references are lost.
An SSRC's first packets (a new call, a sender's new SSRC, an SSRC ordered again after it
was dropped) are held until the lowest one opens an access unit, so a packet that
arrives just behind the first one is still taken; when none does within 0.1 s (or the
512), or a complete keyframe is held, the order starts at the lowest packet, and its
frame is dropped as above only when that packet continues a NAL unit. A call whose
keyframes do not start with an opener (an SEI first, a PPS first) so starts at its first
keyframe, 0.1 s late. At most 16 SSRCs are ordered; audio is not.

A packet more than 3000 numbers ahead of the highest one taken, or more than 256 behind the
next one due, does not move the order by itself (library rule, after RFC 3550 appendix
A.1): it is kept aside, and dropped as `late` unless the next packet of its SSRC carries the
number after it. Then the order restarts at the one kept aside, as after a loss
(`order_restarts`), so a sender that restarts its numbering resumes at its next keyframe,
that one included when the restart begins with it. 3000 packets are about 15 s of a
doorbell's video at 200 packets a second, longer than a view stays open without a frame;
256 are more than a 4K keyframe (about 200). The rule does not stop these: a stray packet
up to 3000 ahead is taken, its gap given up after 0.1 s, and the frames up to the next
keyframe are lost; when it is up to 256 ahead, the packets sent up to its number are late
too (at 50 packets a second up to 5 s more); a sender that restarts its numbering at one of
the 256 numbers before the next one due has its packets counted as late up to that number,
and the frames after it are shown without waiting for a keyframe; two stray packets that
follow each other restart the order, and the sender's next two restart it back, for the same
loss.

**Forward error correction** **[app]**: payload types 45 and 47, taken alike, are
Reed-Solomon packets on the video's SSRC. A packet's sequence number is the first one of
the media packets it protects (it repeats a video packet's number), so it takes no place in
the video's order; its payload is the number of protected packets, the number of correction
packets and the packet's index (u16 big-endian each), two more bytes, then the correction
data. The eufy app rebuilds lost video packets from them; the client counts and drops them
(a loss waits for the next keyframe, above). A HomeBase 3 sent 45 beside H.264 and 47
beside H.265 (reported by users).

**In-frame encryption** (`rtc/frame_crypto.py`) **[app]**: AES-128-GCM under the call's key
and IV (`CallAnswer.call_key`, `call_iv`), each read as a C string (UTF-8, up to its first
NUL): the key's first 16 bytes and the IV's first 63 (the eufy app keeps 63), the same IV
for every frame; no additional data, the 16-byte tag after the ciphertext. A key shorter
than 16 bytes (the app reads past its end) or an IV shorter than 8 bytes fails the call
with `ProtocolError` (library rules):

| what | scope |
|---|---|
| parameter set (H.265 VPS, SPS, PPS; H.264 SPS, PPS), one per RTP payload | the payload from byte 2 to the end; opened only when it can hold a tag (H.265 at least 18 bytes, H.264 more than 18), else taken as it is |
| keyframe | from two bytes into its first IDR slice (H.265 type 19, H.264 type 5, the latter looked for up to the first NAL header at offset 0x3ff or later, that one included) to the end of the access unit, as one message: later slices' start codes lie inside it; a keyframe without such a slice (an H.265 CRA, for example) or shorter than 17 bytes is taken as it is |
| audio | the whole RTP payload, no clear bytes |
| other video frames | clear |

**Frame trailer** (`strip_trailer`, same module) **[app]**: a device asked for it by the
client's own `sdp_info` (byte 4; the answer's byte is not read) ends every video frame, key
or delta, and every audio payload, sealed or clear, with a trailer, behind the tag of a
sealed one. The rule is the same for every product:

| form | bytes at the end |
|---|---|
| with a time | the time (u64 little-endian), then the channel (1 byte): 9 bytes come off |
| the channel alone | the channel (1 byte): 1 byte comes off |

- **Channel**: the last byte has to be the header channel of the live open that was sent
  (the camera's), or 0 for a 1350 open to a station that is its own camera (a solo station
  of the [live view's table](#live-view-app)). A video frame that names another channel is
  dropped, and every frame after it until the next keyframe; an audio payload that does is
  refused.
- **Time**: the 8 bytes in front of the channel are a time when, read as unsigned
  milliseconds, they are at most 100 years (36500 days) after the client's clock in whole
  seconds; a time in seconds always passes too. Otherwise, and in a frame shorter than 9
  bytes, the channel byte alone comes off.
- **Order**: a delta frame that arrives while the client waits for a keyframe is dropped
  first, its trailer not judged, and an H.265 keyframe without its parameter sets too.
  Then the trailer comes off, then a keyframe or an audio payload is opened. Parameter
  sets are opened from their packets, before all this.

**Receiving** (`rtc/live_media.py` `RtcMediaReceiver`) **[app]**: per datagram, RTCP is
ignored, the station's stream heartbeat is counted and skipped (payload type 44, marker
bit ignored, as the eufy app's player takes it; a HomeBase 3 sends it as 20-byte plain
RTP, sequence number, timestamp and SSRC 0, about 3 a second **[verified]**), any other
packet read as plain RTP, the codec taken from the payload type (97 HEVC, 99 H.264), the
packets put in order (above), a parameter set opened before depacketizing, the frame's
trailer checked and taken off (above) and a keyframe opened after; the result is the
`MediaFrame` a P2P live stream yields. Nothing is delivered before the first keyframe. A
keyframe is dropped with every frame after it until the next keyframe when its trailer
names another channel, when its tag does not verify, when it lacks parameter sets, or
when its first slice does not begin the picture. Parameter sets: an H.265 keyframe needs
its VPS, SPS and PPS in its first 1 KiB, as the eufy app's receiver checks (sets from an
earlier keyframe do not count: a stream that sends them only with its first keyframe
stops after that keyframe's frames, as in the eufy app); an H.264 keyframe needs the PPS
its first slice names (the slice header's third ue(v) value, read on the opened
keyframe) and the SPS that PPS names, received by then, in it or in an earlier frame of
the call: the receiver keeps the sets the call sent (once opened) by id, SPS ids 0-31
and PPS ids 0-255, the last of an id winning (a set over 1 KiB is not kept), and a
keyframe whose PPS or SPS id was not received (or does not parse) is dropped, as the
eufy app's receiver checks. The receiver puts the named sets a keyframe does not carry
in front of it (before its first slice, an SPS also before any PPS; a set of another id
does not count), so a consumer can start at any keyframe and a stream that sends them
with its first keyframe only plays on (library rule); sets sent only out of band are not
used (library rule). First slice: the first bit after the slice's NAL header is set
(H.264 `first_mb_in_slice` 0, H.265 `first_slice_segment_in_pic_flag`), read on the
opened keyframe; a keyframe whose first slice was lost behind a gap fails it (library
rule). A parameter set that does not open is dropped (its keyframe then lacks it, as
above), and so is a frame whose RTP time is not after the last one delivered, unless it
is a keyframe: that one is delivered 1 ms after the last frame and the clock goes on
from it, so a sender whose RTP time jumps back (a restart, a new SSRC with a lower base)
resumes at its next keyframe. Timestamps are the 90 kHz RTP clock, unwrapped past 32
bits, in milliseconds from the first frame.

Audio loses its trailer and is opened. The eufy app takes a payload of at least 7 bytes that
begins with an ADTS syncword as AAC-LC and any other as raw AAC-ELD (16 kHz mono, 480
samples a frame), decodes one frame per payload, plays both as 16 kHz mono and reads the RTP
time on a 48 kHz clock, so an AAC-LC frame of 1024 samples is 3072 ticks **[app]**. The live
stream delivers AAC-LC at 16 kHz mono (`rtc/live_audio.py`), one ADTS frame per `MediaFrame`
as a P2P stream does, from the first picture on. ADTS of another rate, channel count or
profile, or cut short, is counted (`audio_unsupported`) and dropped, and so is AAC-ELD,
which ADTS and the library's MPEG-TS cannot carry (library rules). Of the packets with one
RTP time the first is taken, as in the app; the same bytes again within one frame's duration
are a copy too (library rule, `audio_copies`). Audio is not put in order: a frame that is
not after the last one delivered is dropped (`audio_late`), a lost one leaves its gap. A
frame that begins more than one frame's duration before the end of the audio delivered is
dropped as well (library rule, `audio_late`), so packets stamped closer than their own
duration never give more audio than fits the time.

Its timestamps are on the video's clock. The two streams' RTP clocks have nothing in common,
so the newest RTCP sender report of each (an NTP time and the RTP time that goes with it)
says which times belong together **[app]**. Reports are taken into use when they put the
audio within 1 s of the video packets it arrives with, and left once that is more than 1.5 s
(library choice). The eufy app's bound is 10 s **[app]**: it plays the two streams apart,
while a consumer of one muxed stream holds the picture for audio that is seconds away. A
change of up to 50 ms does not move the audio (library choice). Without reports audio is
taken as it arrives **[app]**: the first frame gets the time of the newest video packet, the
next ones follow by their own RTP steps, and audio more than 0.5 s away from the video is
put back (library choice), also after a clock that jumped. Another audio SSRC begins at the
video's time again. Once no video packet came for 0.5 s the audio goes on by its own steps,
and after 1 s it is dropped until video comes again (library choice). It never runs back:
audio ahead of a video whose clock restarted, about that second, is dropped until the video
reaches it. A slow reader's queue holds 250 video frames and, apart from them, 250 audio
frames (16 s; library choice), so neither costs the other a frame there. The queue of a
`StreamBroadcast` subscriber (120 chunks) is shared by picture and sound, as on a P2P
stream: sound fills it sooner. Audio alone neither counts as a first frame nor keeps a live
view open. `audio_frames` counts the delivered frames, `audio_unplaced` those from before
the first picture or with no video to place them by, `audio_restarts` the times the audio
was moved, `audio_offset_ms` where the reports last put it against its arrival,
`audio_format` the format its first ADTS header names, and `audio_steps` the RTP steps
between packets.

Each kind of drop is counted (`ReceiverStats`; `dropped_before_keyframe` includes the
frames a loss cuts), and so is every packet but RTCP by payload type and SSRC (`groups`, an
SSRC named by its arrival order, `pt99 ssrc#1`, never by value): packets, drops by reason
(`short`, `version`, `extension`, `header`, `padding`), size range, `nal_headers` (video
packets that begin with a payload header of their codec: forbidden bit clear, a single NAL
unit, aggregation or fragmentation type; H.265 layer 0 with a temporal id) and `nal_types`
(the NAL units those packets begin, by type). The trailers are counted as `trailers_timed`,
`trailers_plain` (the channel alone) and `trailers_mismatched` (video and audio
together, audio also as `audio_mismatched`), with `trailer_channel`, the channel they
must name, and `trailer_channel_seen`, the last byte of the last one refused; parameter
sets as `parameter_sets_opened`, `parameter_sets_short` (taken as they are) and
`parameter_sets_failed`; `video_span_ms` is the time from the first to the last video
packet. For the first keyframe that does not open or is refused for its trailer,
`bytes_after_tag` says whether its tag verifies in front of the last `9`, `1` or `0`
bytes of the frame as received, or `none`: measured once per call, no frame is read by
it (library diagnostic). For a view that decodes no keyframe, the first of these that
applies names the layer that fails:

| counts | layer |
|---|---|
| `media_packets` 0 | the station sent no media |
| `dropped` close to `media_packets` | the RTP header |
| `nal_headers` well below the video packets | the video payload does not read as its codec (nearly all do in plain RTP; about two in five H.264 or almost no H.265 packets if they were encrypted below the in-frame layer) |
| `nal_types` without a keyframe slice (H.265 16-21, H.264 5) | no keyframe was sent |
| `parameter_sets_failed`, with `audio_failed` close to `audio` | the in-frame key or IV, or the call is not sealed although the client reads it as sealed |
| `parameter_sets_failed` alone | how the parameter sets are packed or sealed |
| `trailers_mismatched` | the trailers: `bytes_after_tag` 9 or 1 means they name another channel (`trailer_channel_seen` against `trailer_channel`), 0 that nothing follows the tag, `none` that the tag verifies at none of them; no label: the call is read as clear, or no keyframe was refused |
| `keyframes_failed` alone | what follows a keyframe's tag: `bytes_after_tag` 9, 1 or 0 is the length that opens it; `none`: which part of a keyframe is sealed |
| `keyframes_incomplete` with `lost` 0, read as clear | the call may be sealed although the client reads it as clear, or a keyframe without its parameter sets |
| `lost`, `keyframes_incomplete` | packet loss, or a keyframe without its parameter sets |

`sealed` (in the log line `read as sealed` or `read as clear`) says how the client read the
call, which it decides from the station's model, not from the packets.

Each drop reason is logged once per call with the packet's payload type and size (a
parameter set with its NAL type and size), the kind of the audio when it is first known and at
a change ([debug-logging.md](../how-to/debug-logging.md#sound-of-a-live-view)); closing the
live view logs the counts and the audio that came on one INFO line naming the station and the
camera's channel, and `Station.stats().rtc_live_call` holds the newest call's counts with its
camera's channel, one whose live open failed after its connection came up included (library
rules).

### Feedback **[app]**

The client sends RTCP feedback on the video of a live call (`rtc/media_feedback.py`
`MediaFeedback`) from the connection until the live view closes, fails or loses its
connection. Each time it is one compound packet with sender SSRC 1 (the app's for a client
that sends no video), plain as every packet of the call, so there is no SRTCP index:

| part | type | content |
|---|---|---|
| receiver report | 201 | a block per video SSRC heard in the last 8 s: fraction and total lost, highest sequence number, jitter (90 kHz), the middle 32 bits of the last sender report's NTP time and its age in 1/65536 s (both 0 without one); no block before the first video packet |
| picture loss indication | 206, format 1 | only when a keyframe is asked for: the SSRC of the video |
| estimated maximum bitrate (REMB) | 206, format 15 | 20 Mbit/s, less after losses (below), for the video SSRCs of the report (none before the first video packet) |
| extended report | 207 | one receiver reference time block (type 4): the client's NTP time |

- **Reports** go out at once on the connection and every 100 ms until the first video packet,
  for at most 20 s (library choice, for the bitrate below), then after a random 0.5 to 1.5 s each; a
  keyframe request carries a report, and the next one is counted from it.
- **A keyframe is asked for** when the picture cannot go on without one: at once when a
  keyframe comes without its parameter sets, does not open or a frame is refused for its
  trailer, and when lost packets are given up; again every 200 ms while the receiver waits for
  a keyframe (from the call's start on), and after 3 s without a frame while it does not. Two
  requests are at least 200 ms apart, and the timers ask only while video packets came in the
  last 5 s and no packet of a keyframe in the last 200 ms.
- **Differences from the app**: it asks for lost packets again first (NACK) and for a keyframe
  when the picture still stands; the client sends no NACK, so it asks as soon as it gives the
  packets up. After a keyframe that does not open the app waits for its 200 ms timer. The
  packets of the forward error correction and the stream heartbeat are left out of the report
  (library choice). The full intra request (FIR), which the SDP names, is not sent by either.
  The app's REMB is measured from the video's send and arrival times (300 kbit/s to 30 Mbit/s) and
  normally first sent about 2 s after the video starts; the client's starts at a fixed value,
  falls only with losses, rises again after 10 s without one and is sent from the connection on.
  The app's first report comes after 0.5 s.

- **The bitrate** is not measured (library choice): 20 Mbit/s, halved when packets were lost
  since the last report, at most every 0.5 s and down to 1.25 Mbit/s, and doubled again, up to
  20 Mbit/s, after 10 s without a lost packet (library choice). The SDP names `goog-remb`, and
  the video packets carry `abs-send-time` (extension 2), which a receiver-side estimate is made
  from. Reported by a user, not verified: without a REMB an NVR S4 Max (T8N00) spreads a
  keyframe over 0.6 s or more, and one of more than about 200 packets (both lenses of a T8E00
  stacked) does not come whole at the start of a view; with one from the connection on, it comes
  whole in 0.1 to 0.2 s. On a path slowed to 5 or 2.5 Mbit/s the halving kept the losses of the
  stacked view below those without a REMB, while a fixed 20 Mbit/s lost far more on a single
  lens ([hardware-verification.md § Reported by
  users](../reference/hardware-verification.md#reported-by-users)). On a single lens the halving
  still loses more than no REMB: 2 and 22 packets against 2 at 5 Mbit/s, 388 against 17 at 2.5
  Mbit/s, most of them in the first 2 s. Those runs predate the doubling. No relay was tried.

Which of the rest a station acts on is not known. The counts are
`keyframes_requested`, `reports_sent` and `sender_reports` in
`Station.stats().rtc_live_call`.

### The live call

`rtc/media_call.py` `open_media_call` **[app]**: a kind-6 CALL on the station's
logged-in signaling client (with the [server failover](#server-failover)), its channel 0
whatever the camera (as every CALL's, in the call and in its `account` hash: only the
live open names the camera), with a fresh `sdp_info` (data-channel flag 1, though the call
opens no data channel; a HomeBase 3 repeats it in its answer **[verified]**); the
device's answer gives its ICE credentials. The key and IV of the in-frame layer are
those of the client's own `sdp_info`, a non-empty `crypto_key` / `crypto_iv` of the
answer over them, each on its own, checked before ICE gathers (a key or IV the in-frame
layer cannot take raises `ProtocolError` with no candidate sent). The call takes its key
with the answer, as the eufy app does **[app]**: a device INFO changes neither, also one
that carries `sdp`, `crypto_key` or `crypto_iv` (one DEBUG line per 5 minutes per
station names those fields). ICE runs as the controlled side, candidates going both ways
as INFO `{"candidate": ...}` (at most 16 of the device's taken; each of the client's
sent again until the station's 200 with its packet counter, first after 500 ms, then 50 ms later
each time, at most 18 times: the app repeats for 17 s from the CALL on; a new one starts
the times over here; its relay candidate only when no direct path answers: [Direct or
relayed](#direct-or-relayed)), within 20 s or `DeviceTimeoutError`. A refusal, an answer
that does not decode or ICE that does not connect hangs the call up and closes the
connection before the error is raised. `MediaCall.stream` is the live view
(`rtc/live_stream.py` `RtcLiveStream`), with the surface of a P2P live stream: iterate
it for `MediaFrame`s from the first keyframe on; RTCP packets go to the caller's command
channel and the [feedback](#feedback-app); `aclose` (or leaving `async with`) runs the
caller's live stop, then hangs the call up and closes the connection, once, a failed
stop logged rather than raised. It raises `DeviceTimeoutError` when no media (a packet
of payload type 97, 99, 111, 125, 45 or 47; the stream heartbeat is none) arrives within
20 s of the successful open, `ProtocolError` when media arrives but no keyframe decodes in
that time, `CommunicationError` when the connection is lost or the device hangs up (after the
frames already queued), and ends after 10 s without a video frame; a reader that lets
250 video frames pile up loses video to the next keyframe. Users report a picture behind a
HomeBase 3, a T9000 and a T8N00 ([Open](#open)).

## Live view **[app]**

A device the eufy app streams over WebRTC behind a P2P station (a HomeBase 3 or T8025
in its WebRTC firmware window, see [media.md § WebRTC or
P2P](media.md#webrtc-or-p2p-declared-eufy-app)) is opened by `Station.async_open_live`
on a live call when the consumer opts in (`EufySecurity(..., rtc=True)` and the `rtc`
extra; `rtc/live_call.py` `RtcLiveOpener`):

- **Signaling**: the station's own WebRTC identity (its device-list entry), one logged-in
  client per station shared by its live calls (signed in as in [Session](#session) step 1),
  closed with the last stream. An open waits at most 60 s for that client, its own sign-in
  or re-login and those of the opens ahead together, else `DeviceTimeoutError` (the
  library's own bound; a session's sign-in has none beyond its LOGIN retries). Not counted
  is the time the streams take to end that its own re-login hangs up first: up to 64 s when
  their TURN server does not answer. An open behind that one counts it, and so does an open
  that starts again on a new login (below). The CALL, which wakes a battery camera, comes
  after the sign-in.
  The live CALL takes the [server failover](#server-failover)
  over the servers the station's live calls learnt, and one the station leaves unanswered
  for 10 s is [placed anew](#unanswered-call). When another open replaces the signaling
  client under an open that still waits for the station (a lost socket, the reset after a
  480), or logs it in again just as that open's next CALL is due, the waiting open starts
  again on the new login: once, and within what is left of its 60 s answer timeout. A
  second such change raises `SignalingError`. A live CALL refused with **480** raises
  `CallRefusedError` to its open and, as the eufy app hangs up every call of the login on a
  480, ends the other open streams on that client with `CommunicationError` (no live stop,
  also for a stream that already failed unread, whose reader gets its own error; their
  calls end locally). The data call the live view places beside the live calls (below)
  shares their client and is refused and ended with them. The client stays open, and the
  next open first ends any stream opened on it since, then logs it in again at the data
  call's pace ([Session](#session): at once on the same socket unless the live calls' last
  re-login began less than 9 s before, else a reset 9 s after it), with one reset at most:
  a reset that fails (its socket, or its login refused or unanswered within 9 s) raises its
  failure to that open (`DeviceTimeoutError`, `SignalingError` or `ProtocolError`;
  `OSError` for the socket) and drops the client, so the open after it signs in. That open
  waits at most about 18 s for the re-login (9 s, then one login of at most 9 s), and the
  opens of the station behind it wait for it. With no stream on it and no open for 9 s, the
  marked client closes; the next open then signs in, still at least 9 s after the last
  re-login began. The eufy app then restarts the hung-up calls by itself; the library
  leaves the reopen to the consumer. Closing the station (or the client) cancels a live
  open under way, ends the open streams without the live stop (their calls end) and closes
  the signaling.
- **Open and stop**: the device's own handler's `open_live_stream` and
  `close_live_stream`, as run under the WebRTC player's input (stream type 2, `extValue`
  1000, the view's fields and view mode, no media key, the message id, counted per
  station from 1 to 255, then 1). The view is the layout the app's live page opens in for
  either transport, built as on P2P from the lens list the station holds (every lens
  stacked when the device lists lenses, else the fixed lens; `lens_view` picks another;
  [media.md § Multi-camera open](media.md#multi-camera-open-13501003-with-the-view)).
  Which products send both over WebRTC, in which form the library builds them and the
  call the handler marks each with (`rtcSendRoute`: 1 the live call, 0 the data channel),
  is generated data (`scripts/gen_live_open.py`: `LIVE_OPEN_RTC`, `LIVE_STOP_RTC`,
  `LIVE_ROUTE_RTC`): where the handler sends a form the library does not build, the
  device keeps its `UNKNOWN` grade and its refusal. A command a handler builds for WebRTC
  without naming a call is marked 0, as the app reads it. A 1350/1003 open repeats the
  `msg_id` of its `payload`, when it is not 0, as the last field of the command object,
  on every station and on either call; the 1700 open and the stops have none **[app]**,
  not tested on hardware. The forms of the open:

  | form | sent by | body |
  |---|---|---|
  | multi-camera (`nvr`) | most products | the 1350/1003 command object of [media.md § Multi-camera open](media.md#multi-camera-open-13501003-with-the-view) |
  | multi-camera naming the lens (`nvr_lens`) | T8172, T8172E and T8174, behind a station or on their own; T8115 behind a T9000 or T8N00 | the same, with `camera_type` 1 in a view of the moving lens alone |
  | station (`station_rtc`) | 34 products behind a T9000, T8N00, T7000 or T8040, among them the T8160, T8416 and T8417 | the 1350/1003 command object of the [station open](media.md#which-open-a-device-gets-declared) (`mValueStrSub` included). Its `payload` is `streamtype` 2, `camera_type` and `entrytype` 0, `accountId`, the parsed `chn_list`, then the player's other fields as given: `ClientOS`, `extValue`, `audio_chn`, `stitch_mode`, `station_video_type`, `pip_cord` (text), `view_mode`, `msg_id` |
  | 1700/1000 (`single_rtc`) | T8223 and T8224 behind a T8030 or T8025; T8170, T8223 and T8224 on their own | `{"commandType":1000,"data":{...}}` with `extValue` 1000, `streamtype` 2 and no `encryptkey` |

  Behind a T9000 and a T8N00 the table holds the open and stop of every product with a
  live open; behind a T7000 and a T8040 of every one but the T8115, whose handler builds
  the open of a camera on its own there: its live view stays refused, with that reason.
  Under `SINGLE` it holds the open and stop of every product the app reaches over
  WebRTC as its own station: `single_rtc` for the T8170, T8223 and T8224, a multi-camera
  open for the T8172, T8172E, T8174, T8180, T8215, T8217, T8404, T8532, T85M1 and T8L60,
  a bare 1004 as the stop of all. Declared; users report a picture behind a T9000 and a
  T8N00, none yet from a device on its own ([Behind a WebRTC-only
  station](#behind-a-webrtc-only-station-app)).
- **Which call carries each command** (`devices/rtc_routes.py`): the app's command sender
  decides per command and per station (the RTC client), from the handler's mark:

  | command | live call | else |
  |---|---|---|
  | 1350, `cmd` 1003 or 1004 | marked, or a T8030, T8N00, T9000, T7000, T8040 station or one of the solo stations below | data call |
  | other 1350 | marked | data call |
  | 1700, sub-command 1000 to 1002 | marked, or a station that takes live commands there: T8030 above firmware 3742, T8223 above 3375, T8224 above 3475 (the version's digits read as one number) | data call |
  | 1700, sub-command 6001 (event playback) | marked, or a T8N00, T9000 or T7000 station | data call |
  | other 1700 | never | data call |
  | bare 1004 | marked, or a solo station: T8180, T8172, T8215, T8170, T86C1, T8174, T8L60, T8217, T8404, and T8223/T8224 at the firmware from which they seal commands | data call |

  So a T8223 or T8224 behind a HomeBase 3 (in its WebRTC window, from 3.7.4.3) opens on
  the live call and stops on the data call; behind a T8025 both ride the data call. Every
  other product the table lists sends both on the live call.
- **Data call**: a private kind-5 (`priv1`) CALL to the station (channel 0) on the live
  calls' signaling client, with the same server failover; the answer, the `file_candidate`
  exchange, ICE and the KCP data channel as a WebRTC station's [Session](#session) runs
  them (`rtc/data_call.py`). It is placed before the live call when a stream's open or
  stop needs it, shared by the streams that need it, placed again by the next open that
  needs it when it ended (the station hung up, its data channel or ICE failed), never by a
  stop, and hung up when the last of those streams closed, with the signaling client, or
  at the station's close. A command on it is a COMMAND message: the XZYH frame below (same
  subheader, sealed under the data call's key where the station seals commands; a
  body-less one clear), answered by the station's acknowledgement on the COMMAND channel:
  an XZYH frame of the command's type whose body starts with the `int32le` result, read in
  clear; a negative one refuses, any other is success **[app]**, a positive one logged at
  INFO once per command type of the call. A refused data call fails the open that placed it
  before any live call; a 480 there marks the client as a live call's does.
- **Which command an answer is for** (`rtc/answers.py`): an answer names no send, only the
  type, and answers come in the order of the sends. One that comes while an earlier send of
  its type may still be answered (20 s from that send) counts as that send's although nobody
  waits for it any more, and does not confirm a later talkback start or stop. Whether it was
  a late answer or the first one never came cannot be told, so the later sends then keep no
  more time than the ones before them had: talkback commands get their own answers again
  once 20 s have passed since the last command of the type the device left unanswered,
  however many were sent meanwhile. What a late answer can still confirm is a later command
  of its type, when it comes more than 20 s after its own send, or more than 20 s after an
  earlier send that had no answer in time either (a device that takes longer than the 4 s
  wait each time). A live open or stop takes the next answer of its type, whichever send it
  is for, so one unanswered command does not fail the next; an open on the session's data
  link first waits, at most 4 s, for the stop of a talk that a lost live view left, which
  would take the open's answer while it waits for its own. The session's data link of a
  WebRTC-only station does the same, and so do the talkback commands on a live call. There a
  live open or stop of the same type (1700) keeps its own 10 s (next), so behind an
  unanswered one 10 s take the place of the 20 above: a late talkback answer can confirm a
  later talkback command once 10 s have passed since that open or stop.
- **Command route** (live call): each command is an XZYH frame, subheader
  `01 00 <channel> 00 <stream> 00`, sealed under the live call's media key
  ([Command encryption](#command-encryption)) where the station seals commands at its
  firmware (`commands_encrypted`, [Inputs](#inputs): a T8025 never does; a body-less
  command goes clear on every station). Header byte 0x0e (`<stream>`) is 0 on every
  command but a 1700 live open, where it is the signaling client's stream number: 10 on
  its first open, one more on each, 10 again after 251, taken as the open goes out (an
  open that fails before it sends takes none); a new client starts at 10 (the data call's
  commands carry it the same way). The frame goes as one DATA frame of the
  [command channel](#command-channel) in an `ANKE`/30 RTCP APP packet with the client's
  audio SSRC, raw over the call's ICE. The device acknowledges the DATA frame and answers
  with a DATA frame of its own: an XZYH frame of the command's type whose body starts with
  the `int32le` result (an empty body 0), read in clear whatever its header says, as the
  eufy app reads it. Only that answer completes a command; a live open on the live call has
  two more rules, below. An answer names no send, so one that comes within 10 s of a send
  nobody waits for any more counts as that send's, not as a later command's, and the later
  sends keep no more time than the ones before them had. A HomeBase 3 acknowledges the DATA
  and answers a live open as DATA **[verified]**; opens that succeed are reported by users,
  who see the picture.
- **Success and second send** (an open on the live call) **[app]**: the open succeeds on the
  answer 0 or on the call's first picture, whichever comes first; with a picture the answer
  no longer counts, a refusal included. The app looks for either once a second, ten times;
  with neither it waits 1 s and sends the same open again (the same message id; a 1700 open
  takes the next stream number) while the view is wanted and less than 20 s passed since the
  request. So does the library, at 11 s, with the 20 s counted from the first send and as the
  bound of the whole open (library choice: the app counts them from before the call connects
  and looks for an answer to the second send for its full 10 s). Then `DeviceTimeoutError`; a
  refusal raises the typed command error (`CommandRejectedError`) at once, a lost connection
  `CommunicationError`; the call ends without a stop. Frames that arrive before the open is
  settled are kept for the reader. An open on the data call succeeds on its answer only,
  within 15 s (the handler's open timeout), and is sent once.
- **Stream**: returned once the open succeeded (`RtcLiveStream`, a `LiveStream` as the
  P2P `MediaStream` is). Closing it sends the stop on its call while the connection is
  still read, waits at most 5 s for its answer (a library bound), then
  ends the call (no HANGUP: a private call). A stop on the data call goes
  only on a data call still up: when it ended, no stop is sent (DEBUG
  `RTC live stop on channel <n> not sent: the data call is not up`).
  That is a library bound: the close never places a data call, so it
  stays within the stop's 5 s, and the station then ends the camera's stream only when
  it drops the ended live call. The in-frame layer is on for a T8030, T8025, T8223 or
  T8224 station whatever the firmware, as the app's player decides it. The app's rule
  for the rest **[app]**: a T9000 from firmware 4.1.0.0, a T8N00 1.0.8.9-1.1.9.9 and
  from 1.2.0.9, a T8172 from 1.0.2.1, any other station always. The library follows it
  for a station reached only over WebRTC (`rtc/station_live.py` `seals_frames`); behind
  any other P2P station it reads the frames as clear.

Not established: whether a T8025 wants the 1700 open on a second private data call (the app
has a second-channel write for a 1700 open on the data channel; the library sends it on the
one data call). `wait`, `preset` and the media key of `async_open_live` do not apply to a
live call (`preset` raises `UnsupportedError`).
A live image (`ImageSource.LIVE`) comes from the live call. With a live view open on that
camera, it is the next keyframe of the newest such view, as the app takes its snapshot
from the open live player (no second call; the view runs on). Without one, the library
opens a call for the image, takes a fresh keyframe and ends the call, as for a P2P live
image (it wakes a battery camera). A live image never places a call beside a live view of
that camera, as the app takes its snapshot from the one player it runs per camera: an
image asked while a view's call opens waits for it and takes its keyframe there; a view
asked while an image's own call runs opens after that call ends (waited for at most
`RTC_IMAGE_CALL_WAIT`, 310 s, then `DeviceTimeoutError`); a view that ends before its
keyframe, closed or hung up, leaves the image to the next choice (another open view, else
its own call). The library bounds the image (`DeviceTimeoutError` past each bound): its
own call gets `RTC_IMAGE_CALL_TIMEOUT` (290 s) from its start to its keyframe, above the
sum of its steps' bounds (the sign-in of at most 60 s or the re-login after a 480
of at most 18 s, the station's data call and the live call at 60 s answer, 5 s candidate
gather and 20 s ICE each, the data call's 8 s for its first message, the 20 s open, the
20 s first frame and the fresh-keyframe window), and cuts what has no short bound of its
own (the owner id's cloud read, the end of the live views a re-login hangs up, another
open's data call, a second data call the open places when the first one ended before it);
its live stop follows (5 s at most). The whole image gets
`RTC_LIVE_IMAGE_TIMEOUT` (580 s): one wait for a view still opening, one keyframe tap on
an open view and the own call with its stop, each at its own bound, so views that keep
ending before their keyframe end it too. The hang-up after a bound is local, except that
closing a TURN allocation on an unreachable TURN server can take 30 s and more; the
image's call ends only once its connection is closed, so a view waiting for it can then
raise after `RTC_IMAGE_CALL_WAIT` although the call ends later. A live snapshot
(`async_snapshot` without a recording) of such a camera is the same keyframe, as the app's
live player takes its snapshot from the call. The eufy app runs one WebRTC live player per
station (opening one releases the previous) **[app]**, so it places no two live calls to
one station at once; whether a station accepts more than one is not measured. Two live
views of one camera still place two calls. A live call's frames carry no picture size, so
that image has no `width` or `height`, and `full_resolution` does not apply.

### Behind a WebRTC-only station **[app]**

A camera behind a station the eufy app reaches only over WebRTC (T9000, T8N00, T7000,
T8040), and a device the app reaches that way as its own station (a T8223 on Wi-Fi, say;
the list is in [media.md § WebRTC or P2P](media.md#webrtc-or-p2p-declared-eufy-app)),
opens its live view, live image and live snapshot on a live call beside the station's data
call (`rtc/station_live.py` `StationLiveOpener`). Declared; users report pictures
behind a T9000, whose data call stayed up beside the views, and behind a T8N00
([hardware-verification.md § Reported by
users](../reference/hardware-verification.md#reported-by-users)). A live call placed and hung
up beside the data call of a HomeBase 3, without a live open, left that call and its login
alone. The open, the stop, the call each command rides and the stream
are those above; these points differ:

- **One login.** The live CALL goes out on the signaling client of the station's
  [Session](#session), with its server pool and re-login pace; there is no second login. An
  open connects the station's session first when it is down. A command the rule puts on the
  data call goes on the session's data link and waits for the station's acknowledgement:
  the open and stop of a T8223 on its own up to firmware 3.3.7.5 and of a T8224 up
  to 3.4.7.5. Every other open and stop listed for these stations rides the live call.
- **A device reached on demand** keeps its login from before the live open to the
  end of the call (`RtcLink.share_login`): its keep-alive window, 0 s on a T8170,
  T8215, T8223 and T8224, counts from there. A data call lost meanwhile is placed
  again, and the login ends with the live call when no command took that one up.
  The window's hold is a library rule.
- **A data call placed again** under a live view is taken up by the next command, the
  live stop included. A stop sends nothing while that call is still down (its 5 s cover
  taking the call up too); an open that rides the data call waits for it, at most 60 s,
  and fails at once when the live call ends meanwhile.
- **A firmware update across the WebRTC bound** (a T8170 at 3.4.0.0, a T8532 or
  T85M1 at 2.0.0.0, either way) leaves a station already built on its link. A device
  on its own then has no live view, live image or live snapshot until the client
  is built again: `live_route` reads `NONE`, `live_support` is `UNKNOWN` with that
  reason, and an open raises `UnsupportedError` before anything is sent.
- **One picture of several cameras.** A station whose model declares
  `support_multiple_live_stream` (T8N00, T9000, T7000, T8040) has a multi-camera page in the
  app: one live call whose open names up to three cameras in `chn_list`, one entry each, with
  `stitch_mode` 6. `Station.async_open_live_grid` sends the station's own open and stop
  (`rtc_live_open` of its product code), whatever cameras it names, with `audio_chn` -1 and no
  `view_mode`. As the app's page belongs to no camera, the open names channel 20, in the
  command and in its header, and the stop channel 0; no talkback opens on it. A
  T8N00 also takes `stitch_mode` 2 (2x2), 3 (3x3) and 4 (4x4) for up to 16 cameras; reported
  by a user, not verified ([hardware-verification.md § Reported by
  users](../reference/hardware-verification.md#reported-by-users)). The library offers those
  layouts on a T8N00 only, and the app's on the other three (declared).
- **One live call at a time**, as the app has one slot for it. A live view asked while another
  one is open or opening there raises `LiveCallBusyError` (a `DeviceBusyError`) at once and
  leaves the open one alone, for the same camera too: several viewers read one stream. A live
  image or snapshot behind another camera's open view raises the same error; of the view's own
  camera it is that view's next keyframe. Images of several cameras take turns, each inside
  its `RTC_LIVE_IMAGE_TIMEOUT`. A view asked while an image's call runs opens after that call
  (at most `RTC_IMAGE_CALL_WAIT`), before the images that wait. Which camera goes first is a
  library choice. The next call may start once the last one is hung up; it does not wait for
  the release of its TURN allocation. An open that was cancelled or failed, in its live call
  or in connecting the station for it, refuses nobody: the next view, or the next image or
  snapshot of any camera, waits until that open has closed its connection (within the same
  bounds) and then places its call. One view waits at a time; it counts as opening, so a second
  one is refused at once, as it is while an open waits for a data call that was lost and is
  placed again.
- **What ends which call**:

  | event | live call | data link | login |
  |---|---|---|---|
  | 480 to either call, to its CALL or once it is up | ends | ends | logs in again at the pace of [Session](#session), at another server when that one takes no login; the data call is placed anew |
  | 486 or another code, no answer, the station's hang-up, a lost or silent live connection, a refused open, a close, a cancel | ends | stays | stays |
  | no 100 for the live CALL | placed again on the next server | stays | moves to that server |
  | that move's login fails or takes more than 9 s, also after a cancel of the open | ends | ends | a new sign-in on a new socket, at another server |
  | the data call ends by itself (hang-up, silence, lost connection) | stays | the session places it again | stays |
  | the signaling socket fails, the station's session closes | ends | ends | ends |

  A live view ended from outside gets `CommunicationError` and sends no stop. After a lost
  data link the station reads as after any other loss, and comes back by itself. A live open
  cancelled during a server move leaves the move's login to finish, as the data call needs it;
  the next live open waits for it.

Not ported: after a server move the app tells the calls that stay the client's new contact.
Which event starts the app's live call, and how the app ends it after a stop, are not
established; the library calls when a view is asked and ends the call after the stop.
To a T8223 below firmware 3.3.2.0 and a T8224 below 3.4.2.0 the app's CALL carries
no `sdp_info`; the library sends one on every CALL, so whether such a device answers
it is not known.

### Talkback **[app]**

A live call carries the client's own audio too (`rtc/talkback.py` `RtcTalkback`;
`RtcLiveStream.async_talkback`). Offered, mode and commands are those of [media.md §
Talkback](media.md#talkback-declared-eufy-app). Declared, not verified on hardware.

- **Commands**: the handler's start, then audio, then the audio ends, then the stop, each on
  the call the command rule names (`devices.talkback.talk_call`). The bare 1005 and 1006
  (`u32le` camera channel) ride the data call at every station, as no handler marks one for
  the live call. The 1700 forms (`commandType` 1001 and 1002) ride the live call where the
  station takes live commands there, else the data call. Header byte 0x0c is the camera's
  channel, 0x0e is 0.
- **One talk per camera**: over all live views of a station a camera takes one talk at a
  time (library rule; P2P has no such rule: there the speaker belongs to the live view's
  session, and a second view of the camera can run on a session of its own). A talk on
  another view raises `DeviceBusyError` before anything is sent. The camera is free again
  once the talk's stop was answered or failed (its exit, the 60 s limit, a closed view or a
  lost live connection, which ends the talk at once; a stop that rides the lost live call
  itself, on a T8223 or T8224 on its own from firmware 3.3.7.6 or 3.4.7.6, cannot arrive,
  and the camera is free when its 4 s are over), or when no stop can follow (a refused login
  ended the view). Another camera behind the station can be talked to meanwhile.
- **A device on its own** ([Behind a WebRTC-only
  station](#behind-a-webrtc-only-station-app)) takes talkback as a camera behind such a
  station does, both commands in the 1700 form: the T8172, T8172E, T8174, T8180, T8215,
  T8217, T8404 and T8L60, the T8170 and T8170E from firmware 3.4.0.0 (push-to-talk, full
  duplex from 3.4.3.0; not a unit whose serial has a 2 as its 7th character, which stays on
  P2P) and the T8532 and T85M1 from 2.0.0.0 on the session's data link, and the T8223 and
  T8224 there too up to firmware 3.3.7.5 and 3.4.7.5, on the live call from 3.3.7.6 and
  3.4.7.6. On the live call the live open is a 1700 as well: while an open the device did
  not answer (a picture came all the same) is less than 10 s old, a press can fail with
  `DeviceTimeoutError`; a press after that works.
- **Data call of a talk**: behind a WebRTC-only station the session's data link. Behind a
  HomeBase 3 or T8025 the first talk of a live view places the station's data call when none
  is up, and the view holds it until it closes, so a later talk starts at once; one that
  ended meanwhile is placed again by the next talk. When it ends during a talk, the audio
  goes on (it rides the live call) and the stop goes on the data call that is up by then:
  one another view placed, or, behind a WebRTC-only station and on a device on its own, the
  one the session brought back by itself. With none up no stop is sent, as with a live stop,
  and the talk's exit raises `CommunicationError` (also when the call ends before the stop's
  answer, so the camera may not have got it). In the app the data call stays up for as long
  as the station is in use, and a command waits up to 20 s for it **[app]**; a talk waits as
  long (`TALK_DATA_CALL_TIMEOUT`), then raises `DeviceTimeoutError`; a view closed or lost
  meanwhile ends the wait at once with `UnsupportedError`. A 480 to that CALL is handled as
  one to a live open's: every open view on the login ends, the talk's own included, and the
  next open logs in again.
- **RTP**: payload type 111 on the client's audio SSRC (its `sdp_info`), a 12-byte header with
  no extension, the marker on the first packet of the call only, one packet per frame. The
  clock runs at 16 kHz, although the received audio of the same payload type runs at 48 kHz. A
  packet's time is that of the 10 ms block that completed its frame, so steps are 960 or 1120,
  1024 on average. Sequence and clock go on from one talk to the next; the clock also counts
  the pause.
- **Payload**: one AAC-LC frame, 16 kHz mono, 1024 samples, 32 kbit/s, behind a 7-byte ADTS
  header `FF F1 60 40 …` (MPEG-4 id, where the P2P frames say MPEG-2), in both modes
  (`RTC_FORMAT`). Where the call's frames are sealed, the whole payload is sealed under the
  same key and IV as received audio, the tag behind it and no trailer.
- **Live audio**: the app answers AAC-ELD with AAC-ELD, which the library cannot encode, so
  a talk is refused on a live view whose latest audio was AAC-ELD: a camera that sends it
  cannot be talked to while its microphone is on. Which cameras send it is not established;
  the packet rate reported for a T8215 (about 33 a second) is that of AAC-ELD frames, so it
  probably does. No live audio is needed, so a view opened with the microphone off should
  take a talk (not verified).
- **Outside a talk** no audio is sent: no silence, no comfort noise.
- **Difference from the app**: on the live call the app speaks without waiting for the
  answer to its start and ignores a refusal. The library waits up to 4 s after the start
  left (the wait for the data call comes before it): no answer raises `DeviceTimeoutError`,
  a refusal `CommandRejectedError` (-114 `TalkbackBusyError`), and no audio is sent. Only
  the start's own answer counts, so presses after an unanswered start can fail too until
  20 s after the last start the device left unanswered ([which command an answer is
  for](#media-plane)).
- **Not ported**: AAC-ELD, and sender reports on the client's audio.

An answered start and packets that left do not show that the device played them. The end of
a talk is logged (INFO) with the packets and bytes sent and whether an RTCP report of the
device named a packet of this talk as received; a report on an earlier talk, or one with
number 0, does not count, and a short talk can end before the first report. Closing the live
view ends a talk first, with one stop.

## Command encryption

`rtc/command.py` **[app]**. Commands and the station's notifications are AES-128-GCM with
the AAD `eufy security` under the call's media key (`media_key`): the call key read as a C
string (up to its first NUL), its first 16 bytes, a shorter one padded with zero bytes
**[app]**. The client makes the call key: it is the content key of the `sdp_info` in its
own CALL (kind 5 and kind 6), unless the CALL answer carries a `crypto_key` that is
non-empty up to its first NUL, which replaces it; the in-frame IV of a live call is
likewise the IV of the client's CALL, replaced by `crypto_iv` by the same rule, decided
apart from the key (`CallAnswer.call_key`, `call_iv`) **[app]**. The content key and IV of
the answer's own `sdp_info` are not used **[app]**. Any other JSON value of either field
counts as absent. A text that does not encode as UTF-8 (a lone surrogate escape) fails the
answer with `ProtocolError`, as the eufy app's JSON parser fails such a message, and as an
unreadable `sdp_info` does. A call key that is empty up to its first NUL keeps the call,
as in the eufy app: a command to be sealed under it fails with `ProtocolError` before it
is sent (the app seals none under an empty key), a station that takes commands clear is
served, and a sealed notification does not open. A HomeBase 3's CALL 200 carries neither
field **[verified]**, so its calls take the client's own key (which its answer to a kind-5
call repeats **[verified]**); an answer that carries a `crypto_key`, or an `sdp_info` key
other than the client's, has not been seen on hardware. A device INFO changes no key on
either call kind, as in the eufy app: the call takes its key with the answer (the
session's stats name what such an INFO carried on the data call; [live
call](#media-plane)). A command is the XZYH frame with header byte 0x0a set to 10, byte
0x0d to 1 and the length to the new body, the body replaced by `tag[16] | iv[12] | u32
counter | ciphertext`; the counter counts the call's commands and is not authenticated. A
command without a body is not sealed: its 16-byte header goes alone, in clear. A
notification carries `tag | iv | ciphertext` after its frame header; the station's
acknowledgement of a command is not encrypted. A HomeBase 3 acknowledges a query sealed
under the call key with code 0 in a clear 132-byte body, header byte 0x0a 1; one that does
not open under the call key it refuses with a clear `int32` code, header byte 0x0a 10: -104
for the parameter query, -5 for a 1350 query **[verified]**. A notification that the
call's key does not open is tried with the key of the station's last call before it
whose key was not empty **[app]**; commands go under the call's own key only.

## Command channel

Commands travel in RTCP APP packets. The client's carry the name `ANKE`, subtype 30, a
station's the name `AZWC`, subtype 0 **[app]**; a HomeBase 3 acknowledges the client's
packets under either name and sends its own as `AZWC` **[verified]**. They are sent raw over
ICE (plain RTCP, as every packet of a live call: [No SRTP](#media-plane)) with the client's
audio SSRC. Inside each packet is a frame of a small reliable protocol
(`rtc/rtcp_channel.py`), all fields little-endian:

| offset | size | field |
|---|---|---|
| 0 | 4 | magic `0x12345678` |
| 4 | 4 | sequence number |
| 8 | 1 | type: 1 DATA, 2 ACK, 4 heartbeat, 8 MTU request, 9 MTU response |
| 12 | 4 | body length |
| 16 | 4 | checksum: byte sum of bytes 0-15 and the body (not checked for 8 and 9) |
| 20 | n | body |

A DATA frame is acknowledged with an ACK of its sequence number and delivered once (the
last 1000 sequence numbers are remembered); an unacknowledged DATA is sent again after
100, 200 and 500 ms, five resends at most; an MTU request is answered with an MTU
response of 34 bytes whatever its own size (its sequence number, a zero checksum and the
first 14 bytes of its body; no station has been seen sending one); a heartbeat (sequence
0) goes out at once and then every second **[app]**. A HomeBase 3 acknowledges the
client's DATA and sends its own replies as DATA **[verified]**. The client keeps at most
256 unread DATA bodies (a newer one is dropped unacknowledged, so the device sends it
again) and runs at most 64 tasks for resends and answers (an inbound frame that needs
another is dropped).

## Data channel

The media of a kind-5 call is a KCP connection over its own ICE connection, on which the
device is the ICE-controlling side **[verified]**. KCP runs with nodelay, fast resend after
2, no congestion window and MTU 1200 **[verified]** (`rtc/data_channel.py`, over the KCP
port in `rtc/_ikcp.py`, MIT). With a kcp_type-2 peer the channel carries two KCP streams,
each with its own sequence numbers and acknowledgements, and every datagram starts with a
32-byte prefix `u32 stream | u32 1 | 24 zero`:

| stream (= KCP conv) | window | carries |
|---|---|---|
| 1 | 512 | commands and the client's heartbeat; back: the station's receipts **[verified]** |
| 3 | 2048 | from the station: its parameters, the storage answer and its heartbeat **[verified]**; other command results, events and file data **[app]** |

The client reads and acknowledges both. A station sends what is not acknowledged again
and again **[verified]**. With a kcp_type-1 peer both sides send bare segments of one
stream, conv 1 **[app]**. The device's answer decides: byte 2, bit 0 of its `sdp_info` is
set for kcp_type 2. Inside KCP every message starts with a link header, which has 24 bytes
with kcp_type 2 and the older 20 bytes with kcp_type 1, for commands and heartbeats alike,
both ways **[app]**; the client reads either:

| offset | size | field (24-byte header; 20-byte older header) |
|---|---|---|
| 0 | u16 | version, 9 |
| 2 | u16 | header length, 24 (20) |
| 4 | u32 | payload length (u16 in the older header) |
| 8 (6) | u8 | 1 |
| 12 (8) | u32 | time in seconds |
| 16 (12) | u8 | message type: 1 command, 2 file data, 3 notification, 4 playback, 0x63 the station's heartbeat; 6, 7 and 0x62 below |
| 20 (16) | u32 | sequence number |

The eufy app also reads messages of types 7 and 0x62, each into a buffer of its own, and
sends data of type 6 **[app]**; what they carry is not known. The client reads types 1 and
3, sends type 1 only, and ignores the others (logged at DEBUG once per 5 minutes and type,
except the heartbeat).

The payload is an XZYH frame (the station's heartbeat: 8 bytes, below). KCP
carries a message in at most 127 segments, so a
message with its link header is at most 149,352 bytes at MTU 1200, and a payload behind
the older header at most 65,535 bytes; the client refuses a longer one before sending.
The device puts a 20-byte outer head before its messages (`u32 0x585a5948 | u32 flags |
u32 length | u32 CRC32 | u32 offset`), the client sends none. The eufy app requires it: it
drops a message without one, or whose length or CRC32 does not match **[app]**. The client
is more lenient: it takes a message without the head too, and does not check the CRC32.
KCP, the 24-byte header both ways and the outer head are **[verified]**, kcp_type 1 is
not. A HomeBase 3 acknowledges a command on this channel with a clear frame of the
command's type, an `int32le` code first (0, or negative for a command it cannot open)
**[verified]**. The client keeps at most 256 unread messages; when KCP has sent a segment
20 times without an acknowledgement (fast resends not counted; the peer went away) the
channel ends with `CommunicationError`. The eufy app can also run this channel over QUIC,
chosen per call as [Session](#session) says **[app]**; only KCP is implemented.

**Frames across messages.** The payloads of the station's command messages form one byte
stream, those of its notifications another, and frames are read from the stream, not from
the message: a frame may span several messages, and one message may hold several frames, or
the end of one and the start of the next (`rtc/frame_stream.py`) **[app]**. The eufy app
cuts its own frames at 120,000 bytes per message; whether and where a station cuts is not
measured. Each new connection starts with empty streams. A frame whose rest does not come
within 20 s is given up with everything behind it **[app]** (the client looks when the next
message of the type comes, and gives up an unfinished header too, which the app waits for
without a limit). At bytes that start no frame the app drops all it holds of that type; the
client goes on at the next frame start behind them. A frame declares at most 8 MiB, the
bound of P2P. The client puts each of its own commands in one message.

**Heartbeat.** The client sends a heartbeat on every data call (a WebRTC station's session,
the data call beside a live view, `diagnose rtc`): a command message (type 1) whose payload
is an empty XZYH frame of type 0x0473, 16 bytes with the subheader zero, never sealed. The
first goes out as the channel comes up, before any command, then one every 0.5 s
(`HEARTBEAT_INTERVAL`) until the channel ends **[app]**. A command replaces none; one is left
out while an earlier message still waits for KCP's window. Heartbeats take their sequence
numbers from the same counter as commands. The app sends them on every data call alike,
those of battery devices included **[app]**.

A channel to a HomeBase 3 on which the client sends nothing is lost 49 to 56 s after it
came up **[verified]**: the client's ICE closes the connection (`RTC ICE connection
closed`), which it does about half a minute after the last answer to its consent checks.
With a heartbeat every 0.5 s an idle channel stayed up for 15 minutes, with one every
second for as long as measured (170 s); one every 45 s did not hold it **[verified]**
(other stations: not measured). It gives the client's heartbeat no answer **[verified]**, so
the client waits for none. Its own heartbeat is a message of type 0x63 with the 8 bytes
`heatbeat` on stream 3, one as the channel comes up and one every 2 s **[verified]**; the
client reads nothing from it. Heartbeats lost in an outage are sent again as soon as the station
acknowledges newer segments, so they hold up no command after it. A frame of type 0x0473 in
the station's command messages is taken as an answer to the heartbeat and dropped: it
acknowledges no command.

A channel whose station falls silent ends, and the client places a new CALL, as in the eufy
app **[app]**: without a message of the station within 8 s of the ICE connection
(`FIRST_MESSAGE_TIMEOUT`), and later without a KCP datagram on either stream for 11 s
(`SILENT_AFTER`). An acknowledgement of the client's heartbeat is such a datagram, so an idle
channel to a station that is there does not end. A command goes out only after the station's
first message **[app]**. Time in which the event loop was held does not count.

## Station link

`rtc/link.py` `RtcLink` is the station session's link (`StationLink`, the role the P2P
link plays for PPPP) for a station the eufy app reaches only over WebRTC **[app]**. The
station session above it (requests, replies, parameters, history, events, the
supervisor) is the same as over P2P; only the link differs:

- **connect**: starts the `RtcSession` and waits for its data channel; while the session
  is reconnecting by itself, waits for that (at most 60 s, a library bound; closing the
  station ends the wait with `StationUnreachableError`). The command
  identity (the station owner's account id and the user name the commands carry) comes
  from the cloud, as for P2P; no P2P keys are loaded. The station's P2P id is taken as
  given (the eufy app's WebRTC path passes it on as a string; the P2P form check of
  [p2p-transport.md](p2p-transport.md) does not apply).
- **lifetime**: the eufy app holds no WebRTC link while it is in the background. After a
  command it keeps a device's link alive for a window only on the products of its
  keep-alive list (`devices.app_models.APP_PERIOD_PING`; among the WebRTC stations the
  T8172, T8172E, T8174, T8180, T8217, T8404, T8532, T85M1 and T8L60): the model's declared
  `p2p_ping_timeout` (60 s on the T8174, T8180, T8532 and T85M1), else 300 s, the app's
  default. The link of any other product it lets drop after the command **[app]**. A
  station the library holds (the T9000, T8N00, T7000, T8040 and a mains T8404) keeps its
  link up and the session reconnects by itself. A battery camera, doorbell or lock on
  its own (the T8532 and T85M1 among them) is reached on demand, by the rule of a P2P
  station (`reached_on_demand`, `Station.connects_on_demand`): the link comes up for an
  operation and closes after the model's window idle
  (`devices.model_settings.keepalive_window`); on a product off the keep-alive list (the
  T8170, T8215, T8223 and T8224) it closes at the session's first idle check after the
  operation (within 5 s). An operation lasts until its answer has come, also one the
  session waits for outside the command lock (a still, a recipe's notify, an alarm frame);
  such a wait that ends without its answer counts the idle time from its send. The data
  channel's [heartbeat](#data-channel) is no use of the station: it does not move the window,
  though it can keep a station from ending a silent link before the window is over. A lost
  connection stays down until the next operation instead of reconnecting by itself.
- **commands** go as XZYH frames in COMMAND messages on the data channel (route 0), the
  subheader `01 00 <channel> 00 <flag> 00` (byte 0x0b stays 0), sealed as
  [Command encryption](#command-encryption) says; a command without a body goes clear.
  The station's firmware decides whether a command is sealed (`commands_encrypted`,
  [Inputs](#inputs), read from the newest device list) **[app]**, so
  a station on old firmware is asked in the clear. A firmware the device list does not name
  readably counts as 0 **[app]**: a station with a firmware bound is then asked in the clear
  too. A clear NOTIFY frame changes nothing about it. Once a frame has authenticated under the
  media key, commands are sealed whatever the firmware says, for the link and across
  reconnects, a library rule. A string command (1132, 1215-1217, 1414) carries a 128-byte
  public-key field after its P2P body, zero-filled; a recording's playback (1025) raises
  `UnsupportedError`. The other route, commands carried in RTCP APP packets on the media
  call ([Command channel](#command-channel)), raises `UnsupportedError` on this link: only a
  camera's live view uses it, on its own live call ([Behind a WebRTC-only
  station](#behind-a-webrtc-only-station-app)). Each command is sent once (KCP
  retransmits); the P2P resend of a command with neither a receipt nor an ACK does not
  apply.
- **scalar settings** (the four scalar forms of [commands.md § Frame
  forms](commands.md#frame-forms)): declared (eufy app), not verified on hardware. Each
  goes with frame type = the command id and its P2P body in clear inside the link's seal
  (no ECB, no static key on this link): a station scalar (`ECB_STATION_CMDS`, the 1224
  guard-mode scalar among them) header channel 255, body `u32 value, char[128] owner id`
  (132 bytes); a channel + value command (`ECB_CHANNEL_VALUE_CMDS`) the caller's channel,
  `u32 channel, u32 value, char[128] owner id` (136 bytes); a value command (1249-1252)
  the caller's channel, `u32 value, char[128] owner id`; a channel + value command
  without an owner id (1013, 1202, 1205, 1206) the caller's channel, `u32 channel, u32
  value` (8 bytes). The station's acknowledgement of the command is its result (an empty
  body 0, else its first `int32le`; negative refuses), as the eufy app reads it.
- **guard mode** (T9000, T8N00, T7000, T8040): declared (eufy app), not verified on
  hardware. The arm goes as the 1350 payload with sub-command 1224 (`mode_type`) on the
  data channel, route 0, sealed as the connection's commands are; the result and the mode
  come back as over P2P. The 1224 station scalar (`scalar=True`) goes as **scalar
  settings** above says.
- **storage** (T9000, T8N00, T7000, T8040): declared (eufy app); the 11001 query and its
  answer verified on a HomeBase 3 over WebRTC, not on these stations. The query goes as over
  P2P on the data channel, header channel 255: the 1350 payload with sub-command 1307 and
  the 11001 query, and on a T8040 the 11020 disk list the eufy app asks it ([commands.md §
  Disk list](commands.md#disk-list-1307--11020-declared-app)); the answer comes back as a
  NOTIFY `0x0547` JSON frame on the state channel, as over P2P.
- **header channel**: as over P2P ([p2p-transport.md](p2p-transport.md)) and as the eufy
  app writes it on both links: a 1350 command to the station itself names the session's
  `command_channel` in subheader byte 2 and in its body's `mChannel` (255 on every
  WebRTC-only model, all addressed as stations); a JSON-text frame other than 1204
  and 1271, a string command and an empty-body query carry 255
  (`STATION_HEADER_CHANNEL`); a command to a device names the device's channel.
- **parameter query** (1103): its form is not that of P2P **[app]**: the
  body is `u32 255, u32 933` (`PARAM_QUERY_RTC`; 903 over P2P) and the header channel 0. A
  HomeBase 3 answers both forms alike over WebRTC **[verified]**.
- **inbound**: frames are read [across messages](#data-channel). A COMMAND frame is the
  station's acknowledgement of a command and reaches the session on its request channel
  as it came, never decrypted: an empty body is code 0, any other body's first
  `int32le` is the code; a body of 1 to 3 bytes is no acknowledgement and is dropped. A
  negative code is a refusal, any other is success **[app]**: the busy resend of P2P
  ([commands.md](commands.md), codes 1 to 20) does not apply to a station's code on this
  link. One exception, a library rule: a positive code to an arm sent as a scalar only
  says the station took it, and a mode report or a read-back confirms it ([commands.md §
  Arming](commands.md#arming-1224-verified)). A positive code is logged (`command <type>
  acknowledged with <code>`: at INFO, repeats of a command type within 5 minutes at DEBUG)
  and counted by `"<type>:<code>"` in `commands_answered_positive` of `SessionStats.rtc`
  (at most 64 keys, the rest as `other`).
  On the request channel a frame only settles a command's receipt (or answers a query
  whose reply is the acknowledgement's body, such as the SD-card query 1144): it is
  never read as JSON, a guard-mode report or station state. A NOTIFY frame (station
  state, events, parameter dumps, command results, the storage record) reaches the
  session on its state channel, opened when header byte 0x0a is 10; its body is then
  clear (the link holds no static key, and the eufy app reads it as text once opened).
  A sealed frame is authenticated (`SecurityEvent.authenticated`), a clear one is not,
  and a clear one on a link that has seen an authenticated frame is dropped. Only the
  request channel carries receipts. Before the link's first authenticated frame nothing
  tells a forged clear NOTIFY from a station that sends clear: it is taken unauthenticated,
  and commands go on as the firmware says. A frame that does not
  decode or open, bytes that start no frame (once per message) and a frame given up
  unfinished are counted (`SessionStats.dropped_undecodable`) and dropped, as is one whose
  reading raises (logged as an error, once per 5 minutes and frame type; the connection and
  the frames behind it go on); any other
  message type is ignored. An acknowledgement whose body has the length of the last sealed
  command of its frame type and starts with that command's GCM tag is the command as it
  was sent, which no station acted on: the link counts it (`commands_returned_unopened` in
  `SessionStats.rtc`; the last sealed command of at most 32 frame types is kept) and logs
  it at DEBUG, once per 5 minutes, and a code read off that tag is a failure whatever its
  sign (a library rule, no app counterpart). A clear command that comes back as it was sent
  is a failure too when its first word is a positive code; it is not counted, and one that
  starts with zeros reads as an acknowledgement with code 0. For the scalar arm, whose
  Away is 0, that is a receipt: a mode report or a read-back decides.
- **acknowledgement**: a command counts as delivered once KCP acknowledges every segment
  of its message; that is transport delivery, never success: only the station's
  acknowledgement or result settles a command, as over P2P.
- **loss**: a lost data channel fails the session's waiting requests at once
  (`StationUnreachableError`) and marks the station disconnected; the `RtcSession`
  reconnects on its own schedule, and the session's next connect adopts the new
  connection and reads the parameters again.
- **not applicable**: the link carries no media (`StationSession.carries_media` is
  False): recording download and playback with its 1025 string command, a
  recording's trigger frame and the snapshot trigger raise `UnsupportedError` before
  anything is sent. A camera's live view rides a live call beside the link ([Behind a
  WebRTC-only station](#behind-a-webrtc-only-station-app)), so `Station.image_sources` lists
  `THUMBNAIL` and `LIVE` (the history query and the station's still, 1306 and 1308, are 1350
  commands on the data channel), `THUMBNAIL` alone where no live open is sent;
  the session's P2P fields (host, DID, connect path) read None.
  `SessionStats.connects_by_path` counts its connects under `webrtc`.

The station's parameter dump is asked after link-up, as over P2P; the session waits for
no unasked frame. A device ping (a 1152 NOTIFY) is answered with the client's 1152 scalar,
as over P2P ([commands.md § Device ping](commands.md#device-ping-1152-declared-app)). The
station link is declared from the eufy app. On a HomeBase 3 the parameter dump, the storage
answer and a link held for two minutes are verified; settings, guard mode, history and events
over it, and any station the eufy app reaches only over WebRTC, are not.

## Open

- the live call's media on own hardware: users report a picture from a T8215 and a T8223
  behind a HomeBase 3 and from cameras behind a T9000 and a T8N00
  ([hardware-verification.md § Reported by
  users](../reference/hardware-verification.md#reported-by-users)); other products
  behind a HomeBase 3, a T8025, a T7000, a T8040, a device on its own and a call that is not
  encrypted are not reported;
- the sound of a live call on hardware: users' receive counts show ADTS from a T8223 behind a
  HomeBase 3 and from cameras behind a T9000, and no audio packet of a T8215 that failed to
  open, but no user has reported on the delivered sound. How a T9000 stamps its packets,
  about seven to one frame's time, and whether a T8215 sends AAC-ELD, which is not
  delivered, are not known;
- talkback on hardware: whether a device plays the client's audio, reports it by RTCP, and
  needs sender reports with it;
- rebuilding lost video packets from the forward error correction;
- the feedback on a live call the eufy app sends and the client does not: NACK (a lost packet
  asked for again), a measured bandwidth estimate (its REMB is a fixed value, halved by losses
  and doubled without them), transport-wide congestion control, and receiver reports on the
  audio; which stations act on the feedback the client sends ([Feedback](#feedback-app)) is not
  known, but a T8N00 does on the REMB (reported);
- which form of the frame trailer (with a time, or the channel alone) a device sends; frames
  open with it taken off by the eufy app's rule (reported);
- whether the kind-6 CALL carries a `boot_action`;
- on a live call: what the data-channel flag of the client's `sdp_info` changes, and a
  picture with it set and with command packets named `ANKE` (users' pictures came with the
  flag clear and `AZWC`);
- the station link against hardware: a write and an event over the data channel, which
  stations send their frames clear, whether and where a station cuts a long frame into
  messages, a kcp_type-1 station, a station on firmware that takes commands clear, what
  message types 6, 7 and 0x62 carry, the acknowledgements of stations other than a HomeBase 3;
- the QUIC data channel, and the fields of the `pbsdp` answer other than
  `transport_caps`;
- an answer carrying `crypto_key` or `crypto_iv` on hardware (their format, and which
  stations send them), and whether a HomeBase 3's answer to a kind-6 CALL, or another
  station's to either kind, repeats the client's key and IV;
- the session against a station the eufy app reaches only over WebRTC (a working data channel
  is confirmed with a HomeBase 3 only);
- server failover against hardware, and the app's server-cache terms of the server score
  (see [Server failover](#server-failover)).
