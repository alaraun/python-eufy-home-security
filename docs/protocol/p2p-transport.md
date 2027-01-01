# P2P transport: PPPP, DRW and XZYH

The station speaks PPPP (also known as CS2 Network or PPCS) over UDP. PPPP carries
discovery, the punch, keepalives and DRW chunks. Reassembled DRW chunks form a
per-channel byte stream of XZYH application frames. Nothing at this layer is
encrypted: the crypto is inside XZYH payloads ([session-crypto.md](session-crypto.md)).

Code: `src/eufy_home_security/p2p/pppp.py` (datagrams),
`p2p/transport.py` (socket, discovery, rendezvous connect, keepalive, ACK/retransmit), `p2p/did.py`,
`p2p/xzyh.py` (frames, reassembly).

## PPPP datagram

```
+------+------+-------------+-----------------+
| 0xF1 | type | length u16be| payload[length] |
+------+------+-------------+-----------------+
```

Some keepalives declare length 0 but carry a trailer, so a parser should treat the
payload as whatever follows the 4-byte header, bounded by the declared length when
the length fits.

| type | name | direction | payload | status |
|---|---|---|---|---|
| `0x30` | LAN_SEARCH | client → station :32108 (unicast or broadcast) | none | **[verified]** |
| `0x41` | PUNCH_PKT | both | 20-byte DID struct | **[verified]** |
| `0x42` | P2P_RDY | station → client | DID struct | **[verified]**, often skipped on the LAN |
| `0x43` | TRY_LAN_TCP | station → client, after P2P_RDY | | **[verified]** seen from a standalone camera; ignored |
| `0xD0` | DRW | both | DRW sub-header + chunk | **[verified]** |
| `0xD1` | DRW_ACK | both | ACK sub-header + indices | **[verified]** |
| `0xE0` | ALIVE | both | none | **[verified]** |
| `0xE1` | ALIVE_ACK | both | none | **[verified]** |
| `0xF0` | CLOSE | both | none | **[verified]** |
| `0x00`/`0x01` | HELLO / HELLO_ACK | client ↔ rendezvous server :32100 | HELLO_ACK: the client's NAT-reflected sockaddr | HELLO sent once per rendezvous connect **[verified]**; HELLO_ACK not read |
| `0x26` | P2P_REQ_DSK | client → rendezvous server :32100 | DID + the client's sockaddr + `02 05 01 05` + DSK | **[verified]** ([rendezvous connect](#rendezvous-connect)) |
| `0x21` | P2P_REQ_ACK | rendezvous server → client | status byte | not read |
| `0x40` | PUNCH_TO | rendezvous server → client | a sockaddr (16 bytes) for the client to punch | **[verified]** ([rendezvous connect](#rendezvous-connect)) |
| `0x20` | P2P_REQ | client → rendezvous server :32101 and :32102 | DID + the client's sockaddr | sent on the first PUNCH_TO **[declared: app]** |
| `0xF9` | REPORT_SESSION_RDY | client → rendezvous server, after the punch | encrypted | seen in app traffic, not implemented |

LAN discovery and the [rendezvous connect](#rendezvous-connect) are implemented. Relay
through eufy's servers (`RLY_*`, TCP relay), for when no punch gets through, is not
**[open]**.

## DID struct (20 bytes)

```
off  0..7   prefix, 1..7 ASCII capitals, NUL-padded   "EUPRAMA\0"
off  8..11  number, u32 big-endian, below 2**31       123456 → 00 01 E2 40
off 12..19  suffix, 1..7 ASCII capitals, NUL-padded   "ABCDE\0\0\0"
text form   EUPRAMA-123456-ABCDE (the number at least six digits, zero-padded)
```

These are the bounds the eufy app's P2P stack accepts **[declared]**; it refuses any other
id (a longer prefix or suffix, digits in the suffix) before sending a packet. The library
skips a station it reaches over P2P with such an id (`skipped_devices`, reason `bad_did`;
a lock of the MQTT route that is such a station still has its lock served over MQTT,
[mqtt.md](mqtt.md#which-devices)); a station the eufy app reaches only over WebRTC is
never checked: its WebRTC link takes the id as given.

## Discovery and punch

```
client:ephemeral  → station:32108        F1 30 00 00                     LAN_SEARCH (repeat ~1 s)
station:R         → client:ephemeral     F1 41 00 14 <DID struct>        PUNCH_PKT from a random port R
client            → station:R            F1 41 00 14 <DID struct>        PUNCH_PKT echo
station:R         → client               F1 42 ...                       P2P_RDY (optional)
... DRW / DRW_ACK / ALIVE on client ↔ station:R for the rest of the session
```

Facts that shape a client **[verified]**:

| fact | consequence |
|---|---|
| The station answers from a **random high port that changes every session**, not from 32108. | Pin the peer to the address the PUNCH_PKT came from. `:32108` firewall rules and conntrack do not match the reply, which is a new flow. |
| Within one session, **every datagram from the station comes from that one port**: replies, pushes, parameter dumps and media alike. ACKs and keepalives sent only to that port keep every channel, media included, flowing. | Once the peer is pinned, the library accepts datagrams only from that exact (host, port) and drops the rest. A datagram from the station's IP on another port is not this session's traffic (another session on the base, or a forgery). It is dropped, counted, and logged at DEBUG with its PPPP message type (throttled). Before a peer is pinned, discovery filters on the expected DID and the source: a searched host (any LAN address for a broadcast, which reaches no other) or an address the client punched for a [rendezvous connect](#rendezvous-connect). |
| **The first LAN_SEARCH after a session is closed is ignored.** This holds after the client's own CLOSE and after another client's session closes. | Discovery must re-send until a timeout (the library sends every 1 s for 6 s, 3 attempts). A single failed search is not "station gone". |
| **A battery or solar standalone camera answers late, or not at all while asleep.** A T8170 answered one search after 2.1 s, and at another time no search for 15 s, broadcast or unicast, while its address still answered ARP. It wakes on its own about every 7 min. | Listen longer (`LAN_DISCOVERY_TIMEOUT`, 5 s) to catch a wake window, or **wake it deliberately** ([below](#waking-a-battery-station-verified)). |
| **The eufy app does not reconnect a station on its on-demand list.** It connects every station when it comes to the foreground. When a station's session drops, it reconnects its sessions, except those on a list of serial prefixes (battery SoloCams such as the T8170, battery doorbells, trackers, locks); the drop of some further battery models (the T81A0 wall light and the FamiLock E40 T85M0 among them) starts no reconnect. It closes every session 120 s after it leaves the foreground **[declared: app]**. The on-demand list leaves out newer battery models, such as the T81A0, the T86C1 and the T85M0. | The library holds no session to a station on that list (`devices.ON_DEMAND_PREFIXES`), nor to a camera, doorbell or lock whose bundled settings declare it a battery device: its `device_is_battery_device` setting has the declared default True, a constant of the model (the library's rule, since the app holds no session in the background at all). The rule goes by the model's declared flag, not by how a unit is powered: a model that declares it is reached on demand even on wires, and a doorbell model that does not (a T8203, a T8224) keeps a held session. Every bundled lock model declares it. A camera or doorbell without bundled settings is reached on demand when the app files its model under battery cameras (T8126, T8127, T8191, T8602), or when the cloud's `params` of the unit, as its own station, list both a battery level (1101) and a charging source (2111): in the device lists seen every battery camera on its own has both and no mains camera, though the wired T8203 doorbell does (the library's inference, no eufy rule); else it keeps a held session. `devices.model_settings.reached_on_demand` takes all of it. Held, a T85M0 lock went quiet about 8 s after each parameter read and was woken again by the reconnect, every 29 s (reported by a user). Such a station connects per command and closes after `ON_DEMAND_IDLE_CLOSE` (120 s) idle, and its state comes from the cloud snapshot ([cloud.md](cloud.md)). `Station.connects_on_demand` is the decision taken. |
| A host firewall can only admit the station's replies by the **client's** port. | Bind a fixed local port **per station** when needed (two sessions cannot bind one port) and accept `udp dport <local port>` from the station's address, or accept all UDP from that address. Either rule needs the station on a fixed IP. With an open path, an ephemeral port is fine. A station with rendezvous servers needs neither when every filter on the path (host firewall and gateway) admits replies by connection tracking: the client's punch opens the path ([rendezvous connect](#rendezvous-connect)). A stateless filter still needs the station's UDP admitted. |
| P2P_RDY is frequently absent on the LAN. | Wait briefly (the library waits 2 s), then proceed. |
| The station accepts several concurrent sessions, but has a **session budget** [verified]: a HomeBase 3 holds 9 sessions across all clients, a T8170 4. Idle or streaming makes no difference to the count. | The library holds at most `max_sessions` to a station (default 6: its session, 1 trigger-frame session, 4 extra live sessions; configurable 2–9) and closes short-lived ones at once. A live open next to 0, 2 or 4 idle extra sessions reached its first keyframe in 2 to 4 s; one outlier run with two idle extras got no frame in 25 s and did not recur. |
| **Too many sessions: the station closes one [verified].** With the eufy app, two long-lived foreign sessions and two library sessions connected, a library client opened six more, one at a time, each reading parameters fine. As the count passed about nine, the station sent CLOSE to an existing session twice (at the 5th and 6th extra): first the oldest, then one that was neither the oldest nor the newest. | A session can be dropped because *other* clients connected. Supervise and reconnect (the library's monitor reconnected in 8 s); never assume a slot is reserved. |

The library's LAN probe (`EufySecurity.async_probe_lan()` and `async_station_choices()`)
never sends a LAN_SEARCH to a station that has a connected session: it reports that
station from the session (answered, at the session's host). While any station has a
connected session the probe sends no broadcast either, only unicast searches to the
known addresses of the stations that are not connected.

## Waking a battery station **[verified]**

A battery station (verified on a T8170 standalone camera; the library wakes every
station reached on demand this way: one on the app's list or a camera, doorbell or lock
whose bundled settings declare it a battery device, or a camera or doorbell without
bundled settings that shows other signs of one ([Discovery and punch](#discovery-and-punch)),
`Station.connects_on_demand`) keeps only a standing link to eufy's cloud while it sleeps and does not answer a `LAN_SEARCH`.
To reach it, poke it through its rendezvous servers, exactly as the app does:

1. Decode the servers from the cloud device list's `app_conn` (three IPs for the T8170;
   `p2p_conn` is the same plus relay host names). The obfuscation is the PPPP
   init-string encoding — see `p2p/pppp.py: decode_init_string`.
2. Fetch the station's **device session key (DSK)** from the cloud ([cloud.md](cloud.md)):
   a 20-character key, valid ~1 h, one per client.
3. To each server on UDP **32100**: one `HELLO` (`0xF1 0x00`), then a `P2P_REQ_DSK` (`0x26`)
   every second. The 64-byte P2P_REQ_DSK body is the 20-byte DID struct, the client's own
   `sockaddr_in` (family `0x0002` big-endian, port little-endian, IPv4 reversed, 8 zero
   bytes), the four bytes `02 05 01 05`, and the DSK zero-padded to 24.
4. The server pokes the station over its cloud link; the station **punches back over the
   LAN** with the usual `PUNCH_PKT` (from a fresh high port), and the session proceeds
   exactly as after a `LAN_SEARCH`. On the T8170 the punch arrived ~1.8–3 s after the
   first P2P_REQ_DSK; a `status` from cold sleep completed in 6.5 s.

The library sends the `LAN_SEARCH` and the P2P_REQ_DSKs together each discovery round
(`transport.connect(wake=Wake(servers, dsk))`), so a station that happens to be awake is
still caught by the search. The DSK is a secret: it is starred out of wire hexdumps.
The wake is the [rendezvous connect](#rendezvous-connect) below: the client also punches
the addresses the servers name.

## Rendezvous connect

How the eufy app connects every device: LAN discovery and a server-mediated punch run at
the same time on one socket, and whichever `PUNCH_PKT` arrives first is the session
**[declared: app]**. It reaches a station that a `LAN_SEARCH` does not: one on another
subnet behind a stateful gateway (the gateway drops the station's reply as a new flow),
or one off the LAN.

```
client        → server:32100        HELLO                                 once
client        → server:32100        P2P_REQ_DSK (DID, client sockaddr, DSK)   each round (~1 s)
server        → client              P2P_REQ_ACK
server        → client              PUNCH_TO <sockaddr>                   one per address, each round
client        → each named address  PUNCH_PKT <DID struct> ×4             on each PUNCH_TO
client        → server:32101/32102  P2P_REQ (DID, client sockaddr)        on the first PUNCH_TO
station:R     → client              PUNCH_PKT <DID struct>                from a punched address
client        → station:R           PUNCH_PKT echo, then P2P_RDY / DRW / ALIVE as on the LAN
```

- A `PUNCH_TO` body is a sockaddr laid out as the client's own in the P2P_REQ_DSK
  (family `0x0002` big-endian, port little-endian, IPv4 reversed, 8 zero bytes). A
  server answers each P2P_REQ_DSK with several: the station's public address and port,
  its LAN address and port, and `0.0.0.0` with the port **[verified: T817L]**. The client
  punches each address that names a remote unicast host: `0.0.0.0` and
  `255.255.255.255` are skipped, as the app skips them; the rest of `0.0.0.0/8`,
  loopback, multicast, link-local and other reserved addresses and the client's own
  socket are skipped too (a subnet's broadcast address is not: the station's netmask is
  unknown), at most 8 distinct addresses are punched (or held back for the on-link
  grace below) per connect, and each at most once
  per discovery round however many servers name it (the library's bounds). A `PUNCH_TO`
  is taken only from a server the client sent its request to, and only before the
  session is up.
- The client takes the first `PUNCH_PKT` with the station's DID that comes from a
  searched host (during a broadcast: a LAN address) or from an address it punched, and
  pins the session there. The session above it (DRW, keepalive, XZYH, crypto) is the
  one of a LAN discovery **[verified: T817L, live media included]**.
- A station on another subnet of the same house: the client's punch to the station's LAN
  address passes the gateway as a new flow from the client's side, and the station's
  `PUNCH_PKT` from that address returns as its reply: no firewall rule needed. The
  station answered 6-7 ms after the client's punch **[verified: T817L]**. Without the
  client's punch nothing arrives (the station's own punch toward the client is dropped
  as a new flow). The public-address entry needs hairpin NAT inside the house.
- Off the LAN, the public-address entry is the path (UDP hole punching through both
  NATs): the station answered from its public address 50 ms after the client's punch
  **[verified: T8134, a battery camera at another site, waking it]**. It fails behind
  symmetric NAT; relay is not implemented.

When the library runs it (`StationSession`, `EufySecurity` wires every station with
rendezvous servers in the cloud's `app_conn`):

| station | rendezvous runs | why |
|---|---|---|
| reached on demand (a battery station: the app's list, the declared battery device flag, or the signs of one without bundled settings) | every discovery attempt, from the first | it is what wakes the station |
| held (mains), last link through the servers | every attempt, from the first (the DSK fetched when none is cached) | the station is not on the LAN path |
| held (mains), last link needed a punch for a blocked LAN reply | every attempt, from the first (the DSK fetched when none is cached) | its LAN replies do not arrive ([on-link grace](#rendezvous-connect)) |
| held (mains), a fresh DSK cached | every attempt, from the first | no cloud call needed: both run from the start, as the app runs them |
| held (mains), no DSK cached | from the second attempt, after a LAN attempt (6 s) failed | a station the LAN reaches costs no cloud call; waiting one attempt is the library's choice |

LAN discovery runs on every attempt, beside the rendezvous connect when that runs.

It needs the station's DSK from the cloud (cached until it expires, about 30-60 min;
one `get_dsk_keys` per station per expiry, shared by concurrent connects, its failure
included). Without one (a cloud error) the attempt is LAN discovery only; a replaced
cloud session fails an on-demand station's connect at once and leaves a held station
on LAN discovery.
`SessionStats.connect_path` (`"lan"` / `"rendezvous"`) and `connects_by_path` say which
way the links came up, decided by where the station's `PUNCH_PKT` came from (the
library's rule):

| source of the `PUNCH_PKT` | path |
|---|---|
| an address in one of this host's directly connected IPv4 networks (each interface's primary address and netmask), punched or not | `"lan"` |
| outside them, an address the client punched (even a host it also searched by unicast: behind a stateful gateway the punch is what admits the reply) | `"rendezvous"` |
| outside them, not punched (a host searched by unicast) | `"lan"` |
| this host's networks are unknown (not Linux, or an interface error, and none given): an address the client punched | `"rendezvous"` |

The networks are `EufySecurity(local_networks=…)` when given (a consumer such as Home
Assistant fills them from its own network adapters; an empty list: none, so no station
is on-link), else read on Linux with the
`SIOCGIFADDR` / `SIOCGIFNETMASK` ioctls (stdlib only): one primary IPv4 address per interface, so a station on a subnet this host holds
only as a secondary address (an alias) is classified by the rule for addresses outside
the networks (a punched one is `"rendezvous"`, never wrongly `"lan"`). Every interface
counts, up or down, tunnels included: a station reached through a VPN whose far end
masquerades into a WireGuard or tun subnet of this host counts as `"lan"`.

So a station on this host's LAN that answers the punch toward its LAN address before
the search (it ignores the first `LAN_SEARCH` after a session was closed) is still a
LAN link, and a station on another subnet of the house is a rendezvous one. The
networks are read off the event loop once per attempt that runs the rendezvous connect.
A held station whose last link counted as rendezvous, or whose DSK is cached, runs the
rendezvous connect from its first attempt, so it skips the 6 s LAN-only first attempt;
a station that has moved onto this host's network counts as `"lan"` again on its next
link. `EufySecurity` keeps each station's last path in its session cache
(`stations.<serial>.link_path`, saved when it changes) and builds the station's session
with it, so the first connect after a restart (a CLI run, a Home Assistant restart)
already knows it; a station that a whole device list (fetched, or the cached one) no
longer names loses it, while a list the cloud did not answer whole keeps every path. A link's address
becomes the next search's host when it is a LAN address or one discovery already
searches by unicast; a public one does not.

**On-link grace** (the library's): in an attempt that runs the rendezvous connect for a
held station, a `PUNCH_TO` address inside this host's directly connected networks is
punched only `transport.ON_LINK_PUNCH_GRACE` (2.5 s: past the third search round, inside
the 6 s attempt) after the attempt's first `LAN_SEARCH`; addresses outside them (another
subnet, the public address) are punched at once. A station on this host's network that
answers the second or third search (after ignoring the first ones after a close)
therefore links over the LAN without being punched. One whose LAN reply never arrives
(a host firewall that admits replies by connection tracking drops it: the station
answers from a random port, a new flow) is punched after the grace; its `PUNCH_PKT`
returns as the reply to the punch, and the link comes up about 2.5 s later than
without the grace (still well inside the 6 s LAN-only attempt it replaces) **[not
verified on hardware: a station behind a host firewall that admits replies by
connection tracking, linking after the grace with the record below set]**. A station
reached on demand gets no grace (its wake is the punch), nor does an attempt whose
networks are unknown.

That link counts as `"lan"` (media and commands run over the LAN), but the session
records it as **LAN reply blocked** (`SessionStats.lan_reply_blocked`,
`StationSession.lan_reply_blocked`, and `network.PathWarning.LAN_REPLY_BLOCKED` on
`Station.lan_path`) when the search went to the station's address: a broadcast (which
covers it), or a unicast search host or extra search host equal to it. A punch answered
from another address (the searched one is stale: the station moved) is no blocked
reply and is not recorded. A limited broadcast leaves by one interface only, so on a
host with several networks a station on another interface's network that the
broadcast never reached, and that links through the punch, is still recorded. Every
connect of such a station needs its rendezvous
servers and a DSK, so it fails in an internet outage where a plain LAN link would not.
While it is set, a reconnect runs the rendezvous connect from its first attempt. Each
link sets it again: a later link from a LAN reply (a firewall rule added) clears it.
A healthy station that ignores the first three searches and answers a later one is
punched too and is recorded the same way until its next link that comes from a LAN
reply: the record can be a false positive for a station that answers that late.
`EufySecurity` keeps it beside the link path (`stations.<serial>.lan_reply_blocked`), so
after a restart the warning stands before the first link and that link skips the
LAN-only attempt.
Without known host networks (not Linux, or an interface error, and none given as
`EufySecurity(local_networks=…)`) there is no grace and no such record.

**Setup probe** (`EufySecurity.async_station_choices()`, the library's): a mains
station that did not answer the LAN probe and lists rendezvous servers gets the
rendezvous half of a connect alone (`PPPPTransport.punch_probe`): HELLO, P2P_REQ_DSK each
round and the punches above, no `LAN_SEARCH`. The station's first `PUNCH_PKT` with its
DID ends it: the client sends that address a `CLOSE` and closes the socket, with no
punch echo, no `P2P_RDY` wait and no `ALIVE`, so no session is set up **[verified:
T817L, the camera's punch 21 ms after the probe began]**. A station reached on demand (the
rule a built station follows) is not probed this way, since the punch wakes it. The probe reads none of this host's
networks: it answers whether a punch reaches the station, not which path a session
would be labelled with.

A station with no configured address and no private cloud `local_ip` is also searched
by unicast at the LAN address it reports itself (parameter 1176 in the cloud's
snapshot), beside the broadcast (`network.HostSource.DEVICE`). This is the library's
choice: the app only broadcasts. It helps where a gateway rule admits the station's
replies; behind a stateful gateway without one, only the rendezvous connect gets
through. Only a LAN address is searched, as for the cloud's `local_ip`.

A LAN address (`pppp.is_lan_address`) is an IPv4 address in one of
`pppp.LAN_NETWORKS`: the private ranges `10.0.0.0/8`, `172.16.0.0/12` and
`192.168.0.0/16`, the shared address space `100.64.0.0/10` (some ISP and mobile
routers number their LAN from it), and the benchmarking (`198.18.0.0/15`) and
documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), which no
router forwards to the internet. Nothing else is: not a public address, `0.0.0.0/8`,
loopback, link-local, multicast, reserved or the limited broadcast, nor an IPv6 address
(discovery is IPv4 only). A broadcast's reply counts only from a LAN address, and a
link's address becomes the next search's host only when it is one (or is searched by
unicast already).

## Waking a paired camera **[verified]**

A camera paired to a HomeBase 3 is not woken through the cloud at all — the HomeBase
wakes it locally. The HomeBase runs its **own hidden 2.4 GHz Wi-Fi AP** (WPA2-PSK); its
cameras associate to that AP, not to the house LAN (for a Wi-Fi camera on the house LAN
see [below](#a-wi-fi-camera-paired-to-a-homebase-on-the-house-lan)), and stay
associated in power-save while they sleep. A client never addresses the camera
directly: a command (a live open, a setting) goes to the HomeBase over the LAN P2P
session with the camera's `mChannel`, and the HomeBase reaches the camera over its own
radio.

Verified on hardware (HomeBase 3, eufyCam 3) with a cold live open:

- **No cloud round trip.** With the HomeBase's switch port isolated from the internet
  gateway's port (bridge port isolation, so the cut held in the switch hardware), the
  HomeBase's ARP for the gateway went unanswered throughout and its lookups of eufy's
  cloud hosts led to no connection; a cold live open of a T8160 and of a T8170 (the
  house-LAN camera below) still woke the camera and streamed.
- **No re-association.** On the HomeBase's own Wi-Fi channel the wake carried only data
  and beacon frames — no association, authentication or deauthentication. The camera was
  already associated; it was near-idle before the command and began sending video about
  1–1.5 s after it, ramping straight into the stream.

So a paired camera's wake is a local power-save/data-plane event on the HomeBase's AP,
with the HomeBase as the camera's access point and controller. This is unlike a
standalone battery camera (above), which has no hub and must be reached through eufy's
rendezvous servers.

### A Wi-Fi camera paired to a HomeBase on the house LAN

A Wi-Fi battery camera (T8170) paired to a HomeBase 3 but associated to the house Wi-Fi
(bridge mode, Wi-Fi preferred) shares the HomeBase's L2 segment. The HomeBase still
wakes it locally, with a magic packet over plain IP **[verified]**:

- **Asleep, the camera holds a TCP connection to the HomeBase**, camera → HomeBase port
  10402. Every ~2 min the camera sends one 125-byte record (starting `ba dc cd ab`); the
  HomeBase only ACKs. The camera stays associated to its AP (one frame to the AP about
  every 30 s) and answers ARP, so a unicast frame reaches it.
- **Wake:** the HomeBase sends the 41-byte payload
  ```
  "WakeUpWifiCamera" (16 ASCII) | token (16 ASCII) | 01 00 00 00 | 00 00 00 00 | 00
  ```
  three times on that TCP connection, 1 s apart, and from 0.1 s after the first as UDP
  from HomeBase port 32008 to camera port 32108, every 100 ms for ~2.3 s
  (24–26 datagrams).
- **Token:** at the end of each awake period the camera sends a keep-alive login (76 bytes,
  encrypted) on the 10402 connection and the HomeBase answers it with a new
  16-character token in clear; the next wake carries exactly that token. One token per
  sleep cycle.
- **After the wake** (0.7–1.0 s to the camera's first TCP ACK): the camera opens TCP to
  HomeBase port 10400 (~2.1 s after the wake; `ba ab ba ab` framed records) and sends
  media as UDP to HomeBase port 10200 (~3.3 s). The client's video still comes from
  the HomeBase over its own P2P session; the camera never talks to the client or to any
  other host.

No cloud, rendezvous server or 802.11 (re)association takes part: the camera's only
peer in the captures is the HomeBase, the Wi-Fi link shows data frames only, and the
wake and stream succeed with both the HomeBase and the camera cut off from the
internet gateway.

#### Camera ↔ HomeBase channels after the wake

Both are framed by the magic `ba ab ba ab` **[verified on captures]**:

- **TCP 10400, control.** Record = 24-byte header (`[4] magic | u8 06 | u8 type | u16 2 |
  u8 seq | 3 bytes constant | u16 1 | u16 0/1 | u16 0 | 2 bytes | u32le record length
  − 20`), then TLVs `u16le length (incl. 4) | u16le tag | value`. The
  camera opens with type 0x01: ten 16/32-byte opaque TLVs (key material); the HomeBase
  answers with five. After that most values are **clear**: the HomeBase forwards the
  client's command as an XZYH frame with its JSON (the live open, 1003, with the client's
  RSA modulus as `key`), the camera sends its notifies as JSON (6203, 6445, 60012 bridge
  status, `power_source`) and a POSIX TZ string; the HomeBase echoes each one back.
  Types 0x06/0x07/0x08/0x0b carry only 16/32-byte opaque values (about one per second
  while streaming).
- **UDP camera → HomeBase 10200, media.** Units of a 24-byte transport header (`u32
  session | u16 0x51 | u16 0xc0 | u32 time | u32 packet seq | u32 0 | u32 payload
  length`) and a chunk; a datagram carries one unit or several back to back. Chunk:
  60-byte header (`u16 chunk length` at 4; key-frame flag `0x80` at 8; frame time at
  16; frame number at 24; fps at 28; width, height at 36, 40; whole-frame size at 44;
  fragment index at 50; stream kind at 54, 1 video / 0 audio) and up to 1280 bytes of
  the frame. The HomeBase acks every few packets with 24-byte datagrams back to the
  camera's port.
  - **Audio** (ADTS AAC) and **P-frames** (Annex-B HEVC or H.264) are sent **in clear**.
  - **Keyframes**: the first 128 bytes are encrypted under a key that does not appear on
    the wire; the rest is clear. The HomeBase decrypts that prefix and re-encrypts it
    under the client stream's AES key ([media.md](media.md#keyframe-decryption-verified));
    every other byte reaches the client unchanged.
    The prefix holds the parameter sets (VPS/SPS/PPS), so the P-frames alone do not
    decode without one keyframe's clear prefix; audio needs nothing.

## Keepalive and liveness

- Send `ALIVE` about every 0.7 s and answer every station `ALIVE` with `ALIVE_ACK`
  **[verified]**. The library declares the link lost after 15 s with no datagram
  (its own choice).
- A HomeBase 3 ends a session with `CLOSE` when the client sends no `ALIVE` for 5 to
  7 s; an idle session that keeps sending `ALIVE` stays open, and a client that leaves
  the station's `ALIVE` and DRW unanswered for 25 s while it keeps sending `ALIVE` is
  not dropped **[observed: HomeBase 3, one sample per hold length]**. The library sends
  `ALIVE` from a thread of its own on a duplicate of the session's socket, so a host that
  holds the event loop (a busy Home Assistant start) does not lose the session. Reading,
  `ALIVE_ACK` and DRW acknowledgements stay on the event loop; the station retransmits
  what the hold left unacknowledged. The thread stops with the session, or after 60 s
  without a keepalive check from the event loop (a loop that is gone or stuck does not
  keep the station's session slot); the loop's next check restarts it. A keepalive check that ends 2 s or more late logs
  `the event loop was held` at DEBUG and judges the link on the next check, after the
  datagrams queued during the hold are read; a check right after a deferred one always
  judges.
- **The station answers ALIVE whether or not the encrypted session above still
  works** **[verified]**. Traffic at this layer proves the UDP path, never the
  session. Use an application-level probe ([events.md](events.md)).
- **Device ping (1152)** **[declared]** (eufy app; not verified on hardware). A station can
  also ping the client above this layer: a frame of type 1152 (`0x0480`, 8 bytes) on the
  notify channel, which the eufy app answers, every one, with its own 1152
  ([commands.md § Device ping](commands.md#device-ping-1152-declared-app)). A T8420 sends
  one on DRW channel 2 about every 25 s from the session's start and ends a session that
  leaves three in a row unanswered with `CLOSE`, one interval after the third (about 75 s),
  whatever `ALIVE` does **[observed in a user's log: T8420]**. The library answers them
  the same way. Which other stations send it is not known; a HomeBase 3 sends none.

## DRW

```
F1 D0 <len u16be> | D1 <channel u8> <index u16be> | chunk bytes
```

- **Channel** is a logical stream (below). **Index** is a per-channel, per-direction
  counter that starts at 0 for each session and wraps at 16 bits.
- A chunk carries at most about 1 KB of stream bytes. Frames larger than that span
  many chunks: a full parameter dump of about 300 params arrives as about 23 chunks
  **[verified]**.
- The receiver reorders by index, drops duplicates and retransmits, and appends to
  the channel's byte stream.

**DRW_ACK:**

```
F1 D1 <len u16be> | D1 <channel u8> <count u16be> | <index u16be> × count
e.g. ACK ch0 idx5:   F1 D1 00 06  D1 00 00 01 00 05
```

- **ACK every received chunk promptly.** The station stops sending a channel whose
  chunks go unacked, and media stalls first **[verified]**.
- The station ACKs the client's chunks. Retransmit unacked chunks (the library: after 1.5 s,
  up to 3 times).
- **A DRW_ACK is transport only.** It proves the datagram arrived, never that the
  command was applied ([commands.md](commands.md)).

| DRW channel | carries | status |
|---|---|---|
| 0 | client → station commands and CONN_INIT; station → client CONN_INIT reply, command results, event pushes, image and database replies | **[verified]** for commands, CONN_INIT and results. The channel of push and reply frames is not established **[open]**. |
| 1 | media: video, audio | **[verified]** |
| 2 | parameter dump (`0x044F`), guard-mode notify (`0x047F`) | **[verified]** |

Decode every channel independently and route by XZYH frame type, not by channel.

## XZYH frame

```
+--------+-------------+--------------+----------------+-----------------+
| "XZYH" | type u16le  | length u32le | subheader (6)  | payload[length] |
+--------+-------------+--------------+----------------+-----------------+
  0..3     4..5          6..9           10..15            16..
```

- Frames follow each other directly in a channel's byte stream. A frame's header
  starts wherever the previous frame ended, which is not necessarily at a chunk
  boundary. If the stream desynchronises, scan to the next `XZYH`.
- `length` counts the payload only. It is the ciphertext length for encrypted
  frames (ECB payloads are 16-byte aligned).
- **The frame type is a CommandType number** ([commands.md](commands.md)), so the
  app's command enum doubles as the frame-type name table.

### Subheader

Byte 0 is a **per-frame cipher tag**. Read it on every frame, because the same
station uses both values within one session ([session-crypto.md](session-crypto.md)).

| sender / frame | bytes 0..5 | meaning | status |
|---|---|---|---|
| client CONN_INIT request | `01 00 FF 00 00 00` | seq u16le = 1, flags `0xFF` | **[verified]** (as the app sends it) |
| client GCM frame (`0x0546` command, `0x044F` param query) | `08 <ctr> <dev_type> 08 <flag> 00` | GCM tag, a message counter that starts at 2 and grows by 2 per GCM frame, target dev_type = channel (the app copies a command's `mChannel`; `0xFF` for the station-wide parameter query), `flag` `0x0a` on a live open (1003, or a standalone device's 1700/1000 open) and 0 otherwise. **A live open streams the camera byte 2 names** ([media.md](media.md#open-1003-verified)); **a HomeBase passes a 1350 command on to a paired Wi-Fi camera (a T8170) only when byte 2 names its channel**: with 0 a picture zoom (6203) for it is answered with receipt −108 after 6–12 s, with the channel it is echoed within 0.12 s. The library sends the channel on a live open, a stream stop, a 1700 or 1350 command to a paired device and the JSON-text frames 1204 and 1271; 255 (`STATION_HEADER_CHANNEL`) on the parameter query, an empty-body query (1144), a string command and the other JSON-text frames, to every station, as the app does; and 0 on a 1350 recording open (1025, 1024). A 1350 command or 1700 recipe to the station itself (arming, settings, storage, event and history queries, stills; a standalone device's own pan/tilt, preset, zoom, garage-door and lock commands) names the session's `command_channel` in byte 2 and in a 1350 body's `mChannel`, as the app picks it: 255 for a model the app addresses as a station (the HomeBases, the NVR, the other prefixes of the generated `APP_STATIONS`, also when its cloud entry names itself as parent), else the device's own `device_channel` (a standalone camera: normally 0). When the cloud gives no channel, −1 in the body and 255 in byte 2 **[declared: app]**, as the app reads a missing channel; a `device_channel` outside −1–255 is taken as none (a warning in the log). A HomeBase 3 answers each station-level family the same under 0 and 255, in byte 2 and in the body, and a standalone T817L its read-only families ([hardware-verification.md](../reference/hardware-verification.md)); the JSON-text writes 1254–1256 under 255, a standalone device's writes under its own channel and a self-parented NVR's under 255 are **[declared: app]** | **[verified]** |
| station media frame (`0x0514`, `0x0515`) | `.. .. <channel> .. .. ..` | byte 2 = the channel of the camera the frames come from | **[verified]** |
| client ECB scalar (type = command id) | `01 <seq> <channel> 01 00 00` | ECB tag, seq u8, **sub-device channel** (0..50, 255 = station; anything else is refused with −110), "encrypted" flag | **[verified]** |
| station, any frame | `01 ...` or `08 ...` | `0x01` = AES-128-ECB under the static key, `0x08` = AES-256-GCM under the session key. The remaining bytes are not needed to decode. | **[verified]** byte 0, **[open]** bytes 1..5 |
| RSA session (CONN_INIT version ≠ 8), both directions | `01 <seq> <dev_type> <enc> <flag> 00` | byte 3 is the encryption type: `02` AES-128-ECB under the key the RSA CONN_INIT carried, `01` the static key, `00` clear. A command result carries its code in clear whatever byte 3 says ([session-crypto.md](session-crypto.md#command-results-on-an-rsa-session-declared-app)). The app sends every command `02` ([session-crypto.md](session-crypto.md#rsa-conn_init-declared-app-legacy)) | **[declared: app]** |
| station, receipt (request type on channel 0) | `08 00 <dev_type> 00 01 00` | byte 2 repeats the request's subheader channel (`FF` for the parameter query and a command to a HomeBase itself; a HomeBase 2 likewise repeats a siren accessory's channel on its receipts to 1826 and 1871 **[reporter logs]**, [hardware-verification.md](../reference/hardware-verification.md#reported-by-users)). An accessory's alarm test takes only a receipt whose byte 2 names its own channel, on a GCM session; every other request takes any receipt ([commands.md](commands.md#command-receipt-verified)); a 132-byte body (36 bytes on a T8170) that is not ciphertext: `int32le` code (0 taken, −108 not handled) + a data area, zero on a HomeBase 3 and a T8170, ignored ([commands.md](commands.md#command-receipt-verified)) | **[verified]** |

For the image request (`1308`), neither the subheader dev_type byte nor `mChannel`
changes the reply **[verified]**.

### Frame types

| type | = cmd | name | direction | content |
|---|---|---|---|---|
| `0x044C` | 1100 | CONN_INIT | both | handshake |
| `0x044F` | 1103 | PARAM_NOTIFY | both | client: GCM parameter query. Station: parameter dump / change push (JSON). |
| `0x0473` | 1139 | DEV_STATUS / PING | both | the app's empty keepalive: about every 20 s to a HomeBase 3, which answers with 8 zero bytes under GCM ([commands.md](commands.md)); every 3 s to a T8170, which needs it while streaming ([media.md](media.md#standalone-device-open-17001000-stop-bare-1004-ping-1139-verified)) |
| `0x047F` | 1151 | ALARM_MODE_NOTIFY | station | the guard mode in force after any change, under either cipher: GCM (byte 0 `0x08`) body = u64le mode; ECB (byte 0 `0x01`) body = a 16-byte block whose first u32le is the mode ([commands.md](commands.md#arming-1224-verified)) |
| `0x0480` | 1152 | DEVICE_PING (app enum GET_DEVICE_PING) | both | station: the device ping on the notify channel, 8 bytes; client: its answer, the ECB channel + value scalar with channel 0 and value 0, whose result comes back on channel 0 ([commands.md](commands.md#device-ping-1152-declared-app)) |
| `0x0402` | 1026 | RECORD_PLAY_CTRL | station | first body byte 2: a recording playback ended; GCM-tagged `02 00 00 00 00` in clear, or one block under the static key ([media.md](media.md#recording-playback-1025-and-download-1024-verified)) |
| `0x0408` | 1032 | WIFI_STRENGTH (app enum WIFI_CONFIG) | station | camera RSSI while streaming |
| `0x04B1`, `0x04B2` | 1201, 1202 | SET_TONE_FILE, SET_DEVS_TONE_FILE | station | alarm tone / device siren, `[event_type, seconds]`, GCM ([events.md](events.md#alarm-over-p2p)). Client `0x04B2` = stop the alarm |
| `0x04D3` | 1235 | SET_HUB_SPK_VOLUME | client | `u32 value ‖ account id` ([commands.md](commands.md)) |
| `0x04E6`, `0x04E7` | 1254, 1255 | SET_JSON_SCHEDULE, SET_ALL_ACTION | client | JSON bodies ([commands.md](commands.md#mode-actions-delays-and-schedule-app-writes-verified)) |
| `0x03EC` | 1004 | stream stop | client | bare stop: body = the camera channel as u32le (the app's form; four zero bytes for a standalone device) ([media.md](media.md)) |
| `0x0517`, `0x0518` | 1303, 1304 | CONVERT_MP4_OK, DOWNLOAD_FINISH (app enum DOENLOAD_FINISH) | station | after a 1024 download |
| `0x0514` | 1300 | VIDEO_FRAME | station | media ([media.md](media.md)) |
| `0x0515` | 1301 | AUDIO_FRAME | station | media |
| `0x051A` | 1306 | DB_SYNC | station | event-database reply, "new rows" notice |
| `0x051C` | 1308 | MEDIA_DOWNLOAD / IMAGE | station | image reply (JSON + base64) |
| `0x0546` | 1350 | CMD_TRANSFER / SET_PAYLOAD | both | client: GCM command object. Station: the 132-byte command receipt ([commands.md](commands.md#command-receipt-verified)). |
| `0x0547` | 1351 | NOTIFY_PAYLOAD | station | command results **and** event pushes (`cmd` 2037) |
| `0x0578` | 1400 | FLOODLIGHT_MANUAL_SWITCH (app enum SET_FLOODLIGHT_MANUAL_SWITCH) | station | a camera's light state, u32 0/1 under GCM, per channel (subheader byte 2): 1 during an alarm **[verified]**, 0 at detections and periodically. Also 16 bytes under the static key right after an ECB 1400 write, reading 0 for on and off in the observed runs (meaning not established); filed into param 1400 until the next dump, as the eufy app files it. On DRW channel 0 the frame type is the result of an ECB 1400 write instead ([session-crypto.md](session-crypto.md#legacy-ecb-scalar-frames-verified)) |
| `0x083F` | 2111 | BATTERY_STATUS (app enum SUB1G_REP_UNPLUG_POWER_LINE) | station | seen when a session ends; body undecoded **[open]** |
| `<cmd>` | cmd | legacy scalar | both | ECB scalar command and its same-type result ([session-crypto.md](session-crypto.md)) |
