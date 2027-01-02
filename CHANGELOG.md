# Changelog

All notable changes to this project. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, a minor release may change the
API. From 0.1.0 on, release-please writes the entries from the conventional commits.

## [0.5.0](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.32...v0.5.0) (2027-01-02)


### Features

* `async_try_countries()` tries login countries on the running client and tells which devices would come and go before anything is saved ([#452](https://github.com/alaraun/python-eufy-home-security/issues/452)) ([17ac489](https://github.com/alaraun/python-eufy-home-security/commit/17ac489f888ee1a91c5b06f16f62cca01daf4faf))
* changing the login countries reuses the stored sessions; a country eufy does not serve leaves the ones before it in use and is reported ([#449](https://github.com/alaraun/python-eufy-home-security/issues/449)) ([677dd07](https://github.com/alaraun/python-eufy-home-security/commit/677dd07dd768a04affd054fbda82e33d1eed92b1))
* **cloud:** `async_try_countries` can be called with `login=False`, and a login eufy refused it with HTTP 401 is not repeated by the next device list ([#473](https://github.com/alaraun/python-eufy-home-security/issues/473)) ([585cba4](https://github.com/alaraun/python-eufy-home-security/commit/585cba4729102769ec3b944be36d84111f9d5ee3))
* **cloud:** while eufy refuses an account, the library signs in again after 6, 12 and then every 24 hours instead of every 6 hours or more often, and no longer has a new code e-mailed for a session eufy never accepted; `LoginRefusedError` tells a refused login from a refused session ([issue 433](https://github.com/alaraun/python-eufy-home-security/issues/433)) ([#441](https://github.com/alaraun/python-eufy-home-security/issues/441)) ([0cd8a6a](https://github.com/alaraun/python-eufy-home-security/commit/0cd8a6aa58d9efd7290046108209317d282f9880))
* **diagnostics:** the account report gives the time of each lock's last uploaded state, without the state ([#490](https://github.com/alaraun/python-eufy-home-security/issues/490)) ([61e47d5](https://github.com/alaraun/python-eufy-home-security/commit/61e47d5d8c6c40eaac0cac0aa459eed62d9cb754))
* **diagnostics:** the account report says whether a HomeBase itself reports the state and the online status of a lock paired to it ([#492](https://github.com/alaraun/python-eufy-home-security/issues/492)) ([6d4276d](https://github.com/alaraun/python-eufy-home-security/commit/6d4276d1abe9844cc9a62f3f4305ae60f68486d2))
* **locks:** a lock or unlock push names how the lock was operated by [@zappoo](https://github.com/zappoo) in [#471](https://github.com/alaraun/python-eufy-home-security/issues/471) ([072a631](https://github.com/alaraun/python-eufy-home-security/commit/072a6314db9c6a019e5eade67442c0aeaf015c60))
* **locks:** confirm a lock command on a T8500 or T8510 by the status message the lock sends itself, and take its state from it ([#484](https://github.com/alaraun/python-eufy-home-security/issues/484)) ([b15efef](https://github.com/alaraun/python-eufy-home-security/commit/b15efeffc040401687e01e429234f83b97530be9))
* **locks:** confirm a lock command on a T8520 or T8530 by the status message the lock sends itself, and follow it when the lock is moved by hand ([#480](https://github.com/alaraun/python-eufy-home-security/issues/480)) ([5b2d827](https://github.com/alaraun/python-eufy-home-security/commit/5b2d827e878ca0646ed878a6859b68b428d281a8))
* **locks:** lock and unlock the Bluetooth locks T8500 and T8510 through the station they are paired to by [@fulviofreitas](https://github.com/fulviofreitas) in [#386](https://github.com/alaraun/python-eufy-home-security/issues/386) ([384f82f](https://github.com/alaraun/python-eufy-home-security/commit/384f82f3e0be628e17f424cba2daf979a8d3f72f))
* **locks:** read a lock's settings from the device list (auto-lock, wrong-try protection, sound, notifications) ([#485](https://github.com/alaraun/python-eufy-home-security/issues/485)) ([6b0c886](https://github.com/alaraun/python-eufy-home-security/commit/6b0c88652d12650945c005b4f9c9959f2ea766cf))
* **p2p:** the debug log gives the command numbers of a station message the session itself does not use ([#489](https://github.com/alaraun/python-eufy-home-security/issues/489)) ([da7f02f](https://github.com/alaraun/python-eufy-home-security/commit/da7f02f36c81d595aee08c12c130bcabb2cda1ed))
* refresh the device list without a login (`async_refresh_cloud_state(login=False)`) and emit `DeviceListFetched` for every fetched list; the session check now applies its list ([#442](https://github.com/alaraun/python-eufy-home-security/issues/442)) ([d0f480d](https://github.com/alaraun/python-eufy-home-security/commit/d0f480debfbed49c3e8cb7d4a9eb4e4dd186cc61))
* **rtc:** deliver the sound of a WebRTC live view where the camera sends AAC-LC (declared from the eufy app, not verified on hardware) ([issue 182](https://github.com/alaraun/homeassistant-eufy-home-security/issues/182), [issue 268](https://github.com/alaraun/homeassistant-eufy-home-security/issues/268)) ([#431](https://github.com/alaraun/python-eufy-home-security/issues/431)) ([4dbc2cf](https://github.com/alaraun/python-eufy-home-security/commit/4dbc2cf9076371e5daa425f19cbc1ebc99104512))
* **rtc:** live view, live image and live snapshot of a camera, doorbell or video lock on its own that the eufy app reaches only over WebRTC, such as a T8223 on Wi-Fi (`rtc=True`; declared, not tested on hardware) ([integration issue 353](https://github.com/alaraun/homeassistant-eufy-home-security/issues/353)) ([#430](https://github.com/alaraun/python-eufy-home-security/issues/430)) ([024aecd](https://github.com/alaraun/python-eufy-home-security/commit/024aecd40645be6ea10f986017ad5454356237aa))
* **rtc:** show several cameras in one live view behind a T8N00, T9000, T7000 or T8040 (`Station.async_open_live_grid`; reported by a user on a T8N00, declared for the others) by [@getsaf](https://github.com/getsaf) in [#426](https://github.com/alaraun/python-eufy-home-security/issues/426) ([d727c75](https://github.com/alaraun/python-eufy-home-security/commit/d727c758a2d96662fb7fd89247868ff6bed9c693))
* **rtc:** talkback on WebRTC live views, in full duplex and push-to-talk, except to a camera that sends AAC-ELD sound (declared, not verified on hardware) ([#432](https://github.com/alaraun/python-eufy-home-security/issues/432)) ([e253c64](https://github.com/alaraun/python-eufy-home-security/commit/e253c64d201d321bf8edcc62cfa4a56dd0ac0596))
* say on alarm, alarm-delay and guard-mode changes whether their origin is authenticated ([#456](https://github.com/alaraun/python-eufy-home-security/issues/456)) ([fe1985b](https://github.com/alaraun/python-eufy-home-security/commit/fe1985b934f4828d489282b100682fbaff71fbdc))
* **station:** `CameraImage.started_at`, the aware start time of the recording or still an image shows ([#444](https://github.com/alaraun/python-eufy-home-security/issues/444)) ([517540a](https://github.com/alaraun/python-eufy-home-security/commit/517540a6eab41953c91f8be6e4d539047221b7ce))
* the debug log says which audio a live view carries and whether it is delivered ([issue 360](https://github.com/alaraun/homeassistant-eufy-home-security/issues/360)) ([#447](https://github.com/alaraun/python-eufy-home-security/issues/447)) ([59aa7aa](https://github.com/alaraun/python-eufy-home-security/commit/59aa7aad373c7e33dae252ff265abfbe839fbc08))
* warn once per start when a station that had a session key of its own connects without one ([#462](https://github.com/alaraun/python-eufy-home-security/issues/462)) ([4518e78](https://github.com/alaraun/python-eufy-home-security/commit/4518e78065ada206883e182fd6cef449af157fe3))


### Bug Fixes

* a device two login countries list stays listed while one of them has not answered ([#451](https://github.com/alaraun/python-eufy-home-security/issues/451)) ([a67739b](https://github.com/alaraun/python-eufy-home-security/commit/a67739b62ef99d2c36a23ba763c6e92d6887bf7e))
* a late, older device list no longer puts back old names and settings ([#442](https://github.com/alaraun/python-eufy-home-security/issues/442)) ([d0f480d](https://github.com/alaraun/python-eufy-home-security/commit/d0f480debfbed49c3e8cb7d4a9eb4e4dd186cc61))
* a removed login country whose session lapsed gets no login, asks for no code and no longer keeps a new country from being tried; a password only a new country refuses is kept and reported ([#451](https://github.com/alaraun/python-eufy-home-security/issues/451)) ([a67739b](https://github.com/alaraun/python-eufy-home-security/commit/a67739b62ef99d2c36a23ba763c6e92d6887bf7e))
* **cli:** `diagnose rtc --secrets` works on Windows ([#453](https://github.com/alaraun/python-eufy-home-security/issues/453)) ([57cd496](https://github.com/alaraun/python-eufy-home-security/commit/57cd496f68fa102356a284983d0aea363237ffb8))
* **client:** finish a cancelled close and still raise the cancel ([#457](https://github.com/alaraun/python-eufy-home-security/issues/457)) ([48456e8](https://github.com/alaraun/python-eufy-home-security/commit/48456e83a494ccad022b07dce1b14d2a26ae1d1e))
* **client:** let a closed client write nothing more to its store ([#461](https://github.com/alaraun/python-eufy-home-security/issues/461)) ([a4eaa78](https://github.com/alaraun/python-eufy-home-security/commit/a4eaa787fa2acb85194b202df8c0d0979828b2b2))
* **cloud:** a login country that is only being tried is no longer reported as waiting, nor its devices as missing from the device list ([#472](https://github.com/alaraun/python-eufy-home-security/issues/472)) ([e0363a1](https://github.com/alaraun/python-eufy-home-security/commit/e0363a1eac5bf8b8acd48d2e6948cf262be31135))
* **cloud:** a new login country that refused the password gets the same password again only when asked to ([#464](https://github.com/alaraun/python-eufy-home-security/issues/464)) ([7985dcc](https://github.com/alaraun/python-eufy-home-security/commit/7985dcc041723c762a036ab3b55776e482637da7))
* **cloud:** a redirected cloud request sends the session token only to eufy's own hosts over https ([#453](https://github.com/alaraun/python-eufy-home-security/issues/453)) ([57cd496](https://github.com/alaraun/python-eufy-home-security/commit/57cd496f68fa102356a284983d0aea363237ffb8))
* **cloud:** accounts whose login answer names two different ids can list their devices, and a session refused right after its login no longer costs a second login and e-mailed code ([issue 433](https://github.com/alaraun/python-eufy-home-security/issues/433)) ([#436](https://github.com/alaraun/python-eufy-home-security/issues/436)) ([e357b07](https://github.com/alaraun/python-eufy-home-security/commit/e357b078276a66d6782cfa1864295d2919fab3d9))
* **cloud:** on an account with two-step verification, no new code is e-mailed when eufy refuses the device list right after a sign-in; a refused sign-in country can be signed in to alone (`SessionRejectedError.scope`, `async_login(scope=...)`) ([#448](https://github.com/alaraun/python-eufy-home-security/issues/448)) ([9e91a67](https://github.com/alaraun/python-eufy-home-security/commit/9e91a67e18b0590d1c434031a0e575a7ec95771e))
* **cloud:** the debug log and the wire dump no longer show a session token that eufy quotes in an error answer ([#436](https://github.com/alaraun/python-eufy-home-security/issues/436)) ([e357b07](https://github.com/alaraun/python-eufy-home-security/commit/e357b078276a66d6782cfa1864295d2919fab3d9))
* **devices:** battery cameras and doorbells the library has no settings for are no longer kept awake by an open connection ([#474](https://github.com/alaraun/python-eufy-home-security/issues/474)) ([c5a6aa9](https://github.com/alaraun/python-eufy-home-security/commit/c5a6aa97bfe85e8f3fd6e160142e0e9d3713a64f))
* **devices:** the T6310 baby monitor is a camera, so a consumer can offer its live view: a product the eufy app files under no category is one when the app opens its live stream (declared, not tested on hardware) ([integration issue 400](https://github.com/alaraun/homeassistant-eufy-home-security/issues/400)) ([#491](https://github.com/alaraun/python-eufy-home-security/issues/491)) ([4322073](https://github.com/alaraun/python-eufy-home-security/commit/43220738eac503b93d4a1d87e8a12a78043e5fa3))
* **guard:** a late cloud push no longer replaces the guard mode the station itself reported, or ends an alarm ([#486](https://github.com/alaraun/python-eufy-home-security/issues/486)) ([ecbe86f](https://github.com/alaraun/python-eufy-home-security/commit/ecbe86fc0fec06231a9303fd5da9bc3878fb497d))
* **images:** the event image of a standalone camera that names its stills up to 15 s before the detection is no longer refused ([issue 381](https://github.com/alaraun/homeassistant-eufy-home-security/issues/381)) ([#470](https://github.com/alaraun/python-eufy-home-security/issues/470)) ([d8146c6](https://github.com/alaraun/python-eufy-home-security/commit/d8146c68fceff63a92943d375549e37dd3514d0d))
* keep keys out of the repr of the objects that hold them ([#454](https://github.com/alaraun/python-eufy-home-security/issues/454)) ([527fb60](https://github.com/alaraun/python-eufy-home-security/commit/527fb60a8298d8a9c120571d868fef31b2424b13))
* **locks:** a late answer to an earlier lock command no longer decides the next one before it is sent ([#487](https://github.com/alaraun/python-eufy-home-security/issues/487)) ([6fde655](https://github.com/alaraun/python-eufy-home-security/commit/6fde65527ef413d17257c8fce91c19c869a825e6))
* **locks:** a lock reads the same state after a restart, an open one no longer as locked ([#487](https://github.com/alaraun/python-eufy-home-security/issues/487)) ([6fde655](https://github.com/alaraun/python-eufy-home-security/commit/6fde65527ef413d17257c8fce91c19c869a825e6))
* **locks:** a lock that went offline behind its station no longer reads locked again from the station's old value while the station lists it as offline ([#490](https://github.com/alaraun/python-eufy-home-security/issues/490)) ([61e47d5](https://github.com/alaraun/python-eufy-home-security/commit/61e47d5d8c6c40eaac0cac0aa459eed62d9cb754))
* **locks:** a refused 1940 lock command never returns locked because of an earlier status report ([#487](https://github.com/alaraun/python-eufy-home-security/issues/487)) ([6fde655](https://github.com/alaraun/python-eufy-home-security/commit/6fde65527ef413d17257c8fce91c19c869a825e6))
* **locks:** an open lock no longer reads locked from a device list copy or lock push dated up to 30 s before its unlock ([#483](https://github.com/alaraun/python-eufy-home-security/issues/483)) ([ce04d91](https://github.com/alaraun/python-eufy-home-security/commit/ce04d918c103036eed493a01b7440af36ce731ca))
* **locks:** take a lock push that names no device, and read the device list once after a lock command times out by [@zappoo](https://github.com/zappoo) in [#476](https://github.com/alaraun/python-eufy-home-security/issues/476) ([58f9250](https://github.com/alaraun/python-eufy-home-security/commit/58f92500102fe153fad6299f5c1cc7549cabd699))
* **mqtt:** a lock command over MQTT the lock refused never returns locked because of an earlier status report ([#487](https://github.com/alaraun/python-eufy-home-security/issues/487)) ([6fde655](https://github.com/alaraun/python-eufy-home-security/commit/6fde65527ef413d17257c8fce91c19c869a825e6))
* **p2p:** a device that is its own station is read whatever labels its parameters carry; a T8360, which sends the labels 0 and 1000, no longer times out ([issue 435](https://github.com/alaraun/python-eufy-home-security/issues/435)) ([#437](https://github.com/alaraun/python-eufy-home-security/issues/437)) ([813afc0](https://github.com/alaraun/python-eufy-home-security/commit/813afc063bd8aafaecaffb0bb4a6ef1b80db2a53))
* **p2p:** bound a picture sent in parts and lose only a bad frame ([#457](https://github.com/alaraun/python-eufy-home-security/issues/457)) ([48456e8](https://github.com/alaraun/python-eufy-home-security/commit/48456e83a494ccad022b07dce1b14d2a26ae1d1e))
* **p2p:** diagnostics name the format of a camera's sound that the library does not decode ([#468](https://github.com/alaraun/python-eufy-home-security/issues/468)) ([d611106](https://github.com/alaraun/python-eufy-home-security/commit/d611106eecf50b2095a1a470f56d344cbc2e2191))
* **push:** a lock or unlock notification names the lock's user by [@zappoo](https://github.com/zappoo) in [#467](https://github.com/alaraun/python-eufy-home-security/issues/467) ([2739d34](https://github.com/alaraun/python-eufy-home-security/commit/2739d3470be0d8d2ee270dd15d6e73bb4fa990e9))
* **push:** a smart lock's notification in the short message form is no longer reported as motion, and a locked notification that follows an unlocked one in the same session is no longer dropped ([#445](https://github.com/alaraun/python-eufy-home-security/issues/445)) ([db4b500](https://github.com/alaraun/python-eufy-home-security/commit/db4b50015c84575cbf25570cc6ec4bb56ff74e2b))
* **push:** motion or a person at a video lock was reported as a recognised person when the notification carried an account name; it is now reported as motion or a person ([integration issue 368](https://github.com/alaraun/homeassistant-eufy-home-security/issues/368)) ([#443](https://github.com/alaraun/python-eufy-home-security/issues/443)) ([dcfa33f](https://github.com/alaraun/python-eufy-home-security/commit/dcfa33f20411e8b77257d2e738a0e5edb27937d6))
* raise DeviceTimeoutError when a walk test was not sent in time ([#454](https://github.com/alaraun/python-eufy-home-security/issues/454)) ([527fb60](https://github.com/alaraun/python-eufy-home-security/commit/527fb60a8298d8a9c120571d868fef31b2424b13))
* raise typed errors for lock commands built from bad data, no longer a `ValueError` ([#454](https://github.com/alaraun/python-eufy-home-security/issues/454)) ([527fb60](https://github.com/alaraun/python-eufy-home-security/commit/527fb60a8298d8a9c120571d868fef31b2424b13))
* **rtc:** a live view asked again while its cancelled or failed open is still being torn down opens after it, instead of raising `LiveCallBusyError` (cameras behind a T9000, T8N00, T7000 or T8040, and devices on their own over WebRTC) ([#434](https://github.com/alaraun/python-eufy-home-security/issues/434)) ([ebeaa0b](https://github.com/alaraun/python-eufy-home-security/commit/ebeaa0b7d5820a8ea22f2e3316275be6ea00957f))
* **rtc:** end the sign-in of a live view after 60 s ([#457](https://github.com/alaraun/python-eufy-home-security/issues/457)) ([48456e8](https://github.com/alaraun/python-eufy-home-security/commit/48456e83a494ccad022b07dce1b14d2a26ae1d1e))
* **rtc:** let the station's firmware, not a clear frame, decide whether commands are encrypted ([#460](https://github.com/alaraun/python-eufy-home-security/issues/460)) ([09a64e3](https://github.com/alaraun/python-eufy-home-security/commit/09a64e3a94fbef100a55305054729cede2df4ad2))
* **rtc:** tell the station the bandwidth of a live call, so the first keyframes behind an NVR S4 Max (T8N00) arrive whole (reported by a user) by [@getsaf](https://github.com/getsaf) in [#422](https://github.com/alaraun/python-eufy-home-security/issues/422) ([744ca43](https://github.com/alaraun/python-eufy-home-security/commit/744ca438419171e3dcf0d972afc368dbf410e025))
* send a password eufy refused again only when asked to ([#458](https://github.com/alaraun/python-eufy-home-security/issues/458)) ([64842ba](https://github.com/alaraun/python-eufy-home-security/commit/64842bab9494d6a6750234c1a1f6c84fea3df572))
* show the loitering switch, range and length of the T8213 and the auto-response switch of the T8214 and T8214C when the doorbell reports them in a second form the eufy app also reads (declared, not tested on hardware) ([issue 380](https://github.com/alaraun/homeassistant-eufy-home-security/issues/380)) ([#469](https://github.com/alaraun/python-eufy-home-security/issues/469)) ([efdacfc](https://github.com/alaraun/python-eufy-home-security/commit/efdacfca83d6a2637d45439f0081599a00d5dc49))
* **station:** change detection types a standalone camera never reports by [@brei0x](https://github.com/brei0x) in [#475](https://github.com/alaraun/python-eufy-home-security/issues/475) ([3c11a80](https://github.com/alaraun/python-eufy-home-security/commit/3c11a800d2b0849e51ea377398534038fcc1d3ea))
* **station:** the first mode-actions change on a battery camera is no longer refused as "configuration changed" when nothing changed ([#439](https://github.com/alaraun/python-eufy-home-security/issues/439)) ([d303bb5](https://github.com/alaraun/python-eufy-home-security/commit/d303bb5fbdfd6660d125c16ddc1bd377e4030a4a))
* tell a write refused for an unknown current value from an ignored one ([#454](https://github.com/alaraun/python-eufy-home-security/issues/454)) ([527fb60](https://github.com/alaraun/python-eufy-home-security/commit/527fb60a8298d8a9c120571d868fef31b2424b13))
* the debug log masks the rejected key in a session-key request ([#453](https://github.com/alaraun/python-eufy-home-security/issues/453)) ([57cd496](https://github.com/alaraun/python-eufy-home-security/commit/57cd496f68fa102356a284983d0aea363237ffb8))


### Documentation

* getting started says to create the Home Assistant store private; the signaling page says how little its packet keys protect ([#450](https://github.com/alaraun/python-eufy-home-security/issues/450)) ([49c908a](https://github.com/alaraun/python-eufy-home-security/commit/49c908a37d6dafe65b7ab8b5cb72903fdf716776))
* Home Assistant's HLS scrambles H.265 after a size change ([#481](https://github.com/alaraun/python-eufy-home-security/issues/481)) ([1633ec2](https://github.com/alaraun/python-eufy-home-security/commit/1633ec27c6b102ad27f1af2570d071c16d94503c))
* live view over WebRTC behind a HomeBase 3 and a HomeBase Professional S1 is no longer called experimental; arming over WebRTC, sound, talkback, devices on their own and other stations still are ([#455](https://github.com/alaraun/python-eufy-home-security/issues/455)) ([6581a44](https://github.com/alaraun/python-eufy-home-security/commit/6581a44c1dd855ab14115a5d44e5318ce9de91ea))
* live-view bandwidth and grid run; tests for shared masks ([#479](https://github.com/alaraun/python-eufy-home-security/issues/479)) ([480826c](https://github.com/alaraun/python-eufy-home-security/commit/480826c99a6726f2080f98e56bc7264160640280))
* name the state events that can come from an unauthenticated frame ([#454](https://github.com/alaraun/python-eufy-home-security/issues/454)) ([527fb60](https://github.com/alaraun/python-eufy-home-security/commit/527fb60a8298d8a9c120571d868fef31b2424b13))
* record a change of the login countries on a real account ([#463](https://github.com/alaraun/python-eufy-home-security/issues/463)) ([8047295](https://github.com/alaraun/python-eufy-home-security/commit/80472953b817dde9a163f18330b5c40e9c2284a5))
* record the reported live view behind a HomeBase Professional S1 and a Network Video Recorder S4 ([#428](https://github.com/alaraun/python-eufy-home-security/issues/428)) ([e573378](https://github.com/alaraun/python-eufy-home-security/commit/e573378dedaea9d88ea97ceaf849686bcdf8fc6b))
* T8173 declares the preset store; three cameras reported by a user ([#478](https://github.com/alaraun/python-eufy-home-security/issues/478)) ([6ceaf40](https://github.com/alaraun/python-eufy-home-security/commit/6ceaf40d4f1d3568379121fb1c8737d7bc2e7f62))


### New contributors

* [@fulviofreitas](https://github.com/fulviofreitas) made their first contribution in [PR 386](https://github.com/alaraun/python-eufy-home-security/pull/386)
* [@zappoo](https://github.com/zappoo) made their first contribution in [PR 467](https://github.com/alaraun/python-eufy-home-security/pull/467)
* [@getsaf](https://github.com/getsaf) made their first contribution in [PR 422](https://github.com/alaraun/python-eufy-home-security/pull/422)
* [@brei0x](https://github.com/brei0x) made their first contribution in [PR 475](https://github.com/alaraun/python-eufy-home-security/pull/475)

## [0.4.32](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.31...v0.4.32) (2026-12-26)


### Features

* read and change Record and Notification per guard mode on a camera without a HomeBase that has them only in the cloud's copy (declared, not tested on hardware) ([integration issue 310](https://github.com/alaraun/homeassistant-eufy-home-security/issues/310)) ([#418](https://github.com/alaraun/python-eufy-home-security/issues/418)) ([33b180d](https://github.com/alaraun/python-eufy-home-security/commit/33b180dd68e0d12ccad8446f24b87db640d8c452))
* **rtc:** build the live open of 45 more products behind a T9000, T8N00, T7000 or T8040, the T8416 and T8417 among them (declared, not tested on hardware) ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#416](https://github.com/alaraun/python-eufy-home-security/issues/416)) ([8bb7552](https://github.com/alaraun/python-eufy-home-security/commit/8bb755271bd31d8eadde5f128612e7e92c86a0d8))
* **rtc:** live view, live image and live snapshot of cameras behind a T9000, T8N00, T7000 or T8040, one live view at a time (declared, not tested on hardware, [issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#419](https://github.com/alaraun/python-eufy-home-security/issues/419)) ([15595f0](https://github.com/alaraun/python-eufy-home-security/commit/15595f02763a3c8ff103baf1d5dfb5a78653e8dc))


### Bug Fixes

* **rtc:** a station reached only over WebRTC is no longer held at a signaling server that is gone after refusing a call ([issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#420](https://github.com/alaraun/python-eufy-home-security/issues/420)) ([a1a7f7d](https://github.com/alaraun/python-eufy-home-security/commit/a1a7f7d3c17ccf6d0b83ca38f74986bd89ffdfcb))
* **rtc:** confirm an arm over WebRTC that the station answers with a positive code before it counts as armed ([#415](https://github.com/alaraun/python-eufy-home-security/issues/415)) ([1a7efd2](https://github.com/alaraun/python-eufy-home-security/commit/1a7efd25269126f8114984600638774f1ee298a4))
* **rtc:** send the live open over WebRTC as the eufy app does: its message id at the top level too, and the moving lens named for the T8172, T8172E, T8174 and T8115 (declared, not tested on hardware) ([issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#421](https://github.com/alaraun/python-eufy-home-security/issues/421)) ([231f4bf](https://github.com/alaraun/python-eufy-home-security/commit/231f4bf338ed06c8bfb613ef4df093965636f6b3))


### New contributors

* [@TanelVari](https://github.com/TanelVari) made their first contribution in [PR 411](https://github.com/alaraun/python-eufy-home-security/pull/411)

## [0.4.31](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.30...v0.4.31) (2026-12-25)


### Features

* **rtc:** ask the camera for a new keyframe after a loss in a WebRTC live view, and send receiver reports ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#409](https://github.com/alaraun/python-eufy-home-security/issues/409)) ([7fc09fd](https://github.com/alaraun/python-eufy-home-security/commit/7fc09fdea539be38e5bb1574ec51d6ff8f156f65))
* **rtc:** tell the signaling server when a WebRTC call connects and ends, as the eufy app does ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#414](https://github.com/alaraun/python-eufy-home-security/issues/414)) ([6f83c4e](https://github.com/alaraun/python-eufy-home-security/commit/6f83c4ea8d81ea07bf7572152a7e0c28eb5118fa))


### Bug Fixes

* **cli:** keep the numbers of a silent WebRTC link in diagnose rtc ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#412](https://github.com/alaraun/python-eufy-home-security/issues/412)) ([7aa1e58](https://github.com/alaraun/python-eufy-home-security/commit/7aa1e582def66495dd3b0be1c876dd968b183a34))
* **rtc:** answer an MTU probe on a live call with 34 bytes ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#409](https://github.com/alaraun/python-eufy-home-security/issues/409)) ([7fc09fd](https://github.com/alaraun/python-eufy-home-security/commit/7fc09fdea539be38e5bb1574ec51d6ff8f156f65))
* **rtc:** ask a WebRTC station for its parameters in the eufy app's form ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#410](https://github.com/alaraun/python-eufy-home-security/issues/410)) ([4f69738](https://github.com/alaraun/python-eufy-home-security/commit/4f697386b5789521aac6bcb4e9832004347632b8))
* **rtc:** name channel 0 in a live call, as the eufy app does ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#409](https://github.com/alaraun/python-eufy-home-security/issues/409)) ([7fc09fd](https://github.com/alaraun/python-eufy-home-security/commit/7fc09fdea539be38e5bb1574ec51d6ff8f156f65))
* **rtc:** open a notification encrypted with the last call's key after a reconnect ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#410](https://github.com/alaraun/python-eufy-home-security/issues/410)) ([4f69738](https://github.com/alaraun/python-eufy-home-security/commit/4f697386b5789521aac6bcb4e9832004347632b8))
* **rtc:** pace the WebRTC signaling as the eufy app does, without a ping ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#412](https://github.com/alaraun/python-eufy-home-security/issues/412)) ([7aa1e58](https://github.com/alaraun/python-eufy-home-security/commit/7aa1e582def66495dd3b0be1c876dd968b183a34))
* **rtc:** pause between calls to a WebRTC station that connects but never sends anything ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#412](https://github.com/alaraun/python-eufy-home-security/issues/412)) ([7aa1e58](https://github.com/alaraun/python-eufy-home-security/commit/7aa1e582def66495dd3b0be1c876dd968b183a34))
* **rtc:** read a WebRTC station's long answers when they come in several messages ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#410](https://github.com/alaraun/python-eufy-home-security/issues/410)) ([4f69738](https://github.com/alaraun/python-eufy-home-security/commit/4f697386b5789521aac6bcb4e9832004347632b8))
* **rtc:** read the station's second data-channel stream, so the state of a station served over WebRTC arrives ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#408](https://github.com/alaraun/python-eufy-home-security/issues/408)) ([24410c7](https://github.com/alaraun/python-eufy-home-security/commit/24410c7f51288e79122472708a29581f7f8b9294))
* **rtc:** replace a WebRTC data link the station went silent on after about 11 s ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#412](https://github.com/alaraun/python-eufy-home-security/issues/412)) ([7aa1e58](https://github.com/alaraun/python-eufy-home-security/commit/7aa1e582def66495dd3b0be1c876dd968b183a34))
* **rtc:** send a live call's candidates again until the station acknowledges them ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#409](https://github.com/alaraun/python-eufy-home-security/issues/409)) ([7fc09fd](https://github.com/alaraun/python-eufy-home-security/commit/7fc09fdea539be38e5bb1574ec51d6ff8f156f65))
* **rtc:** send a WebRTC live view's commands in the eufy app's form ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#413](https://github.com/alaraun/python-eufy-home-security/issues/413)) ([f140bd2](https://github.com/alaraun/python-eufy-home-security/commit/f140bd2d5f37d489419407ff36fd695bb94cd0a7))
* **rtc:** send commands unencrypted to a WebRTC station on firmware for which the eufy app does ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#410](https://github.com/alaraun/python-eufy-home-security/issues/410)) ([4f69738](https://github.com/alaraun/python-eufy-home-security/commit/4f697386b5789521aac6bcb4e9832004347632b8))
* **rtc:** send the first command-channel heartbeat of a live call at once ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#409](https://github.com/alaraun/python-eufy-home-security/issues/409)) ([7fc09fd](https://github.com/alaraun/python-eufy-home-security/commit/7fc09fdea539be38e5bb1574ec51d6ff8f156f65))
* **rtc:** take a positive command result as success over WebRTC, as the eufy app does ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#410](https://github.com/alaraun/python-eufy-home-security/issues/410)) ([4f69738](https://github.com/alaraun/python-eufy-home-security/commit/4f697386b5789521aac6bcb4e9832004347632b8))
* **rtc:** take the first picture as a successful live open, and send an unanswered open again ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#409](https://github.com/alaraun/python-eufy-home-security/issues/409)) ([7fc09fd](https://github.com/alaraun/python-eufy-home-security/commit/7fc09fdea539be38e5bb1574ec51d6ff8f156f65))
* **rtc:** use the older message header with a station on older WebRTC software ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#410](https://github.com/alaraun/python-eufy-home-security/issues/410)) ([4f69738](https://github.com/alaraun/python-eufy-home-security/commit/4f697386b5789521aac6bcb4e9832004347632b8))


### Documentation

* **rtc:** record the live view picture users report from a T8215 and a T8223 behind a HomeBase 3 over WebRTC ([#406](https://github.com/alaraun/python-eufy-home-security/issues/406)) ([7caa83a](https://github.com/alaraun/python-eufy-home-security/commit/7caa83aa11d8dd070923fb92fd64f0224e4df50d))

## [0.4.30](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.29...v0.4.30) (2026-12-25)


### Features

* **p2p:** keep the last 20 connects and commands of each station in its stats (`last_connects`, `last_commands`), with what started them, how they ended, how long they took and their age, so that one diagnostics download shows the order of a failure; they hold no values or identifiers and are emptied by a restart ([#401](https://github.com/alaraun/python-eufy-home-security/issues/401)) ([9c864ad](https://github.com/alaraun/python-eufy-home-security/commit/9c864ad58fc227398cd1120cb0ae2ddbf68824e5))
* **rtc:** record in last_attempts how long each WebRTC link was up, what ended it and whether the station still answered or sent data ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#403](https://github.com/alaraun/python-eufy-home-security/issues/403)) ([9b2f61e](https://github.com/alaraun/python-eufy-home-security/commit/9b2f61eb933697ed532c3cf625565fc41224c065))


### Bug Fixes

* **rtc:** key WebRTC calls with the client's own call key, as the eufy app does, and report whether the station's answer repeats it ([#398](https://github.com/alaraun/python-eufy-home-security/issues/398)) ([53dc4e6](https://github.com/alaraun/python-eufy-home-security/commit/53dc4e6e2485d3db5432804c435566a8abb55f3e))
* **rtc:** log in with the key exchange before every WebRTC call: removes the 480 refusals of calls placed after a login with a saved session key (every connect after the first one of a process); report how the last connects ended ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#399](https://github.com/alaraun/python-eufy-home-security/issues/399)) ([fafe88d](https://github.com/alaraun/python-eufy-home-security/commit/fafe88d8303a4057d702a2f98dfc2421307c37d2))
* **rtc:** never take the client's own ICE candidate as the station's, which could connect the client to itself and leave every command unanswered ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#397](https://github.com/alaraun/python-eufy-home-security/issues/397)) ([022bdea](https://github.com/alaraun/python-eufy-home-security/commit/022bdea5b1ae0e661a570ca7345760b3760fefa8))
* **rtc:** offer the client's own relay ICE candidate only when no direct path answers, 1 to 8 s after its checks begin (the library's own choice; the eufy app always offers it) ([#405](https://github.com/alaraun/python-eufy-home-security/issues/405)) ([63ba166](https://github.com/alaraun/python-eufy-home-security/commit/63ba1661944c5f26b48ff96ee754d97d397f3582))
* **rtc:** send a WebRTC call again until the station answers it, as the eufy app does, and place a new one after 20 s of silence (10 s for a live view); a station that stays silent is called less often, with pauses of up to 64 s; a live view no longer hangs when another one replaces the signaling login; diagnostics show how many calls and copies each connect took ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#400](https://github.com/alaraun/python-eufy-home-security/issues/400)) ([b800788](https://github.com/alaraun/python-eufy-home-security/commit/b800788c2d49a9d174accdce94e2aeebb1114ff8))
* **rtc:** send the eufy app's heartbeat on WebRTC data channels, so an idle connection to a HomeBase 3 is no longer lost after about 50 s ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#402](https://github.com/alaraun/python-eufy-home-security/issues/402)) ([86563eb](https://github.com/alaraun/python-eufy-home-security/commit/86563eb24d812fa38edc405238e6f50a71cd7b1b))
* **rtc:** the sign-in for WebRTC no longer fails when the host's clock differs from eufy's server by a second or more, which also happened now and then with a correct clock ([#399](https://github.com/alaraun/python-eufy-home-security/issues/399)) ([fafe88d](https://github.com/alaraun/python-eufy-home-security/commit/fafe88d8303a4057d702a2f98dfc2421307c37d2))
* **testing:** `short_timeouts` also shortens the wait for an unanswered storage query ([#395](https://github.com/alaraun/python-eufy-home-security/issues/395)) ([3a4a265](https://github.com/alaraun/python-eufy-home-security/commit/3a4a265d6de465da1c51cda7ab807bd693d3b586))


### Documentation

* say that WebRTC connections are set up by eufy's servers and may run over eufy's relay, also on the station's LAN ([#404](https://github.com/alaraun/python-eufy-home-security/issues/404)) ([d4cf7db](https://github.com/alaraun/python-eufy-home-security/commit/d4cf7dbd356cf8a797b43ec3639b45d74f057103))

## [0.4.29](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.28...v0.4.29) (2026-12-24)


### Features

* **locks:** report whether eufy lists a lock without a held session as online (EufySecurity.device_online, DeviceOnlineChanged), confirmed by a second device list, and add the status values to the account report ([integration issue 331](https://github.com/alaraun/homeassistant-eufy-home-security/issues/331)) ([#389](https://github.com/alaraun/python-eufy-home-security/issues/389)) ([41e3063](https://github.com/alaraun/python-eufy-home-security/commit/41e3063e170416a79ee911a249cec4c55a82e001))
* read and change Record and Notification per guard mode on a camera or doorbell without a HomeBase (declared, not tested on hardware) ([integration issue 310](https://github.com/alaraun/homeassistant-eufy-home-security/issues/310)) ([#390](https://github.com/alaraun/python-eufy-home-security/issues/390)) ([d4cb4b2](https://github.com/alaraun/python-eufy-home-security/commit/d4cb4b28e8bf555e7ceb8d72014ea3c10d6849a7))
* **recordings:** `async_list_recordings` and `async_list_recordings_page` take a `zone` that says which day is today, and the newest recorded image is looked for from the station's own today ([#382](https://github.com/alaraun/python-eufy-home-security/issues/382)) ([232b623](https://github.com/alaraun/python-eufy-home-security/commit/232b623f56edeb14929c32962156a4201d21f253))
* **station:** `Station.async_device_zone()` gives the time zone a station's clock follows, for a sync to list recordings by the station's days ([#393](https://github.com/alaraun/python-eufy-home-security/issues/393)) ([11b1563](https://github.com/alaraun/python-eufy-home-security/commit/11b1563baa934d42a621946594a4d3efdd775a3c))


### Bug Fixes

* **client:** keep the newest device list when a discovery and a cloud-state refresh overlap ([#392](https://github.com/alaraun/python-eufy-home-security/issues/392)) ([2e89ee5](https://github.com/alaraun/python-eufy-home-security/commit/2e89ee52018eb71c8e8d75c58f490f741b83dcd8))
* **locks:** a ring, person, motion or other detection push of a lock ends its offline reading at once, as a lock or unlock push does ([integration issue 331](https://github.com/alaraun/homeassistant-eufy-home-security/issues/331)) ([#394](https://github.com/alaraun/python-eufy-home-security/issues/394)) ([1ce6569](https://github.com/alaraun/python-eufy-home-security/commit/1ce6569f804fcab670d41dafc8a412dc83013533))
* read and change a doorbell's streaming quality without losing its video encoding format (declared, not tested on hardware) ([integration issue 221](https://github.com/alaraun/homeassistant-eufy-home-security/issues/221)) ([#391](https://github.com/alaraun/python-eufy-home-security/issues/391)) ([f0f2faf](https://github.com/alaraun/python-eufy-home-security/commit/f0f2fafad2ccab6d8317790252bb808d356d4323))
* **rtc:** check and take off the trailer a station puts behind every frame of a WebRTC live call, as the eufy app does ([integration issue 324](https://github.com/alaraun/homeassistant-eufy-home-security/issues/324), [integration issue 268](https://github.com/alaraun/homeassistant-eufy-home-security/issues/268)) ([#388](https://github.com/alaraun/python-eufy-home-security/issues/388)) ([5c070e6](https://github.com/alaraun/python-eufy-home-security/commit/5c070e67b6475883bf298c98e274d3514722adbe))
* **rtc:** the diagnostics keep how a WebRTC station's last answer carried its key when later calls get no answer ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#387](https://github.com/alaraun/python-eufy-home-security/issues/387)) ([1ac6d28](https://github.com/alaraun/python-eufy-home-security/commit/1ac6d282e862c9b26e6953e4a6b9278a05e6ed21))

## [0.4.28](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.27...v0.4.28) (2026-12-22)


### Features

* **client:** opt-in key override (`async_enable_key_override`): a station whose handshake names a cipher whose key does not open its reply can connect with the key of the same owner that does; the eufy app offers no such choice, not verified on hardware ([integration issue 288](https://github.com/alaraun/homeassistant-eufy-home-security/issues/288), [integration issue 271](https://github.com/alaraun/homeassistant-eufy-home-security/issues/271)) ([#374](https://github.com/alaraun/python-eufy-home-security/issues/374)) ([1001377](https://github.com/alaraun/python-eufy-home-security/commit/10013773e6a920b3b24f57a78d58da068b5f61c1))
* **garage:** `DoorStateReadError` says that the door's state could not be read before an open or close and that no command was sent ([#381](https://github.com/alaraun/python-eufy-home-security/issues/381)) ([e3211f8](https://github.com/alaraun/python-eufy-home-security/commit/e3211f8d6a75179d343408b8916cf9832eb5691b))
* **history:** `async_event_summaries` returns every device's retained event count and newest still of a station in one query by [@screamerbg](https://github.com/screamerbg) in [#366](https://github.com/alaraun/python-eufy-home-security/issues/366) ([ec1e7c6](https://github.com/alaraun/python-eufy-home-security/commit/ec1e7c652e9299eeee81d3fd1da059a135d439a4))
* **history:** `async_list_history_dates` returns the dates that hold recordings or other history rows on a station, in one query by [@screamerbg](https://github.com/screamerbg) in [#367](https://github.com/alaraun/python-eufy-home-security/issues/367) ([426403e](https://github.com/alaraun/python-eufy-home-security/commit/426403e247b550bd24c48167e086ad2a91e2610d))
* **locks:** give the battery level of a lock no station serves (EufySecurity.lock_battery, has_battery, LockBatteryChanged), and read the level of a lock without a camera on its own from the parameter the eufy app reads ([integration issue 313](https://github.com/alaraun/homeassistant-eufy-home-security/issues/313)) ([#380](https://github.com/alaraun/python-eufy-home-security/issues/380)) ([56ad9e0](https://github.com/alaraun/python-eufy-home-security/commit/56ad9e059cde471382838b97e57f5815c1d50cff))
* **media:** `async_event_trigger_frame` takes `keyframe_number`, a later keyframe than the first of the event's recording by [@screamerbg](https://github.com/screamerbg) in [#368](https://github.com/alaraun/python-eufy-home-security/issues/368) ([932c680](https://github.com/alaraun/python-eufy-home-security/commit/932c680b2796592f5deb80fceb97dceffe8f23cf))
* write the Off guard mode (6) on stations where the eufy app offers it, such as a HomeBase with a keypad ([integration issue 317](https://github.com/alaraun/homeassistant-eufy-home-security/issues/317)) ([#372](https://github.com/alaraun/python-eufy-home-security/issues/372)) ([a0d2474](https://github.com/alaraun/python-eufy-home-security/commit/a0d24742df2e82eb7bfa19a907cbe53d9afc8a67))


### Bug Fixes

* **devices:** a battery lock on its own (T85M0, T8530, T8532, T85M1, T8504) is reached only on demand, so a held session no longer drains its battery ([integration issue 315](https://github.com/alaraun/homeassistant-eufy-home-security/issues/315)) ([#376](https://github.com/alaraun/python-eufy-home-security/issues/376)) ([5215c72](https://github.com/alaraun/python-eufy-home-security/commit/5215c7282962af0ab07abc047413df8cd71ac435))
* **garage:** an open or close reads the door's state from the camera first, so an old state no longer skips a needed command or sends one the door does not need ([#379](https://github.com/alaraun/python-eufy-home-security/issues/379)) ([3d245f3](https://github.com/alaraun/python-eufy-home-security/commit/3d245f30d087a1ad41d9c803dc0df243b06e7d84))
* **locks:** a lock or unlock command is always sent, also when the last known state already is the asked one; an old device-list copy, notification or repeated station value no longer ends the command ([#375](https://github.com/alaraun/python-eufy-home-security/issues/375)) ([fd87cd1](https://github.com/alaraun/python-eufy-home-security/commit/fd87cd1b63a358e66b88ae49e8129987790b67a9))
* **logging:** mask a device's setup code, setup link, P2P license, cpuid, family id and Wi-Fi MAC address in debug logs ([#370](https://github.com/alaraun/python-eufy-home-security/issues/370)) ([f12d9cf](https://github.com/alaraun/python-eufy-home-security/commit/f12d9cf18652afa87a5194cf455d0c91ac14c9ef))
* **rtc:** read a WebRTC live call's media as plain RTP, as the eufy app does, so the video of a camera behind a HomeBase 3 or T8025 is no longer dropped as unauthenticated ([integration issue 268](https://github.com/alaraun/homeassistant-eufy-home-security/issues/268), [integration issue 182](https://github.com/alaraun/homeassistant-eufy-home-security/issues/182), [integration issue 324](https://github.com/alaraun/homeassistant-eufy-home-security/issues/324)) ([#373](https://github.com/alaraun/python-eufy-home-security/issues/373)) ([8a3a2ad](https://github.com/alaraun/python-eufy-home-security/commit/8a3a2ad5cdb11ff68a91ff93400b377171538032))

## [0.4.27](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.26...v0.4.27) (2026-12-18)


### Features

* **broadcast:** add an `on_stream_closed` hook to `StreamBroadcast`, called once per camera stream after it closed (also after a failed or cancelled open), check talkback by what the stream offers so a forwarding wrapper keeps it, and let a caller's timeout end the wait of `aclose()` while the close goes on ([#351](https://github.com/alaraun/python-eufy-home-security/issues/351)) ([46710c8](https://github.com/alaraun/python-eufy-home-security/commit/46710c87b1d22baf7d902abe9fb8fda09ae3272c))
* **client:** `stations` also takes a callable that picks each station's reach (local, remote or excluded), asked once per serial for the client's lifetime, so an excluded station is not connected and newly found stations are still included by [@screamerbg](https://github.com/screamerbg) in [#335](https://github.com/alaraun/python-eufy-home-security/issues/335) ([a2c4e3c](https://github.com/alaraun/python-eufy-home-security/commit/a2c4e3c4c08f1a0bbac90d713dd9db4075aeb1ec))
* **client:** async_read_pending_invites() returns the pending invitations with the login scopes that answered, failed, were not asked, are refused or are suspended, so a consumer can tell a complete read from a partial one ([#359](https://github.com/alaraun/python-eufy-home-security/issues/359)) ([3dcf268](https://github.com/alaraun/python-eufy-home-security/commit/3dcf268ea4ea6719dcb6afc117805736ab2cef4f))
* **cloud:** answer a captcha under the key identity that fetched it, as the eufy app does, and fetch a new captcha picture without a login (`async_new_captcha`) ([issue 298](https://github.com/alaraun/homeassistant-eufy-home-security/issues/298)) ([#344](https://github.com/alaraun/python-eufy-home-security/issues/344)) ([91bb128](https://github.com/alaraun/python-eufy-home-security/commit/91bb1289a7ca633fa4174fa29f5797059f46a871))
* **devices:** extend T8910 motion sensor support, by [@screamerbg](https://github.com/screamerbg) in [#337](https://github.com/alaraun/python-eufy-home-security/issues/337) ([c6ef62c](https://github.com/alaraun/python-eufy-home-security/commit/c6ef62cdc816f4437104ce15d6551702a2ceedc4))
* **history:** history requests for the same station day that start together share one walk of its pages (8 s first-page window, as the eufy app does); requests one after another still walk the day each, reported by [@screamerbg](https://github.com/screamerbg) in [#334](https://github.com/alaraun/python-eufy-home-security/issues/334) ([#341](https://github.com/alaraun/python-eufy-home-security/issues/341)) ([ada8dba](https://github.com/alaraun/python-eufy-home-security/commit/ada8dba4f81a729ae40673aa2ae55cac3d9af05c))
* **live:** live opens behind every station kind the eufy app streams over P2P (HomeBase Mini, HomeBase 1, T8020–T8024), and the T8217's live view behind a HomeBase 2 and those stations (declared, not tested on hardware) ([#353](https://github.com/alaraun/python-eufy-home-security/issues/353)) ([f7beff0](https://github.com/alaraun/python-eufy-home-security/commit/f7beff04fd1ce4dfa5adb972c6ef5726bbf8f1b8))
* **locks:** a lock whose own station is skipped (no WebRTC link, a P2P id that does not parse) is locked over MQTT, as the eufy app does ([#361](https://github.com/alaraun/python-eufy-home-security/issues/361)) ([f735924](https://github.com/alaraun/python-eufy-home-security/commit/f7359245d107535b61c230d299ea4903f524215d))
* **rtc:** bound a live image on a WebRTC live call (RTC_LIVE_IMAGE_TIMEOUT), take a live snapshot from the live call, and add Station.live_route ([#347](https://github.com/alaraun/python-eufy-home-security/issues/347)) ([f426cc3](https://github.com/alaraun/python-eufy-home-security/commit/f426cc3002d463f32e9ebc176361bbfdc0ccd489))
* **rtc:** log a WebRTC live call's receive counts per payload type and SSRC when it ends, one line per drop reason, the counts in `Station.stats().rtc_live_call`, and the station's stream heartbeat no longer read as media (a live view that gets only heartbeats ends with `DeviceTimeoutError` instead of `ProtocolError`) ([integration issue 268](https://github.com/alaraun/homeassistant-eufy-home-security/issues/268)) ([#343](https://github.com/alaraun/python-eufy-home-security/issues/343)) ([d95c3e0](https://github.com/alaraun/python-eufy-home-security/commit/d95c3e077e6f04290c4264578a1c120fdde24345))
* **settings:** decide a camera's per-mode light alarm by its serial as the eufy app does: the light alarm is no longer offered, and its write is refused, on the indoor cameras, SoloCams, floodlights and wall lights whose mode row in the eufy app has none (pass `serial=` to `mode_action_flags`) ([#362](https://github.com/alaraun/python-eufy-home-security/issues/362)) ([ef76839](https://github.com/alaraun/python-eufy-home-security/commit/ef76839eb64f7e4fd5d4bc78cc74e9e8c181a5fc))
* **talkback:** half-duplex (push-to-talk) talkback over P2P for 45 camera models (declared, not verified on hardware), with the 60 s press limit, TalkbackBusyError for -114, talkback_blockers and live-audio readiness ([#354](https://github.com/alaraun/python-eufy-home-security/issues/354)) ([9524262](https://github.com/alaraun/python-eufy-home-security/commit/9524262f8a0f66745f55be0e448544d27457645e))


### Bug Fixes

* **broadcast:** a viewer or capture that joins `StreamBroadcast` while the previous camera stream is still closing gets the next stream instead of an empty one, and the old stream's end no longer closes the new stream ([#355](https://github.com/alaraun/python-eufy-home-security/issues/355)) ([af98406](https://github.com/alaraun/python-eufy-home-security/commit/af9840609ffd74343374a8a27afe449aaec7f6fd))
* **broadcast:** end a viewer whose live stream ended even when it reads slowly, instead of carrying it into the next stream ([#356](https://github.com/alaraun/python-eufy-home-security/issues/356)) ([8898b0a](https://github.com/alaraun/python-eufy-home-security/commit/8898b0a4974fc84c3cece7147f553b8cb8c8f220))
* **client:** convert mapped station reach values through `Reach`, so `"remote"` builds a remote station, a `None` value leaves the station out and an invalid value raises `ValueError` at construction ([#352](https://github.com/alaraun/python-eufy-home-security/issues/352)) ([3e61010](https://github.com/alaraun/python-eufy-home-security/commit/3e61010855f3116a33f55797e035d37bc2e135b7))
* **client:** fetch an on-demand station's cloud state at start, so a restart or reload no longer shows its cached state until the first refresh interval ([#290](https://github.com/alaraun/python-eufy-home-security/issues/290)) ([#364](https://github.com/alaraun/python-eufy-home-security/issues/364)) ([e7ba04e](https://github.com/alaraun/python-eufy-home-security/commit/e7ba04eabd6d7776761610ba81d30582e3b63ee4))
* **client:** validate callable station reach decisions, by [@screamerbg](https://github.com/screamerbg) in [#346](https://github.com/alaraun/python-eufy-home-security/issues/346) ([1ea8235](https://github.com/alaraun/python-eufy-home-security/commit/1ea8235a770640aaee7051993ca9efa0af0ab580))
* **cloud:** keep captcha pictures and ids out of the debug log, and send a login again under a new key exchange after a lapsed-key answer instead of raising a plain CloudApiError ([#348](https://github.com/alaraun/python-eufy-home-security/issues/348)) ([11b1c90](https://github.com/alaraun/python-eufy-home-security/commit/11b1c90f0c9607bbb4686c347cd9043157dab1cc))
* **cloud:** P2P commands, the cipher fetch, the account report and lock commands pick a device's user id by the eufy app's member rule (the owner's `admin_user_id` when the member record names this account, holds one and is not `member_type` 2; the account's own id otherwise): a record without an `admin_user_id` no longer fails with `CloudApiError`; hardware-verification rows for the cipher of a camera shared with a member account ([#338](https://github.com/alaraun/python-eufy-home-security/issues/338)) ([208254b](https://github.com/alaraun/python-eufy-home-security/commit/208254be36055861f867e5ba2fb9ab2525f1329b))
* **events:** deliver each kind of its own in a session as its own alert, so a baby camera's crying after its sound reaches consumers as new ([#350](https://github.com/alaraun/python-eufy-home-security/issues/350)) ([1b1f1d4](https://github.com/alaraun/python-eufy-home-security/commit/1b1f1d4aedf77a6117e58994d4cadc8dea3e4175))
* **history:** native per-camera history filtering on HomeBase 2, by [@screamerbg](https://github.com/screamerbg) in [#336](https://github.com/alaraun/python-eufy-home-security/issues/336) ([d44ddc7](https://github.com/alaraun/python-eufy-home-security/commit/d44ddc7253f1b0963185ebb51da7b21483178bbf))
* **history:** prevent recording loss at timestamp pagination boundaries, by [@screamerbg](https://github.com/screamerbg) in [#360](https://github.com/alaraun/python-eufy-home-security/issues/360) ([6416280](https://github.com/alaraun/python-eufy-home-security/commit/6416280f47105e6f402b27ee13e166fc8aa59628))
* hold camera activity counter baselines across zero readings, so a temporary 0 no longer emits the whole count by [@screamerbg](https://github.com/screamerbg) in [#330](https://github.com/alaraun/python-eufy-home-security/issues/330) ([f1ad198](https://github.com/alaraun/python-eufy-home-security/commit/f1ad198b591e0f570940c3e7c486a1ee15943659))
* **mode-actions:** read a per-mode action mask a station reports as a signed byte (-119 as 137), so a HomeBase 2's mode tables can be read and written ([issue 296](https://github.com/alaraun/homeassistant-eufy-home-security/issues/296)) ([#342](https://github.com/alaraun/python-eufy-home-security/issues/342)) ([7cc74c1](https://github.com/alaraun/python-eufy-home-security/commit/7cc74c1956960346478ca8eddad8327747deb6f3))
* **p2p:** read channel-0 command results as the eufy app does (the code whatever follows it, from a body of up to 132 bytes), resend a busy one once in order and wait up to 20 s for one (35 s for 1001, 1003, 1054, 1060) and up to 30 s for a notify answer ([issue 285](https://github.com/alaraun/homeassistant-eufy-home-security/issues/285)) ([#340](https://github.com/alaraun/python-eufy-home-security/issues/340)) ([4d54aaf](https://github.com/alaraun/python-eufy-home-security/commit/4d54aafb22dd0a544c415f691d5d35f6039c7ad4))
* **settings:** drop the per-mode light alarm switch from the eufyCam, eufyCam E, eufyCam 2, 2C, 2 Pro and 2C Pro, as the eufy app shows none for them; other cameras keep it, and a reported light alarm bit is kept on every write ([#357](https://github.com/alaraun/python-eufy-home-security/issues/357)) ([65ab9ce](https://github.com/alaraun/python-eufy-home-security/commit/65ab9cee61ff45fd7da6feec152fa6b098cab63c))
* **webrtc:** route a standalone eufyCam S4, E52, SoloCam E50, Video Doorbell S4 and the other cameras the eufy app reaches only over WebRTC to the library's WebRTC link (with the rtc opt-in), never skip them for the form of their P2P id, and reach the battery ones and such locks on demand with the eufy app's keep-alive window ([issue 291](https://github.com/alaraun/homeassistant-eufy-home-security/issues/291)) ([#345](https://github.com/alaraun/python-eufy-home-security/issues/345)) ([23b9c0e](https://github.com/alaraun/python-eufy-home-security/commit/23b9c0e1a98031f2d701e47a3ff6da92a5bfb90f))


### Documentation

* **locks:** the T8532 and T85M1 on their own take lock and unlock over MQTT at every firmware, also from their firmware 2.0.0.0 ([#358](https://github.com/alaraun/python-eufy-home-security/issues/358)) ([9f8b703](https://github.com/alaraun/python-eufy-home-security/commit/9f8b7030ef319d2df501f42c86be254d10f32345))

## [0.4.26](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.25...v0.4.26) (2026-12-11)


### Bug Fixes

* **rtc:** take the call key and IV from a non-empty crypto_key / crypto_iv of the CALL answer, read as C strings, a short command key padded with zero bytes and the in-frame cipher keyed by the key's first 16 bytes and the IV's first 63, as the eufy app does (else the sdp_info key and IV; a HomeBase 3 sends neither), and report how the answer and the device's INFOs carried them and commands the station returns unopened in the RTC diagnostics ([issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#328](https://github.com/alaraun/python-eufy-home-security/issues/328)) ([4d4115d](https://github.com/alaraun/python-eufy-home-security/commit/4d4115db4b1c6847117f5f134352a2401e3fb361))

## [0.4.25](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.24...v0.4.25) (2026-12-10)


### Features

* **devices:** a doorbell's MiniBase Chimes, one descriptor per chime with its ringtone, volume and switch (`Station.chimes_for`, `async_set_chime_tone`, `async_set_chime_volume`, `async_set_chime_enabled`), written as the eufy app's chime screen writes the doorbell's chime list ([issue 292](https://github.com/alaraun/python-eufy-home-security/issues/292)) ([b67029e](https://github.com/alaraun/python-eufy-home-security/commit/b67029ed58dbc41dddf45dfaae25ebed11324f1e))
* **devices:** a T8970 siren's battery voltage from its raw battery value (`SubDeviceState.battery_voltage`, `battery_voltage_raw`, `Station.battery_voltage_support`), graded with the new `Support.REPORTED`, measured by [@screamerbg](https://github.com/screamerbg) ([issue 284](https://github.com/alaraun/python-eufy-home-security/issues/284)) ([#308](https://github.com/alaraun/python-eufy-home-security/issues/308)) ([a8c3ca0](https://github.com/alaraun/python-eufy-home-security/commit/a8c3ca0947479bd4427876c58da8423980b44caf))
* **devices:** bare 1003 live view for the standalone T8203 and every product whose handler opens that way, by [@racketier](https://github.com/racketier) in [#291](https://github.com/alaraun/python-eufy-home-security/issues/291) ([53e5347](https://github.com/alaraun/python-eufy-home-security/commit/53e5347d426db85aaf9a39dffb699bb202e3bec5))
* **devices:** generate a per-product talkback table (offered, route, start and stop, duplex, codec, audio format) and add Station.talkback and Station.talkback_support ([#313](https://github.com/alaraun/python-eufy-home-security/issues/313)) ([8ba671c](https://github.com/alaraun/python-eufy-home-security/commit/8ba671ce7026019d9411c42b1386a56531632458))
* **devices:** send the live player's view mode in the live open, which gives the T8217 its live view ([#326](https://github.com/alaraun/python-eufy-home-security/issues/326)) ([9273324](https://github.com/alaraun/python-eufy-home-security/commit/92733249584dc8b7d07228d168c039ebab9aa203))
* **history:** refuse local history on stations the app never asks for it (new p2p.messages.lists_local_events; StationSession.async_list_history, async_list_history_by_day, async_history_record and async_find_history_record raise UnsupportedError for a smart safe, a lock without a camera, a smart drop or a tracker) ([#321](https://github.com/alaraun/python-eufy-home-security/issues/321)) ([81ab927](https://github.com/alaraun/python-eufy-home-security/commit/81ab927d3c57f528293a0925e3d954fdad36a852))
* **p2p:** a rejected ECIES key is checked against the other ECC keys the client holds for the account, without a cloud call, and `KeyRejectedError` carries a typed `cause` (`key_mismatch`, `key_under_other_id`, `earlier_key_copy`, `unwrap_failed`) with the cipher id that opens the station's reply, also in `SessionStats.key_probe`; the account report's cipher sweep names the record whose key opens a station's rejected reply ([integration issue 271](https://github.com/alaraun/homeassistant-eufy-home-security/issues/271)) ([#312](https://github.com/alaraun/python-eufy-home-security/issues/312)) ([7f69ab0](https://github.com/alaraun/python-eufy-home-security/commit/7f69ab0cbcad07b338911928d11bb1b4a15b2358))
* **p2p:** a station open stops with the handler's stop behind every station (1350/1004 behind a T8025 for 55 products, bare 1004 behind a HomeBase 3 for 13), and the 1350/1004 stop is the handler's command object ([#305](https://github.com/alaraun/python-eufy-home-security/issues/305)) ([ee9cb26](https://github.com/alaraun/python-eufy-home-security/commit/ee9cb261800dba57d2bc4f24b2c1b291db03c19d))
* **p2p:** a stored recording that changes video codec midway can play and download whole, as clip sections, for a caller that passes `on_section` (`ClipSection`, `MediaClip.sections`) ([integration issue 232](https://github.com/alaraun/homeassistant-eufy-home-security/issues/232)) ([#300](https://github.com/alaraun/python-eufy-home-security/issues/300)) ([fa7ef66](https://github.com/alaraun/python-eufy-home-security/commit/fa7ef66cb767524929475529330f34d5ec180877))
* **p2p:** full-duplex P2P talkback on the live view, by [@moryoav](https://github.com/moryoav) in [#309](https://github.com/alaraun/python-eufy-home-security/issues/309) ([aa9832f](https://github.com/alaraun/python-eufy-home-security/commit/aa9832fefac560d7bf726c880f9607e3148af7a7))
* **ptz:** Station.zoom_refusal answers up front, with no I/O, why a picture zoom would be refused (ZoomRefusal), and async_set_zoom raises ZoomRefusedError with that reason; a refusal comes before the range check, so an out-of-range zoom on a refused camera raises ZoomRefusedError, not ValueError; a WebRTC live open of a camera that lists lenses opens all lenses stacked by default, as on P2P (not verified on hardware) ([#318](https://github.com/alaraun/python-eufy-home-security/issues/318)) ([affdbb6](https://github.com/alaraun/python-eufy-home-security/commit/affdbb6dcbf73538066c9da878e079521deca4f8))
* **ptz:** zoom in dual view where the eufy app's data allows it: the eufyCam S4 (T8172), T8172E and T8174 zoom in dual view; zoom follows the app's lens and view-mode rules and its zoom levels per model; `async_set_zoom` accepts up to `Station.max_zoom` (the app's levels: 3x for most models, 5x on a T8180; 12x on the hardware-verified T8170) and raises `ValueError` above it ([integration issue 275](https://github.com/alaraun/homeassistant-eufy-home-security/issues/275)) ([#314](https://github.com/alaraun/python-eufy-home-security/issues/314)) ([13604d3](https://github.com/alaraun/python-eufy-home-security/commit/13604d304396fc8545127bdb512a6fdf55febae1))
* **rtc:** a connect record per WebRTC station in its session stats: steps reached, answer codes, candidate types, selected pair, time to connect, last error ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#302](https://github.com/alaraun/python-eufy-home-security/issues/302)) ([243ffbb](https://github.com/alaraun/python-eufy-home-security/commit/243ffbbe953ddf4dbf078211e5670a3a220880a1))
* **rtc:** fail over to another signaling server when the data CALL's server sends no 100, as the eufy app does: the DISCOVER answer's backup servers, the app's server choice and waits, DISCOVER again after a long failure streak ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#302](https://github.com/alaraun/python-eufy-home-security/issues/302)) ([243ffbb](https://github.com/alaraun/python-eufy-home-security/commit/243ffbbe953ddf4dbf078211e5670a3a220880a1))
* **rtc:** live view over WebRTC for cameras the eufy app streams that way behind a HomeBase 3 or T8025 ([integration issue 268](https://github.com/alaraun/homeassistant-eufy-home-security/issues/268)) ([#306](https://github.com/alaraun/python-eufy-home-security/issues/306)) ([8e4679b](https://github.com/alaraun/python-eufy-home-security/commit/8e4679be0a000daa6cafa50974d5de069c7446df))
* **rtc:** open T8223/T8224 live view and live image behind a HomeBase 3 or T8025 over the station's data call, as the eufy app routes it; new `devices.rtc_routes` (`command_route`, `seals_commands`), `rtc.data_call`, `LiveOpen.SINGLE_RTC`; live commands behind a T8025 go clear ([#324](https://github.com/alaraun/python-eufy-home-security/issues/324)) ([1b7efb0](https://github.com/alaraun/python-eufy-home-security/commit/1b7efb0d9d597ee28d487a11bd0081f8d9d301f9))
* **rtc:** put a live call's video packets back in sequence order; an H.264 keyframe that lacks an SPS or PPS gets those its first slice names put in front (kept by id), and a keyframe whose first slice does not begin the picture is dropped; ReceivedPacket gains extended_index, ReceiverStats subclasses ReorderStats (late, reordered, lost first; late counts video packets only), RtcMediaReceiver takes a clock keyword, the H.264/H.265 depacketizers gain lose(), cut_frames, opens_access_unit(), begins_nal_unit() and carries_keyframe(); testing.rtc_media.keyframe() builds an IDR slice that begins the picture, with new H.264 set and slice helpers ([#327](https://github.com/alaraun/python-eufy-home-security/issues/327)) ([e6468d7](https://github.com/alaraun/python-eufy-home-security/commit/e6468d7e5d8b60f00aeb3914ada1dd43ede30747))
* **rtc:** take the live image of a camera streamed over WebRTC behind a HomeBase 3 or T8025 from its live call (the newest open live view's keyframe, else a call opened for the image; a live image never places a call beside a live view of that camera, which waits up to RTC_IMAGE_CALL_WAIT for an image's own call); adds RtcLiveStream.keyframes(), KeyframeTap and TAP_KEYFRAMES ([integration issue 268](https://github.com/alaraun/homeassistant-eufy-home-security/issues/268)) ([#322](https://github.com/alaraun/python-eufy-home-security/issues/322)) ([60a13f0](https://github.com/alaraun/python-eufy-home-security/commit/60a13f0ce967f47a94804b1c907f5df72da9d632))
* **station:** the DEBUG line of a detection's recording look that lists no row now gives the nearest recording's end beside its start (`offset -10.3s, ended -2.3s`; `ended ?` without an end), offsets to a tenth of a second ([issue 250](https://github.com/alaraun/homeassistant-eufy-home-security/issues/250)) ([#316](https://github.com/alaraun/python-eufy-home-security/issues/316)) ([d5c66d1](https://github.com/alaraun/python-eufy-home-security/commit/d5c66d1b0513bb5ad1a8d2237b3d04fd8b4d73bb))


### Bug Fixes

* **events:** keep a doorbell press apart from the detection it shares an id with, based on a patch by @LukesHoptimist ([integration issue 278](https://github.com/alaraun/homeassistant-eufy-home-security/issues/278)) ([#325](https://github.com/alaraun/python-eufy-home-security/issues/325)) ([5aef790](https://github.com/alaraun/python-eufy-home-security/commit/5aef79022fe6d31094120eb6a49f0ed30024a755))
* **history:** a camera's history is asked from the station for every device and the camera's rows are picked by the library, as the eufy app's camera screens do, so a device behind a Wi-Fi Bridge & Doorbell Chime or another hub listing with 10017 gets its newest event image (a sensor's list still names the sensor, as the app's sensor screens do); the history verb comes from generated data as the app decides it, so the T7000 NVR E5 and T8040 MindBase list with 10011; `async_list_history(device_sn=...)` now returns only that device's rows on every station, `p2p.messages.HISTORY_VERB_BY_MODEL` is removed (use `history_query_verb`), and the testing fake's `FakeStation.local_events_by_device` is replaced by `local_events_device_query`; reported by [@vinsgosselin](https://github.com/vinsgosselin) ([integration PR 264](https://github.com/alaraun/homeassistant-eufy-home-security/pull/264)) ([#317](https://github.com/alaraun/python-eufy-home-security/issues/317)) ([8f99b9f](https://github.com/alaraun/python-eufy-home-security/commit/8f99b9ff13759125d11a503906eabdde248dd21c))
* **p2p:** live streams wait through quiet gaps instead of ending after 3 s, a live open fails after 25 s without a frame, the next command after a live stop waits for the stop's receipt, and a preset image judges its keyframe by when it arrived ([integration issue 263](https://github.com/alaraun/homeassistant-eufy-home-security/issues/263)) ([#301](https://github.com/alaraun/python-eufy-home-security/issues/301)) ([94266f5](https://github.com/alaraun/python-eufy-home-security/commit/94266f5c2b373c15b59ae17f797504c0d6732670))
* **p2p:** read a CONN_INIT reply at any length, as the eufy app does: a short RSA reply (a T8506's 36 bytes) runs the session under the static key, a form no key unwraps raises UnsupportedConnInitError at once (cause `unsupported`) ([integration issue 265](https://github.com/alaraun/homeassistant-eufy-home-security/issues/265)) ([#299](https://github.com/alaraun/python-eufy-home-security/issues/299)) ([2719d14](https://github.com/alaraun/python-eufy-home-security/commit/2719d14ba0ece814b224ee69642d215e2a203f3b))
* **push:** deliver baby-care and pet camera pushes (`app_tab` `eufy_care`, `eufy_pet`), such as an E21's sound alert, as events with their product line; codes these lines read otherwise (a baby leaving the safety zone, a pet barking) name no security detection; an alarm push without an alarm type ends the alarm when its text says it was turned off ([issue 290](https://github.com/alaraun/python-eufy-home-security/issues/290)) ([d71fc39](https://github.com/alaraun/python-eufy-home-security/commit/d71fc397e0511e3666bf3767bb03e1a4731d1589))
* **rtc:** a WebRTC session closed while a reconnect's CALL was being refused (480 or 486) no longer leaves an unread error that the event loop logs as "Task exception was never retrieved" ([#315](https://github.com/alaraun/python-eufy-home-security/issues/315)) ([11178fc](https://github.com/alaraun/python-eufy-home-security/commit/11178fcb1d7e78eefcc0854b11796c35ec2c748c))
* **rtc:** after a live call refused with 480, end the station's other live-call streams and log its signaling in again before the next live open, as the eufy app does (at most once per 9 s) ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#311](https://github.com/alaraun/python-eufy-home-security/issues/311)) ([e17e0a9](https://github.com/alaraun/python-eufy-home-security/commit/e17e0a927b3d25f77e4fe22a04cdd9af1f4df7b3))
* **rtc:** end a private WebRTC call (the data call, a live call) locally as the eufy app does: its socket closes and no HANGUP is sent; other call kinds keep the HANGUP ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#311](https://github.com/alaraun/python-eufy-home-security/issues/311)) ([e17e0a9](https://github.com/alaraun/python-eufy-home-security/commit/e17e0a927b3d25f77e4fe22a04cdd9af1f4df7b3))
* **rtc:** read the error of a task a close cancels and waits for, also when the task turns its cancel into an error ([#320](https://github.com/alaraun/python-eufy-home-security/issues/320)) ([c3309be](https://github.com/alaraun/python-eufy-home-security/commit/c3309be89143f45f2310f78086db59dffe41cd4c))
* **rtc:** restart a station's WebRTC data call as the eufy app does: on the same login 0.4 s after a failure or loss, and after a CALL refused with 480 only once the client logged in again (at most once per 9 s) ([integration issue 266](https://github.com/alaraun/homeassistant-eufy-home-security/issues/266)) ([#311](https://github.com/alaraun/python-eufy-home-security/issues/311)) ([e17e0a9](https://github.com/alaraun/python-eufy-home-security/commit/e17e0a927b3d25f77e4fe22a04cdd9af1f4df7b3))
* **station:** a live or preset image of a pan/tilt camera re-reads its presets on the image's stream before stopping it, so the image no longer waits for that stream's stop receipt ([#310](https://github.com/alaraun/python-eufy-home-security/issues/310)) ([aadd439](https://github.com/alaraun/python-eufy-home-security/commit/aadd439b536fa760afea919eb279e47a891935c3))
* **station:** talkback_support is UNKNOWN when the cloud reports no channel for the device, whose descriptor the session refuses ([#323](https://github.com/alaraun/python-eufy-home-security/issues/323)) ([94560ff](https://github.com/alaraun/python-eufy-home-security/commit/94560ff978942b84ce0c57cdfe05cb8193fea497))


### Performance Improvements

* **devices:** build a model's settings once per context ([#303](https://github.com/alaraun/python-eufy-home-security/issues/303)) ([2b49925](https://github.com/alaraun/python-eufy-home-security/commit/2b4992580295b22dd0c4688ca7d90b4dceb971c8))


### Documentation

* **changelog:** credit the 0.4.8 outside contributor and list the first-time contributor ([#307](https://github.com/alaraun/python-eufy-home-security/issues/307)) ([f72205c](https://github.com/alaraun/python-eufy-home-security/commit/f72205c44005ef651a876a52ef07cab8bd9d16c0))
* **p2p:** state the bare talkback start/stop and 1004 bodies (the camera's channel as u32le; a start recipe's value is not sent) ([#319](https://github.com/alaraun/python-eufy-home-security/issues/319)) ([28ffe6c](https://github.com/alaraun/python-eufy-home-security/commit/28ffe6c5b4f8d829ac45e593b4dc35a958909e92))


### New contributors

* [@racketier](https://github.com/racketier) made their first contribution in [PR 291](https://github.com/alaraun/python-eufy-home-security/pull/291)
* [@moryoav](https://github.com/moryoav) made their first contribution in [PR 309](https://github.com/alaraun/python-eufy-home-security/pull/309)

## [0.4.24](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.23...v0.4.24) (2026-12-04)


### Features

* **devices:** live view for the T8420 Floodlight Cam ([issue 249](https://github.com/alaraun/homeassistant-eufy-home-security/issues/249)) ([#286](https://github.com/alaraun/python-eufy-home-security/issues/286)) ([a05e799](https://github.com/alaraun/python-eufy-home-security/commit/a05e79916f55d8e56d97b90e53be41348c1bc9ee))
* **station:** opt-in managed alarm that repeats an accessory's alarm test for a bounded time and ends with one stop (`Station.async_start_managed_alarm`, `async_stop_managed_alarm`, `managed_alarm`, `ManagedAlarmChanged`), reported by [@screamerbg](https://github.com/screamerbg) ([PR 255](https://github.com/alaraun/python-eufy-home-security/pull/255)) ([#282](https://github.com/alaraun/python-eufy-home-security/issues/282)) ([efe53c8](https://github.com/alaraun/python-eufy-home-security/commit/efe53c86ef9cb4356b1c3f335263efe7509bf4a4))


### Bug Fixes

* **p2p:** fail a connect typed when its link goes during the handshake ([#288](https://github.com/alaraun/python-eufy-home-security/issues/288)) ([f086ed2](https://github.com/alaraun/python-eufy-home-security/commit/f086ed29e5d95b914df7d4a4b683f08624c2f400))
* **station:** name Video Encryption when an event thumbnail cannot be shown ([issue 250](https://github.com/alaraun/homeassistant-eufy-home-security/issues/250)) ([#285](https://github.com/alaraun/python-eufy-home-security/issues/285)) ([46f3ebc](https://github.com/alaraun/python-eufy-home-security/commit/46f3ebc0da75a9aacf354b81ab4f2c7e40f2fa33))
* **station:** refuse a PIN-key recording's trigger frame before sending ([issue 250](https://github.com/alaraun/homeassistant-eufy-home-security/issues/250)) ([#289](https://github.com/alaraun/python-eufy-home-security/issues/289)) ([f6969d5](https://github.com/alaraun/python-eufy-home-security/commit/f6969d54ebe5597402ac413c5e21bd1a73bf168c))

## [0.4.23](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.22...v0.4.23) (2026-12-03)


### Features

* **cli:** device-alarm list shows whether the device's alarm is an accessory's alarm test (alarm_test in --json) ([#270](https://github.com/alaraun/python-eufy-home-security/issues/270)) ([23da5ca](https://github.com/alaraun/python-eufy-home-security/commit/23da5cac8afaabb3c4d1cd5fd48de7449e00ad1e))
* **client:** a listed device no built station serves whose firmware changed emits DevicesChanged keyed by its own serial ([#273](https://github.com/alaraun/python-eufy-home-security/issues/273)) ([993fce7](https://github.com/alaraun/python-eufy-home-security/commit/993fce7cf1a915cab2d3024bd14d7d53be72704d))
* **client:** apply the fetched list's paired devices to each built station in the cloud-state refresh ([#272](https://github.com/alaraun/python-eufy-home-security/issues/272)) ([1b53a77](https://github.com/alaraun/python-eufy-home-security/commit/1b53a779fcc1e2548c1592a54dd4c2e6adcb3db3))
* **client:** keep the last state of a lock no station serves in the cached device list for a warm start ([#272](https://github.com/alaraun/python-eufy-home-security/issues/272)) ([1b53a77](https://github.com/alaraun/python-eufy-home-security/commit/1b53a779fcc1e2548c1592a54dd4c2e6adcb3db3))
* **client:** read a lock no station serves from the device list at start and on the cloud-state interval ([#272](https://github.com/alaraun/python-eufy-home-security/issues/272)) ([1b53a77](https://github.com/alaraun/python-eufy-home-security/commit/1b53a779fcc1e2548c1592a54dd4c2e6adcb3db3))
* **devices:** profile_for_serial takes the device's product code (CloudDevice.product_code); capability grades follow it, which moves the live and pan/tilt grades of T8420/T8420X and T8W11P devices whose serial names another product, and the lock and garage-door grades of a record whose product code names another product family than its serial (a lock's command route keeps following its serial) ([#278](https://github.com/alaraun/python-eufy-home-security/issues/278)) ([3e72ae9](https://github.com/alaraun/python-eufy-home-security/commit/3e72ae9b249135967777fed20fd5ccef9d0e8362))
* **devices:** read one member of a JSON-object parameter and a radar zone's distances ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **devices:** regenerate the model data from the app's newest data; T8172E settings file, T90H1 as a station; 32 settings the device data no longer describes are removed, as the eufy app no longer shows them (breaking, listed in scripts/data/retired_keys.json) ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **models:** write the T8213 radar zone and the dual-camera watch view as the app does; the T8213 radar mode reads the radar zone (Standard when empty or unreadable) instead of the loitering distance; watch_view_mode replaces view_mode with the device's own values (breaking for view_mode); new T8213 radar distance settings ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **mqtt:** report each change of an MQTT scope's connection as MqttConnectionChanged with its devices ([#272](https://github.com/alaraun/python-eufy-home-security/issues/272)) ([1b53a77](https://github.com/alaraun/python-eufy-home-security/commit/1b53a779fcc1e2548c1592a54dd4c2e6adcb3db3))
* **station:** add Station.device_alarm_test, whether a device's alarm is an accessory's short alarm test ([#270](https://github.com/alaraun/python-eufy-home-security/issues/270)) ([23da5ca](https://github.com/alaraun/python-eufy-home-security/commit/23da5cac8afaabb3c4d1cd5fd48de7449e00ad1e))
* **station:** DevicesChanged reports the serials whose cloud record lists another firmware (`firmware`), for paired devices and the station itself ([#273](https://github.com/alaraun/python-eufy-home-security/issues/273)) ([993fce7](https://github.com/alaraun/python-eufy-home-security/commit/993fce7cf1a915cab2d3024bd14d7d53be72704d))
* **station:** Station.async_get_storage() asks a T8040 for its disk list (1307 / 11020) as the eufy app does and returns it as a StorageInfo (the older firmware's form included), the fields that reply lacks left None ([#271](https://github.com/alaraun/python-eufy-home-security/issues/271)) ([055baec](https://github.com/alaraun/python-eufy-home-security/commit/055baec62b856f2f6247d2fe57a8c3fdf545c265))
* **testing:** FakeStation pings its sessions with 1152 (device_ping_every, device_ping_close_after, device_ping_reply_code) ([#277](https://github.com/alaraun/python-eufy-home-security/issues/277)) ([1b07313](https://github.com/alaraun/python-eufy-home-security/commit/1b073130abb2456ac13ec59b7ad4de2ba5d6869d))


### Bug Fixes

* **client:** give a standalone camera's cloud push that names no device the camera's serial as its device, as the eufy app reads it ([issue 249](https://github.com/alaraun/homeassistant-eufy-home-security/issues/249)) ([#276](https://github.com/alaraun/python-eufy-home-security/issues/276)) ([c74c3eb](https://github.com/alaraun/python-eufy-home-security/commit/c74c3eb1fdfb5dff15a58ad72109872be88efc51))
* **client:** read no model data on the event loop after discovery: discovery, both refreshes and Station.async_load_settings load every listed device's model files in a worker thread ([issue 252](https://github.com/alaraun/homeassistant-eufy-home-security/issues/252)) ([#278](https://github.com/alaraun/python-eufy-home-security/issues/278)) ([3e72ae9](https://github.com/alaraun/python-eufy-home-security/commit/3e72ae9b249135967777fed20fd5ccef9d0e8362))
* **devices:** take the serial-to-product rules' app build from the one source ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **events:** report a short-key security push (msg_type 1) with no face id and no catalogued event type as a motion detection, as the eufy app shows it ([issue 249](https://github.com/alaraun/homeassistant-eufy-home-security/issues/249)) ([#276](https://github.com/alaraun/python-eufy-home-security/issues/276)) ([c74c3eb](https://github.com/alaraun/python-eufy-home-security/commit/c74c3eb1fdfb5dff15a58ad72109872be88efc51))
* **p2p:** a station reached on demand (a battery camera) records a key failure in last_error and reports it with ConnectionChanged once per outage; the next successful handshake clears it and reports the station connected ([issue 253](https://github.com/alaraun/homeassistant-eufy-home-security/issues/253)) ([#279](https://github.com/alaraun/python-eufy-home-security/issues/279)) ([dbc230f](https://github.com/alaraun/python-eufy-home-security/commit/dbc230fc6d684e625769b967ee52e4c6a7b9bc8d))
* **p2p:** answer a station's device ping (1152) as the eufy app does, so a T8420 keeps its session; SessionStats counts pings, answers and failed answers ([issue 249](https://github.com/alaraun/homeassistant-eufy-home-security/issues/249)) ([#277](https://github.com/alaraun/python-eufy-home-security/issues/277)) ([1b07313](https://github.com/alaraun/python-eufy-home-security/commit/1b073130abb2456ac13ec59b7ad4de2ba5d6869d))
* **scripts:** keep a smart-lock page only where a lock's file names it ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **scripts:** probe a listed write on a device holding the parameter it reads ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **scripts:** stamp every generated file with one app build ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **station:** accept a HomeBase 2's thumbnail paths under /media, so its on-demand and event thumbnails are found ([issue 250](https://github.com/alaraun/homeassistant-eufy-home-security/issues/250)) ([#280](https://github.com/alaraun/python-eufy-home-security/issues/280)) ([a169063](https://github.com/alaraun/python-eufy-home-security/commit/a169063873228921869754b4ee5e2c1042f0079f))
* **station:** announce a station alarm taking over a running accessory alarm test with DeviceAlarmChanged (on, alarm_test False); a consumer counting on-transitions sees on=True twice ([#270](https://github.com/alaraun/python-eufy-home-security/issues/270)) ([23da5ca](https://github.com/alaraun/python-eufy-home-security/commit/23da5cac8afaabb3c4d1cd5fd48de7449e00ad1e))
* **station:** read a siren accessory's frames by their type, so a siren a station automation sounds reads on, reported by [@screamerbg](https://github.com/screamerbg) ([#255](https://github.com/alaraun/python-eufy-home-security/issues/255)) ([#266](https://github.com/alaraun/python-eufy-home-security/issues/266)) ([532f15e](https://github.com/alaraun/python-eufy-home-security/commit/532f15e2149cf5b9ed7ad27295dbf4fe695f4cc1))
* **station:** run writes of one parameter on one device one at a time, so two writes merging into one radar zone or one mask in flight both land ([#268](https://github.com/alaraun/python-eufy-home-security/issues/268)) ([9259a23](https://github.com/alaraun/python-eufy-home-security/commit/9259a23afe05ba28e05ee33b33361faaa25d585a))
* **station:** Station.image_sources() lists only the sources the station's link serves: a camera behind a station served over WebRTC gets THUMBNAIL alone, and the trigger frame is refused before anything is sent (StationSession.carries_media, ImageSourceInfo.needs_media; breaking for code that builds an ImageSourceInfo itself) ([#271](https://github.com/alaraun/python-eufy-home-security/issues/271)) ([055baec](https://github.com/alaraun/python-eufy-home-security/commit/055baec62b856f2f6247d2fe57a8c3fdf545c265))
* **station:** the on-demand camera image (`async_camera_image` with `THUMBNAIL` or `TRIGGER_FRAME`) names the camera in each history query on a HomeBase 2 and every other station listing with verb 10017, so the station sends only that camera's rows ([issue 250](https://github.com/alaraun/homeassistant-eufy-home-security/issues/250)) ([#275](https://github.com/alaraun/python-eufy-home-security/issues/275)) ([4f6f005](https://github.com/alaraun/python-eufy-home-security/commit/4f6f0050d40703201fa5e725418329c7aa228fb6))
* **testing:** FakeRtcStation sends its state frames, the storage record among them, in clear inside the link's seal, so Station.async_get_storage() answers over the WebRTC link ([#271](https://github.com/alaraun/python-eufy-home-security/issues/271)) ([055baec](https://github.com/alaraun/python-eufy-home-security/commit/055baec62b856f2f6247d2fe57a8c3fdf545c265))


### Documentation

* describe the app's command shapes in plain terms ([#269](https://github.com/alaraun/python-eufy-home-security/issues/269)) ([74cd22b](https://github.com/alaraun/python-eufy-home-security/commit/74cd22bb230829055127c3d7f0d18a30811fa7b8))
* reported results for a siren automation, its 1871 stop and a type-53 request on a HomeBase 2, reported by [@screamerbg](https://github.com/screamerbg) ([#255](https://github.com/alaraun/python-eufy-home-security/issues/255)) ([#266](https://github.com/alaraun/python-eufy-home-security/issues/266)) ([532f15e](https://github.com/alaraun/python-eufy-home-security/commit/532f15e2149cf5b9ed7ad27295dbf4fe695f4cc1))
* the Home Assistant guide names the event a firmware update brings and lists the firmware-dependent calls to re-read ([#273](https://github.com/alaraun/python-eufy-home-security/issues/273)) ([993fce7](https://github.com/alaraun/python-eufy-home-security/commit/993fce7cf1a915cab2d3024bd14d7d53be72704d))

## [0.4.22](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.21...v0.4.22) (2026-12-01)


### Features

* **cli:** `device-alarm` lists a device's own alarm choices, and triggers or stops one ([#261](https://github.com/alaraun/python-eufy-home-security/issues/261)) ([edc50fa](https://github.com/alaraun/python-eufy-home-security/commit/edc50fadc49823e4142eeec202c437202b3a7513))
* **client:** `EufySecurity.station_for()` names the station that is or serves a device ([#261](https://github.com/alaraun/python-eufy-home-security/issues/261)) ([edc50fa](https://github.com/alaraun/python-eufy-home-security/commit/edc50fadc49823e4142eeec202c437202b3a7513))
* **client:** list devices no station serves (`EufySecurity.unserved_devices`); a lock only MQTT serves, such as a Wi-Fi lock without a P2P id, is no longer reported as skipped ([issue 233](https://github.com/alaraun/homeassistant-eufy-home-security/issues/233)) ([#259](https://github.com/alaraun/python-eufy-home-security/issues/259)) ([bce4685](https://github.com/alaraun/python-eufy-home-security/commit/bce4685f0f430dabd9e55d33240c85e652476abb))
* **client:** one account of the process serves a station-less MQTT lock (its station's account when that account lists it, else the owner's, else the first to discover it); the others read `served_by` `other_account` and raise `ServedByOtherAccountError` on lock commands ([issue 233](https://github.com/alaraun/homeassistant-eufy-home-security/issues/233)) ([#262](https://github.com/alaraun/python-eufy-home-security/issues/262)) ([a94079c](https://github.com/alaraun/python-eufy-home-security/commit/a94079ce6adbf03a8aa385a63256044d220c2a39))
* **client:** opt-in WebRTC stations over the RTC link (EufySecurity rtc=True, CLI --rtc) ([#258](https://github.com/alaraun/python-eufy-home-security/issues/258)) ([a53fefc](https://github.com/alaraun/python-eufy-home-security/commit/a53fefca5a68f26182a83d8457f63680f6aaef91))
* **cli:** read-only `eufy-security diagnose rtc` report for stations the eufy app reaches over WebRTC ([#251](https://github.com/alaraun/python-eufy-home-security/issues/251)) ([81569aa](https://github.com/alaraun/python-eufy-home-security/commit/81569aa1eec0041dc3dbd80e50954e6de013429f))
* **cloud:** account check before each login; SHA-256 password when the account asks for it ([#253](https://github.com/alaraun/python-eufy-home-security/issues/253)) ([03b1152](https://github.com/alaraun/python-eufy-home-security/commit/03b1152826155fa945fa2f8fb393e31aa2c31f93))
* **devices:** device-alarm choices that send the same requests are offered once ([#261](https://github.com/alaraun/python-eufy-home-security/issues/261)) ([edc50fa](https://github.com/alaraun/python-eufy-home-security/commit/edc50fadc49823e4142eeec202c437202b3a7513))
* **devices:** siren accessory alarms (T8970, T8920 and others) through the device-alarm API, as the eufy app sends them by [@screamerbg](https://github.com/screamerbg) in [#255](https://github.com/alaraun/python-eufy-home-security/issues/255) ([#261](https://github.com/alaraun/python-eufy-home-security/issues/261)) ([edc50fa](https://github.com/alaraun/python-eufy-home-security/commit/edc50fadc49823e4142eeec202c437202b3a7513))
* doorbell quick responses: list a doorbell's responses and play one, with the support grade per device ([issue 235](https://github.com/alaraun/homeassistant-eufy-home-security/issues/235)) ([#260](https://github.com/alaraun/python-eufy-home-security/issues/260)) ([b98bfa3](https://github.com/alaraun/python-eufy-home-security/commit/b98bfa353c1b47bc4de0decd5b9f887d7831cfad))
* **rtc:** guard mode on WebRTC stations, graded declared ([#258](https://github.com/alaraun/python-eufy-home-security/issues/258)) ([a53fefc](https://github.com/alaraun/python-eufy-home-security/commit/a53fefca5a68f26182a83d8457f63680f6aaef91))
* **rtc:** RtcLink, a station link over the WebRTC data channel ([#258](https://github.com/alaraun/python-eufy-home-security/issues/258)) ([a53fefc](https://github.com/alaraun/python-eufy-home-security/commit/a53fefca5a68f26182a83d8457f63680f6aaef91))
* **rtc:** settings with a scalar write path over the WebRTC link ([#258](https://github.com/alaraun/python-eufy-home-security/issues/258)) ([a53fefc](https://github.com/alaraun/python-eufy-home-security/commit/a53fefca5a68f26182a83d8457f63680f6aaef91))
* **rtc:** WebRTC signaling client and session up to the data channel's ICE (internal, rtc extra) ([#249](https://github.com/alaraun/python-eufy-home-security/issues/249)) ([47e1943](https://github.com/alaraun/python-eufy-home-security/commit/47e19433016e0eb350440d3df0c0781a2aea6e83))


### Bug Fixes

* **devices:** send an accessory's alarm test in the eufy app's body and take the station's receipt as its result, reported by [@screamerbg](https://github.com/screamerbg) ([#255](https://github.com/alaraun/python-eufy-home-security/issues/255)) ([#263](https://github.com/alaraun/python-eufy-home-security/issues/263)) ([d9822e9](https://github.com/alaraun/python-eufy-home-security/commit/d9822e9fc3b390281366bccf97836abffdaad2f9))
* **logging:** treat a key ending in a coordinate word as a location key ([#252](https://github.com/alaraun/python-eufy-home-security/issues/252)) ([f14f4e1](https://github.com/alaraun/python-eufy-home-security/commit/f14f4e1eb646702079978b757f2cef9cb4f13bb4))
* **p2p:** name a standalone device's own channel in its station-level commands ([#256](https://github.com/alaraun/python-eufy-home-security/issues/256)) ([6aebba6](https://github.com/alaraun/python-eufy-home-security/commit/6aebba6a59d522757451164c77f199440af324f0))
* **p2p:** name the station channel 255 in station-level 1350 bodies ([#256](https://github.com/alaraun/python-eufy-home-security/issues/256)) ([6aebba6](https://github.com/alaraun/python-eufy-home-security/commit/6aebba6a59d522757451164c77f199440af324f0))
* **p2p:** send a command's transaction inside its payload, as the app does ([#264](https://github.com/alaraun/python-eufy-home-security/issues/264)) ([8560bed](https://github.com/alaraun/python-eufy-home-security/commit/8560bedeaacc77b78c0506deee80075b834b35d2))
* **p2p:** send the station header channel 255 on station-level commands ([#256](https://github.com/alaraun/python-eufy-home-security/issues/256)) ([6aebba6](https://github.com/alaraun/python-eufy-home-security/commit/6aebba6a59d522757451164c77f199440af324f0))


### Documentation

* the per-mode siren choice is a bitmask of sirens, reported by [@screamerbg](https://github.com/screamerbg) ([#255](https://github.com/alaraun/python-eufy-home-security/issues/255)) ([#265](https://github.com/alaraun/python-eufy-home-security/issues/265)) ([6a3fa68](https://github.com/alaraun/python-eufy-home-security/commit/6a3fa68bf9c8d6769aaa3222af2b9e0498969ed4))

## [0.4.21](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.20...v0.4.21) (2026-11-27)


### Features

* **locks:** EufySecurity.lock_state() gives a lock's merged reading, and LockStateChanged is emitted per report taken with changed and observed_at ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* **locks:** GuestAccessError, MqttAccountRequiredError and LockNotMovedError import from the package root ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* **rtc:** add the WebRTC protocol layers (signaling codec and crypto, command channel, KCP data channel, RTP depacketizers) as internal modules ([#243](https://github.com/alaraun/python-eufy-home-security/issues/243)) ([b13124f](https://github.com/alaraun/python-eufy-home-security/commit/b13124faf8488a0b6c6911d4474da68463edea3a))


### Bug Fixes

* **locks:** a lock command the lock took whose call fails or is cancelled keeps the lock locking or unlocking until its next report, at most 30 s, and the next command is sent; a lock with nothing reported then reads unknown ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* **locks:** a lock command's timeout caps the whole call while each wait keeps its own default ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* **locks:** an MQTT lock is writable exactly when one of the eufy app's MQTT connectors serves it; T85F2 and T85F3 now take commands, the T8506 serial variant is not writable ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* **locks:** one merged reading per lock from every source; a lock command is skipped only when that reading already is the asked state and no report may be newer, and a push up to 30 s before the lock's own report is taken (two clocks) ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* **media:** drop an end-to-end record whose freshly unwrapped key string fails its GCM tag as wrapped for another key, instead of raising ProtocolError and keeping that key string ([#242](https://github.com/alaraun/python-eufy-home-security/issues/242)) ([59449b0](https://github.com/alaraun/python-eufy-home-security/commit/59449b05e804945ac8dba03161496ab7cc948750))
* **media:** refuse a recording's version-9 records and type-9 history rows as the user's PIN-protected key (PinProtectedKeyError) on any media key offer ([#242](https://github.com/alaraun/python-eufy-home-security/issues/242)) ([59449b0](https://github.com/alaraun/python-eufy-home-security/commit/59449b05e804945ac8dba03161496ab7cc948750))
* **mqtt:** a cancelled EufyMqttAccount.async_stop still stops every client, and a start still waiting when it comes starts none ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* **mqtt:** the MQTT certificate fetch in the background never logs in, and its cloud errors are reported as a CloudProblem ([#241](https://github.com/alaraun/python-eufy-home-security/issues/241)) ([7d74c7d](https://github.com/alaraun/python-eufy-home-security/commit/7d74c7d621872bdc51ef8744ceb288dfe756036d))
* parse every device, cloud and broker JSON text with the depth bound ([#247](https://github.com/alaraun/python-eufy-home-security/issues/247)) ([307d59e](https://github.com/alaraun/python-eufy-home-security/commit/307d59e0a85070a2c5ebb677bd70e9548496cb44))
* raise the new public StorageError when the session cache file cannot be read, moved aside or written; it is never read as a cloud refusal ([#247](https://github.com/alaraun/python-eufy-home-security/issues/247)) ([307d59e](https://github.com/alaraun/python-eufy-home-security/commit/307d59e0a85070a2c5ebb677bd70e9548496cb44))
* **station:** group StationState.storage_ok by the station model's SD status table, as the storage record does (a standalone T8115 now reports status 30 as not normal) ([#246](https://github.com/alaraun/python-eufy-home-security/issues/246)) ([37f9d65](https://github.com/alaraun/python-eufy-home-security/commit/37f9d65ff7835f3a7b5f2b69ad92ab90e260dd2e))

## [0.4.20](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.19...v0.4.20) (2026-11-26)


### Features

* **locks:** lock and unlock for every lock route the eufy app uses (station session or MQTT broker), confirmed by the lock's state ([#234](https://github.com/alaraun/python-eufy-home-security/issues/234)) ([5d3a638](https://github.com/alaraun/python-eufy-home-security/commit/5d3a6381e3a596a590d5a7399342f5298ac6d548))
* **media:** decode end-to-end encrypted recordings under the owner's cloud cipher and name PIN-protected ones (integration issue 220) ([#239](https://github.com/alaraun/python-eufy-home-security/issues/239)) ([c614e45](https://github.com/alaraun/python-eufy-home-security/commit/c614e453c2f661e8c8ef6378d1a79b9c3dac5c32))
* **station:** find the recording of a cloud-pushed detection that names none, by camera and time (integration issue 181) ([#235](https://github.com/alaraun/python-eufy-home-security/issues/235)) ([72e26ff](https://github.com/alaraun/python-eufy-home-security/commit/72e26ffc1d2fb9dd345d03f8921154992490c79b))


### Bug Fixes

* **devices:** a battery level only where the model's thing description declares one; sirens, keypads, sensors without a level and stations no longer report param 1101 as a battery level ([#237](https://github.com/alaraun/python-eufy-home-security/issues/237)) ([#240](https://github.com/alaraun/python-eufy-home-security/issues/240)) ([3446cec](https://github.com/alaraun/python-eufy-home-security/commit/3446cecbde15c7da37deb748c3dc36695aa852ce))

## [0.4.19](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.18...v0.4.19) (2026-11-25)


### Features

* **devices:** garage-door state, open and close for the garage-door cameras T8452 and T8453 (declared, eufy app) ([#229](https://github.com/alaraun/python-eufy-home-security/issues/229)) ([229786f](https://github.com/alaraun/python-eufy-home-security/commit/229786fc74c88f302743cfc0f526af5eb7b20514))
* **devices:** smart-lock state and events for every bundled lock model (declared, eufy app) ([#229](https://github.com/alaraun/python-eufy-home-security/issues/229)) ([229786f](https://github.com/alaraun/python-eufy-home-security/commit/229786fc74c88f302743cfc0f526af5eb7b20514))
* **locks:** lock command codecs (1940 cm2 with time or HKDF key, 1961 ECIES or plain, 1930 ECIES or ECDH) and the per-product route generated from the eufy app's lock data ([#231](https://github.com/alaraun/python-eufy-home-security/issues/231)) ([8bada9b](https://github.com/alaraun/python-eufy-home-security/commit/8bada9b843697e652bf2903c9cf76d0d2a84c6d7))
* **mqtt:** the MQTT transport for the eufy security broker, the app's path for its Wi-Fi locks: client certificate, device selection from the bundled data, envelope, TLS and an aiomqtt client (extra `mqtt`; declared, eufy app) ([#232](https://github.com/alaraun/python-eufy-home-security/issues/232)) ([6c7f6ce](https://github.com/alaraun/python-eufy-home-security/commit/6c7f6cec6772eacb949b6a639fe91af03b642854))


### Bug Fixes

* **garage:** a cancelled door command keeps the door moving until its report (at most the 300 s confirm wait), and the next open or close of that door is sent ([#233](https://github.com/alaraun/python-eufy-home-security/issues/233)) ([57941e1](https://github.com/alaraun/python-eufy-home-security/commit/57941e13223349421abfb8f37c463a0a5512b1bf))

## [0.4.18](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.17...v0.4.18) (2026-11-24)


### Features

* **devices:** app settings layout for every cached product ([#218](https://github.com/alaraun/python-eufy-home-security/issues/218)) ([1c82948](https://github.com/alaraun/python-eufy-home-security/commit/1c82948201c1d7e379f058cbd6912b7e585999d4))
* **devices:** light settings as the JSON objects the device stores ([#222](https://github.com/alaraun/python-eufy-home-security/issues/222)) ([bb1086e](https://github.com/alaraun/python-eufy-home-security/commit/bb1086e6f9e5c66cccfe1c1091ffaa737eb8a331))
* **devices:** probe every property's write, whatever its access mode ([#221](https://github.com/alaraun/python-eufy-home-security/issues/221)) ([68930b6](https://github.com/alaraun/python-eufy-home-security/commit/68930b6f9aa7605263d1d447feb2e2442c58091f))
* **devices:** refresh every model from the current thing descriptions ([#220](https://github.com/alaraun/python-eufy-home-security/issues/220)) ([7089eeb](https://github.com/alaraun/python-eufy-home-security/commit/7089eeb80ef2497917d02cc93f1982dd88275cac))
* **devices:** regenerate model data from the current eufy app build ([#216](https://github.com/alaraun/python-eufy-home-security/issues/216)) ([7ce8613](https://github.com/alaraun/python-eufy-home-security/commit/7ce861351449fba641dc835187670b351ed541ce))
* **devices:** send each settings write in the eufy app's frame form ([#223](https://github.com/alaraun/python-eufy-home-security/issues/223)) ([7742cb6](https://github.com/alaraun/python-eufy-home-security/commit/7742cb63592606947f5094b54c2083d55b95b9f2))
* **devices:** smoke sensor status as a read-only flags setting with member meanings ([issue 204](https://github.com/alaraun/homeassistant-eufy-home-security/issues/204)) ([#226](https://github.com/alaraun/python-eufy-home-security/issues/226)) ([9b7899d](https://github.com/alaraun/python-eufy-home-security/commit/9b7899d9622e9d2f87e5bd144dfb0e3196335931))
* **devices:** write the floodlight motion-light controls and send the light timer in seconds ([#221](https://github.com/alaraun/python-eufy-home-security/issues/221)) ([68930b6](https://github.com/alaraun/python-eufy-home-security/commit/68930b6f9aa7605263d1d447feb2e2442c58091f))
* redact_location and LOCATION_KEYS, the house-location keys as public API ([#227](https://github.com/alaraun/python-eufy-home-security/issues/227)) ([4877390](https://github.com/alaraun/python-eufy-home-security/commit/48773908660eda4661bfb2d9774e1d1274bfaaf9))
* **station:** expose per-camera detected and recorded activity events by [@screamerbg](https://github.com/screamerbg) in [#182](https://github.com/alaraun/python-eufy-home-security/issues/182) ([58e1a34](https://github.com/alaraun/python-eufy-home-security/commit/58e1a3472764f070071cbef855d9fb24ad7ccfc7))


### Bug Fixes

* **devices:** give the HomeBase alarm delay the eufy app's switch ([#224](https://github.com/alaraun/python-eufy-home-security/issues/224)) ([4b5a9ca](https://github.com/alaraun/python-eufy-home-security/commit/4b5a9ca1506ee4c8a37ab65f4fe6f9d727d0a0e3))
* **push:** read a video doorbell's event from the doorbell body ([issue 205](https://github.com/alaraun/homeassistant-eufy-home-security/issues/205)) ([#225](https://github.com/alaraun/python-eufy-home-security/issues/225)) ([83e5c33](https://github.com/alaraun/python-eufy-home-security/commit/83e5c336855db5b8960c2c33a2eddf67d2e7a1d4))

## [0.4.17](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.16...v0.4.17) (2026-11-21)


### Features

* **devices:** setting choices and ranges from the eufy app's screens (storage type, response delay, chime volume, time format, recording type; structured light schedule) ([fdabe89](https://github.com/alaraun/python-eufy-home-security/commit/fdabe89a8e5a4a20c44e37ec21543d55888b7a5e))
* **devices:** Setting.meaning gives each setting's meaning (duration, percent, temperature, timestamp, time of day, sensor statuses), and units follow the eufy app's screens (clip length and retrigger interval in seconds, no more days) ([8f50c12](https://github.com/alaraun/python-eufy-home-security/commit/8f50c12f72266f26863bfe0affbd6d0d16e6c9ef))
* **devices:** Station.lights_for gives one descriptor per lamp with its brightness scale, colour temperature and master setting, for a light entity ([issue 191](https://github.com/alaraun/homeassistant-eufy-home-security/issues/191)) ([4a9e948](https://github.com/alaraun/python-eufy-home-security/commit/4a9e9488ca11e518ce8e3ef97e2cfe0d0969be43))

## [0.4.16](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.15...v0.4.16) (2026-11-20)


### Bug Fixes

* **p2p:** a P-frame a camera sends in several records (HomeBase 2) is joined into one picture, so go2rtc no longer gets empty video packets ([issue 183](https://github.com/alaraun/homeassistant-eufy-home-security/issues/183)) ([f8eaac7](https://github.com/alaraun/python-eufy-home-security/commit/f8eaac7ddd1240a070ad1c361d861634b6ba5974))
* **p2p:** end a recording download on the station's end-of-download frame, wait out a station's pause, and report why a clip is incomplete (MediaClip.incomplete_reason) ([db2a907](https://github.com/alaraun/python-eufy-home-security/commit/db2a907045baed68df6fe8c0b35a215d82e7117a))
* **p2p:** end a recording playback on the station's end frame under the static key too, not only the GCM form ([d624880](https://github.com/alaraun/python-eufy-home-security/commit/d6248803de75c63af04a77ff3e5aab8d205b50c2))
* **station:** grade live and pan/tilt UNKNOWN where the eufy app routes a device over WebRTC, and follow the station's firmware on each device-list refresh ([e78473e](https://github.com/alaraun/python-eufy-home-security/commit/e78473e43c658530ed5592711e6a3e50896ad883))
* the manual light (spotlight_switch) on 25 camera models is sent as the eufy app sends it and no longer fails as "not supported"; ECB setting results are read on the request channel only ([issue 190](https://github.com/alaraun/homeassistant-eufy-home-security/issues/190)) ([b780add](https://github.com/alaraun/python-eufy-home-security/commit/b780adde17aa517f10a89752e78b0df8ffdcb70f))

## [0.4.15](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.14...v0.4.15) (2026-11-20)


### Features

* **client:** reach battery cameras and doorbells on demand, by the app's list or the battery device flag their bundled settings declare ([2effeec](https://github.com/alaraun/python-eufy-home-security/commit/2effeec362a70f2e6bef10f08566f9a8d4dd27e1))


### Bug Fixes

* **devices:** reach the T81A0 (Solar Wall Light Cam S120) on demand by @TheRudin in [#190](https://github.com/alaraun/python-eufy-home-security/issues/190) ([2effeec](https://github.com/alaraun/python-eufy-home-security/commit/2effeec362a70f2e6bef10f08566f9a8d4dd27e1))
* the Wall Light Cam S100 (T84A1) manual light is writable when standalone by [@fuatakgun](https://github.com/fuatakgun) in [#194](https://github.com/alaraun/python-eufy-home-security/issues/194) ([46bd078](https://github.com/alaraun/python-eufy-home-security/commit/46bd0787e4a359a14080c60244f74eb2e1da7756))
* the Wall Light Cam S100 (T84A1) microphone switch is writable ([46bd078](https://github.com/alaraun/python-eufy-home-security/commit/46bd0787e4a359a14080c60244f74eb2e1da7756))


### New contributors

* [@TheRudin](https://github.com/TheRudin) made their first contribution in [PR 190](https://github.com/alaraun/python-eufy-home-security/pull/190)
* [@fuatakgun](https://github.com/fuatakgun) made their first contribution in [PR 194](https://github.com/alaraun/python-eufy-home-security/pull/194)

## [0.4.14](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.13...v0.4.14) (2026-11-19)


### Features

* **cloud:** accept pending home and device invitations ([#195](https://github.com/alaraun/python-eufy-home-security/issues/195)) ([e92cc1a](https://github.com/alaraun/python-eufy-home-security/commit/e92cc1a55362a7395d258405fc3a2699305b0eda))
* **p2p:** connect to stations beyond the LAN through their rendezvous servers ([#200](https://github.com/alaraun/python-eufy-home-security/issues/200)) ([2b75a38](https://github.com/alaraun/python-eufy-home-security/commit/2b75a38eef7a747dcae09b60441ef8bcff5f2e95))


### Bug Fixes

* **devices:** name models and units from eufy's product name tables ([#198](https://github.com/alaraun/python-eufy-home-security/issues/198)) ([dada403](https://github.com/alaraun/python-eufy-home-security/commit/dada403102d7254f09a836f2d2e8aa3f9f121f7a))
* **p2p:** an SDINFO_EX answer without a usable medium is a result, grouped per model ([#201](https://github.com/alaraun/python-eufy-home-security/issues/201)) ([87a1aea](https://github.com/alaraun/python-eufy-home-security/commit/87a1aeaa2aa0283add27e1a1fe501eff8fbf339f))
* **p2p:** name PPPP types 0x26, 0x43 and 0xF9 as the P2P stack does ([#199](https://github.com/alaraun/python-eufy-home-security/issues/199)) ([28cb3bf](https://github.com/alaraun/python-eufy-home-security/commit/28cb3bf2f31a8d6589e2e7cb383c60b5b9f51f6f))


### Documentation

* **cloud:** name every error of async_accept_invite ([#197](https://github.com/alaraun/python-eufy-home-security/issues/197)) ([a0a73fd](https://github.com/alaraun/python-eufy-home-security/commit/a0a73fd89645ea7bd9c33aff6a885cbc2048dda4))

## [0.4.13](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.12...v0.4.13) (2026-11-12)


### Features

* **station:** play a stored recording for a viewer as it arrives, without downloading it first ([9a4cb4d](https://github.com/alaraun/python-eufy-home-security/commit/9a4cb4deb84af84cd8de49ed57a481daeeac6510))

## [0.4.12](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.11...v0.4.12) (2026-11-05)


### Features

* **station:** grade detection delivery for a guard mode not in force ([issue 175](https://github.com/alaraun/python-eufy-home-security/issues/175)) ([aa8b2d5](https://github.com/alaraun/python-eufy-home-security/commit/aa8b2d56c0cbf6d73e0f45cdce086096466fbd15))


### Bug Fixes

* **p2p:** a wake resolves its rendezvous servers off the event loop and closes its socket on failure ([8b1c982](https://github.com/alaraun/python-eufy-home-security/commit/8b1c982b817b19a2c85af258f6e227330634eed6))
* **station:** fall back to the cloud firmware for a device the dump names none for ([8e49b7c](https://github.com/alaraun/python-eufy-home-security/commit/8e49b7cd7bc727f97313e8ce72ff7df87033ea90))
* **station:** read a device's battery from the parameters its model names, as the eufy app does ([627a95e](https://github.com/alaraun/python-eufy-home-security/commit/627a95edcd6c1172400f8fe90f54b2b9c5f7ecd2))

## [0.4.11](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.10...v0.4.11) (2026-11-05)


### Bug Fixes

* **p2p:** keep sending ALIVE while the event loop is held ([#183](https://github.com/alaraun/python-eufy-home-security/issues/183)) ([6836a70](https://github.com/alaraun/python-eufy-home-security/commit/6836a70412eb24b1eb626263922e4d9b74b0cab7))

## [0.4.10](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.9...v0.4.10) (2026-11-04)


### Features

* **devices:** every setting carries a role (setting, status or diagnostic) and where the eufy app shows it (card or page), so a consumer can tell states from diagnostics ([5477f5a](https://github.com/alaraun/python-eufy-home-security/commit/5477f5a038bd5d36343041c2a4fda54244789d9b))
* **devices:** read-only statuses read from the device's parameters, such as an entry sensor's door state ([issue 154](https://github.com/alaraun/homeassistant-eufy-home-security/issues/154)) ([5477f5a](https://github.com/alaraun/python-eufy-home-security/commit/5477f5a038bd5d36343041c2a4fda54244789d9b))
* **events:** GuardModeChanged.origin tells the station's own mode report from an arming push ([ca8a085](https://github.com/alaraun/python-eufy-home-security/commit/ca8a085e5c2d28a2d0eeb054b9072cec977076df))
* **p2p:** an event image can come from a later keyframe of the recording (`keyframe_number`, 1-based, the first by default; the last one when the clip is shorter), for scenes whose first picture is taken before the infrared light has settled, by [@screamerbg](https://github.com/screamerbg) in [#170](https://github.com/alaraun/python-eufy-home-security/issues/170) ([a68927a](https://github.com/alaraun/python-eufy-home-security/commit/a68927a780cfab5c8c9e30ed040b58520eb861f1))
* **p2p:** apply the station's parameter notifies at once (an entry sensor's door and tamper state) and report the alarm delay as AlarmDelayChanged ([issue 154](https://github.com/alaraun/homeassistant-eufy-home-security/issues/154)) ([f12a8b9](https://github.com/alaraun/python-eufy-home-security/commit/f12a8b94c56d03fbfeba84f12cca1f2026018888))
* **station:** Station.detection_delivery reports devices whose detections the guard mode in force holds back (Notification off in the mode's action) ([issue 175](https://github.com/alaraun/python-eufy-home-security/issues/175)) ([f28818a](https://github.com/alaraun/python-eufy-home-security/commit/f28818ac244f43395ea192c65c495f341f51e60d))


### Bug Fixes

* **client:** emit CredentialsRefreshed only when the fetch returned the key the handshake uses, none for a station left on its static key ([ca8a085](https://github.com/alaraun/python-eufy-home-security/commit/ca8a085e5c2d28a2d0eeb054b9072cec977076df))
* **devices:** Setting.structured marks JSON values; read-only structured values and card statuses that are bare codes are diagnostic settings ([d8d9126](https://github.com/alaraun/python-eufy-home-security/commit/d8d91262b0160168426c5fc63d6d17412d4133cc))
* **devices:** StationState/SubDeviceState.upgrading report a firmware update in progress; is_device_upgrade and a T81A0's device_status are diagnostic settings ([992c008](https://github.com/alaraun/python-eufy-home-security/commit/992c008ded155e9b28c6c5b42687e497c779d54a))
* **p2p:** a mid-stream video-codec change restarts the live stream at the new codec without waking the camera again ([issue 149](https://github.com/alaraun/homeassistant-eufy-home-security/issues/149)) ([3cf9fd6](https://github.com/alaraun/python-eufy-home-security/commit/3cf9fd6aeddfc816ba33cc7779458db94d3ffdef))
* **p2p:** run an RSA station whose cipher key eufy does not serve under the static key, as the eufy app does ([issue 155](https://github.com/alaraun/homeassistant-eufy-home-security/issues/155)) ([8e66f67](https://github.com/alaraun/python-eufy-home-security/commit/8e66f67c4648f0983e746f8f14d60b3ef1109981))


### Documentation

* **home-assistant:** expire the alarm delay a little after `seconds`; refresh on StationStateChanged ([ca8a085](https://github.com/alaraun/python-eufy-home-security/commit/ca8a085e5c2d28a2d0eeb054b9072cec977076df))
* **home-assistant:** list the station session stats under Diagnostics with their triage use ([e7b30e2](https://github.com/alaraun/python-eufy-home-security/commit/e7b30e27133ff4bc805682ca315204c837930056))
* point Home Assistant users to the integration at the top of the README ([#168](https://github.com/alaraun/python-eufy-home-security/issues/168)) ([ab26fd7](https://github.com/alaraun/python-eufy-home-security/commit/ab26fd7ba38fb17f01c3b5edfa77254f0c7d5a52))

## [0.4.9](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.8...v0.4.9) (2026-10-30)


### Features

* **devices:** tell which variant of a setting the eufy app uses per unit (Station.setting_in_use) ([issue 145](https://github.com/alaraun/homeassistant-eufy-home-security/issues/145)) ([b5e9fb9](https://github.com/alaraun/python-eufy-home-security/commit/b5e9fb9aff03fa244ef7769cf7b5224099d45e8a))


### Bug Fixes

* **devices:** a T8600 behind a station other than an NVR or a T7000 offers the alarm choices the eufy app shows there (no Light-only) ([b5e9fb9](https://github.com/alaraun/python-eufy-home-security/commit/b5e9fb9aff03fa244ef7769cf7b5224099d45e8a))
* **station:** end a full-resolution image's settle wait on time when the stream goes quiet ([#162](https://github.com/alaraun/python-eufy-home-security/issues/162)) ([350936b](https://github.com/alaraun/python-eufy-home-security/commit/350936b701c361c0a85eb2b83969f76426c6e56e))
* **station:** read a multi-lens camera's lens list from its station's parameters as well as the cloud's, so it opens with every lens stacked as in the eufy app ([issue 132](https://github.com/alaraun/homeassistant-eufy-home-security/issues/132)) ([56e928f](https://github.com/alaraun/python-eufy-home-security/commit/56e928f14c0193eaa2fa070e40ef4b505b38d23d))

## [0.4.8](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.7...v0.4.8) (2026-10-27)


### Features

* **devices:** grade a doorbell ring per model as Capability.DOORBELL_RING ([#151](https://github.com/alaraun/python-eufy-home-security/issues/151)) ([508708f](https://github.com/alaraun/python-eufy-home-security/commit/508708fe201cf7bd92f432943d887e4e5d3d511b))
* **live:** open cameras with several lenses as the eufy app does ([#148](https://github.com/alaraun/python-eufy-home-security/issues/148)) ([f1cb2f8](https://github.com/alaraun/python-eufy-home-security/commit/f1cb2f806fc0d3b91695a8068a9708575c55ef06))
* **push:** every motion-sensor push (msg_type 14) is a motion detection, as the eufy app shows it, by [@screamerbg](https://github.com/screamerbg) in [#141](https://github.com/alaraun/python-eufy-home-security/issues/141) ([6b3f1dd](https://github.com/alaraun/python-eufy-home-security/commit/6b3f1dd6cbf57ebbebffe024265a9d269bdcb2f4))
* raise AccountRejectedError for the station's -104 answer ([#149](https://github.com/alaraun/python-eufy-home-security/issues/149)) ([6aa9cfe](https://github.com/alaraun/python-eufy-home-security/commit/6aa9cfe94a8931407463d632d38a91a6bc1f273f))
* **station:** find a listed recording again by its reference ([#154](https://github.com/alaraun/python-eufy-home-security/issues/154)) ([9826fae](https://github.com/alaraun/python-eufy-home-security/commit/9826fae574ef86edda7e194ae79abf3d820b4ed0))
* **station:** grade local detection delivery per device ([#152](https://github.com/alaraun/python-eufy-home-security/issues/152)) ([3629c43](https://github.com/alaraun/python-eufy-home-security/commit/3629c43c07cad8653f04ccd80f6023440a030fc8))
* **station:** HomeBase 2 local recording history, playback and download, by [@screamerbg](https://github.com/screamerbg) in [#146](https://github.com/alaraun/python-eufy-home-security/issues/146) ([b3ea2b3](https://github.com/alaraun/python-eufy-home-security/commit/b3ea2b3d322a430ea9960b7f9c373db0a7b06c30))
* **station:** recordings pages with a library-owned opaque cursor ([#153](https://github.com/alaraun/python-eufy-home-security/issues/153)) ([00fdfd6](https://github.com/alaraun/python-eufy-home-security/commit/00fdfd61f0cf19a486adaaa603478c1ee5f91511))


### Bug Fixes

* decode T8910 PIR sensitivity from HomeBase parameters, by [@screamerbg](https://github.com/screamerbg) in [#142](https://github.com/alaraun/python-eufy-home-security/issues/142) ([5459692](https://github.com/alaraun/python-eufy-home-security/commit/54596923c6c6cab5370bb00328a1294b41f4e8d3))
* **devices:** give doorbells behind a station their per-mode actions ([#150](https://github.com/alaraun/python-eufy-home-security/issues/150)) ([57defe6](https://github.com/alaraun/python-eufy-home-security/commit/57defe6b9e071fc44518ab4c37087696dc8e66b5))


### Performance Improvements

* **scripts:** generate settings files on long-lived Node workers in parallel processes, with identical output ([a2ec7ad](https://github.com/alaraun/python-eufy-home-security/commit/a2ec7ad5e585a23b99e7f409c6f6e49ba9d0068f))


### New contributors

* [@screamerbg](https://github.com/screamerbg) made their first contribution in [PR 141](https://github.com/alaraun/python-eufy-home-security/pull/141)

## [0.4.7](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.6...v0.4.7) (2026-10-23)


### Features

* **station:** a device siren's on/off state and DeviceAlarmChanged event, counted down as the eufy app does ([issue 117](https://github.com/alaraun/homeassistant-eufy-home-security/issues/117)) ([05921a8](https://github.com/alaraun/python-eufy-home-security/commit/05921a8ed63801d9936685a847da497878ef6ea6))
* **station:** per-action support for pan/tilt preset edits (ptz_action_support, PtzActionUnsupportedError) ([f47deff](https://github.com/alaraun/python-eufy-home-security/commit/f47deffcf3330209fb1e48a15c24793f5009826f))
* **station:** sound and stop a device's own siren or light as the eufy app does ([issue 117](https://github.com/alaraun/homeassistant-eufy-home-security/issues/117)) ([f08991f](https://github.com/alaraun/python-eufy-home-security/commit/f08991fd102ed59fe532eaa971b48be7ec466d88))


### Bug Fixes

* a station whose parameter dump lacks the guard mode reports it from the cloud copy until a local value arrives ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([89a8952](https://github.com/alaraun/python-eufy-home-security/commit/89a89523375e85c5f7b663bccd840382b9a717d1))
* an arm returns on its own result code 0 without waiting for a mode report; a queue receipt alone is no result ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([89a8952](https://github.com/alaraun/python-eufy-home-security/commit/89a89523375e85c5f7b663bccd840382b9a717d1))
* arm a station in the form the eufy app uses for its model (the station scalar 1224 on a standalone T8414 and the other bare-1224 models) ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([89a8952](https://github.com/alaraun/python-eufy-home-security/commit/89a89523375e85c5f7b663bccd840382b9a717d1))
* **cloud:** re-key and retry the thing-description request once instead of logging an internal error name ([5c63f16](https://github.com/alaraun/python-eufy-home-security/commit/5c63f16c4aacfaff80e6c9a6161f0c3c584f5152))
* **deps:** every device time-zone id resolves on any host (tzdata is a runtime dependency) ([0b38a1d](https://github.com/alaraun/python-eufy-home-security/commit/0b38a1d8fe70bfc4989a26f50a5f26811d3885a1))
* **devices:** regenerate model data from the eufy app's current thing descriptions ([3ca9221](https://github.com/alaraun/python-eufy-home-security/commit/3ca922122cb38ce2dc5fbdcd9b084297c605cf66))
* **devices:** send an ECB value a handler repeats as a bool as one ECB scalar ([issue 117](https://github.com/alaraun/homeassistant-eufy-home-security/issues/117)) ([f08991f](https://github.com/alaraun/python-eufy-home-security/commit/f08991fd102ed59fe532eaa971b48be7ec466d88))
* **models:** generate the eufy app's camera on/off switch for every model whose handler writes it ([issue 117](https://github.com/alaraun/homeassistant-eufy-home-security/issues/117)) ([f08991f](https://github.com/alaraun/python-eufy-home-security/commit/f08991fd102ed59fe532eaa971b48be7ec466d88))
* result code -103 raises CommandUnsupportedError, as -108 does ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([89a8952](https://github.com/alaraun/python-eufy-home-security/commit/89a89523375e85c5f7b663bccd840382b9a717d1))
* write-only enum settings read back the value written, 84 enum settings on 56 models become readable, and continuous recording time writes the app's value for All time ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([89a8952](https://github.com/alaraun/python-eufy-home-security/commit/89a89523375e85c5f7b663bccd840382b9a717d1))

## [0.4.6](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.5...v0.4.6) (2026-10-23)


### Bug Fixes

* **cloud:** list devices per house as the eufy app does, so a home shared with Share Home is served ([issue 45](https://github.com/alaraun/homeassistant-eufy-home-security/issues/45)) ([d1776de](https://github.com/alaraun/python-eufy-home-security/commit/d1776de65565be0e67248ca32023428e6d2806f2))
* **devices:** allow P2P live view of a HomeBase 3's T8223/T8224 outside the eufy app's WebRTC firmware range ([issue 108](https://github.com/alaraun/homeassistant-eufy-home-security/issues/108)) ([e0587e8](https://github.com/alaraun/python-eufy-home-security/commit/e0587e88499a00b532f9fef9c30885aebb454dad))
* **devices:** decide WebRTC or P2P for every device as the eufy app does ([e94ffab](https://github.com/alaraun/python-eufy-home-security/commit/e94ffab48fa9633d601c14e41b80927ea2d2237d))
* **devices:** take each model's kind from the eufy app's product category, so the eufyCam S3 Pro (T8162) and eight other models are recognised ([issue 123](https://github.com/alaraun/homeassistant-eufy-home-security/issues/123)) ([fd6dec7](https://github.com/alaraun/python-eufy-home-security/commit/fd6dec760d4293e09fdd557386fbe93c66fedc88))
* **p2p:** read RSA command results as the eufy app does ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([0e3a2fc](https://github.com/alaraun/python-eufy-home-security/commit/0e3a2fc9ac63c14c6b5588dc6033baeecb6d4fbf))

## [0.4.5](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.4...v0.4.5) (2026-10-22)


### Bug Fixes

* **p2p:** take command receipts under any encryption on RSA sessions, as the eufy app does ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([c22df81](https://github.com/alaraun/python-eufy-home-security/commit/c22df814dfde6d0930fb1c7a3cbdb471bfc06035))

## [0.4.4](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.3...v0.4.4) (2026-10-21)


### Bug Fixes

* **p2p:** take station state (settings, guard mode, alarms) under any encryption, as the eufy app does ([issue 114](https://github.com/alaraun/homeassistant-eufy-home-security/issues/114)) ([66878e3](https://github.com/alaraun/python-eufy-home-security/commit/66878e3e790190419e70467ff85df6a714bbe2a8))

## [0.4.3](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.2...v0.4.3) (2026-10-21)


### Features

* **history:** say what the history held when a camera image lookup finds nothing ([issue 107](https://github.com/alaraun/homeassistant-eufy-home-security/issues/107)) ([99237df](https://github.com/alaraun/python-eufy-home-security/commit/99237df2e26e02220b31d624a9419513bcacdcd3))


### Bug Fixes

* **cloud:** answer a login verification code inside the pending login ([issue 19](https://github.com/alaraun/homeassistant-eufy-home-security/issues/19)) ([83dd8fa](https://github.com/alaraun/python-eufy-home-security/commit/83dd8fae585e33c492a5e7df6eb982c35d136509))
* **push:** decode eufy-obfuscated push pictures (V1/V2), name V8 ([issue 107](https://github.com/alaraun/homeassistant-eufy-home-security/issues/107)) ([a27f1c1](https://github.com/alaraun/python-eufy-home-security/commit/a27f1c15fa2a46d06c0ed5f9331cc164f5f86f37))

## [0.4.2](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.1...v0.4.2) (2026-10-19)


### Features

* **cloud:** face picture of a detection push ([2b94775](https://github.com/alaraun/python-eufy-home-security/commit/2b9477500b9b5750d5c2a37a3916eca41dfde229))


### Bug Fixes

* **events:** merge the pushes of one detection and admit an upgraded kind ([2b94775](https://github.com/alaraun/python-eufy-home-security/commit/2b9477500b9b5750d5c2a37a3916eca41dfde229))
* **push:** classify a detection push as the eufy app does ([2b94775](https://github.com/alaraun/python-eufy-home-security/commit/2b9477500b9b5750d5c2a37a3916eca41dfde229))

## [0.4.1](https://github.com/alaraun/python-eufy-home-security/compare/v0.4.0...v0.4.1) (2026-10-19)


### Features

* **p2p:** open a 1700 live stream behind a HomeBase 2 or 3 (T8600, T84xx and other Wi-Fi cameras whose handler sends it there) ([a19438a](https://github.com/alaraun/python-eufy-home-security/commit/a19438a3f93cf42004f10f11af594fad7b447b27))
* **station:** `Station.local_events` says whether a station pushes its cameras' detections over the LAN; a HomeBase 2 is graded unknown, its detections need cloud push ([47f74e2](https://github.com/alaraun/python-eufy-home-security/commit/47f74e2d8f8d9bb989f5442e2cc78c4b9f0c1f04))


### Bug Fixes

* **devices:** bundle the T8210C, T8510P and T8520P settings and live opens ([#112](https://github.com/alaraun/python-eufy-home-security/issues/112)) ([6a0f6b5](https://github.com/alaraun/python-eufy-home-security/commit/6a0f6b5e36e0873ff5116875dc1a3b0e2b0408ec))
* **devices:** the T8161's local event push is graded unknown, not declared ([47f74e2](https://github.com/alaraun/python-eufy-home-security/commit/47f74e2d8f8d9bb989f5442e2cc78c4b9f0c1f04))
* **p2p:** a live open on an extra session sends the open it was asked for ([a19438a](https://github.com/alaraun/python-eufy-home-security/commit/a19438a3f93cf42004f10f11af594fad7b447b27))
* **p2p:** a refused 1700 live open fails at once instead of waiting for the first frame ([a19438a](https://github.com/alaraun/python-eufy-home-security/commit/a19438a3f93cf42004f10f11af594fad7b447b27))

## [0.4.0](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.17...v0.4.0) (2026-10-15)


### ⚠ BREAKING CHANGES

* schedule slots that run to midnight read as ending at 00:00 (the stored 23:59 round-trips unchanged)
* cross-camera tracking needs at least two cameras, as the eufy app requires
* the guard-mode write is refused on station models graded unknown (T8N00, T9000, models without app data)
* arming-group updates send the name and every member each time (the cloud refuses one alone); EufyCloudApi.async_update_arming_group takes both
* async_set_guard_mode refuses a custom mode the station does not define; Geofencing is never a settable mode
* a motion sensor's React to motion (motion_sensor_respond) is on while action bit 32 is clear, as in the eufy app; turning it off also turns off its notification and HomeBase alarm
* per-mode entry and exit delays take only the eufy app's choices (MODE_DELAY_CHOICES: 0, 15, 30, 45, 60, 180, 300 s)
* the keypad password status is read-only
* set_alarm_type is no longer a setting: it sounds the HomeBase (see Station.async_trigger_alarm)
* sub-device serials come from the cloud device list only; parameter 1072 is the cross-camera tracking selection (SubDeviceState.serial_source "param_1072", SUB_DEVICE_SERIALS_ORDER_EVIDENCE and ParamDump.sub_device_serials removed)

### Features

* AlarmChanged carries when it was seen and the push's own time ([abacbed](https://github.com/alaraun/python-eufy-home-security/commit/abacbedd6cc48249dddd276b33faf9df68db6155))
* arming groups (the eufy app's Group Control) ([#94](https://github.com/alaraun/python-eufy-home-security/issues/94)) ([fbacd16](https://github.com/alaraun/python-eufy-home-security/commit/fbacd1697e9445486d3e193c651e39603f93a0f8))
* arming-group activations are recorded under the account's profile nickname ([05dbb4c](https://github.com/alaraun/python-eufy-home-security/commit/05dbb4cb1d0f47ad040713dcdfb429101d62af95))
* ArmingGroupLog.created_at; guard-mode labels come from one table (GUARD_MODE_LABELS) ([d00a1c2](https://github.com/alaraun/python-eufy-home-security/commit/d00a1c2d51fb39f81d9f5982136c34edd417c60e))
* async_set_guard_mode refuses a custom mode the station does not define; Geofencing is never a settable mode ([d00a1c2](https://github.com/alaraun/python-eufy-home-security/commit/d00a1c2d51fb39f81d9f5982136c34edd417c60e))
* bulk per-mode table write and action flag labels ([4dc961d](https://github.com/alaraun/python-eufy-home-security/commit/4dc961d830440915e3026f1ea31af58421bb2bbd))
* codecs for HomeBase mode list, schedule, stored mode tables and cross-camera selection ([#93](https://github.com/alaraun/python-eufy-home-security/issues/93)) ([b728765](https://github.com/alaraun/python-eufy-home-security/commit/b7287657623160a293315b5ed29a1dda83dea576))
* cross-camera tracking names the devices it can follow; paired doorbells can be chosen ([abacbed](https://github.com/alaraun/python-eufy-home-security/commit/abacbedd6cc48249dddd276b33faf9df68db6155))
* errors list every device they name in device_sns ([abacbed](https://github.com/alaraun/python-eufy-home-security/commit/abacbedd6cc48249dddd276b33faf9df68db6155))
* every setting carries a UI section ([#95](https://github.com/alaraun/python-eufy-home-security/issues/95)) ([0bbbe57](https://github.com/alaraun/python-eufy-home-security/commit/0bbbe57837fcbb784856ed1f8697c630aea28d5a))
* export Schedule, ScheduleSlot, Weekday and ModeTable from the package root ([abacbed](https://github.com/alaraun/python-eufy-home-security/commit/abacbedd6cc48249dddd276b33faf9df68db6155))
* HomeBase configuration writes: custom modes, schedule and its default mode, cross-camera cameras and groups ([d00a1c2](https://github.com/alaraun/python-eufy-home-security/commit/d00a1c2d51fb39f81d9f5982136c34edd417c60e))
* per-mode entry and exit delays take only the eufy app's choices (MODE_DELAY_CHOICES: 0, 15, 30, 45, 60, 180, 300 s) ([d00a1c2](https://github.com/alaraun/python-eufy-home-security/commit/d00a1c2d51fb39f81d9f5982136c34edd417c60e))
* per-model station configuration support (config_support) ([c69663d](https://github.com/alaraun/python-eufy-home-security/commit/c69663d139deaabf87bd827ae95d7521d86da9f5))
* pro-alarm stations (T8020, T8023, T8024, T8026) read, write and confirm their mode tables as the eufy app does ([534621a](https://github.com/alaraun/python-eufy-home-security/commit/534621ac9ad94aa058aa7f477417c8a0c8e978c2))
* schedule slots that run to midnight read as ending at 00:00 (the stored 23:59 round-trips unchanged) ([abacbed](https://github.com/alaraun/python-eufy-home-security/commit/abacbedd6cc48249dddd276b33faf9df68db6155))
* setting existence, error device serial, alarm-affecting flags, cross-camera seconds, alarm state ([#103](https://github.com/alaraun/python-eufy-home-security/issues/103)) ([3eb31cb](https://github.com/alaraun/python-eufy-home-security/commit/3eb31cbb330f7c2734bcea3082fa3d8e90bd5c1a))
* setting names are in sentence case, as Home Assistant names entities ([23974a7](https://github.com/alaraun/python-eufy-home-security/commit/23974a7b6b7ffcab4e489ec9e07c75992059781c))
* station configuration read model (modes, mode tables, schedule, cross-camera) ([#97](https://github.com/alaraun/python-eufy-home-security/issues/97)) ([127f5d3](https://github.com/alaraun/python-eufy-home-security/commit/127f5d3764d6b754d174796c89f8c69312684b01))
* station restart and sound/stop alarm ([#100](https://github.com/alaraun/python-eufy-home-security/issues/100)) ([430e39c](https://github.com/alaraun/python-eufy-home-security/commit/430e39cf34faa7e320a4a23591bb9e68f254e412))
* station settings read from the P2P dump, then the cloud device list, then the app default (StationState.setting_source) ([3f99ddf](https://github.com/alaraun/python-eufy-home-security/commit/3f99ddf3a3995074e1ad64635b895dc4fd22335b))
* **testing:** seed a station's mode list and schedule with typed helpers ([abacbed](https://github.com/alaraun/python-eufy-home-security/commit/abacbedd6cc48249dddd276b33faf9df68db6155))
* the arming-group models are exported from the package root ([05dbb4c](https://github.com/alaraun/python-eufy-home-security/commit/05dbb4cb1d0f47ad040713dcdfb429101d62af95))
* the cloud device list is refreshed hourly for every station, and at start when it carries no station parameters ([3f99ddf](https://github.com/alaraun/python-eufy-home-security/commit/3f99ddf3a3995074e1ad64635b895dc4fd22335b))
* the guard-mode write is refused on station models graded unknown (T8N00, T9000, models without app data) ([534621a](https://github.com/alaraun/python-eufy-home-security/commit/534621ac9ad94aa058aa7f477417c8a0c8e978c2))
* working mode carries the eufy app's names (Standard, Performance (beta)) and is marked advanced (Setting.advanced) ([23974a7](https://github.com/alaraun/python-eufy-home-security/commit/23974a7b6b7ffcab4e489ec9e07c75992059781c))


### Bug Fixes

* a mode-table write right after another configuration write is not refused as stale ([534621a](https://github.com/alaraun/python-eufy-home-security/commit/534621ac9ad94aa058aa7f477417c8a0c8e978c2))
* a motion sensor's React to motion (motion_sensor_respond) is on while action bit 32 is clear, as in the eufy app; turning it off also turns off its notification and HomeBase alarm ([d00a1c2](https://github.com/alaraun/python-eufy-home-security/commit/d00a1c2d51fb39f81d9f5982136c34edd417c60e))
* an empty working-mode read shows Standard, as the eufy app does ([23974a7](https://github.com/alaraun/python-eufy-home-security/commit/23974a7b6b7ffcab4e489ec9e07c75992059781c))
* arming-group updates send the name and every member each time (the cloud refuses one alone); EufyCloudApi.async_update_arming_group takes both ([05dbb4c](https://github.com/alaraun/python-eufy-home-security/commit/05dbb4cb1d0f47ad040713dcdfb429101d62af95))
* cross-camera tracking needs at least two cameras, as the eufy app requires ([abacbed](https://github.com/alaraun/python-eufy-home-security/commit/abacbedd6cc48249dddd276b33faf9df68db6155))
* cross-camera tracking offers every paired device the eufy app lists, locks included ([bcaa7d9](https://github.com/alaraun/python-eufy-home-security/commit/bcaa7d906e4367e6bb597f39dc6cc7772a8b1444))
* light settings carry the eufy app's names; no two controls of a model share one ([#88](https://github.com/alaraun/python-eufy-home-security/issues/88)) ([b8ed387](https://github.com/alaraun/python-eufy-home-security/commit/b8ed3871711f8508a9fc4320c86c9661ca91a29a))
* per-mode settings are listed only where the eufy app offers mode tables or delays ([0452b01](https://github.com/alaraun/python-eufy-home-security/commit/0452b0101609268d0c77fe2a39012778737261d7))
* set_alarm_type is no longer a setting: it sounds the HomeBase (see Station.async_trigger_alarm) ([23974a7](https://github.com/alaraun/python-eufy-home-security/commit/23974a7b6b7ffcab4e489ec9e07c75992059781c))
* single mode-table writes refuse models without mode-table or delay support ([534621a](https://github.com/alaraun/python-eufy-home-security/commit/534621ac9ad94aa058aa7f477417c8a0c8e978c2))
* sub-device serials come from the cloud device list only; parameter 1072 is the cross-camera tracking selection (SubDeviceState.serial_source "param_1072", SUB_DEVICE_SERIALS_ORDER_EVIDENCE and ParamDump.sub_device_serials removed) ([e631835](https://github.com/alaraun/python-eufy-home-security/commit/e631835081b1d1365d4173d733dab5c96dd375e0))
* switching_notification names no keyfob member and no Start Alarm Delay ([23974a7](https://github.com/alaraun/python-eufy-home-security/commit/23974a7b6b7ffcab4e489ec9e07c75992059781c))
* T8023, T8024 and T8026 offer no mode delays and offer arming groups, as the eufy app reports ([534621a](https://github.com/alaraun/python-eufy-home-security/commit/534621ac9ad94aa058aa7f477417c8a0c8e978c2))
* the keypad password status is read-only ([23974a7](https://github.com/alaraun/python-eufy-home-security/commit/23974a7b6b7ffcab4e489ec9e07c75992059781c))
* tracking assistance on a HomeBase 3 defaults to on, as the eufy app shows it ([23974a7](https://github.com/alaraun/python-eufy-home-security/commit/23974a7b6b7ffcab4e489ec9e07c75992059781c))


### Documentation

* a UI takes setting sections from one layout request; the attribute is for templates ([#96](https://github.com/alaraun/python-eufy-home-security/issues/96)) ([0a33c5f](https://github.com/alaraun/python-eufy-home-security/commit/0a33c5f0e968ffce14a6e08dadf21195cb7ed619))
* arming groups verified on the HomeBase 3 (T8030) ([bcaa7d9](https://github.com/alaraun/python-eufy-home-security/commit/bcaa7d906e4367e6bb597f39dc6cc7772a8b1444))


### Miscellaneous Chores

* release 0.4.0 ([#108](https://github.com/alaraun/python-eufy-home-security/issues/108)) ([178f179](https://github.com/alaraun/python-eufy-home-security/commit/178f1797cde0226f65d0704d558f4ff704806b49))

## [0.3.17](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.16...v0.3.17) (2026-10-14)


### Bug Fixes

* a keyframe sent in several records stays whole however its parts arrive ([134b57c](https://github.com/alaraun/python-eufy-home-security/commit/134b57c7e0168d5ee31ba713ee507478e54959d2))

## [0.3.16](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.15...v0.3.16) (2026-10-14)


### Features

* pan/tilt, presets and zoom for every model whose app handler declares them ([#84](https://github.com/alaraun/python-eufy-home-security/issues/84)) ([c0c0413](https://github.com/alaraun/python-eufy-home-security/commit/c0c041397f90b1752ebde8564b38d98c46b15953))

## [0.3.15](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.14...v0.3.15) (2026-10-13)


### Features

* history listing with the verb the app sends a station outside the HomeBase 3 family ([8b45ef0](https://github.com/alaraun/python-eufy-home-security/commit/8b45ef0606cead735a3cbcfac5f835492f5b1f2c))
* Station.has_battery tells whether a camera model runs on a battery ([3369719](https://github.com/alaraun/python-eufy-home-security/commit/33697193ab1193e20f5d79a0a6060c1cd103a23c))


### Bug Fixes

* a video PES carries a DTS, so the opening keyframe keeps one in libavformat ([86d2e14](https://github.com/alaraun/python-eufy-home-security/commit/86d2e1493b30c1ef7b378ddac97e77589799d890))


### Documentation

* PTZ_BUSY_CODE keeps its docstring; a standalone camera's history verb is graded in the HA guide ([0dd0dc3](https://github.com/alaraun/python-eufy-home-security/commit/0dd0dc3cca9835368a7d777e5e57cf696b25c030))

## [0.3.14](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.13...v0.3.14) (2026-10-13)


### Bug Fixes

* live view of a standalone camera whose frames name another channel plays instead of failing ([a456711](https://github.com/alaraun/python-eufy-home-security/commit/a456711d2ca051dd249a9a0295963c4ac8375e5c))

## [0.3.13](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.12...v0.3.13) (2026-10-13)


### Bug Fixes

* a station the eufy app reaches only over WebRTC (HomeBase Professional S1, NVR) is skipped instead of rediscovered forever ([8b4e748](https://github.com/alaraun/python-eufy-home-security/commit/8b4e7488bd0bb43d1537f97c7a0bf4fa66c58121))
* a storage medium is unhealthy only for the health codes the eufy app flags ([b7fcb05](https://github.com/alaraun/python-eufy-home-security/commit/b7fcb055e0e9e3c633b476f502f62c4ac499b30d))
* each station gets the storage query the eufy app sends it; a HomeBase 2 reports its eMMC and disk ([b7fcb05](https://github.com/alaraun/python-eufy-home-security/commit/b7fcb055e0e9e3c633b476f502f62c4ac499b30d))

## [0.3.12](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.11...v0.3.12) (2026-10-12)


### Bug Fixes

* a live viewer joining mid-stream gets the whole current picture group; no broken first seconds ([2c71ecc](https://github.com/alaraun/python-eufy-home-security/commit/2c71ecc9ddf65c6517d7ee5f4c08097de1082938))
* a station whose cipher RSA key does not parse connects under the static key, as in the eufy app ([d75f7b3](https://github.com/alaraun/python-eufy-home-security/commit/d75f7b3d829c0140fc2123f471fd26a4e5daaadc))
* a storage query the station refuses fails at its receipt instead of timing out ([d75f7b3](https://github.com/alaraun/python-eufy-home-security/commit/d75f7b3d829c0140fc2123f471fd26a4e5daaadc))

## [0.3.11](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.10...v0.3.11) (2026-10-12)


### Features

* CameraImage.codec and its content type follow the picture (video/hevc or video/h264); Station.video_codec names a camera's codec ([b99651e](https://github.com/alaraun/python-eufy-home-security/commit/b99651e42d1646a6691ba3849e2269b64c2d5276))
* VideoCodec, picture_codec and the image content types are exported; VideoCodec.content_type and mp4_tag ([b99651e](https://github.com/alaraun/python-eufy-home-security/commit/b99651e42d1646a6691ba3849e2269b64c2d5276))


### Bug Fixes

* a keyframe a camera sends in several records (HomeBase 2) is joined into one picture instead of dropped ([b99651e](https://github.com/alaraun/python-eufy-home-security/commit/b99651e42d1646a6691ba3849e2269b64c2d5276))

## [0.3.10](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.9...v0.3.10) (2026-10-11)


### Features

* MediaClip.codec names the clip's video codec; the documented MP4 remux tags hvc1 for HEVC only ([140b555](https://github.com/alaraun/python-eufy-home-security/commit/140b555e18fe63528c7d9c9de936ed0adec1cd21))
* SessionStats.media_failures_by_channel counts failed media opens per camera channel ([140b555](https://github.com/alaraun/python-eufy-home-security/commit/140b555e18fe63528c7d9c9de936ed0adec1cd21))


### Bug Fixes

* a station whose RSA CONN_INIT names cipher 0, or wraps its static key, comes up; its state is taken unauthenticated ([140b555](https://github.com/alaraun/python-eufy-home-security/commit/140b555e18fe63528c7d9c9de936ed0adec1cd21))

## [0.3.9](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.8...v0.3.9) (2026-10-11)


### Bug Fixes

* a live stream takes its codec from the keyframe picture; a HomeBase 2 camera streams H.264 under an HEVC header ([d736e44](https://github.com/alaraun/python-eufy-home-security/commit/d736e444ba14ff029c216a1b82a299830b7edada))
* a standalone device whose parameter block carries an unknown label (T8442: 1000) is read as its own ([d736e44](https://github.com/alaraun/python-eufy-home-security/commit/d736e444ba14ff029c216a1b82a299830b7edada))
* empty NAL units are removed from video before muxing ([d736e44](https://github.com/alaraun/python-eufy-home-security/commit/d736e444ba14ff029c216a1b82a299830b7edada))

## [0.3.8](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.7...v0.3.8) (2026-10-10)


### Features

* stop a live capture early and keep the clip ([#58](https://github.com/alaraun/python-eufy-home-security/issues/58)) ([391c059](https://github.com/alaraun/python-eufy-home-security/commit/391c059cc6b59712ce4079cb75c7ab53af6094fb))

## [0.3.7](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.6...v0.3.7) (2026-10-10)


### Features

* media diagnostics for a live view that shows no picture ([#56](https://github.com/alaraun/python-eufy-home-security/issues/56)) ([00993cc](https://github.com/alaraun/python-eufy-home-security/commit/00993ccf7c1c880b3d06139873fc3188c1164641))


### Bug Fixes

* a station with an unsupported P2P id is skipped; P2P ids follow the eufy app's bounds ([#55](https://github.com/alaraun/python-eufy-home-security/issues/55)) ([39e00b4](https://github.com/alaraun/python-eufy-home-security/commit/39e00b4500ed0188550eb3ab969d01a1c19fdb95))

## [0.3.6](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.5...v0.3.6) (2026-10-10)


### Bug Fixes

* read and write a device's settings in the context the app sees it ([#53](https://github.com/alaraun/python-eufy-home-security/issues/53)) ([b457637](https://github.com/alaraun/python-eufy-home-security/commit/b4576370323db7f5897773618183e5f2066e70c0))

## [0.3.5](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.4...v0.3.5) (2026-10-10)


### Features

* keep parameter-dump keys the library does not read; status --received ([#51](https://github.com/alaraun/python-eufy-home-security/issues/51)) ([c2ac52e](https://github.com/alaraun/python-eufy-home-security/commit/c2ac52eb138d4c26cbbf3ef3d328fd504bb131a3))


### Bug Fixes

* leave out a paired device's settings the app offers only without a parent ([#52](https://github.com/alaraun/python-eufy-home-security/issues/52)) ([f0ff19d](https://github.com/alaraun/python-eufy-home-security/commit/f0ff19d6e956e4eb23ed5a9061d9fefc0d89cce3))
* read a paired camera's own parameters from the dump's db_bypass_str ([#49](https://github.com/alaraun/python-eufy-home-security/issues/49)) ([5eda9b4](https://github.com/alaraun/python-eufy-home-security/commit/5eda9b423c3d06bd355ca62e343aefca20928b97))

## [0.3.4](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.3...v0.3.4) (2026-10-09)


### Features

* live video declared for every camera whose handler's open the library sends ([#46](https://github.com/alaraun/python-eufy-home-security/issues/46)) ([52041cc](https://github.com/alaraun/python-eufy-home-security/commit/52041ccbdbbc81d59636a0df252fbd17ea8bfaff))


### Documentation

* the app routes live opens to WebRTC by the parent's is_connect_webrtc ([#48](https://github.com/alaraun/python-eufy-home-security/issues/48)) ([f822c0b](https://github.com/alaraun/python-eufy-home-security/commit/f822c0bb1b980ee03f0446d7d5cd1973166b91fb))

## [0.3.3](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.2...v0.3.3) (2026-10-09)


### Features

* ECC media key for live streams ([#44](https://github.com/alaraun/python-eufy-home-security/issues/44)) ([df76f0e](https://github.com/alaraun/python-eufy-home-security/commit/df76f0e4224a9f91f6727bfc96f79499b93b13fd))

## [0.3.2](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.1...v0.3.2) (2026-10-09)


### Features

* live video from HomeBase 2 and other non-T8030 stations ([#42](https://github.com/alaraun/python-eufy-home-security/issues/42)) ([cef8f94](https://github.com/alaraun/python-eufy-home-security/commit/cef8f9436530b067a32261bea1f8fc2c59d409c4))

## [0.3.1](https://github.com/alaraun/python-eufy-home-security/compare/v0.3.0...v0.3.1) (2026-10-09)


### Features

* a rate-limit error names who refused it (origin) and the login scope it was for; RegionStatus.next_login_allowed_in per scope ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* EufySecurity.device_list_source and listed_devices say how the last device list was obtained and what it named; StationsChanged reports stations a discovery built or no longer finds ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* mode_action_flags gives a sensor's per-mode actions by device type; only motion sensors get the respond action, and sirens are kind other ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* RegionStatus reports each scope's session state, login refusal and logins in the budget window ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* the cloud package exports CipherKeys and RsaKeyCheck ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* warm_store takes the client's country and region; FakeCloud plays refusals and throttles through the library's own handling; short_timeouts covers the preset, pan/tilt, live-open and discovery-retry waits ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* without a product code from the cloud, the serial names the product variant (T8410C, T8420X, T8210C, T8510P, T8520P, T8W11C) ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))


### Bug Fixes

* a cached device list that misses a login scope is fetched again, and the cached-list fallback leaves out the devices of scopes no longer in use ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* a failed verification-code request still raises the login challenge, and the one-time country re-login never asks for an e-mailed code ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* a firmware check that gets no verdict raises instead of reading as up to date ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* a login challenge raised for an extra country is answered there, also on a new client instance ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* a login-free call whose session the cloud answers as expired raises NoCachedSessionError, not an authentication error; pending invitations survive one failing region ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* a reply queued while the event loop was held is read in every wait phase of a request ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* an extra country whose login eufy refuses is skipped until a rescan instead of failing every login, and a refused login country is not sent again on later logins ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* async_event_thumbnail gives each of its queries its own default timeout ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* cloud_status counts logins per cluster and covers the first region when every scope is suspended ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* credentials without the key the station's handshake needs raise CipherUnusableError (no_rsa_key, no_ecc_key) after one refresh, and credentials for another cipher set no stale-key latch ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* house names, nicknames and locations are masked in debug logs, and error texts in the account report are scrubbed ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* on an RSA session only frames under the session key count as station state, and pushes under that key are authenticated ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* the CLI reports a bad country, e-mail or port as a usage error and gives specific advice for SessionRejectedError and CipherUnusableError ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* the empty-cipher back-off ends when the station's owner id changes ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* the extra countries' install ids are kept wherever openudid is ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))
* the login country is looked up before a login picks its region; a lookup that gets no answer spends no login and is asked again ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))


### Documentation

* the RSA handshake is declared and works with an intact key; cloud docs use neutral example countries ([7290f42](https://github.com/alaraun/python-eufy-home-security/commit/7290f42e0d3b0012f35ecc903f3a46d4343e8eaa))

## [0.3.0](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.8...v0.3.0) (2026-10-09)


### Features

* every product the eufy app names is in the model list ([#36](https://github.com/alaraun/python-eufy-home-security/issues/36)) ([36df33a](https://github.com/alaraun/python-eufy-home-security/commit/36df33ae9dff25f20d0b05592df6173ff5be79af))


### Bug Fixes

* an extra country logs in under its own install id ([#35](https://github.com/alaraun/python-eufy-home-security/issues/35)) ([2e79411](https://github.com/alaraun/python-eufy-home-security/commit/2e79411aa5d3d286e94da19700259e095b877d8a))


### Miscellaneous Chores

* release 0.3.0 ([#38](https://github.com/alaraun/python-eufy-home-security/issues/38)) ([acd4167](https://github.com/alaraun/python-eufy-home-security/commit/acd4167ed84d25c390bae5e0de02fb13f19b9e85))

## [0.2.8](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.7...v0.2.8) (2026-10-08)


### Features

* log in once per user-set country, on its home region only ([#33](https://github.com/alaraun/python-eufy-home-security/issues/33)) ([f5714a3](https://github.com/alaraun/python-eufy-home-security/commit/f5714a3db42fb60c4243d52609ca7ce90145ebb9))

## [0.2.7](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.6...v0.2.7) (2026-10-08)


### Features

* log in with the account's country, as the eufy app does ([#31](https://github.com/alaraun/python-eufy-home-security/issues/31)) ([d289991](https://github.com/alaraun/python-eufy-home-security/commit/d289991a90deac38086ed0bee9508fd61551ec29))
* pending home and device invitations ([#29](https://github.com/alaraun/python-eufy-home-security/issues/29)) ([cb5eb27](https://github.com/alaraun/python-eufy-home-security/commit/cb5eb27582653d24c381af77b5002508ef5ac14b))


### Bug Fixes

* a reply that arrived while the event loop was held is not a timeout ([#32](https://github.com/alaraun/python-eufy-home-security/issues/32)) ([afc3eb4](https://github.com/alaraun/python-eufy-home-security/commit/afc3eb402f17ebb009f05f5b078504b6c961887f))

## [0.2.6](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.5...v0.2.6) (2026-10-08)


### Bug Fixes

* a version-8 session key need not be printable ([#27](https://github.com/alaraun/python-eufy-home-security/issues/27)) ([0fad068](https://github.com/alaraun/python-eufy-home-security/commit/0fad068fb7bb6058163c35248db923e707bbdeeb))

## [0.2.5](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.4...v0.2.5) (2026-10-08)


### Features

* account report of every eufy device list, firmware and cipher state ([#25](https://github.com/alaraun/python-eufy-home-security/issues/25)) ([9f9809e](https://github.com/alaraun/python-eufy-home-security/commit/9f9809eaeda31599e73e51a6fc29b17f772a1c2b))

## [0.2.4](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.3...v0.2.4) (2026-10-07)


### Features

* a cipher key that does not parse is unusable, not rejected ([#23](https://github.com/alaraun/python-eufy-home-security/issues/23)) ([2a811eb](https://github.com/alaraun/python-eufy-home-security/commit/2a811eb426a4cac5ad2d8d5f6c2b2961b9526a7d))

## [0.2.3](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.2...v0.2.3) (2026-10-07)


### Bug Fixes

* a login pending two-step verification is a challenge, not a session ([#21](https://github.com/alaraun/python-eufy-home-security/issues/21)) ([6e0140e](https://github.com/alaraun/python-eufy-home-security/commit/6e0140ef3b9f7ebd73ecf5bb9852419b6c1f07ae))

## [0.2.2](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.1...v0.2.2) (2026-10-07)


### Features

* the RSA session variant and T8410/T8161 device profiles ([#19](https://github.com/alaraun/python-eufy-home-security/issues/19)) ([c8921d1](https://github.com/alaraun/python-eufy-home-security/commit/c8921d194e8cd54213bb6a385353fa4bd94b7189))

## [0.2.1](https://github.com/alaraun/python-eufy-home-security/compare/v0.2.0...v0.2.1) (2026-10-07)


### Features

* find the account's devices in every cloud region ([#17](https://github.com/alaraun/python-eufy-home-security/issues/17)) ([f1bb721](https://github.com/alaraun/python-eufy-home-security/commit/f1bb721902cbe684ce4c70c67df74b60e46062c3))

## [0.2.0](https://github.com/alaraun/python-eufy-home-security/compare/v0.1.2...v0.2.0) (2026-10-06)


### Features

* list recordings from a chosen day, and ask an unanswered history page once more ([#15](https://github.com/alaraun/python-eufy-home-security/issues/15)) ([ef22ed1](https://github.com/alaraun/python-eufy-home-security/commit/ef22ed1274fc73f3d644dc478b8921dc5dd78d25))
* read every hardware wait at call time; testing.short_timeouts ([#12](https://github.com/alaraun/python-eufy-home-security/issues/12)) ([054887a](https://github.com/alaraun/python-eufy-home-security/commit/054887a079d2c4f98a9748f29cc2362a21e78290))
* StillNotWrittenError for an event still that is not written yet ([#13](https://github.com/alaraun/python-eufy-home-security/issues/13)) ([7dde1e4](https://github.com/alaraun/python-eufy-home-security/commit/7dde1e4b98c391cda0054cf51dacf4b6042a584d))

## [0.1.2](https://github.com/alaraun/python-eufy-home-security/compare/v0.1.1...v0.1.2) (2026-10-06)


### Bug Fixes

* fetch the cipher key the station names, after CONN_INIT ([#9](https://github.com/alaraun/python-eufy-home-security/issues/9)) ([a2af4fb](https://github.com/alaraun/python-eufy-home-security/commit/a2af4fb55fd5a5dbc4ff1299d83ca1d7f0e10c5f))

## [0.1.1](https://github.com/alaraun/python-eufy-home-security/compare/v0.1.0...v0.1.1) (2026-10-05)


### Bug Fixes

* name the device channel in the subheader of 1350 commands ([#7](https://github.com/alaraun/python-eufy-home-security/issues/7)) ([9925351](https://github.com/alaraun/python-eufy-home-security/commit/9925351036e43fe324b6654a21338397d7a7c121))

## 0.1.0

The first public release: an asyncio client for eufy Security that works on the local
network and uses the eufy cloud only for login, keys and push.

### Local network

- Discovery and the encrypted P2P session to a HomeBase 3 (T8030) and to a standalone
  battery camera (T8170), including waking a sleeping camera.
- Guard mode: read, set and follow, confirmed by the station's own report.
- State from the station: battery, signal, firmware, storage, charging and online
  state, with change events.
- Live video and audio (HEVC + AAC) shared by several viewers, still images at full
  resolution, stored recordings (played back or downloaded as a clip) and event stills.
- Pan/tilt, presets and picture zoom on the T8170; per-mode alarm actions and delays.

### Settings

- Settings for 107 eufy products, generated from the eufy app's own thing descriptions
  and handlers: values, labels, units, the control to show, and how each is written
  and read back.

### Cloud and push

- `eufy_mega` login with the e-mailed code or a captcha, a session cache that survives
  restarts, the device list and the per-station keys.
- Push events over FCM, merged with the local session's events.
- Firmware-update notices.
- Protection against the cloud's limits: a login budget, hold-offs after throttling,
  and no automatic re-login after another client takes over the session.

### Tools

- The `eufy-security` command line: status, guard mode, settings, live video,
  recordings, events and more.
- `eufy_home_security.testing`: a fake station and a fake cloud for end-to-end tests of
  a consumer such as a Home Assistant integration.
- Support graded as data: each model and capability is *verified* on hardware,
  *declared* from the eufy app, or *unknown*, with its source.
