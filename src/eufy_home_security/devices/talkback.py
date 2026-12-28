"""Talkback: which products the eufy app offers it on, how it starts and stops it, and the
speaker's mode and audio (generated data).

``_talkback_data.py`` is written by ``scripts/gen_talkback.py`` from the products' thing
descriptions and the handlers the eufy app runs. A product is listed when its thing
description declares :data:`START_ACTION`. Per product the table holds:

- ``available``: the action's ``available_conditions``; the app offers talkback only where
  one of them passes (an empty list: always).
- ``skip_command``: the product's ``sdk_model_config`` sets ``mediaConfig.skipIntercomCmd``;
  the app then starts the audio without any start or stop command.
- the :data:`DUPLEX_PROPERTY` and :data:`AUDIO_TYPE_PROPERTY` entries (``__v`` variants
  included), read as the app reads them (:func:`property_value`).
- per connect type, the :class:`StartForm` and :class:`StopForm` whose recipe equals the
  handler's for :data:`START_ACTION` and :data:`STOP_ACTION`.

The route follows the live view's: WebRTC where the app reaches the device over WebRTC
(:func:`~.webrtc.app_uses_webrtc`), else P2P. Over WebRTC the start and the stop each ride the
call the station's command rule names (:func:`talk_call`), the app always sends both, and the
audio is :data:`RTC_FORMAT` whatever codec the product declares. **[declared: eufy app]**; see
docs/protocol/media.md, *Talkback*. Pure lookups: no I/O.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final

from ..p2p.xzyh import FrameType
from ._talkback_data import APP_VERSION, TALKBACK
from .conditions import ConditionUnit, Groups, choices, passes, triples, variant_rest
from .recipes import ConnectType, Recipe, RecipeCommand, SubCommand
from .rtc_routes import RtcCommandRoute, command_route
from .webrtc import CONDITION_TYPES as ROUTE_CONDITION_TYPES
from .webrtc import property_int

START_ACTION: Final = "start_intercom"
"""The thing-model action that starts talkback; its presence makes the app offer it."""
STOP_ACTION: Final = "stop_intercom"
"""The thing-model action that stops talkback."""
DUPLEX_PROPERTY: Final = "video_intercom_duplex"
"""The property naming the speaker mode (:data:`DUPLEX_VALUES`)."""
AUDIO_TYPE_PROPERTY: Final = "video_intercom_audio_type"
"""The property naming the speaker codec (:data:`CODEC_VALUES`)."""
CONDITION_TYPES: Final = ROUTE_CONDITION_TYPES | {"user_country"}
"""The condition types talkback's data may carry (the generator refuses any other)."""
SPEAKER_PROPERTY: Final = "speaker_on_off"
"""The device setting whose off value keeps the app's bottom-menu talk button from starting."""
MICROPHONE_PROPERTY: Final = "microphone_on_off"
"""The device setting whose off value keeps the app's bottom-menu talk button from starting."""


class TalkbackRoute(StrEnum):
    """How the eufy app carries talkback to a device: as it carries the live view."""

    P2P = "p2p"
    WEBRTC = "webrtc"


class TalkbackDuplex(StrEnum):
    """The speaker mode: both directions at once, or push-to-talk."""

    FULL = "full"
    HALF = "half"


class TalkbackBlocker(StrEnum):
    """A device setting that keeps the eufy app's bottom-menu talk button from starting
    talkback ("audio is disabled") while it reads off; the hold-to-talk button does not
    check it."""

    SPEAKER_OFF = "speaker_off"
    """:data:`SPEAKER_PROPERTY` reads off."""
    MICROPHONE_OFF = "microphone_off"
    """:data:`MICROPHONE_PROPERTY` reads off."""


class TalkbackCodec(StrEnum):
    """The speaker codec a product declares (:data:`AUDIO_TYPE_PROPERTY`). The app reads it
    for half duplex only, where :attr:`PCM` forces raw PCM and the other values follow the
    live stream's audio; full duplex follows the live stream's audio (:data:`P2P_FORMAT`)."""

    AAC_LC = "aac_lc"
    AAC_ELD = "aac_eld"
    PCM = "pcm"


DUPLEX_VALUES: Final[Mapping[int, TalkbackDuplex]] = MappingProxyType(
    {0: TalkbackDuplex.FULL, 1: TalkbackDuplex.HALF}
)
""":data:`DUPLEX_PROPERTY` values; the app reads a missing property as 0."""
BLOCKER_SETTINGS: Final[Mapping[str, TalkbackBlocker]] = MappingProxyType(
    {
        SPEAKER_PROPERTY: TalkbackBlocker.SPEAKER_OFF,
        MICROPHONE_PROPERTY: TalkbackBlocker.MICROPHONE_OFF,
    }
)
"""The settings the app's bottom-menu talk button checks, and the blocker each names when
off; one never reported reads the model's default, one the model lacks reads on."""
CODEC_VALUES: Final[Mapping[int, TalkbackCodec]] = MappingProxyType(
    {0: TalkbackCodec.AAC_LC, 1: TalkbackCodec.AAC_ELD, 2: TalkbackCodec.PCM}
)
""":data:`AUDIO_TYPE_PROPERTY` values; the app reads a missing property as 0."""


class StartForm(StrEnum):
    """A talkback start the library builds exactly as a product's handler does."""

    TALKBACK = "talkback"
    """A bare 1005 (:attr:`~..p2p.xzyh.FrameType.START_TALKBACK`) recipe."""
    TALKBACK_VALUE = "talkback_value"
    """A 1005 recipe with ``{"value": 0}``. The value is not sent: on the wire this start
    equals :attr:`TALKBACK`."""
    DOORBELL = "doorbell"
    """A 1700 recipe of :attr:`~.recipes.SubCommand.SUB_CMD_START_INTERCOM`."""


class StopForm(StrEnum):
    """A talkback stop the library builds exactly as a product's handler does."""

    TALKBACK = "talkback"
    """A bare 1006 (:attr:`~..p2p.xzyh.FrameType.STOP_TALKBACK`) recipe."""
    DOORBELL = "doorbell"
    """A 1700 recipe of :attr:`~.recipes.SubCommand.SUB_CMD_STOP_INTERCOM`."""


def start_recipe(form: StartForm) -> Recipe:
    """The :data:`START_ACTION` recipe of ``form``."""
    match form:
        case StartForm.TALKBACK:
            return Recipe(identifier=START_ACTION, cmd=FrameType.START_TALKBACK)
        case StartForm.TALKBACK_VALUE:
            return Recipe(
                identifier=START_ACTION, cmd=FrameType.START_TALKBACK, params={"value": 0}
            )
        case StartForm.DOORBELL:
            return Recipe(
                identifier=START_ACTION,
                cmd=RecipeCommand.DOORBELL_PAYLOAD,
                sub_cmd=SubCommand.SUB_CMD_START_INTERCOM,
            )


def stop_recipe(form: StopForm) -> Recipe:
    """The :data:`STOP_ACTION` recipe of ``form``."""
    match form:
        case StopForm.TALKBACK:
            return Recipe(identifier=STOP_ACTION, cmd=FrameType.STOP_TALKBACK)
        case StopForm.DOORBELL:
            return Recipe(
                identifier=STOP_ACTION,
                cmd=RecipeCommand.DOORBELL_PAYLOAD,
                sub_cmd=SubCommand.SUB_CMD_STOP_INTERCOM,
            )


def recipe_ids(recipe: Recipe) -> str:
    """``recipe``'s command and sub-command as a reason names them (``1700/1001``)."""
    return str(recipe.cmd) if recipe.sub_cmd is None else f"{recipe.cmd}/{recipe.sub_cmd}"


@dataclass(frozen=True, slots=True, kw_only=True)
class TalkbackFormat:
    """The AAC-LC audio the eufy app sends a device.

    Each frame is one AAC frame of :attr:`samples_per_frame` samples behind a 7-byte ADTS
    header that starts with :attr:`adts_prefix` (MPEG id, no CRC, LC profile, 16 kHz,
    mono) and carries the frame length. A frame is sent only when its length (header
    included) is at least :attr:`min_frame_bytes` and at most :attr:`max_frame_bytes`;
    any other frame is dropped. Over P2P every frame carries audio type 0 (bytes 4 and 5
    of its media header zero). See :data:`P2P_FORMAT` (full duplex),
    :data:`P2P_HALF_FORMAT` (half duplex) and :data:`RTC_FORMAT` (WebRTC).
    """

    codec: TalkbackCodec
    sample_rate: int
    channels: int
    samples_per_frame: int
    bitrate: int
    max_frame_bytes: int
    adts_prefix: bytes
    min_frame_bytes: int


P2P_FORMAT: Final = TalkbackFormat(
    codec=TalkbackCodec.AAC_LC,
    sample_rate=16_000,
    channels=1,
    samples_per_frame=1024,
    bitrate=32_000,
    max_frame_bytes=640,
    adts_prefix=b"\xff\xf9\x60",
    min_frame_bytes=1,
)
"""The full-duplex P2P speaker audio when the live stream's audio is AAC-LC
**[declared: eufy app]**. In full duplex the app encodes as the live stream's audio:
AAC-LC (live audio codec 0) as described here, AAC-ELD (7) as AAC-ELD, any other codec
not at all (nothing is sent)."""
P2P_HALF_FORMAT: Final = replace(P2P_FORMAT, min_frame_bytes=11)
"""The half-duplex (push-to-talk) P2P speaker audio of a product that declares AAC-LC
**[declared: eufy app]**: the full-duplex encoder, frames of 10 bytes or less not sent.
It needs no live audio; the app encodes AAC-ELD instead while the live stream's audio is
AAC-ELD (7), which the library does not send."""
RTC_FORMAT: Final = replace(P2P_FORMAT, adts_prefix=b"\xff\xf1\x60", max_frame_bytes=775)
"""The speaker audio on a WebRTC live call, in full and half duplex **[declared: eufy app]**:
the P2P encoder's settings behind an MPEG-4 ADTS header. The app encodes so unless the live
audio is AAC-ELD, which it answers in AAC-ELD (not sent by the library). The largest frame is
AAC's own bound for one channel (6144 bits and the header), not a limit of the app's."""
HALF_DUPLEX_TALK_LIMIT: Final = 60.0
"""Seconds a half-duplex press talks before the eufy app stops it **[declared: eufy app]**."""


@dataclass(frozen=True, slots=True, kw_only=True)
class TalkbackProperty:
    """One :data:`DUPLEX_PROPERTY` or :data:`AUDIO_TYPE_PROPERTY` entry (or a ``__v``
    variant): its default value (None: the thing description names none) and its
    available and read conditions."""

    identifier: str
    default: str | None
    available: Groups
    read: Groups


@dataclass(frozen=True, slots=True, kw_only=True)
class TalkbackSpec:
    """What a product's thing description and handler declare for talkback."""

    available: Groups
    """The conditions the app offers talkback under (empty: always)."""
    skip_command: bool
    """The app sends no start or stop command (it starts the audio at once)."""
    duplex: tuple[TalkbackProperty, ...]
    audio_type: tuple[TalkbackProperty, ...]
    start: Mapping[ConnectType, StartForm | None]
    """Per connect type, the handler's start (None: a request the library has no form for)."""
    stop: Mapping[ConnectType, StopForm | None]


def _properties(raw: list[list[Any]]) -> tuple[TalkbackProperty, ...]:
    return tuple(
        TalkbackProperty(
            identifier=identifier, default=default, available=triples(av), read=triples(rd)
        )
        for identifier, default, av, rd in raw
    )


def _spec(raw: Mapping[str, Any]) -> TalkbackSpec:
    return TalkbackSpec(
        available=triples(raw["available"]),
        skip_command=raw["skip_command"],
        duplex=_properties(raw["duplex"]),
        audio_type=_properties(raw["audio_type"]),
        start=MappingProxyType(
            {ConnectType(k): None if v is None else StartForm(v) for k, v in raw["start"].items()}
        ),
        stop=MappingProxyType(
            {ConnectType(k): None if v is None else StopForm(v) for k, v in raw["stop"].items()}
        ),
    )


_TABLE: Final[Mapping[str, TalkbackSpec]] = MappingProxyType(
    {code: _spec(raw) for code, raw in TALKBACK.items()}
)


def app_version() -> str:
    """The eufy app build whose thing descriptions and handlers the table comes from."""
    return APP_VERSION


def talkback_spec(product_code: str | None) -> TalkbackSpec | None:
    """``product_code``'s talkback data; None when its thing description declares no
    :data:`START_ACTION` (or the product is not in the generated table)."""
    if product_code is None:
        return None
    return _TABLE.get(product_code.upper())


def talkback_products() -> frozenset[str]:
    """Every product code the table lists."""
    return frozenset(_TABLE)


def property_value(
    entries: tuple[TalkbackProperty, ...], base: str, unit: ConditionUnit
) -> int | None:
    """The value the app reads from the property ``base`` of ``entries`` for ``unit``.

    The property is present when an entry whose identifier starts with ``base`` has
    passing available conditions; a missing one reads 0. A present one reads through its
    ``__v`` variants (:func:`~.conditions.choices`) and gives its default as a number
    (:func:`~.webrtc.property_int`), or 0 when the chosen entry's read conditions fail.
    None when the inputs the client lacks decide between different values.
    """
    named = [e for e in entries if e.identifier.startswith(base)]
    presence = {passes(e.available, unit) for e in named}
    outcomes: set[int] = set()
    if not any(e.identifier == base for e in entries) or presence <= {False}:
        return 0
    if True not in presence:
        outcomes.add(0)
    variants = [(e.identifier, e.read) for e in entries if variant_rest(e.identifier, base)]
    by_name = {e.identifier: e for e in entries}
    for chosen in choices(variants, unit):
        entry = by_name[base if chosen is None else chosen]
        readable = passes(entry.read, unit)
        value = property_int(entry.default or "")
        if readable is not False:
            outcomes.add(value)
        if readable is not True:
            outcomes.add(0)
    return outcomes.pop() if len(outcomes) == 1 else None


def duplex_of(spec: TalkbackSpec, unit: ConditionUnit) -> TalkbackDuplex | None:
    """The speaker mode the app uses for ``unit``; None when unknown inputs decide it or
    the value names no mode."""
    value = property_value(spec.duplex, DUPLEX_PROPERTY, unit)
    return None if value is None else DUPLEX_VALUES.get(value)


def codec_of(spec: TalkbackSpec, unit: ConditionUnit) -> TalkbackCodec | None:
    """The speaker codec the product declares for ``unit``; None when unknown inputs
    decide it or the value names no codec."""
    value = property_value(spec.audio_type, AUDIO_TYPE_PROPERTY, unit)
    return None if value is None else CODEC_VALUES.get(value)


@dataclass(frozen=True, slots=True, kw_only=True)
class Talkback:
    """Talkback to one device as the eufy app does it (:meth:`~..station.Station.talkback`).

    ``offered`` is None when an input the client lacks (the account's country) decides
    it; ``duplex`` and ``codec`` likewise. ``codec`` is the declared value, which the app
    reads for half duplex only (:class:`TalkbackCodec`). ``start`` and ``stop`` are None
    where the app sends no command (``skip_command``) or the handler sends a request the
    library has no form for. ``format`` is the audio the library sends: over P2P
    :data:`P2P_FORMAT` in full duplex and :data:`P2P_HALF_FORMAT` in half duplex where the
    declared codec is AAC-LC, over WebRTC :data:`RTC_FORMAT` in either mode, else None (no
    format described). ``start_call`` and ``stop_call`` name the WebRTC call each command
    rides (None over P2P, and where there is no command).
    """

    offered: bool | None
    route: TalkbackRoute
    connect: ConnectType
    skip_command: bool
    duplex: TalkbackDuplex | None
    codec: TalkbackCodec | None
    start: Recipe | None
    stop: Recipe | None
    format: TalkbackFormat | None
    target: tuple[str, int] | None = field(default=None, repr=False)
    """The station serial and camera channel named by Station.talkback, when known."""
    start_call: RtcCommandRoute | None = None
    stop_call: RtcCommandRoute | None = None

    @property
    def supported_format(self) -> TalkbackFormat | None:
        """The sendable audio format when the app offers talkback and its commands are known."""
        if self.offered is not True:
            return None
        if not self.skip_command and (self.start is None or self.stop is None):
            return None
        return self.format

    @property
    def supported_p2p_format(self) -> TalkbackFormat | None:
        """:attr:`supported_format` where the app talks over P2P, else None."""
        return self.supported_format if self.route is TalkbackRoute.P2P else None

    @property
    def supported_rtc_format(self) -> TalkbackFormat | None:
        """:attr:`supported_format` where the app talks over WebRTC, else None."""
        return self.supported_format if self.route is TalkbackRoute.WEBRTC else None

    @property
    def push_to_talk(self) -> bool:
        """Whether the speaker is half duplex: the app talks while its button is held and
        mutes its own playback of the live audio meanwhile, restoring it after."""
        return self.duplex is TalkbackDuplex.HALF

    @property
    def talk_limit(self) -> float | None:
        """Seconds one press talks before the library stops it (half duplex:
        :data:`HALF_DUPLEX_TALK_LIMIT`, as the eufy app); None without a limit."""
        return HALF_DUPLEX_TALK_LIMIT if self.push_to_talk else None


def _format_of(
    route: TalkbackRoute, duplex: TalkbackDuplex | None, codec: TalkbackCodec | None
) -> TalkbackFormat | None:
    if route is TalkbackRoute.WEBRTC:
        return None if duplex is None else RTC_FORMAT
    if duplex is TalkbackDuplex.FULL:
        return P2P_FORMAT
    if duplex is TalkbackDuplex.HALF and codec is TalkbackCodec.AAC_LC:
        return P2P_HALF_FORMAT
    return None


def talk_call(recipe: Recipe, station_sn: str, firmware: str | None) -> RtcCommandRoute:
    """The WebRTC call the talkback command ``recipe`` rides on the RTC client ``station_sn``
    at ``firmware`` (:func:`~.rtc_routes.command_route`). No handler marks one for the live
    call (the generator refuses such a mark)."""
    return command_route(
        station_sn=station_sn,
        firmware=firmware,
        cmd=int(recipe.cmd),
        sub_cmd=None if recipe.sub_cmd is None else int(recipe.sub_cmd),
        mark=0,
    )


def talkback_of(
    spec: TalkbackSpec, unit: ConditionUnit, connect: ConnectType, *, over_webrtc: bool
) -> Talkback:
    """Talkback to the device ``unit`` of a product with ``spec``, reached through
    ``connect``; ``over_webrtc`` when the app reaches it over WebRTC, where it sends the start
    and stop of a ``skip_command`` product too."""
    offered = passes(spec.available, unit)
    route = TalkbackRoute.WEBRTC if over_webrtc else TalkbackRoute.P2P
    duplex = duplex_of(spec, unit)
    codec = codec_of(spec, unit)
    skip = spec.skip_command and not over_webrtc
    start = None if skip else spec.start.get(connect)
    stop = None if skip else spec.stop.get(connect)
    return Talkback(
        offered=offered,
        route=route,
        connect=connect,
        skip_command=skip,
        duplex=duplex,
        codec=codec,
        start=None if start is None else start_recipe(start),
        stop=None if stop is None else stop_recipe(stop),
        format=_format_of(route, duplex, codec),
    )
