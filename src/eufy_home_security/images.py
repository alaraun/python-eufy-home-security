"""Camera images: where a still can come from, what each source costs, and the result (pure).

A camera behind a station has three image sources (``docs/protocol/media.md``):

* the **thumbnail** the station stores with an event: a small JPEG, fast, the camera
  stays asleep;
* the **trigger frame**: the first keyframe of the event's recording, at the camera's
  recording resolution (3840x2160 on a T8160). Full quality, the camera stays asleep, but
  it takes a playback on a short-lived session and arrives as a video keyframe (HEVC or
  H.264, the camera's codec), not JPEG;
* a **live** keyframe: the same resolution, now, but it wakes a battery camera.

:data:`IMAGE_SOURCES` describes each one as data, so a consumer can build its options
and their descriptions from it. :class:`CameraImage` is what
:meth:`~eufy_home_security.station.Station.async_event_image` and
:meth:`~eufy_home_security.station.Station.async_camera_image` return; a keyframe image
names its :attr:`CameraImage.codec`. A detection push can also name pictures of its own
(:class:`~.events.PushPictureSource`: the cloud's face crop, the push's ``pic_url``);
:class:`PushImage` is what
:meth:`~eufy_home_security.client.EufySecurity.async_push_image` returns. Turning a keyframe into JPEG is left to the consumer (Home Assistant has ffmpeg); the library has no native
dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from .devices.support import Support
from .events import PushPictureSource
from .p2p.media import VideoCodec, picture_codec

#: The MIME type of a JPEG image.
JPEG_CONTENT_TYPE: Final = "image/jpeg"
#: The MIME type of an Annex-B HEVC keyframe.
HEVC_CONTENT_TYPE: Final = "video/hevc"
#: The MIME type of an Annex-B H.264 keyframe.
H264_CONTENT_TYPE: Final = "video/h264"
#: The MIME type of a PNG image.
PNG_CONTENT_TYPE: Final = "image/png"
#: The MIME type of a WebP image.
WEBP_CONTENT_TYPE: Final = "image/webp"


class ImageSource(StrEnum):
    """Where a camera image comes from."""

    THUMBNAIL = "thumbnail"
    TRIGGER_FRAME = "trigger_frame"
    LIVE = "live"


@dataclass(frozen=True, slots=True, kw_only=True)
class ImageSourceInfo:
    """What one :class:`ImageSource` gives and costs."""

    source: ImageSource
    high_resolution: bool
    """Whether it has the camera's recording resolution (the thumbnail is 640x360)."""
    content_type: str
    """What :attr:`CameraImage.data` holds: a JPEG, or a keyframe to decode. For a
    keyframe source this names HEVC; an H.264 camera's image says
    :data:`H264_CONTENT_TYPE` (:attr:`CameraImage.content_type` decides)."""
    wakes_camera: bool
    """Whether it wakes a battery camera (spends its battery)."""
    needs_recording: bool
    """Whether it needs an event with a stored recording."""
    needs_media: bool
    """Whether it rides the link's media (live video, a recording's playback): a station
    whose session link carries none (:attr:`~.p2p.session.StationSession.carries_media`,
    a WebRTC station link) cannot serve it, except live video on a WebRTC live call
    (:meth:`~.station.Station.live_route`)."""
    typical_seconds: float
    """Time to the image on a HomeBase 3 over LAN, without decoding (order of magnitude:
    thumbnail 0.4 s, trigger frame 1.1-1.4 s)."""
    support: Support
    """Verification status of the source on hardware."""


IMAGE_SOURCES: Final[dict[ImageSource, ImageSourceInfo]] = {
    ImageSource.THUMBNAIL: ImageSourceInfo(
        source=ImageSource.THUMBNAIL,
        high_resolution=False,
        content_type=JPEG_CONTENT_TYPE,
        wakes_camera=False,
        needs_recording=False,
        needs_media=False,
        typical_seconds=0.5,
        support=Support.VERIFIED,
    ),
    ImageSource.TRIGGER_FRAME: ImageSourceInfo(
        source=ImageSource.TRIGGER_FRAME,
        high_resolution=True,
        content_type=HEVC_CONTENT_TYPE,
        wakes_camera=False,
        needs_recording=True,
        needs_media=True,
        typical_seconds=1.5,
        support=Support.VERIFIED,
    ),
    ImageSource.LIVE: ImageSourceInfo(
        source=ImageSource.LIVE,
        high_resolution=True,
        content_type=HEVC_CONTENT_TYPE,
        wakes_camera=True,
        needs_recording=False,
        needs_media=True,
        typical_seconds=5.0,
        support=Support.VERIFIED,
    ),
}


@dataclass(frozen=True, slots=True, kw_only=True)
class CameraImage:
    """One camera image and where it came from.

    ``data`` is a JPEG when :attr:`is_jpeg`, else an Annex-B keyframe (a trigger frame or a
    live keyframe) in :attr:`codec` that a decoder accepts as is (``ffmpeg -f <codec>``). A thumbnail that is not a plain JPEG
    (an obfuscated still) is never returned: it raises instead.
    """

    source: ImageSource
    device_sn: str
    data: bytes
    content_type: str
    record_id: int | None = None
    """The history record the image belongs to; None for a live image."""
    recorded_at: str | None = None
    """The record's ``start_time`` as the station wrote it (station-local time)."""
    started_at: datetime | None = None
    """:attr:`recorded_at` as an aware time, at a fixed UTC offset: read in the record's own
    offset, else in the station's zone
    (:meth:`~eufy_home_security.station.Station.async_device_zone`), else in the host's; in
    an hour that zone repeats (a clock set back), its first pass. None where
    :attr:`recorded_at` is None (a detection's image, whose event carries the time, and a
    live one) or is no time."""
    preset: int | None = None
    """The preset slot a pan/tilt camera was turned to for this live image, else None."""
    width: int | None = None
    """The picture width a live keyframe's frame header names; None for the other sources."""
    height: int | None = None
    """The picture height a live keyframe's frame header names; None for the other sources."""
    codec: VideoCodec | None = None
    """A keyframe's codec, read from its picture; None for a JPEG."""

    @classmethod
    def keyframe(
        cls,
        *,
        source: ImageSource,
        device_sn: str,
        data: bytes,
        codec: VideoCodec | None = None,
        record_id: int | None = None,
        recorded_at: str | None = None,
        started_at: datetime | None = None,
        preset: int | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> CameraImage:
        """A keyframe image: the codec its picture shows, else ``codec``, else HEVC, and
        the matching content type."""
        shown = picture_codec(data) or codec or VideoCodec.HEVC
        return cls(
            source=source,
            device_sn=device_sn,
            data=data,
            content_type=shown.content_type,
            record_id=record_id,
            recorded_at=recorded_at,
            started_at=started_at,
            preset=preset,
            width=width,
            height=height,
            codec=shown,
        )

    @property
    def is_jpeg(self) -> bool:
        return self.content_type == JPEG_CONTENT_TYPE

    @property
    def high_resolution(self) -> bool:
        return IMAGE_SOURCES[self.source].high_resolution


def picture_content_type(data: bytes) -> str | None:
    """The MIME type of a displayable picture by its magic (JPEG, PNG, WebP); None for
    anything else, a header-encrypted eufy still included."""
    if data.startswith(b"\xff\xd8"):
        return JPEG_CONTENT_TYPE
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return PNG_CONTENT_TYPE
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return WEBP_CONTENT_TYPE
    return None


@dataclass(frozen=True, slots=True, kw_only=True)
class PushImage:
    """A picture a detection push names, and where it came from.

    ``data`` is a displayable picture of :attr:`content_type`: a V1 or V2 eufy still is
    decoded first, and a pushed picture that is no displayable one is never returned (it
    raises instead).
    A ``FACE`` image is the cloud's crop of the matched face, small; a ``PIC_URL`` image
    the push's event picture.
    """

    source: PushPictureSource
    device_sn: str | None
    data: bytes
    content_type: str
    face_id: int | None = None
    """The face id of a ``FACE`` image; None for the other source."""

    @property
    def is_jpeg(self) -> bool:
        return self.content_type == JPEG_CONTENT_TYPE
