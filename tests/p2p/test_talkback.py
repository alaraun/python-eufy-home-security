"""Exercise talkback over the loopback station on a real live session."""

from __future__ import annotations

import asyncio
import struct
from contextlib import aclosing

import pytest

from eufy_home_security.exceptions import CommandRejectedError, UnsupportedError
from eufy_home_security.p2p.broadcast import StreamBroadcast
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.testing import FakeStation
from tests.p2p.test_session import Provider, make_session


class _TalkbackStation(FakeStation):
    def __init__(self) -> None:
        super().__init__()
        self.talk_commands: list[tuple[int, int]] = []
        self.audio_frames: list[tuple[int, bytes]] = []
        self.heard = asyncio.Event()
        self.refuse_talk = False

    def _on_frame(self, ftype: int, subheader: bytes, payload: bytes) -> None:
        if ftype == FrameType.AUDIO_FRAME:
            self.audio_frames.append((subheader[2], payload))
            if len(self.audio_frames) == 2:
                self.heard.set()
            return
        super()._on_frame(ftype, subheader, payload)

    def _on_session_frame(self, ftype: int, subheader: bytes, plain: bytes) -> None:
        if ftype in (1005, 1006):
            self.talk_commands.append((ftype, subheader[2]))
            self.send_receipt(
                ftype, 1 if self.refuse_talk and ftype == 1005 else 0, dev_type=subheader[2]
            )
            return
        super()._on_session_frame(ftype, subheader, plain)


async def test_talkback_reuses_and_keeps_the_live_stream() -> None:
    station = _TalkbackStation()
    await station.start()
    session = make_session(station, Provider(station))
    broadcast = StreamBroadcast(lambda: session.async_open_live(0))
    try:
        with pytest.raises(UnsupportedError, match="Open the live view"):
            async with broadcast.async_talkback():
                pytest.fail("Talkback woke a camera without a live viewer")

        async with aclosing(broadcast.subscribe()) as live:
            assert await anext(live)
            assert broadcast.talkback_ready
            station.refuse_talk = True
            with pytest.raises(CommandRejectedError):
                async with broadcast.async_talkback():
                    pytest.fail("A rejected start opened the microphone")
            station.refuse_talk = False

            async with broadcast.async_talkback() as speaker:
                started = speaker.active
                assert started
                with pytest.raises(UnsupportedError, match="already in use"):
                    async with broadcast.async_talkback():
                        pytest.fail("A second browser opened the microphone")
                speaker.send(b"\x12\x34")
                speaker.send(b"\x56\x78")
                await asyncio.wait_for(station.heard.wait(), 2)

            assert not speaker.active
            with pytest.raises(UnsupportedError, match="has ended"):
                speaker.send(b"\x99")
            assert broadcast.talkback_ready
            assert await anext(live)
            assert station.talk_commands == [(1005, 0), (1005, 0), (1006, 0)]
            for index, ((camera, audio), frame) in enumerate(
                zip(station.audio_frames, (b"\x12\x34", b"\x56\x78"), strict=True)
            ):
                assert camera == 0
                assert struct.unpack("<IBBHQ", audio[:16]) == (9, 0, 0, index, index * 64)
                assert audio[16:18] == b"\xff\xf1"
                assert audio[23:] == frame
    finally:
        await session.async_close()
        station.stop()
