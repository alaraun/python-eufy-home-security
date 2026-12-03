"""A doorbell's quick responses behind the fake station (:class:`FakeQuickResponses`).

The fake answers only the forms the eufy app sends (docs/protocol/commands.md § Quick
responses): the 1350 list query of command 6237 with no data, addressed to the doorbell's
channel in both the frame header and the body, with a receipt and a 1351 notify carrying
the list; and the ECB scalar 1706 play naming the doorbell's channel in the header and in
the body, with the station's result code. Any other quick-response request is refused:
nothing is answered, and :attr:`~.station.FakeStation.quick_response_refused` records why,
so a test sees a wrong form instead of a timeout.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


@dataclass(slots=True, kw_only=True)
class FakeQuickResponses:
    """The quick responses of the doorbell on the fake station's channel ``channel``.

    ``voice_list`` is sent as given in the list notify's ``payload`` (entries of
    ``voice_id``, ``voice_name``, ``voice_path``; anything else for a malformed list).
    ``list_receipt_code`` is the list query's receipt (non-zero: no notify follows);
    ``answer_list`` False sends the receipt and no notify; ``prelude`` holds notify objects
    sent ahead of the answer (another command's notify, another device's list) and
    ``prelude_receipts`` receipts of other frame types sent ahead of the query's own (frame
    type, code); ``answer_channel`` is the answer's ``mChannel`` (``"own"``: ``channel``;
    None: no ``mChannel``). ``play_code`` is the station's
    result code for a play. ``queries`` counts the list queries answered, ``plays`` holds
    each played voice id.
    """

    channel: int
    voice_list: Any = field(default_factory=list)
    list_receipt_code: int = 0
    answer_list: bool = True
    prelude: list[dict[str, Any]] = field(default_factory=list)
    prelude_receipts: list[tuple[int, int]] = field(default_factory=list)
    answer_channel: int | Literal["own"] | None = "own"
    play_code: int = 0
    queries: int = 0
    plays: list[int] = field(default_factory=list)
