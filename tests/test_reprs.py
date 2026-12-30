"""No object of the library shows a key, a secret or a password in its ``repr``."""

from __future__ import annotations

import dataclasses
import importlib
import inspect
import pickle
import pkgutil
import re
from collections.abc import Iterator
from typing import Any

import pytest

import eufy_home_security
from eufy_home_security.cloud.api import CipherKeys, _ChallengeAnswer, _LoginRequest
from eufy_home_security.lock_commands import cm2
from eufy_home_security.lock_commands.actions import LockAction
from eufy_home_security.lock_commands.anker import Anker1930Request, Anker1961Request
from eufy_home_security.lock_commands.ble import Ble1911Request
from eufy_home_security.lock_commands.cm2 import Cm2Request, Cm2User
from eufy_home_security.p2p.session import P2PCredentials
from eufy_home_security.p2p.transport import Wake
from eufy_home_security.rtc.client import Call, CallEvent
from eufy_home_security.rtc.codec import CallKind, ContactBody
from eufy_home_security.rtc.sdp import CompactOffer

_MARK = "5ec2e7"
_KEY = bytes.fromhex(_MARK) * 5
_SHOWN = (_MARK, repr(_KEY)[2:-1])

_HOLDERS: list[tuple[type[Any], dict[str, Any]]] = [
    (
        P2PCredentials,
        {
            "account_id": "id",
            "user_name": "n",
            "ecc_private_key": _MARK,
            "cipher_id": 40,
            "rsa_private_key": _MARK,
        },
    ),
    (CipherKeys, {"ecc_private_key": _MARK, "rsa_private_key": _MARK}),
    (_LoginRequest, {"identity": None, "wrapped": None, "ab": "", "answer": {"code": _MARK}}),
    (Cm2User, {"user_id": _MARK, "user_name": "n"}),
    (
        Cm2Request,
        {
            "serial": "s",
            "payload": {},
            "key": _KEY,
            "time_value": 1,
            "hkdf": False,
            "user_id": _MARK,
        },
    ),
    (Anker1930Request, {"serial": "s", "payload": {}, "key": _KEY}),
    (Anker1961Request, {"payload": "p", "key": "wrapped", "aes_key": _KEY}),
    (Ble1911Request, {"plain": {}, "blob": "b", "key": _KEY, "station_sn": "s"}),
    (Wake, {"servers": ("192.0.2.1",), "dsk": _MARK}),
    (ContactBody, {"contact_id": _MARK}),
    (
        CompactOffer,
        {
            "ice_ufrag": "u",
            "ice_pwd": _MARK,
            "audio_ssrc": 1,
            "video_ssrc": 2,
            "fields": {"pwd": _MARK},
        },
    ),
    (
        CallEvent,
        {
            "kind": None,
            "header": None,
            "payload": {"crypto_key": _MARK},
        },
    ),
]


@pytest.mark.parametrize(("cls", "values"), _HOLDERS, ids=lambda v: getattr(v, "__name__", ""))
def test_a_holder_of_a_key_hides_it_and_stays_the_same_value(
    cls: type[Any], values: dict[str, Any]
) -> None:
    held = cls(**values)
    text = f"{held!r} {held} {[held]}"
    assert cls.__name__ in text
    assert not [shown for shown in _SHOWN if shown in text]
    assert held == cls(**values) == pickle.loads(pickle.dumps(held))  # noqa: S301 - own data
    for name, value in values.items():
        assert getattr(held, name) == value
        if value in (_MARK, _KEY):  # still part of what makes two of them equal
            assert held != dataclasses.replace(held, **{name: value[:-1]})


def test_a_call_hides_its_answer_and_relay() -> None:
    call = Call(
        CallKind.PRIV1, 0, "uuid", 1, 2, True, turn={"p": _MARK}, answer={"crypto_key": _MARK}
    )
    assert "uuid" in repr(call)
    assert _MARK not in repr(call)


def test_a_lock_request_hides_the_sealed_time_that_gives_its_key_away() -> None:
    request = cm2.build_on_off_request(
        "T85000P200000001",
        LockAction.LOCK,
        Cm2User("a" * 40, "n", "0102"),
        seq_num=1,
        time_value=0x6000_0000,
        timestamp=1,
        hkdf=True,
    )
    assert str(request.payload["time"]) not in repr(request)


def test_the_answer_of_a_login_challenge_is_not_shown() -> None:
    assert _MARK not in repr(_ChallengeAnswer(_MARK, "id", _MARK, _MARK))


#: Names of fields that hold a key, a secret or a password as they are.
_SECRET_NAME = re.compile(
    r"^(key|dsk|secrets?|password|ice_pwd|content_(key|iv)|crypto_(key|iv)|auth_token"
    r"|(aes|session|shared|ecc_private|rsa_private|private)_key)$"
)
#: Fields of such a name that hold none.
_NO_SECRET = {
    "_AnswerRecord.crypto_key": "how the answer carried it",
    "_AnswerRecord.crypto_iv": "how the answer carried it",
    "KeyExchange.private_key": "a key object, whose repr names its type only",
}


def _dataclasses() -> Iterator[type[Any]]:
    for info in pkgutil.walk_packages(
        eufy_home_security.__path__, f"{eufy_home_security.__name__}."
    ):
        if info.name.endswith("__main__") or ".testing" in info.name:
            continue
        module = importlib.import_module(info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ == module.__name__ and dataclasses.is_dataclass(cls):
                yield cls


def _generated(method: Any) -> bool:
    return bool(inspect.unwrap(method).__code__.co_filename == "<string>")


def test_every_field_named_for_a_secret_is_left_out_of_the_repr() -> None:
    shown = {
        f"{cls.__name__}.{field.name}"
        for cls in _dataclasses()
        if _generated(cls.__repr__)
        for field in dataclasses.fields(cls)
        if field.repr and _SECRET_NAME.match(field.name)
        if field.name != "key" or field.type == "bytes"  # a text "key" is a setting's name
    }
    assert shown - _NO_SECRET.keys() == set()
