"""A guard against reading the package's model data on a running event loop.

:func:`model_data_on_loop` gives every loader and memo of :mod:`eufy_home_security.devices`
that stands between a caller and a file of ``devices/data`` an empty cache (so no earlier
test's load hides a read), then records each such file opened on a thread whose event loop
is running. When the block ends the warm caches come back, so later tests in the process
load nothing again. An audit hook cannot be removed, so one is installed per process on
first use and records only while a guard is active.
"""

from __future__ import annotations

import asyncio
import functools
import importlib
import importlib.resources
import os
import pkgutil
import sys
import threading
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from eufy_home_security import devices
from eufy_home_security.devices import capabilities

DATA_DIR = Path(str(importlib.resources.files("eufy_home_security.devices.data")))


@dataclass
class ModelDataReads:
    """The package data files opened while a guard is active, in order."""

    on_loop: list[str] = field(default_factory=list)
    """Opened on a thread running an event loop."""
    stacks: list[str] = field(default_factory=list)
    """Per :attr:`on_loop` entry, the library's calls that opened it, innermost last."""
    off_loop: list[str] = field(default_factory=list)
    """Opened on any other thread (a worker thread of ``asyncio.to_thread``)."""


_ACTIVE: list[ModelDataReads] = []
_LOCK = threading.Lock()
_INSTALLED = False


def _data_path(target: Any) -> str | None:
    """The name of the package data file ``target`` opens, None for anything else."""
    if isinstance(target, int):
        return None
    try:
        path = Path(os.fsdecode(target)).resolve()
    except (TypeError, ValueError, OSError):
        return None
    return str(path.relative_to(DATA_DIR)) if path.is_relative_to(DATA_DIR) else None


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if event != "open" or not _ACTIVE or not args:
        return
    name = _data_path(args[0])
    if name is None:
        return
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        on_loop = False
    else:
        on_loop = True
    stack = _library_calls() if on_loop else ""
    with _LOCK:
        for reads in _ACTIVE:
            if on_loop:
                reads.on_loop.append(name)
                reads.stacks.append(stack)
            else:
                reads.off_loop.append(name)


def _library_calls() -> str:
    return " > ".join(
        f"{Path(frame.filename).stem}.{frame.name}"
        for frame in traceback.extract_stack()
        if f"{os.sep}eufy_home_security{os.sep}" in frame.filename
    )


if TYPE_CHECKING:
    _Cache = functools._lru_cache_wrapper[Any]


@contextmanager
def cold_model_caches() -> Iterator[None]:
    """Swap every loader and memo of :mod:`eufy_home_security.devices` for an empty copy
    wherever a module of the package or the tests names it, and the generated profiles for
    none, until the block ends; then put the warm ones back. Raises ``AssertionError`` when
    a warm cache was called inside the block (a reference the swap missed would hide a read).
    A module first imported inside the block keeps the copy it bound there.
    """
    swaps: dict[int, tuple[_Cache, _Cache]] = {}
    for info in pkgutil.iter_modules(devices.__path__, f"{devices.__name__}."):
        for value in vars(importlib.import_module(info.name)).values():
            if isinstance(value, functools._lru_cache_wrapper) and id(value) not in swaps:
                params = value.cache_parameters()
                fresh = functools.lru_cache(maxsize=params["maxsize"], typed=params["typed"])(
                    value.__wrapped__
                )
                swaps[id(value)] = (value, fresh)
    bound = [
        (module, name, swaps[id(value)])
        for module_name, module in list(sys.modules.items())
        if module_name.split(".")[0] in ("eufy_home_security", "tests")
        for name, value in list(vars(module).items())
        if id(value) in swaps and swaps[id(value)][0] is value
    ]
    calls = {id(warm): _calls(warm) for warm, _ in swaps.values()}
    profiles = dict(capabilities._GENERATED_PROFILES)
    capabilities._GENERATED_PROFILES.clear()
    for module, name, (_warm, fresh) in bound:
        setattr(module, name, fresh)
    try:
        yield
    finally:
        for module, name, (warm, _fresh) in bound:
            setattr(module, name, warm)
        capabilities._GENERATED_PROFILES.clear()
        capabilities._GENERATED_PROFILES.update(profiles)
    called = [warm.__qualname__ for warm, _ in swaps.values() if _calls(warm) != calls[id(warm)]]
    assert not called, f"a warm model cache was called inside the guard: {called}"


def _calls(cache: _Cache) -> int:
    info = cache.cache_info()
    return int(info.hits + info.misses)


@contextmanager
def model_data_on_loop() -> Iterator[ModelDataReads]:
    """Run the block with cold model caches (:func:`cold_model_caches`) and record the
    package data files opened until it ends."""
    global _INSTALLED  # noqa: PLW0603 - one audit hook per process
    if not _INSTALLED:
        sys.addaudithook(_hook)
        _INSTALLED = True
    reads = ModelDataReads()
    with cold_model_caches():
        _ACTIVE.append(reads)
        try:
            yield reads
        finally:
            _ACTIVE.remove(reads)
