"""scripts/check_dist.py: unexpected sdist and wheel members, and the sdist's tar format."""

from __future__ import annotations

import gzip
import importlib.util
import tarfile
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
STEM = "eufy_home_security-0.1.0"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_dist", ROOT / "scripts" / "check_dist.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_sdist_holds_only_the_build_inputs() -> None:
    script = _script()
    allowed = [
        f"{STEM}",
        f"{STEM}/",
        f"{STEM}/PKG-INFO",
        f"{STEM}/pyproject.toml",
        f"{STEM}/pyproject.toml.orig",
        f"{STEM}/LICENSE",
        f"{STEM}/src/eufy_home_security/__init__.py",
    ]
    rejected = [
        f"{STEM}/tests/conftest.py",
        f"{STEM}/docs/README.md",
        f"{STEM}/.work/notes.md",
        f"{STEM}/src/eufy_home_security/__pycache__/x.cpython-313.pyc",
        f"{STEM}/src/eufy_home_security/x.py.orig",
        "other-0.1.0/pyproject.toml",
    ]
    assert script.unexpected_sdist_members(allowed + rejected, STEM) == rejected


@pytest.mark.parametrize(
    ("tar_format", "bad"),
    [(tarfile.PAX_FORMAT, []), (tarfile.GNU_FORMAT, [0, 1])],
)
def test_the_sdist_members_with_gnu_headers_are_found(
    tmp_path: Path, tar_format: int, bad: list[int]
) -> None:
    """The second name is too long for a plain header, so it has an extended one."""
    names = [f"{STEM}/PKG-INFO", f"{STEM}/src/{'n' * 120}.py"]
    sdist = tmp_path / f"{STEM}.tar.gz"
    with tarfile.open(sdist, "w:gz", format=tar_format) as archive:
        for name in names:
            archive.addfile(tarfile.TarInfo(name))
    assert _script().non_pax_members(sdist) == [names[n] for n in bad]


def test_a_gnu_header_behind_a_pax_extended_one_is_found(tmp_path: Path) -> None:
    script = _script()
    member = tarfile.TarInfo(f"{STEM}/PKG-INFO")
    member.pax_headers = {"comment": "x"}
    data = bytearray(member.tobuf(tarfile.PAX_FORMAT))
    own = len(data) - tarfile.BLOCKSIZE
    data[own:] = tarfile.TarInfo(member.name).tobuf(tarfile.GNU_FORMAT)
    sdist = tmp_path / f"{STEM}.tar.gz"
    sdist.write_bytes(gzip.compress(bytes(data) + bytes(2 * tarfile.BLOCKSIZE)))
    assert script.non_pax_members(sdist) == [member.name]


def test_an_sdist_with_gnu_headers_fails_the_check(tmp_path: Path) -> None:
    sdist = tmp_path / f"{STEM}.tar.gz"
    with tarfile.open(sdist, "w:gz", format=tarfile.GNU_FORMAT) as archive:
        archive.addfile(tarfile.TarInfo(f"{STEM}/PKG-INFO"))
    with pytest.raises(SystemExit, match="not a pax archive: 1 members"):
        _script()._check_contents(sdist, tmp_path / "unread.whl", STEM)


def test_the_wheel_holds_only_the_package_and_its_metadata() -> None:
    script = _script()
    dist_info = f"{STEM}.dist-info"
    allowed = ["eufy_home_security/py.typed", f"{dist_info}/METADATA"]
    rejected = ["tests/conftest.py", "eufy_home_security/__pycache__/x.pyc", "scripts/x.py"]
    assert script.unexpected_wheel_members(allowed + rejected, dist_info) == rejected
