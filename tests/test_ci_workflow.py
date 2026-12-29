"""``.github/workflows/ci.yml``: the shards hold every test once, and no red shard is hidden."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from tests.conftest import ci_shard, pytest_collection_modifyitems, shard_of

_WORKFLOW = (Path(__file__).parents[1] / ".github" / "workflows" / "ci.yml").read_text("utf-8")
_JOBS = dict(re.findall(r"^  (\w+):\n((?:    .*\n|\n|  #.*\n)+)", _WORKFLOW, re.MULTILINE))


def _shards() -> list[str]:
    listed = re.search(r"^ +shard: (\[.*\])$", _JOBS["tests"], re.MULTILINE)
    assert listed is not None
    shards: list[str] = json.loads(listed[1])
    return shards


def test_the_shards_hold_every_test_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run with the shards the workflow lists, so a missing or doubled one shows."""
    items = [SimpleNamespace(nodeid=f"tests/test_x.py::test_{n}") for n in range(3000)]
    ran: list[str] = []
    for shard in _shards():
        monkeypatch.setenv("TEST_SHARD", shard)
        kept: list[Any] = list(items)
        pytest_collection_modifyitems(MagicMock(), kept)
        assert len(kept) > 900  # even shares
        ran += [item.nodeid for item in kept]
    assert sorted(ran) == sorted(item.nodeid for item in items)
    assert "TEST_SHARD: ${{ matrix.shard }}" in _JOBS["tests"]


def test_a_tests_shard_is_the_same_in_every_process() -> None:
    assert [shard_of(f"tests/test_x.py::test_{n}", 4) for n in range(6)] == [3, 0, 1, 1, 1, 0]


@pytest.mark.parametrize("shard", ["", "3/3", "0/0", "1", "-1/3", "a/b", "0/3 ", "0/3/3"])
def test_a_malformed_shard_ends_the_run(monkeypatch: pytest.MonkeyPatch, shard: str) -> None:
    monkeypatch.setenv("TEST_SHARD", shard)
    with pytest.raises(pytest.UsageError, match="TEST_SHARD"):
        ci_shard()


def test_without_a_shard_every_test_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TEST_SHARD", raising=False)
    kept: list[Any] = [SimpleNamespace(nodeid=f"test_{n}") for n in range(9)]
    pytest_collection_modifyitems(MagicMock(), kept)
    assert len(kept) == 9


@pytest.mark.parametrize(
    ("result", "passes"),
    [("success", True), ("failure", False), ("cancelled", False), ("skipped", False), ("", False)],
)
def test_the_required_test_checks_pass_only_when_every_shard_did(result: str, passes: bool) -> None:
    job = _JOBS["test"]
    assert "    needs: tests\n" in job
    assert "    if: ${{ always() }}\n" in job  # a skipped required check counts as passed
    assert "SHARDS: ${{ needs.tests.result }}" in job
    script = job.split("run: |\n", 1)[1]
    # GitHub runs a step with ``bash -e``.
    done = subprocess.run(
        ["/bin/bash", "-e", "-c", script], env={"SHARDS": result}, check=False, timeout=20
    )
    assert (done.returncode == 0) is passes
