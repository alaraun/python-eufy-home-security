"""``.github/workflows/release.yml``: nothing is published before the checks passed."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).parents[1]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_RELEASE = (_WORKFLOWS / "release.yml").read_text("utf-8")
_CI = (_WORKFLOWS / "ci.yml").read_text("utf-8")
_JOBS = dict(re.findall(r"^  ([\w-]+):\n((?:    .*\n|\n|  #.*\n)+)", _RELEASE, re.MULTILINE))


def _condition(job: str) -> str:
    found = re.search(r"^    if: (?:>-\n)?((?:.*\n)+?)(?=    \w)", _JOBS[job], re.MULTILINE)
    assert found is not None
    return " ".join(found[1].split())


def test_publishing_waits_for_the_checks_of_the_released_commit() -> None:
    assert "    uses: ./.github/workflows/ci.yml\n" in _JOBS["checks"]
    assert re.search(r"^  workflow_call:", _CI, re.MULTILINE)
    assert "    needs: [build, checks]\n" in _JOBS["publish"]
    # !cancelled() lets a job run after a failed or skipped one: both results are named.
    assert _condition("publish") == (
        "${{ !cancelled() && needs.build.result == 'success' && needs.checks.result == 'success' }}"
    )


def test_the_checks_run_whenever_a_release_is_built() -> None:
    assert _condition("checks") == _condition("build")


def test_the_called_checks_do_not_upload_the_release_s_artifact() -> None:
    """One run cannot upload two artifacts of a name; ``publish`` takes the build's by id."""
    names = re.compile(r"^          name: ([\w-]+)", re.MULTILINE)
    assert names.findall(_JOBS["build"]) == ["dist"]
    assert "artifact-ids: ${{ needs.build.outputs.artifact-id }}\n" in _JOBS["publish"]
    assert names.findall(_CI) == ["dist-ci"]


def _notes(tmp_path: Path, tag: str, changelog: str) -> tuple[int, str]:
    """The release notes step's result and ``notes.md``, its ``gh`` call left out."""
    script = _JOBS["github-release"].split("run: |\n", 1)[1].split("          gh release", 1)[0]
    (tmp_path / "CHANGELOG.md").write_text(changelog, "utf-8")
    done = subprocess.run(
        ["/bin/bash", "-e", "-c", script],
        cwd=tmp_path,
        env={"TAG": tag, "PATH": "/usr/bin:/bin"},
        check=False,
        timeout=20,
        capture_output=True,
    )
    return done.returncode, (tmp_path / "notes.md").read_text("utf-8")


@pytest.mark.parametrize(
    "heading", ["## 1.2.3", "## [1.2.3](https://x.example/a...b) (2001-02-03)"]
)
def test_a_tag_s_release_notes_are_its_section(tmp_path: Path, heading: str) -> None:
    newer = "## 1.2.30\n\n* newer\n\n## [1.2.3-rc1](x)\n\n* rc\n\n"
    changelog = f"# Changelog\n\n{newer}{heading}\n\n* this\n\n## 1.2.2\n\n* old\n"
    assert _notes(tmp_path, "v1.2.3", changelog) == (0, "\n* this\n\n")


def test_a_tag_without_a_section_makes_no_empty_release(tmp_path: Path) -> None:
    assert _notes(tmp_path, "v1.2.3", "# Changelog\n\n## 1.2.30\n\n* newer\n") == (1, "")


def test_the_project_s_changelog_has_notes_for_its_version(tmp_path: Path) -> None:
    version = re.search(r'^version = "(.+)"', (_ROOT / "pyproject.toml").read_text(), re.MULTILINE)
    assert version is not None
    code, notes = _notes(tmp_path, f"v{version[1]}", (_ROOT / "CHANGELOG.md").read_text("utf-8"))
    assert (code, "* " in notes) == (0, True)
