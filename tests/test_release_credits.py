"""scripts/release_credits.py credits outside contributors in the release PR's changelog
entry and body, or in a release's notes, and lists first-time contributors."""

from __future__ import annotations

import base64
import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO = "owner/lib"
URL = f"https://github.com/{REPO}"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rc = _load("release_credits")
C = rc.Contribution


def _line(text: str, n: int) -> str:
    return f"* {text} ([#{n}]({URL}/issues/{n})) ([abc{n}]({URL}/commit/abc{n}))"


def _credited(text: str, n: int, login: str) -> str:
    return f"* {text}, by [@{login}](https://github.com/{login}) in [#{n}]({URL}/issues/{n}) ([abc{n}]({URL}/commit/abc{n}))"


ENTRY = "\n".join(
    [
        f"## [0.2.1]({URL}/compare/v0.2.0...v0.2.1) (2026-01-02)",
        "",
        "",
        "### Features",
        "",
        _line("own feature", 10),
        _credited("outside feature", 11, "ann"),
        "",
        "",
        "### Bug Fixes",
        "",
        _line("outside fix", 12),
        "",
    ]
)


def test_an_outside_line_gets_the_credit_and_a_credited_one_stays() -> None:
    text, missing = rc.credit_entry(ENTRY, REPO, [C(11, "ann"), C(12, "ann")], [])
    assert missing == []
    assert _credited("outside fix", 12, "ann") in text
    assert text.count("by [@ann]") == 2
    assert _line("own feature", 10) in text


def test_an_outside_pr_without_a_line_is_reported() -> None:
    _, missing = rc.credit_entry(ENTRY, REPO, [C(12, "ann"), C(13, "bob")], [])
    assert missing == [C(13, "bob")]


def test_a_line_crediting_the_author_another_way_is_left_and_still_names_the_pr() -> None:
    linked = (
        f"* PIR motion, by [@Ann](https://github.com/Ann) (library 0.4.8) ([#12]({URL}/issues/12))"
    )
    bare = f"* PIR motion by @ANN in #12 ([#12]({URL}/issues/12))"
    for line in (linked, bare):
        text, missing = rc.credit_entry(f"## [1](x)\n\n{line}\n", REPO, [C(12, "ann")], [])
        assert (text, missing) == (f"## [1](x)\n\n{line}\n", [])


def test_another_login_with_the_same_start_is_no_credit() -> None:
    line = f"* fix by @ann-b ([#12]({URL}/issues/12))"
    text, _ = rc.credit_entry(line, REPO, [C(12, "ann")], [])
    assert text == f"* fix by @ann-b, by [@ann](https://github.com/ann) in [#12]({URL}/issues/12)"


def test_every_line_of_a_pr_is_credited_and_a_mention_is_no_line() -> None:
    entry = "\n".join(
        [_line("first", 12), _line("second", 12), f"* follow-up to [#13]({URL}/issues/13)"]
    )
    text, missing = rc.credit_entry(entry, REPO, [C(12, "ann"), C(13, "bob")], [])
    assert text.split("\n")[:2] == [_credited("first", 12, "ann"), _credited("second", 12, "ann")]
    assert missing == [C(13, "bob")]


def test_an_entry_without_a_final_newline_keeps_none() -> None:
    text, _ = rc.credit_entry(_line("fix", 12), REPO, [C(12, "ann")], [C(12, "ann")])
    assert text.endswith(f"[PR 12]({URL}/pull/12)")


@pytest.mark.parametrize(
    ("title", "body", "expected"),
    [
        ("feat: x", None, True),
        ("fix(devices): x", "", True),
        ("docs: x", None, True),
        ("refactor!: x", None, True),
        ("test: x", None, False),
        ("chore(deps): x", None, False),
        ("ci: x", "BEGIN_COMMIT_OVERRIDE\ntest: a\nfix(push): b\nEND_COMMIT_OVERRIDE", True),
        ("feat: x", "BEGIN_COMMIT_OVERRIDE\nrefactor: a\nEND_COMMIT_OVERRIDE", False),
        ("Add a thing", None, False),
    ],
)
def test_listed_by_override_lines_else_title(title: str, body: str | None, expected: bool) -> None:
    assert rc.listed(title, body) is expected


def test_first_contributors_get_a_section_at_the_end_of_the_entry() -> None:
    text, _ = rc.credit_entry(ENTRY, REPO, [C(11, "ann"), C(12, "ann")], [C(11, "ann")])
    assert text.endswith(
        f"{_credited('outside fix', 12, 'ann')}\n\n\n### New contributors\n\n"
        f"* [@ann](https://github.com/ann) made their first contribution in [PR 11]({URL}/pull/11)\n"
    )


def test_a_second_pass_changes_nothing_and_a_stale_section_is_rebuilt() -> None:
    once, _ = rc.credit_entry(ENTRY, REPO, [C(11, "ann"), C(12, "ann")], [C(11, "ann")])
    again, _ = rc.credit_entry(once, REPO, [C(11, "ann"), C(12, "ann")], [C(11, "ann")])
    assert again == once
    rebuilt, _ = rc.credit_entry(once, REPO, [C(11, "ann"), C(12, "ann")], [C(12, "ann")])
    assert rebuilt.count("### New contributors") == 1
    assert "[PR 12]" in rebuilt
    assert "[PR 11]" not in rebuilt
    dropped, _ = rc.credit_entry(once, REPO, [C(11, "ann"), C(12, "ann")], [])
    assert "New contributors" not in dropped
    assert dropped == rc.credit_entry(ENTRY, REPO, [C(11, "ann"), C(12, "ann")], [])[0]


def test_a_section_followed_by_another_keeps_the_other() -> None:
    entry = (
        f"## [1.0.0](x)\n\n### New contributors\n\n* old\n\n### Bug Fixes\n\n{_line('fix', 12)}\n"
    )
    text, _ = rc.credit_entry(entry, REPO, [], [])
    assert text == f"## [1.0.0](x)\n\n### Bug Fixes\n\n{_line('fix', 12)}\n"


def test_only_the_first_entry_is_edited_up_to_the_next_entry_or_rule() -> None:
    def mark(entry: str) -> str:
        return entry.replace("x", "Y")

    changelog = "# Changelog\n\nx\n\n## 2 x\n\nx\n\n## 1 x\n\nx\n"
    assert (
        rc.apply_to_first_entry(changelog, mark)
        == "# Changelog\n\nx\n\n## 2 Y\n\nY\n\n## 1 x\n\nx\n"
    )
    body = "beep\n---\n\n## 2 x\n\nx\n\n---\nfooter x\n"
    assert rc.apply_to_first_entry(body, mark) == "beep\n---\n\n## 2 Y\n\nY\n\n---\nfooter x\n"
    assert rc.apply_to_first_entry("no entry x", mark) == "no entry x"


@pytest.mark.parametrize(
    ("user", "credited"),
    [
        ({"login": "ann", "type": "User"}, True),
        ({"login": "owner", "type": "User"}, False),
        ({"login": "github-actions[bot]", "type": "Bot"}, False),
        ({"login": "renovate", "type": "Bot"}, False),
        ({"login": "dependabot[bot]", "type": "User"}, False),
        ({"login": "", "type": "User"}, False),
    ],
)
def test_outside_author(user: dict[str, Any], credited: bool) -> None:
    assert rc.outside_author(user, "owner") is credited


class FakeApi:
    """GitHub REST answers by (method, path); records every call with a body."""

    def __init__(self, answers: dict[tuple[str, str], Any]) -> None:
        self.answers = answers
        self.sent: list[tuple[str, str, dict[str, Any]]] = []

    def __call__(self, method: str, path: str, body: dict[str, Any] | None) -> Any:
        if body is not None:
            self.sent.append((method, path, body))
            return {}
        return self.answers[(method, path)]


def _pull(
    n: int, login: str, sha: str | None, kind: str = "User", title: str = "feat: x"
) -> dict[str, Any]:
    return {
        "number": n,
        "merge_commit_sha": sha,
        "user": {"login": login, "type": kind},
        "title": title,
    }


def _search(login: str, *items: tuple[int, str]) -> tuple[tuple[str, str], Any]:
    q = f"/search/issues?q=repo:{REPO}+type:pr+is:merged+author:{login}&per_page=100"
    return ("GET", q), {"items": [{"number": n, "closed_at": t} for n, t in items]}


def _range(base: str, head: str) -> dict[tuple[str, str], Any]:
    """Commits of #10 (owner), #11 and #12 (ann), the release commit (bot), #14 (bob)."""
    shas = ["s10", "s11", "s12", "srel", "s14"]
    pulls = {
        "s10": [_pull(10, "owner", "s10")],
        "s11": [_pull(11, "ann", "s11")],
        "s12": [_pull(99, "ann", "other"), _pull(12, "ann", "s12")],
        "srel": [_pull(15, "github-actions[bot]", None, "Bot")],
        "s14": [_pull(14, "bob", "s14")],
    }
    answers: dict[tuple[str, str], Any] = {
        ("GET", f"/repos/{REPO}/compare/{base}...{head}?per_page=250"): {
            "commits": [{"sha": s} for s in shas]
        },
    }
    answers |= {("GET", f"/repos/{REPO}/commits/{s}/pulls"): p for s, p in pulls.items()}
    answers |= dict(
        [
            _search("ann", (12, "2026-01-02T00:00:00Z"), (11, "2026-01-01T00:00:00Z")),
            _search("bob", (3, "2025-01-01T00:00:00Z"), (14, "2026-01-01T00:00:00Z")),
        ]
    )
    return answers


def test_contributions_and_first_timers_from_the_range() -> None:
    api = FakeApi(_range("v0.2.0", "rel"))
    release = rc.contributions(api, REPO, "owner", "v0.2.0", "rel")
    assert release == [C(11, "ann"), C(12, "ann"), C(14, "bob")]
    assert rc.first_timers(api, REPO, release) == [C(11, "ann")]


def test_the_first_contribution_is_the_earliest_merged_not_the_lowest_number() -> None:
    api = FakeApi(
        dict([_search("ann", (11, "2026-01-03T00:00:00Z"), (12, "2026-01-01T00:00:00Z"))])
    )
    assert rc.first_timers(api, REPO, [C(11, "ann"), C(12, "ann")]) == [C(12, "ann")]


def test_a_range_longer_than_one_compare_page_stops() -> None:
    api = FakeApi(
        {
            ("GET", f"/repos/{REPO}/compare/a...b?per_page=250"): {
                "commits": [],
                "total_commits": 251,
            }
        }
    )
    with pytest.raises(SystemExit, match="more than 0 commits"):
        rc.contributions(api, REPO, "owner", "a", "b")


BODY_TEMPLATE = (
    ":robot: release\n---\n\n\n{entry}\n---\nThis PR was generated with Release Please.\n"
)
ENTRY_14 = ENTRY.replace(
    _line("own feature", 10), f"{_line('own feature', 10)}\n{_line('bob feature', 14)}"
)


def _pr_api(entry: str) -> FakeApi:
    branch = "release-please--branches--main--components--lib"
    changelog = f"# Changelog\n\n{entry}\n## [0.2.0](x)\n\n* old ([#9]({URL}/issues/9))\n"
    answers = _range("v0.2.0", branch)
    answers |= {
        ("GET", f"/repos/{REPO}/pulls?state=open&per_page=100"): [
            {"number": 7, "head": {"ref": "feature", "repo": {"full_name": REPO}}, "body": ""},
            {"number": 8, "head": {"ref": branch, "repo": {"full_name": "fork/lib"}}, "body": "x"},
            {"number": 16, "head": {"ref": branch, "repo": None}, "body": "x"},
            {
                "number": 15,
                "head": {"ref": branch, "repo": {"full_name": REPO}},
                "body": BODY_TEMPLATE.format(entry=entry),
            },
        ],
        ("GET", f"/repos/{REPO}/releases/latest"): {"tag_name": "v0.2.0"},
        ("GET", f"/repos/{REPO}/contents/CHANGELOG.md?ref={branch}"): {
            "sha": "blob1",
            "content": base64.b64encode(changelog.encode()).decode(),
        },
    }
    return FakeApi(answers)


def test_the_release_pr_gets_changelog_commit_and_body() -> None:
    api = _pr_api(ENTRY_14)
    assert rc.run(api, REPO, None) == 0
    (put, path, commit), (patch, ppath, pbody) = api.sent
    assert (put, path, commit["sha"], commit["branch"]) == (
        "PUT",
        f"/repos/{REPO}/contents/CHANGELOG.md",
        "blob1",
        "release-please--branches--main--components--lib",
    )
    changelog = base64.b64decode(commit["content"]).decode()
    for text in (changelog, pbody["body"]):
        assert _credited("bob feature", 14, "bob") in text
        assert _credited("outside fix", 12, "ann") in text
        assert text.count("made their first contribution") == 1
    assert changelog.endswith(f"\n## [0.2.0](x)\n\n* old ([#9]({URL}/issues/9))\n")
    assert pbody["body"].endswith("\n---\nThis PR was generated with Release Please.\n")
    assert (patch, ppath) == ("PATCH", f"/repos/{REPO}/pulls/15")


def test_an_up_to_date_pr_and_a_dry_run_write_nothing() -> None:
    api = _pr_api(ENTRY_14)
    assert rc.run(api, REPO, None, dry_run=True) == 0
    assert api.sent == []
    done = rc.credit_entry(
        ENTRY_14, REPO, [C(11, "ann"), C(12, "ann"), C(14, "bob")], [C(11, "ann")]
    )[0]
    api = _pr_api(done)
    assert rc.run(api, REPO, None) == 0
    assert api.sent == []


def test_an_outside_pr_without_a_line_fails_after_writing_the_rest(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = _pr_api(ENTRY)
    assert rc.run(api, REPO, None) == 1
    assert len(api.sent) == 2
    assert "::error::outside PR(s) [14]" in capsys.readouterr().out


def test_a_hidden_type_without_a_line_only_warns(capsys: pytest.CaptureFixture[str]) -> None:
    api = _pr_api(ENTRY)
    api.answers[("GET", f"/repos/{REPO}/commits/s14/pulls")] = [
        _pull(14, "bob", "s14", title="test: x")
    ]
    assert rc.run(api, REPO, None) == 0
    out = capsys.readouterr().out
    assert "::warning::outside PR(s) [14]" in out
    assert "::error::" not in out


def test_no_open_release_pr_is_nothing_to_do() -> None:
    api = FakeApi(
        {
            ("GET", f"/repos/{REPO}/pulls?state=open&per_page=100"): [
                {"number": 7, "head": {"ref": "x", "repo": {"full_name": REPO}}}
            ]
        }
    )
    assert rc.run(api, REPO, None) == 0
    assert api.sent == []


def test_a_release_gets_its_notes_from_the_release_before_it() -> None:
    answers = _range("v0.2.0", "v0.2.1")
    answers |= {
        ("GET", f"/repos/{REPO}/releases?per_page=100"): [
            {"tag_name": "v0.2.1", "created_at": "2026-01-03T00:00:00Z"},
            {"tag_name": "v0.2.1-draft", "created_at": "2026-01-02T00:00:00Z", "draft": True},
            {"tag_name": "v0.1.0", "created_at": "2025-01-01T00:00:00Z"},
            {"tag_name": "v0.2.0", "created_at": "2026-01-01T00:00:00Z"},
        ],
        ("GET", f"/repos/{REPO}/releases/tags/v0.2.1"): {"id": 5, "body": ENTRY_14},
    }
    api = FakeApi(answers)
    assert rc.run(api, REPO, "v0.2.1") == 0
    [(method, path, body)] = api.sent
    assert (method, path) == ("PATCH", f"/repos/{REPO}/releases/5")
    assert (
        body["body"]
        == rc.credit_entry(
            ENTRY_14, REPO, [C(11, "ann"), C(12, "ann"), C(14, "bob")], [C(11, "ann")]
        )[0]
    )
    answers[("GET", f"/repos/{REPO}/releases/tags/v0.2.1")] = {"id": 5, "body": body["body"]}
    api = FakeApi(answers)
    assert rc.run(api, REPO, "v0.2.1") == 0
    assert api.sent == []


def test_the_first_release_has_no_range() -> None:
    api = FakeApi(
        {
            ("GET", f"/repos/{REPO}/releases?per_page=100"): [
                {"tag_name": "v0.1.0", "created_at": "t"}
            ]
        }
    )
    with pytest.raises(SystemExit, match=r"no release before v0\.1\.0"):
        rc.run(api, REPO, "v0.1.0")


def test_no_token_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert rc.main(["--repo", REPO]) == 2
