"""scripts/release_credits.py credits outside contributors in the release PR's changelog
entry and body, or in a release's notes, and lists first-time contributors."""

from __future__ import annotations

import base64
import importlib.util
import json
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


def _link(login: str) -> str:
    return f"[@{login}](https://github.com/{login})"


def test_the_outside_logins_of_one_pr_share_one_credit() -> None:
    pair = [C(12, "ann"), C(12, "bob")]
    text, missing = rc.credit_entry(_line("fix", 12), REPO, pair, [])
    assert missing == []
    assert text == (
        f"* fix, by {_link('ann')} and {_link('bob')} in [#12]({URL}/issues/12) "
        f"([abc12]({URL}/commit/abc12))"
    )
    seen: list[tuple[int, str]] = []
    assert rc.credit_entry(text, REPO, pair, [], seen) == (text, [])
    assert seen == []
    three, _ = rc.credit_entry(_line("fix", 12), REPO, [*pair, C(12, "cy")], [])
    assert f"by {_link('ann')}, {_link('bob')} and {_link('cy')} in [#12](" in three


def test_a_login_a_credited_line_lacks_is_reported() -> None:
    seen: list[tuple[int, str]] = []
    line = _credited("fix", 12, "ann")
    text, _ = rc.credit_entry(line, REPO, [C(12, "ann"), C(12, "bob")], [], seen)
    assert (text, seen) == (line, [(12, "bob")])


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
        ("Fix: x", None, True),
        ("ci: x", "BEGIN_COMMIT_OVERRIDE\nFEAT(push): b\nEND_COMMIT_OVERRIDE", True),
        ("Test: x", None, False),
    ],
)
def test_listed_by_override_lines_else_title(title: str, body: str | None, expected: bool) -> None:
    assert rc.listed(title, body) is expected


def test_the_listed_types_are_the_release_please_defaults() -> None:
    """LISTED holds only while the config keeps release-please's default changelog sections."""
    config = json.loads((ROOT / "release-please-config.json").read_text())
    for section in (config, *config["packages"].values()):
        assert "changelog-sections" not in section
    assert {"feat", "fix", "perf", "revert", "docs", "deps"} == rc.LISTED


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


def test_a_section_entry_for_an_author_not_found_is_kept() -> None:
    once, _ = rc.credit_entry(ENTRY, REPO, [C(11, "ann")], [C(11, "ann")])
    kept, _ = rc.credit_entry(once, REPO, [C(11, "ann")], [])
    assert kept == once
    upper = once.replace("[@ann](https://github.com/ann)", "[@Ann](https://github.com/Ann)")
    again, _ = rc.credit_entry(upper, REPO, [C(11, "ann")], [C(11, "ann")])
    assert again.count("made their first contribution") == 1
    both, _ = rc.credit_entry(once, REPO, [C(12, "bob")], [C(12, "bob")])
    assert both.endswith(
        f"### New contributors\n\n"
        f"* [@bob](https://github.com/bob) made their first contribution in [PR 12]({URL}/pull/12)\n"
        f"* [@ann](https://github.com/ann) made their first contribution in [PR 11]({URL}/pull/11)\n"
    )


def test_a_section_listing_the_same_entries_stays_as_written() -> None:
    item = (
        f"* [@ann](https://github.com/ann) made their first contribution in [PR 12]({URL}/pull/12)"
    )
    entry = f"## [1.0.0](x)\n\n{_credited('fix', 12, 'ann')}\n\n### New contributors\n\n{item}"
    assert rc.credit_entry(entry, REPO, [C(12, "ann")], [C(12, "ann")]) == (entry, [])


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


def _carried_range() -> dict[tuple[str, str], Any]:
    """#20 (owner) carries cara's #18 and a bot's work; #21 (owner) carries dan's, uncredited;
    #22 (eve) names herself and the owner as co-authors."""
    trailers = {
        "s20": "Co-authored-by: Cara C <7+cara@users.noreply.github.com>\n"
        "Co-authored-by: Helper <9+helper@users.noreply.github.com>",
        "s21": "co-authored-by: dan <dan@users.noreply.github.com>\n"
        "Co-authored-by: Someone <someone@example.com>",
        "s22": "Co-authored-by: eve <3+eve@users.noreply.github.com>\n"
        "Co-authored-by: owner <1+owner@users.noreply.github.com>",
    }
    body = "BEGIN_COMMIT_OVERRIDE\nfix: a by @Cara in #18\nEND_COMMIT_OVERRIDE"
    pulls = {
        "s20": [{**_pull(20, "owner", "s20", title="ci: x"), "body": body}],
        "s21": [_pull(21, "owner", "s21", title="test: x")],
        "s22": [_pull(22, "eve", "s22")],
    }
    answers: dict[tuple[str, str], Any] = {
        ("GET", f"/repos/{REPO}/compare/a...b?per_page=250"): {
            "commits": [{"sha": s, "commit": {"message": f"x\n\n{t}"}} for s, t in trailers.items()]
        },
        ("GET", "/users/cara"): {"login": "cara", "type": "User"},
        ("GET", "/users/helper"): {"login": "helper", "type": "Bot"},
        ("GET", "/users/dan"): {"login": "dan", "type": "User"},
    }
    answers |= {("GET", f"/repos/{REPO}/commits/{s}/pulls"): p for s, p in pulls.items()}
    return answers


def test_a_carried_contribution_is_found_by_its_co_author_trailer(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = FakeApi(_carried_range())
    release = rc.contributions(api, REPO, "owner", "a", "b")
    assert release == [C(18, "cara"), C(21, "dan", listed=False), C(22, "eve")]
    warnings = [w for w in capsys.readouterr().out.split("\n") if w.startswith("::warning::")]
    assert warnings == [
        '::warning::carried contribution of @dan has no "by @dan in #N" line; credited under #21'
    ]


@pytest.mark.parametrize(
    ("second", "expected", "warned"),
    [
        ("fix: b by @frank in #18", [C(18, "frank")], False),
        ("fix: b", [C(18, "frank"), C(21, "frank")], True),
    ],
)
def test_a_login_carried_twice_is_found_twice_unless_both_name_one_pr(
    second: str, expected: list[Any], warned: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    trailer = "x\n\nCo-authored-by: frank <6+frank@users.noreply.github.com>"
    bodies = {20: "fix: a by @frank in #18", 21: second}
    answers: dict[tuple[str, str], Any] = {
        ("GET", f"/repos/{REPO}/compare/a...b?per_page=250"): {
            "commits": [{"sha": f"s{n}", "commit": {"message": trailer}} for n in bodies]
        },
        ("GET", "/users/frank"): {"login": "frank", "type": "User"},
    }
    answers |= {
        ("GET", f"/repos/{REPO}/commits/s{n}/pulls"): [
            {
                **_pull(n, "owner", f"s{n}"),
                "body": f"BEGIN_COMMIT_OVERRIDE\n{b}\nEND_COMMIT_OVERRIDE",
            }
        ]
        for n, b in bodies.items()
    }
    assert rc.contributions(FakeApi(answers), REPO, "owner", "a", "b") == expected
    out = capsys.readouterr().out
    assert ("@frank" in out and "credited under #21" in out) is warned


def test_a_trailer_with_a_non_ascii_login_is_ignored() -> None:
    """GitHub logins are ASCII; no /users lookup is made for anything else."""
    answers: dict[tuple[str, str], Any] = {
        ("GET", f"/repos/{REPO}/compare/a...b?per_page=250"): {
            "commits": [
                {
                    "sha": "s1",
                    "commit": {
                        "message": "x\n\nCo-authored-by: D <5+d\u00e4ve@users.noreply.github.com>"
                    },
                }
            ]
        },
        ("GET", f"/repos/{REPO}/commits/s1/pulls"): [_pull(1, "owner", "s1")],
    }
    assert rc.contributions(FakeApi(answers), REPO, "owner", "a", "b") == []


def test_an_author_without_a_merged_pr_is_new_unless_an_older_entry_credits_them() -> None:
    api = FakeApi(dict([_search("cara"), _search("dan")]))
    release = [C(18, "cara"), C(21, "dan"), C(23, "dan")]
    assert rc.first_timers(api, REPO, release) == [C(18, "cara"), C(21, "dan")]
    for history in (
        f"* old fix by @CARA in [#5]({URL}/issues/5)",
        "* [@cara](https://github.com/cara) made their first contribution in [PR 5](x)",
    ):
        assert rc.first_timers(api, REPO, release, history) == [C(21, "dan")]
    assert rc.first_timers(api, REPO, release, "* [@caraway](x) made their first ...") == [
        C(18, "cara"),
        C(21, "dan"),
    ]


@pytest.mark.parametrize(
    ("history", "credited"),
    [
        (f"* fix, by {_link('cara')} in [#5]({URL}/issues/5)", True),
        (f"* fix, by {_link('ann')} and {_link('cara')} in [#5]({URL}/issues/5)", True),
        ("* fix by @ann and @Cara in #5", True),
        ("* fix (reported by @cara)", False),
        (f"* fix, reported by {_link('cara')} ([#5]({URL}/issues/5))", False),
        ("* fix by @cara-b in #5", False),
    ],
)
def test_only_a_credit_form_in_an_older_entry_rules_a_first_timer_out(
    history: str, credited: bool
) -> None:
    api = FakeApi(dict([_search("cara")]))
    new = rc.first_timers(api, REPO, [C(18, "cara")], history)
    assert new == ([] if credited else [C(18, "cara")])


def test_older_entries_are_the_text_after_the_first_entry() -> None:
    assert rc.older_entries("# Changelog\n\n## 2\n\nb\n\n## 1\n\na\n") == "## 1\n\na\n"
    assert rc.older_entries("# Changelog\n") == ""


def test_a_first_timer_is_listed_with_their_own_contribution_to_a_shared_pr() -> None:
    api = FakeApi(dict([_search("ann", (300, "2026-01-01T00:00:00Z")), _search("bob")]))
    release = [C(300, "bob"), C(300, "ann")]
    assert rc.first_timers(api, REPO, release) == release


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


BRANCH = "release-please--branches--main--components--lib"


def _pr_api(entry: str) -> FakeApi:
    branch = BRANCH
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


def test_a_co_author_of_an_outside_pr_shares_its_credit_and_the_pr_is_listed_once(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = _pr_api(ENTRY_14)
    compare = ("GET", f"/repos/{REPO}/compare/v0.2.0...{BRANCH}?per_page=250")
    for commit in api.answers[compare]["commits"]:
        if commit["sha"] == "s14":
            commit["commit"] = {
                "message": "x\n\nCo-authored-by: cy <8+cy@users.noreply.github.com>"
            }
    api.answers |= dict([_search("cy")])
    api.answers[("GET", "/users/cy")] = {"login": "cy", "type": "User"}
    assert rc.run(api, REPO, None) == 0
    assert "outside PRs [11, 12, 14], first contributions [11, 14]" in capsys.readouterr().out
    body = api.sent[1][2]["body"]
    assert f"* bob feature, by {_link('bob')} and {_link('cy')} in [#14](" in body
    bob_only = ENTRY.replace(
        _line("own feature", 10),
        f"{_line('own feature', 10)}\n{_credited('bob feature', 14, 'bob')}",
    )
    answers = api.answers | _pr_api(bob_only).answers
    answers[compare] = api.answers[compare]
    assert rc.run(FakeApi(answers), REPO, None) == 0
    out = capsys.readouterr().out
    assert out.count("::warning::the line of #14 credits someone else but not @cy\n") == 1


def test_a_pr_shared_by_two_new_logins_is_listed_once(capsys: pytest.CaptureFixture[str]) -> None:
    api = _pr_api(ENTRY)  # no line names #14
    compare = ("GET", f"/repos/{REPO}/compare/v0.2.0...{BRANCH}?per_page=250")
    for commit in api.answers[compare]["commits"]:
        if commit["sha"] == "s14":
            commit["commit"] = {
                "message": "x\n\nCo-authored-by: cy <8+cy@users.noreply.github.com>"
            }
    api.answers |= dict([_search("cy"), _search("bob", (14, "2026-01-01T00:00:00Z"))])
    api.answers[("GET", "/users/cy")] = {"login": "cy", "type": "User"}
    assert rc.run(api, REPO, None) == 1
    out = capsys.readouterr().out
    assert "outside PRs [11, 12, 14], first contributions [11, 14]\n" in out
    assert "::error::outside PR(s) [14] have no changelog line to credit\n" in out
    api.answers[("GET", f"/repos/{REPO}/commits/s14/pulls")] = [
        _pull(14, "bob", "s14", title="test: x")
    ]
    assert rc.run(api, REPO, None) == 0
    assert "::warning::outside PR(s) [14] have no changelog line" in capsys.readouterr().out


def _flow_api(
    commits: list[tuple[str, int, str, str, str | None, str]],
    entry: str,
    searches: dict[str, list[tuple[int, str]]],
    users: dict[str, dict[str, str]],
) -> FakeApi:
    """A release PR flow; ``commits`` are (sha, PR, author, title, body, squash message)."""
    changelog = f"# Changelog\n\n{entry}\n## [0.2.0](x)\n"
    answers: dict[tuple[str, str], Any] = {
        ("GET", f"/repos/{REPO}/pulls?state=open&per_page=100"): [
            {
                "number": 15,
                "head": {"ref": BRANCH, "repo": {"full_name": REPO}},
                "body": BODY_TEMPLATE.format(entry=entry),
            }
        ],
        ("GET", f"/repos/{REPO}/releases/latest"): {"tag_name": "v0.2.0"},
        ("GET", f"/repos/{REPO}/compare/v0.2.0...{BRANCH}?per_page=250"): {
            "commits": [{"sha": c[0], "commit": {"message": c[5]}} for c in commits]
        },
        ("GET", f"/repos/{REPO}/contents/CHANGELOG.md?ref={BRANCH}"): {
            "sha": "blob1",
            "content": base64.b64encode(changelog.encode()).decode(),
        },
    }
    for sha, n, author, title, body, _ in commits:
        answers[("GET", f"/repos/{REPO}/commits/{sha}/pulls")] = [
            {**_pull(n, author, sha, title=title), "body": body}
        ]
    answers |= dict(_search(login, *items) for login, items in searches.items())
    answers |= {("GET", f"/users/{login}"): user for login, user in users.items()}
    return FakeApi(answers)


@pytest.mark.parametrize("by_line", [False, True])
def test_a_trailer_writing_a_login_in_another_case_credits_the_account_once(
    by_line: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    """ann's own #30 is her first; owner PR #31 carries her as `Ann` in its trailer."""
    override = "BEGIN_COMMIT_OVERRIDE\nfix: g2 by @ann in #35\nEND_COMMIT_OVERRIDE"
    g2 = f"* g2 by @ann in [#35]({URL}/issues/35)" if by_line else _line("g2", 31)
    entry = f"## [0.2.1](x)\n\n\n### Bug Fixes\n\n{_line('g1', 30)}\n{g2}\n"
    api = _flow_api(
        [
            ("s30", 30, "ann", "fix: g1", None, "fix: g1 (#30)"),
            (
                "s31",
                31,
                "owner",
                "fix: g2",
                override if by_line else None,
                "fix: g2 (#31)\n\nCo-authored-by: A <7+Ann@users.noreply.github.com>",
            ),
        ],
        entry,
        {"ann": [(30, "2026-01-01T00:00:00Z")], "Ann": [(30, "2026-01-01T00:00:00Z")]},
        {"Ann": {"login": "ann", "type": "User"}},
    )
    assert rc.run(api, REPO, None) == 0
    out = capsys.readouterr().out
    carried = 35 if by_line else 31
    assert f"outside PRs [30, {carried}], first contributions [30]\n" in out
    assert ("::warning::carried contribution of @ann" in out) is not by_line
    body = api.sent[1][2]["body"]
    assert f"* g1, by {_link('ann')} in [#30]({URL}/issues/30)" in body
    if by_line:
        assert f"\n{g2}\n" in body
    else:
        assert f"* g2, by {_link('ann')} in [#31]({URL}/issues/31)" in body
    assert body.count("by [@ann]") + body.count("by @ann") == 2
    assert body.count("made their first contribution") == 1
    assert f"* {_link('ann')} made their first contribution in [PR 30]({URL}/pull/30)" in body


def test_logins_match_in_any_case() -> None:
    assert not rc.outside_author({"login": "Owner", "type": "User"}, "owner")
    api = FakeApi(dict([_search("ann", (30, "2026-01-01T00:00:00Z"))]))
    assert rc.first_timers(api, REPO, [C(30, "ann"), C(31, "Ann")]) == [C(30, "ann")]
    api = FakeApi(dict([_search("Bea")]))
    assert rc.first_timers(api, REPO, [C(40, "Bea")]) == [C(40, "Bea")]


def test_one_account_named_in_two_spellings_is_one_contribution() -> None:
    message = (
        "x\n\nCo-authored-by: A <7+Ann@users.noreply.github.com>\n"
        "Co-authored-by: A <7+ann@users.noreply.github.com>"
    )
    answers: dict[tuple[str, str], Any] = {
        ("GET", f"/repos/{REPO}/compare/a...b?per_page=250"): {
            "commits": [{"sha": "s31", "commit": {"message": message}}]
        },
        ("GET", f"/repos/{REPO}/commits/s31/pulls"): [
            {**_pull(31, "owner", "s31"), "body": "fix: g by @ann in #35"}
        ],
        ("GET", "/users/Ann"): {"login": "ann", "type": "User"},
        ("GET", "/users/ann"): {"login": "ann", "type": "User"},
    }
    assert rc.contributions(FakeApi(answers), REPO, "owner", "a", "b") == [C(35, "ann")]


@pytest.mark.parametrize("spellings", [("ann", "Ann"), ("Ann", "ann")])
def test_one_account_in_two_spellings_is_looked_up_once(spellings: tuple[str, str]) -> None:
    message = "x\n\n" + "\n".join(
        f"Co-authored-by: A <7+{s}@users.noreply.github.com>" for s in spellings
    )
    looked_up: list[str] = []

    class CountingApi(FakeApi):
        def __call__(self, method: str, path: str, body: dict[str, Any] | None) -> Any:
            if path.startswith("/users/"):
                looked_up.append(path)
                return {"login": "ann", "type": "User"}
            return super().__call__(method, path, body)

    answers: dict[tuple[str, str], Any] = {
        ("GET", f"/repos/{REPO}/compare/a...b?per_page=250"): {
            "commits": [{"sha": "s31", "commit": {"message": message}}]
        },
        ("GET", f"/repos/{REPO}/commits/s31/pulls"): [
            {**_pull(31, "owner", "s31"), "body": "fix: g by @ann in #35"}
        ],
    }
    assert rc.contributions(CountingApi(answers), REPO, "owner", "a", "b") == [C(35, "ann")]
    assert looked_up == [f"/users/{spellings[0]}"]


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
        ("GET", f"/repos/{REPO}/contents/CHANGELOG.md?ref=v0.2.1"): {
            "sha": "blob2",
            "content": base64.b64encode(
                f"# Changelog\n\n{ENTRY_14}\n## [0.2.0](x)\n".encode()
            ).decode(),
        },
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


def test_a_release_crediting_a_carried_contributor_by_hand_stays_as_is() -> None:
    line = f"* fix a, by [@cara](https://github.com/cara) in [#18]({URL}/issues/18) ([s20](x))"
    item = f"* [@cara](https://github.com/cara) made their first contribution in [PR 18]({URL}/pull/18)"
    notes = f"## [0.3.0](x)\n\n\n### Bug Fixes\n\n{line}\n\n\n### New contributors\n\n{item}\n"
    changelog = f"# Changelog\n\n{notes}\n## [0.2.0](x)\n\n* old fix by @dan in #4\n"
    answers = _carried_range()
    answers |= {
        ("GET", f"/repos/{REPO}/releases?per_page=100"): [
            {"tag_name": "a", "created_at": "2026-01-01T00:00:00Z"},
            {"tag_name": "b", "created_at": "2026-01-02T00:00:00Z"},
        ],
        ("GET", f"/repos/{REPO}/releases/tags/b"): {"id": 6, "body": notes},
        ("GET", f"/repos/{REPO}/contents/CHANGELOG.md?ref=b"): {
            "sha": "blob3",
            "content": base64.b64encode(changelog.encode()).decode(),
        },
    }
    answers |= dict([_search("cara"), _search("dan"), _search("eve", (22, "2026-01-01T00:00:00Z"))])
    api = FakeApi(answers)
    assert rc.run(api, REPO, "b") == 1  # eve's #22 has no line
    [(method, path, body)] = api.sent
    assert (method, path) == ("PATCH", f"/repos/{REPO}/releases/6")
    assert body["body"].endswith(
        f"### New contributors\n\n{item}\n"
        f"* [@eve](https://github.com/eve) made their first contribution in [PR 22]({URL}/pull/22)\n"
    )
    assert line in body["body"]
    answers[("GET", f"/repos/{REPO}/compare/a...b?per_page=250")]["commits"].pop()
    api = FakeApi(answers)
    assert rc.run(api, REPO, "b") == 0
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
