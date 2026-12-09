"""Credit outside contributors in a release's changelog entry.

    release_credits.py --repo OWNER/NAME [--release TAG] [--dry-run]

Without ``--release``: the open release-please PR. Its CHANGELOG.md entry (on the PR's
branch) and its body get, for every merged PR in the release whose author is not the
repository owner or a bot, ``, by @login in #N`` on the line naming that PR, and a
``### New contributors`` section listing each such author whose first contribution to the
repository is in the release. A contribution is also carried: an outside author's closed
PR whose work a merged PR takes over, named by a ``Co-authored-by`` trailer with the
author's GitHub noreply address on the squash commit and credited by the merged PR's own
``by @login in #N`` line. An author an older entry already credits is no first-timer. No
open release PR: nothing to do.

With ``--release TAG``: the same on that GitHub release's notes (the range starts at the
release before it).

Idempotent: lines already crediting their author stay as they are, the section is
rebuilt; an entry in it for an author not found in the release is kept. Exits 1 when an
outside PR of a type the changelog always lists (feat, fix, perf, revert, docs, deps, or
breaking) has no line naming it; other types only warn. Reads the token from
``GH_TOKEN`` or ``GITHUB_TOKEN`` (contents and pull-requests write).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

API = "https://api.github.com"
RELEASE_BRANCH = "release-please--branches--"
SECTION = "### New contributors"
CHANGELOG = "CHANGELOG.md"
# conventional-commit types release-please always gives a changelog line (its default
# changelog sections: release-please-config.json sets none), in any case
LISTED = frozenset({"feat", "fix", "perf", "revert", "docs", "deps"})
_TYPE = re.compile(r"^(?P<type>[a-z]+)(?:\([^)]*\))?(?P<bang>!)?:", re.MULTILINE | re.IGNORECASE)
_OVERRIDE = re.compile(r"BEGIN_COMMIT_OVERRIDE(?P<lines>.*?)END_COMMIT_OVERRIDE", re.DOTALL)
# a GitHub login: ASCII letters, digits and hyphens
_LOGIN = r"[A-Za-z0-9-]+"
_COAUTHOR = re.compile(
    rf"^co-authored-by:[^<\n]*<(?:\d+\+)?(?P<login>{_LOGIN})@users\.noreply\.github\.com>",
    re.MULTILINE | re.IGNORECASE,
)
_ITEM = re.compile(rf"^\* \[@(?P<login>{_LOGIN})\]\(", re.MULTILINE)

# (method, path, body) -> decoded JSON answer
Transport = Callable[[str, str, dict[str, Any] | None], Any]


@dataclass(frozen=True)
class Contribution:
    """A merged PR by an outside author."""

    number: int
    login: str
    listed: bool = True  # its type always gets a changelog line


def listed(title: str, body: str | None) -> bool:
    """Whether release-please always lists the PR: by its override lines, else its title."""
    override = _OVERRIDE.search(body or "")
    text = override["lines"].strip() if override else title
    return any(m["type"].lower() in LISTED or m["bang"] for m in _TYPE.finditer(text))


def http_transport(token: str) -> Transport:
    """The GitHub REST API over urllib, authenticated with ``token``."""

    def call(method: str, path: str, body: dict[str, Any] | None) -> Any:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(  # noqa: S310 - fixed https base
            API + path,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return json.loads(resp.read() or b"null")

    return call


def outside_author(user: dict[str, Any], owner: str) -> bool:
    """A PR author to credit: not the repository owner, not a bot."""
    login = str(user.get("login", ""))
    return (
        bool(login)
        and login.lower() != owner.lower()
        and user.get("type") != "Bot"
        and not login.endswith("[bot]")
    )


def contributions(
    api: Transport, repo: str, owner: str, base: str, head: str
) -> list[Contribution]:
    """Outside authors' PRs merged or carried between ``base`` and ``head``, in commit order.

    A carried PR's number comes from the merged PR's ``by @login in #N``; without one it is
    the merged PR's own, with a ``::warning::``.
    """
    compare = api("GET", f"/repos/{repo}/compare/{base}...{head}?per_page=250", None)
    commits = compare["commits"]
    if compare.get("total_commits", len(commits)) > len(commits):
        raise SystemExit(f"{base}...{head}: more than {len(commits)} commits, not all read")
    found: dict[tuple[int, str], Contribution] = {}
    users: dict[str, dict[str, Any]] = {}
    for commit in commits:
        pulls = api("GET", f"/repos/{repo}/commits/{commit['sha']}/pulls", None)
        merged = [p for p in pulls if p.get("merge_commit_sha") == commit["sha"]]
        for pr in merged[:1]:
            title, body = pr.get("title", ""), pr.get("body")
            if outside_author(pr["user"], owner):
                c = Contribution(pr["number"], pr["user"]["login"], listed(title, body))
                found[c.number, c.login.lower()] = c
            message = (commit.get("commit") or {}).get("message", "")
            text = f"{title}\n{body or ''}\n{message}"
            author = str(pr["user"].get("login", "")).lower()
            for login in dict.fromkeys(m["login"] for m in _COAUTHOR.finditer(message)):
                if login.lower() == author or not outside_author({"login": login}, owner):
                    continue
                key = login.lower()
                if key not in users:
                    users[key] = api("GET", f"/users/{login}", None)
                if not outside_author(users[key], owner):
                    continue
                name = str(users[key].get("login") or login)  # the account's own spelling
                credit = re.search(rf"by @{re.escape(name)} in #(\d+)\b", text, re.IGNORECASE)
                number = int(credit[1]) if credit else pr["number"]
                if not credit:
                    print(
                        f'::warning::carried contribution of @{name} has no "by @{name} in #N"'
                        f" line; credited under #{number}"
                    )
                found[number, key] = Contribution(number, name, listed(title, body))
    return list(found.values())


def first_timers(
    api: Transport, repo: str, release: Sequence[Contribution], history: str = ""
) -> list[Contribution]:
    """The release's contributions that are their author's first contribution to ``repo``.

    That is the author's earliest merged PR when it is in the release, else, for an author
    without a merged PR, the first carried one. ``history`` (the older changelog entries)
    crediting the author rules them out.
    """
    out = []
    for key in dict.fromkeys(c.login.lower() for c in release):
        mine = [c for c in release if c.login.lower() == key]
        login = mine[0].login
        if _credited_in(history, login):
            continue
        query = f"repo:{repo}+type:pr+is:merged+author:{login}"
        items = api("GET", f"/search/issues?q={query}&per_page=100", None)["items"]
        if not items:
            out.append(mine[0])
            continue
        first = min(items, key=_merged_order)["number"]
        # their earliest merged PR, when this release holds it
        out.extend(c for c in mine if c.number == first)
    return out


def _credited_in(text: str, login: str) -> bool:
    """``text`` lists ``login`` as a new contributor or credits them for a PR.

    A PR credit is ``by @login in #N`` or its linked form, alone or in a list.
    """
    item = rf"^\* \[@{re.escape(login)}\]\("
    credit = rf"by (?:{_NAME}(?:, | and ))*{_name(login)} in \[?#\d"
    return any(re.search(p, text, re.MULTILINE | re.IGNORECASE) is not None for p in (item, credit))


def _merged_order(item: dict[str, Any]) -> tuple[str, int]:
    return item["closed_at"], item["number"]


# one credited login, linked or bare
_NAME = rf"(?:\[@{_LOGIN}\]\([^)\s]*\)|@{_LOGIN})"


def _name(login: str) -> str:
    """Pattern of ``login`` credited, linked or bare."""
    return rf"(?:\[@{re.escape(login)}\]\([^)\s]*\)|@{re.escape(login)}(?![\w-]))"


def _credits(line: str, login: str) -> bool:
    """``line`` already credits ``login`` (linked or bare, alone or in a list, any case)."""
    pattern = rf"by (?:{_NAME}(?:, | and ))*{_name(login)}"
    return re.search(pattern, line, re.IGNORECASE) is not None


def _names(logins: Sequence[str]) -> str:
    """``[@a](..)``, ``[@a](..) and [@b](..)``, ``[@a](..), [@b](..) and [@c](..)``."""
    links = [f"[@{login}](https://github.com/{login})" for login in logins]
    return links[0] if len(links) == 1 else f"{', '.join(links[:-1])} and {links[-1]}"


def credit_entry(
    entry: str,
    repo: str,
    release: Sequence[Contribution],
    new: Sequence[Contribution],
    uncredited: list[tuple[int, str]] | None = None,
) -> tuple[str, list[Contribution]]:
    """``entry`` with each outside PR's line credited and the section rebuilt.

    A line names a PR by its ``([#N](url))`` or ``in [#N](url)`` link; the logins it does
    not credit yet get one credit together. A login a named line still lacks (the line
    already credits someone else) is appended to ``uncredited`` as ``(N, login)``. The
    section lists ``new``, then the entries it held for other authors; a section already
    listing exactly those stays as written. Returns the text and the outside PRs no line
    names.
    """
    lines = entry.split("\n")
    missing: list[Contribution] = []
    by_number: dict[int, list[Contribution]] = {}
    for c in release:
        by_number.setdefault(c.number, []).append(c)
    for number, cs in by_number.items():
        ref = re.compile(rf" \(\[#{number}\]\((?P<url>[^)\s]+)\)\)")
        own = (f"([#{number}](", f"in [#{number}](")
        named = [i for i, line in enumerate(lines) if any(o in line for o in own)]
        if not named:
            missing.extend(cs)
        for i in named:
            todo = [c.login for c in cs if not _credits(lines[i], c.login)]
            m = ref.search(lines[i]) if todo else None
            if m:
                credit = f", by {_names(todo)} in [#{number}]({m['url']})"
                lines[i] = lines[i][: m.start()] + credit + lines[i][m.end() :]
            if uncredited is not None:
                uncredited.extend(
                    (number, c.login)
                    for c in cs
                    if not _credits(lines[i], c.login) and (number, c.login) not in uncredited
                )
    credited = "\n".join(lines)
    text, held = _drop_section(credited)
    logins = {c.login.lower() for c in new}
    items = [
        f"* [@{c.login}](https://github.com/{c.login}) made their first contribution in "
        f"[PR {c.number}](https://github.com/{repo}/pull/{c.number})"
        for c in new
    ]
    items += [i for i in held if (m := _ITEM.match(i)) and m["login"].lower() not in logins]
    if items == held:
        return credited, missing
    if items:
        body = text.rstrip("\n")
        tail = text[len(body) :]
        section = "\n".join(items)
        text = f"{body}\n\n\n{SECTION}\n\n{section}{tail}"
    return text, missing


def _drop_section(entry: str) -> tuple[str, list[str]]:
    """``entry`` without its New contributors section (heading to the next ``###`` or the end),
    and the section's ``* `` lines."""
    start = entry.find(f"\n{SECTION}\n")
    if start < 0:
        return entry, []
    nxt = entry.find("\n### ", start + len(SECTION) + 2)
    end = nxt if nxt >= 0 else len(entry)
    held = [line for line in entry[start:end].split("\n") if line.startswith("* ")]
    if nxt >= 0:
        return entry[:start] + entry[nxt:], held
    return entry[:start].rstrip("\n") + entry[len(entry.rstrip("\n")) :], held


def _first_entry(lines: list[str]) -> tuple[int, int] | None:
    """Line range of the first ``## `` entry: up to the next ``## `` or ``---`` line."""
    start = next((i for i, line in enumerate(lines) if line.startswith("## ")), None)
    if start is None:
        return None
    end = next(
        (
            i
            for i in range(start + 1, len(lines))
            if lines[i].startswith("## ") or lines[i] == "---"
        ),
        len(lines),
    )
    return start, end


def apply_to_first_entry(text: str, edit: Callable[[str], str]) -> str:
    """Apply ``edit`` to the first ``## `` entry of ``text``."""
    lines = text.split("\n")
    bounds = _first_entry(lines)
    if bounds is None:
        return text
    start, end = bounds
    entry = "\n".join(lines[start:end])
    return "\n".join([*lines[:start], edit(entry), *lines[end:]])


def older_entries(changelog: str) -> str:
    """``changelog`` after its first ``## `` entry."""
    lines = changelog.split("\n")
    bounds = _first_entry(lines)
    return "" if bounds is None else "\n".join(lines[bounds[1] :])


def _release_pr(api: Transport, repo: str) -> dict[str, Any] | None:
    pulls = api("GET", f"/repos/{repo}/pulls?state=open&per_page=100", None)
    return next(
        (
            p
            for p in pulls
            if p["head"]["ref"].startswith(RELEASE_BRANCH)
            and (p["head"].get("repo") or {}).get("full_name") == repo
        ),
        None,
    )


def _previous_tag(api: Transport, repo: str, tag: str) -> str:
    releases = api("GET", f"/repos/{repo}/releases?per_page=100", None)
    ordered = sorted((r for r in releases if not r.get("draft")), key=lambda r: r["created_at"])
    tags = [r["tag_name"] for r in ordered]
    if tag not in tags or tags.index(tag) == 0:
        raise SystemExit(f"no release before {tag}")
    return str(tags[tags.index(tag) - 1])


def run(api: Transport, repo: str, release_tag: str | None, dry_run: bool = False) -> int:
    """Credit the open release PR (or ``release_tag``'s notes); 0 when every outside PR is named."""
    owner = repo.split("/", maxsplit=1)[0]
    pr: dict[str, Any] | None = None
    if release_tag is None:
        pr = _release_pr(api, repo)
        if pr is None:
            print("no open release PR")
            return 0
        base = api("GET", f"/repos/{repo}/releases/latest", None)["tag_name"]
        head = pr["head"]["ref"]
    else:
        base, head = _previous_tag(api, repo, release_tag), release_tag
    release = contributions(api, repo, owner, base, head)
    f = api("GET", f"/repos/{repo}/contents/{CHANGELOG}?ref={head}", None)
    old = base64.b64decode(f["content"]).decode()
    new = first_timers(api, repo, release, older_entries(old))
    numbers = list(dict.fromkeys(c.number for c in release))
    firsts = list(dict.fromkeys(c.number for c in new))
    print(f"{base}...{head}: outside PRs {numbers}, first contributions {firsts}")
    missing: list[Contribution] = []
    uncredited: list[tuple[int, str]] = []

    def edit(entry: str) -> str:
        text, gaps = credit_entry(entry, repo, release, new, uncredited)
        missing.extend(c for c in gaps if c not in missing)
        return text

    if pr is not None:
        changelog = apply_to_first_entry(old, edit)
        if changelog != old and not dry_run:
            api(
                "PUT",
                f"/repos/{repo}/contents/{CHANGELOG}",
                {
                    "message": "chore: credit outside contributors",
                    "content": base64.b64encode(changelog.encode()).decode(),
                    "sha": f["sha"],
                    "branch": head,
                },
            )
        body = apply_to_first_entry(pr["body"] or "", edit)
        if body != pr["body"] and not dry_run:
            api("PATCH", f"/repos/{repo}/pulls/{pr['number']}", {"body": body})
        print(
            f"PR {pr['number']}: changelog {'updated' if changelog != old else 'as is'}, body {'updated' if body != pr['body'] else 'as is'}"
        )
    else:
        rel = api("GET", f"/repos/{repo}/releases/tags/{release_tag}", None)
        body = apply_to_first_entry(rel["body"] or "", edit)
        if body != rel["body"] and not dry_run:
            api("PATCH", f"/repos/{repo}/releases/{rel['id']}", {"body": body})
        print(f"release {release_tag}: notes {'updated' if body != rel['body'] else 'as is'}")
    for number, login in uncredited:
        print(f"::warning::the line of #{number} credits someone else but not @{login}")
    unlisted = list(dict.fromkeys(c.number for c in missing if not c.listed))
    if unlisted:
        print(
            f"::warning::outside PR(s) {unlisted} have no changelog line (a type the changelog hides?)"
        )
    gaps = list(dict.fromkeys(c.number for c in missing if c.listed))
    if gaps:
        print(f"::error::outside PR(s) {gaps} have no changelog line to credit")
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", required=True, help="OWNER/NAME")
    parser.add_argument(
        "--release",
        metavar="TAG",
        help="credit this GitHub release's notes instead of the release PR",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="print what would change, write nothing"
    )
    args = parser.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        print("GH_TOKEN or GITHUB_TOKEN is not set", file=sys.stderr)
        return 2
    return run(http_transport(token), args.repo, args.release, args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
