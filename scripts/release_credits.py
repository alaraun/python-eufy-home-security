"""Credit outside contributors in a release's changelog entry.

    release_credits.py --repo OWNER/NAME [--release TAG] [--dry-run]

Without ``--release``: the open release-please PR. Its CHANGELOG.md entry (on the PR's
branch) and its body get, for every merged PR in the release whose author is not the
repository owner or a bot, ``, by @login in #N`` on the line naming that PR, and a
``### New contributors`` section listing each such author whose first merged PR to the
repository is in the release. No open release PR: nothing to do.

With ``--release TAG``: the same on that GitHub release's notes (the range starts at the
release before it).

Idempotent: credited lines stay as they are, the section is rebuilt. Exits 1 when an
outside PR has no line to credit (a PR whose override lines name no ``#N``). Reads the
token from ``GH_TOKEN`` or ``GITHUB_TOKEN`` (contents and pull-requests write).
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

# (method, path, body) -> decoded JSON answer
Transport = Callable[[str, str, dict[str, Any] | None], Any]


@dataclass(frozen=True)
class Contribution:
    """A merged PR by an outside author."""

    number: int
    login: str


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
        bool(login) and login != owner and user.get("type") != "Bot" and not login.endswith("[bot]")
    )


def contributions(
    api: Transport, repo: str, owner: str, base: str, head: str
) -> list[Contribution]:
    """Outside authors' PRs merged between ``base`` and ``head``, in commit order."""
    commits = api("GET", f"/repos/{repo}/compare/{base}...{head}?per_page=250", None)["commits"]
    found: dict[int, Contribution] = {}
    for commit in commits:
        pulls = api("GET", f"/repos/{repo}/commits/{commit['sha']}/pulls", None)
        merged = [p for p in pulls if p.get("merge_commit_sha") == commit["sha"]]
        for pr in merged[:1]:
            if outside_author(pr["user"], owner):
                found[pr["number"]] = Contribution(pr["number"], pr["user"]["login"])
    return list(found.values())


def first_timers(api: Transport, repo: str, release: Sequence[Contribution]) -> list[Contribution]:
    """The release's contributions that are their author's first merged PR to ``repo``."""
    numbers = {c.number for c in release}
    out = []
    for login in dict.fromkeys(c.login for c in release):
        query = f"repo:{repo}+type:pr+is:merged+author:{login}"
        items = api("GET", f"/search/issues?q={query}&per_page=100", None)["items"]
        first = min(items, key=lambda i: (i["closed_at"], i["number"]))["number"] if items else None
        if first in numbers:
            out.append(Contribution(first, login))
    return out


def credit_entry(
    entry: str, repo: str, release: Sequence[Contribution], new: Sequence[Contribution]
) -> tuple[str, list[int]]:
    """``entry`` with each outside PR's line credited and the section rebuilt.

    Returns the text and the outside PR numbers no line names.
    """
    lines = entry.split("\n")
    missing = []
    for c in release:
        ref = re.compile(rf" \(\[#{c.number}\]\((?P<url>[^)\s]+)\)\)")
        named = [i for i, line in enumerate(lines) if f"[#{c.number}](" in line]
        if not named:
            missing.append(c.number)
        for i in named:
            lines[i] = ref.sub(
                lambda m, c=c: (
                    f", by [@{c.login}](https://github.com/{c.login}) in [#{c.number}]({m['url']})"
                ),
                lines[i],
            )
    text = _drop_section("\n".join(lines))
    if new:
        body = text.rstrip("\n")
        tail = text[len(body) :] or "\n"
        items = "\n".join(
            f"* [@{c.login}](https://github.com/{c.login}) made their first contribution in "
            f"[PR {c.number}](https://github.com/{repo}/pull/{c.number})"
            for c in new
        )
        text = f"{body}\n\n\n{SECTION}\n\n{items}{tail}"
    return text, missing


def _drop_section(entry: str) -> str:
    """``entry`` without its New contributors section (heading to the next ``###`` or the end)."""
    start = entry.find(f"\n{SECTION}\n")
    if start < 0:
        return entry
    nxt = entry.find("\n### ", start + len(SECTION) + 2)
    if nxt >= 0:
        return entry[:start] + entry[nxt:]
    return entry[:start].rstrip("\n") + entry[len(entry.rstrip("\n")) :]


def apply_to_first_entry(text: str, edit: Callable[[str], str]) -> str:
    """Apply ``edit`` to the first ``## `` entry of ``text``: up to the next ``## `` or ``---`` line."""
    lines = text.split("\n")
    start = next((i for i, line in enumerate(lines) if line.startswith("## ")), None)
    if start is None:
        return text
    end = next(
        (
            i
            for i in range(start + 1, len(lines))
            if lines[i].startswith("## ") or lines[i] == "---"
        ),
        len(lines),
    )
    entry = "\n".join(lines[start:end])
    return "\n".join([*lines[:start], edit(entry), *lines[end:]])


def _release_pr(api: Transport, repo: str) -> dict[str, Any] | None:
    pulls = api("GET", f"/repos/{repo}/pulls?state=open&per_page=100", None)
    return next((p for p in pulls if p["head"]["ref"].startswith(RELEASE_BRANCH)), None)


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
    new = first_timers(api, repo, release)
    print(
        f"{base}...{head}: outside PRs {[c.number for c in release]}, first contributions {[c.number for c in new]}"
    )
    missing: list[int] = []

    def edit(entry: str) -> str:
        text, gaps = credit_entry(entry, repo, release, new)
        missing.extend(n for n in gaps if n not in missing)
        return text

    if pr is not None:
        f = api("GET", f"/repos/{repo}/contents/{CHANGELOG}?ref={head}", None)
        old = base64.b64decode(f["content"]).decode()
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
    if missing:
        print(f"::error::outside PR(s) {missing} have no changelog line to credit")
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
