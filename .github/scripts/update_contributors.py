#!/usr/bin/env python3
"""Update fork-only contributors list and clickable avatar widget in README.md."""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
import urllib.request
from pathlib import Path

REPO = os.environ.get("REPO", "lucasapolinarioo/zapfast-plus")
TOKEN = os.environ.get("GH_TOKEN", "")
OWNER = REPO.split("/")[0]
ROOT = Path(__file__).resolve().parents[2]
README_PATH = ROOT / "README.md"
AVATARS_DIR = ROOT / ".github" / "contributors"

AVATAR_SIZE = 64


def github_get_json(url: str):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "zapfast-plus-contributors",
    }
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_avatar_data_uri(avatar_url: str, login: str) -> str:
    sep = "&" if "?" in avatar_url else "?"
    url = (
        f"{avatar_url}{sep}s=128"
        if avatar_url
        else f"https://github.com/{login}.png?size=128"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "zapfast-plus-contributors"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content_type = resp.headers.get("Content-Type", "image/png").split(";")[0].strip()
        raw = resp.read()
    b64 = base64.b64encode(raw).decode("ascii")
    return f"data:{content_type};base64,{b64}"


def collect_fork_contributors():
    pulls = []
    page = 1
    while True:
        url = f"https://api.github.com/repos/{REPO}/pulls?state=closed&per_page=100&page={page}"
        batch = github_get_json(url)
        if not batch:
            break
        pulls.extend(batch)
        if len(batch) < 100:
            break
        page += 1

    owner_info = github_get_json(f"https://api.github.com/users/{OWNER}")
    contributors = [
        {
            "login": owner_info.get("login", OWNER),
            "avatar_url": owner_info.get("avatar_url", ""),
        }
    ]
    seen = {OWNER.lower()}
    by_user = {}

    for pr in sorted(pulls, key=lambda p: p.get("number", 0)):
        if not pr.get("merged_at"):
            continue
        user = pr.get("user") or {}
        login = user.get("login") or ""
        if not login or user.get("type") == "Bot" or login.endswith("[bot]"):
            continue
        if login.lower() != OWNER.lower():
            by_user.setdefault(login, []).append((pr["number"], pr["html_url"]))
        if login.lower() not in seen:
            seen.add(login.lower())
            contributors.append(
                {
                    "login": login,
                    "avatar_url": user.get("avatar_url", ""),
                }
            )

    return contributors, by_user


def build_avatar_svg(login: str, avatar_url: str) -> str:
    radius = AVATAR_SIZE / 2
    data_uri = fetch_avatar_data_uri(avatar_url, login)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{AVATAR_SIZE}" height="{AVATAR_SIZE}" '
        f'viewBox="0 0 {AVATAR_SIZE} {AVATAR_SIZE}" role="img" aria-label="@{login}">\n'
        f'  <defs>\n'
        f'    <clipPath id="avatar-clip"><circle cx="{radius:.1f}" cy="{radius:.1f}" r="{radius:.1f}"/></clipPath>\n'
        f'  </defs>\n'
        f'  <title>@{login}</title>\n'
        f'  <image href="{data_uri}" x="0" y="0" width="{AVATAR_SIZE}" height="{AVATAR_SIZE}" '
        f'clip-path="url(#avatar-clip)" preserveAspectRatio="xMidYMid slice"/>\n'
        f'  <circle cx="{radius:.1f}" cy="{radius:.1f}" r="{radius - 0.75:.2f}" '
        f'fill="none" stroke="rgba(128,128,128,0.28)" stroke-width="1.5"/>\n'
        f'</svg>\n'
    )


def replace_block(text: str, start_tag: str, end_tag: str, body_lines: list[str]) -> str:
    if start_tag not in text or end_tag not in text:
        raise SystemExit(f"Markers missing from README.md: {start_tag}")
    updated_block = "\n".join([start_tag, *body_lines, end_tag])
    return re.sub(
        re.escape(start_tag) + r".*?" + re.escape(end_tag),
        updated_block,
        text,
        flags=re.S,
    )


def update_readme(
    contributors: list[dict[str, str]],
    by_user: dict[str, list[tuple[int, str]]],
) -> None:
    readme = README_PATH.read_text(encoding="utf-8")

    list_lines = []
    for login, prs in by_user.items():
        if login == "9M2PJU" and prs[0][0] == 1:
            extra = ""
            if len(prs) > 1:
                extra = ", " + ", ".join(f"[PR #{n}]({u})" for n, u in prs[1:])
            list_lines.append(
                f"- **[9M2PJU](https://github.com/9M2PJU)**: Arch Linux AUR packaging (`zapfast-plus`, `zapfast-plus-bin`, `zapfast-plus-git`, [PR #1](https://github.com/lucasapolinarioo/zapfast-plus/pull/1){extra})"
            )
        else:
            pr_links = ", ".join(f"[PR #{n}]({u})" for n, u in prs)
            list_lines.append(f"- **[{login}](https://github.com/{login})**: {pr_links}")

    widget_lines = []
    for person in contributors:
        login = person["login"]
        query = urllib.parse.quote(f"is:pr is:merged author:{login}", safe=":+")
        href = f"https://github.com/{REPO}/pulls?q={query}"
        widget_lines.append(
            f'<a href="{href}" title="@{login}">'
            f'<img src=".github/contributors/{login}.svg" width="{AVATAR_SIZE}" height="{AVATAR_SIZE}" alt="@{login}" />'
            f"</a>"
        )

    new_readme = replace_block(
        readme,
        "<!-- FORK-CONTRIBUTORS:START -->",
        "<!-- FORK-CONTRIBUTORS:END -->",
        list_lines,
    )
    new_readme = replace_block(
        new_readme,
        "<!-- FORK-CONTRIBUTORS-WIDGET:START -->",
        "<!-- FORK-CONTRIBUTORS-WIDGET:END -->",
        widget_lines,
    )
    if new_readme != readme:
        README_PATH.write_text(new_readme, encoding="utf-8")


def main() -> None:
    contributors, by_user = collect_fork_contributors()
    AVATARS_DIR.mkdir(parents=True, exist_ok=True)
    expected_files = set()
    for person in contributors:
        login = person["login"]
        svg_file = AVATARS_DIR / f"{login}.svg"
        expected_files.add(svg_file.name)
        svg_file.write_text(
            build_avatar_svg(login, person["avatar_url"]),
            encoding="utf-8",
        )
    for existing in AVATARS_DIR.glob("*.svg"):
        if existing.name not in expected_files:
            existing.unlink()

    update_readme(contributors, by_user)
    print(
        f"Updated README.md and {len(contributors)} avatar SVGs in {AVATARS_DIR.relative_to(ROOT)}."
    )


if __name__ == "__main__":
    main()
