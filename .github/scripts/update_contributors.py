#!/usr/bin/env python3
"""Update fork-only contributors list and avatar widget SVG in README.md."""

from __future__ import annotations

import base64
import json
import math
import os
import re
import urllib.request
from pathlib import Path

REPO = os.environ.get("REPO", "lucasapolinarioo/zapfast-plus")
TOKEN = os.environ.get("GH_TOKEN", "")
OWNER = REPO.split("/")[0]
ROOT = Path(__file__).resolve().parents[2]
README_PATH = ROOT / "README.md"
SVG_PATH = ROOT / ".github" / "contributors.svg"

AVATAR_SIZE = 64
GAP = 12
PADDING = 8
COLUMNS = 12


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
    url = f"{avatar_url}{sep}s=128" if avatar_url else f"https://github.com/{login}.png?size=128"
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


def build_svg(contributors: list[dict[str, str]]) -> str:
    count = max(len(contributors), 1)
    cols = min(count, COLUMNS)
    rows = math.ceil(count / COLUMNS)
    width = PADDING * 2 + cols * AVATAR_SIZE + max(cols - 1, 0) * GAP
    height = PADDING * 2 + rows * AVATAR_SIZE + max(rows - 1, 0) * GAP
    radius = AVATAR_SIZE / 2

    defs = []
    items = []
    for idx, person in enumerate(contributors):
        col = idx % COLUMNS
        row = idx // COLUMNS
        x = PADDING + col * (AVATAR_SIZE + GAP)
        y = PADDING + row * (AVATAR_SIZE + GAP)
        cx = x + radius
        cy = y + radius
        clip_id = f"avatar-clip-{idx}"
        login = person["login"]
        data_uri = fetch_avatar_data_uri(person["avatar_url"], login)

        defs.append(
            f'    <clipPath id="{clip_id}"><circle cx="{cx:.1f}" cy="{cy:.1f}" r="{radius:.1f}"/></clipPath>'
        )
        items.append(
            f'  <g>\n'
            f'    <title>@{login}</title>\n'
            f'    <image href="{data_uri}" x="{x}" y="{y}" width="{AVATAR_SIZE}" height="{AVATAR_SIZE}" clip-path="url(#{clip_id})" preserveAspectRatio="xMidYMid slice"/>\n'
            f'    <circle cx="{cx:.1f}" cy="{cy:.1f}" r="{radius - 0.75:.2f}" fill="none" stroke="rgba(128,128,128,0.28)" stroke-width="1.5"/>\n'
            f'  </g>'
        )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="ZapFast Plus fork contributors">\n'
        f'  <defs>\n'
        + "\n".join(defs)
        + "\n  </defs>\n"
        + "\n".join(items)
        + "\n</svg>\n"
    )


def update_readme(by_user: dict[str, list[tuple[int, str]]]) -> None:
    readme = README_PATH.read_text(encoding="utf-8")
    start_tag = "<!-- FORK-CONTRIBUTORS:START -->"
    end_tag = "<!-- FORK-CONTRIBUTORS:END -->"
    if start_tag not in readme or end_tag not in readme:
        raise SystemExit("Contributor markers missing from README.md")

    lines = [start_tag]
    for login, prs in by_user.items():
        if login == "9M2PJU" and prs[0][0] == 1:
            extra = ""
            if len(prs) > 1:
                extra = ", " + ", ".join(f"[PR #{n}]({u})" for n, u in prs[1:])
            lines.append(
                f"- **[9M2PJU](https://github.com/9M2PJU)**: Arch Linux AUR packaging (`zapfast-plus`, `zapfast-plus-bin`, `zapfast-plus-git`, [PR #1](https://github.com/lucasapolinarioo/zapfast-plus/pull/1){extra})"
            )
        else:
            pr_links = ", ".join(f"[PR #{n}]({u})" for n, u in prs)
            lines.append(f"- **[{login}](https://github.com/{login})**: {pr_links}")
    lines.append(end_tag)

    updated_block = "\n".join(lines)
    new_readme = re.sub(
        re.escape(start_tag) + r".*?" + re.escape(end_tag),
        updated_block,
        readme,
        flags=re.S,
    )
    if new_readme != readme:
        README_PATH.write_text(new_readme, encoding="utf-8")


def main() -> None:
    contributors, by_user = collect_fork_contributors()
    update_readme(by_user)
    SVG_PATH.parent.mkdir(parents=True, exist_ok=True)
    SVG_PATH.write_text(build_svg(contributors), encoding="utf-8")
    print(f"Updated README.md and {SVG_PATH.relative_to(ROOT)} with {len(contributors)} fork contributors.")


if __name__ == "__main__":
    main()
