#!/usr/bin/env python3
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Выбрать сверку с краем по путям отправляемых веток (kaname#822)."""

import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github" / "scripts"))
import affected


EDGE_JOBS = {"ci.yml:catalogparity", "ci.yml:authzartifacts"}
BRANCH_PREFIX = "refs/heads/"


def run(argv, timeout):
    try:
        return subprocess.run(argv, capture_output=True, text=True, errors="surrogateescape", timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", f"истёк срок {timeout} с")
    except OSError as exc:
        return subprocess.CompletedProcess(argv, 127, "", str(exc))


def git(*args):
    return run(["git", *args], timeout=60)


def git_value(*args):
    result = git(*args)
    return result.stdout.strip() if result.returncode == 0 else ""


def fetched_tip(remote, branch):
    return git_value("rev-parse", f"refs/remotes/{remote}/{branch}^{{commit}}")


def refresh(remote, branch):
    result = git("fetch", "-q", "--no-tags", remote,
                 f"+{BRANCH_PREFIX}{branch}:refs/remotes/{remote}/{branch}")
    if result.returncode:
        print(f"fetch {remote}/{branch} не удался: {result.stderr.strip()} — судится сохранённая ссылка",
              file=sys.stderr)


def open_pulls(repo, *filters, fields, limit):
    result = run(["gh", "pr", "list", "--repo", repo, "--state", "open", *filters,
                  "--json", fields, "--limit", str(limit)], timeout=30)
    if result.returncode == 0:
        try:
            data = json.loads(result.stdout)
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass
    print(f"запросы {repo} ({' '.join(filters)}) не прочитаны: {result.stderr.strip()}", file=sys.stderr)
    return None


def pushed_branches(payload):
    lines = [line.split() for line in payload.splitlines() if line.strip()]
    if not lines:
        tip = git_value("rev-parse", "HEAD")
        if not tip:
            raise ValueError("HEAD не установлен")
        return [(git_value("symbolic-ref", "-q", "--short", "HEAD") or "HEAD", tip)]
    if any(len(line) != 4 for line in lines):
        raise ValueError("Git передал неполное описание отправки")
    return [(dest.removeprefix(BRANCH_PREFIX), tip) for _, tip, dest, _ in lines
            if dest.startswith(BRANCH_PREFIX) and tip.strip("0")]


def closest_base(remote, tip, candidates):
    closest = None
    for branch in candidates:
        sha = fetched_tip(remote, branch)
        if not sha:
            continue
        distance = git_value("rev-list", "--count", tip, "^" + sha)
        if distance.isdigit() and (closest is None or int(distance) < closest[0]):
            closest = (int(distance), branch, sha)
    return closest[1:] if closest else ("", "")


def touched_paths(remote, branches):
    if not branches:
        return []
    url = git_value("config", "--get", f"remote.{remote}.url")
    match = re.fullmatch(r"(?:https?://|ssh://(?:[^@/]+@)?|[^@/]+@)github\.com[:/]([\w.-]+)/([\w.-]+?)(?:\.git)?/?", url)
    repo = "/".join(match.groups()) if match else None
    epics = open_pulls(repo, "--base", "main", fields="headRefName", limit=200) if repo else None
    epic_names = sorted({item["headRefName"] for item in epics or []
                         if re.fullmatch(r"[0-9]+", item.get("headRefName", ""))})
    if url:
        refresh(remote, "main")

    paths = set()
    for branch, tip in branches:
        pulls = open_pulls(repo, "--head", branch, fields="baseRefName", limit=5) if epics is not None else None
        if pulls and len(pulls) == 1:
            base = pulls[0]["baseRefName"]
            if base != "main":
                refresh(remote, base)
            base_sha = fetched_tip(remote, base)
        else:
            base, base_sha = closest_base(remote, tip, ["main", *[n for n in epic_names if n != branch]])
        if base_sha:
            result = git("diff", "--name-only", "--no-renames", "-z", f"{base_sha}...{tip}", "--")
        else:
            result = git("ls-tree", "-r", "--name-only", "-z", tip)
        if result.returncode:
            raise ValueError(f"пути ветки {branch} не прочитаны: {result.stderr.strip()}")
        print(f"ветка {branch} @ {tip[:12]} · база {base or '—'} @ {base_sha[:12] or '—'}")
        paths.update(path for path in result.stdout.split("\0") if path)
    return sorted(paths)


def main(remote):
    try:
        branches = pushed_branches(sys.stdin.read())
        selection = affected.select(affected.load_map(), touched_paths(remote, branches))
    except (affected.MapError, OSError, ValueError, KeyError) as exc:
        print(f"выбор сверки с краем не исполнен: {exc}", file=sys.stderr)
        return 2
    selected = EDGE_JOBS.intersection(selection.jobs)
    if selected:
        print(f"сверка с краем: выбраны {', '.join(sorted(selected))}")
        return 0
    print("сверка с краем: изменения не выбирают catalogparity или authzartifacts")
    return 4


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
