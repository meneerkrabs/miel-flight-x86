#!/usr/bin/env python3
"""Durable follow-up for the flight CI track: one native probe per new branch head, then a report.

Dispatches the native Windows probe only when the branch head has no run yet and nothing
is queued or running, so repeated ticks never cause duplicate runs. The web comparison is
push-triggered on master and is never dispatched here. Output is a short Dutch summary of
run links, verdicts and blockers for the periodic report; nothing is uploaded.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci"))
from flight_ci_report import DEFAULT_OUT, NATIVE_WORKFLOW, REPO, WEB_WORKFLOW, gh, latest  # noqa: E402

BRANCH = "ci/native-evidence"
# The other QA track's paired workflow calls the native probe too.
PAIRED_WORKFLOW = "parity-diff.yml"


def head_sha() -> str:
    return json.loads(gh("api", "repos/%s/git/ref/heads/%s" % (REPO, BRANCH)))["object"]["sha"]


def native_runs() -> list:
    return json.loads(
        gh(
            "run", "list", "--repo", REPO, "--workflow", NATIVE_WORKFLOW, "--limit", "20",
            "--json", "databaseId,headSha,status,conclusion,createdAt,url",
        )
    )


def paired_active() -> list:
    runs = json.loads(
        gh("run", "list", "--repo", REPO, "--workflow", PAIRED_WORKFLOW, "--limit", "5", "--json", "databaseId,status")
    )
    return [r for r in runs if r["status"] in ("queued", "in_progress")]


def dispatch_once() -> str:
    head = head_sha()
    runs = native_runs()
    active = [r for r in runs if r["status"] in ("queued", "in_progress")]
    if active:
        return "Native: run %s is al bezig (%s); geen nieuwe run gestart." % (
            active[0]["databaseId"], active[0]["status"])
    paired = paired_active()
    if paired:
        return "Native: gepaarde run %s is al bezig en bevat de native probe; geen nieuwe run gestart." % paired[0]["databaseId"]
    mine = [r for r in runs if r["headSha"] == head]
    if mine:
        newest = mine[0]
        return "Native: head %s heeft al run %s (%s); geen dubbele run." % (
            head[:7], newest["databaseId"], newest["conclusion"] or newest["status"])
    out = subprocess.run(
        ["gh", "workflow", "run", NATIVE_WORKFLOW, "--repo", REPO, "--ref", BRANCH],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    return "Native: nieuwe run gestart voor head %s (%s)." % (head[:7], out or "gequeued")


def summarize(report: Path) -> list:
    """Run links, explicit verdicts and the blocker list from the latest report."""
    if not report.is_file():
        return ["Geen rapport beschikbaar."]
    text = report.read_text(encoding="utf-8")
    head, _, tail = text.partition("## Blokkades")
    keep = [line for line in head.splitlines() if line.startswith(("- Run:", "- **", "### Opname", "- Oordeel:", "- Native zoekscan"))
            or (line.startswith("| ") and "**AFWIJKING**" in line)]
    blockers = []
    for line in tail.splitlines():
        if line.startswith("- "):
            blockers.append(line)
        elif blockers:
            break
    return keep + ["## Blokkades"] + blockers


def main() -> None:
    print(dispatch_once())
    web = latest(WEB_WORKFLOW, "master")
    if web:
        print("Web (master): laatste run %s %s %s" % (web["databaseId"], web["conclusion"], web["url"]))
    else:
        print("Web (master): geen voltooide run.")
    subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools/miel_vliegt/flight_ci_report.py"), "--out", str(DEFAULT_OUT)],
        capture_output=True, text=True, check=True,
    )
    print("Rapport: %s" % (DEFAULT_OUT / "latest.md"))
    for line in summarize(DEFAULT_OUT / "latest.md"):
        print(line)


if __name__ == "__main__":
    main()
