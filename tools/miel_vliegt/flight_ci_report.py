#!/usr/bin/env python3
"""Private progress report from numbers already published by the flight CI runs.

Fetches the native (Windows) and web (mielmonteur.nl) job logs with gh, keeps only
the published counts and timelines, aligns them and writes a Dutch report that
states an explicit verdict per check: OVEREEN, AFWIJKING or ONBESLIST. Nothing is
uploaded; the report stays on this machine.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci"))

from flight_ci_compare import (  # noqa: E402
    hotspot_verdict,
    layout_summary,
    matches,
    parse_native,
    parse_web,
    reaction,
    screen_verdict,
    similarity,
    split_jobs,
    telemetry_summary,
    tour_verdict,
)

REPO = "meneerkrabs/miel-flight-x86"
NATIVE_WORKFLOW = "native-flight-windows-readiness.yml"
WEB_WORKFLOW = "flight-beta.yml"
DEFAULT_OUT = Path.home() / "projects/miel-usage.0I0BbjWW/flight-ci-reports"


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout


def meta(run_id: int) -> dict:
    return json.loads(
        gh(
            "run", "view", str(run_id), "--repo", REPO, "--json",
            "databaseId,headSha,headBranch,event,status,conclusion,createdAt,url,workflowName",
        )
    )


def log(run_id: int) -> str:
    return gh("run", "view", str(run_id), "--repo", REPO, "--log")


def latest(workflow: str, branch: str) -> dict | None:
    """Last completed run on a branch; successful runs win over failed ones."""
    runs = json.loads(
        gh(
            "run", "list", "--repo", REPO, "--workflow", workflow, "--limit", "15",
            "--json", "databaseId,headBranch,status,conclusion,createdAt,headSha,url",
        )
    )
    done = [run for run in runs if run["status"] == "completed" and run["headBranch"] == branch]
    for run in done:
        if run["conclusion"] == "success":
            return run
    return done[0] if done else None


def top(counts: dict, n: int = 3) -> str:
    items = sorted(counts.items(), key=lambda kv: -kv[1])[:n]
    return ", ".join("%s %d" % (k, v) for k, v in items if v)


def verdict_line(name: str, verdict: dict) -> str:
    return "- **%s**: %s — %s" % (name, verdict["status"], verdict["detail"])


def native_section(native: dict | None, info: dict | None) -> tuple[list[str], list[str]]:
    lines, blockers = [], []
    lines.append("## Native origineel (tijdelijke Windows-runner)")
    if not info:
        blockers.append("Geen voltooide native-run gevonden.")
        lines.append("_Geen run._")
        return lines, blockers
    lines.append("- Run: %s (`%s`, %s, %s/%s)" % (info["url"], info["headSha"][:7], info["headBranch"], info["status"], info["conclusion"]))
    if not native:
        blockers.append("Native-run %s publiceerde geen resultaat-JSON (zie log)." % info["databaseId"])
        lines.append("_Geen resultaat-JSON in het log._")
        return lines, blockers
    observation = native.get("observation") or {}
    lines.append("- Status: %s; venster %sx%s; renderer-keuze Hardware: %s; audio-uitgangen: %s; dialogs na start: %s"
                 % (native.get("status"), observation.get("client_width"), observation.get("client_height"),
                    observation.get("hardware_selected"), native.get("audio_outputs"), observation.get("dialogs")))
    lines.append("- Naam ingetypt + Enter: %s" % observation.get("login_submitted"))
    rows = observation.get("timeline") or []
    lines.append("")
    lines.append("| moment | label | scene | delta | distinct | top-3 klassen |")
    lines.append("|---|---|---|---|---|---|")
    for index, snap in enumerate(rows):
        ambient = rows[index - 1]["delta"] if index else 0
        lines.append("| %d | %s | %s | %d | %d | %s |" % (
            index, snap.get("label"), snap.get("scene"), snap.get("delta") or 0, snap.get("distinct") or 0, top(snap.get("classes") or {})))
    probes = observation.get("pointer_probes") or []
    if probes:
        lines.append("")
        lines.append("| invoer | bezorging | delta | reactie | top-3 klassen erna |")
        lines.append("|---|---|---|---|---|")
        by_label = {snap.get("label"): snap for snap in rows}
        for index, probe in enumerate(probes):
            after = by_label.get(probe["label"])
            classes = after.get("classes") if after else {}
            where = "(%d,%d)" % (probe.get("x") or 0, probe.get("y") or 0) if probe.get("x") is not None else ""
            lines.append("| %s %s | %s | %d | %s | %s |" % (
                probe.get("label"), where, probe.get("delivery"),
                probe.get("delta") or 0, "ja" if probe.get("reacted") else "nee", top(classes)))
    else:
        blockers.append("Geen pointermetingen: het login-scherm is niet herkend of de invoer had geen focus.")
    if not observation.get("login_submitted"):
        blockers.append("Naamkeuze is niet uitgevoerd (login-scherm niet als blauw herkend of focus ontbrak).")
    return lines, blockers


def web_section(jobs: dict[str, dict], info: dict | None) -> tuple[list[str], list[str], dict, list]:
    lines, blockers = [], []
    features = {}
    hotspots = []
    lines.append("## Web (mielmonteur.nl, bestaande webworkflow)")
    if not info:
        blockers.append("Geen voltooide web-run gevonden.")
        return lines, blockers, features, hotspots
    lines.append("- Run: %s (`%s`, %s, %s/%s)" % (info["url"], info["headSha"][:7], info["headBranch"], info["status"], info["conclusion"]))
    for name in sorted(jobs):
        web = jobs[name]
        if not web["features"] and not web["failed_at"]:
            lines.append("")
            lines.append("### %s" % name)
            if web.get("stages"):
                lines.append("- Job draaide (%d stages) maar publiceerde geen kleurkenmerken: script vóór deze meting." % web["stages"])
            else:
                blockers.append("Web %s heeft geen metingen: de job is niet gestart (environment-weigering of geannuleerd)." % name)
                lines.append("- **Geen metingen**: job niet gestart (environment `miel-beta` weigert deze branche of job geannuleerd).")
            continue
        lines.append("")
        lines.append("### %s" % name)
        if web["failed_at"]:
            blockers.append("Web %s faalde bij stage '%s'." % (name, web["failed_at"]))
            lines.append("- **Gefaald bij stage `%s`**" % web["failed_at"])
        for missed in web.get("missed_transitions", []):
            blockers.append("Web %s: hangarovergang gemist: %s." % (name, missed))
            lines.append("- **Overgang gemist**: %s" % missed)
        for label, counts in web["features"].items():
            features["%s:%s" % (name, label)] = counts
            lines.append("- Kenmerken `%s`: %s" % (label, top(counts, 4)))
        for label, lay in web["layouts"].items():
            lines.append("- Layout `%s`: `%s`" % (label, json.dumps(layout_summary(lay), sort_keys=True)))
        for label, spr in web["sprites"].items():
            compact = {k: (v if not isinstance(v, list) else v[:24]) for k, v in spr.items()}
            lines.append("- Sprites `%s`: `%s`" % (label, json.dumps(compact, sort_keys=True)))
        for h in web["hotspots"]:
            lines.append("- Hotspot %s (%d,%d): %s -> %s" % (h["label"], h["x"], h["y"], h["before"], h["after"]))
        for phase, values in web["sub_numeric"].items():
            lines.append("- Numerieke vluchttoestand (%s): `%s`" % (phase, json.dumps(values, sort_keys=True)))
        if web["flight_numeric"]:
            lines.append("- Numerieke toestand vlucht: `%s`" % json.dumps(web["flight_numeric"], sort_keys=True))
        if web["airborne"]:
            lines.append("- %s" % web["airborne"])
        if web["state"]:
            lines.append("- Toestand na script: `%s`" % json.dumps(web["state"]))
        summary = telemetry_summary(web["telemetry"])
        if summary:
            lines.append("- Telemetrie: `%s`" % json.dumps(summary, sort_keys=True))
        if len(web["hotspots"]) > len(hotspots):
            hotspots = web["hotspots"]
    return lines, blockers, features, hotspots


def compare_section(native: dict | None, features: dict, hotspots: list | None = None) -> tuple[list[str], list[str]]:
    lines, blockers = [], []
    lines.append("## Vergelijking native vs web")
    lines.append("")
    if not native or not features:
        blockers.append("Vergelijking onbeslist: native-resultaat of web-kenmerken ontbreken.")
    rows = (native or {}).get("observation", {}).get("timeline") or []
    if rows and features:
        lines.append("| native moment | beste web-overeenkomsten (cosinus) |")
        lines.append("|---|---|")
        for snap in rows:
            ranked = matches(snap.get("classes") or {}, features)[:3]
            lines.append("| %s | %s |" % (snap.get("label"), "; ".join("%s %.3f" % (l, s) for l, s in ranked)))
    settled = [r for r in rows if str(r.get("label", "")).startswith("t")]
    # One feature vector per web label: the airborne job visits every view, so prefer it.
    flat = {}
    for key in sorted(features, key=lambda k: (":airborne)" not in k, k)):
        flat[key.split(":", 1)[1]] = features[key]
    lines.append("")
    lines.append("### Hangarherkenning na naamkeuze")
    if settled and flat:
        last = settled[-1]
        for expect in ("hangar_inside_entry", "hangar_outside_103_201"):
            verdict = screen_verdict(last.get("classes"), flat, expect)
            lines.append(verdict_line("scherm na inloggen = web %s" % expect, verdict))
            if expect == "hangar_outside_103_201" and verdict["status"] != "OVEREEN":
                blockers.append("Het native scherm na de naamkeuze komt niet overeen met een gemeten web-scherm (%s)." % verdict["detail"])
    else:
        lines.append("- **Hangarherkenning**: ONBESLIST — geen rustende native meting of geen web-hangarkenmerken.")
        blockers.append("Hangarherkenning onbeslist: metingen ontbreken.")
    lines.append("")
    lines.append("### Selectie en slepen (rondleiding met de pointerposities van de web)")
    by_label = {snap.get("label"): snap for snap in rows}
    settled_rows = [r for r in rows if str(r.get("label", "")).startswith("t")]
    previous = settled_rows[-1] if settled_rows else None
    for probe in ((native or {}).get("observation", {}).get("pointer_probes") or []):
        label = probe["label"]
        after = by_label.get(label)
        if label.startswith("grid") or after is None:
            continue
        verdict = tour_verdict(label, after, previous, flat)
        lines.append(verdict_line("%s (%d,%d)" % (label, probe.get("x") or 0, probe.get("y") or 0), verdict))
        if label == "door_400_240" and verdict["status"] != "OVEREEN":
            blockers.append("De deurklik opent native geen met de web overeenkomende binnenkijker (%s)." % verdict["detail"])
        if label == "shelf_xy" and verdict["status"] != "OVEREEN":
            blockers.append("De plankenstand (selectie) is native nog niet overeenkomstig bewezen (%s)." % verdict["detail"])
        previous = after
    grid = [p for p in ((native or {}).get("observation", {}).get("pointer_probes") or []) if p["label"].startswith("grid")]
    if hotspots:
        lines.append("")
        lines.append("### Hotspots: gelijke klik, gelijke reactie?")
        lines.append("")
        lines.append("| web klik | web reactie | native reactie | oordeel |")
        lines.append("|---|---|---|---|")
        probes = {p.get("label"): p for p in ((native or {}).get("observation", {}).get("pointer_probes") or [])}
        order = [r.get("label") for r in rows]
        for h in hotspots:
            label = {"door": "door_%d_%d" % (h["x"], h["y"]), "shelf": ("shelf_xy" if (h["x"], h["y"]) == (197, 216) else "shelf_%d_%d" % (h["x"], h["y"]))}.get(h["label"], h["label"])
            label = {(103, 201): "outside_xy", (400, 240): "door_400_240", (454, 168): "door_454_168"}.get((h["x"], h["y"]), label)
            probe = probes.get(label)
            index = order.index(label) if label in order else None
            before = rows[index - 1] if index else None
            verdict = hotspot_verdict(h, probe, by_label.get(label), flat, before)
            native_txt = "niet gemeten op dit punt" if not probe else ("delta %d%s" % (probe.get("delta") or 0, "" if probe.get("reacted") else " (geen reactie)"))
            lines.append("| %s (%d,%d) | %s -> %s | %s | **%s** — %s |" % (
                h["label"], h["x"], h["y"], h["before"], h["after"], native_txt, verdict["status"], verdict["detail"]))
    if grid:
        lines.append("")
        lines.append("Reactiekaart (delta per klik; * = reactie boven ambient+38):")
        xs = sorted({p["x"] for p in grid})
        ys = sorted({p["y"] for p in grid})
        lines.append("| y \\ x | " + " | ".join(str(x) for x in xs) + " |")
        lines.append("|---|" + "---|" * len(xs))
        for y in ys:
            cells = ["%d%s" % (p.get("delta") or 0, "*" if p.get("reacted") else "") for p in grid if p["y"] == y]
            lines.append("| %d | %s |" % (y, " | ".join(cells)))
    lines.append("")
    lines.append("### Vlucht, fysica, snelheid, hoogte, brandstof, besturing, botsing, landing, camera, missies")
    lines.append("- **Web**: telemetrie van het vaste script gepubliceerd (zie web-sectie). Alleen web; geen native tegenhanger.")
    lines.append("- **Native**: ONBESLIST — geen opstijging gemeten; het vliegtuig is native nog niet gemonteerd via spelersinvoer.")
    lines.append("- **Gelijke routes**: ONBESLIST — geen gepaarde routes.")
    blockers.append("Geen native vlucht: montage/slepen in de hangar is nog niet bereikt via gewone invoer.")
    return lines, blockers


def build(native_id: int | None, web_id: int | None) -> tuple[str, dict]:
    native_info = meta(native_id) if native_id else None
    web_info = meta(web_id) if web_id else None
    native = parse_native(log(native_id)) if native_id else None
    jobs = {name: parse_web(text) for name, text in split_jobs(log(web_id)).items() if name.startswith("web-contract")} if web_id else {}
    now = dt.datetime.now(dt.timezone.utc).astimezone()
    out = ["# Miel flight CI — voortgangsrapport ( privé, alleen op deze mini )",
           "",
           "- Gegenereerd: %s" % now.strftime("%Y-%m-%d %H:%M %Z"),
           "- Repo: %s (publiek); tijdelijke GitHub-runners, geen eigen runners." % REPO,
           "- Beleid: alleen gepubliceerde telwaarden; geen pixels, logs of privégegevens; expliciet onbeslist bij ontbrekend bewijs.",
           ""]
    blockers = []
    native_lines, native_blockers = native_section(native, native_info)
    web_lines, web_blockers, features, hotspots = web_section(jobs, web_info)
    compare_lines, compare_blockers = compare_section(native, features, hotspots)
    blockers += native_blockers + web_blockers + compare_blockers
    out += native_lines + [""] + web_lines + [""] + compare_lines
    out += ["", "## Blokkades", ""] + ["- " + b for b in blockers]
    data = {
        "generated": now.isoformat(),
        "native": {"run": native_info, "result": native},
        "web": {"run": web_info, "jobs": jobs},
        "blockers": blockers,
    }
    return "\n".join(out) + "\n", data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=int, help="native run id (default: laatste voltooide)")
    parser.add_argument("--web", type=int, help="web run id (default: laatste voltooide)")
    parser.add_argument("--native-branch", default="ci/native-evidence")
    parser.add_argument("--web-branch", default="master", help="web-secrets draaien alleen op master")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    native = args.native or (latest(NATIVE_WORKFLOW, args.native_branch) or {}).get("databaseId")
    web = args.web or (latest(WEB_WORKFLOW, args.web_branch) or {}).get("databaseId")
    text, data = build(native, web)
    args.out.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = args.out / ("%s-native-%s-web-%s.md" % (stamp, native, web))
    path.write_text(text, encoding="utf-8")
    (args.out / "latest.md").write_text(text, encoding="utf-8")
    (args.out / "latest.json").write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    print(text)
    print("Geschreven: %s" % path)


if __name__ == "__main__":
    main()
