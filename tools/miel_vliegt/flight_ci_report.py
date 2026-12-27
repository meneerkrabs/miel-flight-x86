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
    aligned_start_verdict,
    aligned_step_verdict,
    layout_summary,
    matches,
    native_observation,
    parse_native,
    parse_web,
    part_overlaps,
    reaction,
    screen_verdict,
    similarity,
    split_jobs,
    telemetry_summary,
    web_observation,
)
from flight_replay import (  # noqa: E402
    FORMAT,
    STATUS,
    assess,
    load_deviations,
    load_recording,
    merge_assessments,
    summary,
    validate_assessment,
)

REPO = "meneerkrabs/miel-flight-x86"
NATIVE_WORKFLOW = "native-flight-windows-readiness.yml"
WEB_WORKFLOW = "flight-beta.yml"
DEFAULT_OUT = Path.home() / "projects/miel-usage.0I0BbjWW/flight-ci-reports"
# Private coordination point with the other Miel QA track: the replay schema and
# the latest assessment are copied here (never uploaded).
DEFAULT_SHARE = Path.home() / "projects/miel-usage.0I0BbjWW/parity-program"
REPLAY_DIR = ROOT / "ci" / "replay"
RECORDINGS = ("hangar_tour", "montage")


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
    for scan in observation.get("scans") or []:
        hits = scan.get("hits") or []
        hits = [hits] if isinstance(hits, dict) else hits
        lines.append("")
        lines.append("- Native zoekscan na `%s`: %s punten geprobeerd%s; verplaatsbaar: %s" % (
            scan.get("step"), scan.get("tried"), " (afgebroken: view veranderde)" if scan.get("aborted") else "",
            ", ".join("(%d,%d) %d/256" % (h["x"], h["y"], h["changed"]) for h in hits) or "geen"))
        if not hits:
            blockers.append("Native zoekscan na %s vond geen verplaatsbaar punt (%s geprobeerd): slepen native onbewezen." % (scan.get("step"), scan.get("tried")))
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
        for label in sorted(web["parts"]):
            geometry = web["parts"][label]
            if geometry is None:
                lines.append("- Onderdelen `%s`: niet beschikbaar" % label)
                continue
            lines.append("- Onderdelen `%s` (x, y, w, h, centrum, partij-id bij pick): `%s`" % (label, json.dumps(geometry, sort_keys=True)))
            overlaps = part_overlaps(geometry)
            if overlaps:
                lines.append("- Overlap `%s` (kandidaten voor occlusie): `%s`" % (label, json.dumps(overlaps, sort_keys=True)))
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


def compare_section(native: dict | None, features: dict) -> tuple[list[str], list[str]]:
    """Screen recognition after the name choice; the step-by-step verdicts live in replay_section."""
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
    lines.append("### Vlucht, fysica, snelheid, hoogte, brandstof, besturing, botsing, landing, camera, missies")
    lines.append("- **Web**: telemetrie van het vaste script gepubliceerd (zie web-sectie). Alleen web; geen native tegenhanger.")
    lines.append("- **Native**: ONBESLIST — geen opstijging gemeten; het vliegtuig is native nog niet gemonteerd via spelersinvoer.")
    lines.append("- **Gelijke routes**: ONBESLIST — geen gepaarde routes.")
    blockers.append("Geen native vlucht: montage/slepen in de hangar is nog niet bereikt via gewone invoer.")
    return lines, blockers


def replay_section(native: dict | None, web: dict | None, native_info: dict | None, web_info: dict | None,
                   deviations: list) -> tuple[list[str], list[str], list]:
    """Shared recordings: the same ordinary input in both builds, judged step by step.

    Returns the markdown lines, blockers and the assessment documents in the
    shared replay format (ci/flight_replay.py) for the JSON report.
    """
    lines, blockers, parts = [], [], []
    executed = list((native or {}).get("observation", {}).get("recordings") or [])
    for key in (web or {}).get("recordings", {}):
        name = key.split("/")[0]
        if name not in executed:
            executed.append(name)
    lines.append("## Gedeelde replay (zelfde invoer in beide builds)")
    lines.append("")
    lines.append("- Formaat: `%s`; opnames in `ci/replay/`; register voor bewuste afwijkingen: `ci/replay/deviations.json` (%d geregistreerd)." % (FORMAT, len(deviations)))
    if not executed:
        lines.append("- Geen opname door beide builds uitgevoerd.")
        blockers.append("Geen gedeelde opname uitgevoerd: native publiceerde geen `recordings` en web geen `Recording`-regel.")
    native_run = _run_info(native_info)
    web_run = _run_info(web_info)
    for name in RECORDINGS + tuple(n for n in executed if n not in RECORDINGS):
        path = REPLAY_DIR / (name + ".json")
        if not path.is_file() and name not in executed:
            continue
        if not path.is_file():
            blockers.append("Opname %s is uitgevoerd maar het bestand ontbreekt in deze checkout." % name)
            continue
        recording = load_recording(path)
        web_doc = web_observation(web or {}, recording, "steps", web_run)
        native_doc = native_observation(native, recording, "steps", native_run) if native else None
        assessment = assess(recording, native_doc, web_doc, aligned_step_verdict, deviations)
        parts.append(assessment)
        counts = summary(assessment)
        lines.append("")
        lines.append("### Opname `%s` (`%s`)" % (name, assessment["recording_sha256"][:12]))
        lines.append("- Native: %s; web: %s." % (_run_text(assessment["native"]["run"]), _run_text(assessment["web"]["run"])))
        lines.append("- Oordeel: %s." % ", ".join("%s %d" % (s, counts[s]) for s in STATUS if counts[s]))
        start = aligned_start_verdict(native, web_doc)
        lines.append(verdict_line("startstand van de gedeelde stappen (native scherm vóór stap 1 vs web vóór stap 1)", start))
        if start["status"] != "OVEREEN":
            blockers.append("Startstand van opname %s niet gelijk: %s" % (name, start["detail"]))
        lines.append("")
        lines.append("| stap | invoer | web view ervoor → erna | web receipt | native delta | oordeel |")
        lines.append("|---|---|---|---|---|---|")
        for check in assessment["checks"]:
            lines.append("| %s | %s | %s → %s | %s | %s | **%s** — %s |" % (
                check["id"], _input_text(check["input"]), check["web"]["before"] or "-", check["web"]["after"] or "-",
                check["web"]["receipt"] or "-", check["native"]["delta"] if check["native"]["delta"] is not None else "-", check["status"], check["detail"]))
            if check["deviation"]:
                lines.append("| ↳ bewuste afwijking `%s` | %s | sinds %s | | | |" % (check["deviation"]["id"], check["deviation"]["reason"], check["deviation"]["since"]))
        aligned = ["`%s` (%s: %s)" % (step["id"], build, ", ".join(_input_text(f["input"]) for f in fixes))
                   for step in recording["steps"] for build, fixes in (step.get("align") or {}).items()]
        if aligned:
            lines.append("")
            lines.append("- Uitlijnklikken na een bekend verschil (niet beoordeeld; na zo'n klik is de beginstand niet via gelijke invoer bereikt): %s." % "; ".join(aligned))
        if assessment["stale_deviations"]:
            lines.append("")
            lines.append("- Geregistreerde afwijkingen die niet meer waargenomen worden: %s" % ", ".join("`%s`" % s["id"] for s in assessment["stale_deviations"]))
        blockers += assessment["blockers"]
        diverged = [c for c in assessment["checks"] if "niet uitgelijnd" in c["detail"]]
        if diverged:
            blockers.append("Opname %s: %d stappen niet vergelijkbaar omdat de views na een afwijking uit elkaar lopen (vanaf `%s`)." % (name, len(diverged), diverged[0]["id"]))
    lines.append("")
    return lines, blockers, parts


def _run_info(info: dict | None) -> dict:
    if not info:
        return {}
    return {"id": info.get("databaseId"), "url": info.get("url"), "sha": (info.get("headSha") or "")[:7], "branch": info.get("headBranch")}


def _run_text(run: dict) -> str:
    if not run or not run.get("id"):
        return "geen run"
    return "[%s](%s) (`%s`)" % (run.get("id"), run.get("url"), run.get("sha"))


def _input_text(data: dict) -> str:
    kind = data.get("type")
    if kind in ("click", "move"):
        return "%s (%d,%d)" % (kind, data.get("x", 0), data.get("y", 0))
    if kind == "drag":
        return "drag (%d,%d)→(%d,%d)" % (data["from"][0], data["from"][1], data["to"][0], data["to"][1])
    if kind == "key":
        return "key %s" % data.get("key")
    if kind == "type":
        return "type %s" % data.get("text")
    return "wait %d ms" % data.get("ms", 0)


def build(native_id: int | None, web_id: int | None) -> tuple[str, dict]:
    native_info = meta(native_id) if native_id else None
    web_info = meta(web_id) if web_id else None
    native = parse_native(log(native_id)) if native_id else None
    jobs = {name: parse_web(text) for name, text in split_jobs(log(web_id)).items() if name.startswith("web-contract")} if web_id else {}
    # The airborne job visits every hangar view, so its recordings are the web observation.
    best = max(jobs, key=lambda name: (":airborne)" in name, len(jobs[name]["recordings"])), default=None)
    deviations_path = REPLAY_DIR / "deviations.json"
    deviations = load_deviations(deviations_path) if deviations_path.is_file() else []
    now = dt.datetime.now(dt.timezone.utc).astimezone()
    out = ["# Miel flight CI — voortgangsrapport ( privé, alleen op deze mini )",
           "",
           "- Gegenereerd: %s" % now.strftime("%Y-%m-%d %H:%M %Z"),
           "- Repo: %s (publiek); tijdelijke GitHub-runners, geen eigen runners." % REPO,
           "- Beleid: alleen gepubliceerde telwaarden; geen pixels, logs of privégegevens; expliciet onbeslist bij ontbrekend bewijs.",
           ""]
    native_lines, native_blockers = native_section(native, native_info)
    web_lines, web_blockers, features, hotspots = web_section(jobs, web_info)
    compare_lines, compare_blockers = compare_section(native, features)
    replay_lines, replay_blockers, assessments = replay_section(native, jobs.get(best), native_info, web_info, deviations)
    blockers = _unique(native_blockers + web_blockers + compare_blockers + replay_blockers)
    out += native_lines + [""] + web_lines + [""] + compare_lines + [""] + replay_lines
    out += ["## Blokkades", ""] + ["- " + b for b in blockers]
    replay = merge_assessments(assessments) if assessments else {
        "format": FORMAT, "kind": "assessment", "recordings": [], "checks": [], "counts": dict.fromkeys(STATUS, 0),
        "deviations": [], "stale_deviations": [], "blockers": ["Geen gedeelde opname uitgevoerd."],
    }
    replay["generated"] = now.isoformat()
    replay["blockers"] = blockers
    errors = validate_assessment(replay)
    if errors:
        raise ValueError("replay assessment invalid: " + "; ".join(errors[:3]))
    data = {
        "generated": now.isoformat(),
        "native": {"run": native_info, "result": native},
        "web": {"run": web_info, "jobs": {name: job for name, job in jobs.items()}},
        "replay": replay,
        "blockers": blockers,
    }
    return "\n".join(out) + "\n", data


def _unique(items: list) -> list:
    seen, out = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=int, help="native run id (default: laatste voltooide)")
    parser.add_argument("--web", type=int, help="web run id (default: laatste voltooide)")
    parser.add_argument("--native-branch", default="ci/native-evidence")
    parser.add_argument("--web-branch", default="master", help="web-secrets draaien alleen op master")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--share", type=Path, default=DEFAULT_SHARE,
                        help="privé map voor coördinatie: schema, opnames en laatste beoordeling (nooit geüpload)")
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
    replay_text = json.dumps(data["replay"], indent=1, sort_keys=True)
    (args.out / "latest.replay.json").write_text(replay_text, encoding="utf-8")
    if args.share:
        args.share.mkdir(parents=True, exist_ok=True, mode=0o700)
        (args.share / "flight-latest.replay.json").write_text(replay_text, encoding="utf-8")
        (args.share / "flight-latest.md").write_text(text, encoding="utf-8")
        for name in ("REPLAY_SCHEMA.md",) + tuple(p.name for p in sorted(REPLAY_DIR.glob("*.json"))):
            source = REPLAY_DIR / name
            if source.is_file():
                (args.share / name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        print("Gedeeld met parity-program: %s" % args.share)
    print(text)
    print("Geschreven: %s" % path)


if __name__ == "__main__":
    main()
