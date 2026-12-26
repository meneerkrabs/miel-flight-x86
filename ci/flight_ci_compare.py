"""Compare numbers already published by the native and web flight probes.

Nothing here reads pixels, secrets or game state. It only aligns the colour-class
counts and timelines both probes print, and keeps every claim at the level the
measurements support: absent or conflicting evidence stays explicitly undecided.
"""

import json
import math
import re

from flight_beta import CLASSES, GRID

FEATURE = re.compile(r"Features (\S+) (\{.*\})\s*$")
TELEMETRY = re.compile(r"Telemetry (\{.*\})\s*$")
NATIVE = re.compile(r'(\{.*"status":"(?:NATIVE_STARTUP_DIAGNOSTIC_ONLY|FAIL)".*\})\s*$')
STAGE = re.compile(r"^Stage: (\S+)\s*$")
LAYOUT = re.compile(r"Layout (\S+) (\{.*\})\s*$")
NUMSTATE = re.compile(r"Flight state numeric: (\{.*\})\s*$")
SUBNUM = re.compile(r"Flight sub-numeric (start|end): (\{.*\})\s*$")
SPRITES = re.compile(r"Sprites (\S+) (\{.*\})\s*$")
HOTSPOT = re.compile(r"Hotspot (\S+) \((\d+),(\d+)\): (\S+) -> (\S+)")
AIRBORNE = re.compile(r"(Airborne: .*)$")
STATE = re.compile(r"Flight state after script: (\[.*\])\s*$")
FAILED = re.compile(r"FAILED at (\S+)")
# Minimum share of changed grid samples before a screen is said to have responded.
RESPONSE_SAMPLES = GRID // 20
MATCH = 0.95


def parse_web(text):
    """Collect published feature counts and flight telemetry from a web job log."""
    out = {"features": {}, "layouts": {}, "sprites": {}, "hotspots": [], "sub_numeric": {}, "flight_numeric": None, "telemetry": None, "airborne": None, "state": None, "failed_at": None, "stages": 0}
    for raw in text.splitlines():
        line = raw.split("\t")[-1].strip()
        line = re.sub(r"^\S+Z ", "", line)
        if STAGE.match(line):
            out["stages"] += 1
            continue
        m = LAYOUT.search(line)
        if m:
            out["layouts"][m.group(1)] = json.loads(m.group(2))
            continue
        m = SPRITES.search(line)
        if m:
            out["sprites"][m.group(1)] = json.loads(m.group(2))
            continue
        m = SUBNUM.search(line)
        if m:
            out["sub_numeric"][m.group(1)] = json.loads(m.group(2))
            continue
        m = HOTSPOT.search(line)
        if m:
            out["hotspots"].append({"label": m.group(1), "x": int(m.group(2)), "y": int(m.group(3)), "before": m.group(4), "after": m.group(5)})
            continue
        m = FEATURE.search(line)
        if m:
            out["features"][m.group(1)] = json.loads(m.group(2))
            continue
        m = TELEMETRY.search(line)
        if m:
            out["telemetry"] = json.loads(m.group(1))
            continue
        m = AIRBORNE.search(line)
        if m:
            out["airborne"] = m.group(1)
            continue
        m = STATE.search(line)
        if m:
            out["state"] = json.loads(m.group(1))
            continue
        m = FAILED.search(line)
        if m:
            out["failed_at"] = m.group(1)
        elif line.startswith("Hangar UI: expected"):
            out.setdefault("missed_transitions", []).append(line[len("Hangar UI: "):])
    return out


def parse_native(text):
    """Return the final compressed JSON object of the native job log, if any."""
    for raw in text.splitlines():
        m = NATIVE.search(raw.rstrip())
        if m:
            try:
                data = json.loads(m.group(1))
            except ValueError:
                continue
            observation = data.get("observation") if isinstance(data, dict) else None
            if isinstance(observation, list):
                # PowerShell pipeline pollution: keep only the observation object.
                for item in observation:
                    if isinstance(item, dict):
                        data["observation"] = item
                        break
            return data
    return None


def split_jobs(text):
    """Group `gh run view --log` lines by the job name in the first tab field."""
    jobs = {}
    for raw in text.splitlines():
        parts = raw.split("\t", 1)
        name = parts[0].strip() if len(parts) == 2 else ""
        jobs.setdefault(name, []).append(raw)
    return {name: "\n".join(lines) for name, lines in jobs.items()}


def reaction(before, after):
    """Visible reaction to input: the screen changed to another view (class vector
    clearly different) or at least 38 more grid samples changed than the snapshot before."""
    if not before or not after:
        return None
    delta = after.get("delta") or 0
    if delta < GRID // 20:
        return False
    if similarity(before.get("classes") or {}, after.get("classes") or {}) < 0.95:
        return True
    return delta >= (before.get("delta") or 0) + GRID // 20


def vector(counts):
    return [float(counts.get(c, 0)) for c in CLASSES]


def similarity(a, b):
    """Cosine similarity of two class-count mappings in [0, 1]."""
    va, vb = vector(a), vector(b)
    na = math.sqrt(sum(x * x for x in va))
    nb = math.sqrt(sum(x * x for x in vb))
    if not na or not nb:
        return 0.0
    return sum(x * y for x, y in zip(va, vb)) / (na * nb)


def dominant(counts):
    return max(CLASSES, key=lambda c: counts.get(c, 0))


def matches(counts, features):
    """Web feature labels sorted by decreasing similarity to the given counts."""
    return sorted(
        ((label, round(similarity(counts, web), 4)) for label, web in features.items()),
        key=lambda item: -item[1],
    )


def timeline(native):
    """Flatten the native timeline into plain rows with the best web match added later."""
    observation = (native or {}).get("observation") or {}
    rows = []
    for snap in observation.get("timeline") or []:
        rows.append(
            {
                "label": snap.get("label"),
                "scene": snap.get("scene"),
                "delta": snap.get("delta"),
                "distinct": snap.get("distinct"),
                "dominant": dominant(snap.get("classes") or {}),
                "classes": snap.get("classes") or {},
            }
        )
    return rows


def settled(rows):
    """Last two snapshots: the screen state after any transition finished."""
    return rows[-2:] if len(rows) >= 2 else rows


def screen_verdict(counts, features, expect, threshold=MATCH):
    """Three-valued verdict that a native screen equals the expected web screen."""
    if not counts or not features:
        return {"status": "ONBESLIST", "detail": "geen meetwaarden", "best": []}
    ranked = matches(counts, features)
    best_label, best = ranked[0]
    expected = dict(ranked).get(expect)
    if expected is None:
        return {"status": "ONBESLIST", "detail": "verwachting niet gemeten", "best": ranked[:3]}
    if expected >= threshold:
        if best_label == expect:
            return {"status": "OVEREEN", "detail": "cosinus %.3f met %s" % (expected, expect), "best": ranked[:3]}
        # Several web snapshots show the same view; matching any of them counts.
        return {"status": "OVEREEN", "detail": "cosinus %.3f met %s (top: %s %.3f)" % (expected, expect, best_label, best), "best": ranked[:3]}
    if best >= threshold:
        return {"status": "AFWIJKING", "detail": "lijkt op %s (%.3f), niet op %s (%.3f)" % (best_label, best, expect, expected), "best": ranked[:3]}
    return {"status": "ONBESLIST", "detail": "geen web-scherm binnen de drempel (%.3f voor %s)" % (best, best_label), "best": ranked[:3]}


def pointer_verdict(before, after, features, expect, threshold=MATCH):
    """Did the shared pointer position change the native screen the way the web one does?"""
    if not before or not after:
        return {"status": "ONBESLIST", "detail": "geen meting rond de klik", "best": []}
    delta = after.get("delta") or 0
    if delta < RESPONSE_SAMPLES:
        return {"status": "ONBESLIST", "detail": "geen zichtbare reactie (%d wijzigingen); invoeraflevering onbewezen" % delta, "best": []}
    verdict = screen_verdict(after.get("classes"), features, expect, threshold)
    verdict["detail"] = "reactie %d; %s" % (delta, verdict["detail"])
    return verdict


def hotspot_verdict(web_hotspot, native_probe, native_after, features, native_before=None, threshold=MATCH):
    """Same click in both builds: does the native view change the way the web view did?"""
    if not web_hotspot:
        return {"status": "ONBESLIST", "detail": "web hotspots niet gemeten", "best": []}
    if not native_probe or not native_after:
        return {"status": "ONBESLIST", "detail": "native klikt niet op (%d,%d)" % (web_hotspot["x"], web_hotspot["y"]), "best": []}
    changed = web_hotspot["before"] != web_hotspot["after"]
    reacted = reaction(native_before, native_after)
    if changed and not reacted:
        return {"status": "AFWIJKING", "detail": "web %s -> %s, native geen zichtbare reactie" % (web_hotspot["before"], web_hotspot["after"]), "best": []}
    if not changed and not reacted:
        return {"status": "OVEREEN", "detail": "beide blijven in %s" % web_hotspot["before"], "best": []}
    if not changed and reacted:
        return {"status": "AFWIJKING", "detail": "web blijft in %s, native reageert (delta %d)" % (web_hotspot["before"], native_after.get("delta") or 0), "best": []}
    candidates = [k for k in features if ("hangar_%s_" % web_hotspot["after"]) in k]
    if not candidates:
        return {"status": "ONBESLIST", "detail": "web heeft geen %s-snapshot gepubliceerd" % web_hotspot["after"], "best": []}
    return screen_verdict(native_after.get("classes"), features, max(candidates, key=lambda k: similarity(native_after.get("classes") or {}, features[k])), threshold)


def telemetry_summary(telemetry):
    """Plain numbers from the fixed web input script; no interpretation."""
    if not telemetry:
        return None
    rows = [r for r in telemetry.get("rows") or [] if len(r) > 1 and r[1] is not None]
    if len(rows) < 2:
        return {"samples": len(rows), "status": "ONVOLLEDIG"}
    first, last = rows[0], rows[-1]
    turn = math.remainder(last[4] - first[4], math.tau)
    return {
        "samples": len(rows),
        "total": len(telemetry.get("rows") or []),
        "seconds": last[0] - first[0],
        "displacement": round(math.dist(first[1:3], last[1:3]), 2),
        "altitude_change": round(last[3] - first[3], 2),
        "altitude_max": max(r[3] for r in rows),
        "net_turn": round(turn, 4),
        "status": "GEMETEN",
    }


def layout_summary(layout):
    """Keys and array lengths with up to three compact items; nothing else."""
    if not layout:
        return None
    out = {"keys": layout.get("keys")}
    for key, value in layout.items():
        if key == "keys" or not isinstance(value, dict):
            continue
        out[key] = {"len": value.get("len"), "items": value.get("items", [])[:3]}
    return out


# Native tour labels mapped to the web snapshot that should match when the
# same ordinary input has the same effect in both builds.
TOUR_EXPECT = {
    "door_400_240": "hangar_inside_entry",
    "door_again": "hangar_inside_entry",
    "door_454_168": "hangar_inside_454_168",
    "inside_xy": "hangar_inside_53_273",
    "inside_from_shelf": "hangar_inside_53_273",
    "inside_after_160": "hangar_inside_53_273",
    "inside_after_180": "hangar_inside_53_273",
    "inside_454_168": "hangar_inside_454_168",
    "inside_after_grid": "hangar_inside_53_273",
    "outside_xy": "hangar_outside_103_201",
    "shelf_xy": "hangar_shelf_197_216",
    "shelf_160_216": "hangar_outside_103_201",
    "shelf_197_180": "hangar_shelf_197_216",
}


def tour_verdict(label, after, before, features, threshold=MATCH):
    """Three-valued verdict for one native tour click against the matching web view."""
    expected_label = TOUR_EXPECT.get(label)
    expected = [k for k in features if k == expected_label or k.endswith(":" + expected_label)] if expected_label else []
    if not after:
        return {"status": "ONBESLIST", "detail": "geen meting na de klik", "best": []}
    delta = after.get("delta") or 0
    if not reaction(before, after):
        return {"status": "ONBESLIST", "detail": "geen zichtbare reactie (delta %d)" % delta, "best": []}
    if not expected:
        return {"status": "ONBESLIST", "detail": "reactie %d; geen web-verwachting voor %s" % (delta, label), "best": []}
    verdict = screen_verdict(after.get("classes"), features, expected[0], threshold)
    verdict["detail"] = "reactie %d; %s" % (delta, verdict["detail"])
    return verdict
