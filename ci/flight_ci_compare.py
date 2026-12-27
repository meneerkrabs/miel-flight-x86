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
# Shared replay format lines (ci/flight_replay.py): one row per executed step and
# one observation document per recording and phase; read-only part geometry.
REPLAY = re.compile(r"Replay (\S+) (\S+) (\{.*\})\s*$")
RECORDING = re.compile(r"Recording (\{.*\})\s*$")
PARTS = re.compile(r"Parts (\S+) (\[.*\]|null)\s*$")
# Minimum share of changed grid samples before a screen is said to have responded.
RESPONSE_SAMPLES = GRID // 20
MATCH = 0.95
# Web drag receipts that mean a part was actually picked up.
PICKED = ("DRAG_STARTED", "DRAG_PREVIEW", "DROP_REQUESTED", "SNAP_COMMITTED", "DROP_COMMITTED")


def parse_web(text):
    """Collect published feature counts and flight telemetry from a web job log."""
    out = {"features": {}, "layouts": {}, "sprites": {}, "hotspots": [], "sub_numeric": {}, "flight_numeric": None, "telemetry": None, "airborne": None, "state": None, "failed_at": None, "stages": 0, "replay": {}, "recordings": {}, "parts": {}}
    for raw in text.splitlines():
        line = raw.split("\t")[-1].strip()
        line = re.sub(r"^\S+Z ", "", line)
        if STAGE.match(line):
            out["stages"] += 1
            continue
        m = PARTS.search(line)
        if m:
            try:
                out["parts"][m.group(1)] = json.loads(m.group(2))
            except ValueError:
                out["parts"][m.group(1)] = None
            continue
        m = RECORDING.search(line)
        if m:
            try:
                doc = json.loads(m.group(1))
                out["recordings"]["%s/%s" % (doc.get("recording"), doc.get("phase"))] = doc
                continue
            except ValueError:
                pass
        m = REPLAY.search(line)
        if m:
            try:
                out["replay"][m.group(2)] = json.loads(m.group(3))
                continue
            except ValueError:
                pass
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
                "regions": snap.get("regions"),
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


# --- Shared replay format: both builds execute the same recording (ci/flight_replay.py). ---


def _snap(row):
    if not row:
        return None
    return {k: row.get(k) for k in ("classes", "delta", "distinct", "scene", "regions") if row.get(k) is not None}


def _classes(sample):
    counts = (sample or {}).get("classes")
    return counts if isinstance(counts, dict) and counts else None


def native_observation(native, recording, phase="steps", run=None):
    """Observation rows for the steps of a recording as the native timeline labelled them.

    The native probe labels every snapshot with the step id; the row's `before`
    is the timeline entry just before it (the settled login screen for the first step).
    """
    from flight_replay import observation, step_input

    rows_all = timeline(native)
    steps = {step["id"]: step_input(step) for step in _recording_steps(recording, phase)}
    rows = []
    for index, snap in enumerate(rows_all):
        if snap["label"] not in steps:
            continue
        rows.append(
            {
                "id": snap["label"],
                "input": steps[snap["label"]],
                "before": _snap(rows_all[index - 1]) if index else None,
                "after": _snap(snap),
                "delivery": "relative",
            }
        )
    return observation("native", recording, phase, rows, run)


def _recording_steps(recording, phase):
    from flight_replay import steps_of

    return steps_of(recording, phase) if phase == "steps" else steps_of(recording, phase, "native")


def web_observation(web, recording, phase="steps", run=None):
    """The observation document the web probe published for a recording phase, with the run filled in."""
    doc = (web or {}).get("recordings", {}).get("%s/%s" % (recording["name"], phase))
    if not doc:
        rows = []
    else:
        rows = doc.get("steps") or []
    from flight_replay import observation

    return observation("web", recording, phase, rows, run)


def aligned_step_verdict(step, web_row, native_row, native_previous=None, threshold=MATCH):
    """Same ordinary input in both builds: did both screens end up the same way?

    Explicitly undecided when either build published no colour classes for the
    step or the native has no measurement before it; never guesses a view.
    """
    if (step.get("input") or {}).get("type") == "wait":
        return {"status": "ONBESLIST", "detail": "alleen wachttijd; niets te beoordelen", "best": []}
    if web_row.get("regions") or (native_row.get("after") or {}).get("regions"):
        return region_verdict(web_row, native_row)
    if (step.get("input") or {}).get("type") == "drag":
        return drag_verdict(step, web_row, native_row, native_previous, threshold)
    web_before = (web_row.get("before") or {}).get("view")
    web_after = (web_row.get("after") or {}).get("view")
    web_classes = _classes(web_row.get("after"))
    before = native_row.get("before") or _snap(native_previous)
    after = native_row.get("after") or {}
    native_classes = _classes(after)
    if web_classes is None or native_classes is None:
        missing = " en ".join(b for b, ok in (("web", web_classes is not None), ("native", native_classes is not None)) if not ok)
        return {"status": "ONBESLIST", "detail": "kleurklassen ontbreken bij %s" % missing, "best": []}
    reacted = reaction(before, after)
    if reacted is None:
        return {"status": "ONBESLIST", "detail": "geen native meting vóór de stap", "best": []}
    cosine = similarity(native_classes, web_classes)
    delta = after.get("delta") or 0
    web_changed = web_before != web_after
    if web_changed and reacted:
        if cosine >= threshold:
            return {"status": "OVEREEN", "detail": "beide reageren: web %s -> %s, native delta %d; schermen cosinus %.3f" % (web_before, web_after, delta, cosine), "best": []}
        return {"status": "AFWIJKING", "detail": "beide reageren: web %s -> %s, native delta %d, maar schermen verschillen (cosinus %.3f)" % (web_before, web_after, delta, cosine), "best": []}
    if web_changed and not reacted:
        return {"status": "AFWIJKING", "detail": "web %s -> %s, native geen zichtbare reactie (delta %d)" % (web_before, web_after, delta), "best": []}
    if not web_changed and reacted:
        return {"status": "AFWIJKING", "detail": "web blijft in %s, native reageert (delta %d)" % (web_before, delta), "best": []}
    if cosine >= threshold:
        return {"status": "OVEREEN", "detail": "beide zonder overgang (web blijft in %s); schermen cosinus %.3f" % (web_before, cosine), "best": []}
    return {"status": "ONBESLIST", "detail": "beide zonder overgang, maar schermen verschillen (cosinus %.3f): views niet uitgelijnd" % cosine, "best": []}


def drag_verdict(step, web_row, native_row, native_previous=None, threshold=MATCH):
    """A drag at the same point in both builds: picked up on the web, visible reaction natively?

    The native probe sees colour classes only, so equality of the moved part is
    never claimed; the verdict is about the ordinary input having an effect.
    """
    if web_row.get("regions") or (native_row.get("after") or {}).get("regions"):
        return region_verdict(web_row, native_row)
    receipt = web_row.get("receipt")
    picked = receipt in PICKED
    before = native_row.get("before") or _snap(native_previous)
    after = native_row.get("after") or {}
    delta = after.get("delta") or 0
    reacted = reaction(before, after)
    if reacted is None:
        return {"status": "ONBESLIST", "detail": "geen native meting rond de sleep", "best": []}
    if picked and reacted:
        return {"status": "OVEREEN", "detail": "web pakt het onderdeel (%s); native scherm reageert op dezelfde sleep (delta %d); gelijkheid van het onderdeel niet bewezen" % (receipt, delta), "best": []}
    if picked and not reacted:
        return {"status": "ONBESLIST", "detail": "web pakt het onderdeel (%s); native verandering onder de drempel van het grove raster (delta %d): geen uitspraak" % (receipt, delta), "best": []}
    if not picked and reacted:
        return {"status": "AFWIJKING", "detail": "web pakt hier niets (%s), native reageert (delta %d)" % (receipt, delta), "best": []}
    return {"status": "ONBESLIST", "detail": "web pakt hier niets (%s) en native reageert niet (delta %d); native invoer niet bewezen" % (receipt, delta), "best": []}


# A region counts as changed when at least this many of its 256 samples differ.
REGION_CHANGED = 26


def region_verdict(web_row, native_row):
    """Did the same drag change the source and destination boxes alike in both builds?"""
    web, native = web_row.get("regions"), (native_row.get("after") or {}).get("regions")
    if not web or not native or len(web) != 3 or len(native) != 3:
        return {"status": "ONBESLIST", "detail": "meetvakken ontbreken in een van beide builds", "best": []}
    text = "bron/doel/controle web %d/%d/%d, native %d/%d/%d van 256" % tuple(list(web) + list(native))
    if max(web[2], native[2]) >= REGION_CHANGED:
        return {"status": "ONBESLIST", "detail": "controlevak verandert ook (%s)" % text, "best": []}
    w, n = [v >= REGION_CHANGED for v in web[:2]], [v >= REGION_CHANGED for v in native[:2]]
    if w[0] and not n[0]:
        # The original's scan reacted at different points in different runs, so a still
        # source box cannot tell "nothing movable here" from "the drag did not land".
        return {"status": "ONBESLIST", "detail": "web verplaatst iets vanaf het bronpunt, native niet; native invoer op dit punt niet aangetoond (%s)" % text, "best": []}
    if n[0] and not w[0]:
        return {"status": "AFWIJKING", "detail": "alleen native verplaatst iets vanaf het bronpunt (%s)" % text, "best": []}
    if not w[0]:
        return {"status": "ONBESLIST", "detail": "geen van beide verandert het bronvak (%s); niet opgepakt" % text, "best": []}
    if w[1] != n[1]:
        return {"status": "AFWIJKING", "detail": "beide verlaten het bronpunt, maar het onderdeel komt elders uit (%s)" % text, "best": []}
    return {"status": "OVEREEN", "detail": "beide veranderen bron%s gelijk (%s); onderdeelidentiteit niet bewezen" % (" en doel" if w[1] else "", text), "best": []}


def aligned_start_verdict(native, web_recording_doc, threshold=MATCH):
    """Did both builds start the shared steps in the same view (colour classes)?

    The native reference is the snapshot just before the recording's first step.
    For a recording that starts right after login that is the settled login screen;
    for one that follows another recording it is that recording's last snapshot.
    """
    rows = timeline(native)
    web_rows_ = (web_recording_doc or {}).get("steps") or []
    first_id = web_rows_[0].get("id") if web_rows_ and isinstance(web_rows_[0], dict) else None
    web_classes = _classes(web_rows_[0].get("before") if first_id else None)
    index = next((i for i, r in enumerate(rows) if first_id and r.get("label") == first_id), None)
    if index:
        reference = rows[index - 1]
    else:
        settled = [r for r in rows if str(r.get("label", "")).startswith("t")]
        reference = settled[-1] if settled else None
    if reference is None or web_classes is None:
        return {"status": "ONBESLIST", "detail": "geen rustende native meting of geen web startmeting", "best": []}
    cosine = similarity(reference["classes"], web_classes)
    if cosine >= threshold:
        return {"status": "OVEREEN", "detail": "startstand gelijk: cosinus %.3f" % cosine, "best": []}
    return {"status": "AFWIJKING", "detail": "startstand verschillend: cosinus %.3f" % cosine, "best": []}


def part_overlaps(parts):
    """Intersections of published part rectangles: candidate points for occlusion checks."""
    out = []
    for i, a in enumerate(parts or []):
        for j, b in enumerate(parts or []):
            if j <= i:
                continue
            x1, y1 = max(a["x"], b["x"]), max(a["y"], b["y"])
            x2, y2 = min(a["x"] + a["w"], b["x"] + b["w"]), min(a["y"] + a["h"], b["y"] + b["h"])
            if x2 > x1 and y2 > y1:
                out.append({"parts": [a.get("part"), b.get("part")], "x": x1, "y": y1, "w": x2 - x1, "h": y2 - y1, "cx": (x1 + x2) // 2, "cy": (y1 + y2) // 2})
    return out
