"""Shared recording/replay format for the Miel parity QA (CI only).

A *recording* is a script of ordinary player input in the 640x480 client space
(clicks, drags, keys, typing, waits) with an optional per-build setup and
teardown. Both probes execute the same recording: ci/flight_beta.py on the web
build and ci/window.ps1 on the original. An *observation* is what one build
published after every step (colour-class counts, screen delta, view name, drag
receipt). An *assessment* aligns the two observations step by step into explicit
verdicts and never hides missing evidence: OVEREEN, AFWIJKING, ONBESLIST, or
BEWUSTE_AFWIJKING for a registered, deliberate deviation.

Minimisation (delta debugging over steps) and regression diffing are pure
functions, so they are unit-tested without a browser or a game. Nothing here
reads pixels, secrets or game state; the module only shapes published numbers.
"""

import copy
import hashlib
import json
import re

FORMAT = "miel-parity-replay/1"
CANVAS = {"width": 640, "height": 480, "grid": [32, 24]}
STEP_TYPES = ("wait", "key", "type", "click", "move", "drag")
STATUS = ("OVEREEN", "AFWIJKING", "ONBESLIST", "BEWUSTE_AFWIJKING")
BUILDS = ("native", "web")
PHASES = ("setup", "steps", "teardown")
# Drag receipt states the web build publishes; anything else is reported as OTHER.
RECEIPTS = (
    "NONE",
    "DRAG_STARTED",
    "DRAG_PREVIEW",
    "DROP_REQUESTED",
    "SNAP_COMMITTED",
    "DROP_COMMITTED",
    "DROP_CANCELLED",
    "DRAG_REJECTED",
    "DRAG_CANCELLED",
    "HELD_PART_VIEW_TRANSITION",
    "NO_ACTIVE_DRAG",
)
PICKED = ("DRAG_STARTED", "DRAG_PREVIEW", "SNAP_COMMITTED", "DROP_COMMITTED", "DROP_REQUESTED")
NAME = re.compile(r"^[a-z0-9][a-z0-9_]*$")
ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]*$")
MAX_SETTLE_MS = 60000
MATCH = 0.95
# Local change measurement around named points, identical in both probes.
REGION_BOX = 64
REGION_SIDE = 16
REGION_TOLERANCE = 32


def _int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _in(value, low, high):
    """Integer within [low, high]; used for every numeric range check."""
    return _int(value) and low <= value <= high


def _point(value, errors, where):
    if not (isinstance(value, list) and len(value) == 2 and all(_int(v) for v in value)):
        errors.append("%s: geen [x, y] met gehele getallen" % where)
        return False
    if not (0 <= value[0] < CANVAS["width"] and 0 <= value[1] < CANVAS["height"]):
        errors.append("%s: punt buiten het 640x480 vlak" % where)
        return False
    return True


def validate_input(step_input, errors, where):
    """Structural check of one ordinary-input description."""
    if not isinstance(step_input, dict) or step_input.get("type") not in STEP_TYPES:
        errors.append("%s: input.type moet één zijn van %s" % (where, ", ".join(STEP_TYPES)))
        return
    kind = step_input["type"]
    if kind == "wait":
        if not _in(step_input.get("ms"), 1, MAX_SETTLE_MS):
            errors.append("%s: wait.ms moet een geheel getal in (0, %d] zijn" % (where, MAX_SETTLE_MS))
    elif kind == "key":
        key = step_input.get("key")
        if not isinstance(key, str) or not re.match(r"^[A-Za-z0-9_]+$", key):
            errors.append("%s: key moet een toetsnaam zijn" % where)
        if not _in(step_input.get("hold_ms", 0), 0, MAX_SETTLE_MS):
            errors.append("%s: key.hold_ms moet een geheel getal in [0, %d] zijn" % (where, MAX_SETTLE_MS))
    elif kind == "type":
        text = step_input.get("text")
        if not isinstance(text, str) or not text or len(text) > 24 or not re.match(r"^[A-Za-z0-9 ]+$", text):
            errors.append("%s: type.text moet 1-24 letters/cijfers/spaties zijn" % where)
    elif kind == "click":
        _point([step_input.get("x"), step_input.get("y")], errors, where)
        if step_input.get("button", "left") != "left":
            errors.append("%s: alleen de linker muisknop is toegestaan" % where)
    elif kind == "move":
        _point([step_input.get("x"), step_input.get("y")], errors, where)
    elif kind == "drag":
        _point(step_input.get("from"), errors, where + ".from")
        _point(step_input.get("to"), errors, where + ".to")
        steps = step_input.get("steps", 12)
        if not _in(steps, 1, 120):
            errors.append("%s: drag.steps moet een geheel getal in [1, 120] zijn" % where)


def _scan(value, errors, where):
    """Native-only discovery grid: short drags from every (x, y) with a vertical offset dy."""
    ok = isinstance(value, dict) and set(value) == {"x", "y", "dy"}
    if not ok:
        errors.append("%s: scan moet {x, y, dy} zijn" % where)
        return False
    for key in ("x", "y"):
        values = value[key]
        if not isinstance(values, list) or not 1 <= len(values) <= 12 or not all(_in(v, 0, CANVAS["height"] - 1) for v in values):
            errors.append("%s: scan.%s moet 1-12 gehele getallen in het vlak zijn" % (where, key))
            ok = False
    if not _in(value["dy"], -200, 200) or value["dy"] == 0:
        errors.append("%s: scan.dy moet een geheel getal in [-200, 200], niet 0" % where)
        ok = False
    return ok


def _align(value, phase, errors, where):
    """Per-build clicks that restore the shared view after a shared step."""
    if phase != "steps" or not isinstance(value, dict) or not value or set(value) - set(BUILDS):
        errors.append("%s: align mag alleen in steps, per build native/web" % where)
        return
    for build, fixes in value.items():
        if not isinstance(fixes, list) or not fixes:
            errors.append("%s: align.%s moet een lijst klikken zijn" % (where, build))
            continue
        for index, fix in enumerate(fixes):
            spot = "%s.align.%s[%d]" % (where, build, index)
            data = fix.get("input") if isinstance(fix, dict) else None
            if not isinstance(data, dict) or data.get("type") != "click":
                errors.append("%s: alleen een klik" % spot)
                continue
            validate_input(data, errors, spot)
            if not _in(fix.get("settle_ms"), 0, MAX_SETTLE_MS):
                errors.append("%s: settle_ms ontbreekt" % spot)


def validate_recording(doc):
    """All structural problems of a recording; an empty list means valid."""
    errors = []
    if not isinstance(doc, dict):
        return ["opname moet een object zijn"]
    if doc.get("format") != FORMAT:
        errors.append("format moet %s zijn" % FORMAT)
    if not isinstance(doc.get("name"), str) or not NAME.match(doc.get("name") or ""):
        errors.append("name moet %[a-z0-9_] zijn")
    if doc.get("canvas", CANVAS) != CANVAS:
        errors.append("canvas moet %s zijn" % json.dumps(CANVAS, sort_keys=True))
    phases = dict(doc)
    for phase in PHASES:
        if phase not in doc:
            continue
        block = doc[phase]
        if phase == "steps":
            groups = {None: block}  # the shared list is checked once
        else:
            if not isinstance(block, dict):
                errors.append("%s moet een object met builds zijn" % phase)
                continue
            groups = block
        for build, group in groups.items():
            if build is not None and build not in BUILDS:
                errors.append("%s: onbekende build %s" % (phase, build))
                continue
            steps = group.get("steps") if build is not None and isinstance(group, dict) else group
            where = "steps" if build is None else "%s.%s" % (phase, build)
            if not isinstance(steps, list):
                errors.append("%s moet een lijst stappen zijn" % where)
                continue
            seen = set()
            for index, step in enumerate(steps):
                spot = "%s[%d]" % (where, index)
                if not isinstance(step, dict):
                    errors.append("%s: stap moet een object zijn" % spot)
                    continue
                sid = step.get("id")
                if not isinstance(sid, str) or not ID.match(sid):
                    errors.append("%s: id moet %%[A-Za-z0-9_] zijn" % spot)
                elif sid in seen:
                    errors.append("%s: dubbele id %s" % (spot, sid))
                else:
                    seen.add(sid)
                validate_input(step.get("input"), errors, spot)
                settle = step.get("settle_ms", 1200)
                if not _in(settle, 0, MAX_SETTLE_MS):
                    errors.append("%s: settle_ms moet een geheel getal in [0, %d] zijn" % (spot, MAX_SETTLE_MS))
                if "expect_view" in step and not (isinstance(step["expect_view"], str) and ID.match(step["expect_view"])):
                    errors.append("%s: expect_view moet een viewnaam zijn" % spot)
                if "when_view" in step and (phase == "steps" or not (isinstance(step["when_view"], str) and ID.match(step["when_view"]))):
                    errors.append("%s: when_view mag alleen in setup/teardown en moet een viewnaam zijn" % spot)
                if "regions" in step:
                    points = step["regions"]
                    if not isinstance(points, list) or len(points) != 3:
                        errors.append("%s: regions moet [bron, doel, controle] zijn" % spot)
                    else:
                        for point in points:
                            _point(point, errors, spot + ".regions")
                if "scan" in step and (phase != "steps" or not _scan(step["scan"], errors, spot)):
                    pass
                if "align" in step:
                    _align(step["align"], phase, errors, spot)
                if "label" in step and not (isinstance(step["label"], str) and ID.match(step["label"])):
                    errors.append("%s: label moet %%[A-Za-z0-9_] zijn" % spot)
    if "steps" not in doc:
        errors.append("steps ontbreekt")
    elif isinstance(doc.get("steps"), list) and not doc["steps"]:
        errors.append("steps is leeg")
    return errors


def validate_observation(doc):
    """Structural check of what one build published for one recording."""
    errors = []
    if not isinstance(doc, dict):
        return ["observatie moet een object zijn"]
    if doc.get("format") != FORMAT:
        errors.append("format moet %s zijn" % FORMAT)
    if doc.get("kind") != "observation":
        errors.append("kind moet observation zijn")
    if doc.get("build") not in BUILDS:
        errors.append("build moet native of web zijn")
    if not isinstance(doc.get("recording"), str) or not NAME.match(doc.get("recording") or ""):
        errors.append("recording moet een opnaam zijn")
    if not isinstance(doc.get("recording_sha256"), str) or not re.match(r"^[0-9a-f]{64}$", doc.get("recording_sha256") or ""):
        errors.append("recording_sha256 moet een sha256-hex zijn")
    if doc.get("phase") not in PHASES:
        errors.append("phase moet één zijn van %s" % ", ".join(PHASES))
    rows = doc.get("steps")
    if not isinstance(rows, list):
        errors.append("steps moet een lijst zijn")
        return errors
    for index, row in enumerate(rows):
        spot = "steps[%d]" % index
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            errors.append("%s: rij zonder id" % spot)
            continue
        validate_input(row.get("input"), errors, spot)
        for side in ("before", "after"):
            sample = row.get(side)
            if sample is None:
                continue
            if not isinstance(sample, dict):
                errors.append("%s.%s moet een object of null zijn" % (spot, side))
                continue
            classes = sample.get("classes")
            if classes is not None and not (
                isinstance(classes, dict) and all(isinstance(v, int) for v in classes.values())
            ):
                errors.append("%s.%s.classes moet tellingen zijn" % (spot, side))
            for key in ("delta", "distinct"):
                if key in sample and not _int(sample[key]):
                    errors.append("%s.%s.%s moet geheel zijn" % (spot, side, key))
        receipt = row.get("receipt")
        if receipt is not None and receipt not in RECEIPTS:
            errors.append("%s: onbekende receipt %r" % (spot, receipt))
    return errors


def _read_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_recording(path):
    """Read and validate a recording from disk (raises ValueError with all problems)."""
    doc = _read_json(path)
    errors = validate_recording(doc)
    if errors:
        raise ValueError("%s: %s" % (getattr(path, "name", path), "; ".join(errors[:5])))
    return doc


def load_deviations(path):
    """Registered deliberate deviations: [{id, check, reason, since}]; check is an exact step id."""
    doc = _read_json(path)
    errors = []
    if not isinstance(doc, list):
        raise ValueError("afwijkingen moeten een lijst zijn")
    for index, item in enumerate(doc):
        if not isinstance(item, dict):
            errors.append("[%d] moet een object zijn" % index)
            continue
        for key in ("id", "check", "reason", "since"):
            if not isinstance(item.get(key), str) or not item[key]:
                errors.append("[%d].%s ontbreekt" % (index, key))
        if "id" in item and not ID.match(str(item["id"])):
            errors.append("[%d].id moet %%[A-Za-z0-9_] zijn" % index)
    if errors:
        raise ValueError("%s: %s" % (getattr(path, "name", path), "; ".join(errors[:5])))
    return doc


def canonical(doc):
    """Deterministic JSON text: sorted keys, no insignificant whitespace."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(doc):
    """Stable identity of a recording or of any step list (sha256 of the canonical form)."""
    return hashlib.sha256(canonical(doc).encode("utf-8")).hexdigest()


def steps_of(recording, phase="steps", build=None):
    """Steps a build executes: the shared list, or one build's setup/teardown."""
    if phase == "steps":
        return list(recording.get("steps") or [])
    block = recording.get(phase) or {}
    return list((block.get(build) or {}).get("steps") or []) if isinstance(block, dict) else []


def step_input(step):
    """The ordinary input of a step; a step without input is a wait of its settle time."""
    return step.get("input") or {"type": "wait", "ms": step.get("settle_ms", 1200)}


def observation(build, recording, phase, rows, run=None):
    """Wrap executed rows into an observation document."""
    return {
        "format": FORMAT,
        "kind": "observation",
        "build": build,
        "recording": recording["name"],
        "recording_sha256": digest(recording),
        "phase": phase,
        "canvas": CANVAS,
        "run": dict(run or {}),
        "steps": rows,
    }


def rows_by_id(obs):
    return {row["id"]: row for row in (obs or {}).get("steps") or [] if isinstance(row, dict) and "id" in row}


def apply_deviation(verdict, deviations, check_id):
    """AFWIJKING becomes BEWUSTE_AFWIJKING when a registered deliberate deviation covers the check."""
    out = dict(verdict)
    out["deviation"] = None
    for item in deviations:
        if item["check"] == check_id:
            out["deviation"] = {"id": item["id"], "reason": item["reason"], "since": item["since"]}
            if out["status"] == "AFWIJKING":
                out["status"] = "BEWUSTE_AFWIJKING"
            break
    return out


def assess(recording, native, web, judge, deviations=()):
    """Align two observations of one recording step by step.

    `judge(step, web_row, native_row, native_previous)` returns a verdict dict
    with status and detail; it is called only when both builds executed the step.
    """
    native_rows, web_rows = rows_by_id(native), rows_by_id(web)
    checks, blockers = [], []
    for step in steps_of(recording):
        sid = step["id"]
        web_row, native_row = web_rows.get(sid), native_rows.get(sid)
        if web_row is None or native_row is None:
            missing = " en ".join(b for b, row in (("web", web_row), ("native", native_row)) if row is None)
            verdict = {"status": "ONBESLIST", "detail": "stap niet uitgevoerd in %s" % missing, "best": []}
            blockers.append("Replay %s: stap %s niet uitgevoerd in %s." % (recording["name"], sid, missing))
        else:
            verdict = judge(step, web_row, native_row, native_rows.get(_previous_id(recording, sid)))
        verdict = apply_deviation(verdict, deviations, sid)
        checks.append(
            {
                "id": sid,
                "input": step_input(step),
                "status": verdict["status"],
                "detail": verdict["detail"],
                "best": verdict.get("best") or [],
                "deviation": verdict["deviation"],
                "web": {"before": _view(web_row), "after": _view(web_row, "after"), "receipt": (web_row or {}).get("receipt")},
                "native": {"delta": _num(native_row, "delta"), "distinct": _num(native_row, "distinct")},
            }
        )
    stale = [
        {"id": item["id"], "check": item["check"]}
        for item in deviations
        if any(c["id"] == item["check"] and c["status"] not in ("AFWIJKING", "BEWUSTE_AFWIJKING") for c in checks)
    ]
    for item in stale:
        blockers.append("Geregistreerde afwijking %s (%s) is niet meer waargenomen; registreer bijwerk of verwijder." % (item["id"], item["check"]))
    return {
        "format": FORMAT,
        "kind": "assessment",
        "recording": recording["name"],
        "recording_sha256": digest(recording),
        "native": {"run": _run(native)},
        "web": {"run": _run(web)},
        "deviations": [dict(item) for item in deviations if any(c["status"] == "BEWUSTE_AFWIJKING" and c["deviation"] and c["deviation"]["id"] == item["id"] for c in checks)],
        "checks": checks,
        "stale_deviations": stale,
        "blockers": blockers,
    }


def _run(observation):
    run = (observation or {}).get("run")
    return run if isinstance(run, dict) else {}


def _previous_id(recording, sid):
    ids = [step["id"] for step in steps_of(recording)]
    index = ids.index(sid)
    return ids[index - 1] if index else None


def _view(row, side="before"):
    sample = (row or {}).get(side) or {}
    return sample.get("view") if isinstance(sample, dict) else None


def _num(row, key):
    sample = (row or {}).get("after") or {}
    return sample.get(key) if isinstance(sample, dict) else None


def summary(assessment):
    """Counts per status and the regression-relevant status per check id."""
    counts = dict.fromkeys(STATUS, 0)
    for check in assessment["checks"]:
        counts[check["status"]] += 1
    return counts


def regression(baseline, current):
    """Checks whose status changed between two assessments of the same recording.

    Worsening into AFWIJKING (from OVEREEN or BEWUSTE_AFWIJKING) is a regression;
    the reverse is an improvement; every other change is reported as 'gewijzigd'.
    """
    if baseline["recording_sha256"] != current["recording_sha256"]:
        raise ValueError("assessments belong to different recordings")
    before = {c["id"]: c["status"] for c in baseline["checks"]}
    out = []
    for check in current["checks"]:
        old = before.get(check["id"])
        if old is None or old == check["status"]:
            continue
        new = check["status"]
        kind = "gewijzigd"
        if new == "AFWIJKING" and old in ("OVEREEN", "BEWUSTE_AFWIJKING"):
            kind = "regressie"
        elif old == "AFWIJKING" and new in ("OVEREEN", "BEWUSTE_AFWIJKING"):
            kind = "verbetering"
        out.append({"id": check["id"], "was": old, "nu": new, "soort": kind, "detail": check["detail"]})
    return out


def signature(sample):
    """Coarse failure signature of one observed screen: dominant classes, delta bucket, view.

    Two runs produce the same signature when the same coarse picture resulted,
    which is what a minimiser needs to decide whether a bug still reproduces.
    """
    if not isinstance(sample, dict):
        return "none"
    classes = sample.get("classes") or {}
    top = sorted(classes.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    delta = sample.get("delta") or 0
    bucket = int(delta // 40)
    parts = [str(sample.get("view") or "-"), "d%d" % bucket, "s%s" % (sample.get("scene") or "-")]
    parts += ["%s:%d" % (name, (count // 8) * 8) for name, count in top]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def minimise(steps, fails, max_attempts=200):
    """Deterministic delta debugging: the smallest step list for which `fails` still holds.

    `fails(subset)` is a pure predicate (True = the bug reproduces with these
    steps). The result is 1-minimal when `fails` is consistent: removing any
    single remaining step makes the predicate False. No randomness, so the
    same input always yields the same minimiser and attempt count; `attempts`
    counts every call of the predicate and `complete` says whether the search
    ran to the end within `max_attempts` (the accepted set always reproduces).
    """
    attempts = 0

    def check(candidate):
        nonlocal attempts
        attempts += 1
        return fails(candidate)

    current = list(steps)
    if not current or not check(current):
        return {"minimal": [], "attempts": attempts, "reproduces": False, "complete": True, "removed": list(steps), "sha256": digest([])}
    removed = []
    n = 2
    while len(current) >= 2 and attempts < max_attempts:
        reduced = False
        for index, chunk in enumerate(_chunks(current, n)):
            if attempts >= max_attempts:
                break
            candidate = [s for i, part in enumerate(_chunks(current, n)) if i != index for s in part]
            if candidate and check(candidate):
                removed += chunk
                current = candidate
                n = max(n - 1, 2)
                reduced = True
                break
        if not reduced:
            if n >= len(current):
                break
            n = min(len(current), 2 * n)
    # Final pass: remove single remaining steps in order until nothing goes.
    changed = True
    while changed and attempts < max_attempts:
        changed = False
        for index in range(len(current)):
            if attempts >= max_attempts:
                break
            candidate = current[:index] + current[index + 1 :]
            if candidate and check(candidate):
                removed.append(current[index])
                current = candidate
                changed = True
                break
    # `fails` is pure, so the set accepted last still reproduces; no re-check needed.
    return {
        "minimal": current,
        "attempts": attempts,
        "reproduces": bool(current),
        "complete": attempts < max_attempts,
        "removed": removed,
        "sha256": digest(current),
    }


def _chunks(items, n):
    size, remainder = divmod(len(items), n)
    out, start = [], 0
    for index in range(n):
        end = start + size + (1 if index < remainder else 0)
        out.append(items[start:end])
        start = end
    return [chunk for chunk in out if chunk]


def minimise_report(recording, before, after, fails, max_attempts=200):
    """Full minimisation record for the assessment: inputs, result and reproducibility."""
    result = minimise(steps_of(recording), fails, max_attempts)
    return {
        "format": FORMAT,
        "kind": "minimisation",
        "recording": recording["name"],
        "recording_sha256": digest(recording),
        "signature_before": signature(before),
        "signature_after": signature(after),
        "minimal_sha256": result["sha256"],
        "minimal_ids": [step["id"] for step in result["minimal"]],
        "removed_ids": [step["id"] for step in result["removed"]],
        "attempts": result["attempts"],
        "reproduces": result["reproduces"],
        "deterministic": True,
    }


def merge_assessments(parts):
    """Combine several assessments (one per recording) into one document."""
    checks, blockers, deviations, stale = [], [], [], []
    for part in parts:
        prefix = part["recording"] + ":"
        for check in part["checks"]:
            row = copy.deepcopy(check)
            row["id"] = prefix + row["id"]
            checks.append(row)
        blockers += part["blockers"]
        deviations += part["deviations"]
        stale += [dict(item, recording=part["recording"]) for item in part["stale_deviations"]]
    return {
        "format": FORMAT,
        "kind": "assessment",
        "recordings": [
            {"name": p["recording"], "sha256": p["recording_sha256"], "native": p["native"]["run"], "web": p["web"]["run"]}
            for p in parts
        ],
        "checks": checks,
        "counts": _counts(checks),
        "deviations": deviations,
        "stale_deviations": stale,
        "blockers": blockers,
    }


def _counts(checks):
    counts = dict.fromkeys(STATUS, 0)
    for check in checks:
        counts[check["status"]] += 1
    return counts


def validate_assessment(doc):
    """Structural check of an assessment document."""
    errors = []
    if not isinstance(doc, dict):
        return ["beoordeling moet een object zijn"]
    if doc.get("format") != FORMAT:
        errors.append("format moet %s zijn" % FORMAT)
    if doc.get("kind") != "assessment":
        errors.append("kind moet assessment zijn")
    checks = doc.get("checks")
    if not isinstance(checks, list):
        return errors + ["checks moet een lijst zijn"]
    for index, check in enumerate(checks):
        if not isinstance(check, dict) or not isinstance(check.get("id"), str):
            errors.append("checks[%d] moet een id hebben" % index)
            continue
        if check.get("status") not in STATUS:
            errors.append("checks[%d]: onbekende status %r" % (index, check.get("status")))
        if not isinstance(check.get("detail"), str):
            errors.append("checks[%d].detail moet tekst zijn" % index)
    return errors
