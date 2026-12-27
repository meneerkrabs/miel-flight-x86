"""Longer input sweeps in bounded batches, plus reduction of deviations by replay.

Every attempt is a fresh, isolated browser process with the same start condition
and ordinary keyboard input only. Public output is verbs, durations, counts and
coarse signatures: no pixels, save data or error text.
"""

import hashlib, json, os, re, subprocess, sys, time
from pathlib import Path

from flight_replay import minimise
from semantic_paths import MOTION, sweep, verdict

# Ordinary input held before a sweep; each is something any player can do.
STARTS = ("rest", "turned", "pushed")
PUSH = {"boat": ("forward", 800), "plane": ("climb", 600)}
# Only these end states are treated as defects. A crash or leaving the scene is
# legitimate play: it ends the batch and is reported, but is not reduced.
DEFECTS = ("pageerror", "nonfinite", "lost_access")
BATCH_STEPS = 250
PLAY_SECONDS = 90
ATTEMPT_SECONDS = 200
RESULT = "Sweep result "


def start_steps(world, name):
    if world not in MOTION or name not in STARTS:
        raise ValueError("unknown start condition")
    return {"rest": [], "turned": [("left", 700)], "pushed": [PUSH[world]]}[name]


def windows(route, depth):
    return {tuple(route[i : i + depth]) for i in range(len(route) - depth + 1)}


def batch(length, offset, size, depth):
    """Slice bounds for new steps [offset, offset+size), with depth-1 context."""
    if not 0 <= offset < length or size <= 0:
        raise ValueError("bad batch")
    return max(0, offset - depth + 1), min(length, offset + size)


def rotation(length, run_number):
    """Start of a scheduled run: two batches further each time, never a short remainder mid-batch."""
    chunks = -(-length // BATCH_STEPS)
    # An odd stride visits every chunk when the count is not a multiple of it.
    stride = 2 if chunks % 2 else 1
    return run_number * stride % chunks * BATCH_STEPS


def encode(world, plan):
    verbs = list(MOTION[world])
    return ",".join(f"{verbs.index(v)}:{ms}" for v, ms in plan)


def decode(world, text):
    verbs, plan = list(MOTION[world]), []
    for item in filter(None, text.split(",")):
        m = re.fullmatch(r"(\d):(\d{1,4})", item)
        if not m or int(m[1]) >= len(verbs) or not 0 < int(m[2]) <= 1000:
            raise ValueError("bad plan")
        plan.append([verbs[int(m[1])], int(m[2])])
    return plan


def planned_steps(world, seed, depth):
    return [[v, (100, 150, 200)[(seed + i) % 3]] for i, v in enumerate(sweep(world, seed, depth))]


def play(plan, execute, clock, seconds):
    """Run steps until done, failure or the hard time limit. A failing step is not counted."""
    begin, done, failure = clock(), 0, ""
    for verb, ms in plan:
        if clock() - begin >= seconds:
            return {"done": done, "failure": "", "stopped": True}
        failure = execute(verb, ms)
        if failure:
            break
        done += 1
    return {"done": done, "failure": failure, "stopped": False}


def coverage(world, depth, verbs, done):
    return {
        "space": len(MOTION[world]) ** depth,
        "planned": len(windows(verbs, depth)),
        "played": len(windows(verbs[:done], depth)),
    }


class _OutOfBudget(Exception):
    pass


def reduce(plan, attempt, signature, clock=time.monotonic, seconds=600, max_attempts=60):
    """Shrink `plan` while `attempt(plan)` returns the same signature.

    `attempt` returns a signature ("" is a pass) or None when it could not judge.
    1-minimality is claimed only after the result reproduced twice more and every
    single-step removal twice gave a definite other outcome.
    """
    begin, used = clock(), 0
    best = [list(step) for step in plan]
    out = {"signature": signature, "reproduces": False, "one_minimal": False,
           "independent_of_steps": False, "rechecks": 0, "exhausted": False}

    def run(candidate):
        nonlocal used
        if used >= max_attempts or clock() - begin >= seconds:
            raise _OutOfBudget
        used += 1
        return attempt(candidate)

    def fails(candidate):
        nonlocal best
        same = run(candidate) == signature
        if same and len(candidate) <= len(best):
            best = list(candidate)
        return same

    try:
        if run(best) == signature:
            out["reproduces"] = True
            if fails([]):
                out["independent_of_steps"] = True
            else:
                # Repeat until the double checks agree nothing can be removed.
                while True:
                    best = minimise(best, fails, max_attempts)["minimal"] or best
                    current = list(best)
                    again = [run(current) for _ in range(2)]
                    out["rechecks"] = sum(r == signature for r in again)
                    if out["rechecks"] < 2:
                        break
                    proven, smaller = True, None
                    for i in range(len(current)):
                        neighbour = current[:i] + current[i + 1 :]
                        results = [run(neighbour) for _ in range(2)]
                        if results == [signature] * 2 and neighbour:
                            smaller = neighbour
                            break
                        proven &= None not in results and signature not in results
                    if smaller is None:
                        out["one_minimal"] = proven
                        break
                    best = smaller
    except _OutOfBudget:
        out["exhausted"] = True
    out.update(minimal=best, attempts=used, original_length=len(plan))
    return out


def door_sample(native, web):
    """One paired observation of the (400,240) door: with the click and without it."""
    from flight_ci_compare import similarity

    features = web.get("features") or {}
    refs = {"inside": features.get("hangar_inside_entry"), "outside": features.get("hangar_outside_103_201")}
    out = {"empty": "ONBESLIST", "step": None}
    rows = ((native or {}).get("observation") or {}).get("timeline") or []
    at = [i for i, r in enumerate(rows) if r.get("label") == "door_400_240"]
    hot = [h for h in web.get("hotspots") or [] if (h.get("label"), h.get("x"), h.get("y")) == ("door_400_240", 400, 240)]
    if len(at) != 1 or not at[0] or len(hot) != 1 or not all(refs.values()) or hot[0]["before"] != "outside":
        return out
    before, after = rows[at[0] - 1]["classes"], rows[at[0]]["classes"]
    # No input yet: both builds show the outside view.
    if verdict(before, refs["outside"], "outside", refs) != "OVEREEN":
        return out
    out["empty"] = "OVEREEN"
    seen = [name for name, ref in refs.items() if similarity(after, ref) >= 0.95]
    if len(seen) == 1:
        native_view, web_view = seen[0], hot[0]["after"]
        out["step"] = "" if native_view == web_view else f"door_400_240|native={native_view}|web={web_view}"
    return out


def door_proof(samples):
    signature = samples[0]["step"] if samples else None
    same = bool(signature) and all(s["step"] == signature and s["empty"] == "OVEREEN" for s in samples)
    return {"signature": signature, "minimal": ["door_400_240"], "rechecks": max(0, len(samples) - 1),
            "one_minimal": same and len(samples) >= 3}


# --- browser side -----------------------------------------------------------

STATUS = """world=>{const s=game.state.getCurrentState(),name=game.state.current;
if(s.crashed)return ['crashed',null];if(name!==(world==='plane'?'flight_world':'seaworld'))return ['left_'+name,null];
if(game.paused)return ['paused',null];if(game.load.isLoading)return ['loading',null];
const p=world==='plane'?s.flight&&[s.flight.x,s.flight.z,s.flight.y,s.flight.heading]:s.driveBoat&&s.driveBoat.enabled&&[s.driveBoat.position.x,s.driveBoat.position.y];
if(!p)return ['disabled',null];return p.every(Number.isFinite)?['',p]:['nonfinite',null]}"""


def drive(page, world, seed):
    """Play one batch (or one replay plan) in an already reached world and publish the result."""
    from semantic_paths import progress

    depth = int(os.environ["SWEEP_DEPTH"])
    start = os.environ.get("SWEEP_START", "rest")
    replaying = "SWEEP_PLAN" in os.environ
    if replaying:
        plan, begin, offset = decode(world, os.environ["SWEEP_PLAN"]), 0, 0
    else:
        route = planned_steps(world, seed, depth)
        offset = int(os.environ["SWEEP_OFFSET"])
        begin, end = batch(len(route), offset, BATCH_STEPS, depth)
        plan = route[begin:end]
    errors = []
    page.on("pageerror", lambda e: errors.append(hashlib.sha256(str(e).encode()).hexdigest()[:8]))
    access = progress(page)[:2]
    count = [0]

    def status():
        if errors:
            return "pageerror_" + errors[0]
        return page.evaluate(STATUS, world)[0]

    def execute(verb, ms):
        key = MOTION[world][verb]
        if key:
            page.keyboard.down(key)
        try:
            page.wait_for_timeout(ms)
        finally:
            if key:
                page.keyboard.up(key)
        count[0] += 1
        failure = status()
        if not failure and (replaying or count[0] % 8 == 0 or count[0] == len(plan)):
            if any(a and not b for a, b in zip(access, progress(page)[:2])):
                failure = "lost_access"
        return failure

    failure = status()
    for verb, ms in start_steps(world, start):
        failure = failure or execute(verb, ms)
    if failure:
        out = {"done": 0, "failure": failure, "stopped": False, "in_start": True}
    else:
        count[0] = 0
        out = play(plan, execute, time.monotonic, PLAY_SECONDS)
    out.update(world=world, start=start, depth=depth, seed=seed, offset=offset, begin=begin)
    print(RESULT + json.dumps(out, sort_keys=True), flush=True)


def game():
    """One game process: the shared web probe with the sweep in place of the fixed checks.

    Hooked from outside so ci/flight_beta.py stays untouched: the hangar tour is
    skipped (only the ready view is awaited), takeoff ends at airborne without the
    fixed telemetry script (that script held keys for nine seconds, so 'rest' used to
    start mid-flight), and `motion` is the sweep driver.
    """
    import flight_beta, semantic_paths

    def ready(page):
        page.wait_for_function(
            "game.state.current==='flight_hangar' && game.state.getCurrentState().currentView==='inside'",
            timeout=90000,
        )
        page.wait_for_timeout(2000)

    flight_beta.hangar = ready
    flight_beta.flight = flight_beta.takeoff
    semantic_paths.motion = drive
    return flight_beta.run()


# --- orchestrator -----------------------------------------------------------


def emit(line):
    print(line, flush=True)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            print("- " + line, file=f)


def child(extra):
    """One fresh game process; None when it produced no result within the limit."""
    env = dict(os.environ, **extra)
    env.pop("GITHUB_STEP_SUMMARY", None)
    env["SEMANTIC_SEED"] = env["SWEEP_SEED"]
    try:
        done = subprocess.run(
            [sys.executable, "-Bu", str(Path(__file__)), "game"],
            env=env, capture_output=True, text=True, timeout=ATTEMPT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return None
    lines = [l for l in done.stdout.splitlines() if l.startswith(RESULT)]
    if len(lines) != 1:
        # Stages and the failure state are short diagnostic lines without secrets;
        # the orchestrator shows them all so a timeout can be read, not guessed.
        for l in done.stdout.splitlines():
            if l.startswith(("Stage: ", "FAILED at ", "At failure: ")):
                print(l, flush=True)
        return None
    return json.loads(lines[0][len(RESULT):])


def kind(failure):
    return failure if failure.startswith(DEFECTS) else ""


def orchestrate(run=child, clock=time.monotonic):
    world = {"boat": "boat", "airborne": "plane"}[os.environ["REQUIRE_FIXTURE"]]
    depth, seed = int(os.environ["SWEEP_DEPTH"]), int(os.environ.get("SWEEP_SEED") or 1)
    if depth not in (4, 5, 6):
        raise ValueError("depth must be 4, 5 or 6")
    budget = int(os.environ.get("SWEEP_SECONDS") or 420)
    start = os.environ.get("SWEEP_START", "rest")
    route = planned_steps(world, seed, depth)
    verbs = [v for v, _ in route]
    given = os.environ.get("SWEEP_OFFSET")
    # Without an explicit checkpoint, scheduled runs rotate through the route.
    offset = int(given) if given else rotation(len(route), int(os.environ.get("GITHUB_RUN_NUMBER") or 0))
    first, planned, played, batches, defect = offset, set(), set(), 0, None
    begin = clock()
    env = {"SEED": str(seed), "SWEEP_SEED": str(seed)}
    while offset < len(route) and clock() - begin + ATTEMPT_SECONDS <= budget:
        low, high = batch(len(route), offset, BATCH_STEPS, depth)
        planned |= windows(verbs[low:high], depth)
        result = run(dict(env, SWEEP_OFFSET=str(offset)))
        batches += 1
        if result is None:
            emit(f"Sweep {world}/{start}: batch at offset {offset} gave no result; ONBESLIST")
            break
        played |= windows(verbs[low : low + result["done"]], depth)
        failure = result["failure"]
        reached = low + result["done"]
        if failure:
            emit(f"Sweep {world}/{start}: batch ended at step {reached}: {failure}"
                 + (" (defect)" if kind(failure) else " (ordinary end state, not a defect)"))
        if kind(failure):
            defect = (failure, route[low : reached + 1])
        # Always move forward; a skipped step stays visible as an unplayed window.
        offset = max(offset + 1, reached + (1 if failure else 0))
        emit("Checkpoint " + json.dumps({"world": world, "start": start, "depth": depth, "seed": seed, "next_offset": offset}))
        if defect or result.get("in_start"):
            break
    emit(f"Coverage {world}/{start} depth {depth} seed {seed}: {len(played)} played / {len(planned)} planned "
         f"/ {len(MOTION[world]) ** depth} possible unique windows; steps {first}-{offset} of {len(route)}; {batches} batches")
    if defect:
        signature, plan = defect

        def attempt(candidate):
            result = run(dict(env, SWEEP_PLAN=encode(world, candidate)))
            if result is None or result["stopped"] or result.get("in_start"):
                return None
            return result["failure"]

        reduced = reduce(plan, attempt, signature, clock=clock, seconds=max(0, budget + 600 - (clock() - begin)))
        reduced["start"] = start
        reduced["minimal"] = encode(world, reduced["minimal"])
        emit("Reduction " + json.dumps(reduced, sort_keys=True))
        return 1
    return 0 if played else 2


def door(run_ids):
    """Private helper: judge the door from published logs of existing paired runs."""
    from flight_ci_compare import parse_native, parse_web, split_jobs

    samples = []
    for run_id in run_ids:
        log = subprocess.run(["gh", "run", "view", run_id, "--repo", "meneerkrabs/miel-flight-x86", "--log"],
                             capture_output=True, text=True, check=True).stdout
        jobs = split_jobs(log)
        native = [parse_native(t) for n, t in jobs.items() if n.startswith("native-flight")]
        web = [parse_web(t) for n, t in jobs.items() if "regression" in n]
        sample = door_sample(native[0] if native else None, web[0] if web else {})
        print(run_id, json.dumps(sample))
        samples.append(sample)
    print(json.dumps(door_proof(samples)))


if __name__ == "__main__":
    if sys.argv[1:2] == ["door"]:
        door(sys.argv[2:])
    elif sys.argv[1:2] == ["game"]:
        sys.exit(game())
    else:
        sys.exit(orchestrate())
