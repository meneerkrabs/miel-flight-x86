"""Bounded live UI probes and count-only comparison. Never transfer game assets."""

import json, math, os, random, sys
from pathlib import Path
from flight_ci_compare import (
    parse_web,
    timeline,
    tour_verdict,
    TOUR_EXPECT,
    GRID,
)


def step_id(index, verb):
    """Shared step id of the road/water semantic actions: rw_<index>_<verb>."""
    if type(index) is not int or index < 0 or not isinstance(verb, str) or not verb:
        raise ValueError("bad step")
    return "rw_%d_%s" % (index, verb)


def coverage(row):
    if (
        set(row) != {"total", "complete", "unknown"}
        or not all(type(v) is int and v >= 0 for v in row.values())
        or row["total"] < 1
        or row["complete"] + row["unknown"] != row["total"]
    ):
        raise ValueError("invalid coverage snapshot")
    return "BLOCKED" if row["unknown"] else "INVENTORY ACCOUNTED FOR"


def fuzz(seed):
    rng = random.Random(seed)
    return [(rng.randrange(640), rng.randrange(480)) for _ in range(24)]


def paired(native, web):
    results = {}
    rows = timeline(native)
    features = web.get("features", {})
    coords = {
        "shelf_xy": (197, 216),
        "inside_xy": (53, 273),
        "outside_xy": (103, 201),
        "inside_from_shelf": (53, 273),
    }
    probes = {
        p["label"]: (p.get("x"), p.get("y"))
        for p in native.get("observation", {}).get("pointer_probes", [])
    }
    for prev, cur in zip(rows, rows[1:]):
        name = cur["label"]
        expect = TOUR_EXPECT.get(name)
        if (
            name not in coords
            or probes.get(name) != coords[name]
            or expect not in features
        ):
            continue
        if not all(
            sum(v.values()) == GRID and v.get("invalid", 0) == 0
            for v in (prev["classes"], cur["classes"], features[expect])
        ):
            continue
        results[name] = tour_verdict(name, cur, prev, features)["status"]
    from flight_ci_compare import hotspot_verdict, similarity

    for prev, cur in zip(rows, rows[1:]):
        if cur["label"] != "door_400_240" or probes.get(cur["label"]) != (400, 240):
            continue
        for h in web.get("hotspots", []):
            if (h["x"], h["y"], h["before"]) != (400, 240, "outside"):
                continue
            outside = features.get("hangar_outside_103_201")
            if not outside or similarity(prev["classes"], outside) < 0.95:
                continue
            if not all(
                sum(v.values()) == GRID and v.get("invalid", 0) == 0
                for v in (prev["classes"], cur["classes"], outside)
            ):
                continue
            results["door_400_240"] = hotspot_verdict(
                h, {"x": 400, "y": 240}, cur, features, prev
            )["status"]
    return results


def emit(line):
    print(line, flush=True)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            print("- " + line, file=f)


def web_probe():
    from flight_beta import run

    if os.environ["REQUIRE_FIXTURE"] != "regression":
        return run()
    import contextlib, io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = run()
    print(buf.getvalue(), end="")
    if rc:
        return rc
    w = parse_web(buf.getvalue())
    data = {
        "sha": os.environ["GITHUB_SHA"],
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "features": w["features"],
        "hotspots": w["hotspots"],
    }
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("metrics=" + json.dumps(data, separators=(",", ":")), file=out)
    return 0


def diff():
    native = json.loads(os.environ["NATIVE_METRICS"])
    web = json.loads(os.environ["WEB_METRICS"])
    for doc in (native, web):
        if (
            doc["sha"] != os.environ["GITHUB_SHA"]
            or doc["attempt"] != os.environ["GITHUB_RUN_ATTEMPT"]
        ):
            raise ValueError("stale evidence")
    if not native or not all(
        native.get(k) is True
        for k in ("iso_sha256_matched", "executable_sha256_matched")
    ):
        raise ValueError("unverified edition")
    if os.getenv("SEMANTIC_SEED"):
        from semantic_paths import assess_paths

        if not assess_paths(native, web, int(os.environ["SEMANTIC_SEED"]), emit):
            return 1
    from sweep_reduce import door_sample

    emit("Door sample " + json.dumps(door_sample(native, web), sort_keys=True))
    results = paired(native, web)
    for k, v in results.items():
        emit("Flight hangar colour-grid transition / " + k + ": " + v)
    emit("Car, boat, missions and native flight physics: ONBESLIST (not paired here).")
    if results.pop("door_400_240", "ONBESLIST") != "OVEREEN":
        print("::warning::Door 400,240 unresolved or different; no full parity claim.")
    if "AFWIJKING" in results.values():
        return 1
    if (
        not {"shelf_xy", "outside_xy", "inside_from_shelf"}.issubset(results)
        or "ONBESLIST" in results.values()
    ):
        return 2
    return 0


def exercise(page, world, click):
    def wait(scene):
        emit("Waiting for " + scene)
        page.wait_for_function(
            "s=>game.state.current===s && !game.load.isLoading && game.state._created && game.input.enabled",
            arg=scene,
            timeout=45000,
        )
        page.wait_for_timeout(1500)

    def step(x, y, target):
        click(page, x, y)
        wait(target)

    def explore(scene):
        seed = int(os.getenv("SEED", "17"))
        for x, y in fuzz(seed):
            page.mouse.move(x, y)
            page.wait_for_timeout(65)
        if not page.evaluate("s=>game.state.current===s&&!game.paused", scene):
            raise RuntimeError("hover changed scene")
        emit(f"Hover sweep: 24 samples, seed {seed}")

    from flight_beta import features
    from semantic_paths import target, motion, progress

    seed = int(os.environ.get("SEMANTIC_SEED") or os.environ.get("SEED", "17"))
    # The native car/boat adapter (private) pairs its snapshots by these ids: one
    # ordinary click per action, the colour classes before and after it, and the
    # views it connects. Counts only, like every other web observation.
    emit("World: " + world)
    emit("Start condition: " + os.environ.get("ROAD_WATER_START", "unknown"))
    emit("Semantic seed: " + str(seed))
    counter = [0]

    def act(verb, destination):
        sid = step_id(counter[0], verb)
        counter[0] += 1
        emit("Semantic action: " + verb)
        initial = progress(page)
        x, y = target(verb, "web")
        before = page.evaluate("game.state.current")
        features(page, sid + "_before")
        step(x, y, destination)
        emit(
            "Hotspot %s (%d,%d): %s -> %s"
            % (sid, x, y, before, page.evaluate("game.state.current"))
        )
        features(page, sid)
        observed = progress(page)
        if initial != observed:
            emit(
                f"Observed profile transition: {initial} to {observed} (not unlock evidence)"
            )
        if any(
            before and not after for before, after in zip(initial[:2], observed[:2])
        ):
            raise RuntimeError("world access regressed")

    if world == "car":
        explore("garage")
        for _ in range(1 + seed % 3):
            act("visit_scrapyard", "junk")
            act("return_to_garage", "garage")
        emit("Car: garage to scrapyard and back.")
        return
    if world != "boat":
        raise ValueError("unknown world")
    page.keyboard.press("w")
    wait("worldselect")
    click(page, 416, 215)
    page.wait_for_function(
        "['zee_intro','shipyard_hall'].includes(game.state.current)&&game.state._created&&!game.load.isLoading",
        timeout=70000,
    )
    if page.evaluate("game.state.current==='zee_intro'"):
        page.keyboard.press("Enter")
    wait("shipyard_hall")
    for i in range(1 + seed % 2):
        act("open_designs", "blueprint")
        if i == 0:
            explore("blueprint")
        act("exit_designs", "shipyard_hall")
    act("go_quay", "quay")
    act("launch_boat", "seaworld")
    page.wait_for_function("!!game.state.getCurrentState().driveBoat?.enabled")

    def point():
        return page.evaluate(
            "()=>{let p=game.state.getCurrentState().driveBoat.position;return [p.x,p.y]}"
        )

    a = point()
    page.wait_for_timeout(1200)
    b = point()
    page.keyboard.down("ArrowUp")
    try:
        page.wait_for_timeout(1200)
    finally:
        page.keyboard.up("ArrowUp")
    c = point()
    idle = math.dist(a, b)
    move = math.dist(b, c)
    if not all(math.isfinite(v) for v in (idle, move)) or move <= max(1, idle + 0.5):
        raise ValueError("motion not established")
    motion(page, "boat", seed)
    emit(f"Boat: blueprint exit, quay, launch, movement {move:.2f} vs idle {idle:.2f}.")


if __name__ == "__main__":
    if sys.argv[1] == "web":
        sys.exit(web_probe())
    if sys.argv[1] == "diff":
        sys.exit(diff())
    doc = json.loads(Path("ci/coverage-nl.json").read_text())
    status = coverage(doc["counts"])
    emit(
        f"NL flight, private ledger snapshot {doc['revision']}: {doc['counts']['complete']} / {doc['counts']['total']} reviewed with evidence. {status}. Not a release assertion."
    )
