"""Bounded live UI probes and count-only comparison. Never transfer game assets."""

import json, math, os, random, subprocess, sys, time
from pathlib import Path
from flight_ci_compare import (
    parse_native,
    parse_web,
    timeline,
    tour_verdict,
    TOUR_EXPECT,
    GRID,
)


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


def diff():
    def gh(endpoint):
        return subprocess.check_output(
            ["gh", "api", "repos/meneerkrabs/miel-flight-x86/actions/" + endpoint],
            text=True,
            timeout=45,
            stderr=subprocess.DEVNULL,
        )

    run = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    jobs = json.loads(gh(f"runs/{run}/attempts/{attempt}/jobs?per_page=100"))["jobs"]

    def fetch(label):
        matches = [
            j
            for j in jobs
            if j["name"].endswith(label)
            and j["conclusion"] == "success"
            and j["head_sha"] == os.environ["GITHUB_SHA"]
        ]
        if len(matches) != 1:
            raise ValueError("missing or duplicate job")
        for i in range(5):
            try:
                return gh("jobs/%d/logs" % matches[0]["id"])
            except subprocess.SubprocessError:
                time.sleep(5)
        raise RuntimeError("job log unavailable")

    native = parse_native(fetch("extract-in-one-job"))
    web = parse_web(fetch("web-contract (regression)"))
    if not native or not all(
        native.get(k) is True
        for k in ("iso_sha256_matched", "executable_sha256_matched")
    ):
        raise ValueError("unverified edition")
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

    if world == "car":
        explore("garage")
        step(521, 89, "junk")
        step(32, 214, "garage")
        emit("Car: garage to scrapyard and back.")
        return
    if world != "boat":
        raise ValueError("unknown world")
    page.keyboard.press("w")
    wait("worldselect")
    click(page, 416, 215)
    page.wait_for_function("['zee_intro','shipyard_hall'].includes(game.state.current)&&game.state._created&&!game.load.isLoading",timeout=70000)
    if page.evaluate("game.state.current==='zee_intro'"):
        page.keyboard.press('Enter')
    wait("shipyard_hall")
    step(136, 355, "blueprint")
    explore("blueprint")
    step(77, 252, "shipyard_hall")
    step(290, 301, "quay")
    step(493, 355, "seaworld")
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
    emit(f"Boat: blueprint exit, quay, launch, movement {move:.2f} vs idle {idle:.2f}.")


if __name__ == "__main__":
    if sys.argv[1] == "diff":
        sys.exit(diff())
    doc = json.loads(Path("ci/coverage-nl.json").read_text())
    status = coverage(doc["counts"])
    emit(
        f"NL flight, private ledger snapshot {doc['revision']}: {doc['counts']['complete']} / {doc['counts']['total']} reviewed with evidence. {status}. Not a release assertion."
    )
