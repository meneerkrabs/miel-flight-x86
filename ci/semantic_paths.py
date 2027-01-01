"""Semantic state paths. A plan contains no buttons, keys or coordinates.
Only the last-mile adapter emits ordinary player input. No state writes.
"""

import hashlib, itertools, json, math, os, sys
from pathlib import Path
from flight_replay import validate_recording

HANGAR = {
    "open_shelf": ("inside", "shelf"),
    "close_shelf": ("shelf", "inside"),
    "leave_hangar": ("inside", "outside"),
    "enter_hangar": ("outside", "inside"),
}
POINTS = {
    "open_shelf": (197, 216),
    "close_shelf": (53, 273),
    "leave_hangar": (103, 201),
    "enter_hangar": (400, 240),
    "visit_scrapyard": (521, 89),
    "return_to_garage": (32, 214),
    "open_designs": (136, 355),
    "exit_designs": (612, 437),
    "go_quay": (290, 301),
    "launch_boat": (493, 355),
}
MOTION = {
    "boat": {
        "forward": "ArrowUp",
        "reverse": "ArrowDown",
        "left": "ArrowLeft",
        "right": "ArrowRight",
        "coast": None,
    },
    "plane": {
        "climb": "ArrowDown",
        "descend": "ArrowUp",
        "left": "ArrowLeft",
        "right": "ArrowRight",
        "coast": None,
    },
}


def target(verb, build):
    if build not in ("native", "web") or verb not in POINTS:
        raise ValueError("unknown adapter or verb")
    if verb == "enter_hangar" and build == "web":
        return (454, 168)
    return POINTS[verb]


def hangar_plan(seed):
    if type(seed) != int or not 0 <= seed < 2**64:
        raise ValueError("bad seed")
    plan = []
    state = "inside"
    for letter in ("AB", "BA")[seed % 2] + ("AA", "AB", "BA", "BB")[(seed // 2) % 4]:
        for verb in (
            ("open_shelf", "close_shelf")
            if letter == "A"
            else ("leave_hangar", "enter_hangar")
        ):
            start, end = HANGAR[verb]
            if start != state:
                raise ValueError("invalid action for current view")
            plan.append(
                {
                    "id": f"sem_{len(plan)}_{verb}",
                    "verb": verb,
                    "from": start,
                    "to": end,
                    "settle_ms": 1800
                    + int(
                        hashlib.sha256(f"{seed}:{len(plan)}".encode()).hexdigest()[:4],
                        16,
                    )
                    % 600,
                }
            )
            state = end
    return plan


def sequences(world, depth):
    if type(depth) != int or not 1 <= depth <= 6 or world not in MOTION:
        raise ValueError("out of budget")
    yield from itertools.product(MOTION[world], repeat=depth)


def compile_tour(seed, build):
    path = Path(__file__).parent / "replay/hangar_tour.json"
    doc = json.loads(path.read_text())
    if doc["steps"][0]["id"] != "door_400_240":
        raise ValueError("starting state not established")
    steps = []
    for action in hangar_plan(seed):
        x, y = target(action["verb"], build)
        steps.append(
            {
                "id": action["id"],
                "input": {"type": "click", "x": x, "y": y},
                "settle_ms": action["settle_ms"],
            }
        )
    doc["steps"][1:1] = steps
    if validate_recording(doc):
        raise ValueError("invalid recording")
    path.write_text(json.dumps(doc, indent=2) + "\n")
    print("Semantic seed", seed, build, ",".join(a["verb"] for a in hangar_plan(seed)))


def valid(v):
    return (
        bool(v)
        and all(type(n) == int and n >= 0 for n in v.values())
        and sum(v.values()) == 768
        and not v.get("invalid")
    )


def verdict(native, web, expected, refs=None):
    from flight_ci_compare import similarity

    if not refs or not all(valid(v) for v in (native, web, refs.get(expected))):
        return "ONBESLIST"
    if similarity(web, refs[expected]) < 0.95:
        return "ONBESLIST"
    return "OVEREEN" if similarity(native, web) >= 0.95 else "AFWIJKING"


def assess_paths(native, web, seed, emit):
    f = web["features"]
    refs = {
        k: f.get(v)
        for k, v in {
            "inside": "hangar_inside_entry",
            "shelf": "hangar_shelf_197_216",
            "outside": "hangar_outside_103_201",
        }.items()
    }
    rows = native["observation"]["timeline"]
    probes = native["observation"]["pointer_probes"]
    ok = True
    for a in hangar_plan(seed):
        sid = a["id"]
        obs = [i for i, v in enumerate(rows) if v["label"] == sid]
        ns = [p for p in probes if p["label"] == sid]
        ws = [h for h in web["hotspots"] if h["label"] == sid]
        result = "ONBESLIST"
        if len(obs) == len(ns) == len(ws) == 1 and obs[0] > 0:
            n, w = ns[0], ws[0]
            i = obs[0]
            prev = rows[i - 1]["classes"]
            if (
                (n["x"], n["y"]) == target(a["verb"], "native")
                and (w["x"], w["y"]) == target(a["verb"], "web")
                and w["before"] == a["from"]
                and verdict(prev, refs[a["from"]], a["from"], refs) == "OVEREEN"
            ):
                result = (
                    verdict(rows[i]["classes"], f.get(sid), a["to"], refs)
                    if w["after"] == a["to"]
                    else "AFWIJKING"
                )
        emit(f"Semantic {sid}: {result}")
        ok &= result == "OVEREEN"
    return ok


def sweep(world, seed, depth=3):
    """Euler tour: every ordered window of `depth` inputs exactly once."""
    if depth == 1:
        raise ValueError("out of budget")
    edges = {}
    for window in sequences(world, depth):
        edges.setdefault(window[:-1], []).append(window[-1])
    for context, options in edges.items():
        options.sort(
            key=lambda k: hashlib.sha256(f"{seed}:{context}:{k}".encode()).digest()
        )
    stack = [("coast",) * (depth - 1)]
    order = []
    while stack:
        context = stack[-1]
        if edges[context]:
            stack.append(context[1:] + (edges[context].pop(),))
        else:
            order.append(stack.pop())
    order.reverse()
    return list(order[0]) + [context[-1] for context in order[1:]]


def progress(page):
    # Aggregate, read-only. No profile names, save data or mission text in logs.
    return page.evaluate("""()=>{const u=game.mulle.user, count=v=>v==null?null:Object.values(v).filter(x=>Number(x)>0).length;
      return [!!u.scheepswerfUnlocked,!!u.flightUnlocked,count(u.CompletedMissions),count(u.Missions?.CompletedMissions),count(u.DIPL)]}""")


def motion(page, world, seed):
    route = sweep(world, seed)
    seen = set()
    start = progress(page)
    last = start
    print("Sweep start", world, seed, "progress", start, flush=True)
    for index, verb in enumerate(route):
        key = MOTION[world][verb]
        ms = (100, 150, 200)[(seed + index) % 3]
        before = observe(page, world)
        if key:
            page.keyboard.down(key)
        try:
            page.wait_for_timeout(ms)
        finally:
            if key:
                page.keyboard.up(key)
        try:
            after = observe(page, world)
        except ValueError:
            from sweep_reduce import STATUS

            status = page.evaluate(STATUS, world)[0]
            if status == "crashed" or status == "paused" or status.startswith("left_"):
                print(
                    f"Sweep {world} ended early at step {index}: {status}; "
                    f"{len(seen)} windows played, ordinary end state",
                    flush=True,
                )
                return
            print(
                "Interrupted",
                world,
                index,
                verb,
                "completed triples",
                len(seen),
                "not a confirmed bug",
                flush=True,
            )
            raise
        if index >= 2:
            seen.add(tuple(route[index - 2 : index + 1]))
        print(
            "Transition",
            index,
            verb,
            ms,
            "delta",
            *[round(b - a, 3) for a, b in zip(before, after)],
            flush=True,
        )
        if index % 8 == 0 or index == len(route) - 1:
            now = progress(page)
            if now != last:
                print("Progress change", index, now, flush=True)
                last = now
            if any(prev and not cur for prev, cur in zip(start[:2], now[:2])):
                raise RuntimeError("lost world access during movement")
    if seen != set(sequences(world, 3)):
        raise RuntimeError("incomplete traversal")
    print(
        "Played",
        world,
        len(seen),
        "distinct overlapping input triples, one continuous run; not independent states",
        flush=True,
    )


def observe(page, world):
    v = page.evaluate(
        """world=>{const s=game.state.getCurrentState();if(game.paused||s.crashed||game.load.isLoading)return null;if(world==='plane'&&game.state.current==='flight_world'&&s.flight){const f=s.flight;return [f.x,f.z,f.y,f.heading]}if(world==='boat'&&game.state.current==='seaworld'&&s.driveBoat?.enabled){const p=s.driveBoat.position;return [p.x,p.y]}return null}""",
        world,
    )
    if not v or not all(type(x) in (int, float) and math.isfinite(x) for x in v):
        raise ValueError("motion interrupted or nonfinite state")
    return v


if __name__ == "__main__":
    if sys.argv[1] == "enumerate":
        for world in MOTION:
            print(
                world,
                sum(1 for _ in sequences(world, 6)),
                "length-six plans enumerated offline, NOT played",
            )
    else:
        compile_tour(int(os.environ["SEMANTIC_SEED"]), sys.argv[1])
