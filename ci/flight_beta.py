"""Read the deployed beta; never treat a static contract as a gameplay trace."""

import hashlib, json, os, re, sys, time
from pathlib import Path
from urllib.parse import urlsplit

from flight_replay import (
    RECEIPTS,
    REGION_BOX,
    REGION_SIDE,
    REGION_TOLERANCE,
    observation as replay_observation,
    steps_of,
    validate_recording,
)

ROOT = Path(__file__).resolve().parents[1] / "content/miel_vliegt"
REPLAY_DIR = Path(__file__).resolve().parent / "replay"
# Recordings that follow the hangar tour when their file exists (added one PR later).
FOLLOWUPS = ("montage",)
URL = "https://mielmonteur.nl/"
KEYS = ("world", "controls", "simulation")
# Coarse colour classes over a 32x24 grid of the 640x480 canvas. The native
# probe (ci/window.ps1) classifies the same grid with the same thresholds, so
# both sides publish counts only, never pixels.
CLASSES = ("black", "white", "grey", "red", "orange", "yellow", "brown", "green", "blue", "invalid")
GRID = 32 * 24
SAMPLE = (
    "()=>{const s=game.state.getCurrentState(),f=s.flight;"
    "if(!f||s.crashed||s.flightUnavailableReason||s.cockpitMap)return null;"
    "return [f.x,f.z,f.y,f.heading]}"
)
NUMERIC = (
    "()=>{const f=game.state.getCurrentState().flight;const o={};"
    "for(const k of Object.keys(f)){const v=f[k];"
    "if(typeof v==='number'&&isFinite(v))o[k]=Math.round(v*100)/100}return o}"
)
STATE = (
    "()=>{const s=game.state.getCurrentState();return [game.state.current,!!s.crashed,"
    "!!s.cockpitMap,s.flightUnavailableReason||null]}"
)
# Public scene layout: key names, array lengths and identifier-like strings with their
# numeric geometry, so the native probe can target the same spots with ordinary input.
LAYOUT = (
    "()=>{const s=game.state.getCurrentState(),o={keys:Object.keys(s).sort()};"
    "for(const k of Object.keys(s)){const v=s[k];"
    "if(Array.isArray(v)&&v.length&&typeof v[0]==='object'&&v[0]){"
    "o[k]={len:v.length,items:v.slice(0,16).map(p=>{const q={};"
    "for(const e of Object.keys(p)){const w=p[e];"
    "if(typeof w==='number'&&isFinite(w))q[e]=Math.round(w*10)/10;"
    "else if(typeof w==='string'&&w.length<24&&/^[A-Za-z0-9_-]+$/.test(w))q[e]=w;}return q;})}}}"
    "return o}"
)
NUMERIC_STATE = (
    "()=>{const s=game.state.getCurrentState(),o={};"
    "for(const k of ['vitals','hud','camera','weather','control']){const v=s[k];"
    "if(v&&typeof v==='object'){const q={};for(const e of Object.keys(v)){const w=v[e];"
    "if(typeof w==='number'&&isFinite(w))q[e]=Math.round(w*100)/100;else if(typeof w==='boolean')q[e]=w;}o[k]=q}}"
    "return o}"
)
# Rendered sprites of the hangar groups: texture keys and integer geometry only, so a
# drag can be aimed at the same place with ordinary pointer input in both builds.
SPRITES = (
    "()=>{const s=game.state.getCurrentState(),o={};"
    "const take=g=>Array.isArray(g)?g:(g&&Array.isArray(g.children)?g.children:"
    "(g&&g.children&&Array.isArray(g.children.children)?g.children.children:null));"
    "const desc=c=>({x:Math.round(c.x),y:Math.round(c.y),w:Math.round(c.width||0),h:Math.round(c.height||0),"
    "key:(typeof c.key==='string'&&/^[A-Za-z0-9_-]+$/.test(c.key))?c.key.slice(0,24):undefined,"
    "part:(typeof c.part_id==='number')?c.part_id:undefined,vis:!!c.visible});"
    "for(const k of ['cast','decorations','background','toolbox','door','progress']){"
    "const v=s[k];const g=v&&typeof v==='object'?take(v):null;if(g&&g.length)o[k]=g.slice(0,40).map(desc)}"
    "o.shelfNumber=(typeof s.shelfNumber==='number')?s.shelfNumber:undefined;return o}"
)
# Fixed ordinary keyboard holds, sampled every 250 ms; nothing is written to game state.
SCRIPT = (("Shift", 3.0), ("ArrowDown", 1.5), ("ArrowUp", 1.5), ("ArrowLeft", 0.9), (None, 2.0))
# Read-only part geometry of the current barn view: the projected bounds of every
# placement in 640x480 screen space and the part id the pick logic returns at its
# centre. Only integers leave the page; textures, names and pixels stay in the browser.
PARTS = (
    "()=>{const s=game.state.getCurrentState(),v=s.flightBarnView,r=v&&v.runtime,g=v&&v.groupId;"
    "if(!r||typeof r.interactionBounds!=='function'||g===null||g===undefined)return null;"
    "const h=s.flightSession.hangarPresentationSnapshot();let b=[];"
    "try{b=r.interactionBounds(g,h)||[]}catch(e){return {error:'bounds'}}"
    "const out=[];for(const q of b.slice(0,24)){const cx=Math.round((q.left+q.right)/2),cy=Math.round((q.top+q.bottom)/2);let p=null;"
    "try{const k=r.pick(g,cx,cy,h);p=k&&k.status==='PICKED'&&typeof k.partId==='number'?k.partId:null}catch(e){}"
    "out.push({x:Math.round(q.left),y:Math.round(q.top),w:Math.round(q.right-q.left),h:Math.round(q.bottom-q.top),cx,cy,part:p})}"
    "return out}"
)
VIEW = "()=>{const s=game.state.getCurrentState();return s&&typeof s.currentView==='string'?s.currentView:null}"
RECEIPT = (
    "()=>{const s=game.state.getCurrentState(),r=s&&s.lastBarnDragReceipt;"
    "return r&&typeof r.status==='string'?r.status:null}"
)
# Where the page was when the probe failed: a state name, flags and counts only.
# The menu and world-selector timeouts have no established cause; this is what the
# next failure publishes so the cause can be read from the log instead of guessed.
AT_FAILURE = (
    "()=>{const g=window.game,s=g&&g.state,n=s&&typeof s.current==='string'&&/^[A-Za-z0-9_-]{1,32}$/.test(s.current)?s.current:null;"
    "return {game:!!g,state:n,created:!!(s&&s._created),loading:!!(g&&g.load&&g.load.isLoading),"
    "input:!!(g&&g.input&&g.input.enabled),ready:document.readyState,login:location.pathname.endsWith('login.html'),"
    "resources:performance.getEntriesByType('resource').length}}"
)


def failure_state(page, failed, began):
    out = {"after_s": int(time.monotonic() - began), "request_failed": len(failed)}
    by_type = {}
    for kind in failed:
        by_type[kind] = by_type.get(kind, 0) + 1
    out["failed_types"] = by_type
    if page is not None:
        try:
            out.update(page.evaluate(AT_FAILURE))
        except Exception as error:
            out["evaluate"] = type(error).__name__
    return json.dumps(out, sort_keys=True)


def classify(r, g, b):
    mx, mn = max(r, g, b), min(r, g, b)
    if mx < 48:
        return "black"
    if mn > 220:
        return "white"
    if mx - mn < 28:
        return "grey"
    if b >= r and b >= g:
        return "blue"
    if g >= r and g >= b:
        return "green"
    if 100 * g >= 72 * r and 100 * b <= 60 * g:
        return "yellow"
    if r > 150 and 45 * r <= 100 * g <= 85 * r and 100 * b <= 55 * g:
        return "orange"
    if r < 170 and 100 * g <= 72 * r and 100 * b <= 75 * g and r - g > 25:
        return "brown"
    return "red"


def grid_counts(pixels):
    counts = dict.fromkeys(CLASSES, 0)
    for r, g, b in pixels:
        counts[classify(r, g, b)] += 1
    return counts


def sample_pixels(image, box):
    """Pixel centres of the same 32x24 grid the native probe reads."""
    x0, y0, w, h = box
    return [
        image.getpixel(
            (int(x0 + (2 * (i % 32) + 1) * w / 64), int(y0 + (2 * (i // 32) + 1) * h / 48))
        )[:3]
        for i in range(GRID)
    ]


def reference():
    def load(name):
        return json.loads((ROOT / (name + ".json")).read_text())

    data = load("uds_flight_contracts")
    scenes = load("native_scene_transitions")
    identity = load("source_identity")["executable"]["sha256"]
    if (
        not identity
        == data["sources"]["MulleMeck.exe"]["sha256"]
        == scenes["source"]["executable_sha256"]
    ):
        raise ValueError("edition")
    if not any(
        e["id"] == "barn.mygghanget"
        and e["natural"]
        and e["evidence_status"] == "PROVEN_STATIC"
        for e in scenes["edges"]
    ):
        raise ValueError("hangar")
    return {k: data["runtime"][k] for k in KEYS}


def extract(text):
    found = []
    for m in re.finditer(r'\{\s*"world"\s*:', text):
        try:
            d, _ = json.JSONDecoder().raw_decode(text, m.start())
        except ValueError:
            continue
        if all(k in d for k in KEYS):
            found.append(d)
    if len(found) != 1:
        raise ValueError("not unique")
    return found[0]


def compare(ref, current):
    return [
        k
        for k in KEYS
        if json.dumps(ref[k], sort_keys=True)
        != json.dumps(current.get(k), sort_keys=True)
    ]


def report(line):
    print(line, flush=True)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            print("- " + line, file=f)


def profile(raw):
    if not raw:
        return None
    if os.getenv('REQUIRE_FIXTURE')=='boat':
        if hashlib.sha256(raw.encode()).hexdigest()!='0ea9ca07b9569cbb5f4ea1ea828cf0a8dc5143bc0018d5718aa353b5ea768865':raise ValueError('boat fixture mismatch')
        return {'cookies':[],'origins':[{'origin':URL.rstrip('/'),'localStorage':[{'name':'mulle_SaveData','value':raw}]}]}
    if hashlib.sha256(raw.encode()).hexdigest() != (
        "2a4ffee4d5ab334c9811190b73a8f2fdd2362c1dd1bbc4587e6d1fe853402f59"
        if os.getenv("REQUIRE_FIXTURE") == "airborne"
        else "5de90e865da2cf62d5b07c3fd7b7e06e67eba43e3a2c97d92fcb45cd48231846"
    ):
        raise ValueError("fixture mismatch")
    doc = json.loads(raw)
    if list(doc) != ["vliegqa"] or doc["vliegqa"].get("flightUnlocked") is not True:
        raise ValueError("invalid fixture")
    return {
        "cookies": [],
        "origins": [
            {
                "origin": URL.rstrip("/"),
                "localStorage": [{"name": "mulle_SaveData", "value": raw}],
            }
        ],
    }


def click(page, x, y):
    box = page.locator("canvas").first.bounding_box()
    page.mouse.click(
        box["x"] + box["width"] * x / 640, box["y"] + box["height"] * y / 480, delay=180
    )
    page.wait_for_timeout(1200)


def features(page, label):
    """Publish colour-class counts of the current canvas; the image is discarded."""
    try:
        import io

        from PIL import Image
    except ImportError:
        report("Features " + label + ": unavailable")
        return None
    box = page.locator("canvas").first.bounding_box()
    image = Image.open(io.BytesIO(page.screenshot())).convert("RGB")
    counts = grid_counts(
        sample_pixels(image, (box["x"], box["y"], box["width"], box["height"]))
    )
    report("Features " + label + " " + json.dumps(counts, sort_keys=True))
    return counts


def layout(page, label):
    """Publish the public scene layout (keys, lengths, numeric geometry) of the current state."""
    report("Layout " + label + " " + json.dumps(page.evaluate(LAYOUT), sort_keys=True))


def sprites(page, label):
    """Publish texture keys and integer geometry of the hangar sprite groups."""
    try:
        report("Sprites " + label + " " + json.dumps(page.evaluate(SPRITES), sort_keys=True))
    except Exception as error:  # exploratory only; never fails the comparison
        report("Sprites " + label + " unavailable (" + type(error).__name__ + ")")


def parts(page, label):
    """Publish the read-only part geometry of the current barn view (integers only)."""
    try:
        report("Parts " + label + " " + json.dumps(page.evaluate(PARTS), sort_keys=True))
    except Exception as error:  # exploratory only; never fails the comparison
        report("Parts " + label + " unavailable (" + type(error).__name__ + ")")


def view(page):
    try:
        return page.evaluate(VIEW)
    except Exception:
        return None


def receipt(page):
    """The last drag receipt the web build recorded; only its state name is published."""
    try:
        value = page.evaluate(RECEIPT)
    except Exception:
        return None
    return value if value in RECEIPTS else ("OTHER" if value else None)


def recording(name):
    """Load and validate a shared recording (ci/replay/<name>.json)."""
    doc = json.loads((REPLAY_DIR / (name + ".json")).read_text(encoding="utf-8"))
    errors = validate_recording(doc)
    if errors:
        raise ValueError("replay %s: %s" % (name, "; ".join(errors[:3])))
    return doc


def region_pixels(page, points):
    """REGION_SIDE^2 samples of a REGION_BOX square around each point; kept in memory only."""
    import io

    from PIL import Image

    box = page.locator("canvas").first.bounding_box()
    image = Image.open(io.BytesIO(page.screenshot())).convert("RGB")
    out = []
    for cx, cy in points:
        samples = []
        for j in range(REGION_SIDE):
            for i in range(REGION_SIDE):
                x = cx - REGION_BOX // 2 + (2 * i + 1) * REGION_BOX // (2 * REGION_SIDE)
                y = cy - REGION_BOX // 2 + (2 * j + 1) * REGION_BOX // (2 * REGION_SIDE)
                samples.append(image.getpixel((int(box["x"] + x * box["width"] / 640), int(box["y"] + y * box["height"] / 480))))
        out.append(samples)
    return out


def region_changes(before, after):
    """Per region how many samples changed by more than REGION_TOLERANCE on any channel."""
    return [sum(max(abs(p - q) for p, q in zip(a, b)) > REGION_TOLERANCE for a, b in zip(old, new)) for old, new in zip(before, after)]


def perform(page, step):
    """One ordinary input step in the 640x480 client space, then the settle time."""
    data = step.get("input") or {"type": "wait", "ms": step.get("settle_ms", 1200)}
    kind = data["type"]
    box = page.locator("canvas").first.bounding_box()

    def at(x, y):
        return (box["x"] + box["width"] * x / 640, box["y"] + box["height"] * y / 480)

    if kind == "wait":
        page.wait_for_timeout(data["ms"])
    elif kind == "key":
        page.keyboard.down(data["key"])
        if data.get("hold_ms"):
            page.wait_for_timeout(data["hold_ms"])
        page.keyboard.up(data["key"])
    elif kind == "type":
        page.keyboard.type(data["text"], delay=150)
    elif kind == "click":
        page.mouse.click(*at(data["x"], data["y"]), delay=180)
    elif kind == "move":
        page.mouse.move(*at(data["x"], data["y"]), steps=8)
    elif kind == "drag":
        fx, fy = at(*data["from"])
        tx, ty = at(*data["to"])
        page.mouse.move(fx, fy, steps=8)
        page.wait_for_timeout(300)
        page.mouse.down()
        page.wait_for_timeout(200)
        page.mouse.move(tx, ty, steps=data.get("steps", 12))
        page.wait_for_timeout(200)
        page.mouse.up()
    if step.get("settle_ms", 1200):
        page.wait_for_timeout(step.get("settle_ms", 1200))


def replay(page, doc, phase):
    """Execute one phase of a recording with ordinary input and publish every step.

    Clicks and drags publish the colour classes of the screen after the step
    (and of the screen before the first step), so the report can align this
    build with the native one step by step without looking at pixels.
    """
    rows, previous_classes = [], None
    for step in steps_of(doc, phase, "web"):
        kind = (step.get("input") or {}).get("type", "wait")
        label = step.get("label", step["id"])
        before = view(page)
        if step.get("when_view") and before != step["when_view"]:
            continue
        row = {"id": step["id"], "input": step.get("input") or {"type": "wait", "ms": step.get("settle_ms", 1200)}, "before": {"view": before}}
        if kind in ("click", "drag") and previous_classes is None:
            row["before"]["classes"] = features(page, label + "_before")
        elif kind in ("click", "drag"):
            row["before"]["classes"] = previous_classes
        points = step.get("regions")
        old = region_pixels(page, points) if points else None
        perform(page, step)
        if points:
            row["regions"] = region_changes(old, region_pixels(page, points))
        expected = step.get("expect_view")
        if expected:
            try:
                page.wait_for_function("v=>game.state.getCurrentState().currentView===v", arg=expected, timeout=7000)
            except Exception:
                report("Hangar UI: expected %s, stayed %s" % (expected, view(page)))
        after = view(page)
        row["after"] = {"view": after}
        if kind == "drag":
            row["receipt"] = receipt(page)
        if kind in ("click", "drag"):
            previous_classes = features(page, label) or {}
            row["after"]["classes"] = previous_classes
            if phase == "steps" and kind == "click":
                report("Hotspot %s (%d,%d): %s -> %s" % (step["id"], row["input"]["x"], row["input"]["y"], before, after))
        if step.get("layout"):
            layout(page, "hangar_" + str(after))
        if step.get("parts"):
            parts(page, "hangar_" + str(after))
        report("Replay %s %s %s" % (doc["name"], step["id"], json.dumps(row, sort_keys=True, separators=(",", ":"))))
        rows.append(row)
        # Known difference between the builds: bring this build back to the shared view.
        # Not judged; listed in the report as an alignment.
        fixes = (step.get("align") or {}).get("web") or []
        for fix in fixes:
            perform(page, fix)
        if fixes:
            previous_classes = features(page, step["id"] + "_aligned") or {}
    document = replay_observation("web", doc, phase, rows)
    report("Recording " + json.dumps(document, sort_keys=True, separators=(",", ":")))
    return document


def hangar(page):
    page.wait_for_function(
        "game.state.current==='flight_hangar' && game.state.getCurrentState().currentView==='inside'",
        timeout=90000,
    )
    page.wait_for_timeout(2000)
    features(page, "hangar_inside_entry")
    layout(page, "hangar_inside")
    parts(page, "hangar_inside")
    tour = recording("hangar_tour")
    replay(page, tour, "setup")
    replay(page, tour, "steps")
    # Follow-up recordings (e.g. montage) run only when the file exists; they start
    # from the inside view the tour teardown restores.
    for name in FOLLOWUPS:
        if not (REPLAY_DIR / (name + ".json")).is_file():
            continue
        replay(page, tour, "teardown")
        extra = recording(name)
        replay(page, extra, "setup")
        replay(page, extra, "steps")
    replay(page, tour, "teardown")


def telemetry(page):
    """Sample position every 250 ms under the fixed ordinary keyboard script."""
    rows = []
    clock = 0.0
    held = None
    try:
        for key, seconds in SCRIPT:
            if key:
                page.keyboard.down(key)
                held = key
            end = clock + seconds
            while clock < end - 1e-9:
                page.wait_for_timeout(250)
                clock = round(clock + 0.25, 2)
                s = page.evaluate(SAMPLE)
                if not s:
                    rows.append([clock, None])
                    break
                rows.append([clock] + [round(float(v), 2) for v in s])
            if key:
                page.keyboard.up(key)
                held = None
            if rows and rows[-1][1] is None:
                break
    finally:
        if held:
            page.keyboard.up(held)
    return rows


def takeoff(page):
    """Hangar inside to airborne by ordinary input; returns the first position sample.

    The state right after this is the sweep start condition 'rest': airborne, no key
    held yet. flight() continues from here with the fixed telemetry script.
    """
    if view(page) == "inside":
        click(page, 103, 201)
    page.wait_for_function("game.state.getCurrentState().currentView==='outside'")
    features(page, "hangar_outside_before_airfield")
    click(page, 589, 323)
    page.wait_for_function(
        "game.state.current==='flight_mygghanget'&&game.state._created&&!game.load.isLoading",
        timeout=40000,
    )
    report("Hangar to airfield confirmed.")
    page.wait_for_timeout(1500)
    features(page, "airfield")
    page.keyboard.press("Shift")
    page.wait_for_function(
        "game.state.current==='flight_world'&&game.state._created&&!game.load.isLoading&&!!game.state.getCurrentState().flight",
        timeout=50000,
    )
    a = page.evaluate(SAMPLE)
    report("Airborne numeric fields: " + json.dumps(page.evaluate(NUMERIC), sort_keys=True))
    report("Flight sub-numeric start: " + json.dumps(page.evaluate(NUMERIC_STATE), sort_keys=True))
    features(page, "airborne_start")
    return a


def flight(page):
    import math

    a = takeoff(page)
    rows = telemetry(page)
    report("Flight state after script: " + json.dumps(page.evaluate(STATE)))
    report("Flight sub-numeric end: " + json.dumps(page.evaluate(NUMERIC_STATE), sort_keys=True))
    report("Telemetry " + json.dumps({"script": SCRIPT, "rows": rows}, separators=(",", ":")))
    features(page, "airborne_end")
    live = [r for r in rows if r[1] is not None]
    if not a or len(live) < 2 or not all(math.isfinite(x) for r in live for x in r[1:]):
        raise ValueError("flight state")
    b = live[-1][1:]
    distance = math.dist(a[:2], b[:2])
    turn = math.remainder(b[3] - a[3], math.tau)
    climb = b[2] - a[2]
    if distance < 1 or turn >= -0.001:
        raise ValueError("motion")
    report(
        "Airborne: horizontal displacement %.2f; net turn %.4f rad; altitude change %.2f; "
        "samples %d/%d. Web only." % (distance, turn, climb, len(live), len(rows))
    )


def run():
    from playwright.sync_api import sync_playwright

    fixture = os.environ.get("MIEL_FLIGHT_FIXTURE", "")
    # Start condition of the car/boat exercises, published as a label only: the
    # first bytes of a synthetic fixture's hash or 'fresh' for a new profile.
    os.environ["ROAD_WATER_START"] = (
        "fixture:" + hashlib.sha256(fixture.encode()).hexdigest()[:8] if fixture else "fresh"
    )
    saved = profile(os.environ.pop("MIEL_FLIGHT_FIXTURE", ""))
    pw = os.environ.pop("MIEL_BETA_PASSWORD", "")
    ref = reference()
    began = time.monotonic()
    page, failed = None, []
    stage = "browser"
    print("Stage: " + stage, flush=True)
    if os.getenv("REQUIRE_FIXTURE") in ("regression", "airborne", "boat") and not saved:
        return 1
    try:
        with sync_playwright() as api:
            browser = api.chromium.launch(
                channel="chrome", args=["--mute-audio", "--enable-unsafe-swiftshader"]
            )
            ctx = browser.new_context(
                service_workers="block",
                storage_state=saved,
                viewport={"width": 640, "height": 480},
            )
            page = ctx.new_page()
            page.on("requestfailed", lambda r: failed.append(r.resource_type))

            def allow(r):
                u = r.request.url
                if (
                    u.startswith(URL)
                    and r.request.method in ("GET", "HEAD", "POST")
                    and (
                        r.request.method != "POST" or urlsplit(u).path == "/auth/login"
                    )
                    and r.request.resource_type != "media"
                    and not urlsplit(u)
                    .path.lower()
                    .endswith(
                        (".wav", ".mp3", ".ogg", ".m4a", ".flac", ".mp4", ".webm")
                    )
                ):
                    return r.continue_()
                if (
                    u
                    == "https://cdn.jsdelivr.net/npm/phaser-ce@v2.20/build/phaser.min.js"
                    and r.request.method == "GET"
                ):
                    return r.continue_()
                r.abort()

            ctx.route("**/*", allow)
            ctx.route_web_socket("**/*", lambda ws: ws.close())
            page.add_init_script("window.PhaserGlobal={disableAudio:true}")
            bundles = []

            def capture(response):
                if (
                    response.url.split("?")[0] == URL + "bundle.js"
                    and response.status == 200
                ):
                    bundles.append(response)

            page.on("pageerror", lambda e: print("Browser script error", flush=True))
            page.on("response", capture)
            stage = "site"
            print("Stage: " + stage, flush=True)
            page.goto(URL, wait_until="domcontentloaded")
            if page.url.split("?")[0] == URL + "login.html":
                stage = "beta-login"
                print("Stage: " + stage, flush=True)
                if not pw:
                    raise ValueError()
                page.locator("#password").fill(pw)
                page.locator("#login-form button").click()
                page.wait_for_url(URL, wait_until="domcontentloaded", timeout=30000)
            stage = "bundle"
            print("Stage: " + stage, flush=True)
            body = bundles[-1].body()
            report("Deployed bundle SHA256: " + hashlib.sha256(body).hexdigest())
            diff = compare(ref, extract(body.decode()))
            report(
                "Static x86 reference vs deployed configuration: "
                + (
                    ", ".join(diff) + " differ"
                    if diff
                    else "world, controls and simulation match"
                )
            )
            stage = "menu"
            print("Stage: " + stage, flush=True)
            page.wait_for_function(
                "window.game?.state?.current==='menu'", timeout=60000, polling=300
            )
            report("Browser: menu reached; fresh isolated context, audio disabled.")
            page.wait_for_timeout(1500)
            features(page, "menu")
            stage = "scene interfaces"
            print("Stage: " + stage, flush=True)
            ok = page.evaluate(
                """()=>{const s=game.state.states;return !!(s.flight_hangar&&s.flight_mygghanget&&s.flight_world&&typeof s.flight_world.getParitySnapshot==='function')}"""
            )
            if not ok:
                raise ValueError()
            stage = "profile"
            print("Stage: " + stage, flush=True)
            if saved:
                report("Synthetic regression only; no unlock evidence.")
                page.wait_for_timeout(2500)
                page.wait_for_function("game.state.current==='menu' && game.state._created && !game.load.isLoading && game.input.enabled",timeout=30000)
                click(page, 400, 76)
                page.wait_for_timeout(1800)
                if page.evaluate("game.state.current==='menu' && !game.load.isLoading && game.input.enabled"):
                    click(page, 400, 76)
            else:
                page.locator("input:visible").first.fill("QAproef")
                page.keyboard.press("Enter")
            page.wait_for_function(
                "game.state.current==='garage' && !!game.mulle.user", timeout=90000
            )
            stage = "world selector"
            print("Stage: " + stage, flush=True)
            page.wait_for_function(
                "!game.load.isLoading&&game.state._created", timeout=60000
            )
            page.wait_for_timeout(3200)
            features(page, "garage")
            if os.getenv('REQUIRE_FIXTURE') in ('boat','car'):
                from matrix_checks import exercise
                errors=[]
                page.on('pageerror',lambda _: errors.append(True))
                exercise(page,os.environ['REQUIRE_FIXTURE'],click)
                browser.close()
                return int(bool(errors or diff))
            page.keyboard.press("w")
            page.wait_for_function("game.state.current==='worldselect'", timeout=12000)
            unlocked = page.evaluate("game.mulle.user.flightUnlocked===true")
            report(
                "Game: garage and world selector reached. Flight: "
                + ("available" if unlocked else "LOCKED for a new profile")
            )
            page.wait_for_timeout(1500)
            features(page, "worldselect")
            if saved and not unlocked:
                raise ValueError("save did not load")
            if unlocked:
                stage = "hangar"
                print("Stage: " + stage, flush=True)
                page.wait_for_function(
                    "game.state.current==='worldselect'&&!game.load.isLoading&&game.state._created&&game.input.enabled",
                    timeout=60000,
                )
                page.wait_for_timeout(1800)
                click(page, 316, 65)
                if page.evaluate(
                    "game.state.current==='worldselect' && !game.load.isLoading"
                ):
                    page.wait_for_timeout(1800)
                    if page.evaluate(
                        "game.state.current==='worldselect' && !game.load.isLoading"
                    ):
                        click(page, 316, 65)
                page.wait_for_function(
                    "['flight_intro','flight_hangar'].includes(game.state.current)",
                    timeout=45000,
                )
                report("Flight entry: " + page.evaluate("game.state.current"))
                if saved:
                    if page.evaluate("game.state.current==='flight_intro'"):
                        click(page, 320, 240)
                    hangar(page)
                    if os.getenv("REQUIRE_FIXTURE") == "airborne":
                        flight(page)
                        if os.getenv('SEMANTIC_SEED'):
                            from semantic_paths import motion
                            motion(page,'plane',int(os.environ['SEMANTIC_SEED']))
            browser.close()
            return int(bool(diff))
    except Exception as error:
        print(type(error).__name__, flush=True)
        report("FAILED at " + stage + " (" + type(error).__name__ + ")")
        report("At failure: " + failure_state(page, failed, began))
        return 1
    finally:
        report(
            "Hangar and flight parity: NOT PROVEN. No paired native gameplay recording."
        )


if __name__ == "__main__":
    sys.exit(run())
