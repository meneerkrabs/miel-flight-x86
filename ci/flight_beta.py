"""Read the deployed beta; never treat a static contract as a gameplay trace."""

import hashlib, json, os, re, sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1] / "content/miel_vliegt"
URL = "https://mielmonteur.nl/"
KEYS = ("world", "controls", "simulation")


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


def hangar(page):
    page.wait_for_function(
        "game.state.current==='flight_hangar' && game.state.getCurrentState().currentView==='inside'",
        timeout=90000,
    )
    page.wait_for_timeout(2000)
    for x, y, view in [
        (197, 216, "shelf"),
        (53, 273, "inside"),
        (103, 201, "outside"),
        (454, 168, "inside"),
    ]:
        click(page, x, y)
        page.wait_for_function(
            "view=>game.state.getCurrentState().currentView===view",
            arg=view,
            timeout=7000,
        )
        report("Hangar UI: " + view)


def flight(page):
    import math

    click(page, 103, 201)
    page.wait_for_function("game.state.getCurrentState().currentView==='outside'")
    click(page, 589, 323)
    page.wait_for_function(
        "game.state.current==='flight_mygghanget'&&game.state._created&&!game.load.isLoading",
        timeout=40000,
    )
    report("Hangar to airfield confirmed.")
    page.keyboard.press("Shift")
    page.wait_for_function(
        "game.state.current==='flight_world'&&game.state._created&&!game.load.isLoading&&!!game.state.getCurrentState().flight",
        timeout=50000,
    )
    sample = """()=>{const s=game.state.getCurrentState(),f=s.flight;if(s.crashed||s.flightUnavailableReason||s.cockpitMap)return null;return [f.x,f.z,f.y,f.heading]}"""
    a = page.evaluate(sample)
    page.keyboard.down("ArrowLeft")
    try:
        page.wait_for_timeout(900)
    finally:
        page.keyboard.up("ArrowLeft")
    b = page.evaluate(sample)
    if not a or not b or not all(math.isfinite(x) for x in a + b):
        raise ValueError("flight state")
    distance = math.dist(a[:2], b[:2])
    turn = math.remainder(b[3] - a[3], math.tau)
    if distance < 1 or turn >= -0.001:
        raise ValueError("motion")
    report(
        f"Airborne: horizontal displacement {distance:.2f}; left turn {turn:.4f} rad. Web only."
    )


def run():
    from playwright.sync_api import sync_playwright

    saved = profile(os.environ.pop("MIEL_FLIGHT_FIXTURE", ""))
    pw = os.environ.pop("MIEL_BETA_PASSWORD", "")
    ref = reference()
    stage = "browser"
    print("Stage: " + stage, flush=True)
    if os.getenv("REQUIRE_FIXTURE") in ("regression", "airborne") and not saved:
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
                click(page, 400, 76)
            else:
                page.locator("input:visible").first.fill("QAproef")
                page.keyboard.press("Enter")
            page.wait_for_function(
                "game.state.current==='garage' && !!game.mulle.user", timeout=60000
            )
            stage = "world selector"
            print("Stage: " + stage, flush=True)
            page.wait_for_function(
                "!game.load.isLoading&&game.state._created", timeout=60000
            )
            page.wait_for_timeout(3200)
            page.keyboard.press("w")
            page.wait_for_function("game.state.current==='worldselect'", timeout=12000)
            unlocked = page.evaluate("game.mulle.user.flightUnlocked===true")
            report(
                "Game: garage and world selector reached. Flight: "
                + ("available" if unlocked else "LOCKED for a new profile")
            )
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
            browser.close()
            return int(bool(diff))
    except Exception as error:
        print(type(error).__name__)
        report("FAILED at " + stage)
        return 1
    finally:
        report(
            "Hangar and flight parity: NOT PROVEN. No paired native gameplay recording."
        )


if __name__ == "__main__":
    sys.exit(run())
