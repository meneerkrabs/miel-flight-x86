import copy, json, unittest
from flight_beta import GRID, CLASSES, classify, grid_counts, sample_pixels, reference, extract, compare
from flight_ci_compare import (
    hotspot_verdict,
    layout_summary,
    parse_native,
    parse_web,
    pointer_verdict,
    reaction,
    screen_verdict,
    similarity,
    split_jobs,
    telemetry_summary,
    timeline,
    tour_verdict,
)


class TestBeta(unittest.TestCase):
    def test_changes(self):
        ref = reference()
        text = "prefix" + json.dumps(ref) + ";"
        self.assertEqual(compare(ref, extract(text)), [])
        for key in ("world", "controls", "simulation"):
            bad = copy.deepcopy(ref)
            bad[key].clear()
            self.assertIn(key, compare(ref, bad))

    def test_ambiguous(self):
        doc = json.dumps(reference())
        for text in ("missing", doc + doc):
            with self.assertRaises(ValueError):
                extract(text)

    def test_regression_save(self):
        from flight_beta import profile

        self.assertEqual(profile(""), None)
        for bad in ("{}", '{"other":{}}', '{"vliegqa":{"flightUnlocked":false}}'):
            with self.assertRaises(ValueError):
                profile(bad)


class TestColourClasses(unittest.TestCase):
    def test_classify_matches_native_thresholds(self):
        cases = {
            "black": (10, 10, 10),
            "white": (250, 250, 250),
            "grey": (100, 105, 98),
            "blue": (120, 180, 230),
            "green": (60, 160, 60),
            "yellow": (240, 220, 40),
            "orange": (220, 140, 40),
            "brown": (160, 100, 60),
            "red": (200, 40, 40),
        }
        for expected, rgb in cases.items():
            self.assertEqual(classify(*rgb), expected, rgb)

    def test_grid_counts_cover_every_sample(self):
        counts = grid_counts([(120, 180, 230)] * 384 + [(220, 140, 40)] * 384)
        self.assertEqual(set(counts), set(CLASSES))
        self.assertEqual(sum(counts.values()), GRID)
        self.assertEqual((counts["blue"], counts["orange"]), (384, 384))

    def test_sample_pixels_use_the_same_32_by_24_centres(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow unavailable")
        image = Image.new("RGB", (660, 500), (0, 0, 0))
        image.paste((120, 180, 230), (10, 10, 330, 490))
        counts = grid_counts(sample_pixels(image, (10, 10, 640, 480)))
        self.assertEqual((counts["blue"], counts["black"]), (384, 384))
        self.assertEqual(sum(counts.values()), GRID)


class TestCompare(unittest.TestCase):
    LOG = (
        "web-contract (airborne)\tstep\t2026-12-26T18:44:02Z Features menu {\"blue\": 700, \"white\": 68}\n"
        "web-contract (airborne)\tstep\t2026-12-26T18:44:05Z Features hangar_inside_entry {\"brown\": 500, \"green\": 268}\n"
        "web-contract (airborne)\tstep\t2026-12-26T18:44:12Z Telemetry {\"script\":[],\"rows\":[[0.25,1,2,3,0.5],[0.5,1.5,2,4,0.6],[0.75,null]]}\n"
        "web-contract (airborne)\tstep\t2026-12-26T18:44:13Z Airborne: horizontal displacement 1.12; net turn -0.1 rad\n"
        "web-contract (airborne)\tstep\t2026-12-26T18:44:13Z Flight state after script: [\"flight_world\",false,false,null]\n"
    )
    NATIVE = (
        "extract-in-one-job\tstep\t2026-12-26T18:42:45Z {\"window_present\":true,\"observation\":{\"dialogs\":0,"
        "\"visual_candidates\":[\"login_candidate\",\"unknown\"],\"login_submitted\":true,\"timeline\":["
        "{\"label\":\"login\",\"classes\":{\"blue\":700},\"delta\":0,\"scene\":\"login_candidate\"},"
        "{\"label\":\"t1\",\"classes\":{\"brown\":500,\"green\":268},\"delta\":600,\"scene\":\"unknown\"},"
        "{\"label\":\"t2\",\"classes\":{\"brown\":500,\"green\":268},\"delta\":3,\"scene\":\"unknown\"}],"
        "\"pointer_probes\":[]},\"status\":\"NATIVE_STARTUP_DIAGNOSTIC_ONLY\"}\n"
    )

    def test_parse_web_and_native(self):
        web = parse_web(self.LOG)
        self.assertEqual(set(web["features"]), {"menu", "hangar_inside_entry"})
        self.assertEqual(web["state"], ["flight_world", False, False, None])
        self.assertIsNotNone(web["telemetry"])
        self.assertTrue(web["airborne"].startswith("Airborne:"))
        self.assertIsNone(web["failed_at"])
        self.assertIsNone(parse_web("nothing here")["features"].get("menu"))
        native = parse_native(self.NATIVE)
        self.assertTrue(native["observation"]["login_submitted"])
        self.assertEqual(parse_native("no result"), None)
        rows = timeline(native)
        self.assertEqual([r["label"] for r in rows], ["login", "t1", "t2"])
        self.assertEqual(rows[-1]["dominant"], "brown")

    def test_similarity_bounds(self):
        a = {"brown": 500, "green": 268}
        self.assertAlmostEqual(similarity(a, a), 1.0)
        self.assertEqual(similarity(a, {"blue": 768}), 0.0)
        self.assertEqual(similarity({}, a), 0.0)

    def test_screen_verdict_is_three_valued(self):
        features = parse_web(self.LOG)["features"]
        agree = screen_verdict({"brown": 500, "green": 268}, features, "hangar_inside_entry")
        self.assertEqual(agree["status"], "OVEREEN")
        other = screen_verdict({"blue": 700, "white": 68}, features, "hangar_inside_entry")
        self.assertEqual(other["status"], "AFWIJKING")
        self.assertEqual(other["best"][0][0], "menu")
        unknown = screen_verdict({"red": 768}, features, "hangar_inside_entry")
        self.assertEqual(unknown["status"], "ONBESLIST")
        self.assertEqual(screen_verdict(None, features, "hangar_inside_entry")["status"], "ONBESLIST")
        self.assertEqual(screen_verdict({"red": 1}, {}, "menu")["status"], "ONBESLIST")
        self.assertEqual(screen_verdict({"red": 1}, {"menu": {"red": 1}}, "garage")["status"], "ONBESLIST")

    def test_pointer_verdict_needs_a_visible_reaction(self):
        features = parse_web(self.LOG)["features"]
        before = {"label": "t22", "delta": 2, "classes": {"brown": 500, "green": 268}}
        reacted = {"label": "shelf_xy", "delta": 120, "classes": {"brown": 500, "green": 268}}
        self.assertEqual(pointer_verdict(before, reacted, features, "hangar_inside_entry")["status"], "OVEREEN")
        still = {"label": "shelf_xy", "delta": 4, "classes": {"brown": 500, "green": 268}}
        verdict = pointer_verdict(before, still, features, "hangar_inside_entry")
        self.assertEqual(verdict["status"], "ONBESLIST")
        self.assertIn("onbewezen", verdict["detail"])
        self.assertEqual(pointer_verdict(None, reacted, features, "x")["status"], "ONBESLIST")
        moved = {"label": "shelf_xy", "delta": 300, "classes": {"blue": 700, "white": 68}}
        self.assertEqual(pointer_verdict(before, moved, features, "hangar_inside_entry")["status"], "AFWIJKING")

    def test_telemetry_summary(self):
        self.assertIsNone(telemetry_summary(None))
        self.assertEqual(telemetry_summary({"rows": [[0.25, 1, 2, 3, 4]]})["status"], "ONVOLLEDIG")
        summary = telemetry_summary(parse_web(self.LOG)["telemetry"])
        self.assertEqual(summary["status"], "GEMETEN")
        self.assertEqual((summary["samples"], summary["total"]), (2, 3))
        self.assertEqual(summary["altitude_change"], 1.0)
        self.assertAlmostEqual(summary["displacement"], 0.5)

    def test_tour_verdict(self):
        features = parse_web(self.LOG)["features"]
        settled = {"label": "t22", "delta": 60, "classes": {"green": 456, "red": 106}}
        door = {"label": "door_400_240", "delta": 764, "classes": {"brown": 500, "green": 268}}
        self.assertEqual(tour_verdict("door_400_240", door, settled, features)["status"], "OVEREEN")
        elsewhere = {"label": "door_400_240", "delta": 764, "classes": {"blue": 700, "white": 68}}
        self.assertEqual(tour_verdict("door_400_240", elsewhere, settled, features)["status"], "AFWIJKING")
        still = {"label": "door_400_240", "delta": 70, "classes": {"green": 456, "red": 106}}
        self.assertEqual(tour_verdict("door_400_240", still, settled, features)["status"], "ONBESLIST")
        self.assertEqual(tour_verdict("door_400_240", None, settled, features)["status"], "ONBESLIST")
        unknown = {"label": "x", "delta": 764, "classes": {"red": 768}}
        self.assertEqual(tour_verdict("nowhere", unknown, settled, features)["status"], "ONBESLIST")
        self.assertEqual(layout_summary(None), None)
        summary = layout_summary({"keys": ["a", "parts"], "parts": {"len": 9, "items": [{"id": "wing", "x": 1}, {"id": "tail"}] * 9}})
        self.assertEqual(summary["parts"]["len"], 9)
        self.assertEqual(len(summary["parts"]["items"]), 3)

    def test_hotspot_verdict(self):
        features = {"hangar_inside_entry": {"grey": 290, "red": 273}, "hangar_outside_103_201": {"green": 456, "red": 106}}
        outside = {"delta": 62, "classes": {"green": 456, "red": 106}}
        inside = {"delta": 764, "classes": {"grey": 290, "red": 273}}
        h = {"label": "door", "x": 400, "y": 240, "before": "outside", "after": "inside"}
        self.assertEqual(hotspot_verdict(h, {"reacted": True}, inside, features, outside)["status"], "OVEREEN")
        self.assertEqual(hotspot_verdict(h, {"reacted": False}, outside, features, outside)["status"], "AFWIJKING")
        stay = {"label": "shelf", "x": 197, "y": 180, "before": "outside", "after": "outside"}
        self.assertEqual(hotspot_verdict(stay, {"reacted": False}, outside, features, outside)["status"], "OVEREEN")
        self.assertEqual(hotspot_verdict(stay, {"reacted": True}, inside, features, outside)["status"], "AFWIJKING")
        self.assertEqual(hotspot_verdict(stay, None, None, features)["status"], "ONBESLIST")
        self.assertEqual(hotspot_verdict(None, {}, inside, features)["status"], "ONBESLIST")
        to_shelf = {"label": "shelf", "x": 197, "y": 216, "before": "inside", "after": "shelf"}
        self.assertEqual(hotspot_verdict(to_shelf, {}, inside, features, inside)["status"], "ONBESLIST")

    def test_reaction_and_split_jobs(self):
        same = {"green": 456, "red": 106}
        other = {"grey": 290, "red": 273}
        self.assertTrue(reaction({"delta": 0, "classes": same}, {"delta": 38, "classes": same}))
        self.assertFalse(reaction({"delta": 60, "classes": same}, {"delta": 90, "classes": same}))
        self.assertFalse(reaction({"delta": 60, "classes": same}, {"delta": 97, "classes": same}))
        self.assertTrue(reaction({"delta": 60, "classes": same}, {"delta": 98, "classes": same}))
        self.assertTrue(reaction({"delta": 764, "classes": same}, {"delta": 764, "classes": other}))
        self.assertFalse(reaction({"delta": 764, "classes": same}, {"delta": 62, "classes": same}))
        self.assertFalse(reaction({"delta": 0, "classes": same}, {"delta": 20, "classes": other}))
        self.assertIsNone(reaction(None, {"delta": 99}))
        self.assertIsNone(reaction({"delta": 1}, None))
        jobs = split_jobs("a\tstep\t2026Z x\nb\tstep\t2026Z y\na\tstep\t2026Z z")
        self.assertEqual(sorted(jobs), ["a", "b"])
        self.assertEqual(jobs["a"].count("\n"), 1)
