import copy
import json
import unittest
from pathlib import Path

from flight_ci_compare import (
    aligned_start_verdict,
    aligned_step_verdict,
    drag_verdict,
    native_observation,
    parse_web,
    part_overlaps,
    web_observation,
)
from flight_replay import (
    FORMAT,
    STATUS,
    assess,
    canonical,
    digest,
    load_deviations,
    load_recording,
    merge_assessments,
    minimise,
    minimise_report,
    observation,
    regression,
    signature,
    steps_of,
    summary,
    validate_assessment,
    validate_observation,
    validate_recording,
)

REPLAY = Path(__file__).resolve().parent / "replay"
OUTSIDE = {"green": 456, "red": 106, "blue": 78}
INSIDE = {"grey": 286, "red": 277, "green": 63}
SHELF = {"brown": 281, "red": 276, "grey": 107}
NATIVE = {
    "status": "NATIVE_STARTUP_DIAGNOSTIC_ONLY",
    "observation": {
        "recordings": ["hangar_tour"],
        "timeline": [
            {"label": "login", "classes": {"blue": 700}, "delta": 0, "scene": "login_candidate"},
            {"label": "t22", "classes": OUTSIDE, "delta": 65, "distinct": 486},
            {"label": "door_400_240", "classes": INSIDE, "delta": 764, "distinct": 676, "scene": "barn_candidate"},
            {"label": "shelf_xy", "classes": SHELF, "delta": 764, "distinct": 676, "scene": "barn_candidate"},
        ],
        "pointer_probes": [
            {"x": 400, "y": 240, "label": "door_400_240", "delivery": "relative", "type": "click", "delta": 764, "reacted": True},
            {"x": 197, "y": 216, "label": "shelf_xy", "delivery": "relative", "type": "click", "delta": 764, "reacted": True},
        ],
    },
}


def tour():
    return load_recording(REPLAY / "hangar_tour.json")


def web_rows():
    """The web observation as replay() publishes it: outside start, clicks without view change."""
    rows = []
    for step in steps_of(tour()):
        rows.append({"id": step["id"], "input": step["input"], "before": {"view": "outside", "classes": OUTSIDE}, "after": {"view": "outside", "classes": OUTSIDE}})
    return rows


class TestRecording(unittest.TestCase):
    def test_shipped_recordings_are_valid(self):
        for path in sorted(REPLAY.glob("*.json")):
            if path.name == "deviations.json":
                continue
            self.assertEqual(validate_recording(json.loads(path.read_text())), [], path.name)
        self.assertEqual(load_deviations(REPLAY / "deviations.json"), [])

    def test_steps_of_each_phase(self):
        doc = tour()
        self.assertEqual(len(steps_of(doc)), 13)
        self.assertEqual([s["id"] for s in steps_of(doc, "setup", "web")], ["web_shelf_197_216", "web_inside_53_273", "web_outside_103_201"])
        self.assertEqual(steps_of(doc, "setup", "native")[1]["input"], {"type": "key", "key": "Enter"})
        self.assertEqual([s["when_view"] for s in steps_of(doc, "teardown", "web")], ["shelf", "outside"])
        self.assertEqual(steps_of(doc, "teardown", "native"), [])
        self.assertTrue(all(s["input"]["type"] == "click" for s in steps_of(doc)))

    def test_validation_reports_every_structural_problem(self):
        doc = tour()
        self.assertEqual(validate_recording(doc), [])
        bad = copy.deepcopy(doc)
        bad["format"] = "other"
        bad["name"] = "Bad Name"
        bad["canvas"] = {"width": 800}
        bad["steps"][0]["input"]["x"] = 640
        bad["steps"][1]["id"] = "door_400_240"
        bad["steps"][2]["settle_ms"] = -1
        bad["steps"][3]["input"] = {"type": "drag", "from": [1, 2], "to": [700, 10], "steps": 0}
        bad["steps"][4]["input"] = {"type": "key", "key": "shift+", "hold_ms": 5}
        bad["steps"][5]["input"] = {"type": "click", "x": 10, "y": 10, "button": "right"}
        bad["steps"][6]["input"] = {"type": "type", "text": "<script>"}
        bad["steps"][7]["input"] = {"type": "warp"}
        del bad["teardown"]["web"]["steps"]
        bad["setup"]["console"] = {"steps": [{"id": "x", "input": {"type": "wait", "ms": 0}}]}
        errors = validate_recording(bad)
        self.assertIn("format moet %s zijn" % FORMAT, errors)
        self.assertIn("name moet %[a-z0-9_] zijn", errors)
        self.assertIn("canvas moet {\"grid\": [32, 24], \"height\": 480, \"width\": 640} zijn", errors)
        self.assertEqual(sum("buiten het 640x480 vlak" in e for e in errors), 2)
        self.assertIn("steps[1]: dubbele id door_400_240", errors)
        self.assertIn("steps[2]: settle_ms moet een geheel getal in [0, 60000] zijn", errors)
        self.assertIn("steps[3]: drag.steps moet een geheel getal in [1, 120] zijn", errors)
        self.assertIn("steps[4]: key moet een toetsnaam zijn", errors)
        self.assertIn("steps[5]: alleen de linker muisknop is toegestaan", errors)
        self.assertIn("steps[6]: type.text moet 1-24 letters/cijfers/spaties zijn", errors)
        self.assertIn("steps[7]: input.type moet één zijn van wait, key, type, click, move, drag", errors)
        self.assertIn("teardown.web moet een lijst stappen zijn", errors)
        self.assertIn("setup: onbekende build console", errors)
        self.assertEqual(validate_recording([]), ["opname moet een object zijn"])
        self.assertIn("steps is leeg", validate_recording({"format": FORMAT, "name": "x", "steps": []}))
        self.assertIn("steps ontbreekt", validate_recording({"format": FORMAT, "name": "x"}))

    def test_step_ids_keep_the_names_the_paired_check_matches(self):
        ids = [s["id"] for s in steps_of(tour())]
        self.assertEqual(ids[:6], ["door_400_240", "shelf_xy", "inside_from_shelf", "outside_xy", "door_454_168", "shelf_160_216"])

    def test_when_view_is_not_allowed_in_shared_steps(self):
        bad = tour()
        bad["steps"][0]["when_view"] = "outside"
        self.assertTrue(any("when_view" in e for e in validate_recording(bad)))

    def test_align_is_per_build_clicks_only(self):
        self.assertEqual(steps_of(tour())[0]["align"]["web"][0]["input"], {"type": "click", "x": 454, "y": 168})
        for bad_value in ({"console": []}, {"web": []}, {"web": [{"input": {"type": "key", "key": "w"}, "settle_ms": 1}]}, {"web": [{"input": {"type": "click", "x": 1, "y": 1}}]}):
            bad = tour()
            bad["steps"][0]["align"] = bad_value
            self.assertTrue(any("align" in e for e in validate_recording(bad)), bad_value)

    def test_digest_is_canonical_and_stable(self):
        doc = tour()
        shuffled = json.loads(json.dumps(doc, sort_keys=True))
        self.assertEqual(digest(doc), digest(shuffled))
        self.assertEqual(len(digest(doc)), 64)
        self.assertEqual(digest(doc), __import__("hashlib").sha256(canonical(doc).encode()).hexdigest())
        changed = copy.deepcopy(doc)
        changed["steps"][0]["settle_ms"] = 2501
        self.assertNotEqual(digest(doc), digest(changed))

    def test_load_deviations_rejects_bad_registry(self):
        for bad in ({}, [{"id": "a", "check": "x"}], [{"id": "a b", "check": "x", "reason": "r", "since": "s"}]):
            path = REPLAY / "_tmp_deviations.json"
            path.write_text(json.dumps(bad))
            try:
                with self.assertRaises(ValueError):
                    load_deviations(path)
            finally:
                path.unlink()


class TestObservation(unittest.TestCase):
    def test_observation_document_validates(self):
        doc = observation("web", tour(), "steps", web_rows(), {"id": 1, "url": "u"})
        self.assertEqual(validate_observation(doc), [])
        self.assertEqual(doc["recording_sha256"], digest(tour()))
        self.assertEqual(doc["canvas"]["grid"], [32, 24])
        bad = copy.deepcopy(doc)
        bad["kind"] = "assessment"
        bad["build"] = "console"
        bad["phase"] = "login"
        bad["recording_sha256"] = "zz"
        bad["steps"][0]["after"]["classes"] = {"red": "1"}
        bad["steps"][0]["receipt"] = "MAGIC"
        bad["steps"][1] = {"view": "inside"}
        errors = validate_observation(bad)
        for fragment in ("kind moet observation zijn", "build moet native of web zijn", "phase moet", "recording_sha256", "moet tellingen zijn", "onbekende receipt", "rij zonder id"):
            self.assertTrue(any(fragment in e for e in errors), fragment)


class TestAssess(unittest.TestCase):
    JUDGE = staticmethod(lambda step, web_row, native_row, previous: aligned_step_verdict(step, web_row, native_row, previous))

    def test_alignment_marks_missing_steps_undecided(self):
        web = observation("web", tour(), "steps", web_rows()[:2])
        native = native_observation(NATIVE, tour(), "steps", {"id": 7})
        result = assess(tour(), native, web, self.JUDGE)
        statuses = [c["status"] for c in result["checks"]]
        self.assertEqual(statuses[:2], ["AFWIJKING", "AFWIJKING"])
        self.assertTrue(all(s == "ONBESLIST" for s in statuses[2:]))
        self.assertTrue(any("niet uitgevoerd in web en native" in b for b in result["blockers"]))
        self.assertEqual(result["native"]["run"]["id"], 7)
        self.assertEqual(summary(result), {"OVEREEN": 0, "AFWIJKING": 2, "ONBESLIST": 11, "BEWUSTE_AFWIJKING": 0})
        self.assertEqual(validate_assessment(result), [])

    def test_registered_deviation_becomes_deliberate(self):
        web = observation("web", tour(), "steps", web_rows())
        native = native_observation(NATIVE, tour(), "steps")
        registry = [
            {"id": "door_geometry", "check": "door_400_240", "reason": "deur-hotspot ligt in de web op (454,168)", "since": "2026-12-26"},
            {"id": "never_seen", "check": "shelf_230_216", "reason": "voorbeeld", "since": "2026-12-27"},
        ]
        result = assess(tour(), native, web, self.JUDGE, registry)
        first = result["checks"][0]
        self.assertEqual(first["status"], "BEWUSTE_AFWIJKING")
        self.assertEqual(first["deviation"]["id"], "door_geometry")
        self.assertEqual(result["checks"][1]["status"], "AFWIJKING")
        self.assertEqual([d["id"] for d in result["deviations"]], ["door_geometry"])
        self.assertEqual(result["stale_deviations"], [{"id": "never_seen", "check": "shelf_230_216"}])
        self.assertTrue(any("never_seen" in b for b in result["blockers"]))

    def test_regression_and_improvement(self):
        web = observation("web", tour(), "steps", web_rows())
        native = native_observation(NATIVE, tour(), "steps")
        baseline = assess(tour(), native, web, lambda s, w, n, p: {"status": "OVEREEN", "detail": "ok", "best": []})
        current = assess(tour(), native, web, self.JUDGE)
        changes = regression(baseline, current)
        self.assertEqual(changes[0]["soort"], "regressie")
        self.assertEqual((changes[0]["was"], changes[0]["nu"]), ("OVEREEN", "AFWIJKING"))
        self.assertTrue(all(c["soort"] == "gewijzigd" for c in changes if c["nu"] == "ONBESLIST"))
        self.assertEqual(regression(current, current), [])
        back = regression(current, baseline)
        self.assertTrue(all(c["soort"] == "verbetering" for c in back if c["was"] == "AFWIJKING"))
        other = dict(baseline, recording_sha256="0" * 64)
        with self.assertRaises(ValueError):
            regression(baseline, other)

    def test_merge_prefixes_and_counts(self):
        web = observation("web", tour(), "steps", web_rows())
        native = native_observation(NATIVE, tour(), "steps")
        parts = [assess(tour(), native, web, self.JUDGE)]
        merged = merge_assessments(parts)
        self.assertEqual(merged["checks"][0]["id"], "hangar_tour:door_400_240")
        self.assertEqual(merged["counts"], summary(parts[0]))
        self.assertEqual(merged["recordings"][0]["name"], "hangar_tour")
        self.assertEqual(validate_assessment(merged), [])
        self.assertIn("onbekende status", validate_assessment(dict(merged, checks=[{"id": "a", "status": "x", "detail": "d"}]))[0])


class TestMinimise(unittest.TestCase):
    STEPS = [{"id": c} for c in "abcdef"]

    def test_minimiser_finds_one_minimal_reproducer(self):
        calls = []

        def fails(subset):
            calls.append(1)
            ids = {s["id"] for s in subset}
            return "a" in ids and "d" in ids

        first = minimise(self.STEPS, fails)
        second = minimise(self.STEPS, fails)
        self.assertEqual([s["id"] for s in first["minimal"]], ["a", "d"])
        self.assertEqual(first, second)
        self.assertEqual(first["attempts"], len(calls) // 2)  # every predicate call is counted
        self.assertTrue(first["reproduces"])
        self.assertEqual(first["sha256"], digest(first["minimal"]))
        self.assertEqual(sorted(s["id"] for s in first["removed"]), ["b", "c", "e", "f"])
        self.assertTrue(first["complete"])
        for index in range(len(first["minimal"])):
            self.assertFalse(fails(first["minimal"][:index] + first["minimal"][index + 1 :]))

    def test_minimiser_edge_cases(self):
        always = minimise(self.STEPS, lambda subset: True)
        self.assertEqual(len(always["minimal"]), 1)
        never = minimise(self.STEPS, lambda subset: False)
        self.assertEqual((never["minimal"], never["reproduces"]), ([], False))
        self.assertEqual(minimise([], lambda subset: True)["minimal"], [])
        single = minimise([{"id": "a"}], lambda subset: True)
        self.assertEqual([s["id"] for s in single["minimal"]], ["a"])

    def test_minimiser_respects_attempt_budget(self):
        result = minimise(self.STEPS, lambda subset: "a" in {s["id"] for s in subset} and "d" in {s["id"] for s in subset}, max_attempts=1)
        self.assertEqual(result["attempts"], 1)
        self.assertTrue(result["reproduces"])
        self.assertFalse(result["complete"])

    def test_signature_and_report(self):
        a = signature({"classes": OUTSIDE, "delta": 65, "scene": "unknown"})
        b = signature({"classes": dict(OUTSIDE, green=458), "delta": 70, "scene": "unknown"})
        c = signature({"classes": INSIDE, "delta": 764, "scene": "barn_candidate"})
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(signature(None), "none")
        report = minimise_report(tour(), {"classes": OUTSIDE}, {"classes": INSIDE}, lambda subset: True)
        self.assertEqual(report["kind"], "minimisation")
        self.assertEqual(len(report["minimal_ids"]), 1)
        self.assertTrue(report["deterministic"])
        self.assertEqual(report["recording_sha256"], digest(tour()))


class TestAlignedJudge(unittest.TestCase):
    def test_parse_web_replay_lines(self):
        row = {"id": "door_400_240", "input": {"type": "click", "x": 400, "y": 240}, "before": {"view": "outside"}, "after": {"view": "outside", "classes": OUTSIDE}}
        doc = observation("web", tour(), "steps", [row])
        log = (
            "web-contract (airborne)\tstep\t2026-12-27T10:00:00Z Replay hangar_tour door_400_240 " + json.dumps(row, separators=(",", ":")) + "\n"
            "web-contract (airborne)\tstep\t2026-12-27T10:00:01Z Recording " + json.dumps(doc, separators=(",", ":")) + "\n"
            "web-contract (airborne)\tstep\t2026-12-27T10:00:02Z Parts hangar_shelf [{\"cx\": 120, \"cy\": 200, \"h\": 40, \"part\": 27, \"w\": 60, \"x\": 90, \"y\": 180}, {\"cx\": 125, \"cy\": 205, \"h\": 40, \"part\": null, \"w\": 60, \"x\": 95, \"y\": 185}]\n"
            "web-contract (airborne)\tstep\t2026-12-27T10:00:03Z Parts hangar_inside null\n"
            "web-contract (airborne)\tstep\t2026-12-27T10:00:04Z Hotspot door_400_240 (400,240): outside -> outside\n"
        )
        web = parse_web(log)
        self.assertEqual(web["replay"]["door_400_240"]["after"]["view"], "outside")
        self.assertEqual(web["recordings"]["hangar_tour/steps"]["recording_sha256"], digest(tour()))
        self.assertIn("hangar_tour/steps", json.loads(json.dumps(web, sort_keys=True))["recordings"])
        self.assertEqual(web["parts"]["hangar_shelf"][0]["part"], 27)
        self.assertEqual(web["parts"]["hangar_inside"], None)
        self.assertEqual(web["hotspots"], [{"label": "door_400_240", "x": 400, "y": 240, "before": "outside", "after": "outside"}])
        self.assertEqual(web_observation(web, tour(), "steps", {"id": 5})["run"], {"id": 5})
        self.assertEqual(web_observation({}, tour(), "steps")["steps"], [])

    def test_native_observation_rows(self):
        doc = native_observation(NATIVE, tour(), "steps", {"id": 9})
        self.assertEqual([r["id"] for r in doc["steps"]], ["door_400_240", "shelf_xy"])
        self.assertEqual(doc["steps"][0]["before"]["classes"], OUTSIDE)
        self.assertEqual(doc["steps"][0]["after"]["delta"], 764)
        self.assertEqual(doc["steps"][1]["before"]["classes"], INSIDE)
        self.assertEqual(doc["steps"][0]["input"], {"type": "click", "x": 400, "y": 240})
        self.assertEqual(doc["build"], "native")
        self.assertEqual(validate_observation(doc), [])

    def test_step_verdicts(self):
        step = steps_of(tour())[0]
        web_row = {"before": {"view": "outside", "classes": OUTSIDE}, "after": {"view": "outside", "classes": OUTSIDE}}
        native_reacted = {"before": {"classes": OUTSIDE, "delta": 65}, "after": {"classes": INSIDE, "delta": 764}}
        native_still = {"before": {"classes": OUTSIDE, "delta": 65}, "after": {"classes": OUTSIDE, "delta": 70}}
        self.assertEqual(aligned_step_verdict(step, web_row, native_reacted)["status"], "AFWIJKING")
        self.assertIn("web blijft in outside, native reageert", aligned_step_verdict(step, web_row, native_reacted)["detail"])
        self.assertEqual(aligned_step_verdict(step, web_row, native_still)["status"], "OVEREEN")
        web_moved = {"before": {"view": "outside", "classes": OUTSIDE}, "after": {"view": "inside", "classes": INSIDE}}
        self.assertEqual(aligned_step_verdict(step, web_moved, native_reacted)["status"], "OVEREEN")
        self.assertEqual(aligned_step_verdict(step, web_moved, native_still)["status"], "AFWIJKING")
        web_other = {"before": {"view": "outside", "classes": OUTSIDE}, "after": {"view": "shelf", "classes": SHELF}}
        self.assertEqual(aligned_step_verdict(step, web_other, native_reacted)["status"], "AFWIJKING")
        self.assertIn("niet uitgelijnd", aligned_step_verdict(step, web_row, {"before": {"classes": INSIDE, "delta": 5}, "after": {"classes": INSIDE, "delta": 9}})["detail"])
        self.assertEqual(aligned_step_verdict(step, {"before": {"view": "outside"}, "after": {"view": "outside"}}, native_reacted)["status"], "ONBESLIST")
        self.assertEqual(aligned_step_verdict(step, web_row, {"after": {"classes": INSIDE, "delta": 764}})["status"], "ONBESLIST")
        self.assertEqual(aligned_step_verdict(step, web_row, native_reacted, {"after": {"classes": OUTSIDE, "delta": 65}})["status"], "AFWIJKING")

    def test_drag_verdicts(self):
        step = {"id": "m_pick", "input": {"type": "drag", "from": [120, 200], "to": [160, 240], "steps": 12}}
        reacted = {"before": {"classes": SHELF, "delta": 60}, "after": {"classes": SHELF, "delta": 120}}
        still = {"before": {"classes": SHELF, "delta": 60}, "after": {"classes": SHELF, "delta": 62}}
        picked = {"receipt": "DRAG_STARTED", "before": {"view": "shelf"}, "after": {"view": "shelf", "classes": SHELF}}
        missed = {"receipt": "NONE", "before": {"view": "shelf"}, "after": {"view": "shelf", "classes": SHELF}}
        self.assertEqual(drag_verdict(step, picked, reacted)["status"], "OVEREEN")
        self.assertEqual(drag_verdict(step, picked, still)["status"], "ONBESLIST")
        self.assertEqual(drag_verdict(step, missed, reacted)["status"], "AFWIJKING")
        undecided = drag_verdict(step, missed, still)
        self.assertEqual(undecided["status"], "ONBESLIST")
        self.assertIn("niet bewezen", undecided["detail"])
        self.assertEqual(drag_verdict(step, picked, {"after": {"classes": SHELF, "delta": 120}})["status"], "ONBESLIST")
        self.assertEqual(aligned_step_verdict(step, picked, reacted)["status"], "OVEREEN")

    def test_region_verdicts(self):
        step = {"id": "m", "input": {"type": "drag", "from": [414, 312], "to": [200, 312]}}

        def verdict(web, native):
            return drag_verdict(step, {"regions": web}, {"after": {"regions": native}})["status"]

        self.assertEqual(verdict([90, 80, 0], [95, 70, 2]), "OVEREEN")
        self.assertEqual(verdict([90, 80, 0], [3, 2, 0]), "ONBESLIST")
        self.assertEqual(verdict([3, 2, 0], [90, 80, 0]), "AFWIJKING")
        self.assertEqual(verdict([90, 80, 0], [90, 4, 0]), "AFWIJKING")
        self.assertEqual(verdict([3, 2, 0], [2, 1, 0]), "ONBESLIST")
        self.assertEqual(verdict([90, 80, 40], [90, 80, 0]), "ONBESLIST")
        self.assertEqual(verdict([90, 80, 0], None), "ONBESLIST")

    def test_montage_recording_is_shelf_drags_between_known_parts(self):
        doc = load_recording(REPLAY / "montage.json")
        drags = [s for s in steps_of(doc) if s["input"]["type"] == "drag"]
        self.assertEqual(len(drags), 4)
        self.assertTrue(all(len(s["regions"]) == 3 for s in drags))
        self.assertEqual(steps_of(doc)[-2]["input"], {"type": "drag", "from": [179, 390], "to": [179, 350], "steps": 8})
        self.assertEqual(steps_of(doc)[-1]["scan"], {"x": [93, 130, 179, 254, 300, 325, 359, 377], "y": [390, 410, 430], "dy": -40})
        bad_scan = copy.deepcopy(doc)
        bad_scan["steps"][-1]["scan"] = {"x": [700], "y": [390], "dy": 0}
        self.assertEqual(sum("scan" in e for e in validate_recording(bad_scan)), 2)
        bad = copy.deepcopy(doc)
        bad["steps"][1]["regions"] = [[1, 1]]
        self.assertTrue(any("regions" in e for e in validate_recording(bad)))

    def test_click_steps_with_regions_are_judged_on_the_regions(self):
        step = {"id": "m", "input": {"type": "click", "x": 414, "y": 312}}
        row = aligned_step_verdict(step, {"regions": [2, 0, 0]}, {"after": {"regions": [90, 0, 0]}})
        self.assertEqual(row["status"], "AFWIJKING")

    def test_region_changes_counts_only(self):
        from flight_beta import region_changes

        old = [[(10, 10, 10)] * 4]
        new = [[(10, 10, 10), (50, 10, 10), (10, 43, 10), (10, 10, 42)]]
        self.assertEqual(region_changes(old, new), [2])

    def test_aligned_start_and_overlaps(self):
        web = observation("web", tour(), "steps", web_rows())
        self.assertEqual(aligned_start_verdict(NATIVE, web)["status"], "OVEREEN")
        other = copy.deepcopy(NATIVE)
        other["observation"]["timeline"][1]["classes"] = INSIDE
        start = aligned_start_verdict(other, web)
        self.assertEqual(start["status"], "AFWIJKING")
        self.assertIn("startstand verschillend", start["detail"])
        # A recording that follows another one starts from that recording's last snapshot,
        # not from the settled login screen.
        later = {"steps": [{"id": "m_open_shelf", "before": {"view": "inside", "classes": INSIDE}}]}
        chained = copy.deepcopy(NATIVE)
        chained["observation"]["timeline"].append({"label": "shelf_197_260_aligned", "classes": INSIDE, "delta": 764, "distinct": 676})
        chained["observation"]["timeline"].append({"label": "m_open_shelf", "classes": SHELF, "delta": 764, "distinct": 676})
        self.assertEqual(aligned_start_verdict(chained, later)["status"], "OVEREEN")
        chained["observation"]["timeline"][-2]["classes"] = OUTSIDE
        self.assertEqual(aligned_start_verdict(chained, later)["status"], "AFWIJKING")
        self.assertEqual(aligned_start_verdict(None, web)["status"], "ONBESLIST")
        self.assertEqual(aligned_start_verdict(NATIVE, None)["status"], "ONBESLIST")
        parts = [{"x": 90, "y": 180, "w": 60, "h": 40, "part": 27}, {"x": 95, "y": 185, "w": 60, "h": 40, "part": None}, {"x": 400, "y": 300, "w": 10, "h": 10, "part": 5}]
        overlaps = part_overlaps(parts)
        self.assertEqual(len(overlaps), 1)
        self.assertEqual((overlaps[0]["parts"], overlaps[0]["w"], overlaps[0]["h"]), ([27, None], 55, 35))
        self.assertEqual(part_overlaps(None), [])


if __name__ == "__main__":
    unittest.main()
