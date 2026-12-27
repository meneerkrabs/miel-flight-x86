import contextlib, io, os, unittest
from unittest import mock

import sweep_reduce as sr
from semantic_paths import MOTION, sequences, sweep


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class Routes(unittest.TestCase):
    def test_longer_windows_are_all_planned_once(self):
        for world in MOTION:
            for depth in (4, 5, 6):
                route = sweep(world, 7, depth)
                self.assertEqual(len(route), 5**depth + depth - 1)
                self.assertEqual(sr.windows(route, depth), set(sequences(world, depth)))
                self.assertEqual(route, sweep(world, 7, depth))

    def test_depth_is_bounded(self):
        for bad in (0, 1, 7):
            with self.assertRaises(ValueError):
                sweep("boat", 1, bad)

    def test_batches_with_context_cover_everything(self):
        route = sweep("boat", 3, 4)
        seen, offset = set(), 0
        while offset < len(route):
            begin, end = sr.batch(len(route), offset, 200, 4)
            seen |= sr.windows(route[begin:end], 4)
            offset = end
        self.assertEqual(seen, set(sequences("boat", 4)))

    def test_rotation_starts_on_a_batch_boundary(self):
        self.assertEqual({sr.rotation(628, n) for n in range(9)}, {0, 250, 500})
        self.assertEqual(
            {sr.rotation(3129, n) for n in range(40)}, set(range(0, 3129, sr.BATCH_STEPS))
        )

    def test_bad_batch(self):
        for offset, size in ((-1, 10), (628, 10), (0, -1)):
            with self.assertRaises(ValueError):
                sr.batch(628, offset, size, 4)

    def test_start_conditions_are_ordinary_input(self):
        for world in MOTION:
            for name in sr.STARTS:
                for verb, ms in sr.start_steps(world, name):
                    self.assertIn(verb, MOTION[world])
                    self.assertTrue(0 < ms <= 1000)
        with self.assertRaises(ValueError):
            sr.start_steps("boat", "teleport")

    def test_plan_text_roundtrip(self):
        plan = [["forward", 100], ["coast", 200], ["left", 150]]
        self.assertEqual(sr.decode("boat", sr.encode("boat", plan)), plan)
        for bad in ("9:100", "0:5000", "0", "x:1"):
            with self.assertRaises(ValueError):
                sr.decode("boat", bad)


class Play(unittest.TestCase):
    def run_steps(self, plan, fail_at=None, seconds=100, per_step=1.0):
        clock, calls = Clock(), []

        def execute(verb, ms):
            calls.append(verb)
            clock.now += per_step
            return "crashed" if len(calls) == fail_at else ""

        return sr.play(plan, execute, clock, seconds)

    def test_time_limit_is_a_checkpoint_not_a_failure(self):
        out = self.run_steps([["left", 100]] * 10, seconds=4)
        self.assertEqual((out["done"], out["failure"], out["stopped"]), (4, "", True))

    def test_failing_step_is_not_counted_as_played(self):
        out = self.run_steps([["left", 100]] * 10, fail_at=3)
        self.assertEqual((out["done"], out["failure"]), (2, "crashed"))

    def test_coverage_separates_planned_from_played(self):
        verbs = ["left", "right", "coast", "left", "right"]
        row = sr.coverage("boat", 3, verbs, 4)
        self.assertEqual((row["space"], row["planned"], row["played"]), (125, 3, 2))


def attempt_for(predicate, log=None):
    def attempt(plan):
        if log is not None:
            log.append([list(s) for s in plan])
        return predicate([s[0] for s in plan])

    return attempt


class Reduce(unittest.TestCase):
    plan = [[v, 100] for v in ("coast", "left", "coast", "right", "coast", "coast")]

    def go(self, attempt, **kw):
        return sr.reduce(self.plan, attempt, "boom", clock=Clock(), seconds=10, **kw)

    def test_proven_one_minimal_with_two_rechecks(self):
        log = []
        out = self.go(attempt_for(lambda v: "boom" if "left" in v and "right" in v else "", log))
        self.assertEqual(out["minimal"], [["left", 100], ["right", 100]])
        self.assertTrue(out["one_minimal"])
        self.assertEqual(out["rechecks"], 2)
        self.assertGreaterEqual(log.count(out["minimal"]), 3)

    def test_other_signature_is_not_the_same_bug(self):
        out = self.go(attempt_for(lambda v: "boom" if len(v) == 6 else "other"))
        self.assertEqual(len(out["minimal"]), 6)

    def test_flaky_is_never_proven(self):
        count = []

        def flaky(verbs):
            count.append(1)
            if "left" not in verbs:
                return ""
            return "boom" if len(verbs) > 1 or len(count) % 2 else ""

        self.assertFalse(self.go(attempt_for(flaky))["one_minimal"])

    def test_unknown_neighbour_blocks_the_proof(self):
        out = self.go(attempt_for(lambda v: "boom" if "left" in v else None))
        self.assertEqual(out["minimal"], [["left", 100]])
        self.assertTrue(out["reproduces"])
        # The empty sequence is the only neighbour and it could not be judged.
        self.assertFalse(out["one_minimal"])

    def test_budget_keeps_best_reproducer_without_claim(self):
        out = self.go(attempt_for(lambda v: "boom" if "left" in v else ""), max_attempts=4)
        self.assertFalse(out["one_minimal"])
        self.assertTrue(out["exhausted"])
        self.assertIn(["left", 100], out["minimal"])

    def test_time_limit(self):
        clock = Clock()

        def slow(plan):
            clock.now += 6
            return "boom" if plan else ""

        out = sr.reduce(self.plan, slow, "boom", clock=clock, seconds=10)
        self.assertTrue(out["exhausted"])
        self.assertLessEqual(out["attempts"], 2)
        self.assertFalse(out["one_minimal"])

    def test_not_reproducing(self):
        out = self.go(attempt_for(lambda v: ""))
        self.assertFalse(out["reproduces"])
        self.assertFalse(out["one_minimal"])

    def test_failure_without_any_step(self):
        out = self.go(attempt_for(lambda v: "boom"))
        self.assertEqual(out["minimal"], [])
        self.assertTrue(out["independent_of_steps"])
        self.assertFalse(out["one_minimal"])


class Orchestrate(unittest.TestCase):
    def go(self, run, **env):
        clock = Clock()

        def timed(extra):
            clock.now += 60
            return run(extra)

        values = dict(REQUIRE_FIXTURE="boat", SWEEP_DEPTH="4", SWEEP_SEED="1", SWEEP_OFFSET="0", **env)
        out = io.StringIO()
        with mock.patch.dict(os.environ, values, clear=True), contextlib.redirect_stdout(out):
            code = sr.orchestrate(timed, clock)
        return code, out.getvalue()

    def test_batches_until_the_budget_and_reports_coverage(self):
        offsets = []

        def run(extra):
            offsets.append(int(extra["SWEEP_OFFSET"]))
            low, high = sr.batch(628, offsets[-1], sr.BATCH_STEPS, 4)
            return {"done": high - low, "failure": "", "stopped": False}

        code, text = self.go(run)
        self.assertEqual((code, offsets), (0, [0, 250, 500]))
        self.assertIn("625 played / 625 planned / 625 possible", text)

    def test_ordinary_end_state_is_skipped_not_reduced(self):
        code, text = self.go(lambda e: {"done": 5, "failure": "crashed", "stopped": False})
        self.assertEqual(code, 0)
        self.assertNotIn("Reduction", text)
        self.assertIn("not a defect", text)

    def test_defect_is_reduced_from_fresh_replays(self):
        def run(extra):
            if "SWEEP_PLAN" not in extra:
                return {"done": 6, "failure": "nonfinite", "stopped": False}
            plan = sr.decode("boat", extra["SWEEP_PLAN"])
            return {"done": 0, "failure": "nonfinite" if plan else "", "stopped": False}

        code, text = self.go(run)
        self.assertEqual(code, 1)
        self.assertIn('"one_minimal": true', text)

    def test_no_result_is_undecided(self):
        code, text = self.go(lambda e: None)
        self.assertEqual(code, 2)
        self.assertIn("ONBESLIST", text)


class Hook(unittest.TestCase):
    def test_shared_probe_is_hooked_not_edited(self):
        import flight_beta, semantic_paths

        with mock.patch.object(flight_beta, "run", return_value=0), mock.patch.object(
            flight_beta, "hangar"
        ) as hangar, mock.patch.object(semantic_paths, "motion"):
            self.assertEqual(sr.game(), 0)
            self.assertIs(semantic_paths.motion, sr.drive)
            self.assertIsNot(flight_beta.hangar, hangar)
            self.assertIs(flight_beta.flight, flight_beta.takeoff)

    def test_rest_starts_airborne_without_the_telemetry_script(self):
        import flight_beta

        class Keyboard:
            def __init__(self):
                self.held, self.pressed = [], []

            def down(self, key):
                self.held.append(key)

            def up(self, key):
                self.held.remove(key)

            def press(self, key):
                self.pressed.append(key)

        class Page:
            def __init__(self):
                self.keyboard = Keyboard()

            def evaluate(self, script, *args):
                return "outside" if script is flight_beta.VIEW else [0.0, 0.0, 0.0, 0.0]

            def wait_for_function(self, *args, **kwargs):
                pass

            def wait_for_timeout(self, *args):
                pass

            def locator(self, *args):
                return self

            @property
            def first(self):
                return self

            def bounding_box(self):
                return {"x": 0, "y": 0, "width": 640, "height": 480}

            @property
            def mouse(self):
                return self

            def click(self, *args, **kwargs):
                pass

        with mock.patch.object(flight_beta, "run", return_value=0), mock.patch.object(
            flight_beta, "telemetry"
        ) as telemetry, mock.patch.object(flight_beta, "features"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sr.game(), 0)
            page = Page()
            self.assertEqual(flight_beta.flight(page), [0.0, 0.0, 0.0, 0.0])
        # Airborne, nothing held: the sweep's first input is its own first step.
        telemetry.assert_not_called()
        self.assertEqual(page.keyboard.held, [])
        self.assertEqual(page.keyboard.pressed, ["Shift"])
        self.assertEqual(sr.start_steps("plane", "rest"), [])

    def test_child_shows_every_stage_and_the_failure_state(self):
        done = mock.Mock(returncode=1, stderr="", stdout=(
            "Stage: browser\nDeployed bundle SHA256: abc\nStage: menu\nAt failure: {\"state\": \"boot\"}\n"
            "FAILED at menu (TimeoutError)\nHangar and flight parity: NOT PROVEN.\n"))
        out = io.StringIO()
        with mock.patch.object(sr.subprocess, "run", return_value=done), contextlib.redirect_stdout(out):
            self.assertIsNone(sr.child({"SWEEP_SEED": "1"}))
        self.assertEqual(out.getvalue().splitlines(), [
            "Stage: browser", "Stage: menu", 'At failure: {"state": "boot"}', "FAILED at menu (TimeoutError)"])


OUTSIDE = {"green": 456, "red": 312}
INSIDE = {"grey": 500, "red": 268}


def paired(native_after=INSIDE, web_after="outside", native_before=OUTSIDE):
    native = {
        "observation": {
            "timeline": [
                {"label": "t22", "classes": native_before},
                {"label": "door_400_240", "classes": native_after},
            ],
            "pointer_probes": [{"label": "door_400_240", "x": 400, "y": 240}],
        }
    }
    web = {
        "features": {"hangar_inside_entry": INSIDE, "hangar_outside_103_201": OUTSIDE},
        "hotspots": [{"label": "door_400_240", "x": 400, "y": 240, "before": "outside", "after": web_after}],
    }
    return native, web


class Door(unittest.TestCase):
    def test_known_difference_has_a_signature(self):
        sample = sr.door_sample(*paired())
        self.assertEqual(sample, {"empty": "OVEREEN", "step": "door_400_240|native=inside|web=outside"})

    def test_equal_and_unknown(self):
        self.assertEqual(sr.door_sample(*paired(web_after="inside"))["step"], "")
        self.assertIsNone(sr.door_sample(*paired(native_after={"blue": 768}))["step"])
        self.assertEqual(sr.door_sample(*paired(native_before=INSIDE))["empty"], "ONBESLIST")
        self.assertIsNone(sr.door_sample({}, {})["step"])

    def test_one_minimal_needs_original_and_two_rechecks(self):
        s = sr.door_sample(*paired())
        self.assertFalse(sr.door_proof([s, s])["one_minimal"])
        self.assertTrue(sr.door_proof([s, s, s])["one_minimal"])
        self.assertFalse(sr.door_proof([s, s, {"empty": "ONBESLIST", "step": s["step"]}])["one_minimal"])
        self.assertFalse(sr.door_proof([s, s, {"empty": "OVEREEN", "step": ""}])["one_minimal"])


if __name__ == "__main__":
    unittest.main()
