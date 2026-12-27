import contextlib, io, unittest
from semantic_paths import sweep, sequences, motion


class Sweep(unittest.TestCase):
    def test_complete_windows(self):
        for world in ("boat", "plane"):
            for seed in (0, 1, 5, 125, 2**63):
                route = sweep(world, seed)
                windows = list(zip(route, route[1:], route[2:]))
                self.assertEqual(len(windows), 125)
                self.assertEqual(set(windows), set(sequences(world, 3)))
                self.assertEqual(route, sweep(world, seed))

    def run_motion(self, status):
        class Keys:
            def down(self, key): pass
            def up(self, key): pass

        class Page:
            keyboard = Keys()
            seen = 0

            def wait_for_timeout(self, ms): pass

            def evaluate(self, js, arg=None):
                if "const u=game.mulle.user" in js:
                    return [True, True, 0, 0, 0]
                if "return ['crashed'" in js:
                    return [status, None]
                self.seen += 1
                return [0, 0, 0, 0] if self.seen < 10 else None

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            motion(Page(), "plane", 6)
        return out.getvalue()

    def test_crash_ends_the_sweep_without_claiming_coverage(self):
        for status in ("crashed", "left_flight_mygghanget", "paused"):
            text = self.run_motion(status)
            self.assertIn("ended early", text)
            self.assertNotIn("Played", text)

    def test_broken_state_still_fails(self):
        for status in ("nonfinite", ""):
            with self.assertRaises(ValueError):
                self.run_motion(status)

    def test_unknown_game(self):
        with self.assertRaises(ValueError):
            sweep("unknown", 5)
