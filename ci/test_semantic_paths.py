import unittest
from semantic_paths import sequences, hangar_plan, HANGAR, MOTION, target, verdict


class SemanticTests(unittest.TestCase):
    def test_paths(self):
        for seed in range(32):
            p = hangar_plan(seed)
            self.assertEqual(p, hangar_plan(seed))
            self.assertEqual(len(p), 8)
            self.assertEqual(p[-1]["to"], "inside")
            self.assertEqual(set(s["verb"] for s in p), set(HANGAR))
            for a, b in zip(p, p[1:]):
                self.assertEqual(a["to"], b["from"])

    def test_bound(self):
        for bad in [-1, 2**64, "abc", True]:
            with self.assertRaises(ValueError):
                hangar_plan(bad)

    def test_cross(self):
        for world in ("boat", "plane"):
            moves = list(sequences(world, 3))
            self.assertEqual(len(moves), len(MOTION[world]) ** 3)
            self.assertEqual(len(moves), len(set(moves)))
            with self.assertRaises(ValueError):
                list(sequences(world, 20))

    def test_semantics(self):
        self.assertNotEqual(
            target("enter_hangar", "web"), target("enter_hangar", "native")
        )
        with self.assertRaises(ValueError):
            target("unlock", "web")
        self.assertEqual(verdict(None, {}, "inside"), "ONBESLIST")

    def test_no_match_from_empty(self):
        self.assertEqual(
            verdict({"blue": 768}, {"blue": 768}, "outside", {}), "ONBESLIST"
        )
