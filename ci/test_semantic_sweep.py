import unittest
from semantic_paths import sweep, sequences


class Sweep(unittest.TestCase):
    def test_complete_windows(self):
        for world in ("boat", "plane"):
            for seed in (0, 1, 5, 125, 2**63):
                route = sweep(world, seed)
                windows = list(zip(route, route[1:], route[2:]))
                self.assertEqual(len(windows), 125)
                self.assertEqual(set(windows), set(sequences(world, 3)))
                self.assertEqual(route, sweep(world, seed))

    def test_unknown_game(self):
        with self.assertRaises(ValueError):
            sweep("unknown", 5)
