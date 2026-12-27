import unittest
from matrix_checks import coverage, fuzz, paired, step_id


class PublicChecks(unittest.TestCase):
    def test_no_missing_as_pass(self):
        self.assertEqual(paired({}, {}), {})
        self.assertEqual(
            paired({"observation": {"timeline": []}}, {"features": {}}), {}
        )

    def test_untrusted_coverage(self):
        for key, value in [
            ("total", -1),
            ("complete", 7),
            ("unknown", True),
            ("extra", "private"),
        ]:
            with self.assertRaises(ValueError):
                coverage(dict(total=6, complete=2, unknown=4) | {key: value})
        self.assertEqual(coverage(dict(total=6, complete=2, unknown=4)), "BLOCKED")

    def test_seed_replay(self):
        self.assertEqual(fuzz(9), fuzz(9))
        self.assertNotEqual(fuzz(9), fuzz(10))
        self.assertTrue(all(0 <= x < 640 and 0 <= y < 480 for x, y in fuzz(10)))

    def test_step_ids_are_the_native_contract(self):
        self.assertEqual(step_id(0, "visit_scrapyard"), "rw_0_visit_scrapyard")
        self.assertEqual(step_id(5, "launch_boat"), "rw_5_launch_boat")
        for bad in (-1, True, "0"):
            with self.assertRaises(ValueError):
                step_id(bad, "go_quay")
        with self.assertRaises(ValueError):
            step_id(0, "")
