import copy, json, unittest
from flight_beta import reference, extract, compare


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
