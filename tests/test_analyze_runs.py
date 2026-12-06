import unittest

from analyze_runs import analyze_documents


def observation(outcome, elapsed, resolve, setup, connect, errno_name=None):
    return {
        "outcome": outcome,
        "errno_name": errno_name,
        "elapsed_ms": elapsed,
        "resolve_ms": resolve,
        "setup_ms": setup,
        "connect_ms": connect,
    }


class RunAnalysisTests(unittest.TestCase):
    def test_comparison_keeps_independent_runs(self):
        first = {
            "experiment": "tcp-loopback-open-vs-closed",
            "parameters": {"target": "127.0.0.1", "attempts_per_phase": 3},
            "observations": {
                "listening": [
                    observation("connected", 12, 10, 1, 1),
                    observation("connected", 3, 1, 1, 1),
                    observation("connected", 5, 1, 1, 3),
                ],
                "closed": [observation("error", 1, 0, 0, 1, "ECONNREFUSED") for _ in range(3)],
            },
        }
        second = {
            "experiment": "tcp-loopback-open-vs-closed",
            "parameters": {"target": "127.0.0.1", "attempts_per_phase": 2},
            "observations": {
                "listening": [
                    observation("connected", 2, 0, 0, 2),
                    observation("connected", 4, 0, 0, 4),
                ],
                "closed": [observation("error", 1, 0, 0, 1, "ECONNREFUSED") for _ in range(2)],
            },
        }
        result = analyze_documents([("one.json", first), ("two.json", second)])
        self.assertEqual(result["run_count"], 2)
        self.assertEqual(result["runs"][0]["listening_first_vs_rest"]["elapsed_ms"]["rest_median_ms"], 4)
        self.assertEqual(result["first_exceeds_rest_median_in_runs"]["elapsed_ms"], 1)
        self.assertEqual(result["first_exceeds_rest_median_in_runs"]["resolve_ms"], 1)

    def test_rejects_missing_timing_and_failed_phase(self):
        document = {
            "experiment": "tcp-loopback-open-vs-closed",
            "parameters": {"target": "127.0.0.1", "attempts_per_phase": 2},
            "observations": {
                "listening": [observation("connected", 1, 0, 0, 1) for _ in range(2)],
                "closed": [observation("error", 1, 0, 0, 1, "ECONNREFUSED") for _ in range(2)],
            },
        }
        del document["observations"]["listening"][0]["resolve_ms"]
        with self.assertRaisesRegex(ValueError, "invalid resolve_ms"):
            analyze_documents([("broken.json", document)])
        document["observations"]["listening"][0]["resolve_ms"] = 0
        document["observations"]["closed"][0]["errno_name"] = "ETIMEDOUT"
        with self.assertRaisesRegex(ValueError, "differs from ECONNREFUSED"):
            analyze_documents([("broken.json", document)])
        document["observations"]["closed"][0]["errno_name"] = "ECONNREFUSED"
        document["parameters"]["target"] = "192.0.2.1"
        with self.assertRaisesRegex(ValueError, "expected loopback target"):
            analyze_documents([("broken.json", document)])


if __name__ == "__main__":
    unittest.main()
