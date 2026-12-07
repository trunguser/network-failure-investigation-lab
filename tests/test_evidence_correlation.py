import unittest

from evidence_correlation import correlate


def observation(phase, attempt, source_port, outcome, errno_name=None):
    return {
        "phase": phase,
        "attempt_index": attempt,
        "source_port": source_port,
        "outcome": outcome,
        "errno_name": errno_name,
    }


class EvidenceCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "parameters": {"target": "127.0.0.1", "port": 45000},
            "observations": {
                "listening": [observation("listening", 1, 51000, "connected")],
                "closed": [observation("closed", 1, 51001, "error", "ECONNREFUSED")],
            },
        }
        self.flows = [
            {"endpoints": ["127.0.0.1.45000", "127.0.0.1.51000"], "classification": "handshake"},
            {"endpoints": ["127.0.0.1.45000", "127.0.0.1.51001"], "classification": "refusal"},
        ]

    def test_matches_socket_observations_by_source_port(self):
        result = correlate(self.report, self.flows)
        self.assertEqual(result["observation_count"], 2)
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["unmatched_count"], 0)

    def test_missing_flow_does_not_count_as_evidence(self):
        result = correlate(self.report, self.flows[:1])
        self.assertEqual(result["matched_count"], 1)
        self.assertEqual(result["unmatched_count"], 1)
        self.assertIsNone(result["correlations"][1]["observed_packet_classification"])

    def test_wrong_packet_classification_does_not_match(self):
        self.flows[1]["classification"] = "handshake"
        result = correlate(self.report, self.flows)
        self.assertFalse(result["correlations"][1]["matched"])

    def test_rejects_non_loopback_report(self):
        self.report["parameters"]["target"] = "192.0.2.1"
        with self.assertRaisesRegex(ValueError, "loopback"):
            correlate(self.report, self.flows)

    def test_rejects_reused_source_port(self):
        self.report["observations"]["closed"][0]["source_port"] = 51000
        with self.assertRaisesRegex(ValueError, "reused source_port"):
            correlate(self.report, self.flows)

    def test_rejects_duplicate_packet_flows(self):
        with self.assertRaisesRegex(ValueError, "duplicate flows"):
            correlate(self.report, self.flows + [dict(self.flows[0])])


if __name__ == "__main__":
    unittest.main()
