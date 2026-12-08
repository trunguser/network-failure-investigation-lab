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


def flow(source_port, destination_port, classification, reverse=False):
    source = f"127.0.0.1.{source_port}"
    destination = f"127.0.0.1.{destination_port}"
    if reverse:
        source, destination = destination, source
    return {
        "endpoints": sorted((source, destination)),
        "initiator": source,
        "responder": destination,
        "classification": classification,
        "events": [],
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
            flow(51000, 45000, "handshake"),
            flow(51001, 45000, "refusal"),
        ]

    def test_exact_unique_match(self):
        result = correlate(self.report, self.flows)
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["unmatched_count"], 0)
        self.assertEqual(result["status_counts"]["matched"], 2)

    def test_same_source_port_with_other_destination_is_not_selected(self):
        result = correlate(self.report, [flow(51000, 45001, "handshake")] + self.flows)
        self.assertEqual(result["correlations"][0]["status"], "matched")
        self.assertEqual(result["unused_flow_count"], 1)

    def test_duplicate_directional_flow_is_ambiguous(self):
        result = correlate(self.report, [self.flows[0], dict(self.flows[0]), self.flows[1]])
        self.assertEqual(result["correlations"][0]["status"], "ambiguous")
        self.assertEqual(result["status_counts"]["ambiguous"], 1)

    def test_wrong_packet_direction_does_not_match(self):
        result = correlate(self.report, [flow(51000, 45000, "handshake", reverse=True), self.flows[1]])
        self.assertEqual(result["correlations"][0]["status"], "missing")

    def test_missing_flow_remains_unverified(self):
        result = correlate(self.report, self.flows[:1])
        self.assertEqual(result["correlations"][1]["status"], "missing")
        self.assertIsNone(result["correlations"][1]["observed_packet_classification"])

    def test_classification_conflict_is_mismatched(self):
        result = correlate(self.report, [self.flows[0], flow(51001, 45000, "handshake")])
        self.assertEqual(result["correlations"][1]["status"], "mismatched")

    def test_one_packet_flow_is_not_consumed_twice(self):
        self.report["observations"]["listening"].append(
            observation("listening", 2, 51000, "connected")
        )
        result = correlate(self.report, self.flows)
        self.assertEqual(
            [item["status"] for item in result["correlations"][:2]],
            ["matched", "ambiguous"],
        )

    def test_rejects_non_loopback_report(self):
        self.report["parameters"]["target"] = "192.0.2.1"
        with self.assertRaisesRegex(ValueError, "loopback"):
            correlate(self.report, self.flows)


if __name__ == "__main__":
    unittest.main()
