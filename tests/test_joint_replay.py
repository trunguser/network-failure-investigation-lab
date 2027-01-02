"""Account for one shared stream without selecting favorable lines."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from evidence_correlation import correlate_reports, evaluate_policy, load_socket_report
from packet_evidence import classify_flows, parse_tcpdump


DATA = Path(__file__).resolve().parents[1] / "docs/evidence/macos-2027-01-02"


class JointReplayTests(unittest.TestCase):
    def setUp(self):
        self.connect = load_socket_report((DATA / "connect.json").read_text())
        self.response = load_socket_report((DATA / "response.json").read_text())
        self.flows = classify_flows(parse_tcpdump((DATA / "headers.txt").read_text()))

    def test_documented_replay_accounts_for_all_lines(self):
        run = subprocess.run([
            sys.executable, "evidence_correlation.py", str(DATA / "connect.json"),
            str(DATA / "headers.txt"), "--companion-report", str(DATA / "response.json"),
            "--require-ack-validation", "--records-only",
        ], capture_output=True, text=True, check=True)
        result = json.loads(run.stdout)
        self.assertTrue(result["policy"]["passed"])
        self.assertEqual(result["read_summary"]["attempted"], 1)
        rows = result["correlations"]
        self.assertEqual([row["report_index"] for row in rows], [1, 1, 2])
        self.assertEqual([n for row in rows for n in row["packet_event_line_numbers"]],
                         list(range(1, 19)))

    def test_bad_companion_does_not_emit_partial_results(self):
        option = ["--companion-report", str(DATA / "response.json")]
        for args, message in (
            (option + option, "only one companion"),
            (["--companion-report", str(DATA / "headers.txt")], "companion report:"),
            (["--companion-report", str(DATA / "absent.json")], "companion report could not"),
        ):
            with self.subTest(message=message):
                run = subprocess.run([
                    sys.executable, "evidence_correlation.py", str(DATA / "connect.json"),
                    str(DATA / "headers.txt"), *args,
                ], capture_output=True, text=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn(message, run.stderr)
                self.assertNotIn("Traceback", run.stderr)

    def test_missing_response_packets_do_not_erase_the_read(self):
        result = correlate_reports([self.connect, self.response], self.flows[:2])
        self.assertEqual(result["status_counts"]["missing"], 1)
        self.assertEqual(result["read_summary"]["outcomes"]["timeout"], 1)
        self.assertEqual(result["correlations"][-1]["packet_event_line_numbers"], [])
        self.assertFalse(result["evidence_complete"])

    def test_unrelated_flow_survives_joint_replay(self):
        extra = deepcopy(self.flows[0])
        extra["responder"] = "127.0.0.1.53000"
        extra["events"] = [{"line_number": 19}]
        result = correlate_reports([self.response, self.connect], iter(self.flows + [extra]))
        self.assertEqual(result["matched_count"], 3)
        self.assertFalse(evaluate_policy(result)["passed"])
        self.assertEqual(result["unused_packet_flows"][0]["packet_event_line_numbers"], [19])

    def test_same_report_twice_cannot_claim_one_flow(self):
        result = correlate_reports([self.response, self.response], self.flows[2:])
        self.assertEqual(result["status_counts"]["ambiguous"], 2)
        self.assertEqual(result["unused_flow_count"], 1)
        self.assertEqual(result["read_summary"]["attempted"], 2)
        self.assertTrue(all(not row["packet_event_line_numbers"] for row in result["correlations"]))

    def test_source_port_reuse_across_destinations_is_not_ambiguous(self):
        other = deepcopy(self.response)
        other["parameters"]["port"] = 53000
        extra = deepcopy(self.flows[2])
        extra["responder"] = "127.0.0.1.53000"
        result = correlate_reports([self.response, other], [self.flows[2], extra])
        self.assertEqual(result["matched_count"], 2)
        self.assertTrue(result["evidence_complete"])

    def test_empty_input_and_malformed_companion_fail_before_matching(self):
        with self.assertRaisesRegex(ValueError, "at least one"):
            correlate_reports([], self.flows)
        with self.assertRaisesRegex(ValueError, "report 2"):
            correlate_reports([self.connect, {}], self.flows)
