from copy import deepcopy
import json
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from evidence_correlation import (
    correlate,
    evaluate_policy,
    load_socket_report,
    validate_socket_report,
)
from tcp_lab import (
    MAX_ATTEMPTS,
    MAX_RESPONSE_EXPERIMENT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    probe,
    probe_response,
    summarize,
)


def observation(phase, attempt, source_port, outcome, errno_name=None):
    return {
        "phase": phase,
        "attempt_index": attempt,
        "source_port": source_port,
        "outcome": outcome,
        "errno_number": 111 if outcome == "error" else None,
        "errno_name": errno_name,
        "elapsed_ms": 0.1,
    }


def flow(
    source_port,
    destination_port,
    classification,
    reverse=False,
    line_numbers=(),
    ack_validation="unavailable",
):
    source = f"127.0.0.1.{source_port}"
    destination = f"127.0.0.1.{destination_port}"
    if reverse:
        source, destination = destination, source
    validation_type = "handshake" if classification == "handshake" else "reset"
    return {
        "endpoints": sorted((source, destination)),
        "initiator": source,
        "responder": destination,
        "classification": classification,
        "handshake_ack_validation": (
            ack_validation if validation_type == "handshake" else "not_applicable"
        ),
        "reset_ack_validation": (
            ack_validation if validation_type == "reset" else "not_applicable"
        ),
        "events": [{"line_number": number} for number in line_numbers],
    }


def response_observation(attempt, source_port, response_outcome="timeout"):
    return {
        "attempt_index": attempt,
        "source_port": source_port,
        "connect_outcome": "connected",
        "connect_errno_number": None,
        "connect_errno_name": None,
        "response_outcome": response_outcome,
        "response_errno_number": None,
        "response_errno_name": None,
        "response_elapsed_ms": 99.9 if response_outcome == "timeout" else 0.4,
        "response_bytes": 1 if response_outcome == "received" else 0,
        "connect_elapsed_ms": 0.1,
        "elapsed_ms": 100.0,
    }


class EvidenceCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "experiment": "tcp-loopback-open-vs-closed",
            "parameters": {
                "target": "127.0.0.1",
                "port": 45000,
                "attempts_per_phase": 1,
                "timeout_seconds": 1.0,
            },
            "listening": {},
            "closed": {},
            "observations": {
                "listening": [observation("listening", 1, 51000, "connected")],
                "closed": [observation("closed", 1, 51001, "error", "ECONNREFUSED")],
            },
        }
        self.flows = [
            flow(51000, 45000, "handshake"),
            flow(51001, 45000, "refusal"),
        ]
        self.refresh_summaries()

    def refresh_summaries(self):
        for phase in ("listening", "closed"):
            self.report[phase] = summarize(self.report["observations"][phase])

    def test_exact_unique_match(self):
        self.flows[0] = flow(
            51000,
            45000,
            "handshake",
            line_numbers=(3, 4, 5),
            ack_validation="validated",
        )
        self.flows[1] = flow(51001, 45000, "refusal", line_numbers=(6, 7))
        result = correlate(self.report, self.flows)
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["unmatched_count"], 0)
        self.assertEqual(result["status_counts"]["matched"], 2)
        self.assertTrue(result["evidence_complete"])
        self.assertEqual(
            result["ack_validation_counts"],
            {
                "validated": 1,
                "mismatched": 0,
                "unavailable": 1,
                "not_applicable": 0,
                "unattributed": 0,
            },
        )
        self.assertFalse(result["ack_validation_complete"])
        self.assertIsNone(result["correlations"][0]["ambiguity_reason"])
        self.assertEqual(
            result["correlations"][0]["packet_event_line_numbers"],
            [3, 4, 5],
        )
        self.assertEqual(
            (
                result["correlations"][0]["packet_ack_validation_type"],
                result["correlations"][0]["packet_ack_validation"],
            ),
            ("handshake", "validated"),
        )
        self.assertEqual(
            (
                result["correlations"][1]["packet_ack_validation_type"],
                result["correlations"][1]["packet_ack_validation"],
            ),
            ("reset", "unavailable"),
        )

    def test_ack_validation_completeness_is_separate_from_evidence_closure(self):
        flows = [
            flow(51000, 45000, "handshake", ack_validation="validated"),
            flow(51001, 45000, "refusal", ack_validation="validated"),
        ]

        result = correlate(self.report, flows)

        self.assertTrue(result["evidence_complete"])
        self.assertTrue(result["ack_validation_complete"])
        self.assertEqual(result["ack_validation_counts"]["validated"], 2)

    def test_policy_reports_closure_and_ack_failures_together(self):
        result = correlate(self.report, self.flows[:1])

        policy = evaluate_policy(result, require_ack_validation=True)

        self.assertFalse(policy["passed"])
        self.assertEqual(
            [failure["code"] for failure in policy["failures"]],
            ["evidence_set_not_closed", "ack_validation_incomplete"],
        )

    def response_report(self, observation=None):
        return {
            "experiment": "tcp-loopback-application-response-timeout",
            "parameters": {
                "target": "127.0.0.1",
                "port": 45000,
                "attempts": 1,
                "timeout_seconds": 0.1,
            },
            "connect_success_count": 1,
            "response_timeout_count": 1,
            "response_error_count": 0,
            "observations": [observation or response_observation(1, 51000)],
        }

    def test_connect_error_without_errno_round_trips(self):
        client = mock.MagicMock()
        client.connect.side_effect = TimeoutError("timed out")
        with mock.patch("tcp_lab.open_probe_socket", return_value=(client, 51000)):
            self.report["observations"]["listening"][0] = probe(45000, 1, "listening", 1)
            response = self.response_report(probe_response(45000, 0.1, 1))
        client.recv.assert_not_called()
        self.refresh_summaries()
        response.update(connect_success_count=0, response_timeout_count=0)
        for report in (self.report, response):
            with self.subTest(experiment=report["experiment"]):
                imported = load_socket_report(json.dumps(report))
                item = correlate(imported, self.flows)["correlations"][0]
                self.assertEqual(item["application_outcome"], "error")
                self.assertEqual(item["errno_name"], "UNKNOWN")
                self.assertIsNone(item["expected_packet_classification"])
                self.assertFalse(item["matched"])

    def test_connect_error_without_errno_rejects_named_cause(self):
        self.report["observations"]["closed"][0]["errno_number"] = None
        with self.assertRaisesRegex(ValueError, "positive errno"):
            validate_socket_report(self.report)

    def test_socket_measurements_survive_missing_packets(self):
        closed = correlate(self.report, [])["correlations"][1]
        self.assertEqual(closed["errno_number"], 111)
        self.assertEqual(closed["socket_elapsed_ms"], 0.1)
        self.assertNotIn("application_response_bytes", closed)
        report = self.response_report(response_observation(1, 51000, "received"))
        report["response_timeout_count"] = 0
        row = correlate(report, [])["correlations"][0]
        self.assertEqual(row["connect_elapsed_ms"], 0.1)
        self.assertEqual(row["application_response_bytes"], 1)
        self.assertEqual(row["socket_elapsed_ms"], 100.0)
        self.assertIsNone(row["errno_number"])

    def test_response_timeout_matches_completed_tcp_handshake(self):
        result = correlate(
            self.response_report(),
            [flow(51000, 45000, "handshake")],
        )

        self.assertTrue(result["evidence_complete"])
        item = result["correlations"][0]
        self.assertEqual(item["phase"], "application_response")
        self.assertEqual(item["application_outcome"], "connected")
        self.assertEqual(item["application_response_outcome"], "timeout")
        self.assertEqual(item["application_response_elapsed_ms"], 99.9)
        self.assertEqual(item["observed_packet_classification"], "handshake")

    def test_connected_without_remaining_read_budget_has_no_response_evidence(self):
        item = response_observation(1, 51000)
        item["response_outcome"] = "not_attempted"
        item["response_elapsed_ms"] = None
        report = self.response_report(item)
        report["response_timeout_count"] = 0

        result = correlate(report, [flow(51000, 45000, "handshake")])

        self.assertTrue(result["evidence_complete"])
        self.assertEqual(result["correlations"][0]["application_response_outcome"], "not_attempted")
        self.assertIsNone(result["correlations"][0]["application_response_elapsed_ms"])

        item["response_elapsed_ms"] = 0.1
        with self.assertRaisesRegex(ValueError, "invalid timing"):
            correlate(report, [flow(51000, 45000, "handshake")])

    def test_response_timeout_does_not_match_tcp_refusal(self):
        result = correlate(
            self.response_report(),
            [flow(51000, 45000, "refusal")],
        )

        self.assertEqual(result["correlations"][0]["status"], "mismatched")
        self.assertFalse(result["evidence_complete"])

    def test_response_report_rejects_more_bytes_than_probe_reads(self):
        report = self.response_report(response_observation(1, 51000, "received"))
        report["observations"][0]["response_bytes"] = 2
        report["response_timeout_count"] = 0

        with self.assertRaisesRegex(ValueError, "byte count"):
            correlate(report, [flow(51000, 45000, "handshake")])

    def test_one_received_byte_remains_valid_response_evidence(self):
        report = self.response_report(response_observation(1, 51000, "received"))
        report["response_timeout_count"] = 0

        result = correlate(report, [flow(51000, 45000, "handshake")])

        self.assertTrue(result["evidence_complete"])
        self.assertEqual(
            result["correlations"][0]["application_response_outcome"],
            "received",
        )

    def test_response_read_error_is_preserved_without_changing_packet_class(self):
        report = self.response_report(response_observation(1, 51000, "error"))
        report["observations"][0]["response_errno_number"] = 104
        report["observations"][0]["response_errno_name"] = "ECONNRESET"
        report["response_timeout_count"] = 0
        report["response_error_count"] = 1

        result = correlate(report, [flow(51000, 45000, "handshake")])

        correlation = result["correlations"][0]
        self.assertEqual(correlation["status"], "matched")
        self.assertEqual(correlation["observed_packet_classification"], "handshake")
        self.assertEqual(correlation["application_response_outcome"], "error")
        self.assertEqual(correlation["application_response_errno_number"], 104)
        self.assertEqual(correlation["application_response_errno_name"], "ECONNRESET")
        self.assertEqual(correlation["application_response_elapsed_ms"], 0.4)

    def test_response_report_rejects_missing_or_invalid_response_duration(self):
        cases = (None, -0.1, float("nan"), True)
        for response_elapsed in cases:
            with self.subTest(response_elapsed=response_elapsed):
                report = self.response_report()
                report["observations"][0]["response_elapsed_ms"] = response_elapsed
                with self.assertRaisesRegex(ValueError, "invalid timing"):
                    correlate(report, [flow(51000, 45000, "handshake")])

    def test_response_outcome_must_be_text_before_packet_correlation(self):
        for outcome in ([], {}, True, 1):
            with self.subTest(outcome=outcome):
                report = self.response_report()
                report["observations"][0]["response_outcome"] = outcome
                report["response_timeout_count"] = 0

                with self.assertRaisesRegex(ValueError, "invalid response outcome"):
                    validate_socket_report(report)

                with (
                    tempfile.NamedTemporaryFile("w", encoding="utf-8") as socket_file,
                    tempfile.NamedTemporaryFile("w", encoding="utf-8") as packet_file,
                ):
                    json.dump(report, socket_file)
                    socket_file.flush()
                    completed = subprocess.run(
                        [sys.executable, "evidence_correlation.py", socket_file.name, packet_file.name],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                self.assertEqual(completed.returncode, 2)
                self.assertIn("invalid response outcome", completed.stderr)
                self.assertNotIn("Traceback", completed.stderr)

    def test_invalid_connect_outcome_precedes_stage_arithmetic(self):
        report = self.response_report()
        report["observations"][0].update(connect_outcome="unknown", response_elapsed_ms="bad")
        with self.assertRaisesRegex(ValueError, "unsupported connect outcome"):
            validate_socket_report(report)

    def test_cli_invalid_connect_outcome_precedes_stage_arithmetic(self):
        report = self.response_report()
        report["observations"][0].update(connect_outcome=[], response_elapsed_ms={})
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as source:
            json.dump(report, source)
            source.flush()
            result = subprocess.run(
                [sys.executable, "evidence_correlation.py", source.name, "tests/fixtures/listening.txt"],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("unsupported connect outcome", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_read_denominator_with_missing_packets(self):
        report = self.response_report()
        report["parameters"]["attempts"] = 4
        report["connect_success_count"] = 3
        rows = report["observations"]
        rows.append(response_observation(2, 51001, "closed"))
        for index in (3, 4):
            row = response_observation(index, 51000 + index, "not_attempted")
            row["response_elapsed_ms"] = None
            rows.append(row)
        rows[-1].update(connect_outcome="error", connect_errno_name="UNKNOWN")
        self.assertEqual(correlate(report, [])["read_summary"], {
            "attempted": 2,
            "outcomes": {"received": 0, "closed": 1, "timeout": 1, "error": 0},
            "skipped_after_connect": 1,
            "connect_failed": 1,
        })
        self.assertNotIn("read_summary", correlate(self.report, []))

    def test_response_report_rejects_impossible_stage_timing(self):
        report = self.response_report()
        report["observations"][0]["response_elapsed_ms"] = 100.0

        with self.assertRaisesRegex(ValueError, "stage durations exceed total"):
            correlate(report, [flow(51000, 45000, "handshake")])

    def test_response_report_allows_one_microsecond_rounding_gap(self):
        report = self.response_report()
        report["observations"][0]["response_elapsed_ms"] = 99.901

        result = correlate(report, [flow(51000, 45000, "handshake")])

        self.assertEqual(result["correlations"][0]["status"], "matched")

    def test_response_report_rejects_inconsistent_response_error_count(self):
        report = self.response_report()
        report["response_error_count"] = 1

        with self.assertRaisesRegex(ValueError, "response error count"):
            correlate(report, [flow(51000, 45000, "handshake")])

    def test_response_report_rejects_contradictory_counts(self):
        report = self.response_report()
        report["connect_success_count"] = 0

        with self.assertRaisesRegex(ValueError, "connect count"):
            correlate(report, [flow(51000, 45000, "handshake")])

    def test_response_report_rejects_boolean_aggregate_count(self):
        report = self.response_report()
        report["connect_success_count"] = True

        with self.assertRaisesRegex(ValueError, "invalid aggregate counts"):
            correlate(report, [flow(51000, 45000, "handshake")])

    def test_connect_report_rejects_parameters_outside_producer_bounds(self):
        cases = (
            ("attempts_per_phase", MAX_ATTEMPTS + 1, "attempt count"),
            ("timeout_seconds", MAX_TIMEOUT_SECONDS + 0.1, "timeout"),
        )
        for parameter, value, message in cases:
            with self.subTest(parameter=parameter):
                report = deepcopy(self.report)
                report["parameters"][parameter] = value
                with self.assertRaisesRegex(ValueError, message):
                    validate_socket_report(report)

    def test_response_report_rejects_total_wait_outside_producer_bound(self):
        report = self.response_report()
        report["parameters"]["attempts"] = 2
        report["parameters"]["timeout_seconds"] = (
            MAX_RESPONSE_EXPERIMENT_SECONDS / 2 + 0.1
        )
        report["connect_success_count"] = 2
        report["response_timeout_count"] = 2
        report["observations"] = [
            response_observation(1, 51000),
            response_observation(2, 51001),
        ]

        with self.assertRaisesRegex(ValueError, "total wait"):
            validate_socket_report(report)

    def test_response_report_rejects_parameters_outside_producer_bounds(self):
        cases = (
            ("attempts", MAX_ATTEMPTS + 1, "attempt count"),
            ("timeout_seconds", MAX_TIMEOUT_SECONDS + 0.1, "timeout"),
        )
        for parameter, value, message in cases:
            with self.subTest(parameter=parameter):
                report = self.response_report()
                report["parameters"][parameter] = value
                with self.assertRaisesRegex(ValueError, message):
                    validate_socket_report(report)

    def test_response_report_accepts_exact_total_wait_bound(self):
        report = self.response_report()
        report["parameters"]["attempts"] = 2
        report["parameters"]["timeout_seconds"] = MAX_RESPONSE_EXPERIMENT_SECONDS / 2
        report["connect_success_count"] = 2
        report["response_timeout_count"] = 2
        report["observations"] = [
            response_observation(1, 51000),
            response_observation(2, 51001),
        ]

        self.assertEqual(len(validate_socket_report(report)), 2)

    def test_response_report_rejects_response_bytes_on_timeout(self):
        item = response_observation(1, 51000)
        item["response_bytes"] = 1

        with self.assertRaisesRegex(ValueError, "byte count"):
            correlate(
                self.response_report(item),
                [flow(51000, 45000, "handshake")],
            )

    def test_report_only_cli(self):
        for report, count in ((self.report, 2), (self.response_report(), 1), ({}, None)):
            with tempfile.NamedTemporaryFile("w") as source:
                json.dump(report, source)
                source.flush()
                result = subprocess.run(
                    [sys.executable, "validate_report.py", source.name],
                    capture_output=True, text=True,
                )
            if count is None:
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("invalid socket report", result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "experiment": report["experiment"],
                    "observation_count": count,
                    "scope": "socket_report_only",
                })

    def test_response_report_rejects_self_directional_identity(self):
        report = self.response_report(response_observation(1, 45000))

        with self.assertRaisesRegex(ValueError, "distinct directional endpoints"):
            validate_socket_report(report)

    def test_same_source_port_with_other_destination_is_not_selected(self):
        result = correlate(
            self.report,
            [flow(51000, 45001, "handshake", line_numbers=(1, 2, 3))] + self.flows,
        )
        self.assertEqual(result["correlations"][0]["status"], "matched")
        self.assertEqual(result["unused_flow_count"], 1)
        self.assertEqual(
            result["unused_packet_flows"],
            [{
                "classification": "handshake",
                "initiator": "127.0.0.1.51000",
                "responder": "127.0.0.1.45001",
                "packet_event_line_numbers": [1, 2, 3],
                "packet_ack_validation_type": "handshake",
                "packet_ack_validation": "unavailable",
            }],
        )
        self.assertFalse(result["evidence_complete"])

    def test_orphan_packet_sequence_is_reported_without_direction(self):
        orphan = {
            "endpoints": ["127.0.0.1.45000", "127.0.0.1.52000"],
            "initiator": None,
            "responder": None,
            "classification": "unclassified",
            "handshake_ack_validation": "not_applicable",
            "reset_ack_validation": "not_applicable",
            "events": [{"line_number": 9}],
        }

        result = correlate(self.report, self.flows + [orphan])

        self.assertEqual(result["unused_flow_count"], 1)
        self.assertEqual(
            result["unused_packet_flows"],
            [{
                "classification": "unclassified",
                "initiator": None,
                "responder": None,
                "packet_event_line_numbers": [9],
                "packet_ack_validation_type": None,
                "packet_ack_validation": "not_applicable",
            }],
        )
        self.assertFalse(result["evidence_complete"])

    def test_duplicate_directional_flow_is_ambiguous(self):
        result = correlate(self.report, [self.flows[0], dict(self.flows[0]), self.flows[1]])
        self.assertEqual(result["correlations"][0]["status"], "ambiguous")
        self.assertEqual(result["status_counts"]["ambiguous"], 1)
        self.assertEqual(
            result["correlations"][0]["ambiguity_reason"],
            "multiple_candidate_flows",
        )
        self.assertFalse(result["evidence_complete"])
        self.assertEqual(result["correlations"][0]["packet_event_line_numbers"], [])
        self.assertIsNone(result["correlations"][0]["packet_ack_validation_type"])
        self.assertIsNone(result["correlations"][0]["packet_ack_validation"])

    def test_wrong_packet_direction_does_not_match(self):
        result = correlate(self.report, [flow(51000, 45000, "handshake", reverse=True), self.flows[1]])
        self.assertEqual(result["correlations"][0]["status"], "missing")

    def test_missing_flow_remains_unverified(self):
        result = correlate(self.report, self.flows[:1])
        self.assertEqual(result["correlations"][1]["status"], "missing")
        self.assertIsNone(result["correlations"][1]["observed_packet_classification"])
        self.assertEqual(result["correlations"][1]["packet_event_line_numbers"], [])
        self.assertIsNone(result["correlations"][1]["packet_ack_validation_type"])
        self.assertIsNone(result["correlations"][1]["packet_ack_validation"])
        self.assertFalse(result["evidence_complete"])
        self.assertEqual(result["ack_validation_counts"]["unattributed"], 1)
        self.assertFalse(result["ack_validation_complete"])

    def test_unmapped_error_with_validated_handshake_stays_unverified(self):
        self.report["observations"]["closed"][0].update(errno_name="UNKNOWN", errno_number=None)
        self.refresh_summaries()
        self.flows[1] = flow(51001, 45000, "handshake", ack_validation="validated")
        result = correlate(self.report, self.flows)
        row = result["correlations"][1]
        self.assertEqual(row["mismatch_reason"], "no_packet_expectation")
        self.assertEqual(row["packet_ack_validation"], "validated")
        self.assertFalse(evaluate_policy(result)["passed"])

    def test_mismatch_reason_distinguishes_inconclusive_evidence(self):
        def reasons(flows):
            return [row["mismatch_reason"] for row in correlate(self.report, flows)["correlations"]]

        self.assertEqual(reasons(self.flows[:1]), [None, None])
        self.assertEqual(reasons([self.flows[0], flow(51001, 45000, "handshake")]),
                         [None, "classification_conflict"])
        self.flows[1]["classification"] = "unclassified"
        self.flows[1]["reset_ack_validation"] = "not_applicable"
        self.assertEqual(reasons(self.flows), [None, "unclassified_flow"])
        self.report["observations"]["closed"][0].update(errno_name="UNKNOWN", errno_number=None)
        self.refresh_summaries()
        self.assertEqual(reasons(self.flows), [None, "no_packet_expectation"])

    def test_classification_conflict_is_mismatched(self):
        result = correlate(
            self.report,
            [self.flows[0], flow(51001, 45000, "handshake", line_numbers=(8, 9, 10))],
        )
        self.assertEqual(result["correlations"][1]["status"], "mismatched")
        self.assertEqual(
            result["correlations"][1]["packet_event_line_numbers"],
            [8, 9, 10],
        )

    def test_shared_flow_cannot_be_attributed_by_phase_order(self):
        self.report["observations"]["closed"][0]["source_port"] = 51000
        shared = flow(
            51000, 45000, "handshake", line_numbers=(3, 4, 5), ack_validation="validated"
        )
        result = correlate(self.report, [shared])

        self.assertEqual(result["status_counts"]["ambiguous"], 2)
        for item in result["correlations"]:
            self.assertEqual(item["ambiguity_reason"], "multiple_socket_observations")
            self.assertIsNone(item["observed_packet_classification"])
            self.assertEqual(item["packet_event_line_numbers"], [])
            self.assertIsNone(item["packet_ack_validation"])
        self.assertEqual(result["ack_validation_counts"]["unattributed"], 2)
        self.assertEqual(result["unused_flow_count"], 1)
        unused = result["unused_packet_flows"][0]
        self.assertEqual(unused["packet_event_line_numbers"], [3, 4, 5])
        self.assertEqual(unused["packet_ack_validation"], "validated")
        self.assertFalse(result["evidence_complete"])

    def test_one_packet_flow_is_not_consumed_twice(self):
        self.report["observations"]["listening"].append(
            observation("listening", 2, 51000, "connected")
        )
        self.report["observations"]["closed"].append(
            observation("closed", 2, 51002, "error", "ECONNREFUSED")
        )
        self.report["parameters"]["attempts_per_phase"] = 2
        self.refresh_summaries()
        result = correlate(self.report, self.flows)
        self.assertEqual(
            [item["status"] for item in result["correlations"]],
            ["ambiguous", "ambiguous", "matched", "missing"],
        )
        self.assertEqual(result["matched_count"], 1)
        self.assertEqual(result["unused_flow_count"], 1)

    def test_rejects_non_loopback_report(self):
        self.report["parameters"]["target"] = "192.0.2.1"
        with self.assertRaisesRegex(ValueError, "loopback"):
            correlate(self.report, self.flows)

    def test_diagnostics_locate_invalid_records(self):
        self.report["observations"]["closed"][0] = None
        with self.assertRaisesRegex(ValueError, "closed observation 1: .*schema"):
            validate_socket_report(self.report)
        report = self.response_report()
        report["parameters"]["attempts"] = 2
        report["observations"].append(response_observation(2, 0))
        with self.assertRaisesRegex(ValueError, "response observation 2: .*source port"):
            validate_socket_report(report)

    def test_rejects_missing_phase_observation(self):
        report = deepcopy(self.report)
        report["observations"]["closed"] = []
        with self.assertRaisesRegex(ValueError, "observation count"):
            correlate(report, self.flows)

    def test_rejects_nonsequential_attempt_index(self):
        report = deepcopy(self.report)
        report["observations"]["listening"][0]["attempt_index"] = 2
        with self.assertRaisesRegex(ValueError, "indexes are not sequential"):
            correlate(report, self.flows)

    def test_rejects_source_port_equal_to_destination(self):
        report = deepcopy(self.report)
        report["observations"]["closed"][0]["source_port"] = 45000

        with self.assertRaisesRegex(ValueError, "distinct directional endpoints"):
            correlate(report, self.flows)

    def test_rejects_phase_mismatch(self):
        report = deepcopy(self.report)
        report["observations"]["listening"][0]["phase"] = "closed"
        with self.assertRaisesRegex(ValueError, "phase"):
            correlate(report, self.flows)

    def test_rejects_errno_on_connected_observation(self):
        report = deepcopy(self.report)
        report["observations"]["listening"][0]["errno_number"] = 111
        report["observations"]["listening"][0]["errno_name"] = "ECONNREFUSED"
        with self.assertRaisesRegex(ValueError, "cannot contain errno"):
            correlate(report, self.flows)

    def test_filtered_iterator_cannot_hide_an_extra_flow(self):
        from packet_evidence import summarize_flows

        flows = self.flows + [flow(51002, 45000, "handshake", line_numbers=(9,))]
        result = correlate(self.report, iter(flows))
        self.assertFalse(result["evidence_complete"])
        self.assertEqual(result["unused_flow_count"], 1)
        self.assertEqual(result, correlate(self.report, flows))
        self.assertEqual(summarize_flows(iter(flows)), summarize_flows(flows))
        self.assertEqual(summarize_flows(iter([])), summarize_flows([]))

    def test_rejects_inconsistent_refusal_errno_number(self):
        report = deepcopy(self.report)
        report["observations"]["closed"][0]["errno_number"] = 999

        with self.assertRaisesRegex(ValueError, "inconsistent ECONNREFUSED"):
            correlate(report, self.flows)

    def test_response_report_rejects_inconsistent_refusal_errno_number(self):
        item = response_observation(1, 51000)
        item.update({
            "connect_outcome": "error",
            "connect_errno_number": 999,
            "connect_errno_name": "ECONNREFUSED",
            "response_outcome": "not_attempted",
            "response_elapsed_ms": None,
            "response_bytes": 0,
        })
        report = self.response_report(item)
        report["connect_success_count"] = 0
        report["response_timeout_count"] = 0

        with self.assertRaisesRegex(ValueError, "inconsistent ECONNREFUSED"):
            validate_socket_report(report)

    def test_rejects_nonfinite_elapsed_time(self):
        report = deepcopy(self.report)
        report["observations"]["listening"][0]["elapsed_ms"] = float("nan")
        with self.assertRaisesRegex(ValueError, "elapsed time"):
            correlate(report, self.flows)

    def test_rejects_unexpected_observation_field(self):
        report = deepcopy(self.report)
        report["observations"]["listening"][0]["hostname"] = "not-allowed"
        with self.assertRaisesRegex(ValueError, "unsupported schema"):
            correlate(report, self.flows)

    def test_rejects_summary_count_contradicting_observations(self):
        self.report["listening"]["success_count"] = 0
        with self.assertRaisesRegex(ValueError, "listening summary does not match"):
            correlate(self.report, self.flows)

    def test_errno_labels_are_single_symbolic_names(self):
        item = self.report["observations"]["closed"][0]
        read = self.response_report(response_observation(1, 51000, "error"))
        read.update(response_timeout_count=0, response_error_count=1)
        for name in (" ", "ECONNREFUSED ", "EIO\n", "eio", "E-IO", "E\ud800"):
            item["errno_name"] = name
            self.refresh_summaries()
            read["observations"][0].update(response_errno_number=5, response_errno_name=name)
            for report in (self.report, read):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "symbolic errno"):
                    validate_socket_report(report)
        item["errno_name"] = "E_VENDOR2"
        self.refresh_summaries()
        validate_socket_report(self.report)

    def test_rejects_non_integer_connect_summary_counts(self):
        for value in (True, 1.0):
            for path in (
                ("listening", "success_count"),
                ("closed", "errno_distribution", "ECONNREFUSED"),
                ("listening", "timing_by_outcome", "connected", "sample_count"),
            ):
                with self.subTest(path=path, value=value):
                    report = deepcopy(self.report)
                    summary = report
                    for key in path[:-1]:
                        summary = summary[key]
                    summary[path[-1]] = value
                    with self.assertRaisesRegex(ValueError, "summary does not match"):
                        correlate(report, self.flows)

    def test_rejects_summary_errno_contradicting_observations(self):
        self.report["closed"]["errno_distribution"] = {}
        with self.assertRaisesRegex(ValueError, "closed summary does not match"):
            correlate(self.report, self.flows)

    def test_rejects_summary_timing_contradicting_observations(self):
        self.report["listening"]["timing_by_outcome"]["connected"]["median_ms"] = 99.0
        with self.assertRaisesRegex(ValueError, "listening summary does not match"):
            correlate(self.report, self.flows)

    def test_rejects_incomplete_summary_schema(self):
        del self.report["closed"]["timing_by_outcome"]
        with self.assertRaisesRegex(ValueError, "closed summary does not match"):
            correlate(self.report, self.flows)

    def test_strict_json_rejects_duplicate_keys(self):
        for document in (
            '{"experiment":"first","experiment":"second"}',
            '{"parameters":{"port":45000,"port":45001}}',
            '{"observations":{"listening":[{"phase":"listening","phase":"closed"}]}}',
        ):
            with self.subTest(document=document):
                with self.assertRaisesRegex(ValueError, "duplicate object keys"):
                    load_socket_report(document)

    def test_strict_json_rejects_nonstandard_numeric_constants(self):
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=constant):
                with self.assertRaisesRegex(ValueError, "non-standard JSON constant"):
                    load_socket_report(f'{{"elapsed_ms":{constant}}}')

    def test_strict_json_accepts_unambiguous_socket_report(self):
        self.assertEqual(load_socket_report(json.dumps(self.report)), self.report)

    def test_cli_rejects_excessive_json_nesting_without_traceback(self):
        nested = "[" * 65 + "0" + "]" * 65
        with (
            tempfile.NamedTemporaryFile("w", encoding="utf-8") as socket_file,
            tempfile.NamedTemporaryFile("w", encoding="utf-8") as packet_file,
        ):
            socket_file.write(nested)
            socket_file.flush()
            packet_file.write("12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]\n")
            packet_file.flush()
            completed = subprocess.run(
                [
                    sys.executable,
                    "evidence_correlation.py",
                    socket_file.name,
                    packet_file.name,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("exceeds the supported nesting depth", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)

    def test_cli_rejects_unused_packet_flow(self):
        packet_text = "\n".join((
            "12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]",
            "12:00:00 IP 127.0.0.1.45000 > 127.0.0.1.51000: Flags [S.]",
            "12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [.]",
            "12:00:01 IP 127.0.0.1.51001 > 127.0.0.1.45000: Flags [S]",
            "12:00:01 IP 127.0.0.1.45000 > 127.0.0.1.51001: Flags [R.]",
            "12:00:02 IP 127.0.0.1.52000 > 127.0.0.1.45000: Flags [S]",
            "12:00:02 IP 127.0.0.1.45000 > 127.0.0.1.52000: Flags [R.]",
        ))
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as socket_file, tempfile.NamedTemporaryFile("w", encoding="utf-8") as packet_file:
            json.dump(self.report, socket_file)
            socket_file.flush()
            packet_file.write(packet_text)
            packet_file.flush()
            completed = subprocess.run(
                [
                    sys.executable,
                    "evidence_correlation.py",
                    socket_file.name,
                    packet_file.name,
                    "--require-ack-validation",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("0 unverified observation(s), 1 unused packet flow(s)", completed.stderr)
        policy = json.loads(completed.stdout)["policy"]
        self.assertEqual(
            [failure["code"] for failure in policy["failures"]],
            ["evidence_set_not_closed", "ack_validation_incomplete"],
        )

    def run_correlation_cli(self, packet_text, *options):
        with (
            tempfile.NamedTemporaryFile("w", encoding="utf-8") as socket_file,
            tempfile.NamedTemporaryFile("w", encoding="utf-8") as packet_file,
        ):
            json.dump(self.report, socket_file)
            socket_file.flush()
            packet_file.write(packet_text)
            packet_file.flush()
            return subprocess.run(
                [
                    sys.executable,
                    "evidence_correlation.py",
                    socket_file.name,
                    packet_file.name,
                    *options,
                ],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_cli_strict_ack_validation_rejects_unavailable_metadata(self):
        packet_text = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S]",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.]",
            "12:00:00.000003 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [.]",
            "12:00:01.000001 IP 127.0.0.1.51001 > "
            "127.0.0.1.45000: Flags [S]",
            "12:00:01.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51001: Flags [R.]",
        ))

        default = self.run_correlation_cli(packet_text)
        strict = self.run_correlation_cli(packet_text, "--require-ack-validation")

        self.assertEqual(default.returncode, 0)
        self.assertFalse(json.loads(default.stdout)["ack_validation_complete"])
        self.assertNotEqual(strict.returncode, 0)
        self.assertIn("2 unavailable", strict.stderr)

    def test_decimal_range_at_import(self):
        for token in ("1e400", "-1E400", "1.0e-5000", "-1e-5000"):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "out-of-range"):
                load_socket_report('{"elapsed_ms":' + token + '}')
        self.assertEqual(load_socket_report('[0e9999, -0.00E-5000, 2.5e-3]'), [0, 0, 0.0025])

    def test_cli_strict_ack_validation_accepts_validated_metadata(self):
        packet_text = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.], seq 200, ack 101",
            "12:00:00.000003 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [.], ack 201",
            "12:00:01.000001 IP 127.0.0.1.51001 > "
            "127.0.0.1.45000: Flags [S], seq 300",
            "12:00:01.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51001: Flags [R.], ack 301",
        ))

        completed = self.run_correlation_cli(
            packet_text,
            "--require-ack-validation",
        )

        self.assertEqual(completed.returncode, 0)
        self.assertTrue(json.loads(completed.stdout)["ack_validation_complete"])


if __name__ == "__main__":
    unittest.main()
