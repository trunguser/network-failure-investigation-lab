import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from packet_evidence import (
    classify_flags,
    classify_flows,
    classify_sequence,
    evaluate_policy,
    parse_tcpdump,
    summarize_flows,
)


FIXTURES = Path(__file__).parent / "fixtures"


class PacketEvidenceTests(unittest.TestCase):
    def test_classifies_supported_flags(self):
        self.assertEqual(classify_flags("S"), "SYN")
        self.assertEqual(classify_flags("S."), "SYN-ACK")
        self.assertEqual(classify_flags("F"), "FIN")
        self.assertEqual(classify_flags("F."), "FIN")
        self.assertEqual(classify_flags("R"), "RST")
        self.assertEqual(classify_flags("R."), "RST-ACK")

    def test_plain_ack_is_not_syn_ack(self):
        self.assertEqual(classify_flags("."), "ACK")

    def test_composite_or_unknown_flags_are_not_downgraded(self):
        self.assertIsNone(classify_flags("SFP."))
        self.assertIsNone(classify_flags("RZ."))

    def test_parser_rejects_flags_outside_the_evidence_model(self):
        raw = "12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [SFP.]"
        with self.assertRaisesRegex(ValueError, "unsupported TCP flags at line 1"):
            parse_tcpdump(raw)

    def test_parser_rejects_duplicate_flags_fields(self):
        for second_flags in ("S", "R."):
            with self.subTest(second_flags=second_flags):
                raw = (
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    "127.0.0.1.45000: Flags [S], "
                    f"Flags [{second_flags}]"
                )
                with self.assertRaisesRegex(
                    ValueError, "duplicate TCP flags field at line 1"
                ):
                    parse_tcpdump(raw)

    def test_parser_rejects_duplicate_packet_framing(self):
        cases = (
            "IP 127.0.0.1.52000 > 127.0.0.1.46000: ",
            "forwarded > fragment, ",
        )
        for fragment in cases:
            with self.subTest(fragment=fragment):
                raw = (
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    f"127.0.0.1.45000: {fragment}Flags [S]"
                )
                with self.assertRaisesRegex(
                    ValueError, "duplicate TCP packet framing at line 1"
                ):
                    parse_tcpdump(raw)

    def test_packet_record_embedded_in_prose_is_rejected(self):
        raw = "note: 12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]"
        with self.assertRaisesRegex(ValueError, "malformed TCP packet evidence at line 1"):
            parse_tcpdump(raw)

    def test_raw_tcpdump_suffix_retains_only_supported_metadata(self):
        raw = (
            "2026-12-07 09:28:58.518361 IP "
            "127.0.0.1.51000 > 127.0.0.1.45000: "
            "Flags [S], seq 42, win 65535, length 0"
        )
        event = parse_tcpdump(raw)[0]
        self.assertEqual(event["event"], "SYN")
        self.assertEqual(event["sequence_number"], 42)
        self.assertIsNone(event["acknowledgement_number"])
        self.assertNotIn("win", event)

    def test_parser_extracts_bounded_tcp_sequence_metadata(self):
        raw = (
            "12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: "
            "Flags [F.], seq 4294967295, ack 7, win 1024, length 0"
        )

        event = parse_tcpdump(raw)[0]

        self.assertEqual(event["sequence_number"], 4294967295)
        self.assertEqual(event["acknowledgement_number"], 7)

    def test_parser_rejects_number_outside_tcp_sequence_space(self):
        raw = (
            "12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: "
            "Flags [F.], seq 4294967296, ack 7"
        )

        with self.assertRaisesRegex(
            ValueError, "invalid TCP sequence number at line 1"
        ):
            parse_tcpdump(raw)

    def test_parser_rejects_duplicate_tcp_number_metadata(self):
        cases = (
            ("seq 100, seq 100", "duplicate TCP sequence number at line 1"),
            ("ack 101, ack 202", "duplicate TCP acknowledgement number at line 1"),
        )
        for suffix, message in cases:
            with self.subTest(suffix=suffix):
                raw = (
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    f"127.0.0.1.45000: Flags [S.], {suffix}"
                )
                with self.assertRaisesRegex(ValueError, message):
                    parse_tcpdump(raw)

    def test_parser_rejects_acknowledgement_without_ack_flag(self):
        for flags in ("S", "F", "R"):
            with self.subTest(flags=flags):
                raw = (
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    f"127.0.0.1.45000: Flags [{flags}], ack 101"
                )
                with self.assertRaisesRegex(
                    ValueError, "TCP acknowledgement without ACK flag at line 1"
                ):
                    parse_tcpdump(raw)

    def test_parser_rejects_malformed_tcp_number_metadata(self):
        cases = (
            ("S", "seq 100:200", "invalid TCP sequence number at line 1"),
            (".", "ack unavailable", "invalid TCP acknowledgement number at line 1"),
        )
        for flags, suffix, message in cases:
            with self.subTest(suffix=suffix):
                raw = (
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    f"127.0.0.1.45000: Flags [{flags}], {suffix}"
                )
                with self.assertRaisesRegex(ValueError, message):
                    parse_tcpdump(raw)

    def test_packet_like_line_without_tcpdump_ip_marker_is_rejected(self):
        raw = "12:00:00 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]"
        with self.assertRaisesRegex(ValueError, "malformed TCP packet evidence at line 1"):
            parse_tcpdump(raw)

    def test_packet_requires_distinct_loopback_endpoints(self):
        for fixture, source in (("listening.txt", "51000"), ("closed.txt", "51001")):
            with self.subTest(fixture=fixture):
                raw = (FIXTURES / fixture).read_text().replace(source, "45000")
                with self.assertRaisesRegex(ValueError, "distinct TCP endpoints at line 1"):
                    parse_tcpdump(raw)

    def test_invalid_tcpdump_timestamp_is_rejected(self):
        raw = "25:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]"
        with self.assertRaisesRegex(ValueError, "invalid tcpdump timestamp at line 1"):
            parse_tcpdump(raw)

    def test_timestamp_format_cannot_change_inside_capture(self):
        raw = "\n".join((
            "12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]",
            "2026-12-07 12:00:00 IP 127.0.0.1.45000 > 127.0.0.1.51000: Flags [S.]",
        ))
        with self.assertRaisesRegex(ValueError, "inconsistent tcpdump timestamp format at line 2"):
            parse_tcpdump(raw)

    def test_reordered_packet_timestamps_are_rejected(self):
        raw = "\n".join((
            "12:00:00.000002 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]",
            "12:00:00.000001 IP 127.0.0.1.45000 > 127.0.0.1.51000: Flags [S.]",
        ))
        with self.assertRaisesRegex(ValueError, "non-monotonic tcpdump timestamp at line 2"):
            parse_tcpdump(raw)

    def test_submicrosecond_packet_order(self):
        raw = (FIXTURES / "closed.txt").read_text()
        for prefix in ("", "2026-12-07 "):
            with self.subTest(prefix=prefix):
                first, second = raw.splitlines()
                first = prefix + first.replace(".000001 IP", ".000001001 IP")
                second = prefix + second.replace(".000002 IP", ".000001 IP")
                with self.assertRaisesRegex(ValueError, "non-monotonic tcpdump timestamp at line 2"):
                    parse_tcpdump(first + "\n" + second)
                equal = first.replace(".000001001 IP", ".000001000 IP")
                self.assertEqual(len(parse_tcpdump(equal + "\n" + second)), 2)

    def test_equal_packet_timestamps_preserve_capture_order(self):
        raw = "\n".join((
            "12:00:00 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]",
            "12:00:00 IP 127.0.0.1.45000 > 127.0.0.1.51000: Flags [S.]",
        ))
        self.assertEqual([event["event"] for event in parse_tcpdump(raw)], ["SYN", "SYN-ACK"])

    def test_ignores_non_tcpdump_lines(self):
        self.assertEqual(parse_tcpdump("tcpdump: listening on lo0\nARP, Request who-has 127.0.0.1"), [])

    def test_listening_fixture_is_handshake(self):
        events = parse_tcpdump((FIXTURES / "listening.txt").read_text())
        self.assertEqual([item["event"] for item in events], ["SYN", "SYN-ACK", "ACK"])
        flow = classify_flows(events)[0]
        self.assertEqual(flow["classification"], "handshake")
        self.assertEqual(flow["handshake_ack_validation"], "validated")

    def test_handshake_rejects_conflicting_syn_acknowledgements(self):
        for server_ack, client_ack in ((999, 201), (101, 999)):
            with self.subTest(server_ack=server_ack, client_ack=client_ack):
                raw = "\n".join((
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    "127.0.0.1.45000: Flags [S], seq 100",
                    "12:00:00.000002 IP 127.0.0.1.45000 > "
                    f"127.0.0.1.51000: Flags [S.], seq 200, ack {server_ack}",
                    "12:00:00.000003 IP 127.0.0.1.51000 > "
                    f"127.0.0.1.45000: Flags [.], ack {client_ack}",
                ))

                flow = classify_flows(parse_tcpdump(raw))[0]

                self.assertEqual(flow["classification"], "unclassified")
                self.assertEqual(flow["handshake_ack_validation"], "mismatched")

    def test_partial_handshake_checks_each_available_ack_pair(self):
        for syn, reply, ack, expected in (
            (", seq 100", ", ack 999", "", "mismatched"),
            ("", ", seq 200", ", ack 999", "mismatched"),
            (", seq 100", ", ack 101", "", "unavailable"),
            ("", ", seq 200", ", ack 201", "unavailable"),
        ):
            with self.subTest(syn=syn, reply=reply, ack=ack):
                raw = "\n".join((
                    f"12:00:00.000001 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [S]{syn}",
                    f"12:00:00.000002 IP 127.0.0.1.45000 > 127.0.0.1.51000: Flags [S.]{reply}",
                    f"12:00:00.000003 IP 127.0.0.1.51000 > 127.0.0.1.45000: Flags [.]{ack}",
                ))
                flow = classify_flows(parse_tcpdump(raw))[0]
                self.assertEqual(flow["handshake_ack_validation"], expected)
                classification = "unclassified" if expected == "mismatched" else "handshake"
                self.assertEqual(flow["classification"], classification)

    def test_handshake_marks_missing_sequence_metadata_unavailable(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S]",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.]",
            "12:00:00.000003 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [.]",
        ))

        flow = classify_flows(parse_tcpdump(raw))[0]

        self.assertEqual(flow["classification"], "handshake")
        self.assertEqual(flow["handshake_ack_validation"], "unavailable")

    def test_handshake_acknowledgements_accept_tcp_sequence_wrap(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 4294967295",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.], seq 4294967295, ack 0",
            "12:00:00.000003 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [.], ack 0",
        ))

        flow = classify_flows(parse_tcpdump(raw))[0]

        self.assertEqual(flow["classification"], "handshake")
        self.assertEqual(flow["handshake_ack_validation"], "validated")

    def test_relative_tcpdump_ack_is_not_absolute_ack_evidence(self):
        opening = (
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.], seq 200, ack 101",
        )
        final_ack = (
            "12:00:00.000003 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [.], ack {}"
        )

        relative = classify_flows(parse_tcpdump("\n".join((*opening, final_ack.format(1)))))[0]
        absolute = classify_flows(parse_tcpdump("\n".join((*opening, final_ack.format(201)))))[0]

        self.assertEqual(relative["classification"], "unclassified")
        self.assertEqual(relative["handshake_ack_validation"], "mismatched")
        self.assertEqual(absolute["classification"], "handshake")
        self.assertEqual(absolute["handshake_ack_validation"], "validated")

    def test_closed_fixture_is_refusal(self):
        events = parse_tcpdump((FIXTURES / "closed.txt").read_text())
        self.assertEqual([item["event"] for item in events], ["SYN", "RST-ACK"])
        flow = classify_flows(events)[0]
        self.assertEqual(flow["classification"], "refusal")
        self.assertEqual(flow["reset_ack_validation"], "validated")

    def test_rst_ack_rejects_conflicting_syn_acknowledgement(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [R.], ack 999",
        ))

        flow = classify_flows(parse_tcpdump(raw))[0]

        self.assertEqual(flow["classification"], "unclassified")
        self.assertEqual(flow["reset_ack_validation"], "mismatched")

    def test_rst_ack_marks_missing_sequence_metadata_unavailable(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S]",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [R.]",
        ))

        flow = classify_flows(parse_tcpdump(raw))[0]

        self.assertEqual(flow["classification"], "refusal")
        self.assertEqual(flow["reset_ack_validation"], "unavailable")

    def test_rst_ack_accepts_tcp_sequence_wrap(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 4294967295",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [R.], ack 0",
        ))

        flow = classify_flows(parse_tcpdump(raw))[0]

        self.assertEqual(flow["classification"], "refusal")
        self.assertEqual(flow["reset_ack_validation"], "validated")

    def test_handshake_requires_correct_packet_direction(self):
        events = parse_tcpdump((FIXTURES / "listening.txt").read_text())
        events[1]["source"], events[1]["destination"] = events[1]["destination"], events[1]["source"]
        self.assertEqual(classify_sequence(events), "unclassified")

    def test_incomplete_handshake_is_unclassified(self):
        events = parse_tcpdump((FIXTURES / "listening.txt").read_text())
        self.assertEqual(classify_sequence(events[:2]), "unclassified")

    def test_reused_tuple_creates_distinct_candidate_flows(self):
        fixture = (FIXTURES / "listening.txt").read_text()
        later_fixture = fixture.replace("12:00:00", "12:00:01")
        flows = classify_flows(parse_tcpdump(fixture + later_fixture))
        self.assertEqual(len(flows), 2)
        self.assertEqual([flow["classification"] for flow in flows], ["handshake", "handshake"])

    def test_identical_syn_retransmission_stays_in_one_handshake(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000002 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000003 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.], seq 200, ack 101",
            "12:00:00.000004 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [.], ack 201",
        ))

        flows = classify_flows(parse_tcpdump(raw))

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["classification"], "handshake")
        self.assertEqual(flows[0]["handshake_ack_validation"], "validated")
        self.assertEqual(
            [event["line_number"] for event in flows[0]["events"]],
            [1, 2, 3, 4],
        )

    def test_identical_syn_retransmission_stays_in_one_refusal(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000002 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000003 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [R.], ack 101",
        ))

        flows = classify_flows(parse_tcpdump(raw))

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["classification"], "refusal")
        self.assertEqual(flows[0]["reset_ack_validation"], "validated")

    def test_identical_syn_ack_retransmission_stays_in_one_handshake(self):
        raw = "\n".join((
            "12:00:00.000001 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [S], seq 100",
            "12:00:00.000002 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.], seq 200, ack 101",
            "12:00:00.000003 IP 127.0.0.1.45000 > "
            "127.0.0.1.51000: Flags [S.], seq 200, ack 101",
            "12:00:00.000004 IP 127.0.0.1.51000 > "
            "127.0.0.1.45000: Flags [.], ack 201",
        ))

        flows = classify_flows(parse_tcpdump(raw))

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["classification"], "handshake")
        self.assertEqual(flows[0]["handshake_ack_validation"], "validated")
        self.assertEqual(
            [event["line_number"] for event in flows[0]["events"]],
            [1, 2, 3, 4],
        )

    def test_syn_ack_without_matching_metadata_is_unclassified(self):
        for second_suffix in (", seq 201, ack 101", ""):
            with self.subTest(second_suffix=second_suffix):
                raw = "\n".join((
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    "127.0.0.1.45000: Flags [S], seq 100",
                    "12:00:00.000002 IP 127.0.0.1.45000 > "
                    "127.0.0.1.51000: Flags [S.], seq 200, ack 101",
                    "12:00:00.000003 IP 127.0.0.1.45000 > "
                    f"127.0.0.1.51000: Flags [S.]{second_suffix}",
                    "12:00:00.000004 IP 127.0.0.1.51000 > "
                    "127.0.0.1.45000: Flags [.], ack 201",
                ))

                flow = classify_flows(parse_tcpdump(raw))[0]

                self.assertEqual(flow["classification"], "unclassified")
                self.assertEqual(
                    flow["handshake_ack_validation"],
                    "not_applicable",
                )

    def test_syn_without_matching_sequence_stays_a_distinct_candidate(self):
        for second_suffix in (", seq 101", ""):
            with self.subTest(second_suffix=second_suffix):
                raw = "\n".join((
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    "127.0.0.1.45000: Flags [S], seq 100",
                    "12:00:00.000002 IP 127.0.0.1.51000 > "
                    f"127.0.0.1.45000: Flags [S]{second_suffix}",
                    "12:00:00.000003 IP 127.0.0.1.45000 > "
                    "127.0.0.1.51000: Flags [R.]",
                ))

                flows = classify_flows(parse_tcpdump(raw))

                self.assertEqual(len(flows), 2)
                self.assertEqual(flows[0]["classification"], "unclassified")
                self.assertEqual(flows[1]["classification"], "refusal")

    def test_reset_terminates_candidate_before_trailing_packet(self):
        for flags in ("R", "R."):
            with self.subTest(flags=flags):
                raw = "\n".join((
                    "12:00:00.000001 IP 127.0.0.1.51000 > "
                    "127.0.0.1.45000: Flags [S]",
                    "12:00:00.000002 IP 127.0.0.1.45000 > "
                    f"127.0.0.1.51000: Flags [{flags}]",
                    "12:00:00.000003 IP 127.0.0.1.51000 > "
                    "127.0.0.1.45000: Flags [.]",
                ))
                flows = classify_flows(parse_tcpdump(raw))

                self.assertEqual(len(flows), 2)
                self.assertEqual(
                    [flow["classification"] for flow in flows],
                    ["refusal", "unclassified"],
                )
                self.assertEqual(
                    [[event["event"] for event in flow["events"]] for flow in flows],
                    [["SYN", "RST" if flags == "R" else "RST-ACK"], ["ACK"]],
                )

    def test_completed_fin_exchange_terminates_candidate_flow(self):
        packets = (
            ("51000", "45000", "S", ", seq 100"),
            ("45000", "51000", "S.", ", seq 200, ack 101"),
            ("51000", "45000", ".", ", ack 201"),
            ("51000", "45000", "F.", ", seq 101, ack 201"),
            ("45000", "51000", ".", ", ack 102"),
            ("45000", "51000", "F.", ", seq 201, ack 102"),
            ("51000", "45000", ".", ", ack 202"),
            ("51000", "45000", ".", ", ack 202"),
        )
        raw = "\n".join(
            f"12:00:00.{index:06d} IP 127.0.0.1.{source} > "
            f"127.0.0.1.{destination}: Flags [{flags}]{suffix}"
            for index, (source, destination, flags, suffix) in enumerate(packets, 1)
        )
        flows = classify_flows(parse_tcpdump(raw))

        self.assertEqual(
            [flow["classification"] for flow in flows],
            ["handshake", "unclassified"],
        )
        self.assertEqual([len(flow["events"]) for flow in flows], [7, 1])

    def test_fin_ack_is_specific_to_the_fin_sequence(self):
        for seq, sizes in ((101, [8, 1]), (105, [9])):
            with self.subTest(repeated_fin=seq):
                packets = (
                    (51000, 45000, "S", "seq 100"),
                    (45000, 51000, "S.", "seq 200, ack 101"),
                    (51000, 45000, ".", "ack 201"),
                    (51000, 45000, "F.", "seq 101, ack 201"),
                    (45000, 51000, ".", "ack 102"),
                    (51000, 45000, "F.", f"seq {seq}, ack 201"),
                    (45000, 51000, "F.", "seq 201, ack 102"),
                    (51000, 45000, ".", "ack 202"),
                    (51000, 45000, ".", "ack 202"),
                )
                text = "\n".join(
                    f"12:00:00 IP 127.0.0.1.{src} > 127.0.0.1.{dst}: Flags [{flags}], {fields}"
                    for src, dst, flags, fields in packets
                )
                flows = classify_flows(parse_tcpdump(text))
                self.assertEqual([len(flow["events"]) for flow in flows], sizes)

    def test_unrelated_ack_does_not_complete_fin_exchange(self):
        packets = (
            ("51000", "45000", "S", ", seq 100"),
            ("45000", "51000", "S.", ", seq 200, ack 101"),
            ("51000", "45000", ".", ", ack 201"),
            ("51000", "45000", "F.", ", seq 101, ack 201"),
            ("45000", "51000", ".", ", ack 999"),
            ("45000", "51000", "F.", ", seq 201, ack 999"),
            ("51000", "45000", ".", ", ack 202"),
            ("51000", "45000", ".", ", ack 202"),
        )
        raw = "\n".join(
            f"12:00:00.{index:06d} IP 127.0.0.1.{source} > "
            f"127.0.0.1.{destination}: Flags [{flags}]{suffix}"
            for index, (source, destination, flags, suffix) in enumerate(packets, 1)
        )

        flows = classify_flows(parse_tcpdump(raw))

        self.assertEqual(len(flows), 1)
        self.assertEqual(len(flows[0]["events"]), 8)

    def test_one_sided_fin_keeps_candidate_active(self):
        packets = (
            ("51000", "45000", "S"),
            ("45000", "51000", "S."),
            ("51000", "45000", "."),
            ("51000", "45000", "F."),
            ("45000", "51000", "."),
            ("45000", "51000", "."),
        )
        raw = "\n".join(
            f"12:00:00.{index:06d} IP 127.0.0.1.{source} > "
            f"127.0.0.1.{destination}: Flags [{flags}]"
            for index, (source, destination, flags) in enumerate(packets, 1)
        )
        flows = classify_flows(parse_tcpdump(raw))

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["classification"], "handshake")
        self.assertEqual(len(flows[0]["events"]), 6)

    def test_malformed_packet_like_line_is_rejected_without_echoing_input(self):
        raw = "private-marker 127.0.0.1.bad > 127.0.0.1.45000: Flags [S]"
        with self.assertRaisesRegex(ValueError, "line 1") as raised:
            parse_tcpdump(raw)
        self.assertNotIn("private-marker", str(raised.exception))

    def test_cli_rejects_malformed_sanitized_input_clearly(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as fixture:
            fixture.write("private-marker 127.0.0.1.bad > 127.0.0.1.45000: Flags [S]\n")
            fixture.flush()
            completed = subprocess.run(
                [sys.executable, "packet_evidence.py", fixture.name],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("malformed TCP packet evidence at line 1", completed.stderr)
        self.assertNotIn("private-marker", completed.stderr)

    def test_user_observed_capture_keeps_flows_separate(self):
        path = Path(__file__).parents[1] / "docs" / "evidence" / "macos-loopback-2026-12-07.txt"
        flows = classify_flows(parse_tcpdump(path.read_text()))
        self.assertEqual(
            [flow["classification"] for flow in flows],
            ["handshake", "refusal", "handshake", "refusal"],
        )
        self.assertEqual(
            [flow["handshake_ack_validation"] for flow in flows],
            ["unavailable", "not_applicable", "unavailable", "not_applicable"],
        )
        self.assertEqual(
            summarize_flows(flows),
            {
                "flow_count": 4,
                "classification_counts": {"handshake": 2, "refusal": 2, "unclassified": 0},
                "ack_validation_counts": {
                    "validated": 0,
                    "mismatched": 0,
                    "unavailable": 4,
                    "not_applicable": 0,
                },
                "ack_validation_complete": False,
            },
        )

    def test_packet_cli_strict_ack_validation_rejects_sanitized_evidence(self):
        path = Path(__file__).parents[1] / "docs" / "evidence" / "macos-loopback-2026-12-07.txt"

        completed = subprocess.run(
            [
                sys.executable,
                "packet_evidence.py",
                str(path),
                "--require-ack-validation",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("4 unavailable", completed.stderr)
        output = json.loads(completed.stdout)
        self.assertFalse(output["summary"]["ack_validation_complete"])
        self.assertEqual(
            [failure["code"] for failure in output["policy"]["failures"]],
            ["ack_validation_incomplete"],
        )

    def test_policy_reports_all_active_failures(self):
        summary = {
            "classification_counts": {
                "handshake": 1,
                "refusal": 0,
                "unclassified": 1,
            },
            "ack_validation_counts": {
                "validated": 0,
                "mismatched": 0,
                "unavailable": 1,
                "not_applicable": 1,
            },
            "ack_validation_complete": False,
        }

        policy = evaluate_policy(summary, 2, 0, True)

        self.assertFalse(policy["passed"])
        self.assertEqual(
            [failure["code"] for failure in policy["failures"]],
            ["classification_count_mismatch", "ack_validation_incomplete"],
        )

    def test_packet_cli_strict_ack_validation_accepts_validated_fixture(self):
        completed = subprocess.run(
            [
                sys.executable,
                "packet_evidence.py",
                str(FIXTURES / "listening.txt"),
                "--require-ack-validation",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 0)
        summary = json.loads(completed.stdout)["summary"]
        self.assertTrue(summary["ack_validation_complete"])
        self.assertEqual(summary["ack_validation_counts"]["validated"], 1)

    def test_packet_cli_strict_ack_validation_rejects_empty_evidence(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as fixture:
            completed = subprocess.run(
                [
                    sys.executable,
                    "packet_evidence.py",
                    fixture.name,
                    "--require-ack-validation",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("packet ACK validation is incomplete", completed.stderr)

    def test_cli_rejects_evidence_count_mismatch(self):
        completed = subprocess.run(
            [
                sys.executable,
                "packet_evidence.py",
                str(FIXTURES / "listening.txt"),
                "--expect-handshakes",
                "2",
                "--expect-refusals",
                "0",
                "--require-ack-validation",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn('"expected": 2', completed.stderr)
        self.assertIn('"observed": 1', completed.stderr)

    def test_cli_requires_complete_expectation_pair(self):
        options = (
            ("--expect-handshakes", "1"),
            ("--expect-refusals", "0"),
        )
        for option, count in options:
            with self.subTest(option=option):
                completed = subprocess.run(
                    [
                        sys.executable,
                        "packet_evidence.py",
                        str(FIXTURES / "listening.txt"),
                        option,
                        count,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )

                self.assertNotEqual(completed.returncode, 0)
                self.assertIn(
                    "handshake and refusal expectations must be supplied together",
                    completed.stderr,
                )

    def test_cli_expectations_reject_unclassified_extra_flow(self):
        raw = (FIXTURES / "listening.txt").read_text() + (
            "12:00:01 IP 127.0.0.1.52000 > "
            "127.0.0.1.45000: Flags [.]\n"
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as fixture:
            fixture.write(raw)
            fixture.flush()
            completed = subprocess.run(
                [
                    sys.executable,
                    "packet_evidence.py",
                    fixture.name,
                    "--expect-handshakes",
                    "1",
                    "--expect-refusals",
                    "0",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(
            '"unclassified": {"expected": 0, "observed": 1}',
            completed.stderr,
        )

        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as fixture:
            fixture.write(raw)
            fixture.flush()
            exploratory = subprocess.run(
                [sys.executable, "packet_evidence.py", fixture.name],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(exploratory.returncode, 0)
        self.assertIn('"unclassified": 1', exploratory.stdout)


if __name__ == "__main__":
    unittest.main()
