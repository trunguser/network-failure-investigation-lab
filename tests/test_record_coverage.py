"""Closed flow accounting alone cannot detect discarded input lines."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from packet_evidence import parse_tcpdump


FIXTURES = Path(__file__).parent / "fixtures"


class RecordCoverageTests(unittest.TestCase):
    def test_blank_and_comment_lines_keep_original_positions(self):
        source = (FIXTURES / "listening.txt").read_text()
        events = parse_tcpdump("  # sanitized\n\n" + source, records_only=True)
        self.assertEqual([event["line_number"] for event in events], [3, 4, 5])

    def test_no_packets_is_not_a_verified_input(self):
        for text in ("", " \n# notes only\n", "\r\n"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "no packet records"):
                parse_tcpdump(text, records_only=True)
            self.assertEqual(parse_tcpdump(text), [])

    def test_bad_records_cannot_hide_inside_comments(self):
        with self.assertRaisesRegex(ValueError, "malformed TCP packet evidence at line 1"):
            parse_tcpdump("# Flags [S]", records_only=True)

    def test_both_clis_distinguish_ignored_text_from_verified_records(self):
        source = (FIXTURES / "listening.txt").read_text()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.txt"
            path.write_text(source + "private-marker 1 packet dropped by kernel\n")
            for command in (
                ["packet_evidence.py", str(path), "--expect-handshakes", "1", "--expect-refusals", "0"],
                ["evidence_correlation.py", str(FIXTURES / "read-timeout.json"), str(path)],
            ):
                args = [sys.executable, *command, "--require-ack-validation"]
                baseline = subprocess.run(args, capture_output=True, text=True, check=True)
                self.assertTrue(json.loads(baseline.stdout)["policy"]["passed"])
                strict = subprocess.run(args + ["--records-only"], capture_output=True, text=True)
                self.assertEqual(strict.returncode, 2)
                self.assertEqual(strict.stdout, "")
                self.assertIn("unrecognized input at line 4", strict.stderr)
                self.assertNotIn("private-marker", strict.stderr)
