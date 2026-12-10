import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evidence_io import MAX_EVIDENCE_BYTES, read_evidence_text


FIXTURES = Path(__file__).parent / "fixtures"


class EvidenceInputTests(unittest.TestCase):
    def test_reader_accepts_exact_limit_and_rejects_one_extra_byte(self):
        with tempfile.NamedTemporaryFile("wb") as evidence:
            evidence.write(b"x" * MAX_EVIDENCE_BYTES)
            evidence.flush()
            self.assertEqual(len(read_evidence_text(evidence.name, "test evidence")), MAX_EVIDENCE_BYTES)
            evidence.seek(0, 2)
            evidence.write(b"x")
            evidence.flush()
            with self.assertRaisesRegex(ValueError, f"{MAX_EVIDENCE_BYTES}-byte limit"):
                read_evidence_text(evidence.name, "test evidence")

    def test_reader_rejects_invalid_utf8_without_echoing_bytes(self):
        with tempfile.NamedTemporaryFile("wb") as evidence:
            evidence.write(b"private-marker-\xff")
            evidence.flush()
            with self.assertRaisesRegex(ValueError, "not valid UTF-8") as raised:
                read_evidence_text(evidence.name, "test evidence")
        self.assertNotIn("private-marker", str(raised.exception))

    def test_reader_does_not_expose_unreadable_path(self):
        path = "/missing/private-marker/evidence.txt"
        with self.assertRaisesRegex(ValueError, "could not be read") as raised:
            read_evidence_text(path, "test evidence")
        self.assertNotIn("private-marker", str(raised.exception))

    def test_packet_cli_rejects_oversized_evidence_before_parsing(self):
        with tempfile.NamedTemporaryFile("wb") as evidence:
            evidence.write(b"x" * (MAX_EVIDENCE_BYTES + 1))
            evidence.flush()
            completed = subprocess.run(
                [sys.executable, "packet_evidence.py", evidence.name],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("packet evidence exceeds", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)

    def test_correlation_cli_bounds_socket_report_before_json_parsing(self):
        with tempfile.NamedTemporaryFile("wb") as report:
            report.write(b"{" + b"x" * MAX_EVIDENCE_BYTES)
            report.flush()
            completed = subprocess.run(
                [
                    sys.executable,
                    "evidence_correlation.py",
                    report.name,
                    str(FIXTURES / "listening.txt"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("socket report exceeds", completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)


if __name__ == "__main__":
    unittest.main()
