from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from evidence_io import read_evidence_text


class DecodeLocationTests(unittest.TestCase):
    def test_byte_offset_counts_bytes_not_characters(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-marker"
            path.write_bytes("é\n".encode() + b"\xff")
            with self.assertRaisesRegex(ValueError, "byte offset 3") as error:
                read_evidence_text(path, "packet evidence")
            self.assertNotIn("private-marker", str(error.exception))

    def test_both_clis_report_json_coordinates_without_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text('{\n  "private-marker": 1\n  ?')
            for args in (["validate_report.py", str(path)],
                         ["evidence_correlation.py", str(path), "tests/fixtures/listening.txt"]):
                run = subprocess.run([sys.executable, *args], capture_output=True, text=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("line 3, column 3", run.stderr)
                self.assertNotIn("private-marker", run.stderr)
