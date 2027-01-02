import subprocess
import sys
import unittest


class CountOptionTests(unittest.TestCase):
    def check(self, *options):
        return subprocess.run(
            [sys.executable, "packet_evidence.py", "tests/fixtures/listening.txt", *options],
            text=True, capture_output=True,
        )

    def test_last_value_cannot_override_first(self):
        valid = ["--expect-handshakes", "1", "--expect-refusals", "0"]
        self.assertEqual(self.check(*valid).returncode, 0)
        for option in ("--expect-handshakes=2", "--expect-refusals=0"):
            run = self.check(option, *valid)
            self.assertEqual(run.returncode, 2)
            self.assertIn("only once", run.stderr)
            self.assertEqual(run.stdout, "")

    def test_reject_python_specific_or_non_ascii_numbers(self):
        for token in ("0_1", "+1", "１", " 1"):
            run = self.check("--expect-handshakes", token, "--expect-refusals", "0")
            self.assertEqual(run.returncode, 2)
            self.assertIn("decimal digits", run.stderr)
