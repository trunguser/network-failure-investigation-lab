import json
from pathlib import Path
import unittest

from evidence_correlation import validate_socket_report


class StageBudgetTests(unittest.TestCase):
    def check(self, connect, read, total):
        path = Path(__file__).parent / "fixtures/read-timeout.json"
        report = json.loads(path.read_text())
        report["observations"][0].update(
            connect_elapsed_ms=connect, response_elapsed_ms=read, elapsed_ms=total,
        )
        validate_socket_report(report)

    def test_exact_rounding_allowance_including_large_totals(self):
        for args in ((0.1, 99.901, 100), (1e16, 0.001, 1e16), (0, 0, 0)):
            with self.subTest(args=args):
                self.check(*args)

    def test_real_overrun_is_not_absorbed(self):
        for args in ((0.1, 99.9010000005, 100), (1e16, 1, 1e16), (1e308, 0.002, 1e308)):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "stage durations"):
                self.check(*args)
