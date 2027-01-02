import json
import sys
import unittest

from tcp_lab import summarize


class FiniteMedianTests(unittest.TestCase):
    def test_largest_pair_round_trips_through_strict_json(self):
        records = [dict(elapsed_ms=sys.float_info.max, outcome="connected", errno_name=None)] * 2
        summary = summarize(records)
        json.dumps(summary, allow_nan=False)
        self.assertEqual(summary["timing_by_outcome"]["connected"]["median_ms"], sys.float_info.max)

    def test_unsorted_middle_pair_and_separate_outcome(self):
        records = [dict(elapsed_ms=t, outcome="connected", errno_name=None)
                   for t in (1.4e308, 0, 1.2e308, 1e308)]
        records.append(dict(elapsed_ms=0.125, outcome="error", errno_name="UNKNOWN"))
        timing = summarize(records)["timing_by_outcome"]
        self.assertEqual(timing["connected"]["median_ms"], 1e308 / 2 + 1.2e308 / 2)
        self.assertEqual(timing["error"]["median_ms"], 0.125)
