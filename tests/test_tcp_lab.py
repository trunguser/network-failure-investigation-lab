import unittest

from tcp_lab import run, summarize


class LoopbackExperimentTests(unittest.TestCase):
    def test_open_and_closed_phases(self):
        result = run(attempts=3, timeout=1.0)
        self.assertEqual(result["target"], "127.0.0.1")
        self.assertEqual(summarize(result["listening"])["outcomes"]["connected"], 3)
        self.assertEqual(summarize(result["closed"])["errno_names"], ["ECONNREFUSED"])
        for phase in ("listening", "closed"):
            for observation in result[phase]:
                for name in ("resolve_ms", "setup_ms", "connect_ms"):
                    self.assertIsInstance(observation[name], float)
                    self.assertGreaterEqual(observation[name], 0)
                    self.assertLessEqual(observation[name], observation["elapsed_ms"])

    def test_invalid_parameters(self):
        for attempts, timeout, port in ((0, 1.0, 0), (1, 0, 0), (1, 1.0, 65536)):
            with self.subTest(attempts=attempts, timeout=timeout, port=port):
                with self.assertRaises(ValueError):
                    run(attempts, timeout, port)


if __name__ == "__main__":
    unittest.main()
