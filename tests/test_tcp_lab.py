import errno
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock
import subprocess
import sys

import tcp_lab
from tcp_lab import MAX_ATTEMPTS, MAX_TIMEOUT_SECONDS, open_probe_socket, run, summarize, validate_parameters


class LoopbackExperimentTests(unittest.TestCase):
    def test_probe_socket_retries_destination_port_collision(self):
        collision = mock.Mock()
        collision.getsockname.return_value = ("127.0.0.1", 43871)
        selected = mock.Mock()
        selected.getsockname.return_value = ("127.0.0.1", 51000)

        with mock.patch("tcp_lab.socket.socket", side_effect=(collision, selected)):
            client, source_port = open_probe_socket(1.0, 43871)

        self.assertIs(client, selected)
        self.assertEqual(source_port, 51000)
        collision.close.assert_called_once_with()
        selected.settimeout.assert_called_once_with(1.0)

    def test_connected_socket_can_time_out_waiting_for_application_response(self):
        result = tcp_lab.run_response_timeout(attempts=2, timeout=0.05)

        self.assertEqual(result["target"], "127.0.0.1")
        self.assertEqual(len(result["observations"]), 2)
        for observation in result["observations"]:
            self.assertEqual(observation["connect_outcome"], "connected")
            self.assertEqual(observation["response_outcome"], "timeout")
            self.assertEqual(observation["response_bytes"], 0)

    def test_response_wait_uses_remaining_connect_budget(self):
        clock = [100.0]
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.connect.side_effect = lambda _address: clock.__setitem__(0, 100.04)
        client.recv.return_value = b"x"

        with mock.patch("tcp_lab.open_probe_socket", return_value=(client, 51000)):
            with mock.patch("tcp_lab.time.monotonic", side_effect=lambda: clock[0]):
                observation = tcp_lab.probe_response(43871, 0.05, 1)

        self.assertEqual(observation["response_outcome"], "received")
        self.assertLessEqual(client.settimeout.call_args_list[-1].args[0], 0.011)
        self.assertGreater(client.settimeout.call_args_list[-1].args[0], 0)

    def test_expired_connect_budget_skips_response_read(self):
        clock = [100.0]
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.connect.side_effect = lambda _address: clock.__setitem__(0, 100.05)

        with mock.patch("tcp_lab.open_probe_socket", return_value=(client, 51000)):
            with mock.patch("tcp_lab.time.monotonic", side_effect=lambda: clock[0]):
                observation = tcp_lab.probe_response(43871, 0.05, 1)

        self.assertEqual(observation["connect_outcome"], "connected")
        self.assertEqual(observation["response_outcome"], "not_attempted")
        self.assertIsNone(observation["response_elapsed_ms"])
        self.assertEqual(observation["response_bytes"], 0)
        client.recv.assert_not_called()

    def test_unattempted_read_does_not_count_as_response_timeout(self):
        observation = {
            "connect_outcome": "connected",
            "response_outcome": "not_attempted",
        }
        result = {
            "target": "127.0.0.1", "port": 43871, "attempts": 1,
            "timeout_seconds": 0.1, "observations": [observation],
        }
        output = io.StringIO()
        with (
            mock.patch("tcp_lab.run_response_timeout", return_value=result),
            mock.patch("sys.argv", ["tcp_lab.py", "--experiment", "response-timeout", "--attempts", "1"]),
            redirect_stdout(output),
            self.assertRaisesRegex(SystemExit, "Response phase differed"),
        ):
            tcp_lab.main()

        report = json.loads(output.getvalue())
        self.assertEqual(report["connect_success_count"], 1)
        self.assertEqual(report["response_timeout_count"], 0)

    def test_response_read_os_error_is_preserved_as_observation(self):
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.recv.side_effect = OSError(errno.ECONNRESET, "connection reset")

        with mock.patch("tcp_lab.open_probe_socket", return_value=(client, 51000)):
            observation = tcp_lab.probe_response(43871, 0.1, 1)

        self.assertEqual(observation["connect_outcome"], "connected")
        self.assertEqual(observation["response_outcome"], "error")
        self.assertEqual(observation["response_errno_number"], errno.ECONNRESET)
        self.assertEqual(observation["response_errno_name"], "ECONNRESET")
        self.assertEqual(observation["response_bytes"], 0)

    def test_response_elapsed_time_is_measured_separately(self):
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.recv.return_value = b"x"
        clock = iter((1_000_000, 2_000_000, 2_500_000, 3_000_000, 7_000_000, 9_000_000))

        with mock.patch("tcp_lab.open_probe_socket", return_value=(client, 51000)):
            with mock.patch("tcp_lab.time.perf_counter_ns", side_effect=lambda: next(clock)):
                observation = tcp_lab.probe_response(43871, 0.1, 1)

        self.assertEqual(observation["connect_elapsed_ms"], 0.5)
        self.assertEqual(observation["response_elapsed_ms"], 4.0)
        self.assertEqual(observation["elapsed_ms"], 8.0)

    def test_response_experiment_rejects_unbounded_total_wait_before_socket_use(self):
        with mock.patch("tcp_lab.socket.socket") as socket_factory:
            listener = socket_factory.return_value.__enter__.return_value
            listener.getsockname.return_value = ("127.0.0.1", 43871)
            listener.accept.side_effect = TimeoutError
            with self.assertRaises(ValueError):
                tcp_lab.run_response_timeout(attempts=2, timeout=MAX_TIMEOUT_SECONDS)

        socket_factory.assert_not_called()

    def test_failed_connect_is_reported_without_a_peer(self):
        client = mock.MagicMock()
        client.connect.side_effect = TimeoutError("connect timed out")
        output = io.StringIO()
        with (
            mock.patch("tcp_lab.open_probe_socket", return_value=(client, 51000)),
            mock.patch("sys.argv", ["tcp_lab.py", "--experiment", "response-timeout", "--attempts", "1"]),
            redirect_stdout(output),
            self.assertRaisesRegex(SystemExit, "Connect phase differed"),
        ):
            tcp_lab.main()

        report = json.loads(output.getvalue())
        self.assertEqual(report["connect_success_count"], 0)
        self.assertEqual(report["response_timeout_count"], 0)
        item, = report["observations"]
        self.assertEqual(item["connect_outcome"], "error")
        self.assertEqual(item["response_outcome"], "not_attempted")
        self.assertIsNone(item["response_elapsed_ms"])
        client.recv.assert_not_called()

    def test_only_successful_connect_requires_acceptance_in_mixed_run(self):
        def probe(port, timeout, index):
            if index == 1:
                return {"connect_outcome": "error", "response_outcome": "not_attempted"}
            with tcp_lab.socket.create_connection((tcp_lab.HOST, port), timeout) as client:
                return {"connect_outcome": "connected", "source_port": client.getsockname()[1]}

        with mock.patch("tcp_lab.probe_response", side_effect=probe):
            report = tcp_lab.run_response_timeout(2, 1.0)

        self.assertEqual(
            [item["connect_outcome"] for item in report["observations"]],
            ["error", "connected"],
        )

    def test_unrelated_peer_cannot_stand_in_for_successful_connect(self):
        def wrong_peer(port, timeout, _index):
            with tcp_lab.socket.create_connection((tcp_lab.HOST, port), timeout) as client:
                other_port = client.getsockname()[1] % 65535 + 1
                return {"connect_outcome": "connected", "source_port": other_port}

        with mock.patch("tcp_lab.probe_response", side_effect=wrong_peer):
            with self.assertRaisesRegex(RuntimeError, "not accepted"):
                tcp_lab.run_response_timeout(1, 1.0)

    def test_response_experiment_accepts_exact_total_wait_limit(self):
        observations = []

        def connect_without_waiting(port, timeout, _index):
            with tcp_lab.socket.create_connection((tcp_lab.HOST, port), timeout) as client:
                item = {"connect_outcome": "connected", "source_port": client.getsockname()[1]}
                observations.append(item)
                return item

        with mock.patch("tcp_lab.probe_response", side_effect=connect_without_waiting):
            result = tcp_lab.run_response_timeout(attempts=2, timeout=5.0)

        self.assertEqual(len(observations), 2)
        self.assertEqual(result["observations"], observations)

    def test_response_experiment_rejects_unaccepted_connections(self):
        observation = {"connect_outcome": "connected", "source_port": 51000, "response_outcome": "timeout"}
        with mock.patch("tcp_lab.probe_response", return_value=observation):
            with self.assertRaisesRegex(RuntimeError, "not accepted"):
                tcp_lab.run_response_timeout(attempts=1, timeout=0.05)

    def test_open_and_closed_phases(self):
        result = run(attempts=3, timeout=1.0)
        self.assertEqual(result["target"], "127.0.0.1")
        self.assertEqual(summarize(result["listening"])["success_count"], 3)
        self.assertEqual(summarize(result["closed"])["errno_distribution"], {"ECONNREFUSED": 3})
        for phase in ("listening", "closed"):
            self.assertEqual([item["attempt_index"] for item in result[phase]], [1, 2, 3])
            self.assertTrue(all(item["phase"] == phase for item in result[phase]))
            self.assertTrue(all(0 < item["source_port"] <= 65535 for item in result[phase]))

    def test_summary_separates_success_and_error_timing(self):
        records = [
            {"outcome": "connected", "errno_name": None, "elapsed_ms": 1.0},
            {"outcome": "connected", "errno_name": None, "elapsed_ms": 3.0},
            {"outcome": "error", "errno_name": "ECONNREFUSED", "elapsed_ms": 100.0},
        ]
        summary = summarize(records)
        self.assertEqual(summary["sample_count"], 3)
        self.assertEqual(summary["success_count"], 2)
        self.assertEqual(summary["error_count"], 1)
        self.assertEqual(summary["errno_distribution"], {"ECONNREFUSED": 1})
        self.assertEqual(summary["timing_by_outcome"]["connected"]["median_ms"], 2.0)
        self.assertEqual(summary["timing_by_outcome"]["connected"]["maximum_ms"], 3.0)

    def test_invalid_cli_parameters_are_rejected(self):
        for option, value in (
            ("--attempts", "0"),
            ("--attempts", str(MAX_ATTEMPTS + 1)),
            ("--timeout", "0"),
            ("--timeout", str(MAX_TIMEOUT_SECONDS + 0.1)),
            ("--timeout", "nan"),
            ("--port", "65536"),
        ):
            with self.subTest(option=option, value=value):
                completed = subprocess.run(
                    [sys.executable, "tcp_lab.py", option, value],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn("invalid experiment parameters", completed.stderr)

    def test_invalid_parameters(self):
        for attempts, timeout, port in ((0, 1.0, 0), (1, 0, 0), (1, 1.0, 65536)):
            with self.subTest(attempts=attempts, timeout=timeout, port=port):
                with self.assertRaises(ValueError):
                    run(attempts, timeout, port)

    def test_parameter_ceiling_is_explicit(self):
        validate_parameters(MAX_ATTEMPTS, MAX_TIMEOUT_SECONDS, 65535)
        with self.assertRaises(ValueError):
            validate_parameters(MAX_ATTEMPTS + 1, 1.0, 0)
        with self.assertRaises(ValueError):
            validate_parameters(1, MAX_TIMEOUT_SECONDS + 0.1, 0)

    def test_non_finite_timeout_is_rejected_before_socket_use(self):
        for timeout in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    validate_parameters(1, timeout, 0)

    def test_boolean_parameters_are_not_treated_as_integers(self):
        for attempts, timeout, port in ((True, 1.0, 0), (1, True, 0), (1, 1.0, False)):
            with self.subTest(attempts=attempts, timeout=timeout, port=port):
                with self.assertRaises(ValueError):
                    validate_parameters(attempts, timeout, port)


if __name__ == "__main__":
    unittest.main()
