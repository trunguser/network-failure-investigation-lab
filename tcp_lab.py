import argparse
import errno
import json
import math
import socket
import statistics
import threading
import time


HOST = "127.0.0.1"
MAX_ATTEMPTS = 100
MAX_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_EXPERIMENT_SECONDS = 10.0
MAX_SOURCE_PORT_BIND_ATTEMPTS = 10


def validate_parameters(attempts, timeout, port):
    if type(attempts) is not int or not 1 <= attempts <= MAX_ATTEMPTS:
        raise ValueError("invalid experiment parameters")
    if (
        type(timeout) not in (int, float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError("invalid experiment parameters")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("invalid experiment parameters")


def open_probe_socket(timeout, destination_port):
    for _ in range(MAX_SOURCE_PORT_BIND_ATTEMPTS):
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            client.settimeout(timeout)
            client.bind((HOST, 0))
            source_port = client.getsockname()[1]
        except Exception:
            client.close()
            raise
        if source_port != destination_port:
            return client, source_port
        client.close()
    raise RuntimeError("could not allocate a distinct loopback source port")


def probe(port, timeout, phase, attempt_index):
    started = time.perf_counter_ns()
    client, source_port = open_probe_socket(timeout, port)
    with client:
        try:
            client.connect((HOST, port))
            result = {"outcome": "connected", "errno_number": None, "errno_name": None}
        except OSError as error:
            result = {
                "outcome": "error",
                "errno_number": error.errno,
                "errno_name": errno.errorcode.get(error.errno, "UNKNOWN"),
            }
    result["source_port"] = source_port
    result["phase"] = phase
    result["attempt_index"] = attempt_index
    result["elapsed_ms"] = round((time.perf_counter_ns() - started) / 1_000_000, 3)
    return result


def probe_response(port, timeout, attempt_index):
    started = time.perf_counter_ns()
    client, source_port = open_probe_socket(timeout, port)
    with client:
        deadline = time.monotonic() + timeout
        connect_started = time.perf_counter_ns()
        try:
            client.connect((HOST, port))
        except OSError as error:
            return {
                "attempt_index": attempt_index,
                "source_port": source_port,
                "connect_outcome": "error",
                "connect_errno_number": error.errno,
                "connect_errno_name": errno.errorcode.get(error.errno, "UNKNOWN"),
                "response_outcome": "not_attempted",
                "response_errno_number": None,
                "response_errno_name": None,
                "response_elapsed_ms": None,
                "response_bytes": 0,
                "connect_elapsed_ms": round((time.perf_counter_ns() - connect_started) / 1_000_000, 3),
                "elapsed_ms": round((time.perf_counter_ns() - started) / 1_000_000, 3),
            }

        connect_elapsed_ms = round((time.perf_counter_ns() - connect_started) / 1_000_000, 3)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            response = b""
            response_outcome = "not_attempted"
            response_errno_number = None
            response_errno_name = None
            response_elapsed_ms = None
        else:
            response_started = time.perf_counter_ns()
            try:
                client.settimeout(remaining)
                response = client.recv(1)
                response_outcome = "received" if response else "closed"
            except TimeoutError:
                response = b""
                response_outcome = "timeout"
                response_errno_number = None
                response_errno_name = None
            except OSError as error:
                response = b""
                response_outcome = "error"
                response_errno_number = error.errno
                response_errno_name = errno.errorcode.get(error.errno, "UNKNOWN")
            else:
                response_errno_number = None
                response_errno_name = None
            response_elapsed_ms = round((time.perf_counter_ns() - response_started) / 1_000_000, 3)

    return {
        "attempt_index": attempt_index,
        "source_port": source_port,
        "connect_outcome": "connected",
        "connect_errno_number": None,
        "connect_errno_name": None,
        "response_outcome": response_outcome,
        "response_errno_number": response_errno_number,
        "response_errno_name": response_errno_name,
        "response_elapsed_ms": response_elapsed_ms,
        "response_bytes": len(response),
        "connect_elapsed_ms": connect_elapsed_ms,
        "elapsed_ms": round((time.perf_counter_ns() - started) / 1_000_000, 3),
    }


def run_response_timeout(attempts, timeout, port=0):
    validate_parameters(attempts, timeout, port)
    if attempts * timeout > MAX_RESPONSE_EXPERIMENT_SECONDS:
        raise ValueError("invalid experiment parameters")
    stop_server = threading.Event()
    acceptance = threading.Condition()
    accepted_peers = []
    server_errors = []

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, port))
        selected_port = listener.getsockname()[1]
        listener.listen(attempts)
        listener.settimeout(0.1)

        def accept_without_responding():
            connections = []
            try:
                while len(connections) < attempts and not stop_server.is_set():
                    try:
                        connection, peer = listener.accept()
                    except TimeoutError:
                        continue
                    connections.append(connection)
                    with acceptance:
                        accepted_peers.append(peer)
                        acceptance.notify()
                stop_server.wait()
            except OSError as error:
                if not stop_server.is_set():
                    server_errors.append(error)
            finally:
                for connection in connections:
                    connection.close()

        server = threading.Thread(target=accept_without_responding, daemon=True)
        server.start()
        try:
            observations = [
                probe_response(selected_port, timeout, index) for index in range(1, attempts + 1)
            ]
            expected_peers = [
                (HOST, item["source_port"]) for item in observations
                if item["connect_outcome"] == "connected"
            ]
            with acceptance:
                acceptance.wait_for(
                    lambda: len(accepted_peers) >= len(expected_peers), timeout=1.0
                )
        finally:
            stop_server.set()
            server.join(timeout=1.0)

    if server.is_alive() or server_errors:
        raise RuntimeError("loopback response server did not stop cleanly")
    if sorted(accepted_peers) != sorted(expected_peers):
        raise RuntimeError("loopback response connections were not accepted as reported")
    return {
        "target": HOST,
        "port": selected_port,
        "attempts": attempts,
        "timeout_seconds": timeout,
        "observations": observations,
    }


def run(attempts, timeout, port=0):
    validate_parameters(attempts, timeout, port)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, port))
        selected_port = listener.getsockname()[1]
        listener.listen(attempts)
        listening = [probe(selected_port, timeout, "listening", index) for index in range(1, attempts + 1)]
        if any(item["outcome"] == "connected" for item in listening):
            for _ in range(sum(item["outcome"] == "connected" for item in listening)):
                with listener.accept()[0]:
                    pass
    closed = [probe(selected_port, timeout, "closed", index) for index in range(1, attempts + 1)]
    return {
        "target": HOST,
        "port": selected_port,
        "attempts_per_phase": attempts,
        "timeout_seconds": timeout,
        "listening": listening,
        "closed": closed,
    }


def summarize(records):
    def timing(outcome):
        values = [item["elapsed_ms"] for item in records if item["outcome"] == outcome]
        if not values:
            return {"sample_count": 0, "median_ms": None, "minimum_ms": None, "maximum_ms": None}
        return {
            "sample_count": len(values),
            "median_ms": round(statistics.median(values), 3),
            "minimum_ms": min(values),
            "maximum_ms": max(values),
        }

    errno_distribution = {}
    for item in records:
        if item["errno_name"]:
            errno_distribution[item["errno_name"]] = errno_distribution.get(item["errno_name"], 0) + 1
    return {
        "sample_count": len(records),
        "success_count": sum(item["outcome"] == "connected" for item in records),
        "error_count": sum(item["outcome"] == "error" for item in records),
        "errno_distribution": errno_distribution,
        "timing_by_outcome": {name: timing(name) for name in ("connected", "error")},
    }


def main():
    parser = argparse.ArgumentParser(description="Investigate TCP connect outcomes on loopback")
    parser.add_argument(
        "--experiment",
        choices=("connect", "response-timeout"),
        default="connect",
    )
    parser.add_argument("--attempts", type=int, default=8)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    try:
        if args.experiment == "response-timeout":
            result = run_response_timeout(args.attempts, args.timeout, args.port)
            report = {
                "experiment": "tcp-loopback-application-response-timeout",
                "parameters": {key: result[key] for key in ("target", "port", "attempts", "timeout_seconds")},
                "connect_success_count": sum(
                    item["connect_outcome"] == "connected" for item in result["observations"]
                ),
                "response_timeout_count": sum(
                    item["response_outcome"] == "timeout" for item in result["observations"]
                ),
                "response_error_count": sum(
                    item["response_outcome"] == "error" for item in result["observations"]
                ),
                "observations": result["observations"],
            }
            print(json.dumps(report, indent=2))
            if report["connect_success_count"] != args.attempts:
                raise SystemExit("Connect phase differed from the hypothesis; inspect observations")
            if report["response_timeout_count"] != args.attempts:
                raise SystemExit("Response phase differed from the hypothesis; inspect observations")
            return
        result = run(args.attempts, args.timeout, args.port)
    except ValueError as error:
        parser.error(str(error))
    report = {
        "experiment": "tcp-loopback-open-vs-closed",
        "parameters": {key: result[key] for key in ("target", "port", "attempts_per_phase", "timeout_seconds")},
        "listening": summarize(result["listening"]),
        "closed": summarize(result["closed"]),
        "observations": {"listening": result["listening"], "closed": result["closed"]},
    }
    print(json.dumps(report, indent=2))
    if report["listening"]["success_count"] != args.attempts:
        raise SystemExit("Listening phase differed from the hypothesis; inspect observations")
    if report["closed"]["errno_distribution"] != {"ECONNREFUSED": args.attempts}:
        raise SystemExit("Closed phase differed from the hypothesis; inspect observations")


if __name__ == "__main__":
    main()
