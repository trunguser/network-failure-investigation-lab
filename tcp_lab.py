import argparse
import errno
import json
import math
import socket
import statistics
import time


HOST = "127.0.0.1"
MAX_ATTEMPTS = 100
MAX_TIMEOUT_SECONDS = 10.0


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


def probe(port, timeout, phase, attempt_index):
    started = time.perf_counter_ns()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.bind((HOST, 0))
        source_port = client.getsockname()[1]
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
    parser.add_argument("--attempts", type=int, default=8)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    try:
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
