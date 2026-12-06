import argparse
import errno
import json
import socket
import statistics
import time


HOST = "127.0.0.1"


def probe(port, timeout):
    started = time.perf_counter_ns()
    timings = {"resolve_ms": None, "setup_ms": None, "connect_ms": None}
    try:
        resolving = time.perf_counter_ns()
        try:
            family, kind, protocol, _, address = socket.getaddrinfo(
                HOST, port, socket.AF_INET, socket.SOCK_STREAM
            )[0]
        finally:
            timings["resolve_ms"] = round((time.perf_counter_ns() - resolving) / 1_000_000, 3)
        setting_up = time.perf_counter_ns()
        try:
            client = socket.socket(family, kind, protocol)
            client.settimeout(timeout)
        finally:
            timings["setup_ms"] = round((time.perf_counter_ns() - setting_up) / 1_000_000, 3)
        with client:
            connecting = time.perf_counter_ns()
            try:
                client.connect(address)
            finally:
                timings["connect_ms"] = round((time.perf_counter_ns() - connecting) / 1_000_000, 3)
            result = {"outcome": "connected", "errno_name": None}
    except OSError as error:
        result = {
            "outcome": "error",
            "errno_name": errno.errorcode.get(error.errno, "UNKNOWN"),
        }
    result["elapsed_ms"] = round((time.perf_counter_ns() - started) / 1_000_000, 3)
    result.update(timings)
    return result


def run(attempts, timeout, port=0):
    if attempts < 1 or timeout <= 0 or not 0 <= port <= 65535:
        raise ValueError("invalid experiment parameters")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, port))
        selected_port = listener.getsockname()[1]
        listener.listen(attempts)
        listening = [probe(selected_port, timeout) for _ in range(attempts)]
        if any(item["outcome"] == "connected" for item in listening):
            for _ in range(sum(item["outcome"] == "connected" for item in listening)):
                with listener.accept()[0]:
                    pass
    closed = [probe(selected_port, timeout) for _ in range(attempts)]
    return {
        "target": HOST,
        "port": selected_port,
        "attempts_per_phase": attempts,
        "timeout_seconds": timeout,
        "listening": listening,
        "closed": closed,
    }


def summarize(records):
    values = [item["elapsed_ms"] for item in records]
    return {
        "outcomes": {name: sum(item["outcome"] == name for item in records) for name in ("connected", "error")},
        "errno_names": sorted({item["errno_name"] for item in records if item["errno_name"]}),
        "median_elapsed_ms": round(statistics.median(values), 3),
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
    if report["listening"]["outcomes"]["connected"] != args.attempts:
        raise SystemExit("Listening phase differed from the hypothesis; inspect observations")
    if report["closed"]["errno_names"] != ["ECONNREFUSED"]:
        raise SystemExit("Closed phase differed from the hypothesis; inspect observations")


if __name__ == "__main__":
    main()
