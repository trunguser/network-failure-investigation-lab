import argparse
import json
import math
import statistics
from pathlib import Path


METRICS = ("elapsed_ms", "resolve_ms", "setup_ms", "connect_ms")


def analyze_documents(documents):
    if not documents:
        raise ValueError("provide at least one run")
    runs = []
    for name, document in documents:
        if not isinstance(document, dict):
            raise ValueError(f"{name}: expected a JSON object")
        if document.get("experiment") != "tcp-loopback-open-vs-closed":
            raise ValueError(f"{name}: unexpected experiment")
        observations = document.get("observations", {})
        if not isinstance(observations, dict):
            raise ValueError(f"{name}: invalid observations")
        listening = observations.get("listening", [])
        closed = observations.get("closed", [])
        parameters = document.get("parameters", {})
        if not isinstance(parameters, dict) or parameters.get("target") != "127.0.0.1":
            raise ValueError(f"{name}: expected loopback target")
        if not isinstance(listening, list) or not isinstance(closed, list) or len(listening) < 2 or len(closed) != len(listening):
            raise ValueError(f"{name}: expected at least two observations per phase")
        if parameters.get("attempts_per_phase") != len(listening):
            raise ValueError(f"{name}: attempt count mismatch")
        if any(not isinstance(item, dict) for item in listening + closed):
            raise ValueError(f"{name}: invalid observation")
        if any(item.get("outcome") != "connected" for item in listening):
            raise ValueError(f"{name}: listening phase contains a failed connection")
        if any(item.get("errno_name") != "ECONNREFUSED" for item in closed):
            raise ValueError(f"{name}: closed phase differs from ECONNREFUSED")
        for phase in (listening, closed):
            for item in phase:
                for metric in METRICS:
                    value = item.get(metric)
                    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                        raise ValueError(f"{name}: invalid {metric}")
        comparison = {}
        for metric in METRICS:
            first = listening[0][metric]
            rest = statistics.median(item[metric] for item in listening[1:])
            comparison[metric] = {
                "first_ms": first,
                "rest_median_ms": round(rest, 3),
                "first_exceeds_rest_median": first > rest,
            }
        runs.append({"run": name, "attempts_per_phase": len(listening), "listening_first_vs_rest": comparison})
    return {
        "runs": runs,
        "first_exceeds_rest_median_in_runs": {
            metric: sum(run["listening_first_vs_rest"][metric]["first_exceeds_rest_median"] for run in runs)
            for metric in METRICS
        },
        "run_count": len(runs),
    }


def main():
    parser = argparse.ArgumentParser(description="Compare first loopback probe with later probes in independent runs")
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        documents = [(path.name, json.loads(path.read_text(encoding="utf-8"))) for path in args.files]
        result = analyze_documents(documents)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
