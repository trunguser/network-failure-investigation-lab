"""Check the internal consistency of one saved socket report."""

import argparse
from fractions import Fraction
import json

from evidence_correlation import load_socket_report, validate_socket_report
from evidence_io import read_evidence_text


def _duration_summary(values):
    if not values:
        return {"count": 0, "minimum_ms": None, "median_ms": None, "maximum_ms": None}
    ordered = sorted(values)
    count = len(ordered)
    lo, hi = ordered[(count - 1) // 2], ordered[count // 2]
    return {
        "count": count,
        "minimum_ms": ordered[0],
        "median_ms": float((Fraction(lo) + Fraction(hi)) / 2),
        "maximum_ms": ordered[-1],
    }


def read_timings(rows):
    """Summarize validated response rows without mixing connect and read time."""
    groups = {name: [] for name in ("received", "closed", "timeout", "error")}
    skipped = 0
    for phase, row in rows:
        if phase != "application_response":
            raise ValueError("--read-timings requires a response report")
        outcome = row["response_outcome"]
        if outcome == "not_attempted":
            skipped += 1
        else:
            groups[outcome].append(row["response_elapsed_ms"])
    return {
        "not_attempted": skipped,
        "by_outcome": {name: _duration_summary(values) for name, values in groups.items()},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("socket_json")
    parser.add_argument(
        "--read-timings", action="store_true",
        help="group response-stage duration statistics by read outcome",
    )
    args = parser.parse_args(argv)
    try:
        report = load_socket_report(read_evidence_text(args.socket_json, "socket report"))
        rows = validate_socket_report(report)
        timings = read_timings(rows) if args.read_timings else None
    except (ValueError, OverflowError) as error:
        parser.error(f"invalid socket report: {error}")
    result = {
        "experiment": report["experiment"],
        "observation_count": len(rows),
        "scope": "socket_report_only",
    }
    if timings is not None:
        result["read_timings"] = timings
    print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    main()
