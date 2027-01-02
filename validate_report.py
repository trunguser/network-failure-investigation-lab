"""Check the internal consistency of one saved socket report."""

import argparse
import json

from evidence_correlation import load_socket_report, validate_socket_report
from evidence_io import read_evidence_text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("socket_json")
    args = parser.parse_args(argv)
    try:
        report = load_socket_report(read_evidence_text(args.socket_json, "socket report"))
        rows = validate_socket_report(report)
    except (ValueError, OverflowError) as error:
        parser.error(f"invalid socket report: {error}")
    print(json.dumps({
        "experiment": report["experiment"],
        "observation_count": len(rows),
        "scope": "socket_report_only",
    }))


if __name__ == "__main__":
    main()
