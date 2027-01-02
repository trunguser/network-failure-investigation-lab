"""Parse the small tcpdump-text subset used by this loopback case study."""

import argparse
import json
import re
from datetime import datetime, time

from evidence_io import read_evidence_text


PACKET_RE = re.compile(
    r"^(?P<timestamp>(?:\d{4}-\d{2}-\d{2}\s+)?\d{2}:\d{2}:\d{2}(?:\.[0-9]+)?)\s+IP\s+"
    r"(?P<src_ip>127\.0\.0\.1)\.(?P<src_port>\d+)\s+>\s+"
    r"(?P<dst_ip>127\.0\.0\.1)\.(?P<dst_port>\d+):.*?Flags \[(?P<flags>[^]]+)\]"
    r"(?P<suffix>(?:,.*)?)$"
)

SEQUENCE_RE = re.compile(r"(?:^|,\s*)seq (?P<value>\d+)(?=,|$)")
ACKNOWLEDGEMENT_RE = re.compile(r"(?:^|,\s*)ack (?P<value>\d+)(?=,|$)")
SEQUENCE_MARKER_RE = re.compile(r"(?:^|,\s*)seq\b")
ACKNOWLEDGEMENT_MARKER_RE = re.compile(r"(?:^|,\s*)ack\b")
TCP_SEQUENCE_MODULUS = 2 ** 32

SUPPORTED_FLAGS = {
    "S": "SYN",
    "S.": "SYN-ACK",
    ".": "ACK",
    "F": "FIN",
    "F.": "FIN",
    "R": "RST",
    "R.": "RST-ACK",
}


def classify_flags(flags):
    return SUPPORTED_FLAGS.get(flags)


def parse_timestamp(value, line_number):
    # ISO parsing truncates to microseconds. Decimal digits compare in order
    # once equal fractions have the same representation.
    whole, _, fraction = value.partition(".")
    fraction = fraction.rstrip("0")
    try:
        if " " in whole:
            return "full-date", (datetime.fromisoformat(whole), fraction)
        return "time-of-day", (time.fromisoformat(whole), fraction)
    except ValueError as error:
        raise ValueError(f"invalid tcpdump timestamp at line {line_number}") from error


def _packet_integer(token, digits, label, line_number):
    significant = token.lstrip("0") or "0"
    if not token.isascii() or len(significant) > digits:
        raise ValueError(f"invalid TCP {label} at line {line_number}")
    return int(significant)


def parse_tcp_number(pattern, marker_pattern, suffix, field, line_number):
    markers = list(marker_pattern.finditer(suffix))
    if not markers:
        return None
    if len(markers) != 1:
        raise ValueError(f"duplicate TCP {field} at line {line_number}")
    matches = list(pattern.finditer(suffix))
    if len(matches) != 1:
        raise ValueError(f"invalid TCP {field} at line {line_number}")
    value = _packet_integer(matches[0].group("value"), 10, field, line_number)
    if not 0 <= value < TCP_SEQUENCE_MODULUS:
        raise ValueError(f"invalid TCP {field} at line {line_number}")
    return value


def parse_tcpdump(text, *, records_only=False):
    events = []
    timestamp_kind = None
    previous_timestamp = None
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = PACKET_RE.fullmatch(line)
        if not match:
            if "Flags [" in line or ("127.0.0.1" in line and " > " in line):
                raise ValueError(f"malformed TCP packet evidence at line {line_number}")
            if records_only and line.strip() and not line.lstrip().startswith("#"):
                raise ValueError(f"unrecognized input at line {line_number}")
            continue
        if line.count(" IP ") != 1 or line.count(" > ") != 1:
            raise ValueError(f"duplicate TCP packet framing at line {line_number}")
        if line.count("Flags [") != 1:
            raise ValueError(f"duplicate TCP flags field at line {line_number}")
        current_kind, current_timestamp = parse_timestamp(match.group("timestamp"), line_number)
        if timestamp_kind is not None and current_kind != timestamp_kind:
            raise ValueError(f"inconsistent tcpdump timestamp format at line {line_number}")
        if previous_timestamp is not None and current_timestamp < previous_timestamp:
            raise ValueError(f"non-monotonic tcpdump timestamp at line {line_number}")
        timestamp_kind = current_kind
        previous_timestamp = current_timestamp
        source_port = _packet_integer(match.group("src_port"), 5, "endpoint", line_number)
        destination_port = _packet_integer(match.group("dst_port"), 5, "endpoint", line_number)
        if not 1 <= source_port <= 65535 or not 1 <= destination_port <= 65535:
            raise ValueError(f"invalid TCP endpoint at line {line_number}")
        if source_port == destination_port:
            raise ValueError(f"loopback evidence requires distinct TCP endpoints at line {line_number}")
        event = classify_flags(match.group("flags"))
        if event is None:
            raise ValueError(f"unsupported TCP flags at line {line_number}")
        source = f"{match.group('src_ip')}.{source_port}"
        destination = f"{match.group('dst_ip')}.{destination_port}"
        suffix = match.group("suffix")
        sequence_number = parse_tcp_number(
            SEQUENCE_RE, SEQUENCE_MARKER_RE, suffix, "sequence number", line_number
        )
        acknowledgement_number = parse_tcp_number(
            ACKNOWLEDGEMENT_RE,
            ACKNOWLEDGEMENT_MARKER_RE,
            suffix,
            "acknowledgement number",
            line_number,
        )
        if "." not in match.group("flags") and acknowledgement_number is not None:
            raise ValueError(
                f"TCP acknowledgement without ACK flag at line {line_number}"
            )
        events.append({
            "line_number": line_number,
            "timestamp": match.group("timestamp"),
            "source": source,
            "source_ip": match.group("src_ip"),
            "source_port": source_port,
            "destination": destination,
            "destination_ip": match.group("dst_ip"),
            "destination_port": destination_port,
            "flags": match.group("flags"),
            "event": event,
            "sequence_number": sequence_number,
            "acknowledgement_number": acknowledgement_number,
        })
    if records_only and not events:
        raise ValueError("no packet records found")
    return events


def classify_sequence(events):
    if not events or events[0]["event"] != "SYN":
        return "unclassified"
    initiator = events[0]["source"]
    responder = events[0]["destination"]
    syn_count = initial_syn_count(events)
    syn_ack_index = syn_count
    syn_ack_count = initial_syn_ack_count(events, syn_ack_index)
    ack_index = syn_ack_index + syn_ack_count

    def direction(event, source, destination):
        return event["source"] == source and event["destination"] == destination

    if (
        syn_ack_count >= 1
        and len(events) > ack_index
        and direction(events[syn_ack_index], responder, initiator)
        and events[ack_index]["event"] == "ACK"
        and direction(events[ack_index], initiator, responder)
        and handshake_ack_validation(events) in {"validated", "unavailable"}
    ):
        return "handshake"
    if len(events) > syn_ack_index and direction(
        events[syn_ack_index], responder, initiator
    ):
        reset = events[syn_ack_index]
        if reset["event"] == "RST":
            return "refusal"
        if (
            reset["event"] == "RST-ACK"
            and reset_ack_validation(events) in {"validated", "unavailable"}
        ):
            return "refusal"
    return "unclassified"


def initial_syn_count(events):
    if not events or events[0]["event"] != "SYN":
        return 0
    first = events[0]
    count = 0
    for event in events:
        if event["event"] != "SYN":
            break
        if count and (
            event["source"] != first["source"]
            or event["destination"] != first["destination"]
            or event["sequence_number"] is None
            or first["sequence_number"] is None
            or event["sequence_number"] != first["sequence_number"]
        ):
            break
        count += 1
    return count


def initial_syn_ack_count(events, start):
    if start >= len(events) or events[start]["event"] != "SYN-ACK":
        return 0
    first = events[start]
    count = 0
    for event in events[start:]:
        if event["event"] != "SYN-ACK":
            break
        if count and (
            event["source"] != first["source"]
            or event["destination"] != first["destination"]
            or event["sequence_number"] is None
            or first["sequence_number"] is None
            or event["sequence_number"] != first["sequence_number"]
            or event["acknowledgement_number"] is None
            or first["acknowledgement_number"] is None
            or event["acknowledgement_number"]
            != first["acknowledgement_number"]
        ):
            break
        count += 1
    return count


def handshake_ack_validation(events):
    syn_count = initial_syn_count(events)
    syn_ack_index = syn_count
    syn_ack_count = initial_syn_ack_count(events, syn_ack_index)
    ack_index = syn_ack_index + syn_ack_count
    if (
        syn_count < 1
        or syn_ack_count < 1
        or len(events) <= ack_index
        or events[ack_index]["event"] != "ACK"
    ):
        return "not_applicable"
    initiator = events[0]["source"]
    responder = events[0]["destination"]
    if not (
        events[syn_ack_index]["source"] == responder
        and events[syn_ack_index]["destination"] == initiator
        and events[ack_index]["source"] == initiator
        and events[ack_index]["destination"] == responder
    ):
        return "not_applicable"
    pairs = (
        (events[0]["sequence_number"], events[syn_ack_index]["acknowledgement_number"]),
        (events[syn_ack_index]["sequence_number"], events[ack_index]["acknowledgement_number"]),
    )
    complete = True
    for sequence, acknowledgement in pairs:
        if sequence is None or acknowledgement is None:
            complete = False
        elif acknowledgement != (sequence + 1) % TCP_SEQUENCE_MODULUS:
            return "mismatched"
    return "validated" if complete else "unavailable"


def reset_ack_validation(events):
    syn_count = initial_syn_count(events)
    reset_index = syn_count
    if (
        syn_count < 1
        or len(events) <= reset_index
        or events[reset_index]["event"] != "RST-ACK"
    ):
        return "not_applicable"
    syn_sequence = events[0]["sequence_number"]
    reset_acknowledgement = events[reset_index]["acknowledgement_number"]
    if syn_sequence is None or reset_acknowledgement is None:
        return "unavailable"
    expected = (syn_sequence + 1) % TCP_SEQUENCE_MODULUS
    return "validated" if reset_acknowledgement == expected else "mismatched"


def classify_flows(events):
    """Separate candidate flows using direction and available sequence evidence."""
    flows = []
    active = {}
    fin_sequences = {}
    acknowledged_fins = {}

    def close_candidate(flow_key):
        active.pop(flow_key, None)
        fin_sequences.pop(flow_key, None)
        acknowledged_fins.pop(flow_key, None)

    for event in events:
        flow_key = tuple(sorted((event["source"], event["destination"])))
        if event["event"] == "SYN":
            current = active.get(flow_key)
            if (
                current is not None
                and all(item["event"] == "SYN" for item in current["events"])
                and event["source"] == current["initiator"]
                and event["destination"] == current["responder"]
                and event["sequence_number"] is not None
                and event["sequence_number"]
                == current["events"][0]["sequence_number"]
            ):
                current["events"].append(event)
                continue
            flow = {
                "endpoints": list(flow_key),
                "initiator": event["source"],
                "responder": event["destination"],
                "events": [event],
            }
            flows.append(flow)
            active[flow_key] = flow
            fin_sequences[flow_key] = {}
            acknowledged_fins[flow_key] = set()
        else:
            flow = active.get(flow_key)
            if flow is None:
                flow = {
                    "endpoints": list(flow_key),
                    "initiator": None,
                    "responder": None,
                    "events": [],
                }
                flows.append(flow)
                active[flow_key] = flow
                fin_sequences[flow_key] = {}
                acknowledged_fins[flow_key] = set()
            flow["events"].append(event)
            if event["event"] in {"RST", "RST-ACK"}:
                close_candidate(flow_key)
                continue
            if event["event"] == "FIN" and event["sequence_number"] is not None:
                fin_sequences[flow_key][event["source"]] = event["sequence_number"]
            if (
                event["flags"] in {".", "F."}
                and event["acknowledgement_number"] is not None
            ):
                acknowledged_sender = event["destination"]
                fin_sequence = fin_sequences[flow_key].get(acknowledged_sender)
                expected_ack = (
                    None if fin_sequence is None
                    else (fin_sequence + 1) % TCP_SEQUENCE_MODULUS
                )
                if event["acknowledgement_number"] == expected_ack:
                    acknowledged_fins[flow_key].add(acknowledged_sender)
            endpoints = set(flow["endpoints"])
            if (
                endpoints <= fin_sequences[flow_key].keys()
                and endpoints <= acknowledged_fins[flow_key]
            ):
                close_candidate(flow_key)
    for flow in flows:
        flow["classification"] = classify_sequence(flow["events"])
        flow["handshake_ack_validation"] = handshake_ack_validation(flow["events"])
        flow["reset_ack_validation"] = reset_ack_validation(flow["events"])
    return flows


def flow_ack_validation(flow):
    handshake = flow["handshake_ack_validation"]
    reset = flow["reset_ack_validation"]
    if handshake != "not_applicable":
        return "handshake", handshake
    if reset != "not_applicable":
        return "reset", reset
    if flow["classification"] == "handshake":
        return "handshake", "not_applicable"
    if flow["classification"] == "refusal":
        return "reset", "not_applicable"
    return None, "not_applicable"


def summarize_flows(flows):
    # Classification and ACK counts may receive a one-shot filtered iterable.
    flows = tuple(flows)
    counts = {name: 0 for name in ("handshake", "refusal", "unclassified")}
    for flow in flows:
        counts[flow["classification"]] += 1
    ack_validation_counts = {
        validation: sum(
            flow_ack_validation(flow)[1] == validation
            for flow in flows
        )
        for validation in ("validated", "mismatched", "unavailable", "not_applicable")
    }
    ack_validation_complete = bool(flows) and all(
        flow["classification"] != "unclassified"
        and flow_ack_validation(flow)[1] in {"validated", "not_applicable"}
        for flow in flows
    )
    return {
        "flow_count": len(flows),
        "classification_counts": counts,
        "ack_validation_counts": ack_validation_counts,
        "ack_validation_complete": ack_validation_complete,
    }


def non_negative(value):
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("expected count must be non-negative")
    return parsed


def _validate_expectations(handshakes, refusals):
    if (handshakes is None) != (refusals is None):
        raise ValueError("handshake and refusal expectations must be supplied together")
    for count in (handshakes, refusals):
        if count is not None and (type(count) is not int or count < 0):
            raise ValueError("expected counts must be non-negative integers")


def evaluate_policy(
    summary,
    expected_handshakes=None,
    expected_refusals=None,
    require_ack_validation=False,
):
    _validate_expectations(expected_handshakes, expected_refusals)
    expected = {
        "handshake": expected_handshakes,
        "refusal": expected_refusals,
    }
    if expected_handshakes is not None:
        expected["unclassified"] = 0
    mismatches = {
        name: {
            "expected": count,
            "observed": summary["classification_counts"][name],
        }
        for name, count in expected.items()
        if count is not None and summary["classification_counts"][name] != count
    }
    failures = []
    if mismatches:
        failures.append({
            "code": "classification_count_mismatch",
            "details": {"mismatches": mismatches},
        })
    if require_ack_validation and not summary["ack_validation_complete"]:
        failures.append({
            "code": "ack_validation_incomplete",
            "details": {
                "ack_validation_counts": summary["ack_validation_counts"],
                "unclassified_flow_count": summary["classification_counts"][
                    "unclassified"
                ],
            },
        })
    return {
        "passed": not failures,
        "requirements": {
            "expected_classification_counts": expected,
            "ack_validation_required": require_ack_validation,
        },
        "failures": failures,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Parse sanitized loopback tcpdump text")
    parser.add_argument("path", help="path to sanitized tcpdump text")
    parser.add_argument("--expect-handshakes", type=non_negative)
    parser.add_argument("--expect-refusals", type=non_negative)
    parser.add_argument("--require-ack-validation", action="store_true")
    parser.add_argument(
        "--records-only", action="store_true",
        help="require packet records and reject unrecognized non-comment lines",
    )
    args = parser.parse_args(argv)
    try:
        _validate_expectations(args.expect_handshakes, args.expect_refusals)
        events = parse_tcpdump(
            read_evidence_text(args.path, "packet evidence"), records_only=args.records_only,
        )
    except ValueError as error:
        parser.error(str(error))
    flows = classify_flows(events)
    summary = summarize_flows(flows)
    policy = evaluate_policy(
        summary,
        args.expect_handshakes,
        args.expect_refusals,
        args.require_ack_validation,
    )
    print(json.dumps({"summary": summary, "policy": policy, "flows": flows}, indent=2))
    failures = {failure["code"]: failure for failure in policy["failures"]}
    if "classification_count_mismatch" in failures:
        mismatches = failures["classification_count_mismatch"]["details"][
            "mismatches"
        ]
        raise SystemExit("packet evidence count mismatch: " + json.dumps(mismatches, sort_keys=True))
    if "ack_validation_incomplete" in failures:
        counts = summary["ack_validation_counts"]
        raise SystemExit(
            "packet ACK validation is incomplete: "
            f"{counts['unavailable']} unavailable, "
            f"{counts['mismatched']} mismatched, "
            f"{summary['classification_counts']['unclassified']} unclassified flow(s)"
        )


if __name__ == "__main__":
    main()
