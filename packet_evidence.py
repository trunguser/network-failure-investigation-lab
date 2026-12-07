"""Parse the small tcpdump-text subset used by this loopback case study."""

import argparse
import json
import re


PACKET_RE = re.compile(
    r"(?P<src>127\.0\.0\.1\.\d+)\s+>\s+(?P<dst>127\.0\.0\.1\.\d+):.*?Flags \[(?P<flags>[^]]+)\]"
)


def classify_flags(flags):
    if "R" in flags:
        return "RST-ACK" if "." in flags else "RST"
    if "S" in flags:
        return "SYN-ACK" if "." in flags else "SYN"
    if "F" in flags:
        return "FIN"
    if flags == ".":
        return "ACK"
    return None


def parse_tcpdump(text):
    events = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = PACKET_RE.search(line)
        if not match:
            continue
        event = classify_flags(match.group("flags"))
        if event:
            events.append({
                "line_number": line_number,
                "source": match.group("src"),
                "destination": match.group("dst"),
                "flags": match.group("flags"),
                "event": event,
            })
    return events


def classify_sequence(events):
    if not events or events[0]["event"] != "SYN":
        return "unclassified"
    initiator = events[0]["source"]
    responder = events[0]["destination"]

    def direction(event, source, destination):
        return event["source"] == source and event["destination"] == destination

    if (
        len(events) >= 3
        and events[1]["event"] == "SYN-ACK"
        and direction(events[1], responder, initiator)
        and events[2]["event"] == "ACK"
        and direction(events[2], initiator, responder)
    ):
        return "handshake"
    if (
        len(events) >= 2
        and events[1]["event"] in {"RST", "RST-ACK"}
        and direction(events[1], responder, initiator)
    ):
        return "refusal"
    return "unclassified"


def classify_flows(events):
    """Group events by endpoint pair and classify each independent TCP flow."""
    grouped = {}
    for event in events:
        flow_key = tuple(sorted((event["source"], event["destination"])))
        grouped.setdefault(flow_key, []).append(event)
    return [
        {
            "endpoints": list(endpoints),
            "classification": classify_sequence(flow_events),
            "events": flow_events,
        }
        for endpoints, flow_events in grouped.items()
    ]


def summarize_flows(flows):
    counts = {name: 0 for name in ("handshake", "refusal", "unclassified")}
    for flow in flows:
        counts[flow["classification"]] += 1
    return {"flow_count": len(flows), "classification_counts": counts}


def non_negative(value):
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("expected count must be non-negative")
    return parsed


def main(argv=None):
    parser = argparse.ArgumentParser(description="Parse sanitized loopback tcpdump text")
    parser.add_argument("path", help="path to sanitized tcpdump text")
    parser.add_argument("--expect-handshakes", type=non_negative)
    parser.add_argument("--expect-refusals", type=non_negative)
    args = parser.parse_args(argv)
    with open(args.path, encoding="utf-8") as stream:
        events = parse_tcpdump(stream.read())
    flows = classify_flows(events)
    summary = summarize_flows(flows)
    print(json.dumps({"summary": summary, "flows": flows}, indent=2))
    expected = {
        "handshake": args.expect_handshakes,
        "refusal": args.expect_refusals,
    }
    mismatches = {
        name: {"expected": count, "observed": summary["classification_counts"][name]}
        for name, count in expected.items()
        if count is not None and summary["classification_counts"][name] != count
    }
    if mismatches:
        raise SystemExit("packet evidence count mismatch: " + json.dumps(mismatches, sort_keys=True))


if __name__ == "__main__":
    main()
