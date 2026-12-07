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
    kinds = [event["event"] for event in events]
    if kinds[:3] == ["SYN", "SYN-ACK", "ACK"]:
        return "handshake"
    if len(kinds) >= 2 and kinds[0] == "SYN" and kinds[1] in {"RST", "RST-ACK"}:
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="Parse sanitized loopback tcpdump text")
    parser.add_argument("path", help="path to sanitized tcpdump text")
    args = parser.parse_args(argv)
    with open(args.path, encoding="utf-8") as stream:
        events = parse_tcpdump(stream.read())
    print(json.dumps({"flows": classify_flows(events)}, indent=2))


if __name__ == "__main__":
    main()
