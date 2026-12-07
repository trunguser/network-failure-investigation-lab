"""Correlate structured socket observations with parsed loopback TCP flows."""

import argparse
import json

from packet_evidence import classify_flows, parse_tcpdump


def expected_classification(observation):
    if observation["outcome"] == "connected":
        return "handshake"
    if observation["outcome"] == "error" and observation["errno_name"] == "ECONNREFUSED":
        return "refusal"
    return None


def correlate(report, flows):
    if report["parameters"].get("target") != "127.0.0.1":
        raise ValueError("correlation accepts loopback socket reports only")
    destination_port = report["parameters"]["port"]
    flow_by_endpoints = {}
    for flow in flows:
        endpoints = frozenset(flow["endpoints"])
        if len(endpoints) != 2:
            raise ValueError("each packet flow must contain two distinct endpoints")
        if endpoints in flow_by_endpoints:
            raise ValueError("packet evidence contains ambiguous duplicate flows")
        flow_by_endpoints[endpoints] = flow
    results = []
    observations = report["observations"]["listening"] + report["observations"]["closed"]
    source_ports = set()
    for observation in observations:
        if not 0 < observation["source_port"] <= 65535:
            raise ValueError("each observation must contain a valid source_port")
        if observation["source_port"] in source_ports:
            raise ValueError("socket report contains an ambiguous reused source_port")
        source_ports.add(observation["source_port"])
        endpoints = frozenset({
            f"127.0.0.1.{observation['source_port']}",
            f"127.0.0.1.{destination_port}",
        })
        flow = flow_by_endpoints.get(endpoints)
        expected = expected_classification(observation)
        observed = flow["classification"] if flow else None
        results.append({
            "phase": observation["phase"],
            "attempt_index": observation["attempt_index"],
            "source_port": observation["source_port"],
            "application_outcome": observation["outcome"],
            "errno_name": observation["errno_name"],
            "expected_packet_classification": expected,
            "observed_packet_classification": observed,
            "matched": expected is not None and expected == observed,
        })
    return {
        "observation_count": len(results),
        "matched_count": sum(item["matched"] for item in results),
        "unmatched_count": sum(not item["matched"] for item in results),
        "correlations": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Correlate socket JSON with sanitized tcpdump text")
    parser.add_argument("socket_json")
    parser.add_argument("tcpdump_text")
    args = parser.parse_args(argv)
    with open(args.socket_json, encoding="utf-8") as stream:
        report = json.load(stream)
    with open(args.tcpdump_text, encoding="utf-8") as stream:
        flows = classify_flows(parse_tcpdump(stream.read()))
    result = correlate(report, flows)
    print(json.dumps(result, indent=2))
    if result["unmatched_count"]:
        raise SystemExit(f"{result['unmatched_count']} socket observation(s) lacked matching packet evidence")


if __name__ == "__main__":
    main()
