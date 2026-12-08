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
    if type(destination_port) is not int or not 1 <= destination_port <= 65535:
        raise ValueError("socket report must contain a valid destination port")
    destination = f"127.0.0.1.{destination_port}"
    flows_by_identity = {}
    for flow_index, flow in enumerate(flows):
        initiator = flow.get("initiator")
        responder = flow.get("responder")
        if initiator is None or responder is None:
            continue
        if initiator == responder:
            raise ValueError("packet flow identity requires distinct directional endpoints")
        flows_by_identity.setdefault((initiator, responder), []).append((flow_index, flow))
    results = []
    observations = [
        (phase, observation)
        for phase in ("listening", "closed")
        for observation in report["observations"][phase]
    ]
    consumed = set()
    for phase, observation in observations:
        if observation.get("phase") != phase:
            raise ValueError("observation phase does not match its report section")
        if type(observation.get("source_port")) is not int or not 1 <= observation["source_port"] <= 65535:
            raise ValueError("each observation must contain a valid source_port")
        source = f"127.0.0.1.{observation['source_port']}"
        candidates = flows_by_identity.get((source, destination), [])
        expected = expected_classification(observation)
        observed = None
        flow_index = None
        if not candidates:
            status = "missing"
        elif len(candidates) > 1:
            status = "ambiguous"
        else:
            flow_index, flow = candidates[0]
            observed = flow["classification"]
            if flow_index in consumed:
                status = "ambiguous"
            else:
                consumed.add(flow_index)
                status = "matched" if expected is not None and expected == observed else "mismatched"
        results.append({
            "phase": phase,
            "attempt_index": observation["attempt_index"],
            "source_ip": "127.0.0.1",
            "source_port": observation["source_port"],
            "destination_ip": "127.0.0.1",
            "destination_port": destination_port,
            "application_outcome": observation["outcome"],
            "errno_name": observation["errno_name"],
            "expected_packet_classification": expected,
            "observed_packet_classification": observed,
            "status": status,
            "matched": status == "matched",
        })
    status_counts = {
        status: sum(item["status"] == status for item in results)
        for status in ("matched", "missing", "mismatched", "ambiguous")
    }
    return {
        "observation_count": len(results),
        "matched_count": status_counts["matched"],
        "unmatched_count": len(results) - status_counts["matched"],
        "status_counts": status_counts,
        "unused_flow_count": len(flows) - len(consumed),
        "correlations": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Correlate socket JSON with sanitized tcpdump text")
    parser.add_argument("socket_json")
    parser.add_argument("tcpdump_text")
    args = parser.parse_args(argv)
    try:
        with open(args.socket_json, encoding="utf-8") as stream:
            report = json.load(stream)
        with open(args.tcpdump_text, encoding="utf-8") as stream:
            flows = classify_flows(parse_tcpdump(stream.read()))
        result = correlate(report, flows)
    except (json.JSONDecodeError, ValueError) as error:
        parser.error(f"invalid evidence input: {error}")
    print(json.dumps(result, indent=2))
    if result["unmatched_count"]:
        raise SystemExit(f"{result['unmatched_count']} socket observation(s) were not uniquely verified")


if __name__ == "__main__":
    main()
