"""Correlate structured socket observations with parsed loopback TCP flows."""

import argparse
from fractions import Fraction
from collections import Counter
import json
import math
import re

from evidence_io import read_evidence_text
from packet_evidence import classify_flows, flow_ack_validation, parse_tcpdump
from tcp_lab import (
    MAX_ATTEMPTS,
    MAX_RESPONSE_EXPERIMENT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    summarize,
)


REPORT_KEYS = {"experiment", "parameters", "listening", "closed", "observations"}
PARAMETER_KEYS = {"target", "port", "attempts_per_phase", "timeout_seconds"}
OBSERVATION_KEYS = {
    "phase",
    "attempt_index",
    "source_port",
    "outcome",
    "errno_number",
    "errno_name",
    "elapsed_ms",
}
RESPONSE_REPORT_KEYS = {
    "experiment",
    "parameters",
    "connect_success_count",
    "response_timeout_count",
    "response_error_count",
    "observations",
}
RESPONSE_PARAMETER_KEYS = {"target", "port", "attempts", "timeout_seconds"}
RESPONSE_OBSERVATION_KEYS = {
    "attempt_index",
    "source_port",
    "connect_outcome",
    "connect_errno_number",
    "connect_errno_name",
    "response_outcome",
    "response_errno_number",
    "response_errno_name",
    "response_elapsed_ms",
    "response_bytes",
    "connect_elapsed_ms",
    "elapsed_ms",
}
ECONNREFUSED_NUMBERS = {61, 111}


def validate_errno_evidence(number, name, label):
    if name != "UNKNOWN" and not re.fullmatch(r"E[A-Z0-9_]+", name):
        raise ValueError(f"{label} has an invalid symbolic errno name")
    if name == "ECONNREFUSED" and number not in ECONNREFUSED_NUMBERS:
        raise ValueError(f"{label} has inconsistent ECONNREFUSED metadata")


def _validate_connect_error(number, name, label):
    if number is None and name == "UNKNOWN":
        return
    if type(number) is not int or number <= 0:
        raise ValueError(f"{label} requires a positive errno number")
    if not isinstance(name, str) or not name:
        raise ValueError(f"{label} requires an errno name")
    validate_errno_evidence(number, name, label)


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("socket report contains duplicate object keys")
        result[key] = value
    return result


def _reject_nonstandard_constant(_value):
    raise ValueError("socket report contains a non-standard JSON constant")


def _validate_json_nesting(text, maximum_depth=64):
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > maximum_depth:
                raise ValueError("socket report exceeds the supported nesting depth")
        elif character in "]}":
            depth -= 1


def _parse_measurement(token):
    value = float(token)
    mantissa = token.lower().split("e", 1)[0]
    if not math.isfinite(value) or (
        value == 0 and any(digit in "123456789" for digit in mantissa)
    ):
        raise ValueError("socket report contains an out-of-range decimal")
    return value


def load_socket_report(text):
    _validate_json_nesting(text)
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
            parse_float=_parse_measurement,
        )
    except json.JSONDecodeError as error:
        raise ValueError(
            f"socket report is not valid strict JSON at line {error.lineno}, "
            f"column {error.colno}"
        ) from error
    except RecursionError as error:
        raise ValueError("socket report exceeds the supported nesting depth") from error


def validate_socket_report(report):
    if not isinstance(report, dict):
        raise ValueError("socket report has an unsupported top-level schema")
    if report.get("experiment") == "tcp-loopback-application-response-timeout":
        return validate_response_report(report)
    return validate_connect_report(report)


def _connect_summary_matches(summary, observations):
    if summary != summarize(observations):
        return False
    # Python equality alone accepts True and 1.0 as the integer count 1.
    counts = [
        summary["sample_count"],
        summary["success_count"],
        summary["error_count"],
        *summary["errno_distribution"].values(),
        *(item["sample_count"] for item in summary["timing_by_outcome"].values()),
    ]
    return all(type(count) is int for count in counts)


def _summary_difference(actual, expected, path="summary"):
    """Locate one mismatch without printing imported keys or values."""
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return path
    for key, value in expected.items():
        field = f"{path}.{key}"
        if key not in actual:
            return field
        item = actual[key]
        if key == "errno_distribution":
            if item != value or any(type(count) is not int for count in item.values()):
                return field
        elif isinstance(value, dict):
            difference = _summary_difference(item, value, field)
            if difference:
                return difference
        elif item != value or (key.endswith("_count") and type(item) is not int):
            return field
    return path if actual.keys() != expected.keys() else None


def validate_connect_report(report):
    if not isinstance(report, dict) or set(report) != REPORT_KEYS:
        raise ValueError("socket report has an unsupported top-level schema")
    if report["experiment"] != "tcp-loopback-open-vs-closed":
        raise ValueError("socket report has an unsupported experiment")
    parameters = report["parameters"]
    if not isinstance(parameters, dict) or set(parameters) != PARAMETER_KEYS:
        raise ValueError("socket report has an unsupported parameter schema")
    if parameters["target"] != "127.0.0.1":
        raise ValueError("correlation accepts loopback socket reports only")
    if type(parameters["port"]) is not int or not 1 <= parameters["port"] <= 65535:
        raise ValueError("socket report must contain a valid destination port")
    attempts = parameters["attempts_per_phase"]
    if type(attempts) is not int or not 1 <= attempts <= MAX_ATTEMPTS:
        raise ValueError("socket report attempt count is outside experiment bounds")
    timeout = parameters["timeout_seconds"]
    if (
        type(timeout) not in (int, float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError("socket report timeout is outside experiment bounds")
    if not isinstance(report["observations"], dict) or set(report["observations"]) != {"listening", "closed"}:
        raise ValueError("socket report must contain listening and closed observations")
    for phase in ("listening", "closed"):
        observations = report["observations"][phase]
        if not isinstance(observations, list) or len(observations) != attempts:
            raise ValueError(f"socket report {phase} observation count does not match parameters")
        for position, observation in enumerate(observations, start=1):
            try:
                validate_observation(observation, phase, parameters["port"])
            except ValueError as error:
                raise ValueError(f"socket report {phase} observation {position}: {error}") from error
            if observation["attempt_index"] != position:
                raise ValueError(f"socket report {phase} attempt indexes are not sequential at position {position}")
        if not _connect_summary_matches(report[phase], observations):
            field = _summary_difference(report[phase], summarize(observations)) or "summary"
            raise ValueError(
                f"socket report {phase} summary does not match observations at {field}"
            )
    return [
        (phase, observation)
        for phase in ("listening", "closed")
        for observation in report["observations"][phase]
    ]


def validate_response_report(report):
    if set(report) != RESPONSE_REPORT_KEYS:
        raise ValueError("response report has an unsupported top-level schema")
    parameters = report["parameters"]
    if not isinstance(parameters, dict) or set(parameters) != RESPONSE_PARAMETER_KEYS:
        raise ValueError("response report has an unsupported parameter schema")
    if parameters["target"] != "127.0.0.1":
        raise ValueError("correlation accepts loopback socket reports only")
    if type(parameters["port"]) is not int or not 1 <= parameters["port"] <= 65535:
        raise ValueError("response report must contain a valid destination port")
    attempts = parameters["attempts"]
    if type(attempts) is not int or not 1 <= attempts <= MAX_ATTEMPTS:
        raise ValueError("response report attempt count is outside experiment bounds")
    timeout = parameters["timeout_seconds"]
    if (
        type(timeout) not in (int, float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError("response report timeout is outside experiment bounds")
    if attempts * timeout > MAX_RESPONSE_EXPERIMENT_SECONDS:
        raise ValueError("response report total wait is outside experiment bounds")
    observations = report["observations"]
    if not isinstance(observations, list) or len(observations) != attempts:
        raise ValueError("response observation count does not match parameters")
    for position, observation in enumerate(observations, start=1):
        try:
            validate_response_observation(observation, parameters["port"])
        except ValueError as error:
            raise ValueError(f"response observation {position}: {error}") from error
        if observation["attempt_index"] != position:
            raise ValueError(f"response attempt indexes are not sequential at position {position}")
    if (
        type(report["connect_success_count"]) is not int
        or not 0 <= report["connect_success_count"] <= attempts
        or type(report["response_timeout_count"]) is not int
        or not 0 <= report["response_timeout_count"] <= attempts
        or type(report["response_error_count"]) is not int
        or not 0 <= report["response_error_count"] <= attempts
    ):
        raise ValueError("response report has invalid aggregate counts")
    if report["connect_success_count"] != sum(
        item["connect_outcome"] == "connected" for item in observations
    ):
        raise ValueError("response connect count does not match observations")
    if report["response_timeout_count"] != sum(
        item["response_outcome"] == "timeout" for item in observations
    ):
        raise ValueError("response timeout count does not match observations")
    if report["response_error_count"] != sum(
        item["response_outcome"] == "error" for item in observations
    ):
        raise ValueError("response error count does not match observations")
    return [("application_response", observation) for observation in observations]


def validate_response_observation(observation, destination_port):
    if not isinstance(observation, dict) or set(observation) != RESPONSE_OBSERVATION_KEYS:
        raise ValueError("response observation has an unsupported schema")
    if type(observation["attempt_index"]) is not int or observation["attempt_index"] < 1:
        raise ValueError("response observation has an invalid attempt index")
    if type(observation["source_port"]) is not int or not 1 <= observation["source_port"] <= 65535:
        raise ValueError("response observation has an invalid source port")
    if observation["source_port"] == destination_port:
        raise ValueError("response observation requires distinct directional endpoints")
    if observation["connect_outcome"] not in ("connected", "error"):
        raise ValueError("response observation has an unsupported connect outcome")
    if type(observation["response_outcome"]) is not str:
        raise ValueError("response observation has an invalid response outcome")
    connect_elapsed = observation["connect_elapsed_ms"]
    response_elapsed = observation["response_elapsed_ms"]
    elapsed = observation["elapsed_ms"]
    if (
        type(connect_elapsed) not in (int, float)
        or not math.isfinite(connect_elapsed)
        or connect_elapsed < 0
        or (
            observation["connect_outcome"] == "connected"
            and observation["response_outcome"] != "not_attempted"
            and (
                type(response_elapsed) not in (int, float)
                or not math.isfinite(response_elapsed)
                or response_elapsed < 0
            )
        )
        or (
            observation["connect_outcome"] == "connected"
            and observation["response_outcome"] == "not_attempted"
            and response_elapsed is not None
        )
        or (observation["connect_outcome"] == "error" and response_elapsed is not None)
        or type(elapsed) not in (int, float)
        or not math.isfinite(elapsed)
        or elapsed < connect_elapsed
    ):
        raise ValueError("response observation has invalid timing")
    if (
        response_elapsed is not None
        # Compare the displayed decimal values in milliseconds. Binary addition
        # can erase a short read or perturb a one-microsecond rounding gap.
        and Fraction(str(connect_elapsed)) + Fraction(str(response_elapsed))
        > Fraction(str(elapsed)) + Fraction(1, 1000)
    ):
        raise ValueError("response observation stage durations exceed total elapsed time")
    response_bytes = observation["response_bytes"]
    if type(response_bytes) is not int or not 0 <= response_bytes <= 1:
        raise ValueError("response observation has an invalid byte count")
    response_errno_number = observation["response_errno_number"]
    response_errno_name = observation["response_errno_name"]
    if observation["connect_outcome"] == "connected":
        if observation["connect_errno_number"] is not None or observation["connect_errno_name"] is not None:
            raise ValueError("connected response observation cannot contain errno")
        if observation["response_outcome"] not in {"received", "closed", "timeout", "error", "not_attempted"}:
            raise ValueError("connected response observation has an invalid response outcome")
        if observation["response_outcome"] == "error":
            if response_errno_number is not None and (
                type(response_errno_number) is not int or response_errno_number <= 0
            ):
                raise ValueError("response read error has an invalid errno number")
            if not isinstance(response_errno_name, str) or not response_errno_name:
                raise ValueError("response read error requires an errno name")
            validate_errno_evidence(response_errno_number, response_errno_name, "response read error")
            if response_bytes != 0:
                raise ValueError("response read error cannot contain response bytes")
        elif response_errno_number is not None or response_errno_name is not None:
            raise ValueError("non-error response observation cannot contain errno")
        if (observation["response_outcome"] == "received") != (response_bytes > 0):
            raise ValueError("response byte count does not match response outcome")
    else:
        _validate_connect_error(
            observation["connect_errno_number"],
            observation["connect_errno_name"],
            "response connection error",
        )
        if observation["response_outcome"] != "not_attempted" or response_bytes != 0:
            raise ValueError("failed connection cannot contain a response observation")
        if response_errno_number is not None or response_errno_name is not None:
            raise ValueError("unattempted response cannot contain errno")


def validate_observation(observation, phase, destination_port):
    if not isinstance(observation, dict) or set(observation) != OBSERVATION_KEYS:
        raise ValueError("socket observation has an unsupported schema")
    if observation["phase"] != phase:
        raise ValueError("observation phase does not match its report section")
    if type(observation["attempt_index"]) is not int or observation["attempt_index"] < 1:
        raise ValueError("socket observation has an invalid attempt index")
    if type(observation["source_port"]) is not int or not 1 <= observation["source_port"] <= 65535:
        raise ValueError("socket observation has an invalid source port")
    if observation["source_port"] == destination_port:
        raise ValueError("socket observation requires distinct directional endpoints")
    elapsed = observation["elapsed_ms"]
    if type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
        raise ValueError("socket observation has an invalid elapsed time")
    if observation["outcome"] == "connected":
        if observation["errno_number"] is not None or observation["errno_name"] is not None:
            raise ValueError("connected observation cannot contain errno")
    elif observation["outcome"] == "error":
        _validate_connect_error(
            observation["errno_number"],
            observation["errno_name"],
            "socket error observation",
        )
    else:
        raise ValueError("socket observation has an unsupported outcome")


def _mismatch_reason(expected, observed):
    if expected is None:
        return "no_packet_expectation"
    if observed == "unclassified":
        return "unclassified_flow"
    return "classification_conflict"


def expected_classification(observation):
    outcome = observation.get("outcome", observation.get("connect_outcome"))
    errno_name = observation.get("errno_name", observation.get("connect_errno_name"))
    if outcome == "connected":
        return "handshake"
    if outcome == "error" and errno_name == "ECONNREFUSED":
        return "refusal"
    return None


def _read_summary(observations):
    counts = Counter(item["response_outcome"] for _, item in observations)
    failed = sum(item["connect_outcome"] == "error" for _, item in observations)
    return {
        "attempted": len(observations) - counts["not_attempted"],
        "outcomes": {
            name: counts[name] for name in ("received", "closed", "timeout", "error")
        },
        "skipped_after_connect": counts["not_attempted"] - failed,
        "connect_failed": failed,
    }


def correlate(report, flows):
    return correlate_reports([report], flows)


def correlate_reports(reports, flows):
    """Join all observations against one shared pool of directional flows."""
    reports = tuple(reports)
    if not reports:
        raise ValueError("at least one socket report is required")
    observations = []
    response_rows = []
    rows_by_report = []
    for index, report in enumerate(reports, start=1):
        try:
            rows = validate_socket_report(report)
        except ValueError as error:
            if len(reports) == 1:
                raise
            raise ValueError(f"report {index}: {error}") from error
        rows_by_report.append(rows)
        port = report["parameters"]["port"]
        observations.extend((index, port, phase, item) for phase, item in rows)
        if report["experiment"] == "tcp-loopback-application-response-timeout":
            response_rows.extend(rows)

    # Attribution and unused-flow accounting must see the same input.
    flows = tuple(flows)
    # Loopback IPs are fixed. Source ports alone can repeat across destinations.
    claims = Counter((item["source_port"], port) for _, port, _, item in observations)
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
    consumed = set()
    for index, destination_port, phase, observation in observations:
        destination = f"127.0.0.1.{destination_port}"
        source = f"127.0.0.1.{observation['source_port']}"
        candidates = flows_by_identity.get((source, destination), [])
        expected = expected_classification(observation)
        observed = None
        packet_event_line_numbers = []
        packet_event_timestamps = []
        packet_ack_validation_type = None
        packet_ack_validation = None
        ambiguity_reason = None
        if not candidates:
            status = "missing"
        elif len(candidates) > 1:
            status = "ambiguous"
            ambiguity_reason = "multiple_candidate_flows"
        elif claims[observation["source_port"], destination_port] > 1:
            status = "ambiguous"
            ambiguity_reason = "multiple_socket_observations"
        else:
            flow_index, flow = candidates[0]
            observed = flow["classification"]
            consumed.add(flow_index)
            packet_ack_validation_type, packet_ack_validation = flow_ack_validation(flow)
            packet_event_line_numbers = [event["line_number"] for event in flow["events"]]
            packet_event_timestamps = [event.get("timestamp") for event in flow["events"]]
            status = "matched" if expected is not None and expected == observed else "mismatched"
        application_outcome = observation.get(
            "outcome", observation.get("connect_outcome")
        )
        errno_name = observation.get(
            "errno_name", observation.get("connect_errno_name")
        )
        result = {
            "phase": phase,
            "attempt_index": observation["attempt_index"],
            "source_ip": "127.0.0.1",
            "source_port": observation["source_port"],
            "destination_ip": "127.0.0.1",
            "destination_port": destination_port,
            "application_outcome": application_outcome,
            "socket_elapsed_ms": observation["elapsed_ms"],
            "errno_number": observation.get("errno_number", observation.get("connect_errno_number")),
            "errno_name": errno_name,
            "expected_packet_classification": expected,
            "observed_packet_classification": observed,
            "packet_event_line_numbers": packet_event_line_numbers,
            "packet_event_timestamps": packet_event_timestamps,
            "packet_ack_validation_type": packet_ack_validation_type,
            "packet_ack_validation": packet_ack_validation,
            "status": status,
            "ambiguity_reason": ambiguity_reason,
            "mismatch_reason": (
                _mismatch_reason(expected, observed) if status == "mismatched" else None
            ),
            "matched": status == "matched",
        }
        if len(reports) > 1:
            result["report_index"] = index
        if phase == "application_response":
            result["connect_elapsed_ms"] = observation["connect_elapsed_ms"]
            result["application_response_bytes"] = observation["response_bytes"]
            result["application_response_outcome"] = observation["response_outcome"]
            result["application_response_errno_number"] = observation["response_errno_number"]
            result["application_response_errno_name"] = observation["response_errno_name"]
            result["application_response_elapsed_ms"] = observation["response_elapsed_ms"]
        results.append(result)
    status_counts = {
        status: sum(item["status"] == status for item in results)
        for status in ("matched", "missing", "mismatched", "ambiguous")
    }
    unused_packet_flows = [
        {
            "classification": flow["classification"],
            "initiator": flow.get("initiator"),
            "responder": flow.get("responder"),
            "packet_event_line_numbers": [
                event["line_number"] for event in flow["events"]
            ],
            "packet_ack_validation_type": flow_ack_validation(flow)[0],
            "packet_ack_validation": flow_ack_validation(flow)[1],
        }
        for flow_index, flow in enumerate(flows)
        if flow_index not in consumed
    ]
    unused_flow_count = len(unused_packet_flows)
    ack_validation_counts = {
        validation: sum(
            (item["packet_ack_validation"] or "unattributed") == validation
            for item in results
        )
        for validation in (
            "validated",
            "mismatched",
            "unavailable",
            "not_applicable",
            "unattributed",
        )
    }
    evidence_complete = status_counts["matched"] == len(results) and unused_flow_count == 0
    ack_validation_complete = evidence_complete and all(
        ack_validation_counts[validation] == 0
        for validation in ("mismatched", "unavailable", "unattributed")
    )
    summary = {
        "observation_count": len(results),
        "matched_count": status_counts["matched"],
        "unmatched_count": len(results) - status_counts["matched"],
        "status_counts": status_counts,
        "unused_flow_count": unused_flow_count,
        "unused_packet_flows": unused_packet_flows,
        "ack_validation_counts": ack_validation_counts,
        "ack_validation_complete": ack_validation_complete,
        "evidence_complete": evidence_complete,
        "correlations": results,
    }
    if len(reports) > 1:
        breakdown = []
        offset = 0
        for index, rows in enumerate(rows_by_report, start=1):
            # Results follow validated input order. Count after shared attribution.
            counts = Counter(row["status"] for row in results[offset:offset + len(rows)])
            offset += len(rows)
            item = {
                "report_index": index,
                "experiment": reports[index - 1]["experiment"],
                "observation_count": len(rows),
                "status_counts": {key: counts[key] for key in status_counts},
            }
            if rows[0][0] == "application_response":
                item["read_summary"] = _read_summary(rows)
            breakdown.append(item)
        summary["report_summaries"] = breakdown
    if response_rows:
        summary["read_summary"] = _read_summary(response_rows)
    return summary


def evaluate_policy(result, require_ack_validation=False):
    failures = []
    if not result["evidence_complete"]:
        failures.append({
            "code": "evidence_set_not_closed",
            "details": {
                "unmatched_observation_count": result["unmatched_count"],
                "unused_packet_flow_count": result["unused_flow_count"],
            },
        })
    if require_ack_validation and not result["ack_validation_complete"]:
        failures.append({
            "code": "ack_validation_incomplete",
            "details": {"ack_validation_counts": result["ack_validation_counts"]},
        })
    return {
        "passed": not failures,
        "requirements": {
            "evidence_set_closed": True,
            "ack_validation_required": require_ack_validation,
        },
        "failures": failures,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Correlate socket JSON with sanitized tcpdump text")
    parser.add_argument(
        "--companion-report", action="append", default=[], metavar="JSON",
        help="include one additional socket report from the same run",
    )
    parser.add_argument("socket_json")
    parser.add_argument("tcpdump_text")
    parser.add_argument("--require-ack-validation", action="store_true")
    parser.add_argument(
        "--records-only", action="store_true",
        help="require packet records and reject unrecognized non-comment lines",
    )
    args = parser.parse_args(argv)
    try:
        if len(args.companion_report) > 1:
            raise ValueError("only one companion report is supported")
        reports = [load_socket_report(read_evidence_text(args.socket_json, "socket report"))]
        if args.companion_report:
            text = read_evidence_text(args.companion_report[0], "companion report")
            try:
                reports.append(load_socket_report(text))
            except ValueError as error:
                raise ValueError(f"companion report: {error}") from error
        flows = classify_flows(
            parse_tcpdump(
                read_evidence_text(args.tcpdump_text, "packet evidence"), records_only=args.records_only,
            )
        )
        result = correlate_reports(reports, flows)
    except ValueError as error:
        parser.error(f"invalid evidence input: {error}")
    policy = evaluate_policy(result, args.require_ack_validation)
    result["policy"] = policy
    print(json.dumps(result, indent=2))
    failures = {failure["code"]: failure for failure in policy["failures"]}
    if "evidence_set_not_closed" in failures:
        raise SystemExit(
            "evidence set is not closed: "
            f"{result['unmatched_count']} unverified observation(s), "
            f"{result['unused_flow_count']} unused packet flow(s)"
        )
    if "ack_validation_incomplete" in failures:
        counts = result["ack_validation_counts"]
        raise SystemExit(
            "ACK validation is incomplete: "
            f"{counts['unavailable']} unavailable, "
            f"{counts['mismatched']} mismatched, "
            f"{counts['unattributed']} unattributed observation(s)"
        )


if __name__ == "__main__":
    main()
