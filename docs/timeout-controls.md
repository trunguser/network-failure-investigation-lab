# Can a handshake identify a read timeout?

Run this example from the repository root. It uses the same three synthetic
packet headers each time. Only the alternative socket histories change.

```sh
python3 - <<'PY'
from pathlib import Path
from evidence_correlation import correlate, evaluate_policy, load_socket_report
from packet_evidence import classify_flows, parse_tcpdump

fixtures = Path("tests/fixtures")
flows = classify_flows(parse_tcpdump((fixtures / "listening.txt").read_text()))
source = (fixtures / "read-timeout.json").read_text()
for outcome, connect_ms, read_ms, total_ms in (
    ("timeout", 0.1, 99.9, 100.0),
    ("closed", 0.1, 0.4, 0.5),
    ("not_attempted", 100.1, None, 100.1),
):
    report = load_socket_report(source)
    report["response_timeout_count"] = int(outcome == "timeout")
    report["observations"][0].update(
        response_outcome=outcome, connect_elapsed_ms=connect_ms,
        response_elapsed_ms=read_ms, elapsed_ms=total_ms,
    )
    assert report["observations"][0]["response_bytes"] == 0
    result = correlate(report, flows)
    row = result["correlations"][0]
    print(row["application_response_outcome"], row["packet_ack_validation"],
          evaluate_policy(result, require_ack_validation=True)["passed"])
PY
```

Expected output

```text
timeout validated True
closed validated True
not_attempted validated True
```

All three reports record zero response bytes. In the first, a read timed
out. In the second, the read returned EOF. In the third, connect used the
shared budget and the client skipped the read. Its duration is null.

The fixture ends at the handshake ACK. It contains no evidence about a
later FIN, payload or application deadline. A passing policy accounts for
the supplied flows and validates the opening ACKs. It cannot establish
capture completeness, a read timeout, packet loss or server failure.
These are synthetic alternatives, not three measurements of one socket.

## Check that the timeout scenario occurred

From the repository root, run

~~~sh
python3 evidence_correlation.py tests/fixtures/read-timeout.json tests/fixtures/listening.txt --require-read-timeout --require-ack-validation
~~~

The first option requires at least one socket-reported read timeout across
the supplied reports. EOF, a skipped read, a read error or a connect-only
report cannot satisfy it alone. A missing timeout adds the policy failure
code read_timeout_not_observed and causes a nonzero exit. Packet closure
and ACK checks remain independent. A passing check cannot explain why the
read timed out.
