# Socket-to-packet correlation

## Evidence model

This case study keeps three levels separate:

- **Observed:** a socket result or a packet event present in the supplied input.
- **Inferred:** a narrow explanation consistent with correlated socket and packet evidence.
- **Not established:** a cause or generalization the experiment cannot determine.

| Application observation | Packet evidence | Supported conclusion | Not established |
| --- | --- | --- | --- |
| `connect()` returns successfully during the listening phase | `SYN` → `SYN-ACK` → `ACK` for the same loopback flow | The capture shows a completed handshake for the successful connection | Internet latency, remote reachability, or service health beyond `connect()` |
| `connect()` raises `ECONNREFUSED` during the closed phase | `SYN` → `RST` or `RST-ACK` for the same loopback flow | The refusal is consistent with an immediate reset from a port that was not listening | Firewall policy, packet loss, routing failure, or Wi-Fi failure |
| `connect()` succeeds and `recv(1)` times out | Completed handshake and zero captured payload bytes in the [January run](same-run-loopback.md) | The socket connected and the read expired without a byte | Why an arbitrary peer would be silent, or exactly when the read expired on the packet clock |
| `connect()` succeeds after the response budget is exhausted, before `recv()` starts | `SYN` → `SYN-ACK` → `ACK` for the same loopback flow | TCP establishment completed; the response read was not attempted | Whether an application byte would have arrived during a read |
| `connect()` succeeds, then the response read returns a socket error | `SYN` → `SYN-ACK` → `ACK` for the same loopback flow | TCP establishment completed; the application read then reported an errno | A reset packet or its cause unless that packet is present in the capture |
| First-attempt elapsed time differs from later attempts | No fixture event explains process scheduling or setup cost | The measured interval differed in that run | A TCP performance regression or a cause for the difference |

`errno` is the application-visible outcome, not packet evidence. On loopback, an immediate
`ECONNREFUSED` commonly corresponds to a reset, but the relationship should be checked with a
capture from the same run before claiming that packet sequence as observed.
An errno from a response read is recorded separately from connect errno. The correlation still
expects the handshake for a successful `connect()`; it does not infer a reset flag from the read
error. Response reports now include `response_error_count`, and each response observation includes
nullable `response_errno_number` and `response_errno_name` fields. Consumers of the JSON report must
also account for `response_elapsed_ms`. Connection and response durations are measured directly
with a monotonic clock, not derived by subtracting rounded values. A failed connection has no
response duration because no response read was attempted.
A connected observation can also have `response_outcome: "not_attempted"` and a null response
duration when its shared deadline expires before the read starts. This differs from a read that
actually times out; it does not increase `response_timeout_count`. The packet correlation still
expects a handshake because the connection completed, while making no claim about a response wait.
The correlator rejects a response report whose connect and response durations exceed its total
elapsed duration, allowing 0.001 ms for independent rounding to three decimal places. Consistent
timing fields are an input integrity check; they do not establish a packet-level cause.

## Fixture-based verification

The files under `tests/fixtures/` are minimal, sanitized parser inputs. They contain only
`127.0.0.1` and illustrative ports. They verify that the parser recognizes a handshake and a
refusal sequence; they are not presented as a newly captured trace from a user's machine.
The numeric ACK fixtures use absolute TCP sequence values. A new capture used for strict ACK
validation needs `tcpdump -S`: default relative numbering can print the final handshake ACK as
`ack 1` while the SYN-ACK sequence is shown as an absolute value. A numeric mismatch from
mixed numbering is a capture-format limitation, not evidence that the network sent a bad ACK.

```bash
python3 packet_evidence.py tests/fixtures/listening.txt
python3 packet_evidence.py tests/fixtures/closed.txt
```

## Real-capture boundary

A user must run and review a real capture separately. Correlation requires the application output
and filtered packet text from the same run, including the destination port and enough packet lines
to distinguish the listening and closed phases. Loopback timing does not represent Internet
latency, and this small experiment is not a benchmark.

## User-observed macOS evidence

On December 7, 2026, the user supplied two socket outputs and the corresponding filtered `lo0`
packet headers for local port `43871`. In both runs, the listening phase reported `connected` and
the closed phase reported `errno 61` (`ECONNREFUSED`). The packet headers showed these independent
flows:

| Run | Listening flow | Closed flow |
| --- | --- | --- |
| 09:28:58 | client `65019`: `SYN` → `SYN-ACK` → `ACK` | client `65020`: `SYN` → `RST-ACK` |
| 09:29:07 | client `65029`: `SYN` → `SYN-ACK` → `ACK` | client `65030`: `SYN` → `RST-ACK` |

For these December runs the repository stores only [sanitized packet headers](evidence/macos-loopback-2026-12-07.txt).
Sequence numbers, TCP options, terminal identity, and unrelated output were removed. These two runs
support the socket-to-packet correlation for this macOS loopback experiment. They do not establish
a firewall, Wi-Fi, routing, or packet-loss cause, and their one-sample timings are not a benchmark.
The user-supplied capture used tcpdump's default numbering and does not support retrospective
numeric ACK validation. Its sanitized flags and direction remain the evidence described above.

The evidence can be checked reproducibly with an explicit invariant:

```bash
python3 packet_evidence.py docs/evidence/macos-loopback-2026-12-07.txt \
  --expect-handshakes 2 --expect-refusals 2
```

This verifies flow count, flag order, and packet direction. It does not turn the capture into proof
of causes outside the loopback experiment.

The [January 2027 case study](same-run-loopback.md) pairs two socket reports with one
separate capture made with absolute TCP numbering. Its public replay translates both
ends of each sequence comparison consistently. It adds no metadata to the December records.

## Strict directional correlation for future runs

New socket observations include `source_port`, allowing a verifier to join each application result
to packet evidence using this directional identity:

```text
source IP + source port + destination IP + destination port + expected packet outcome
```

Both IP addresses are fixed to `127.0.0.1` in this lab. The expected outcome is `handshake` for
`connected` and `refusal` for `ECONNREFUSED`. Phase is checked against the socket report section but
is not treated as a packet field because sanitized `tcpdump` text does not carry a phase label.
The refusal label is accepted only with the Darwin or Linux ECONNREFUSED number produced by this
lab; a contradictory pair invalidates the application report before correlation. This consistency
check does not identify why a port refused the connection.

```bash
python3 tcp_lab.py --port 43871 --attempts 1 > socket-run.json
python3 evidence_correlation.py socket-run.json sanitized-tcpdump.txt
```

The application-response-timeout report uses the same directional identity. A
`connect_outcome` of `connected` expects a completed handshake even when `response_outcome` is
`timeout`. That match supports that TCP establishment completed before the application read expired;
it does not establish why no application byte arrived within the configured interval.

Source port alone is not a sufficient identity: the same port can appear with another destination,
an old capture can contain a previous flow, and a tuple can be reused. A repeated SYN is retained in
the active candidate only when its direction and present sequence number exactly match the initial
SYN before any response. A different or unavailable sequence number starts a separate candidate.
An adjacent SYN-ACK retransmission is part of that candidate only when its direction, sequence, and
acknowledgement metadata exactly match the first SYN-ACK. Otherwise the handshake remains
unclassified instead of discarding the conflicting packet record.
Multiple candidates for one directional identity are `ambiguous`; the verifier does not silently
select the first. A candidate flow is consumed at most once.
The producer retries an ephemeral source port that collides with the destination port. The verifier
rejects such a report, and the packet parser rejects identical endpoints before classification.
A self-directed tuple cannot establish which side sent a reply in this two-endpoint experiment.

The verifier reports `matched`, `missing`, `mismatched`, or `ambiguous` for each observation. Missing
means the capture does not contain enough evidence; it does not establish timeout, firewall policy,
or packet loss. Ambiguous means the evidence cannot identify one unique candidate.

A `mismatched` observation has one attributed flow but no verified match.
Inspect `mismatch_reason` before treating this result as a contradiction.

- `no_packet_expectation` means the socket error lacks a supported mapping.
  This takes precedence even if the flow is unclassified.
- `unclassified_flow` means a mapping exists but the packet exchange is inconclusive.
- `classification_conflict` means two supported classes disagree.

All three fail closure. Other statuses carry a null reason.

When several flows share an identity, `ambiguity_reason` is `multiple_candidate_flows`.
With just one flow and several socket observations, every competing observation is `ambiguous`.
The reason `multiple_socket_observations` replaces `flow_already_consumed`. Report order cannot
establish which attempt produced the packets. The flow and its ACK evidence remain in
`unused_packet_flows`. With no candidate, each observation remains `missing`.

When one candidate is unique, `packet_event_line_numbers` points back to the exact sanitized
`tcpdump` records used for its packet classification. A `mismatched` result keeps those references so
the conflict can be inspected. `missing` and `ambiguous` results return an empty list rather than
claiming that any one packet sequence is the evidence. These line numbers are audit references, not
proof that the socket report and capture share a clock or execution provenance.

Correlation carries the selected flow's ACK evidence strength into
`packet_ack_validation_type` and `packet_ack_validation`. This prevents a `matched` result based on
sanitized flags and direction from being mistaken for a numerically validated sequence. Missing or
ambiguous results use null values because the correlator has no unique packet flow to attribute.
These fields do not change evidence-set closure: `evidence_complete` means all observations and
flows correlate uniquely, not that every optional packet field was retained.

For automation, `ack_validation_counts` aggregates `validated`, `mismatched`, `unavailable`,
`not_applicable`, and `unattributed` correlation outcomes. `ack_validation_complete` additionally
requires a closed evidence set with no mismatched, unavailable, or unattributed observation. A plain
RST is `not_applicable` because no acknowledgement field exists and does not by itself make this
flag false. The separate closure and ACK-completeness flags prevent either property from standing in
for the other.

The CLI keeps ACK completeness as an opt-in enforcement policy. `--require-ack-validation` exits
non-zero when the evidence set is closed but numerical ACK validation is incomplete. Without the
flag, the command preserves flags-and-direction workflows and reports the weaker status in JSON.
Correlation closure is evaluated before strict ACK enforcement, keeping missing or ambiguous flows
distinct from sanitized-away sequence metadata.

Correlation also enforces evidence-set closure. A successful result requires every observation to
be `matched` and every parsed flow to be consumed exactly once. Packet flows with another source or
destination remain unused rather than being attached to the nearest observation. Any unused flow
makes `evidence_complete` false and causes the command to exit non-zero. This is useful for detecting
captures that include another run, stale traffic, or an orphan sequence.

`unused_packet_flows` makes that closure failure inspectable. Each entry reports its parser
classification, directional endpoints when a SYN established them, and exact sanitized input line
numbers. An orphan sequence can have null endpoints because assigning direction without an opening
SYN would exceed the evidence. The list locates unused evidence; it does not explain why it exists.

Closure is an internal consistency property, not provenance. Two separately created files could
still contain a compatible directional tuple. The repository therefore does not claim that closure
cryptographically proves both inputs came from one execution.

Malformed packet-like fixture lines, unsupported composite TCP flag tokens, conflicting
classifications, invalid ports, and non-loopback reports fail closed. A flag token is never accepted
solely because it contains `S`, `F`, or `R`. The output retains `matched_count` and `unmatched_count`
and adds per-status counts, directional endpoint fields, unused-flow count, and `evidence_complete`.
Flow output now separates reused tuples and includes initiator/responder fields; consumers of the
earlier flow schema must account for this.

Accepted packet records are anchored to one complete tcpdump line with a time-of-day or full-date
timestamp followed by exactly one `IP` packet marker and direction separator. Repeated framing is
invalid evidence because endpoints and flags could otherwise come from different fragments. The
parser extracts numeric `seq` and `ack` fields only to verify FIN
lifecycle closure; other tcpdump fields after the flag token remain outside the evidence model.
Both values must fit the TCP 32-bit sequence space. If FIN sequence metadata is absent, the parser
does not infer acknowledgement from direction alone. This validates the narrow text format, not the
provenance or authenticity of the capture.

The same sequence boundary applies to refusal classification when metadata is available. A
directional `RST-ACK` with numeric fields must acknowledge the initiating SYN sequence plus one,
including 32-bit wrap; a conflict leaves that sequence `unclassified`. Flow output records
`reset_ack_validation` as `validated`, `mismatched`, `unavailable`, or `not_applicable`, so sanitized
evidence with removed sequence numbers remains explicitly weaker instead of being described as
numerically checked. A plain directional `RST` has no acknowledgement field to validate and remains
within the narrow refusal model. Neither reset form establishes why the target rejected the
connection.

Handshake flow output applies the same evidence-strength model through
`handshake_ack_validation`. `validated` requires the server SYN-ACK to acknowledge the client SYN
and the final client ACK to acknowledge the server SYN, including sequence wrap. A numeric conflict
makes the flow `unclassified` even if the other pair is incomplete. Without a conflict,
incomplete metadata yields `unavailable` and retains only
the flags-and-direction handshake conclusion. This field checks packet consistency, not whether the
capture is complete or authentic.

The standalone parser summarizes these states in `ack_validation_counts` and
`ack_validation_complete`. Its optional `--require-ack-validation` policy rejects unavailable or
mismatched ACK metadata, any unclassified flow, and an empty evidence set. Default parsing remains
non-strict so a deliberately minimized capture can still support flags-and-direction analysis while
reporting that stronger numerical validation is incomplete.

Within one input, timestamps must use either the time-of-day form or the full-date form consistently
and must be non-decreasing. Ordering uses all printed fractional digits and ignores trailing zeros.
Equal timestamps remain valid because capture resolution can be coarser
than packet arrival order. A backward timestamp fails closed instead of allowing pasted or reordered
records to create a sequence whose textual order conflicts with its capture time. This check does
not align packet time with the application's monotonic clock.

If a connect exception supplies no errno, both experiments record a null errno number with
the name `UNKNOWN`. This pair preserves an application error without predicting a packet
classification or identifying a timeout. A named connect error still requires a positive number.

The socket JSON is also treated as untrusted evidence input. Correlation requires the exact current
top-level, parameter, and observation field sets. Attempt counts must agree with both phase lists;
indexes must be sequential; phase labels must match their containing section; elapsed values must be
finite and non-negative; and outcome/errno fields must be internally consistent. The `listening` and
`closed` summary objects are not correlation keys, but each must exactly equal a fresh summary of its
phase observations. This rejects internally contradictory application evidence before packet
matching.

This strict validation means older or independently edited socket JSON can be rejected even when it
contains some familiar fields. Generate a fresh report with the current `tcp_lab.py` rather than
adding guessed defaults. Validation establishes structural consistency only; it does not prove that
the report and capture came from the same execution.
Both evidence files are bounded to 256 KiB and decoded as strict UTF-8 before their schema-specific
parsers run. This resource boundary prevents an accidentally large local file from being loaded in
full and keeps decoding failures separate from packet or socket conclusions.
Socket report decoding also rejects duplicate object keys and non-standard numeric constants. This
prevents last-write-wins parsing from changing an observation's meaning, while excessive nesting is
reported as invalid evidence rather than an internal traceback.
Earlier supplied socket JSON did not contain source ports, so this exact join applies only to new
runs. The older evidence remains correlated by run order and distinct packet flows, as documented
above.

Test fixtures are synthetic, sanitized inputs used to protect invariants. They are not described as
new packet captures. Remaining limits include clock-domain alignment, truncated capture, dropped
packets, retransmission ambiguity, NAT outside this loopback scope, and OS-specific TCP behavior.

## Which attempts reached the read?

For response reports, `read_summary.attempted` counts calls that produced
`received`, `closed`, `timeout` or `error`. These counts appear under
`read_summary.outcomes`. Add `skipped_after_connect` and `connect_failed`
to the attempted count to recover the observation count. If attempted is
zero, a timeout fraction among reads is undefined. Missing packets do
not remove socket observations from these counts.
