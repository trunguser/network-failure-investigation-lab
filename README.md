# Network Failure Investigation Lab

A controlled case study that relates Python `connect()` outcomes on `127.0.0.1` to TCP packet
events on loopback. It is not a network scanner, production service, or performance benchmark.

## Research question

When the same loopback TCP port moves from listening to closed, what does the socket API observe,
which TCP flags explain those outcomes, and which causes remain unproven?

## Same-run case study

[Why did a read time out after a successful handshake?](docs/same-run-loopback.md)
On January 2, 2027, a macOS loopback run paired three socket observations with
18 packets. Two connections completed the handshake. Only one attempted a read,
which timed out while the server held the socket open without sending data.
The attempt against the closed listener received a reset acknowledging its SYN.

The case study includes two sanitized socket reports, a single packet timeline
and [offline replay commands](docs/same-run-loopback.md#replay-without-a-listener-or-capture-privileges).
All three flows passed numeric ACK checks. The packet timeline shows when the
client closed, while the socket report identifies which operation timed out.

[Replay three alternative read outcomes against one synthetic handshake](docs/timeout-controls.md)
to see why ACK validation alone cannot identify a read timeout.

## Experiment boundary

- IPv4 loopback only; the target is fixed at `127.0.0.1`.
- The listener uses an OS-selected port unless `--port` supplies a controlled local port.
- The listening phase is followed by a closed phase on the same port.
- Attempts are limited to 1–100 per phase and the per-connect timeout must be finite, positive, and
  no greater than 10 seconds. These bounds prevent an accidental unbounded local experiment; they
  do not make the sample a benchmark.
- Each observation records phase, attempt index, source port, outcome, numeric and symbolic errno,
  and elapsed time.
- Timing statistics are separated by outcome so failed connections are never reported as successful latency.

Run the socket experiment:

```bash
python3 tcp_lab.py --attempts 8
```

To isolate a later application-layer deadline from TCP connection setup, run a loopback server that
accepts each connection but deliberately sends no bytes:

```bash
python3 tcp_lab.py --experiment response-timeout --attempts 3 --timeout 0.1
```

That experiment records `connect_outcome` and `response_outcome` separately, along with measured
`connect_elapsed_ms` and `response_elapsed_ms` stages. Response duration is measured directly with a
monotonic clock rather than calculated by subtracting rounded totals. A failed connect has a null
response duration because the response stage was not entered. Its expected result is a successful
TCP connection followed by an application response timeout. A socket error during the
response read is retained as `response_outcome: "error"` with its errno metadata; it does not discard
the completed connection observation. It does not simulate packet loss or identify why a real service
failed to respond. Because attempts run sequentially, their count
multiplied by the timeout may not exceed 10 seconds; invalid combinations fail before socket setup.

If connection setup exhausts the shared deadline before a response read begins, the observation
keeps `connect_outcome: "connected"` but records `response_outcome: "not_attempted"` and a null
`response_elapsed_ms`. It is excluded from `response_timeout_count`; the CLI reports that the
response-timeout hypothesis differed from this run. This is a report schema change for consumers
that previously assumed every connected observation entered the response-read stage.

The summary reports sample, success, and error counts; errno distribution; and median, minimum,
and maximum elapsed time within each outcome type. Eight attempts are useful for classifying the
outcome in this lab, but the sample is too small and uncontrolled for benchmarking.

## Check a saved report offline

Run `python3 validate_report.py docs/evidence/macos-2027-01-02/connect.json`
from the repository root. Expect two observations and exit code 0. Substitute
`response.json` in the same directory for the one-observation response case.
An unreadable or inconsistent report exits 2 with a diagnostic on stderr.
The check covers internal consistency only. It cannot verify a handshake,
establish a timeout cause or confirm packet coverage.

For a response report, run
`python3 validate_report.py tests/fixtures/read-timeout.json --read-timings`.
The timeout bucket contains a 99.9 ms read, excluding the 0.1 ms connect.
Each outcome has its own count, minimum, median and maximum in milliseconds.
An empty bucket has null timings. `not_attempted` counts skipped reads,
including failed connections. A timeout measures how long the client waited,
not how long the server would have taken to respond.

## Packet evidence

Both packet CLIs accept `--records-only` for sanitized files. For example,

```sh
python3 evidence_correlation.py tests/fixtures/read-timeout.json tests/fixtures/listening.txt --records-only --require-ack-validation
```

By default, non-packet text such as a capture footer may be ignored even
when ACK validation passes. This option requires at least one recognized
record and rejects unrecognized nonblank lines outside `#` comments with
exit code 2. Existing malformed-packet checks still apply to comments.
Original line numbers include blanks and comments. This checks the supplied
lines only. It cannot detect records omitted before the file was saved.

The narrow parser accepts sanitized `tcpdump` text and classifies `SYN`, `SYN-ACK`, `ACK`, `FIN`,
`RST`, and `RST-ACK` events:

```bash
python3 packet_evidence.py tests/fixtures/listening.txt
python3 packet_evidence.py tests/fixtures/closed.txt
```

Standalone packet inspection also reports ACK validation strength. For a new capture intended
for numeric ACK validation, run `tcpdump` with `-S` so sequence and acknowledgement numbers
are printed in the same absolute number space. Without `-S`, tcpdump may print a relative
ACK such as `ack 1` after an absolute SYN-ACK sequence; the parser correctly reports a
numeric mismatch, but that mismatch alone does not establish a malformed TCP exchange.
To reject missing sequence
metadata, conflicting acknowledgements, unclassified flows, or an empty evidence set, enable the
opt-in strict policy:

```bash
python3 packet_evidence.py sanitized-tcpdump.txt --require-ack-validation
```

The default parser remains compatible with intentionally minimized evidence and records
`ack_validation_complete: false` instead of failing solely because sequence numbers were removed.

For reviewed evidence, assert the expected number of independent flows:

```bash
python3 packet_evidence.py docs/evidence/macos-loopback-2026-12-07.txt \
  --expect-handshakes 2 --expect-refusals 2
```

The two expectation options must be supplied together; partial count assertions are rejected.
Expectation mode also requires zero `unclassified` flows, so expected counts cannot pass while the
same file contains an unexplained or unasserted packet sequence. The command exits non-zero when a
count differs. A handshake is accepted only when packet direction also matches client `SYN`,
server `SYN-ACK`, and client `ACK`; an incomplete or reversed sequence is reported as
`unclassified`. Each available ACK must cover the opposite SYN when its sequence is known,
including 32-bit wrap. A conflict makes the flow `unclassified` even if the other pair is missing.
`handshake_ack_validation` records `validated`, `mismatched`, `unavailable`, or `not_applicable`, so
captures with removed sequence numbers remain explicitly weaker. When sequence metadata is present,
a `RST-ACK` refusal must acknowledge the
initiating SYN sequence number, including 32-bit sequence wrap; a conflict is `unclassified`.
`reset_ack_validation` distinguishes `validated`, `mismatched`, `unavailable`, and
`not_applicable`, so sanitized evidence with removed sequence numbers does not imply numerical ACK
validation. A plain directional `RST` remains supported because it has no ACK field to validate.

The JSON output includes a `policy` object for automation. `passed` is the combined decision,
`requirements` records the active count and ACK rules, and `failures` contains stable codes with
bounded details. Packet inspection can report `classification_count_mismatch` and
`ack_validation_incomplete` together; callers do not need to infer policy state from human-readable
stderr. A policy failure still returns a non-zero exit status.
Flag tokens are matched exactly against `S`, `S.`, `.`, `F`, `F.`, `R`,
and `R.`. A token containing a familiar letter plus unsupported flags is rejected rather than being
downgraded to a supported event. Each packet record must contain exactly one flags field; duplicate
fields are rejected rather than selecting the first interpretation. Each accepted line also contains
exactly one `IP` packet marker and one direction separator; repeated framing is rejected rather than
combining endpoints from one fragment with flags from another. Packet records must occupy the
complete input line and begin with
the timestamp and `IP` marker emitted by the documented tcpdump command; packet-shaped prose is not
accepted as capture evidence. Timestamps must be valid, use one format throughout the input, and be
non-decreasing at the full fractional precision printed in the capture.
Each packet may contain at most one sequence number and one acknowledgement number. Duplicate TCP
number metadata is rejected instead of selecting one value from ambiguous evidence.
An acknowledgement number is accepted only when the packet flags include ACK. A sanitized record
that claims `ack` metadata with `SYN`, `FIN`, or `RST` alone is internally inconsistent and fails
before flow classification.
Missing sequence metadata remains an explicit unavailable state, but a present `seq` or `ack` token
must contain one decimal value in the TCP sequence space. Ranges, labels, and other malformed values
are rejected rather than silently treated as sanitized-away metadata.

`RST` and `RST-ACK` terminate their candidate flow. A later packet with the same endpoints cannot be
silently attached to the refusal; without a new `SYN`, it remains a separate unclassified sequence.
While a candidate contains only SYN packets, a repeated SYN in the same direction with the same
present sequence number is retained as retransmission evidence in that candidate. A different
sequence number or unavailable sequence metadata starts a separate candidate rather than guessing
that two records represent the same segment.
A repeated SYN-ACK before the final ACK is also retained in the handshake only when its direction,
present sequence number, and present acknowledgement number exactly match the first SYN-ACK.
Conflicting or unavailable retransmission metadata leaves the sequence unclassified rather than
silently treating two records as the same segment.
An orderly flow closes only after both endpoints have sent FIN and the opposite directions have
acknowledged both FIN sequence numbers. A same-direction ACK with the wrong acknowledgement number
does not close the flow, and missing sequence metadata leaves the lifecycle unresolved rather than
guessed. A one-sided FIN remains active because TCP half-close is valid.

Socket reports and sanitized packet text are read as strict UTF-8 with a 256 KiB limit per file.
Oversized, unreadable, or invalidly encoded evidence fails before JSON or packet parsing; error
messages identify the evidence class without echoing file contents.
Socket report JSON also rejects duplicate object keys, `NaN`, infinity values, and excessive nesting
instead of silently changing the evidence meaning or escaping as a traceback.
The phase summaries are recomputed from their observations during correlation. A contradictory
count, errno distribution, or timing statistic invalidates the report before packet matching.

For a new same-run experiment, save the socket JSON and sanitized capture separately, then correlate
them by directional flow identity:

```bash
python3 evidence_correlation.py socket-run.json sanitized-tcpdump.txt
```

For an evidence set that must retain numerically validated handshake and reset acknowledgements,
enable the opt-in strict policy:

```bash
python3 evidence_correlation.py socket-run.json sanitized-tcpdump.txt \
  --require-ack-validation
```

The default command remains suitable for deliberately minimized captures and can succeed with
`ack_validation_complete: false`. Strict mode exits non-zero after printing the correlation JSON
when ACK validation is unavailable, mismatched, or unattributed. Evidence-set closure is checked
first, so a missing or ambiguous flow is still reported as a correlation failure rather than being
masked by the stronger policy.

The correlator accepts both the open-versus-closed report and the application-response-timeout
report. For the latter, a successful connect followed by a response timeout expects packet evidence
of a completed TCP handshake. That match supports “TCP connected before the application wait
expired”; it does not turn the application timeout into TCP loss, firewall drop, or Wi-Fi failure.
A response outcome in an imported socket report must be a supported text value; an array, object,
number, or boolean is rejected as invalid evidence before packet correlation rather than producing
a traceback. Rejection of malformed evidence is not a network observation.
A response-read error is likewise kept at the application layer. Its errno does not change the
expected packet class from the completed handshake, and does not establish a reset packet unless the
correlated capture contains that evidence. Response report consumers must accept the added
`response_error_count`, `response_errno_number`, `response_errno_name`, and
`response_elapsed_ms` fields.

If a connect exception supplies no errno, both experiments record a null errno number with
the name `UNKNOWN`. This pair preserves an application error without predicting a packet
classification or identifying a timeout. A named connect error still requires a positive number.

An application observation labeled `ECONNREFUSED` must carry the corresponding Darwin or Linux
errno number emitted by the supported experiment environments. A contradictory number/name pair is
invalid report evidence and cannot be used to predict a packet-level refusal. Other errno values
remain application-visible errors and are not translated into packet causes.

The identity is source IP, source port, destination IP, destination port, plus the packet outcome
expected from the application observation. Source port alone is insufficient because captures can
contain an older flow, a reused tuple, or traffic to another destination. Phase remains an
application-side invariant; sanitized `tcpdump` text has no trustworthy phase label.
The experiment retries an OS-assigned source port if it equals the destination port, and report
validation rejects that self-directional tuple. The packet parser also rejects equal ports on
127.0.0.1 because the two directions would be indistinguishable.

Correlation also rejects parameters outside the producer's attempt, per-attempt timeout, and
response-experiment total-wait limits. A hand-edited report that the experiment could not have
produced is not accepted as socket evidence.

Each observation receives one status:

- `matched`: one observation and one flow share an identity and agree on classification.
- `missing`: no directional flow has that identity; the cause is not inferred.
- `mismatched`: a unique observation and flow disagree on classification.
- `ambiguous`: multiple candidate flows exist or one flow would be consumed twice.

When several flows share an identity, `ambiguity_reason` is `multiple_candidate_flows`.
With just one flow and several socket observations, every competing observation is `ambiguous`.
The reason `multiple_socket_observations` replaces `flow_already_consumed`. Report order cannot
establish which attempt produced the packets. The flow and its ACK evidence remain in
`unused_packet_flows`. With no candidate, each observation remains `missing`.

For a unique candidate, `packet_event_line_numbers` identifies the exact records in the sanitized
`tcpdump` text that produced its classification. This reference is present for both `matched` and
`mismatched` results. It remains empty for `missing` and `ambiguous` results because selecting packet
lines in either state would manufacture a specific evidence link that the input does not support.
Line references improve auditability; they do not establish capture provenance or clock alignment.

For a unique candidate, correlation also exposes `packet_ack_validation_type` (`handshake` or
`reset`) and `packet_ack_validation` (`validated`, `mismatched`, `unavailable`, or
`not_applicable`). Missing and ambiguous correlations leave both fields null because no single flow
was selected. `matched` and `evidence_complete` continue to describe classification and evidence-set
closure; they do not imply that sequence metadata survived sanitization or was numerically checked.

Top-level `ack_validation_counts` reports `validated`, `mismatched`, `unavailable`,
`not_applicable`, and `unattributed` observations. `ack_validation_complete` is true only when the
evidence set is closed and no correlated observation is mismatched, unavailable, or unattributed.
A plain RST can be `not_applicable` without making ACK validation incomplete because it has no ACK
field. This flag is deliberately separate from `evidence_complete`: a closed flags-and-direction
evidence set can still lack the sequence metadata required for numerical validation.

The command exits non-zero unless every observation is `matched`. It accepts only reports targeting
`127.0.0.1`. Malformed packet-like lines fail closed without echoing their raw contents.

The evidence set is complete only when every socket observation has one unique matching flow and
every parsed packet flow is consumed by one observation. An extra stale, unrelated, or orphan flow
keeps `evidence_complete` false and makes the CLI exit non-zero even when all requested observations
matched. `unused_packet_flows` identifies each remaining flow by its classification, directional
endpoints when known, and sanitized packet line references. An orphan sequence without an opening
SYN retains null directional endpoints rather than inventing an initiator. This closure check detects
a mixed capture; it does not prove that two otherwise consistent files came from the same execution.

Correlation output also includes a `policy` object. Its failure codes are
`evidence_set_not_closed` and `ack_validation_incomplete`; both are retained when both boundaries
fail. The existing evidence and ACK summaries remain unchanged, while the policy object gives CI
and local scripts one structured decision surface instead of requiring stderr parsing.

Before matching, the correlator validates the application report fields it relies on: experiment,
loopback parameters, positive finite timeout, attempts per phase, sequential attempt indexes,
phase membership, source port, finite elapsed time, outcome, and errno consistency. Missing or
unexpected observation fields are rejected instead of being interpreted. The descriptive summary
objects are not correlation evidence and are not used to select packet flows.

The fixtures verify parser behavior; they are illustrative inputs, not a claim that a new packet
capture was run. See [socket-to-packet correlation](docs/socket-to-packet-correlation.md) for the
evidence table and interpretation boundary.

## Capture on macOS loopback

Choose an unused local port, then start this in a second Terminal before running the experiment:

```bash
sudo tcpdump -i lo0 -nn -tttt -l -S -s 96 'tcp and host 127.0.0.1 and port 43871'
```

In the first Terminal run:

```bash
python3 tcp_lab.py --port 43871 --attempts 1
```

Stop `tcpdump` with Control-C. Review and sanitize the text before sharing it. Do not commit PCAP,
unrelated traffic, hostnames, usernames, private addresses, or personal domains.
Keep `-S` when collecting a new trace for `--require-ack-validation`; do not convert a prior
relative-number capture into absolute-number evidence by relabeling its text.

## Verification categories

- **Automated verification:** GitHub Actions runs the unit tests on pull requests and pushes to `main`.
- **Fixture-based verification:** unit tests parse the sanitized loopback fixtures.
- **User-observed evidence:** only output actually supplied from a user's socket run and matching capture.

Two December 2026 macOS runs correlate successful connections with completed handshakes and
`ECONNREFUSED` with reset acknowledgements. The reviewed, sanitized packet headers and evidence
limits are recorded in [socket-to-packet correlation](docs/socket-to-packet-correlation.md).

Run the automated tests locally:

```bash
python3 -m unittest discover -s tests -v
```

## Verified interpretation

- A successful `connect()` is consistent with a completed `SYN` → `SYN-ACK` → `ACK` handshake.
- A completed connection does not establish that the application will return response bytes before
  its deadline; connection and response outcomes must be measured separately.
- On loopback, `ECONNREFUSED` from a closed port is commonly consistent with `SYN` → `RST` or `RST-ACK`.
- A single errno is an application-visible outcome; it does not prove firewall, routing, packet-loss,
  or Wi-Fi failure.

## Limitations and next investigation

Loopback timing does not represent Internet latency. The experiment does not model NAT, remote
timeouts, firewall drops, routing faults, packet loss, or Wi-Fi. Differences between a first attempt
and later attempts remain observations until a separate controlled experiment identifies a cause.
The January case study covers a silent peer. An open question is how the observed sequence changes
when the peer sends a byte before the deadline or closes without sending one.
The source-port implementation uses an explicitly created and bound socket. Its elapsed values are
not directly comparable with older runs that used `socket.create_connection()`.
Correlation still cannot align independent clock domains. Packet loss, truncated capture,
retransmission, NAT, and OS-specific TCP behavior can produce missing or ambiguous evidence; those
states are not proof of their own cause.
