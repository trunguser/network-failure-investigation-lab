# A successful TCP handshake followed by a read timeout

On January 2, 2027, two clients on macOS loopback completed a TCP handshake. One
probe stopped after connecting. The other called `recv(1)` and timed out while
the server held the accepted socket open. A third attempt, made after closing
the first listener, failed during `connect()`. Which measurements distinguish
these outcomes?

## Follow each attempt across the two sources

All addresses were `127.0.0.1`. The ports below are aliases. Line numbers refer
to the [18 packet records](evidence/macos-2027-01-02/headers.txt) in capture order.
The [connect report](evidence/macos-2027-01-02/connect.json) covers the first two
rows. The [response report](evidence/macos-2027-01-02/response.json) covers the third.

| Client → server | Python observation | Packet lines | What the pair supports |
| --- | --- | --- | --- |
| 42001 → 41001 | Connected, 0.202 ms total | 1–8 | Lines 1–3 complete the handshake. The server accepted this peer. The probe did not test a response. |
| 42002 → 41001 | `ECONNREFUSED` (61), 0.064 ms total | 9–10 | The former listener port returned RST-ACK 17 µs after SYN. No connection was established. |
| 42003 → 41002 | Connected in 0.142 ms, read timed out, 0 bytes | 11–18 | Lines 11–13 complete the handshake. This accepted connection remained open during the read. |

The first two attempts used the same destination port. Closing the listener
changed the outcome. The 0.064 ms measurement is the duration of a failed
probe and belongs in the error distribution. Comparing it with 0.202 ms as
two successful connection latencies would reverse the meaning of the result.

## Where did the third attempt spend its time?

The response probe shared a 200 ms deadline between connect and read. It sent
no request. The controlled server accepted the peer and deliberately sent no
greeting. The client recorded `response_outcome = timeout` and 201.057 ms in
the response stage. This distinguishes a read that ran from a skipped read
(`not_attempted`) or a read returning EOF (`closed`). A zero byte count alone
cannot distinguish those outcomes.

| Packet landmark | File line | Time from this flow's SYN |
| --- | ---: | ---: |
| Client SYN | 11 | 0.000 ms |
| Server SYN-ACK | 12 | 0.096 ms |
| Client ACK | 13 | 0.117 ms |
| Server ACK, zero payload | 14 | 0.132 ms |
| Client FIN-ACK | 15 | 201.243 ms |
| Final ACK | 18 | 201.394 ms |

The interval from handshake ACK to the client's FIN was **201.126 ms**
(206.570 − 5.444 ms in the file). All eight packets reported TCP payload
length zero. The server ACK on line 14 carried no application response.
The FIN marks teardown. Only the socket report identifies the read timeout.

Python measured 201.282 ms overall. The connect and response stages sum to
201.199 ms. The remaining 0.083 ms spans work outside the stage timers and
rounding. The timeout budget limits the requested wait, while the measured
interval includes returning to Python. This run cannot isolate scheduling
costs. Packet intervals use capture timestamps and probe durations use a
monotonic clock. Their similar scale supports the sequence of events without
establishing a common time origin or the exact instant of `recv()` expiry.

## How the evidence was collected

The operator ran a local capture harness using [the lab probes at d7d28e5](https://github.com/trunguser/network-failure-investigation-lab/blob/d7d28e55321928e0ea60ac2b07611957de8b331a/tcp_lab.py).
The harness bound two ephemeral listeners and three client sockets before
capture, passed those clients to `probe` and `probe_response`, and assembled
the two reports from their return values. Socket allocation therefore
preceded the probe timers. These measurements are specific to this harness.

The harness waited for tcpdump to start on `lo0` with
`-p -nn -tttt -S -K -l -s 96 -c 64`. The IPv4 TCP filter admitted only the
three reserved endpoint pairs in either direction. The harness checked
each accepted peer and local endpoint against its reserved pair. It closed
the first listener before the second attempt and used the other listener
for the silent peer. The operator stopped capture after the probes finished.

Tcpdump reported 18 packets captured and zero kernel drops. Its text output
also had a trailing blank line. The initial review counted that line as a
record and stopped. Rechecking the original files against their saved hashes
confirmed they were unchanged. All 18 nonblank lines parsed. The original
absolute numbers passed strict ACK checks before sanitization. Zero reported
drops cannot guarantee that every event was observable.

## What the public files preserve

These files are derived from that single execution. They are separate from
the [December 2026 observations](socket-to-packet-correlation.md#user-observed-macos-evidence).
No old fixture supplied a missing number or packet.

- Five port aliases preserve equality, direction and reuse across both reports
  and the packet file. Socket outcomes, errno, byte counts and durations are unchanged.
- The first packet defines time zero. Each displayed time is an elapsed offset
  with microsecond precision. The date, wall clock, TCP options, window sizes,
  machine details and terminal output are omitted from the packet text.
- For each flow direction, subtract the first observed sequence number of
  that sender from its SEQ values and from the opposite sender's ACK values,
  modulo 2³². Absent fields stay absent. This preserves the difference between
  an ACK and the sequence it covers. The zeros are translated origins, not
  evidence of repeated initial sequence numbers on the wire.

For example, line 12 acknowledges line 11 with 1, and line 13 acknowledges
line 12 with 1. The SYN consumes one sequence number in each direction.
Line 10 acknowledges the refused SYN in the same way. Strict validation
checks these handshake and reset relationships. It does not certify every
teardown packet, TCP checksum or the authenticity of the source files.

## Replay without a listener or capture privileges

From the repository root, replay both reports against all 18 records.
The packet file stays intact, so line numbers and unused flows remain visible.

```sh
d=docs/evidence/macos-2027-01-02
python3 packet_evidence.py "$d/headers.txt" --expect-handshakes 2 --expect-refusals 1 --require-ack-validation
python3 evidence_correlation.py "$d/connect.json" "$d/headers.txt" --companion-report "$d/response.json" --require-ack-validation --records-only
python3 -m unittest discover -s tests -p test_joint_replay.py -v
```

Expect three matches, three validated ACK checks, one attempted read and
zero unused flows. In joint output, `report_index` is 1 for the positional
report and 2 for the companion. The read summary includes only response
observations. Two attempts claiming the same directional endpoints cannot
both use a single flow. Reusing a source port with another destination is
a different identity.

As a negative control, give the
connect report the whole stream. Its two matches still leave the third flow
unused, so evidence closure must fail. Selecting only favorable packet lines
without accounting for the remainder would hide this failure.

In joint output, `report_summaries` lists each input in command order.
Sum each status across those entries to recover the global status counts.
Response entries also include their own read summary. A report can have
all its observations matched while a separate flow remains unused. Always
check the top-level policy for the decision on the complete stream.

The replay checks consistency. The collection procedure supplies the same-run
link. Neither a matching tuple alone nor a completed handshake identifies why
an arbitrary remote application was silent. This experiment used one attempt
per condition on one Mac and offers no latency distribution or diagnosis of
Wi-Fi, firewall behavior or packet loss.
