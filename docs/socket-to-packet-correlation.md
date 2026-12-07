# Socket-to-packet correlation

## Evidence model

This case study keeps three levels separate:

- **Observed:** a socket result or a packet event present in the supplied input.
- **Inferred:** a narrow explanation consistent with correlated socket and packet evidence.
- **Not established:** a cause or generalization the experiment cannot determine.

| Application observation | Packet evidence | Supported conclusion | Not established |
| --- | --- | --- | --- |
| `connect()` returns successfully during the listening phase | `SYN` → `SYN-ACK` → `ACK` for the same loopback flow | The TCP handshake completed before the application observed success | Internet latency, remote reachability, or service health beyond `connect()` |
| `connect()` raises `ECONNREFUSED` during the closed phase | `SYN` → `RST` or `RST-ACK` for the same loopback flow | The refusal is consistent with an immediate reset from a port that was not listening | Firewall policy, packet loss, routing failure, or Wi-Fi failure |
| First-attempt elapsed time differs from later attempts | No fixture event explains process scheduling or setup cost | The measured interval differed in that run | A TCP performance regression or a cause for the difference |

`errno` is the application-visible outcome, not packet evidence. On loopback, an immediate
`ECONNREFUSED` commonly corresponds to a reset, but the relationship should be checked with a
capture from the same run before claiming that packet sequence as observed.

## Fixture-based verification

The files under `tests/fixtures/` are minimal, sanitized parser inputs. They contain only
`127.0.0.1` and illustrative ports. They verify that the parser recognizes a handshake and a
refusal sequence; they are not presented as a newly captured trace from a user's machine.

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

The repository stores only [sanitized packet headers](evidence/macos-loopback-2026-12-07.txt).
Sequence numbers, TCP options, terminal identity, and unrelated output were removed. These two runs
support the socket-to-packet correlation for this macOS loopback experiment. They do not establish
a firewall, Wi-Fi, routing, or packet-loss cause, and their one-sample timings are not a benchmark.

The evidence can be checked reproducibly with an explicit invariant:

```bash
python3 packet_evidence.py docs/evidence/macos-loopback-2026-12-07.txt \
  --expect-handshakes 2 --expect-refusals 2
```

This verifies flow count, flag order, and packet direction. It does not turn the capture into proof
of causes outside the loopback experiment.

## Exact source-port correlation for future runs

New socket observations include `source_port`, allowing a verifier to join each application result
to the packet flow with the same client port and experiment destination port:

```bash
python3 tcp_lab.py --port 43871 --attempts 1 > socket-run.json
python3 evidence_correlation.py socket-run.json sanitized-tcpdump.txt
```

The verifier expects `connected` to match a handshake and `ECONNREFUSED` to match a refusal. Missing
flows, conflicting classifications, invalid source ports, and non-loopback reports fail closed.
Earlier supplied socket JSON did not contain source ports, so this exact join applies only to new
runs. The older evidence remains correlated by run order and distinct packet flows, as documented
above.
