# Network Failure Investigation Lab

A controlled case study that relates Python `connect()` outcomes on `127.0.0.1` to TCP packet
events on loopback. It is not a network scanner, production service, or performance benchmark.

## Research question

When the same loopback TCP port moves from listening to closed, what does the socket API observe,
which TCP flags explain those outcomes, and which causes remain unproven?

## Experiment boundary

- IPv4 loopback only; the target is fixed at `127.0.0.1`.
- The listener uses an OS-selected port unless `--port` supplies a controlled local port.
- The listening phase is followed by a closed phase on the same port.
- Each observation records phase, attempt index, source port, outcome, numeric and symbolic errno,
  and elapsed time.
- Timing statistics are separated by outcome so failed connections are never reported as successful latency.

Run the socket experiment:

```bash
python3 tcp_lab.py --attempts 8
```

The summary reports sample, success, and error counts; errno distribution; and median, minimum,
and maximum elapsed time within each outcome type. Eight attempts are useful for classifying the
outcome in this lab, but the sample is too small and uncontrolled for benchmarking.

## Packet evidence

The narrow parser accepts sanitized `tcpdump` text and classifies `SYN`, `SYN-ACK`, `ACK`, `FIN`,
`RST`, and `RST-ACK` events:

```bash
python3 packet_evidence.py tests/fixtures/listening.txt
python3 packet_evidence.py tests/fixtures/closed.txt
```

For reviewed evidence, assert the expected number of independent flows:

```bash
python3 packet_evidence.py docs/evidence/macos-loopback-2026-12-07.txt \
  --expect-handshakes 2 --expect-refusals 2
```

The command exits non-zero when a count differs. A handshake is accepted only when packet direction
also matches client `SYN`, server `SYN-ACK`, and client `ACK`; an incomplete or reversed sequence is
reported as `unclassified`.

For a new same-run experiment, save the socket JSON and sanitized capture separately, then correlate
them by source port:

```bash
python3 evidence_correlation.py socket-run.json sanitized-tcpdump.txt
```

The command exits non-zero when an observation has no matching flow or its packet classification
disagrees with the application outcome. It accepts only reports targeting `127.0.0.1`.

The fixtures verify parser behavior; they are illustrative inputs, not a claim that a new packet
capture was run. See [socket-to-packet correlation](docs/socket-to-packet-correlation.md) for the
evidence table and interpretation boundary.

## Capture on macOS loopback

Choose an unused local port, then start this in a second Terminal before running the experiment:

```bash
sudo tcpdump -i lo0 -nn -tttt -l -s 96 'tcp and host 127.0.0.1 and port 43871'
```

In the first Terminal run:

```bash
python3 tcp_lab.py --port 43871 --attempts 1
```

Stop `tcpdump` with Control-C. Review and sanitize the text before sharing it. Do not commit PCAP,
unrelated traffic, hostnames, usernames, private addresses, or personal domains.

## Verification categories

- **Automated verification:** GitHub Actions runs the unit tests on pull requests and pushes to `main`.
- **Fixture-based verification:** unit tests parse the sanitized loopback fixtures.
- **User-observed evidence:** only output actually supplied from a user's socket run and matching capture.

Two user-observed macOS runs now correlate successful connections with completed handshakes and
`ECONNREFUSED` with reset acknowledgements. The reviewed, sanitized packet headers and evidence
limits are recorded in [socket-to-packet correlation](docs/socket-to-packet-correlation.md).

Run the automated tests locally:

```bash
python3 -m unittest discover -s tests -v
```

## Verified interpretation

- A successful `connect()` is consistent with a completed `SYN` → `SYN-ACK` → `ACK` handshake.
- On loopback, `ECONNREFUSED` from a closed port is commonly consistent with `SYN` → `RST` or `RST-ACK`.
- A single errno is an application-visible outcome; it does not prove firewall, routing, packet-loss,
  or Wi-Fi failure.

## Limitations and next investigation

Loopback timing does not represent Internet latency. The experiment does not model NAT, remote
timeouts, firewall drops, routing faults, packet loss, or Wi-Fi. Differences between a first attempt
and later attempts remain observations until a separate controlled experiment identifies a cause.
The next investigation should correlate a real, same-run macOS capture with the structured socket
output, then evaluate timing components separately without treating this sample as a benchmark.
The source-port implementation uses an explicitly created and bound socket. Its elapsed values are
not directly comparable with older runs that used `socket.create_connection()`.
