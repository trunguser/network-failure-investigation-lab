# Investigation 01: TCP open vs closed on loopback

## Question and hypothesis

What changes at the socket API and on the loopback interface when the same TCP port moves from listening to closed? I expected `connect()` to succeed while the listener was open and return `ECONNREFUSED` after it closed. I treated the corresponding TCP flags as a prediction until reviewing a capture.

## Method

On December 6, 2026, the author ran `tcp_lab.py` on a personal Mac. The script connects to `127.0.0.1`, first with its own listener open, then after closing that listener. Earlier, an OS-selected port run at `64697` produced 8/8 connections and 8/8 refusals; the two unit tests passed (`Ran 2 tests in 0.002s`, `OK`). There was no packet capture for that earlier run.

For packet inspection, the author selected port `43871` and started `sudo tcpdump -i lo0 -nn -s 96 -c 80 'tcp and host 127.0.0.1 and port 43871'` before running `python3 tcp_lab.py --port 43871 --attempts 8`. A second run used `--attempts 1` with `tcpdump -i lo0 -nn -tttt -l` and the same filter. The displayed packet headers were supplied for review; no raw PCAP was uploaded. macOS and Python versions were not recorded with these outputs.

## Socket observations

| Run | Listener open | Listener closed | First open attempt |
| --- | --- | --- | ---: |
| OS-selected port `64697`, 8 per phase | 8/8 connected; median 0.085 ms | 8/8 `ECONNREFUSED`; median 0.053 ms | 39.07 ms |
| Fixed port `43871`, 8 per phase | 8/8 connected; median 0.145 ms | 8/8 `ECONNREFUSED`; median 0.081 ms | 43.19 ms |
| Fixed port `43871`, 1 per phase | 1/1 connected; 3.214 ms | 1/1 `ECONNREFUSED`; 0.084 ms | 3.214 ms |

The first open attempt in each eight-attempt run was much slower than the remaining seven. The output does not identify the cause. Neither a one-attempt timing nor these small medians establish a general performance difference between open and closed ports.

## Packet observations and correlation

The following selected lines are from the author's one-attempt `lo0` capture. They retain only loopback addresses, ports, flags, and the timestamp needed to follow the two flows:

```text
14:57:09.777139 127.0.0.1.52318 > 127.0.0.1.43871 Flags [S]
14:57:09.777239 127.0.0.1.43871 > 127.0.0.1.52318 Flags [S.]
14:57:09.777260 127.0.0.1.52318 > 127.0.0.1.43871 Flags [.]
14:57:09.777275 127.0.0.1.52318 > 127.0.0.1.43871 Flags [F.]
14:57:09.777303 127.0.0.1.43871 > 127.0.0.1.52318 Flags [F.]
14:57:09.777351 127.0.0.1.52319 > 127.0.0.1.43871 Flags [S]
14:57:09.777369 127.0.0.1.43871 > 127.0.0.1.52319 Flags [R.]
```

The source port `52318` identifies the successful flow: `SYN`, `SYN-ACK`, and `ACK` preceded the close sequence. The next source port, `52319`, identifies the refused attempt: `SYN` received `RST,ACK` instead of a completed handshake. The script's one-attempt JSON reports `connected` followed by `ECONNREFUSED` in that order. The capture has no phase labels, so the match uses the script's phase order, same destination port, and distinct client source ports; it is stronger than inferring flags from `errno` alone.

The separate eight-attempt capture shows eight `SYN`/`SYN-ACK`/`ACK` exchanges from client ports `52283`–`52290`, followed by `SYN`/`RST,ACK` pairs from `52291`–`52298`. Its `-c 80` limit stopped after 80 printed packet records. `362 packets received by filter` is a capture statistic, not 362 distinct connections or a basis for counting attempts; `0 packets dropped by kernel` was reported. The trace is from macOS loopback, not a wire capture of a remote network.

## Interpretation and limits

The combined socket and packet evidence supports the narrow claim that this program's listener accepted local connections and, after closure, this Mac's loopback TCP stack reset attempts to the same port. A refusal alone would not have established the TCP flags. No test here distinguishes a remote firewall drop, packet loss, routing failure, or timeout. Another process could in principle bind the port between phases; this particular trace and the script's results do not indicate that it did.

The first-attempt outliers remain unexplained. A repeat with controlled instrumentation and several independent runs would be needed before attributing them to process startup, scheduling, capture overhead, or TCP behavior. The one-attempt packet trace is used for sequence correlation, not latency benchmarking.

## Next question

The original `socket.create_connection()` time includes address resolution, socket setup, and the actual `connect` call. The recorded 39.07 ms and 43.19 ms outliers cannot be attributed to the TCP handshake alone. The next instrumented version separates those intervals; repeat independent runs on the author's Mac to locate the delay before proposing a cause. Its results are pending author verification. A controlled timeout remains a separate future experiment. Keep traffic inside an isolated lab and do not claim that loopback behavior generalizes across NAT or firewalls.

## Provenance

The author ran the Python experiment, unit tests, and filtered `tcpdump` on a personal Mac and supplied the outputs. The implementation and initial documentation were AI-assisted. This write-up and selection of packet lines were drafted with AI assistance from those author-supplied outputs. No packet generator, remote host, or additional scan was run for this document.
