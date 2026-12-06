# Network Failure Investigation Lab

A small, controlled TCP experiment on `127.0.0.1`. It compares `connect()` to a listening port with `connect()` to the same port after the listener closes. The purpose is to investigate what an application can observe and what requires packet-level evidence.

## Research question

What can a successful connection and `ECONNREFUSED` tell us about the local TCP endpoint? Which packet-level conclusions cannot be drawn from the socket API alone?

## Evidence boundary

```mermaid
flowchart TB
    subgraph Measured["Measured by the Python client"]
        A["Listener bound to 127.0.0.1"] --> B["8 connect calls succeeded"]
        B --> C["Close listener"]
        C --> D["8 connect calls returned ECONNREFUSED"]
    end
    subgraph Captured["Observed on macOS lo0 at port 43871"]
        E["Open: SYN, SYN-ACK, ACK"]
        F["Closed: SYN, RST-ACK"]
    end
    B -. "match source ports" .-> E
    D -. "match source ports" .-> F
```

Solid arrows describe the procedure and Python results. Dotted arrows correlate them with selected packet headers captured by the author on `lo0`. The diagram does not model a remote host or timeout; see the [investigation record](docs/investigation.md) for the exact evidence and limits.

## Scope and setup

- Python 3.10+ standard library; no external service or credentials.
- IPv4 loopback only. The listener binds to `127.0.0.1` and an OS-selected port unless `--port` is supplied.
- The script performs two phases with the same port: listening, then closed. The number of attempts and socket timeout are configurable.
- A closed port can be reused by another process between phases; inspect unexpected results instead of treating the test as proof of a universal network behavior.

## Run

```bash
python3 tcp_lab.py --attempts 8
python3 -m unittest discover -s tests -v
```

Output is JSON with per-attempt outcomes and elapsed time, plus a median for each phase. Times are observations for the current machine, not a benchmark of network latency.

Each new observation also includes `resolve_ms` for `getaddrinfo`, `setup_ms` for socket creation and timeout setup, and `connect_ms` for the `connect` call. `elapsed_ms` spans the whole probe, including cleanup and Python overhead; the rounded components need not add up to it. The earlier Mac results in the [investigation record](docs/investigation.md) used `socket.create_connection()` and have only total elapsed time. Do not compare old and new timing components as though they came from the same implementation.

To compare independent runs without publishing raw local output:

```bash
mkdir -p results
for i in 1 2 3 4 5; do python3 tcp_lab.py --attempts 8 > "results/run-$i.json"; done
python3 analyze_runs.py results/run-*.json
```

The analyzer reports the first successful probe and median of later successful probes for each timing component, separately for each run. It rejects incomplete or unexpected phase outcomes. A count of runs in which the first probe exceeds the rest median is descriptive, not a statistical test or a diagnosis. `results/` is ignored by Git; review any output before sharing it.

The CI workflow runs the same tests and experiment on GitHub-hosted Ubuntu and macOS runners. CI checks passed for [PR #1](https://github.com/trunguser/network-failure-investigation-lab/pull/1); those results are separate from the author's local run documented below.

For a fixed port you control:

```bash
python3 tcp_lab.py --port 43871 --attempts 8
```

If the port is already in use, select another. Do not run this experiment against a third-party host.

## Packet-level follow-up on macOS

The socket result does not by itself show TCP flags. To inspect only traffic for this local lab, open a second Terminal and start capture **before** running the fixed-port command:

```bash
sudo tcpdump -i lo0 -nn -s 96 -c 80 'tcp and host 127.0.0.1 and port 43871'
```

Then run the fixed-port command in the first Terminal. Stop `tcpdump` with Control-C if it does not reach 80 packets. Review the terminal output before publishing: loopback traffic from another process using that port is possible. The capture command prints packet headers only; do not commit raw packet captures or unrelated traffic.

For a shorter capture, run `python3 tcp_lab.py --port 43871 --attempts 1` while a filtered `tcpdump` is running, then stop the capture with Control-C. Match the client source port in the packet headers to the two phases. The author's selected observations appear in the investigation record; `errno` alone cannot show TCP flags.

## Evidence and interpretation

The author ran the script and test suite on a personal Mac on December 6, 2026; two tests passed. A fixed-port run had 8/8 successful connections while listening and 8/8 `ECONNREFUSED` after closure. A filtered `lo0` capture showed handshakes in the first phase and reset acknowledgements in the second. See [the investigation record](docs/investigation.md) for selected packet lines, source-port correlation, medians, an unexplained first-attempt outlier, and provenance.

## Security and operational decisions

- The target is hard-coded to loopback; this lab does not scan an external network.
- No secrets, personal domains, raw PCAP files, or local IP inventory belong in the repository.
- An exception from `connect()` reports an application-visible result. Causes such as firewall policy, routing, and packet loss require separate experiments.
- The experiment does not model a remote timeout. A closed local port is expected to refuse quickly; a timeout is a distinct condition.

## Limits

This is a local IPv4 TCP experiment, not a scanner or intrusion detector. It does not establish behavior across NAT, firewalls, remote hosts, or operating systems. Results can change with OS configuration and concurrent processes.
