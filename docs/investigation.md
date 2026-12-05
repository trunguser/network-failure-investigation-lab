# Investigation 01: TCP open vs closed on loopback

## Hypothesis

A listener on `127.0.0.1` will allow `connect()` to succeed. After the listener closes, the same port will normally produce `ECONNREFUSED`. The socket result alone does not prove which packets were observed.

## Procedure

1. Record macOS version and Python version without including a username or device serial number.
2. Run `python3 tcp_lab.py --attempts 8` and save the JSON locally.
3. Run `python3 -m unittest discover -s tests -v`.
4. Optionally run the fixed-port experiment with the filtered `tcpdump` command in the README.
5. Review capture output for unrelated traffic before sharing selected lines.

## Observations

The author cloned the merged repository and ran the two commands on a personal Mac on December 6, 2026. The script selected `127.0.0.1:64697` for this run. No macOS version or Python version was recorded in the supplied output.

| Phase | Application-visible result | Median elapsed time |
| --- | --- | ---: |
| Listener open | 8 of 8 `connected` | 0.085 ms |
| Listener closed | 8 of 8 `ECONNREFUSED` | 0.053 ms |

The first successful connection took 39.07 ms; the other seven took 0.068–0.130 ms. The test command reported `Ran 2 tests in 0.002s` and `OK`. These timings describe this invocation only. Packet capture has **not** been performed or reviewed.

## Analysis

The results support the narrow hypothesis that the client can connect while this listener is open and receives a refusal after it closes. `ECONNREFUSED` is a socket API result; this run does not establish which TCP flags appeared on `lo0`. A SYN/SYN-ACK/ACK exchange for a successful connection and a reset for a closed port are protocol hypotheses for the next capture, not observations from this run.

The 39.07 ms first attempt is an outlier relative to the other successful attempts. Its cause is unknown from these data. The median summarizes this small sample but does not justify a claim about network performance or a general difference between open and closed ports.

## Alternative explanations and limits

Another local process may bind the port after the listener closes. Packet capture may start late or miss packets. Loopback cannot represent remote routing, firewall drops, NAT, or network congestion. Elapsed times from this experiment are not general performance figures.

## Decision and next experiment

Capture only `lo0` traffic for a chosen lab port with the filter in the README, then correlate packet flags and timestamps with the two application phases. Do not publish a raw capture or assert a SYN/RST sequence until it is actually observed. A remote timeout or firewall-drop experiment is a separate question requiring a different controlled setup.

## Provenance

The author ran the experiment and tests on a personal Mac and supplied the terminal output. The implementation and initial documentation were AI-assisted. This interpretation was drafted with AI assistance from the author's reported output; packet-level verification remains open.
