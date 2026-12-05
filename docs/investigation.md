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

Pending execution on the author's Mac. Record the open and closed outcomes, error names, medians, and selected packet flags here. Do not copy measurements from another machine as personal evidence.

## Analysis

Pending observations. Separate facts from the socket API, facts visible in a capture, and explanations inferred from TCP behavior.

## Alternative explanations and limits

Another local process may bind the port after the listener closes. Packet capture may start late or miss packets. Loopback cannot represent remote routing, firewall drops, NAT, or network congestion. Elapsed times from this experiment are not general performance figures.

## Decision and next experiment

After reviewing actual output, decide whether the next question is timeout behavior, IPv6 loopback, or a controlled firewall/drop lab. State why the chosen experiment distinguishes competing explanations.
