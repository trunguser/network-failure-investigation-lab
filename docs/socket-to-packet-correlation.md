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
