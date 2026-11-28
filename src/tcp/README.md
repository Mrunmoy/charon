# `charon::tcp`

Zero-allocation, RFC-compliant Layer-4 TCP primitives and connection engine over `charon::ipv4`.

## Implemented RFCs
- [RFC 9293 — Transmission Control Protocol (TCP)](https://www.rfc-editor.org/rfc/rfc9293)
- [RFC 6298 — Computing TCP's Retransmission Timer](https://www.rfc-editor.org/rfc/rfc6298)
- [RFC 5681 — TCP Congestion Control](https://www.rfc-editor.org/rfc/rfc5681)
- [RFC 3390 — Increasing TCP's Initial Window](https://www.rfc-editor.org/rfc/rfc3390)
- [RFC 6582 — The NewReno Modification to TCP's Fast Recovery Algorithm](https://www.rfc-editor.org/rfc/rfc6582)
- [RFC 5961 — Improving TCP's Robustness to Blind In-Window Attacks](https://www.rfc-editor.org/rfc/rfc5961)
- [RFC 7323 — TCP Extensions for High Performance (Window Scale & Timestamps)](https://www.rfc-editor.org/rfc/rfc7323)
- [RFC 2018 — TCP Selective Acknowledgment Options](https://www.rfc-editor.org/rfc/rfc2018)

## Key Components
- [`seq.hpp`](include/charon/tcp/seq.hpp): Wraparound-safe modulo-2^32 sequence number arithmetic.
- [`header.hpp`](include/charon/tcp/header.hpp): 20–60 byte TCP header codec, IPv4 pseudo-header checksum, and bounds-checked MSS / Window Scale / SACK-Permitted / SACK / Timestamps options.
- [`rtt.hpp`](include/charon/tcp/rtt.hpp): RFC 6298 BSD/Jacobson scaled fixed-point SRTT/RTTVAR/RTO estimator with exponential backoff.
- [`congestion.hpp`](include/charon/tcp/congestion.hpp): RFC 5681 / RFC 6582 NewReno congestion controller (Slow Start, Congestion Avoidance, Fast Retransmit, and Fast Recovery).
- [`tcp_layer.hpp`](include/charon/tcp/tcp_layer.hpp): Fixed-capacity (`k_max_connections = 8`) TCP connection engine with generational handles, active/passive open, 4 KiB static TX ring per TCB, Karn's algorithm, RTO/NewReno retransmission, zero-window persist probing, RFC 5961 blind RST/SYN challenge ACKs, and 2*MSL TIME-WAIT.
