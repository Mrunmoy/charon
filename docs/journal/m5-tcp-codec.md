# Milestone 5 (1/2) — TCP Core Primitives (`charon::tcp`)

## Goal
Build and independently verify the foundational TCP building blocks (RFC 9293 sequence arithmetic and header/options codec, RFC 6298 RTO estimator, and RFC 5681 / RFC 6582 NewReno congestion control) before layering the full connection state machine in PR #11.

## Architecture

```mermaid
flowchart LR
    SEQ["seq.hpp\n(modulo-2^32 math)"]
    HDR["header.hpp/.cpp\n(RFC 9293 + 7323 + 2018)"]
    RTT["rtt.hpp/.cpp\n(RFC 6298 RTO)"]
    CC["congestion.hpp/.cpp\n(RFC 5681 / 6582 NewReno)"]

    SEQ --> CC
    HDR --> Engine["tcp_layer (PR #11)"]
    RTT --> Engine
    CC --> Engine
```

## Key Design Decisions
- **Pure integer RFC 6298 & RFC 5681 arithmetic:** Zero floating-point operations (`(3*rttvar + |srtt - r|)/4`, `(7*srtt + r)/8`, byte-accumulator Congestion Avoidance) so `charon::tcp` compiles cleanly without soft-float overhead on Cortex-M / Zynq targets.
- **RFC 7323 §2.3 clamping:** Inbound and outbound Window Scale shift counts are silently clamped to `14`.
- **Independent checksum verification:** Verified against a hand-calculated TCP/IPv4 SYN checksum (`0xF8B5`) in addition to full option round-trips.
