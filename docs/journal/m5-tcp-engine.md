# Milestone 5 (2/2) — TCP Connection Engine (`charon::tcp::tcp_layer`)

## Goal
Complete Milestone 5 by layering the full RFC 9293 / RFC 5961 / RFC 6298 / RFC 5681 TCP connection state machine, bounded TX stream buffers, retransmission timers, and virtual-wire impairment tests on top of the primitives from PR #10.

## State Machine

```mermaid
stateDiagram-v2
    [*] --> closed
    closed --> listen : listen()
    closed --> syn_sent : connect() / SYN
    listen --> syn_received : RX SYN / SYN+ACK
    syn_sent --> established : RX SYN+ACK / ACK
    syn_received --> established : RX ACK
    established --> fin_wait_1 : close() / FIN
    established --> close_wait : RX FIN / ACK
    fin_wait_1 --> fin_wait_2 : RX ACK(FIN)
    fin_wait_1 --> closing : RX FIN / ACK
    fin_wait_2 --> time_wait : RX FIN / ACK
    closing --> time_wait : RX ACK(FIN)
    close_wait --> last_ack : close() / FIN
    last_ack --> closed : RX ACK(FIN)
    time_wait --> closed : 2*MSL elapsed
```

## Key Design Decisions
- **Generational TCB handles:** `connection_handle{index, generation}` ensures stale handles from closed/aborted connections are deterministically rejected with `core::error::not_found` even after slot reuse.
- **RFC 5961 blind-attack resilience:** In synchronized states, only exact-sequence `RST` (`SEG.SEQ == RCV.NXT`) resets the connection; in-window `RST` or `SYN` triggers a challenge `ACK`.
- **Karn's algorithm & RTO:** RTT samples are only recorded for non-retransmitted segments (`!seg_retransmitted`), preventing retransmission ambiguity from corrupting SRTT/RTO.
