# `charon::acd`

RFC 5227 IPv4 Address Conflict Detection (probing, announcing, and ongoing conflict defense).

## Implemented RFCs
- [RFC 5227 — IPv4 Address Conflict Detection](https://www.rfc-editor.org/rfc/rfc5227)

## Key Components
- [`acd_client.hpp`](include/charon/acd/acd_client.hpp): Non-blocking state machine (`idle -> probing -> announcing -> defending / conflict`) that attaches as an `arp::arp_observer`, transmits RFC 5227 ARP Probes (`SPA = 0.0.0.0`, `THA = 0`) and ARP Announcements (`SPA = TPA = candidate_ip`, `THA = 0`) over `charon::eth`, detects both active-owner and simultaneous-probe conflicts, and supports `defend_once` (`DEFEND_INTERVAL = 10 s`) and `retreat_immediately` policies.
