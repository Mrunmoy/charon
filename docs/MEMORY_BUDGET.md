# Charon Static Memory Budget

All memory in `charon` is statically allocated at compile time or owned by the caller's composition root. Dynamic heap allocation is prohibited and verified automatically by `tools/check_no_alloc.py`.

## 1. Compile-Time Configuration Knobs (Default Embedded Profile)

| Parameter | Default | Notes |
|---|---|---|
| `k_max_interfaces` | `2` | Multi-interface ready |
| `k_packet_buffer_size` | `1600` B | 64 B headroom + 1518 B Ethernet/VLAN + alignment padding |
| `k_packet_buffer_count` | `16` | Configurable per deployment |
| `k_packet_alignment` | `64` B | Cache-line / DMA safe |
| `k_event_queue_capacity` | `32` | Power-of-two bounded event ring |
| `k_max_event_subscribers` | `16` | Static observer slots |
| `k_max_timers` | `32` | Bounded timer wheel/slots |
| `k_arp_table_size` | `16` | Bounded ARP cache entries |
| `k_arp_pending_slots` | `4` | Queued packets awaiting ARP |
| `k_udp_max_endpoints` | `8` | Static UDP endpoint table |
| `k_tcp_max_connections` | `8` | Static TCP PCB pool |
| `k_dns_cache_entries` | `8` | Static DNS cache |
| `k_dns_max_inflight` | `4` | Concurrent DNS queries |
| `k_reassembly_contexts` | `2` | Bounded IP fragmentation reassembly |

## 2. Measured Subsystem Static Consumption

*Measured on x86_64 (`g++ 11.4.0 -std=c++20 -fno-exceptions -fno-rtti`); ARM Cortex-M/A9 sizes will be added upon cross-compile validation.*

| Subsystem | Type / Object | Measured Size (Bytes) | Milestone |
|---|---|---|---|
| Core | `packet_buffer` | `32` | M1 |
| Core | `packet_lease` | `16` | M1 |
| Core | `packet_pool<1600, 16, 64>` | `26368` | M1 |
| Core | `event_bus<16, 32>` | `944` | M1 |
| Core | `timer_scheduler<32>` | `1296` | M1 |
| Netif | `network_interface` | `72` | M1 |
| Ethernet / ARP | *Pending Milestone 2 build* | — | M2 |
| IPv4 / ICMPv4 | *Pending Milestone 2 build* | — | M2 |
| UDP | *Pending Milestone 3 build* | — | M3 |
| TCP | *Pending Milestone 5 build* | — | M5 |
