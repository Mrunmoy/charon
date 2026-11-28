# Charon Performance & Static Footprint Report

## Static Code & RAM Footprint (`-Os`, `-fno-exceptions`, `-fno-rtti`)

Measured on `x86_64-linux-gnu` via `tools/report_footprint.py` across all 17 compiled static archives (zero dynamic allocation, exception, or RTTI symbols verified by `tools/check_no_alloc.py`):

| Archive | Code (`.text`) | Init Data (`.data`) | Zero RAM (`.bss`) | Flash (`.text+.data`) | Static RAM (`.data+.bss`) |
|---|---:|---:|---:|---:|---:|
| `libcharon_core.a` | 1,385 B | 0 B | 0 B | 1,385 B | 0 B |
| `libcharon_pal_linux.a` | 1,131 B | 112 B | 0 B | 1,243 B | 112 B |
| `libcharon_netif.a` | 1,948 B | 0 B | 0 B | 1,948 B | 0 B |
| `libcharon_eth.a` | 2,929 B | 0 B | 0 B | 2,929 B | 0 B |
| `libcharon_arp.a` | 6,716 B | 24 B | 0 B | 6,740 B | 24 B |
| `libcharon_ipv4.a` | 3,948 B | 24 B | 0 B | 3,972 B | 24 B |
| `libcharon_icmp.a` | 2,296 B | 24 B | 0 B | 2,320 B | 24 B |
| `libcharon_udp.a` | 3,153 B | 24 B | 0 B | 3,177 B | 24 B |
| `libcharon_acd.a` | 2,239 B | 24 B | 0 B | 2,263 B | 24 B |
| `libcharon_dhcp.a` | 6,367 B | 24 B | 0 B | 6,391 B | 24 B |
| `libcharon_dns.a` | 6,488 B | 24 B | 0 B | 6,512 B | 24 B |
| `libcharon_tcp.a` | 14,661 B | 24 B | 0 B | 14,685 B | 24 B |
| `libcharon_ipv6.a` | 4,519 B | 24 B | 0 B | 4,543 B | 24 B |
| `libcharon_icmpv6.a` | 10,637 B | 72 B | 0 B | 10,709 B | 72 B |
| `libcharon_igmp.a` | 2,849 B | 56 B | 0 B | 2,905 B | 56 B |
| `libcharon_sntp.a` | 2,863 B | 24 B | 0 B | 2,887 B | 24 B |
| `libcharon_http.a` | 4,495 B | 0 B | 0 B | 4,495 B | 0 B |
| `charon::tls` (header-only) | 0 B | 0 B | 0 B | 0 B | 0 B |
| **Total (Full Dual-Stack)** | **78,624 B** | **480 B** | **0 B** | **79,104 B (~77.2 KiB)** | **480 B** |

## Modular Subset Budgets

Because every protocol is an independent CMake target linked with `-ffunction-sections -fdata-sections`, firmware only pays for the modules it links:

- **Minimal IPv4 + UDP + DHCP + DNS + SNTP:** ~34.7 KiB flash (`-Os`)
- **Full IPv4 + TCP + HTTP/1.1:** ~47.1 KiB flash (`-Os`)
- **Full Dual-Stack IPv4 + IPv6 + NDP/SLAAC + TCP + HTTP/1.1 + IGMPv2 + SNTPv4:** ~77.2 KiB flash (`-Os`)

## Data-Path Architecture Highlights

- **Zero-Copy Prepend/Pull:** Inbound packets are leased once from `core::packet_pool` and peeled in-place (`pull`/`trim`) across L2/L3/L4; outbound packets reserve headroom and prepend headers in-place with zero intermediate copies.
- **Zero-Stack TCP TX:** `tcp_layer` copies ring slices directly into the leased `packet_buffer` via `ring_slices()` + `send_segment_parts()`, avoiding large stack buffers on Cortex-M tasks.
- **Zero Heap Allocation:** All tables (ARP, NDP Neighbor Cache, DNS Cache, UDP endpoints, TCP TCBs, IGMP groups) are compile-time fixed-capacity `std::array`s verified by `check_no_alloc.py` in CI.
