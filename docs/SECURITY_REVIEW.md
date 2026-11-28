# Charon Security Review

## Memory Safety & Resource Exhaustion

| Threat Class | Mitigation in `charon` | Verification |
|---|---|---|
| Heap fragmentation / OOM / UAF | Zero dynamic allocation across all 17 static libraries; RAII `packet_lease` and `sntp_client` destructor; generation-checked `tcp::connection_handle` | `tools/check_no_alloc.py`, ASan + UBSan |
| Stack overflow on MCU tasks | No large stack buffers (TCP TX copies ring slices straight into `packet_lease`), iterative parsers (no unbounded recursion) | Code review + ASan |
| Parser OOB / integer overflow | Bounds-checked `std::span` / `byte_reader` / `byte_writer` across all 12 wire parsers; overflow-checked `Content-Length` & sequence arithmetic | `fuzz/test_fuzz_parsers.cpp` (10,000 inputs under ASan+UBSan) |
| Infinite option/pointer loops | DNS backward-only compression pointers (`target < pos`, RFC 1035), NDP zero-length option discard (RFC 4861 §4.6), IPv6 max 8 extension headers | Unit tests + fuzz suite |

## Protocol-Specific Security Mitigations

- **Ethernet / 802.1Q (`charon::eth`):** Rejects multicast source MACs, reserved VLAN ID `4095`, double-tagged QinQ (`0x8100`/`0x88A8`), and oversize frames.
- **TCP (`charon::tcp`):**
  - RFC 5961 §3.2 blind RST mitigation (exact `SEQ == RCV.NXT`, in-window challenge ACK).
  - RFC 5961 §4.2 blind SYN mitigation (any SYN in synchronized state triggers challenge ACK).
  - RFC 6528 4-tuple FNV-1a hashed ISN fallback when entropy is absent.
  - Per-listener `max_half_open` limit resisting SYN flood TCB exhaustion.
  - RFC 9293 §3.10.7.4 `SND.WL1`/`SND.WL2` window-update ordering.
- **DNS (`charon::dns`):** RFC 5452 anti-spoofing tuple check (`port`, `txid`, `server_ip`, case-insensitive `QNAME`, `QTYPE`), backward-only compression pointers, and `TC=1` non-caching.
- **IPv6 & NDP (`charon::ipv6`, `charon::icmpv6`):**
  - RFC 4291 §2.5.3 & §2.7 loopback and multicast source rejection on wire.
  - RFC 4861 mandatory `Hop Limit == 255` on all RS/RA/NS/NA messages (prevents off-link NDP spoofing).
  - RFC 4861 §7.2.5 unsolicited NA cache-poisoning prevention (ignores NAs without an existing cache or pending entry; respects Override flag).
  - RFC 4862 §5.4.3 DAD conflict isolation (unicast NS for tentative address discarded).
- **SNTPv4 (`charon::sntp`):** RFC 4330 §5 originate timestamp nonce matching, source IP/port check, `LI == 3` and `stratum > 15` rejection, Kiss-o'-Death (`stratum == 0`) handling, and Era 1 (post-2036) support.
- **HTTP/1.1 (`charon::http`):** RFC 9110 `tchar` header-name validation (blocks obs-fold and whitespace-before-colon), CR/LF/NUL/CTL rejection on request & response fields, framing header ownership in `write_request()`, and RFC 9112 §6.3 simultaneous `Transfer-Encoding` + `Content-Length` smuggling rejection.
