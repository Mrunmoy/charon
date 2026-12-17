# Charon Security Review

## 1. Threat Model & Assumptions
- All bytes received from any `pal::frame_driver` are treated as untrusted, adversarial input.
- No packet parser may dereference unvalidated offsets, cast raw buffers to packed structs, trigger signed integer overflow, or loop unboundedly.
- Production entropy must be supplied by an injected `pal::entropy_source`. Deterministic mock entropy is strictly restricted to test targets.
- **Platform Entropy Note:** On embedded targets without a hardware TRNG, a failing `pal::rtos::rtos_entropy` callback translates to `core::error::io_error` on the first call, causing TCP ISN, DNS TXID, and DHCP XID generation to fail closed. Deployments on platforms without a hardware TRNG must seed a cryptographically strong PRNG from available platform entropy and document the residual risk.
- `charon` does not implement custom cryptographic primitives; TLS 1.3 (RFC 9846) is integrated via a zero-allocation adapter boundary (`charon::tls::tls_session`) to an audited embedded TLS library.

## 2. Per-Module Security Audits

| Module | Review Status | Key Mitigations | Open Findings |
| :--- | :--- | :--- | :--- |
| Core (`byte_reader`, `checksum`, `packet_buffer`, `event_bus`, `timer_scheduler`) | Reviewed (M1, M8) | Fixed-extent span helpers, `memmove` overlap safety, carry-folded checksum, generational handles, non-recursive dispatch, zero heap allocation (`check_no_alloc.py`) | None |
| PAL (`frame_driver`, `monotonic_clock`, `entropy_source`, `rtos_adapter`) | Reviewed (M1, M8) | Construction-time `create()`/`valid()` validation, explicit `k_tx_busy` -> `would_block`, RX length bounds check (`rc <= dst.size()`) | Targets without hardware TRNG require a seeded CSPRNG (see §1) |
| Ethernet / 802.1Q VLAN / ARP | Reviewed (M2, M7, M8) | Single-tag `0x8100` bounds checks, QinQ (`0x88A8`/`0x9100`/nested `0x8100`) rejection, bounded ARP table & pending TX slots, gratuitous/spoofed entry guards | None |
| IPv4 / ICMPv4 / IGMPv2 | Reviewed (M2, M7, M8) | IHL/total-length/checksum validation, bounded reassembly (RFC 815), no Source Quench (RFC 6633), `multicast_filter` seam, IGMPv2 checksum & `hdr.dst` validation | None |
| IPv6 / ICMPv6 / NDP / SLAAC | Reviewed (M6, M8) | Loopback (`::1`) RX/TX rejection, RFC 5095 RH0 drop, RFC 6946 atomic fragment isolation, Hop-Limit 255 guard, RFC 4861 §7.2.5 unsolicited NA anti-poisoning, RFC 4862 §5.4.3 tentative NS discard, bounded 16-entry LRU cache | None |
| UDP | Reviewed (M3, M8) | Length and pseudo-header checksum validation, bounded binding table | None |
| ACD / DHCPv4 / DNS | Reviewed (M4, M8) | RFC 5227 conflict detection, DHCP option bounds & magic cookie checks, TXID/XID entropy, RFC 1035 label compression pointer loop & forward-reference guards | None |
| TCP | Reviewed (M5, M8) | RFC 9293 state machine, RFC 5961 blind RST/SYN/data mitigations, ISN entropy, fixed-size PCB pool, RTO/NewReno & persist timer bounds | None |
| SNTPv4 / HTTP/1.1 / TLS seam | Reviewed (M7, M8, v0.2.1) | SNTPv4 transmit-timestamp anti-spoofing nonce, KoD handling, NTP Era 1 support; HTTP RFC 9110 `tchar` header validation, `obs-fold`/bare-LF/CL+TE smuggling rejection; zero-alloc TLS transport seam; Mbed TLS `v3.6.8` LTS pinned by SHA-256 + `mbedtls_platform_zeroize()` secret clearing & error-path rollback | See [SECURITY_ADVISORIES.md](SECURITY_ADVISORIES.md) for residual TLS limitations |

## 3. Fuzzing & Sanitizer Coverage
- **Harness:** `fuzz/test_fuzz_parsers.cpp` exercises all 12 wire parsers (`eth`, `arp`, `ipv4`, `udp`, `tcp`, `dhcp`, `dns`, `ipv6` + extension headers, `icmpv6` + NDP options, `igmp`, `sntp`, `http`) under ASan + UBSan (`host-sanitizers`).
- **Structure-aware seed mutations:** 10 valid protocol seeds (IPv4, TCP with options, UDP, DHCP with magic cookie + options, DNS with compression pointer, IPv6 + extension headers, NDP options, IGMPv2, HTTP `Content-Length` and chunked responses) are mutated 500 times each (5,000 inputs) with bit flips, byte overwrites, truncations, and checksum fixups so deep option/compression/body-framing paths are exercised.
- **Random inputs:** 10,000 deterministic pseudo-random inputs across lengths `0..512` plus empty, all-zero, and all-`0xFF` edge cases.
- **Coverage-guided fuzzing:** `fuzz/fuzz_parsers_libfuzzer.cpp` provides `LLVMFuzzerTestOneInput` behind `-DCHARON_ENABLE_LIBFUZZER=ON` for Clang libFuzzer campaigns.

## 4. Third-Party TLS Advisory Tracking
- Independent upstream advisory verification, Charon reachability analysis, dependency provenance, and residual security limitations for Mbed TLS `v3.6.8` LTS are maintained in [SECURITY_ADVISORIES.md](SECURITY_ADVISORIES.md).
- Deferred cryptographic architecture enhancements (external Mbed TLS consumption, exported TLS targets, opaque PSA keys, injected trusted time, and Mbed TLS 4.x / TF-PSA-Crypto migration) are documented in [V0_3_0_TLS_INTEGRATION_PROPOSAL.md](V0_3_0_TLS_INTEGRATION_PROPOSAL.md).
