# Charon Test Strategy (TDD)

`charon` is developed hardware-free using strict Test-Driven Development (TDD) with GoogleTest / GoogleMock on Linux host builds.

## 1. Test Pyramid
1. **Unit Tests (per module `src/<mod>/tests/test_<mod>.cpp`):**
   - Pure deterministic logic, bounds-checked parsing/serialization, checksums, state transitions, wraparound arithmetic, and explicit resource-exhaustion paths.
   - Zero real-time sleeps: all timing uses injected `mock_clock` with explicit `advance_ms()`.
   - Deterministic `mock_entropy` for reproducible sequence numbers, XIDs, and TXIDs.
2. **Simulated Network Integration Tests:**
   - Two `charon` stack instances (or a stack + scripted peer) wired over an in-memory `virtual_wire` supporting configurable packet loss, bit corruption, duplication, reordering, latency, and link flaps.
3. **Static Allocation Verification (`charon_no_dynamic_allocation`):**
   - Registered as a CTest target running `tools/check_no_alloc.py` against all compiled `charon` static archives.
4. **Sanitizer Builds (`host-sanitizers` preset):**
   - AddressSanitizer (`-fsanitize=address`) + UndefinedBehaviorSanitizer (`-fsanitize=undefined`) on every milestone.
5. **Fuzz Testing (Milestone 2+):**
   - LibFuzzer harnesses for Ethernet, ARP, IPv4, ICMP, UDP, DHCP, DNS, TCP, and IPv6 parsers.
6. **Linux TAP Interoperability (Milestone 2+):**
   - Host Linux kernel peer over `/dev/net/tun` using `ping`, `netcat`, `iperf3`, `tcpdump`, `Scapy`, and `tc netem` impairment profiles inside isolated network namespaces.

## 2. Mandatory Test Categories per Protocol Module
- Valid RFC-compliant happy paths and edge cases.
- Truncated, oversized, malformed, and invalid-checksum packets.
- Invalid state transitions and unexpected flags/options.
- Timer expiration, retransmission backoff, and 32-bit/64-bit wraparound.
- Pool, table, queue, and socket exhaustion with clean recovery.
- Repeated init/shutdown cycles.
