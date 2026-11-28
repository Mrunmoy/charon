# Charon Security Review

## 1. Threat Model & Assumptions
- All bytes received from any `pal::frame_driver` are treated as untrusted, adversarial input.
- No packet parser may dereference unvalidated offsets, cast raw buffers to packed structs, trigger signed integer overflow, or loop unboundedly.
- Production entropy must be supplied by an injected `pal::entropy_source`. Deterministic mock entropy is strictly restricted to test targets.
- **Platform Note (`ms-os` Zynq-7000):** `hal::rngRead` currently returns `kNoSys` on Zynq-7000. Deployments on platforms without a hardware TRNG must seed a cryptographically strong PRNG from available platform entropy and document the residual risk.
- `charon` does not implement custom cryptographic primitives; TLS 1.3 (RFC 9846) is integrated via an adapter boundary to an audited embedded TLS library.

## 2. Per-Module Security Audits

| Module | Review Status | Key Mitigations | Open Findings |
|---|---|---|---|
| Core (`byte_reader`, `checksum`, `packet_buffer`, `event_bus`) | Reviewed (M1) | Fixed-extent span helpers, `memmove` overlap safety, carry-folded checksum, generational handles, non-recursive dispatch | None |
| Ethernet / ARP | Pending M2 | Frame length checks, bounded ARP table & pending slots | None yet |
| IPv4 / ICMPv4 | Pending M2 | IHL/total-length/checksum validation, bounded reassembly, no Source Quench | None yet |
| UDP | Pending M3 | Length and pseudo-header checksum validation | None yet |
| DHCP / DNS | Pending M4 | Option bounds checks, TXID/XID entropy, label compression loop guards | None yet |
| TCP | Pending M5 | RFC 5961 blind-attack mitigations, ISN entropy, SYN/PCB bounds | None yet |
