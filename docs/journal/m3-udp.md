# Milestone 3 — UDP (`charon::udp`)

## Goal
Implement a zero-allocation, RFC 768 / RFC 1122 §4.1 / RFC 6056 / RFC 8085 compliant Layer-4 UDP demultiplexer and transmitter over `charon::ipv4` to support both application datagrams and Milestone 4 control-plane protocols (DHCPv4, DNS).

## Architecture

```mermaid
flowchart LR
    App["App / DHCPv4 / DNS\n(datagram_observer)"]
    UDP["charon::udp::udp_layer\n(8-slot endpoint table)"]
    IPv4["charon::ipv4::ipv4_layer"]

    App -- "send() / send_buffer()" --> UDP
    UDP -- "prepend 8B hdr + pseudo-hdr csum" --> IPv4
    IPv4 -- "on_ipv4_payload(proto=17)" --> UDP
    UDP -- "exact IP -> wildcard 0.0.0.0" --> App
```

## Key Design Decisions
- **Dual TX API without duplication:** `send_buffer()` prepends the 8-byte UDP header directly into caller-owned `packet_lease` headroom (zero-copy), while `send()` acquires a buffer from `nif.pool()`, copies the payload span, and delegates to `send_buffer()`.
- **RFC 768 checksum edge cases:** Outbound checksums computed as `0x0000` are encoded on the wire as `0xFFFF`. Inbound packets over IPv4 with wire checksum `0x0000` are accepted as checksum-omitted per RFC 768; all non-zero checksums are verified over the IPv4 pseudo-header and UDP length.
- **Endpoint precedence:** Exact `(dst_port, dst_ip)` bindings take precedence over wildcard `(dst_port, 0.0.0.0)` bindings so unicast services and broadcast listeners (such as DHCPv4) coexist cleanly.
- **RFC 6056 ephemeral ports:** Port `0` allocates from `[49152, 65535]`, using `pal::entropy_source` when injected or a monotonic wraparound cursor otherwise.
