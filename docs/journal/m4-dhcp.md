# Milestone 4 (2/3) — DHCPv4 Client (`charon::dhcp`)

## Goal
Implement an RFC 2131 / RFC 2132 / RFC 3396 compliant, zero-allocation DHCPv4 client over `charon::udp` so embedded interfaces can acquire, renew, rebind, decline, and release IPv4 leases automatically.

## State Machine

```mermaid
stateDiagram-v2
    [*] --> idle
    idle --> selecting : start() / DHCPDISCOVER
    selecting --> requesting : DHCPOFFER / DHCPREQUEST
    requesting --> bound : DHCPACK (configure netif)
    requesting --> selecting : DHCPNAK or max retries
    bound --> renewing : T1 elapsed / unicast DHCPREQUEST
    renewing --> bound : DHCPACK (lease_renewed)
    renewing --> rebinding : T2 elapsed / broadcast DHCPREQUEST
    renewing --> selecting : DHCPNAK (lease_lost)
    rebinding --> bound : DHCPACK (lease_renewed)
    rebinding --> selecting : lease expired or DHCPNAK (lease_lost)
    bound --> selecting : decline() / DHCPDECLINE
    bound --> idle : release() / DHCPRELEASE
```

## Key Design Decisions
- **Unconfigured broadcast TX seam:** Because `ipv4_layer::transmit` allows `0.0.0.0 -> 255.255.255.255` limited broadcast when unconfigured, `dhcp_client` runs directly over `charon::udp` without special raw-socket bypasses.
- **RFC 2131 Option Overload:** `parse_message()` honors Option 52 (`file` and `sname` overflow areas, only when Option 52 appears in the main options block) via the same bounds-checked TLV scanner.
- **ACD hook via `decline()`:** When paired with `charon::acd`, a conflict triggers `dhcp_client::decline()` to transmit `DHCPDECLINE`, clear the interface IP, and restart discovery.
