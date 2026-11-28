# `charon::dhcp`

Zero-allocation RFC 2131 / RFC 2132 DHCPv4 client state machine over `charon::udp`.

## Implemented RFCs
- [RFC 2131 — Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131)
- [RFC 2132 — DHCP Options and BOOTP Vendor Extensions](https://www.rfc-editor.org/rfc/rfc2132)

## Key Components
- [`message.hpp`](include/charon/dhcp/message.hpp): Bounds-checked BOOTP/DHCPv4 parser and serializer (300-byte minimum BOOTP padding per RFC 951/1542) supporting Option 52 (`option_overload`) over `file`/`sname`, Subnet Mask (1), Router (3), DNS Servers (6), Requested IP (50), Lease Time (51), Message Type (53), Server Identifier (54), Parameter Request List (55), Renewal Time T1 (58), and Rebinding Time T2 (59). RFC 3396 split-option concatenation is not needed for these fixed-width options.
- [`dhcp_client.hpp`](include/charon/dhcp/dhcp_client.hpp): Non-blocking state machine (`idle -> selecting -> requesting -> bound -> renewing -> rebinding`) with exponential backoff, RFC 2131 T1/T2 lease timers, `DHCPDECLINE` (for RFC 5227 ACD conflicts), `DHCPRELEASE`, and automatic `network_interface::set_ipv4_config()` updates.
