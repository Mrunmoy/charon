# Charon Examples

Self-contained, zero-allocation C++20 examples (`-fno-exceptions -fno-rtti`) demonstrating common embedded networking patterns with Charon.

Every in-memory example runs directly on the host with **zero `sudo` or TAP setup** and is compiled and smoke-tested automatically via CTest in CI.

## Building & Running

```bash
cmake --preset host-debug
cmake --build --preset host-debug -j

# Run all examples via CTest
ctest --preset host-debug -R '^example_' --output-on-failure

# Or run any example binary directly
./build/host-debug/examples/charon_example_baremetal_pal_skeleton
./build/host-debug/examples/charon_example_dhcp_dns_sntp
```

## Example Catalog

### Platform & Hardware Bring-Up
| Example | Source | What It Demonstrates |
|---|---|---|
| **Bare-Metal / RTOS PAL Skeleton** | [baremetal_pal_skeleton/main.cpp](baremetal_pal_skeleton/main.cpp) | Copy-paste starter template implementing custom `frame_driver`, `monotonic_clock`, and `entropy_source` with static `packet_pool` and a bare-metal superloop |
| **Linux TAP Ping** | [linux_tap_ping/main.cpp](linux_tap_ping/main.cpp) | Running Charon on a real Linux `tap0` interface responding to host `ping` / ARP |

### Provisioning, Discovery & Time Sync
| Example | Source | What It Demonstrates |
|---|---|---|
| **RFC 5227 Static IP ACD** | [acd_static_ip/main.cpp](acd_static_ip/main.cpp) | ARP probing before claiming a static/link-local IP (`169.254.x.x`), detecting a conflict, and falling back to an alternate address |
| **DHCPv4 → DNS → SNTP Bring-Up** | [dhcp_dns_sntp/main.cpp](dhcp_dns_sntp/main.cpp) | Classic device boot sequence: acquire DHCPv4 lease + Option 6 DNS server, resolve `pool.ntp.org`, and sync wall-clock time via SNTPv4 |

### Transport & Streaming (UDP / Multicast / TCP)
| Example | Source | What It Demonstrates |
|---|---|---|
| **UDP Echo Client / Server** | [udp_echo/main.cpp](udp_echo/main.cpp) | Fixed-port server and ephemeral-port client exchanging datagrams via `udp::udp_layer` and `udp::datagram_observer` |
| **UDP Multicast + IGMPv2** | [udp_multicast_igmp/main.cpp](udp_multicast_igmp/main.cpp) | Joining and leaving multicast group `239.255.42.1` via `igmp::igmp_layer` with IPv4 multicast filtering |
| **TCP Echo Server + Backpressure** | [tcp_echo_server/main.cpp](tcp_echo_server/main.cpp) | Passive TCP listener with a bounded staging buffer using `set_recv_paused(true/false)` to advertise `RWIN=0` backpressure |
| **Resilient TCP Client + Reconnect** | [tcp_client_reconnect/main.cpp](tcp_client_reconnect/main.cpp) | Outbound TCP telemetry client with 2-byte length-prefixed framing, RST detection, backoff timer, and automatic reconnection |

## Shared In-Memory Wire Helper

Most host-runnable examples use [common/virtual_wire.hpp](common/virtual_wire.hpp) to connect two `charon_examples::ipv4_node` instances over `charon::pal::mock::mock_frame_driver` so the example code stays focused on the protocol API rather than harness boilerplate. For a completely standalone hardware port without mocks, start with [baremetal_pal_skeleton/main.cpp](baremetal_pal_skeleton/main.cpp).
