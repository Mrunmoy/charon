# Charon Physical Ethernet Qualification Report — pynq-z2

- **Timestamp (UTC)**: `2026-12-12T12:14:09Z`
- **Git Revision**: `b9ac17bc917c`
- **Target IPv4**: `192.168.8.194` | **IPv6 LL**: `fe80::282a:e0ff:fe00:1515` | **MAC**: `2a:2a:e0:00:15:15`
- **Interface**: `enp0s31f6`
- **Overall**: **PASS** (PASS: 22, FAIL: 0, SKIP: 0)

| Test | Status | Duration (s) | Summary |
| :--- | :---: | :---: | :--- |
| `arp_icmpv4_64b` | **PASS** | 0.84 | 5/5 echo + ARP resolved (2a:2a:e0:00:15:15), p50=0.122ms |
| `icmpv4_1472b_mtu` | **PASS** | 0.83 | 5/5 1472B DF echo, p50=0.442ms |
| `icmpv4_fragmentation_3000b` | **PASS** | 0.83 | 5/5 3000B fragmented echo, p50=0.707ms |
| `dhcp_lease_verification` | **PASS** | 0.00 | HTTP 200, ip4=192.168.8.194, dhcp_bound=None |
| `ndp_icmpv6_link_local` | **PASS** | 3.37 | [wire] NDP=True, ICMPv6 LL 5/5, p50=0.158ms |
| `slaac_unicast_ra` | **PASS** | 1.79 | [wire] SLAAC formed fd43:4852:4e00:0:282a:e0ff:fe00:1515, ICMPv6 ULA 3/3 |
| `dns_resolution_e2e` | **PASS** | 0.00 | HTTP 200, resolved=192.168.8.243, server_logged=1 |
| `udp_echo_ipv4_integrity` | **PASS** | 0.00 | 15/15 OK, corrupt=0, p50=0.201ms |
| `udp_echo_ipv4_fragmented` | **PASS** | 0.01 | 6/6 fragmented UDP OK, corrupt=0 |
| `udp_echo_ipv6_integrity` | **PASS** | 0.27 | [wire] 10/10 UDPv6 OK (fd43:4852:4e00:0:282a:e0ff:fe00:1515:9000), corrupt=0 |
| `tcp_echo_ipv4_integrity` | **PASS** | 0.00 | 5/5 TCP frames OK, corrupt=0, p50=0.35ms |
| `tcp_echo_ipv6_integrity` | **PASS** | 0.26 | [wire] 3/3 TCPv6 OK (fd43:4852:4e00:0:282a:e0ff:fe00:1515:9001), fin_clean=False |
| `tcp_churn_and_backpressure` | **PASS** | 0.01 | churn=9/9 OK, 16KiB_backpressure=True |
| `tcp_wire_out_of_order` | **PASS** | 0.33 | ok |
| `tcp_wire_rto_retransmission` | **PASS** | 1.27 | ok |
| `tcp_wire_zero_window` | **PASS** | 1.87 | ok |
| `http_server_status_and_echo` | **PASS** | 0.00 | GET /status=200, POST /echo=200 (512/512B) |
| `http_client_e2e` | **PASS** | 0.00 | cmd=200, remote_http=200, bytes=1024, crc= |
| `https_server_tls12_and_tls13` | **PASS** | 0.13 | TLS1.2=True, TLS1.3=True |
| `https_client_e2e` | **PASS** | 0.13 | cmd=200, remote_https=200, bytes=1024, crc= |
| `pool_exhaustion_and_leaks` | **PASS** | 1.00 | cmd=200, pool_free 63->63, heap_allocs=0 |
| `link_bounce_and_recovery` | **PASS** | 4.01 | host_recovery=4005.6ms, board_reported=2703ms, saw_down=True |
