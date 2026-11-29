# Charon NetLab

Independent end-to-end interoperability, fault-injection, and validation laboratory for `charon`.

## Architecture & Isolation
- **`device/charon_device.cpp`:** Standalone native C++20 virtual embedded device (`-fno-exceptions -fno-rtti`, zero heap allocation inside all `charon` protocol layers) bound to a Linux TAP interface via [`charon::pal::linux_adapter::linux_tap_driver`](../src/pal/include/charon/pal/linux_platform.hpp). All application traffic under test flows exclusively through `charon`.
- **`harness/run_m1_interop.py`:** Launches inside a rootless Linux user + network namespace (`unshare -Unr`) with zero `sudo` and zero physical network attachment. Verifies ARP, ICMPv4 (64 B and fragmented 3000 B), UDP, and bidirectional/concurrent TCP against the real Linux kernel TCP/IP stack.
- **`faults/netem.py` & `harness/run_m2_tcp_reliability.py`:** Two-hop isolated bridge topology (`veth1 <-> veth0 -- br0 -- tap0 <-> charon_device`) enabling independent directional `tc qdisc netem` faults (loss, duplication, reordering, jitter, asymmetric bandwidth caps, 100% blackhole, link flap) plus rapid short-lived cycles, 256 KiB bidirectional streaming, small-window RX stall, RST/half-close, and TCB exhaustion recovery.
- **`harness/run_m3_protocols.py`:** Dual-stack IPv6 (NDP, ICMPv6 `ping -6`, UDPv6, TCPv6 32 KiB), IEEE 802.1Q VLAN 100 subinterface, DHCPv4 + DNS against real `dnsmasq`, mDNS/DNS-SD + IGMPv2 over real Linux multicast, HTTP/1.1 GET, SNTPv4 time sync, Mbed TLS 3.6.3 & wolfSSL 5.7.6 against real OpenSSL (encrypted echo + wrong-SNI rejection), and MQTT 3.1.1 QoS 1 against `mosquitto`.
- **`harness/run_m5_scale.py`:** Configurable multi-device scale orchestrator (1 → 1023 independent `charon_device` instances on an isolated single Linux bridge `10.78.0.1/16`, bounded by Linux `BR_MAX_PORTS`), running mixed concurrent TCP/UDP/ICMP workloads, latency percentiles, separate host-harness vs Charon-device RSS/CPU overhead accounting, and strict zero-leak verification across all N devices.
- **`device/lwip_device.cpp` & `harness/run_m6_compare.py`:** Equivalent standalone `lwIP 2.2.0` (`NO_SYS=1`) virtual device over the exact same Linux TAP PAL driver, running fair head-to-head real-network comparisons (ICMP, UDP, 256 KiB TCP bulk, 4×16 KiB concurrent TCP, 32 KiB `tc netem` faulted TCP) plus direct `charon_device <-> lwip_device` cross-stack TCP interoperability over an isolated bridge.
- **`harness/run_m7_soak.py` & `report/generate_report.py`:** Configurable continuous soak runner (`--duration 15s|5m|1h|24h|0`) with scheduled deterministic `tc netem` fault windows, independent host-side watchdog (liveness, stall/deadlock, and RSS drift detection), post-fault recovery pass, and zero-dependency standalone HTML + consolidated JSON report generation (`netlab_report.html`).
- **`docker/Dockerfile` & `run.py`:** Multi-stage reproducible Ubuntu 24.04 container with independent network peers (`dnsmasq`, `mosquitto`, `nginx-light`, `openssl`, `avahi-daemon`, `chrony`, `radvd`, `tcpdump`, `tshark`, `scapy`, `lwip_device`) and unified CLI (`--suite all` runs M1, M2, M3, and M5 scale with `--devices 20`; `--suite compare` runs M6; `--suite soak` runs M7). Every run generates `summary.json`, `netlab_consolidated.json`, and `netlab_report.html`. Runs with `--network=none --cap-add=NET_ADMIN --cap-add=NET_RAW --device=/dev/net/tun` (**no `--privileged`**, zero physical network exposure).

## Quick Start (Host Rootless)
```bash
cmake --preset host-debug
cmake --build --preset host-debug --target charon_device
python3 netlab/run.py --suite all --device-bin build/host-debug/netlab/charon_device
python3 netlab/run.py --suite scale --devices 100 --device-bin build/host-debug/netlab/charon_device
python3 netlab/run.py --suite compare --device-bin build/host-tls/netlab/charon_device --lwip-bin build/host-tls/netlab/lwip_device
python3 netlab/run.py --suite soak --devices 10 --duration 30s --device-bin build/host-debug/netlab/charon_device
```

## Quick Start (Reproducible Docker — All Peers Including Mosquitto & Dual TLS)
```bash
python3 netlab/run.py --docker-build --suite all --artifacts-dir build/netlab-docker-artifacts
```

## Raspberry Pi (ARM Linux) & Extended Nightly CI
- See [`docs/RASPBERRY_PI.md`](docs/RASPBERRY_PI.md) for native ARM64 build presets (`cmake --preset netlab-release`), device-population sizing on Raspberry Pi 4/5, and dedicated 24-hour soak instructions.
- Extended scale/compare/soak runs are automated nightly and on demand via [`.github/workflows/netlab-extended.yml`](../.github/workflows/netlab-extended.yml), uploading standalone `netlab_report.html` and `netlab_consolidated.json` artifacts.

## Applicable RFC References
- [RFC 826](https://www.rfc-editor.org/rfc/rfc826.txt) (ARP) & IEEE 802.1Q (VLAN)
- [RFC 791](https://www.rfc-editor.org/rfc/rfc791.txt) & [RFC 815](https://www.rfc-editor.org/rfc/rfc815.txt) (IPv4 & Fragment Reassembly)
- [RFC 792](https://www.rfc-editor.org/rfc/rfc792.txt) (ICMPv4) & [RFC 2236](https://www.rfc-editor.org/rfc/rfc2236.txt) (IGMPv2)
- [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.txt) (IPv6), [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.txt) (ICMPv6), [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.txt) (NDP)
- [RFC 768](https://www.rfc-editor.org/rfc/rfc768.txt) (UDP) & [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.txt) (TCP)
- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.txt) (DHCPv4), [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.txt) (DNS), [RFC 6762](https://www.rfc-editor.org/rfc/rfc6762.txt)/[6763](https://www.rfc-editor.org/rfc/rfc6763.txt) (mDNS/DNS-SD)
- [RFC 4330](https://www.rfc-editor.org/rfc/rfc4330.txt) (SNTPv4), [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.txt) (HTTP/1.1), [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.txt) (TLS 1.3), OASIS MQTT v3.1.1
