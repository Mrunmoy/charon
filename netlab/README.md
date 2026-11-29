# Charon NetLab

Independent end-to-end interoperability, fault-injection, and validation laboratory for `charon`.

## Architecture & Isolation
- **`device/charon_device.cpp`:** Standalone native C++20 virtual embedded device (`-fno-exceptions -fno-rtti`, zero heap allocation inside all `charon` protocol layers) bound to a Linux TAP interface via [`charon::pal::linux_adapter::linux_tap_driver`](../src/pal/include/charon/pal/linux_platform.hpp). All application traffic under test flows exclusively through `charon`.
- **`harness/run_m1_interop.py`:** Launches inside a rootless Linux user + network namespace (`unshare -Unr`) with zero `sudo` and zero physical network attachment. Verifies ARP, ICMPv4 (64 B and fragmented 3000 B), UDP, and bidirectional/concurrent TCP against the real Linux kernel TCP/IP stack.
- **`faults/netem.py` & `harness/run_m2_tcp_reliability.py`:** Two-hop isolated bridge topology (`veth1 <-> veth0 -- br0 -- tap0 <-> charon_device`) enabling independent directional `tc qdisc netem` faults (loss, duplication, reordering, jitter, asymmetric bandwidth caps, 100% blackhole, link flap) plus rapid short-lived cycles, 256 KiB bidirectional streaming, small-window RX stall, RST/half-close, and TCB exhaustion recovery.

## Quick Start
```bash
cmake --preset host-debug
cmake --build --preset host-debug --target charon_device
python3 netlab/harness/run_m1_interop.py \
  --device-bin build/host-debug/netlab/charon_device \
  --report-out build/host-debug/netlab_m1_report.json
python3 netlab/harness/run_m2_tcp_reliability.py \
  --device-bin build/host-debug/netlab/charon_device \
  --report-out build/host-debug/netlab_m2_report.json
```

## Applicable RFC References
- [RFC 826](https://www.rfc-editor.org/rfc/rfc826.txt) (ARP)
- [RFC 791](https://www.rfc-editor.org/rfc/rfc791.txt) & [RFC 815](https://www.rfc-editor.org/rfc/rfc815.txt) (IPv4 & Fragment Reassembly)
- [RFC 792](https://www.rfc-editor.org/rfc/rfc792.txt) (ICMPv4)
- [RFC 768](https://www.rfc-editor.org/rfc/rfc768.txt) (UDP)
- [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.txt) (TCP)
