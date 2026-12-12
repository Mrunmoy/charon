# Charon Known Limitations

Tracked honestly across milestones.

## 1. Restricted Non-RFC Specifications
- **IEEE Std 802.3-2022** and **IEEE Std 802.1Q-2022** are copyrighted IEEE standards and are not mirrored in `references/`. Ethernet II framing relies on RFC 894 / RFC 2464 and publicly documented EtherType / 802.1Q TPID (`0x8100`) structures.

## 2. Target Platform Integration Notes
- Projects configured with an older C++ standard at the root (e.g., C++17) should enable `cxx_std_20` on the `charon` library and adapter targets (supported by GCC 11+, Clang 14+, and `arm-none-eabi-g++` 12.3+).
- Embedded targets without a hardware TRNG must supply a seeded platform CSPRNG behind `pal::entropy_source`; returning an I/O error from `fill_bytes()` causes TCP ISN, DNS TXID, and DHCP XID generation to fail safely.
- When enabling full TLS 1.3 X.509 ECDSA P-256 peer certificate verification (`verify_peer=true`) on bare-metal targets with Mbed TLS, size network task stacks for peak crypto call depth (observed up to `33.7 KiB` on Cortex-A9 with default ECP tables, or `~7.1 KiB` on Cortex-M7 with `MBEDTLS_ECP_WINDOW_SIZE=2` and `MBEDTLS_ECP_FIXED_POINT_OPTIM=0`).
- `udp::send_params::dont_fragment` defaults to `true`; applications transmitting IPv4 UDP datagrams larger than the link MTU (`> 1472 B` payload on 1500 B Ethernet) must explicitly set `dont_fragment = false` to permit IPv4 fragmentation.
- See [PHYSICAL_QUALIFICATION_REPORT.md](PHYSICAL_QUALIFICATION_REPORT.md) for physical Ethernet qualification coverage and environment notes across NUCLEO-F746ZG and PYNQ-Z2.

