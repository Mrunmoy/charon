# Charon Known Limitations

Tracked honestly across milestones.

## 1. Restricted Non-RFC Specifications
- **IEEE Std 802.3-2022** and **IEEE Std 802.1Q-2022** are copyrighted IEEE standards and are not mirrored in `references/`. Ethernet II framing relies on RFC 894 / RFC 2464 and publicly documented EtherType / 802.1Q TPID (`0x8100`) structures.

## 2. Target Platform Integration Notes
- Projects configured with an older C++ standard at the root (e.g., C++17) should enable `cxx_std_20` on the `charon` library and adapter targets (supported by GCC 11+, Clang 14+, and `arm-none-eabi-g++` 12.3+).
- Embedded targets without a hardware TRNG must supply a seeded platform CSPRNG behind `pal::entropy_source`; returning an I/O error from `fill_bytes()` causes TCP ISN, DNS TXID, and DHCP XID generation to fail safely.
