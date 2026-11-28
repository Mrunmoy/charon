# Charon Known Limitations

Tracked honestly across milestones.

## 1. Restricted Non-RFC Specifications
- **IEEE Std 802.3-2022** and **IEEE Std 802.1Q-2022** are copyrighted IEEE standards and are not mirrored in `references/`. Ethernet II framing relies on RFC 894 / RFC 2464 and publicly documented EtherType / 802.1Q TPID (`0x8100`) structures.

## 2. Current Implementation Scope
- **Milestones 0 and 1 complete** (`charon::core`, `charon::pal`, `charon::netif`); Milestones 2–8 are upcoming. No Layer 2–7 protocols are claimed complete yet.

## 3. Target Platform Integration Notes
- `ms-os` currently configures `CMAKE_CXX_STANDARD 17` at its root; integrating `charon` (C++20) will enable `cxx_std_20` on the `charon` and adapter targets (supported by `ms-os`'s `gcc-arm-embedded-12.3.rel1`).
- `ms-os` Zynq-7000 lacks a hardware TRNG (`hal::rngRead` returns `kNoSys`); production entropy on Zynq requires a seeded platform CSPRNG adapter.
