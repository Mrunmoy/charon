// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/udp/header.hpp"

#include "charon/core/checksum.hpp"
#include "charon/ipv4/header.hpp"

namespace charon::udp
{

// ── codec ────────────────────────────────────────────────────

uint16_t compute_ipv4_checksum(const ipv4_pseudo_header& pseudo,
                               const std::span<const uint8_t> udp_segment) noexcept
{
    const uint32_t seed =
        ipv4::pseudo_header_sum(pseudo.src, pseudo.dst, ipv4::protocol::udp, pseudo.udp_length);
    return core::internet_checksum_seeded(seed, udp_segment);
}

} // namespace charon::udp
