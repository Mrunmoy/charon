// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/udp/header.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/ipv4/header.hpp"

#include <limits>

namespace charon::udp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

[[nodiscard]] constexpr uint32_t pseudo_header_sum(const ipv4_endpoints& endpoints,
                                                   const uint16_t udp_len) noexcept
{
    return (endpoints.src.value >> 16U) + (endpoints.src.value & 0xFFFFU) +
           (endpoints.dst.value >> 16U) + (endpoints.dst.value & 0xFFFFU) +
           static_cast<uint32_t>(ipv4::protocol::udp) + static_cast<uint32_t>(udp_len);
}

} // namespace

// ── codec ────────────────────────────────────────────────────

uint16_t compute_ipv4_checksum(const ipv4_pseudo_header& pseudo,
                               const std::span<const uint8_t> udp_segment) noexcept
{
    const ipv4_endpoints endpoints{pseudo.src, pseudo.dst};
    return core::internet_checksum_seeded(pseudo_header_sum(endpoints, pseudo.udp_length),
                                          udp_segment);
}

core::result<header> parse_header(const ipv4_endpoints& endpoints,
                                  const std::span<const uint8_t> udp_segment) noexcept
{
    if (udp_segment.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    header hdr{};
    hdr.src_port = core::load_be16(udp_segment.subspan<0U, 2U>());
    hdr.dst_port = core::load_be16(udp_segment.subspan<2U, 2U>());
    hdr.length = core::load_be16(udp_segment.subspan<4U, 2U>());
    hdr.checksum = core::load_be16(udp_segment.subspan<6U, 2U>());

    if (hdr.length < k_header_size || hdr.length > udp_segment.size())
    {
        return core::error::invalid_length;
    }

    // RFC 768: A transmitted checksum of 0x0000 means the sender omitted the checksum over IPv4.
    if (hdr.checksum != 0U)
    {
        // Fold pseudo-header (6 words) + already-loaded UDP header (4 words) in registers
        // (max 10 * 0xFFFF = 0x9FFF6) so we only read the payload span from memory.
        const uint32_t seed =
            pseudo_header_sum(endpoints, hdr.length) + static_cast<uint32_t>(hdr.src_port) +
            static_cast<uint32_t>(hdr.dst_port) + static_cast<uint32_t>(hdr.length) +
            static_cast<uint32_t>(hdr.checksum);
        const std::span<const uint8_t> payload =
            udp_segment.subspan(k_header_size, static_cast<size_t>(hdr.length) - k_header_size);
        if (core::internet_checksum_seeded(seed, payload) != 0U)
        {
            return core::error::bad_checksum;
        }
    }

    return hdr;
}

core::error write_segment_header(const port_pair& ports, const ipv4_endpoints& endpoints,
                                 const std::span<uint8_t> udp_segment) noexcept
{
    if (udp_segment.size() < k_header_size ||
        udp_segment.size() > std::numeric_limits<uint16_t>::max())
    {
        return core::error::invalid_length;
    }

    const uint16_t seg_len = static_cast<uint16_t>(udp_segment.size());
    core::store_be16(udp_segment.subspan<0U, 2U>(), ports.src);
    core::store_be16(udp_segment.subspan<2U, 2U>(), ports.dst);
    core::store_be16(udp_segment.subspan<4U, 2U>(), seg_len);

    // Fold pseudo-header (6 words) + UDP header (3 non-zero words; checksum field is 0) in
    // registers (max 9 * 0xFFFF = 0x8FFF7) so we only read the payload span from memory.
    const uint32_t seed = pseudo_header_sum(endpoints, seg_len) + static_cast<uint32_t>(ports.src) +
                          static_cast<uint32_t>(ports.dst) + static_cast<uint32_t>(seg_len);
    uint16_t csum = core::internet_checksum_seeded(seed, udp_segment.subspan(k_header_size));
    // RFC 768: If the computed checksum is zero, it is transmitted as all ones (0xFFFF).
    if (csum == 0U)
    {
        csum = 0xFFFFU;
    }
    core::store_be16(udp_segment.subspan<6U, 2U>(), csum);
    return core::error::ok;
}

} // namespace charon::udp
