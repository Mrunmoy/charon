// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file header.hpp
/// @brief RFC 768 UDP header codec and IPv4 pseudo-header checksum helpers.

#pragma once

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/ipv6/header.hpp"
#include "charon/netif/address.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace charon::udp
{

/// @brief Fixed UDP header length in bytes (RFC 768).
inline constexpr size_t k_header_size = 8U;

/// @brief Inclusive start of the IANA / RFC 6056 ephemeral port range.
inline constexpr uint16_t k_ephemeral_port_min = 49152U;

/// @brief Inclusive end of the IANA / RFC 6056 ephemeral port range.
inline constexpr uint16_t k_ephemeral_port_max = 65535U;

/// @brief Decoded RFC 768 UDP header fields in host byte order.
struct header
{
    uint16_t src_port{0}; ///< Source port (0 if unused by sender).
    uint16_t dst_port{0}; ///< Destination port.
    uint16_t length{0};   ///< Total UDP length in bytes (header + payload, >= 8).
    uint16_t checksum{0}; ///< Transmitted UDP checksum (0x0000 indicates omitted over IPv4).
};

/// @brief Source and destination UDP port pair for segment serialization.
struct port_pair
{
    uint16_t src{0}; ///< Source UDP port.
    uint16_t dst{0}; ///< Destination UDP port.
};

/// @brief Source and destination IPv4 addresses used in the UDP pseudo-header.
struct ipv4_endpoints
{
    netif::ipv4_address src{}; ///< IPv4 source address.
    netif::ipv4_address dst{}; ///< IPv4 destination address.
};

/// @brief IPv4 pseudo-header fields required for RFC 768 UDP checksum calculation.
struct ipv4_pseudo_header
{
    netif::ipv4_address src{}; ///< IPv4 source address.
    netif::ipv4_address dst{}; ///< IPv4 destination address.
    uint16_t udp_length{0};    ///< UDP segment length in bytes (header + payload).
};

/// @brief Compute the RFC 768 / RFC 1071 16-bit one's-complement UDP checksum over IPv4.
/// @param pseudo IPv4 pseudo-header covering source IP, destination IP, protocol 17, and UDP
/// length.
/// @param udp_segment Complete UDP segment bytes (header + payload).
/// @return 16-bit checksum in host byte order (0x0000 indicates valid checksum on verification).
[[nodiscard]] uint16_t compute_ipv4_checksum(const ipv4_pseudo_header& pseudo,
                                             std::span<const uint8_t> udp_segment) noexcept;

/// @brief Parse and validate a UDP segment header and its IPv4 pseudo-header checksum.
/// @param endpoints Source and destination IPv4 addresses for pseudo-header verification.
/// @param udp_segment Complete IPv4 payload beginning at the UDP header.
/// @return Decoded @ref header, @ref core::error::invalid_length, or @ref
/// core::error::bad_checksum.
[[nodiscard]] inline core::result<header>
parse_header(const ipv4_endpoints& endpoints, const std::span<const uint8_t> udp_segment) noexcept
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
            ipv4::pseudo_header_sum(endpoints.src, endpoints.dst, ipv4::protocol::udp, hdr.length) +
            static_cast<uint32_t>(hdr.src_port) + static_cast<uint32_t>(hdr.dst_port) +
            static_cast<uint32_t>(hdr.length) + static_cast<uint32_t>(hdr.checksum);
        const std::span<const uint8_t> payload =
            udp_segment.subspan(k_header_size, static_cast<size_t>(hdr.length) - k_header_size);
        if (core::internet_checksum_seeded(seed, payload) != 0U)
        {
            return core::error::bad_checksum;
        }
    }

    return hdr;
}

/// @brief Serialize a UDP header into @p udp_segment and populate the RFC 768 IPv4 checksum.
/// @param ports Source and destination UDP ports.
/// @param endpoints Source and destination IPv4 addresses for pseudo-header checksum calculation.
/// @param udp_segment Complete UDP segment buffer (8-byte header followed by payload bytes).
/// @return @ref core::error::ok or @ref core::error::invalid_length.
/// @note Per RFC 768, a computed checksum of 0x0000 is encoded on the wire as 0xFFFF.
[[nodiscard]] inline core::error write_segment_header(const port_pair& ports,
                                                      const ipv4_endpoints& endpoints,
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
    const uint32_t seed =
        ipv4::pseudo_header_sum(endpoints.src, endpoints.dst, ipv4::protocol::udp, seg_len) +
        static_cast<uint32_t>(ports.src) + static_cast<uint32_t>(ports.dst) +
        static_cast<uint32_t>(seg_len);
    uint16_t csum = core::internet_checksum_seeded(seed, udp_segment.subspan(k_header_size));
    // RFC 768: If the computed checksum is zero, it is transmitted as all ones (0xFFFF).
    if (csum == 0U)
    {
        csum = 0xFFFFU;
    }
    core::store_be16(udp_segment.subspan<6U, 2U>(), csum);
    return core::error::ok;
}

/// @brief Source and destination IPv6 addresses used in the RFC 8200 Section 8.1 UDP pseudo-header.
struct ipv6_endpoints
{
    netif::ipv6_address src{}; ///< IPv6 source address.
    netif::ipv6_address dst{}; ///< IPv6 destination address.
};

/// @brief Parse and validate a UDP segment header and mandatory RFC 8200 Section 8.1 IPv6 checksum.
/// @param endpoints Source and destination IPv6 addresses for pseudo-header verification.
/// @param udp_segment Complete IPv6 payload beginning at the UDP header.
/// @return Decoded @ref header, @ref core::error::invalid_length, or @ref
///         core::error::bad_checksum (including when transmitted checksum is 0x0000).
[[nodiscard]] inline core::result<header>
parse_ipv6_header(const ipv6_endpoints& endpoints,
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

    // RFC 8200 Section 8.1: UDP checksum of 0x0000 over IPv6 is illegal and MUST be discarded.
    if (hdr.checksum == 0U)
    {
        return core::error::bad_checksum;
    }

    core::checksum_accumulator acc;
    ipv6::add_pseudo_header(acc, endpoints.src, endpoints.dst,
                            static_cast<uint8_t>(ipv6::next_header::udp), hdr.length);
    acc.add_bytes(udp_segment.subspan(0U, hdr.length));
    if (acc.finalize() != 0U)
    {
        return core::error::bad_checksum;
    }

    return hdr;
}

/// @brief Serialize a UDP header into @p udp_segment with the RFC 8200 Section 8.1 IPv6 checksum.
/// @param ports Source and destination UDP ports.
/// @param endpoints Source and destination IPv6 addresses for pseudo-header calculation.
/// @param udp_segment Complete UDP segment buffer (8-byte header followed by payload bytes).
/// @return @ref core::error::ok or @ref core::error::invalid_length.
/// @note Per RFC 8200 Section 8.1, a computed checksum of 0x0000 is transmitted as 0xFFFF.
[[nodiscard]] inline core::error
write_ipv6_segment_header(const port_pair& ports, const ipv6_endpoints& endpoints,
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
    core::store_be16(udp_segment.subspan<6U, 2U>(), 0U);

    core::checksum_accumulator acc;
    ipv6::add_pseudo_header(acc, endpoints.src, endpoints.dst,
                            static_cast<uint8_t>(ipv6::next_header::udp), seg_len);
    acc.add_bytes(udp_segment);
    uint16_t csum = acc.finalize();
    if (csum == 0U)
    {
        csum = 0xFFFFU;
    }
    core::store_be16(udp_segment.subspan<6U, 2U>(), csum);
    return core::error::ok;
}

} // namespace charon::udp
