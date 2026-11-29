// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file header.hpp
/// @brief RFC 791 IPv4 header types, constants, and bounds-checked codec.

#pragma once

#include "charon/core/checksum.hpp"
#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::ipv4
{

/// @brief Minimum IPv4 header length in octets (IHL = 5).
inline constexpr size_t k_min_header_size = 20U;

/// @brief Maximum IPv4 header length in octets (IHL = 15).
inline constexpr size_t k_max_header_size = 60U;

/// @brief IPv4 version field value.
inline constexpr uint8_t k_version = 4U;

/// @brief Default IPv4 time-to-live (RFC 1700 / IANA).
inline constexpr uint8_t k_default_ttl = 64U;

/// @brief Don't Fragment (DF) flag bit in @ref header::flags_fragment.
inline constexpr uint16_t k_flag_df = 0x4000U;

/// @brief More Fragments (MF) flag bit in @ref header::flags_fragment.
inline constexpr uint16_t k_flag_mf = 0x2000U;

/// @brief 13-bit fragment offset mask (in 8-octet units) in @ref header::flags_fragment.
inline constexpr uint16_t k_frag_offset_mask = 0x1FFFU;

/// @brief Standard IANA IPv4 upper-layer protocol numbers.
enum class protocol : uint8_t
{
    icmp = 1U, ///< Internet Control Message Protocol (RFC 792).
    igmp = 2U, ///< Internet Group Management Protocol (RFC 2236 / 9776).
    tcp = 6U,  ///< Transmission Control Protocol (RFC 9293).
    udp = 17U, ///< User Datagram Protocol (RFC 768).
};

/// @brief Decoded IPv4 header (RFC 791 Section 3.1).
struct header
{
    uint8_t ihl_bytes{k_min_header_size}; ///< Header length in octets (20..60, multiple of 4).
    uint8_t dscp_ecn{0};                  ///< Differentiated Services / ECN byte.
    uint16_t total_length{0};             ///< Total datagram length (header + payload) in octets.
    uint16_t identification{0};           ///< Datagram identification field (RFC 6864).
    uint16_t flags_fragment{0};           ///< 3-bit flags + 13-bit fragment offset.
    uint8_t ttl{k_default_ttl};           ///< Time to live.
    uint8_t proto{0};                     ///< Upper-layer protocol number.
    uint16_t checksum{0};                 ///< Header checksum in host byte order.
    netif::ipv4_address src{};            ///< Source IPv4 address.
    netif::ipv4_address dst{};            ///< Destination IPv4 address.

    /// @brief Return true if the Don't Fragment (DF) flag is set.
    [[nodiscard]] constexpr bool dont_fragment() const noexcept
    {
        return (flags_fragment & k_flag_df) != 0U;
    }

    /// @brief Return true if the More Fragments (MF) flag is set.
    [[nodiscard]] constexpr bool more_fragments() const noexcept
    {
        return (flags_fragment & k_flag_mf) != 0U;
    }

    /// @brief Return the fragment offset in bytes.
    [[nodiscard]] constexpr uint16_t fragment_offset_bytes() const noexcept
    {
        return static_cast<uint16_t>((flags_fragment & k_frag_offset_mask) * 8U);
    }

    /// @brief Return true if this datagram is an IPv4 fragment (MF set or offset > 0).
    [[nodiscard]] constexpr bool is_fragment() const noexcept
    {
        return more_fragments() || (flags_fragment & k_frag_offset_mask) != 0U;
    }
};

// ── codec ────────────────────────────────────────────────────

/// @brief Parse and validate an IPv4 header from @p datagram, including RFC 1071 header checksum.
/// @param datagram Raw Layer-3 bytes (may contain trailing Ethernet padding).
/// @return Decoded @ref header, @ref core::error::invalid_length if truncated,
///         @ref core::error::malformed_packet if version != 4 / IHL < 5 / total_length < IHL,
///         or @ref core::error::bad_checksum if header checksum fails (RFC 1122 Section 3.2.1.2).
[[nodiscard]] core::result<header> parse_header(std::span<const uint8_t> datagram) noexcept;

/// @brief Serialize a 20-byte IPv4 header into @p out and populate its RFC 1071 checksum.
/// @param hdr Header fields to serialize (uses IHL = 5 / 20 bytes; @p hdr.checksum is ignored).
/// @param[out] out Destination span (must be at least @ref k_min_header_size bytes).
/// @return @ref core::error::ok, @ref core::error::invalid_length, or
///         @ref core::error::invalid_argument.
[[nodiscard]] core::error write_header(const header& hdr, std::span<uint8_t> out) noexcept;

/// @brief Map an IPv4 multicast address (224.0.0.0/4) to its RFC 1112 Ethernet MAC address.
/// @param mcast IPv4 multicast address.
/// @pre @p mcast.is_multicast() is true.
/// @return Ethernet multicast MAC (`01:00:5E:...`).
[[nodiscard]] constexpr netif::mac_address
multicast_mac_for(const netif::ipv4_address mcast) noexcept
{
    return {{
        0x01U,
        0x00U,
        0x5EU,
        static_cast<uint8_t>(mcast.octet(1U) & 0x7FU),
        mcast.octet(2U),
        mcast.octet(3U),
    }};
}

/// @brief Compute the 32-bit host-order word sum of the 12-byte IPv4 pseudo-header.
/// @param src Source IPv4 address.
/// @param dst Destination IPv4 address.
/// @param proto Upper-layer protocol number (UDP or TCP).
/// @param payload_len Length of the transport header + payload in octets.
/// @return Pre-accumulated 32-bit word sum suitable for @ref core::internet_checksum_seeded.
[[nodiscard]] constexpr uint32_t pseudo_header_sum(const netif::ipv4_address src,
                                                   const netif::ipv4_address dst,
                                                   const protocol proto,
                                                   const uint16_t payload_len) noexcept
{
    return (src.value >> 16U) + (src.value & 0xFFFFU) + (dst.value >> 16U) + (dst.value & 0xFFFFU) +
           static_cast<uint32_t>(proto) + static_cast<uint32_t>(payload_len);
}

} // namespace charon::ipv4
