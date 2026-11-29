// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file header.hpp
/// @brief RFC 791 IPv4 header types, constants, and bounds-checked codec.

#pragma once

#include "charon/core/byte_order.hpp"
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
[[nodiscard]] inline core::result<header>
parse_header(const std::span<const uint8_t> datagram) noexcept
{
    if (datagram.size() < k_min_header_size)
    {
        return core::error::invalid_length;
    }

    const uint8_t ver_ihl = datagram[0];
    const uint8_t version = static_cast<uint8_t>(ver_ihl >> 4U);
    const uint8_t ihl_words = static_cast<uint8_t>(ver_ihl & 0x0FU);
    if (version != k_version || ihl_words < 5U)
    {
        return core::error::malformed_packet;
    }

    const uint8_t ihl_bytes = static_cast<uint8_t>(ihl_words * 4U);
    if (datagram.size() < static_cast<size_t>(ihl_bytes))
    {
        return core::error::invalid_length;
    }

    // RFC 1122 Section 3.2.1.2: silently discard datagrams with invalid header checksum.
    const bool cksum_ok = (ihl_bytes == k_min_header_size)
                              ? core::verify_checksum_20(datagram.first<k_min_header_size>())
                              : core::verify_checksum(datagram.subspan(0U, ihl_bytes));
    if (!cksum_ok)
    {
        return core::error::bad_checksum;
    }

    const uint16_t total_length = core::load_be16(datagram.subspan<2U, 2U>());
    if (total_length < static_cast<uint16_t>(ihl_bytes))
    {
        return core::error::malformed_packet;
    }
    if (static_cast<size_t>(total_length) > datagram.size())
    {
        return core::error::invalid_length;
    }

    header hdr{};
    hdr.ihl_bytes = ihl_bytes;
    hdr.dscp_ecn = datagram[1];
    hdr.total_length = total_length;
    hdr.identification = core::load_be16(datagram.subspan<4U, 2U>());
    hdr.flags_fragment = core::load_be16(datagram.subspan<6U, 2U>());
    hdr.ttl = datagram[8];
    hdr.proto = datagram[9];
    hdr.checksum = core::load_be16(datagram.subspan<10U, 2U>());
    hdr.src = netif::ipv4_address{core::load_be32(datagram.subspan<12U, 4U>())};
    hdr.dst = netif::ipv4_address{core::load_be32(datagram.subspan<16U, 4U>())};
    return hdr;
}

/// @brief Serialize a 20-byte IPv4 header into @p out and populate its RFC 1071 checksum.
/// @param hdr Header fields to serialize (uses IHL = 5 / 20 bytes; @p hdr.checksum is ignored).
/// @param[out] out Destination span (must be at least @ref k_min_header_size bytes).
/// @return @ref core::error::ok, @ref core::error::invalid_length, or
///         @ref core::error::invalid_argument.
[[nodiscard]] inline core::error write_header(const header& hdr,
                                              const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_min_header_size)
    {
        return core::error::invalid_length;
    }
    if (hdr.ihl_bytes != k_min_header_size || hdr.total_length < k_min_header_size)
    {
        return core::error::invalid_argument;
    }

    constexpr uint8_t k_ver_ihl = static_cast<uint8_t>((k_version << 4U) | 5U);
    const std::span<uint8_t, k_min_header_size> h = out.first<k_min_header_size>();
    h[0] = k_ver_ihl;
    h[1] = hdr.dscp_ecn;
    core::store_be16(h.subspan<2U, 2U>(), hdr.total_length);
    core::store_be16(h.subspan<4U, 2U>(), hdr.identification);
    core::store_be16(h.subspan<6U, 2U>(), hdr.flags_fragment);
    h[8] = hdr.ttl;
    h[9] = hdr.proto;
    core::store_be32(h.subspan<12U, 4U>(), hdr.src.value);
    core::store_be32(h.subspan<16U, 4U>(), hdr.dst.value);

    // Compute the 20-byte IPv4 header checksum directly from in-register fields.
    // Max sum of 9 x 16-bit words is 9 * 0xFFFF = 0x8FFF7, which cannot overflow uint32_t.
    const uint16_t w0 = static_cast<uint16_t>((static_cast<uint16_t>(k_ver_ihl) << 8U) |
                                              static_cast<uint16_t>(hdr.dscp_ecn));
    const uint16_t w4 = static_cast<uint16_t>((static_cast<uint16_t>(hdr.ttl) << 8U) |
                                              static_cast<uint16_t>(hdr.proto));
    const uint32_t sum = static_cast<uint32_t>(w0) + static_cast<uint32_t>(hdr.total_length) +
                         static_cast<uint32_t>(hdr.identification) +
                         static_cast<uint32_t>(hdr.flags_fragment) + static_cast<uint32_t>(w4) +
                         (hdr.src.value >> 16U) + (hdr.src.value & 0xFFFFU) +
                         (hdr.dst.value >> 16U) + (hdr.dst.value & 0xFFFFU);
    core::store_be16(h.subspan<10U, 2U>(), core::finalize_word_sum(sum));
    return core::error::ok;
}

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
