// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file frame.hpp
/// @brief RFC 894 Ethernet II header types, constants, and bounds-checked codec.

#pragma once

#include "charon/core/byte_order.hpp"
#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::eth
{

/// @brief Size of an untagged Ethernet II header in octets.
inline constexpr size_t k_header_size = 14U;

/// @brief Size of an IEEE 802.1Q VLAN tag (TPID + TCI) in octets.
inline constexpr size_t k_vlan_tag_size = 4U;

/// @brief Size of a single-tagged IEEE 802.1Q Ethernet II header in octets.
inline constexpr size_t k_vlan_header_size = k_header_size + k_vlan_tag_size;

/// @brief Maximum valid IEEE 802.1Q VLAN identifier (VID 4095 is reserved).
inline constexpr uint16_t k_max_vlan_id = 4094U;

/// @brief Maximum IEEE 802.1Q Priority Code Point (3-bit PCP).
inline constexpr uint8_t k_max_vlan_pcp = 7U;

/// @brief Minimum Ethernet II frame length on the wire excluding 4-byte FCS (RFC 894).
inline constexpr size_t k_min_frame_size = 60U;

/// @brief Maximum untagged Ethernet II payload (MTU) in octets (RFC 894).
inline constexpr size_t k_max_payload_size = 1500U;

/// @brief Minimum EtherType value distinguishing Ethernet II from IEEE 802.3 length fields.
inline constexpr uint16_t k_min_ethertype = 0x0600U;

/// @brief Well-known Ethernet II EtherType values.
enum class ethertype : uint16_t
{
    ipv4 = 0x0800U, ///< Internet Protocol version 4 (RFC 894).
    arp = 0x0806U,  ///< Address Resolution Protocol (RFC 826).
    vlan = 0x8100U, ///< IEEE 802.1Q Customer VLAN Tag TPID.
    ipv6 = 0x86DDU, ///< Internet Protocol version 6 (RFC 2464).
};

/// @brief Decoded IEEE 802.1Q Tag Control Information (TCI) fields.
struct vlan_tag
{
    uint16_t vid{0}; ///< 12-bit VLAN Identifier (0 = priority-tagged, 1..4094 = VLAN).
    uint8_t pcp{0};  ///< 3-bit Priority Code Point (0..7).
    bool dei{false}; ///< 1-bit Drop Eligible Indicator.

    /// @brief Memberwise equality comparison.
    [[nodiscard]] constexpr bool operator==(const vlan_tag& other) const noexcept = default;
};

/// @brief Decoded Ethernet II frame header (with optional IEEE 802.1Q VLAN tag).
struct frame_header
{
    netif::mac_address dst{}; ///< Destination 48-bit MAC address.
    netif::mac_address src{}; ///< Source 48-bit MAC address.
    uint16_t type{0};         ///< Inner EtherType in host byte order (>= 0x0600).
    bool has_vlan{false};     ///< True if an IEEE 802.1Q tag (0x8100) was present.
    vlan_tag vlan{};          ///< Decoded 802.1Q TCI fields when @ref has_vlan is true.
};

// ── detail ───────────────────────────────────────────────────

namespace detail
{

inline constexpr size_t k_mac_len = sizeof(netif::mac_address::octets); ///< MAC length in octets.
inline constexpr size_t k_src_mac_offset = k_mac_len;                   ///< Source MAC offset.
inline constexpr size_t k_ethertype_offset = k_mac_len * 2U;            ///< Outer EtherType offset.
inline constexpr size_t k_tci_offset = k_ethertype_offset + 2U;         ///< 802.1Q TCI offset.
inline constexpr size_t k_inner_type_offset = k_tci_offset + 2U;        ///< Inner EtherType offset.

} // namespace detail

// ── codec ────────────────────────────────────────────────────

/// @brief Parse an Ethernet II header (and optional single 802.1Q tag) from raw frame bytes.
/// @param frame Raw Layer-2 frame bytes.
/// @return Decoded @ref frame_header, @ref core::error::invalid_length if truncated,
///         @ref core::error::malformed_packet if VLAN VID == 4095, or
///         @ref core::error::unsupported_protocol if EtherType < 0x0600 (IEEE 802.3 length).
[[nodiscard]] inline core::result<frame_header>
parse_header(const std::span<const uint8_t> frame) noexcept
{
    if (frame.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    frame_header hdr{};
    const std::span<const uint8_t, k_header_size> base = frame.first<k_header_size>();
    const uint16_t eth_type = core::load_be16(base.subspan<detail::k_ethertype_offset, 2U>());

    if (eth_type == static_cast<uint16_t>(ethertype::vlan))
    {
        if (frame.size() < k_vlan_header_size)
        {
            return core::error::invalid_length;
        }
        const std::span<const uint8_t, k_vlan_header_size> vbase =
            frame.first<k_vlan_header_size>();
        const uint16_t tci = core::load_be16(vbase.subspan<detail::k_tci_offset, 2U>());
        const uint16_t inner_type =
            core::load_be16(vbase.subspan<detail::k_inner_type_offset, 2U>());
        const uint16_t vid = static_cast<uint16_t>(tci & 0x0FFFU);
        if (vid > k_max_vlan_id)
        {
            return core::error::malformed_packet;
        }
        // Single-tag 802.1Q only: reject 802.3 length fields and nested 0x8100 / 0x88A8 QinQ tags.
        if (inner_type < k_min_ethertype || inner_type == static_cast<uint16_t>(ethertype::vlan) ||
            inner_type == 0x88A8U)
        {
            return core::error::unsupported_protocol;
        }
        hdr.has_vlan = true;
        hdr.vlan.vid = vid;
        hdr.vlan.pcp = static_cast<uint8_t>((tci >> 13U) & 0x07U);
        hdr.vlan.dei = ((tci >> 12U) & 0x01U) != 0U;
        hdr.type = inner_type;
    }
    else
    {
        // RFC 894 / IEEE 802.3: values below 0x0600 denote 802.3 payload length, not Ethernet II.
        if (eth_type < k_min_ethertype)
        {
            return core::error::unsupported_protocol;
        }
        hdr.type = eth_type;
    }

    const std::span<const uint8_t, detail::k_mac_len> dst_span =
        base.subspan<0U, detail::k_mac_len>();
    const std::span<const uint8_t, detail::k_mac_len> src_span =
        base.subspan<detail::k_src_mac_offset, detail::k_mac_len>();
    std::copy(dst_span.begin(), dst_span.end(), hdr.dst.octets.begin());
    std::copy(src_span.begin(), src_span.end(), hdr.src.octets.begin());
    return hdr;
}

/// @brief Serialize an Ethernet II header (14 bytes untagged, 18 bytes with 802.1Q tag) into @p
/// out.
/// @param header Header fields to serialize.
/// @param[out] out Destination span (>= @ref k_header_size or @ref k_vlan_header_size bytes).
/// @return @ref core::error::ok, @ref core::error::invalid_length, or
///         @ref core::error::invalid_argument.
[[nodiscard]] inline core::error write_header(const frame_header& header,
                                              const std::span<uint8_t> out) noexcept
{
    if (header.type < k_min_ethertype)
    {
        return core::error::invalid_argument;
    }
    if (header.has_vlan && (header.vlan.vid > k_max_vlan_id || header.vlan.pcp > k_max_vlan_pcp))
    {
        return core::error::invalid_argument;
    }

    const size_t needed = header.has_vlan ? k_vlan_header_size : k_header_size;
    if (out.size() < needed)
    {
        return core::error::invalid_length;
    }

    const std::span<uint8_t, k_header_size> base = out.first<k_header_size>();
    const std::span<uint8_t, detail::k_mac_len> dst_span = base.subspan<0U, detail::k_mac_len>();
    const std::span<uint8_t, detail::k_mac_len> src_span =
        base.subspan<detail::k_src_mac_offset, detail::k_mac_len>();
    std::copy(header.dst.octets.begin(), header.dst.octets.end(), dst_span.begin());
    std::copy(header.src.octets.begin(), header.src.octets.end(), src_span.begin());

    if (header.has_vlan)
    {
        const std::span<uint8_t, k_vlan_header_size> vout = out.first<k_vlan_header_size>();
        core::store_be16(vout.subspan<detail::k_ethertype_offset, 2U>(),
                         static_cast<uint16_t>(ethertype::vlan));
        const uint16_t tci =
            static_cast<uint16_t>((static_cast<uint16_t>(header.vlan.pcp) << 13U) |
                                  (header.vlan.dei ? 0x1000U : 0U) | (header.vlan.vid & 0x0FFFU));
        core::store_be16(vout.subspan<detail::k_tci_offset, 2U>(), tci);
        core::store_be16(vout.subspan<detail::k_inner_type_offset, 2U>(), header.type);
    }
    else
    {
        core::store_be16(base.subspan<detail::k_ethertype_offset, 2U>(), header.type);
    }
    return core::error::ok;
}

} // namespace charon::eth
