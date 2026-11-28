// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file frame.hpp
/// @brief RFC 894 Ethernet II header types, constants, and bounds-checked codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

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

// ── codec ────────────────────────────────────────────────────

/// @brief Parse an Ethernet II header (and optional single 802.1Q tag) from raw frame bytes.
/// @param frame Raw Layer-2 frame bytes.
/// @return Decoded @ref frame_header, @ref core::error::invalid_length if truncated,
///         @ref core::error::malformed_packet if VLAN VID == 4095, or
///         @ref core::error::unsupported_protocol if EtherType < 0x0600 (IEEE 802.3 length).
[[nodiscard]] core::result<frame_header> parse_header(std::span<const uint8_t> frame) noexcept;

/// @brief Serialize an Ethernet II header (14 bytes untagged, 18 bytes with 802.1Q tag) into @p
/// out.
/// @param header Header fields to serialize.
/// @param[out] out Destination span (>= @ref k_header_size or @ref k_vlan_header_size bytes).
/// @return @ref core::error::ok, @ref core::error::invalid_length, or
///         @ref core::error::invalid_argument.
[[nodiscard]] core::error write_header(const frame_header& header, std::span<uint8_t> out) noexcept;

} // namespace charon::eth
