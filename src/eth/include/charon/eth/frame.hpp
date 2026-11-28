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
    /// @brief IEEE 802.1Q VLAN tag TPID.
    /// @note Tagged frames are passed through raw until Milestone 7 adds 802.1Q TCI decoding.
    vlan = 0x8100U,
    ipv6 = 0x86DDU, ///< Internet Protocol version 6 (RFC 2464).
};

/// @brief Decoded Ethernet II frame header.
struct frame_header
{
    netif::mac_address dst{}; ///< Destination 48-bit MAC address.
    netif::mac_address src{}; ///< Source 48-bit MAC address.
    uint16_t type{0};         ///< EtherType in host byte order (>= 0x0600).
};

// ── codec ────────────────────────────────────────────────────

/// @brief Parse an Ethernet II header from raw frame bytes without copying.
/// @param frame Raw Layer-2 frame bytes.
/// @return Decoded @ref frame_header, @ref core::error::invalid_length if shorter than 14 bytes,
///         or @ref core::error::unsupported_protocol if EtherType < 0x0600 (IEEE 802.3 length).
[[nodiscard]] core::result<frame_header> parse_header(std::span<const uint8_t> frame) noexcept;

/// @brief Serialize an Ethernet II header into the first 14 bytes of @p out.
/// @param header Header fields to serialize.
/// @param[out] out Destination span (must be at least @ref k_header_size bytes).
/// @return @ref core::error::ok, @ref core::error::invalid_length, or
///         @ref core::error::invalid_argument.
[[nodiscard]] core::error write_header(const frame_header& header, std::span<uint8_t> out) noexcept;

} // namespace charon::eth
