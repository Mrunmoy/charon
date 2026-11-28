// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file packet.hpp
/// @brief RFC 826 Ethernet/IPv4 ARP wire-format types and bounds-checked codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::arp
{

/// @brief Fixed size of an Ethernet/IPv4 ARP message in octets (RFC 826).
inline constexpr size_t k_packet_size = 28U;

/// @brief ARP hardware type for 10Mb Ethernet (IANA / RFC 826).
inline constexpr uint16_t k_htype_ethernet = 1U;

/// @brief ARP protocol type for IPv4 (EtherType 0x0800).
inline constexpr uint16_t k_ptype_ipv4 = 0x0800U;

/// @brief Hardware address length for Ethernet MAC (6 octets).
inline constexpr uint8_t k_hlen_ethernet = 6U;

/// @brief Protocol address length for IPv4 (4 octets).
inline constexpr uint8_t k_plen_ipv4 = 4U;

/// @brief ARP operation codes (RFC 826).
enum class opcode : uint16_t
{
    request = 1U, ///< ARP request.
    reply = 2U,   ///< ARP reply.
};

/// @brief Decoded Ethernet/IPv4 ARP packet.
struct packet
{
    opcode op{opcode::request};      ///< Operation (request or reply).
    netif::mac_address sender_mac{}; ///< Sender hardware address (SHA).
    netif::ipv4_address sender_ip{}; ///< Sender protocol address (SPA).
    netif::mac_address target_mac{}; ///< Target hardware address (THA).
    netif::ipv4_address target_ip{}; ///< Target protocol address (TPA).
};

// ── codec ────────────────────────────────────────────────────

/// @brief Parse an Ethernet/IPv4 ARP packet from @p payload.
/// @param payload Raw Ethernet payload (may exceed 28 bytes due to Ethernet minimum padding).
/// @return Decoded @ref packet, @ref core::error::invalid_length if < 28 bytes,
///         @ref core::error::unsupported_protocol if not Ethernet/IPv4, or
///         @ref core::error::malformed_packet if opcode is invalid.
[[nodiscard]] core::result<packet> parse_packet(std::span<const uint8_t> payload) noexcept;

/// @brief Serialize an Ethernet/IPv4 ARP packet into @p out.
/// @param pkt ARP fields to serialize.
/// @param[out] out Destination span (must be at least @ref k_packet_size bytes).
/// @return @ref core::error::ok or @ref core::error::invalid_length.
[[nodiscard]] core::error write_packet(const packet& pkt, std::span<uint8_t> out) noexcept;

} // namespace charon::arp
