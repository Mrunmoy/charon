// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file packet.hpp
/// @brief RFC 826 Ethernet/IPv4 ARP wire-format types and bounds-checked codec.

#pragma once

#include "charon/core/byte_order.hpp"
#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <algorithm>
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

// ── detail ───────────────────────────────────────────────────

namespace detail
{

inline constexpr size_t k_htype_offset = 0U; ///< Hardware type (HTYPE) byte offset.
inline constexpr size_t k_ptype_offset = 2U; ///< Protocol type (PTYPE) byte offset.
inline constexpr size_t k_hlen_offset = 4U;  ///< Hardware address length (HLEN) byte offset.
inline constexpr size_t k_plen_offset = 5U;  ///< Protocol address length (PLEN) byte offset.
inline constexpr size_t k_op_offset = 6U;    ///< Operation (OPER) byte offset.
inline constexpr size_t k_sha_offset = 8U;   ///< Sender hardware address (SHA) byte offset.
inline constexpr size_t k_spa_offset = 14U;  ///< Sender protocol address (SPA) byte offset.
inline constexpr size_t k_tha_offset = 18U;  ///< Target hardware address (THA) byte offset.
inline constexpr size_t k_tpa_offset = 24U;  ///< Target protocol address (TPA) byte offset.
inline constexpr size_t k_mac_len = sizeof(netif::mac_address::octets); ///< MAC length in octets.

} // namespace detail

// ── codec ────────────────────────────────────────────────────

/// @brief Parse an Ethernet/IPv4 ARP packet from @p payload.
/// @param payload Raw Ethernet payload (may exceed 28 bytes due to Ethernet minimum padding).
/// @return Decoded @ref packet, @ref core::error::invalid_length if < 28 bytes,
///         @ref core::error::unsupported_protocol if not Ethernet/IPv4, or
///         @ref core::error::malformed_packet if opcode is invalid.
[[nodiscard]] inline core::result<packet>
parse_packet(const std::span<const uint8_t> payload) noexcept
{
    if (payload.size() < k_packet_size)
    {
        return core::error::invalid_length;
    }

    const std::span<const uint8_t, k_packet_size> raw = payload.first<k_packet_size>();
    const uint16_t htype = core::load_be16(raw.subspan<detail::k_htype_offset, 2U>());
    const uint16_t ptype = core::load_be16(raw.subspan<detail::k_ptype_offset, 2U>());
    const uint8_t hlen = raw[detail::k_hlen_offset];
    const uint8_t plen = raw[detail::k_plen_offset];
    if (htype != k_htype_ethernet || ptype != k_ptype_ipv4 || hlen != k_hlen_ethernet ||
        plen != k_plen_ipv4)
    {
        return core::error::unsupported_protocol;
    }

    const uint16_t raw_op = core::load_be16(raw.subspan<detail::k_op_offset, 2U>());
    if (raw_op != static_cast<uint16_t>(opcode::request) &&
        raw_op != static_cast<uint16_t>(opcode::reply))
    {
        return core::error::malformed_packet;
    }

    packet pkt{};
    pkt.op = static_cast<opcode>(raw_op);
    const std::span<const uint8_t, detail::k_mac_len> sha =
        raw.subspan<detail::k_sha_offset, detail::k_mac_len>();
    const std::span<const uint8_t, detail::k_mac_len> tha =
        raw.subspan<detail::k_tha_offset, detail::k_mac_len>();
    std::copy(sha.begin(), sha.end(), pkt.sender_mac.octets.begin());
    pkt.sender_ip = netif::ipv4_address{core::load_be32(raw.subspan<detail::k_spa_offset, 4U>())};
    std::copy(tha.begin(), tha.end(), pkt.target_mac.octets.begin());
    pkt.target_ip = netif::ipv4_address{core::load_be32(raw.subspan<detail::k_tpa_offset, 4U>())};
    return pkt;
}

/// @brief Serialize an Ethernet/IPv4 ARP packet into @p out.
/// @param pkt ARP fields to serialize.
/// @param[out] out Destination span (must be at least @ref k_packet_size bytes).
/// @return @ref core::error::ok or @ref core::error::invalid_length.
[[nodiscard]] inline core::error write_packet(const packet& pkt,
                                              const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_packet_size) [[unlikely]]
    {
        return core::error::invalid_length;
    }

    const std::span<uint8_t, k_packet_size> raw = out.first<k_packet_size>();
    core::store_be16(raw.subspan<detail::k_htype_offset, 2U>(), k_htype_ethernet);
    core::store_be16(raw.subspan<detail::k_ptype_offset, 2U>(), k_ptype_ipv4);
    raw[detail::k_hlen_offset] = k_hlen_ethernet;
    raw[detail::k_plen_offset] = k_plen_ipv4;
    core::store_be16(raw.subspan<detail::k_op_offset, 2U>(), static_cast<uint16_t>(pkt.op));
    const std::span<uint8_t, detail::k_mac_len> sha =
        raw.subspan<detail::k_sha_offset, detail::k_mac_len>();
    const std::span<uint8_t, detail::k_mac_len> tha =
        raw.subspan<detail::k_tha_offset, detail::k_mac_len>();
    std::copy(pkt.sender_mac.octets.begin(), pkt.sender_mac.octets.end(), sha.begin());
    core::store_be32(raw.subspan<detail::k_spa_offset, 4U>(), pkt.sender_ip.value);
    std::copy(pkt.target_mac.octets.begin(), pkt.target_mac.octets.end(), tha.begin());
    core::store_be32(raw.subspan<detail::k_tpa_offset, 4U>(), pkt.target_ip.value);
    return core::error::ok;
}

} // namespace charon::arp
