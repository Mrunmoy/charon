// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file message.hpp
/// @brief RFC 2131 / RFC 2132 DHCPv4 wire-format message codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::dhcp
{

/// @brief Standard DHCPv4 server UDP port (RFC 2131).
inline constexpr uint16_t k_server_port = 67U;

/// @brief Standard DHCPv4 client UDP port (RFC 2131).
inline constexpr uint16_t k_client_port = 68U;

/// @brief Fixed BOOTP header (236 bytes) + 4-byte DHCP magic cookie (RFC 2131).
inline constexpr size_t k_min_message_size = 240U;

/// @brief Minimum BOOTP/DHCPv4 message length on the wire (RFC 951 / RFC 1542).
inline constexpr size_t k_max_tx_message_size = 300U;

/// @brief RFC 2131 DHCP magic cookie (99.130.83.99 in network byte order).
inline constexpr uint32_t k_magic_cookie = 0x63825363U;

/// @brief BOOTP BROADCAST flag bit (RFC 2131 Section 4.1).
inline constexpr uint16_t k_flag_broadcast = 0x8000U;

/// @brief Maximum number of DNS server IPv4 addresses parsed from Option 6.
inline constexpr size_t k_max_dns_servers = 2U;

/// @brief BOOTP opcode values (RFC 2131 Section 2).
enum class bootp_op : uint8_t
{
    request = 1U, ///< Client-to-server BOOTREQUEST.
    reply = 2U,   ///< Server-to-client BOOTREPLY.
};

/// @brief DHCPv4 Option 53 message types (RFC 2132 Section 9.6).
enum class message_type : uint8_t
{
    discover = 1U, ///< DHCPDISCOVER.
    offer = 2U,    ///< DHCPOFFER.
    request = 3U,  ///< DHCPREQUEST.
    decline = 4U,  ///< DHCPDECLINE.
    ack = 5U,      ///< DHCPACK.
    nak = 6U,      ///< DHCPNAK.
    release = 7U,  ///< DHCPRELEASE.
    inform = 8U,   ///< DHCPINFORM.
};

/// @brief Standard DHCPv4 option codes used by charon (RFC 2132).
enum class option_code : uint8_t
{
    pad = 0U,
    subnet_mask = 1U,
    router = 3U,
    dns_server = 6U,
    requested_ip = 50U,
    lease_time = 51U,
    option_overload = 52U,
    message_type = 53U,
    server_id = 54U,
    param_request_list = 55U,
    renewal_time = 58U,
    rebinding_time = 59U,
    end = 255U,
};

/// @brief Decoded DHCPv4 message fields and extracted RFC 2132 options.
struct parsed_message
{
    bootp_op op{bootp_op::reply};           ///< BOOTP opcode (request or reply).
    uint32_t xid{0};                        ///< 32-bit transaction identifier.
    uint16_t flags{0};                      ///< BOOTP flags bitmask.
    netif::ipv4_address ciaddr{};           ///< Client IP address field.
    netif::ipv4_address yiaddr{};           ///< Your (offered/assigned) IP address.
    netif::ipv4_address siaddr{};           ///< Next server IP address.
    netif::mac_address chaddr{};            ///< Client Ethernet hardware address.
    message_type type{message_type::offer}; ///< Option 53 DHCP message type.
    netif::ipv4_address server_id{};        ///< Option 54 Server Identifier.
    netif::ipv4_address subnet_mask{};      ///< Option 1 Subnet Mask.
    netif::ipv4_address router{};           ///< First router IP from Option 3.
    std::array<netif::ipv4_address, k_max_dns_servers> dns_servers{}; ///< Option 6 DNS servers.
    uint8_t dns_count{0};     ///< Valid entries in @ref dns_servers.
    uint32_t lease_time_s{0}; ///< Option 51 lease duration in seconds.
    uint32_t t1_s{0};         ///< Option 58 renewal time in seconds.
    uint32_t t2_s{0};         ///< Option 59 rebinding time in seconds.
};

/// @brief Parameters for serializing an outbound DHCPv4 client message.
struct build_params
{
    message_type type{message_type::discover}; ///< Option 53 DHCP message type.
    uint32_t xid{0};                           ///< Transaction ID.
    uint16_t secs{0};                          ///< Elapsed seconds since acquisition started.
    uint16_t flags{k_flag_broadcast};          ///< BOOTP flags (e.g., k_flag_broadcast).
    netif::mac_address client_mac{};           ///< Client hardware address (chaddr).
    netif::ipv4_address ciaddr{};       ///< Client IP address (non-zero in RENEW/REBIND/RELEASE).
    netif::ipv4_address requested_ip{}; ///< Option 50 Requested IP (omitted if 0.0.0.0).
    netif::ipv4_address server_id{};    ///< Option 54 Server Identifier (omitted if 0.0.0.0).
    bool include_prl{true};             ///< Include Option 55 Parameter Request List.
};

/// @brief Parse and validate a DHCPv4 wire-format message and its TLV options.
/// @param raw Raw UDP payload beginning at the BOOTP op octet.
/// @return Decoded @ref parsed_message, @ref core::error::invalid_length, or
///         @ref core::error::malformed_packet.
/// @note Supports RFC 2131 Section 4.1 Option 52 (Option Overload) over `file` and `sname` fields.
[[nodiscard]] core::result<parsed_message> parse_message(std::span<const uint8_t> raw) noexcept;

/// @brief Serialize a DHCPv4 client message into @p out, zero-padded to 300 bytes (RFC 951/1542).
/// @param params Message fields and options to encode.
/// @param[out] out Destination buffer (must be at least @ref k_max_tx_message_size bytes).
/// @return Number of bytes written (@ref k_max_tx_message_size) on success, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> write_message(const build_params& params,
                                                 std::span<uint8_t> out) noexcept;

} // namespace charon::dhcp
