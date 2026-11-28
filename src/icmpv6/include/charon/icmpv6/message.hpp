// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file message.hpp
/// @brief RFC 4443 ICMPv6 and RFC 4861 Neighbor Discovery wire codecs and checksum helpers.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::icmpv6
{

/// @brief Minimum ICMPv6 common header size (Type + Code + Checksum).
inline constexpr size_t k_header_size = 4U;

/// @brief Minimum ICMPv6 Echo Request / Reply message size (header + ID + Sequence).
inline constexpr size_t k_echo_header_size = 8U;

/// @brief Minimum NDP Router Solicitation size (RFC 4861 Section 4.1).
inline constexpr size_t k_rs_min_size = 8U;

/// @brief Minimum NDP Router Advertisement size (RFC 4861 Section 4.2).
inline constexpr size_t k_ra_min_size = 16U;

/// @brief Minimum NDP Neighbor Solicitation / Advertisement size (RFC 4861 Sections 4.3-4.4).
inline constexpr size_t k_ns_na_min_size = 24U;

/// @brief Size of a link-layer address NDP option (SLLAO / TLLAO) in bytes (RFC 4861
/// Section 4.6.1).
inline constexpr size_t k_lla_option_size = 8U;

/// @brief Required IPv6 Hop Limit for all NDP messages (RFC 4861).
inline constexpr uint8_t k_ndp_hop_limit = 255U;

/// @brief ICMPv6 message type values (RFC 4443 / RFC 4861).
enum class message_type : uint8_t
{
    destination_unreachable = 1U, ///< Destination Unreachable error.
    packet_too_big = 2U,          ///< Packet Too Big error (PMTU).
    time_exceeded = 3U,           ///< Time Exceeded error.
    parameter_problem = 4U,       ///< Parameter Problem error.
    echo_request = 128U,          ///< Echo Request (ping6).
    echo_reply = 129U,            ///< Echo Reply.
    router_solicitation = 133U,   ///< NDP Router Solicitation (RS).
    router_advertisement = 134U,  ///< NDP Router Advertisement (RA).
    neighbor_solicitation = 135U, ///< NDP Neighbor Solicitation (NS).
    neighbor_advertisement = 136U ///< NDP Neighbor Advertisement (NA).
};

/// @brief NDP option type identifiers (RFC 4861 Section 4.6).
enum class ndp_option_type : uint8_t
{
    source_link_layer_addr = 1U, ///< Source Link-Layer Address Option (SLLAO).
    target_link_layer_addr = 2U, ///< Target Link-Layer Address Option (TLLAO).
    prefix_information = 3U,     ///< Prefix Information Option (PIO).
    mtu = 5U                     ///< MTU Option.
};

inline constexpr uint32_t k_na_flag_router = 0x80000000U; ///< NA Router (R) flag (RFC 4861 §4.4).
inline constexpr uint32_t k_na_flag_solicited =
    0x40000000U; ///< NA Solicited (S) flag (RFC 4861 §4.4).
inline constexpr uint32_t k_na_flag_override =
    0x20000000U; ///< NA Override (O) flag (RFC 4861 §4.4).

inline constexpr uint8_t k_pio_flag_on_link = 0x80U; ///< PIO On-link (L) flag (RFC 4861 §4.6.2).
inline constexpr uint8_t k_pio_flag_autonomous =
    0x40U; ///< PIO Autonomous (A) flag (RFC 4861 §4.6.2).

/// @brief Decoded 4-byte ICMPv6 common header.
struct header
{
    uint8_t type{0};      ///< ICMPv6 message type.
    uint8_t code{0};      ///< Message-specific subtype code.
    uint16_t checksum{0}; ///< RFC 4443 Section 2.3 checksum.

    /// @brief Memberwise equality comparison.
    [[nodiscard]] constexpr bool operator==(const header& other) const noexcept = default;
};

/// @brief Decoded Prefix Information Option (RFC 4861 Section 4.6.2).
struct prefix_info_option
{
    uint8_t prefix_len{0};          ///< Prefix length in bits (0..128).
    bool on_link{false};            ///< L flag (on-link determination).
    bool autonomous{false};         ///< A flag (SLAAC autonomous address-configuration).
    uint32_t valid_lifetime{0};     ///< Valid lifetime in seconds.
    uint32_t preferred_lifetime{0}; ///< Preferred lifetime in seconds.
    netif::ipv6_address prefix{};   ///< 128-bit prefix bytes.
};

/// @brief Parsed subset of NDP options carried in an RS/RA/NS/NA message.
struct ndp_options
{
    bool has_sllao{false};            ///< True if Source Link-Layer Address Option was present.
    netif::mac_address sllao{};       ///< Decoded SLLAO Ethernet MAC address.
    bool has_tllao{false};            ///< True if Target Link-Layer Address Option was present.
    netif::mac_address tllao{};       ///< Decoded TLLAO Ethernet MAC address.
    bool has_prefix_info{false};      ///< True if a Prefix Information Option was present.
    prefix_info_option prefix_info{}; ///< First valid Prefix Information Option.
    bool has_mtu{false};              ///< True if an MTU Option was present.
    uint32_t mtu{0};                  ///< Advertised link MTU in bytes.
};

/// @brief Compute the RFC 4443 Section 2.3 ICMPv6 checksum over IPv6 pseudo-header + @p message.
/// @param src 128-bit IPv6 source address.
/// @param dst 128-bit IPv6 destination address.
/// @param message Complete ICMPv6 message bytes (checksum bytes 2..3 are treated as zero).
/// @return 16-bit ones'-complement checksum in host byte order.
[[nodiscard]] uint16_t compute_checksum(const netif::ipv6_address& src,
                                        const netif::ipv6_address& dst,
                                        std::span<const uint8_t> message) noexcept;

/// @brief Verify the RFC 4443 Section 2.3 checksum of an inbound ICMPv6 message.
/// @param src 128-bit IPv6 source address.
/// @param dst 128-bit IPv6 destination address.
/// @param message Complete ICMPv6 message bytes including checksum field.
/// @return True if checksum is valid, false otherwise.
[[nodiscard]] bool verify_checksum(const netif::ipv6_address& src, const netif::ipv6_address& dst,
                                   std::span<const uint8_t> message) noexcept;

/// @brief Parse the 4-byte ICMPv6 common header from @p data.
/// @param data Raw ICMPv6 message bytes.
/// @return Decoded @ref header or @ref core::error::invalid_length.
[[nodiscard]] core::result<header> parse_header(std::span<const uint8_t> data) noexcept;

/// @brief Parse RFC 4861 Section 4.6 NDP options trailing an RS/RA/NS/NA message.
/// @param opts Byte span starting immediately after the fixed NDP message body.
/// @return Decoded @ref ndp_options or @ref core::error::malformed_packet /
///         @ref core::error::invalid_length on zero-length or truncated options.
[[nodiscard]] core::result<ndp_options> parse_ndp_options(std::span<const uint8_t> opts) noexcept;

/// @brief Write an 8-byte SLLAO or TLLAO option into @p out.
/// @param type Must be @ref ndp_option_type::source_link_layer_addr or @ref
///             ndp_option_type::target_link_layer_addr.
/// @param mac 6-byte Ethernet MAC address.
/// @param out Destination buffer of at least 8 bytes.
/// @return @ref core::error::ok or @ref core::error::invalid_length / @ref
///         core::error::invalid_argument.
[[nodiscard]] core::error write_lla_option(ndp_option_type type, netif::mac_address mac,
                                           std::span<uint8_t> out) noexcept;

} // namespace charon::icmpv6
