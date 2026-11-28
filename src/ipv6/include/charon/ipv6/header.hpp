// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file header.hpp
/// @brief RFC 8200 IPv6 fixed 40-byte header codec, extension header walker, and pseudo-header
///        checksum helper.

#pragma once

#include "charon/core/checksum.hpp"
#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::ipv6
{

/// @brief Fixed IPv6 base header size in bytes (RFC 8200 Section 3).
inline constexpr size_t k_header_size = 40U;

/// @brief IPv6 protocol version field value.
inline constexpr uint8_t k_version = 6U;

/// @brief Default outbound IPv6 hop limit.
inline constexpr uint8_t k_default_hop_limit = 64U;

/// @brief Minimum IPv6 link MTU in bytes (RFC 8200 Section 5).
inline constexpr uint16_t k_min_mtu = 1280U;

/// @brief Maximum extension header count walked before rejecting a chained packet.
inline constexpr size_t k_max_extension_headers = 8U;

/// @brief Standard IPv6 Next Header values (RFC 8200 / IANA).
enum class next_header : uint8_t
{
    hop_by_hop = 0U,          ///< Hop-by-Hop Options extension header.
    tcp = 6U,                 ///< Transmission Control Protocol.
    udp = 17U,                ///< User Datagram Protocol.
    routing = 43U,            ///< Routing extension header.
    fragment = 44U,           ///< Fragment extension header.
    esp = 50U,                ///< Encapsulating Security Payload.
    ah = 51U,                 ///< Authentication Header.
    icmpv6 = 58U,             ///< Internet Control Message Protocol for IPv6 (RFC 4443).
    no_next_header = 59U,     ///< No Next Header (RFC 8200 Section 4.7).
    destination_options = 60U ///< Destination Options extension header.
};

/// @brief Decoded RFC 8200 40-byte IPv6 base header.
struct header
{
    uint8_t traffic_class{0};               ///< 8-bit Traffic Class (DSCP + ECN).
    uint32_t flow_label{0};                 ///< 20-bit Flow Label.
    uint16_t payload_length{0};             ///< Payload length in bytes after 40-byte header.
    uint8_t next_hdr{0};                    ///< Next Header protocol/extension identifier.
    uint8_t hop_limit{k_default_hop_limit}; ///< Hop Limit (decremented by each forwarding node).
    netif::ipv6_address src{};              ///< 128-bit source IPv6 address.
    netif::ipv6_address dst{};              ///< 128-bit destination IPv6 address.

    /// @brief Memberwise equality comparison.
    [[nodiscard]] constexpr bool operator==(const header& other) const noexcept = default;
};

/// @brief Result of walking IPv6 extension headers from the base header to the upper-layer header.
struct parsed_chain
{
    uint8_t upper_next_header{0}; ///< Next Header identifier of the upper-layer payload.
    size_t payload_offset{0}; ///< Byte offset of upper-layer payload relative to end of 40B hdr.
    bool fragmented{false};   ///< True if a Fragment extension header (44) was encountered.
};

/// @brief Parse and validate a 40-byte IPv6 base header from @p data (RFC 8200 Section 3).
/// @param data Raw bytes starting at the IPv6 header.
/// @return Decoded @ref header, @ref core::error::invalid_length if shorter than 40 bytes or
///         fewer bytes remain than `payload_length`, or @ref core::error::malformed_packet if
///         version != 6.
[[nodiscard]] core::result<header> parse_header(std::span<const uint8_t> data) noexcept;

/// @brief Serialize @p hdr into the first 40 bytes of @p out.
/// @param hdr IPv6 header fields to encode (`flow_label` must fit in 20 bits).
/// @param out Destination buffer of at least @ref k_header_size bytes.
/// @return @ref core::error::ok, @ref core::error::invalid_length if @p out is too small, or
///         @ref core::error::invalid_argument if `flow_label > 0xFFFFF`.
[[nodiscard]] core::error write_header(const header& hdr, std::span<uint8_t> out) noexcept;

/// @brief Walk RFC 8200 extension headers within @p payload (bytes immediately following the 40B
///        base header), including RFC 6946 atomic fragment pass-through.
/// @param first_next_hdr Next Header field from the 40-byte IPv6 base header.
/// @param payload Payload bytes of length `base.payload_length`.
/// @return @ref parsed_chain identifying the upper-layer protocol and offset, or
///         @ref core::error::invalid_length / @ref core::error::malformed_packet /
///         @ref core::error::unsupported_protocol on malformed or disallowed extension headers.
[[nodiscard]] core::result<parsed_chain>
walk_extension_headers(uint8_t first_next_hdr, std::span<const uint8_t> payload) noexcept;

/// @brief Fold the RFC 8200 Section 8.1 IPv6 upper-layer pseudo-header into @p acc.
/// @param acc Running ones'-complement checksum accumulator.
/// @param src 128-bit source IPv6 address.
/// @param dst 128-bit destination IPv6 address.
/// @param next_hdr Upper-layer protocol number (e.g. ICMPv6=58, UDP=17, TCP=6).
/// @param upper_layer_len Upper-layer packet length in bytes.
void add_pseudo_header(core::checksum_accumulator& acc, const netif::ipv6_address& src,
                       const netif::ipv6_address& dst, uint8_t next_hdr,
                       uint32_t upper_layer_len) noexcept;

} // namespace charon::ipv6
