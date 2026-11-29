// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file header.hpp
/// @brief RFC 9293 / RFC 7323 / RFC 2018 TCP header, options, and IPv4 checksum codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::tcp
{

/// @brief Minimum TCP header length in octets (data offset = 5).
inline constexpr size_t k_min_header_size = 20U;

/// @brief Maximum TCP header length in octets (data offset = 15).
inline constexpr size_t k_max_header_size = 60U;

/// @brief Maximum TCP options area length in octets.
inline constexpr size_t k_max_options_size = k_max_header_size - k_min_header_size;

/// @brief Default IPv4 MSS when peer omits the MSS option (RFC 9293 Section 3.7.1).
inline constexpr uint16_t k_default_mss = 536U;

/// @brief Maximum RFC 7323 Window Scale shift count (clamped to 14).
inline constexpr uint8_t k_max_window_scale = 14U;

/// @brief Maximum number of RFC 2018 SACK blocks that fit in a 40-byte options area.
inline constexpr size_t k_max_sack_blocks = 4U;

/// @name TCP header control flag bits (RFC 9293 Section 3.1)
/// @{
inline constexpr uint8_t k_flag_fin = 0x01U; ///< FIN: No more data from sender.
inline constexpr uint8_t k_flag_syn = 0x02U; ///< SYN: Synchronize sequence numbers.
inline constexpr uint8_t k_flag_rst = 0x04U; ///< RST: Reset the connection.
inline constexpr uint8_t k_flag_psh = 0x08U; ///< PSH: Push function.
inline constexpr uint8_t k_flag_ack = 0x10U; ///< ACK: Acknowledgment field significant.
inline constexpr uint8_t k_flag_urg = 0x20U; ///< URG: Urgent pointer field significant.
inline constexpr uint8_t k_flag_ece = 0x40U; ///< ECE: ECN-Echo.
inline constexpr uint8_t k_flag_cwr = 0x80U; ///< CWR: Congestion Window Reduced.
/// @}

/// @brief TCP option kind codes (RFC 9293 / RFC 7323 / RFC 2018).
enum class option_kind : uint8_t
{
    eol = 0U,
    nop = 1U,
    mss = 2U,
    window_scale = 3U,
    sack_permitted = 4U,
    sack = 5U,
    timestamps = 8U,
};

/// @brief Single RFC 2018 SACK block [left_edge, right_edge).
struct sack_block
{
    uint32_t left_edge{0};  ///< First sequence number of the contiguous received block.
    uint32_t right_edge{0}; ///< Sequence number immediately following the last byte of the block.
};

/// @brief Parsed or outbound TCP header options (RFC 9293 / RFC 7323 / RFC 2018).
struct tcp_options
{
    bool has_mss{false};          ///< True if MSS option (Kind 2) is present.
    uint16_t mss{0};              ///< Maximum Segment Size in octets.
    bool has_window_scale{false}; ///< True if Window Scale option (Kind 3) is present.
    uint8_t window_scale{0};      ///< Window scale shift count (clamped to 0..14).
    bool sack_permitted{false};   ///< True if SACK-Permitted option (Kind 4) is present.
    bool has_timestamps{false};   ///< True if Timestamps option (Kind 8) is present.
    uint32_t ts_val{0};           ///< Timestamp value (TSval).
    uint32_t ts_ecr{0};           ///< Timestamp echo reply (TSecr).
    std::array<sack_block, k_max_sack_blocks> sack_blocks{}; ///< SACK blocks (Kind 5).
    uint8_t sack_count{0};                                   ///< Valid entries in @ref sack_blocks.
};

/// @brief Decoded RFC 9293 TCP header fields and options in host byte order.
struct header
{
    uint16_t src_port{0};     ///< Source TCP port.
    uint16_t dst_port{0};     ///< Destination TCP port.
    uint32_t seq_num{0};      ///< Sequence number (SEG.SEQ).
    uint32_t ack_num{0};      ///< Acknowledgment number (SEG.ACK).
    uint8_t header_bytes{20}; ///< Total TCP header length in bytes (20..60, multiple of 4).
    uint8_t flags{0};         ///< Control flags bitmask (FIN/SYN/RST/PSH/ACK/URG/ECE/CWR).
    uint16_t window{0};       ///< Unscaled receive window (SEG.WND).
    uint16_t checksum{0};     ///< Transmitted TCP checksum.
    uint16_t urgent_ptr{0};   ///< Urgent pointer (SEG.UP).
    tcp_options options{};    ///< Decoded TCP options.
};

/// @brief Source and destination IPv4 addresses for TCP pseudo-header checksum calculation.
struct ipv4_endpoints
{
    netif::ipv4_address src{}; ///< IPv4 source address.
    netif::ipv4_address dst{}; ///< IPv4 destination address.
};

/// @brief Default IPv6 MSS when peer omits the MSS option (RFC 8200 min MTU 1280 - 60 = 1220).
inline constexpr uint16_t k_default_ipv6_mss = 1220U;

/// @brief Source and destination IPv6 addresses for RFC 8200 Section 8.1 TCP checksum calculation.
struct ipv6_endpoints
{
    netif::ipv6_address src{}; ///< IPv6 source address.
    netif::ipv6_address dst{}; ///< IPv6 destination address.
};

// ── checksum & options helpers ───────────────────────────────

/// @brief Compute the RFC 9293 / RFC 1071 16-bit TCP checksum over the IPv4 pseudo-header and
///        complete TCP segment.
/// @param endpoints Source and destination IPv4 addresses.
/// @param tcp_segment Complete TCP segment bytes (header + payload).
/// @pre `tcp_segment.size() <= 65535` (IPv4 maximum datagram payload limit).
/// @return 16-bit checksum in host byte order (0x0000 indicates valid checksum on verification).
[[nodiscard]] uint16_t compute_ipv4_checksum(const ipv4_endpoints& endpoints,
                                             std::span<const uint8_t> tcp_segment) noexcept;

/// @brief Compute the RFC 9293 / RFC 8200 Section 8.1 16-bit TCP checksum over the IPv6
///        pseudo-header and complete TCP segment.
/// @param endpoints Source and destination IPv6 addresses.
/// @param tcp_segment Complete TCP segment bytes (header + payload).
/// @return 16-bit checksum in host byte order (0x0000 indicates valid checksum on verification).
[[nodiscard]] uint16_t compute_ipv6_checksum(const ipv6_endpoints& endpoints,
                                             std::span<const uint8_t> tcp_segment) noexcept;

/// @brief Compute the 4-byte-aligned wire length required to serialize @p opts (0..40 bytes).
[[nodiscard]] size_t encoded_options_size(const tcp_options& opts) noexcept;

// ── segment header codec ─────────────────────────────────────

/// @brief Parse and validate a TCP header, its IPv4 pseudo-header checksum, and its TCP options.
/// @param endpoints Source and destination IPv4 addresses for checksum verification.
/// @param tcp_segment Complete IPv4 payload beginning at the TCP header.
/// @return Decoded @ref header, @ref core::error::invalid_length, @ref core::error::bad_checksum,
///         or @ref core::error::malformed_packet.
[[nodiscard]] core::result<header> parse_header(const ipv4_endpoints& endpoints,
                                                std::span<const uint8_t> tcp_segment) noexcept;

/// @brief Parse and validate a TCP header, its IPv6 pseudo-header checksum, and its TCP options.
/// @param endpoints Source and destination IPv6 addresses for checksum verification.
/// @param tcp_segment Complete IPv6 payload beginning at the TCP header.
/// @return Decoded @ref header, @ref core::error::invalid_length, @ref core::error::bad_checksum,
///         or @ref core::error::malformed_packet.
[[nodiscard]] core::result<header> parse_header(const ipv6_endpoints& endpoints,
                                                std::span<const uint8_t> tcp_segment) noexcept;

/// @brief Serialize a TCP header + options into @p tcp_segment and populate its RFC 9293 checksum.
/// @param hdr Header fields and options to serialize (checksum and header_bytes are computed).
/// @param endpoints Source and destination IPv4 addresses for checksum calculation.
/// @param tcp_segment Complete TCP segment buffer (header + payload already placed after header).
/// @return Written header length in bytes (20..60) on success, or @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> write_segment_header(const header& hdr,
                                                        const ipv4_endpoints& endpoints,
                                                        std::span<uint8_t> tcp_segment) noexcept;

/// @brief Serialize a TCP header + options into @p tcp_segment and populate its IPv6 checksum.
/// @param hdr Header fields and options to serialize (checksum and header_bytes are computed).
/// @param endpoints Source and destination IPv6 addresses for checksum calculation.
/// @param tcp_segment Complete TCP segment buffer (header + payload already placed after header).
/// @return Written header length in bytes (20..60) on success, or @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> write_segment_header(const header& hdr,
                                                        const ipv6_endpoints& endpoints,
                                                        std::span<uint8_t> tcp_segment) noexcept;

} // namespace charon::tcp
