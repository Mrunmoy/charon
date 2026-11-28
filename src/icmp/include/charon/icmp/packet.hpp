// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file packet.hpp
/// @brief RFC 792 ICMPv4 header types, constants, and bounds-checked codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::icmp
{

/// @brief Fixed size of the common ICMPv4 header in octets (RFC 792).
inline constexpr size_t k_header_size = 8U;

/// @brief Standard ICMPv4 message types (RFC 792, RFC 6633, RFC 6918).
enum class message_type : uint8_t
{
    echo_reply = 0U,            ///< Echo Reply (RFC 792).
    dest_unreachable = 3U,      ///< Destination Unreachable (RFC 792).
    source_quench = 4U,         ///< Source Quench — deprecated, MUST ignore (RFC 6633).
    redirect = 5U,              ///< Redirect (RFC 792).
    echo_request = 8U,          ///< Echo Request (RFC 792).
    time_exceeded = 11U,        ///< Time Exceeded (RFC 792).
    parameter_problem = 12U,    ///< Parameter Problem (RFC 792).
    info_request = 15U,         ///< Information Request — deprecated (RFC 6918).
    info_reply = 16U,           ///< Information Reply — deprecated (RFC 6918).
    address_mask_request = 17U, ///< Address Mask Request — deprecated (RFC 6918).
    address_mask_reply = 18U,   ///< Address Mask Reply — deprecated (RFC 6918).
};

/// @brief Decoded 8-byte ICMPv4 header.
struct header
{
    uint8_t type{0};      ///< ICMP message type.
    uint8_t code{0};      ///< ICMP message subtype code.
    uint16_t checksum{0}; ///< Message checksum in host byte order.
    uint16_t id{0};       ///< Identifier (Echo) or upper 16 bits of rest-of-header.
    uint16_t seq{0};      ///< Sequence number (Echo) or lower 16 bits of rest-of-header.
};

// ── codec ────────────────────────────────────────────────────

/// @brief Parse and verify an ICMPv4 message header and RFC 1071 checksum.
/// @param message Complete ICMPv4 message bytes (header + payload).
/// @return Decoded @ref header, @ref core::error::invalid_length if < 8 bytes,
///         or @ref core::error::bad_checksum if checksum verification fails.
[[nodiscard]] core::result<header> parse_header(std::span<const uint8_t> message) noexcept;

/// @brief Write the 8-byte ICMPv4 header into @p full_message and compute its checksum over all
///        bytes of @p full_message (header + payload).
/// @param hdr Header fields (@p hdr.checksum is ignored and overwritten).
/// @param[in,out] full_message Complete ICMPv4 message buffer (payload already written at [8..)).
/// @return @ref core::error::ok or @ref core::error::invalid_length if < 8 bytes.
[[nodiscard]] core::error write_message_header(const header& hdr,
                                               std::span<uint8_t> full_message) noexcept;

} // namespace charon::icmp
