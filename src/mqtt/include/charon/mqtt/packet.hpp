// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file packet.hpp
/// @brief Zero-allocation OASIS MQTT v3.1.1 control packet wire codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::mqtt
{

/// @brief Maximum MQTT v3.1.1 Remaining Length value (256 MiB - 1, Section 2.2.3).
inline constexpr uint32_t k_max_remaining_length = 268435455U;

/// @brief Default unencrypted MQTT broker TCP port (IANA).
inline constexpr uint16_t k_default_port = 1883U;

/// @brief MQTT v3.1.1 protocol level byte (Section 3.1.2.2).
inline constexpr uint8_t k_protocol_level_311 = 4U;

/// @brief MQTT v3.1.1 Control Packet types (Section 2.2.1 Table 2.1).
enum class packet_type : uint8_t
{
    connect = 1U,
    connack = 2U,
    publish = 3U,
    puback = 4U,
    pubrec = 5U,
    pubrel = 6U,
    pubcomp = 7U,
    subscribe = 8U,
    suback = 9U,
    unsubscribe = 10U,
    unsuback = 11U,
    pingreq = 12U,
    pingresp = 13U,
    disconnect = 14U,
};

/// @brief MQTT Quality of Service levels (Section 4.3).
enum class qos : uint8_t
{
    at_most_once = 0U,  ///< QoS 0: Fire-and-forget.
    at_least_once = 1U, ///< QoS 1: Acknowledged via PUBACK.
    exactly_once = 2U,  ///< QoS 2: Four-part handshake.
};

/// @brief MQTT v3.1.1 CONNACK Return Codes (Section 3.2.2.3 Table 3.1).
enum class connect_return_code : uint8_t
{
    accepted = 0U,
    unacceptable_protocol_version = 1U,
    identifier_rejected = 2U,
    server_unavailable = 3U,
    bad_username_or_password = 4U,
    not_authorized = 5U,
};

/// @brief MQTT v3.1.1 SUBACK Return Code indicating subscription failure (Section 3.9.3).
inline constexpr uint8_t k_suback_failure = 0x80U;

/// @brief Decoded MQTT Fixed Header (Section 2.2).
struct fixed_header
{
    packet_type type{packet_type::connect}; ///< Control packet type (high nibble).
    uint8_t flags{0U};                      ///< Control packet flags (low nibble).
    uint32_t remaining_length{0U};          ///< Variable header + payload byte count.
    size_t header_bytes{0U};                ///< Total fixed header byte length (2..5).
};

/// @brief Parameters for encoding an MQTT v3.1.1 CONNECT packet (Section 3.1).
struct connect_options
{
    std::string_view client_id{};            ///< Client identifier (empty requires clean_session).
    std::string_view username{};             ///< Optional username (empty omits flag).
    std::string_view password{};             ///< Optional password (requires non-empty username).
    std::string_view will_topic{};           ///< Optional Last Will topic (empty omits Will).
    std::span<const uint8_t> will_payload{}; ///< Optional Last Will payload.
    qos will_qos{qos::at_most_once};         ///< Last Will QoS level.
    bool will_retain{false};                 ///< Last Will retain flag.
    bool clean_session{true};                ///< Clean Session flag.
    uint16_t keep_alive_sec{60U};            ///< Keep-alive interval in seconds (0 disables).
};

/// @brief Decoded MQTT v3.1.1 CONNACK packet (Section 3.2).
struct connack_packet
{
    bool session_present{false};                                    ///< Session Present flag.
    connect_return_code return_code{connect_return_code::accepted}; ///< Connect Return Code.
};

/// @brief Decoded or outbound MQTT v3.1.1 PUBLISH packet (Section 3.3).
struct publish_packet
{
    std::string_view topic{};           ///< UTF-8 Topic Name (must not contain wildcards).
    std::span<const uint8_t> payload{}; ///< Application message payload bytes.
    uint16_t packet_id{0U};             ///< Packet Identifier (non-zero when level > QoS 0).
    qos level{qos::at_most_once};       ///< Quality of Service level.
    bool dup{false};                    ///< Duplicate delivery flag.
    bool retain{false};                 ///< Retain flag.
};

/// @brief Encode an MQTT variable-length Remaining Length integer (1..4 bytes, Section 2.2.3).
/// @param len Value in [0, @ref k_max_remaining_length].
/// @param out Destination buffer (at least 1..4 bytes depending on @p len).
/// @return Number of bytes written, or @ref core::error::invalid_argument /
///         @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> encode_remaining_length(uint32_t len,
                                                           std::span<uint8_t> out) noexcept;

/// @brief Decode an MQTT variable-length Remaining Length integer (1..4 bytes, Section 2.2.3).
/// @param buf Input buffer starting at the first Remaining Length byte.
/// @param out_len Output parameter receiving the decoded Remaining Length.
/// @return Number of bytes consumed (1..4), @ref core::error::would_block if incomplete,
///         or @ref core::error::malformed_packet if encoding exceeds 4 bytes.
[[nodiscard]] core::result<size_t> decode_remaining_length(std::span<const uint8_t> buf,
                                                           uint32_t& out_len) noexcept;

/// @brief Parse and validate an MQTT v3.1.1 Fixed Header from a stream buffer (Section 2.2).
/// @param buf Input buffer starting at byte 0 of the MQTT control packet.
/// @return Decoded @ref fixed_header, @ref core::error::would_block if incomplete,
///         or @ref core::error::malformed_packet on invalid type or reserved flags.
[[nodiscard]] core::result<fixed_header> parse_fixed_header(std::span<const uint8_t> buf) noexcept;

/// @brief Serialize an MQTT v3.1.1 CONNECT packet into @p out.
/// @param opts Connection parameters.
/// @param out Destination buffer.
/// @return Total serialized byte count, or an error code.
[[nodiscard]] core::result<size_t> write_connect(const connect_options& opts,
                                                 std::span<uint8_t> out) noexcept;

/// @brief Parse an MQTT v3.1.1 CONNACK variable header (Section 3.2).
/// @param body Bytes following the fixed header (must be exactly 2 bytes).
/// @return Decoded @ref connack_packet or @ref core::error::malformed_packet.
[[nodiscard]] core::result<connack_packet> parse_connack(std::span<const uint8_t> body) noexcept;

/// @brief Serialize an MQTT v3.1.1 PUBLISH packet into @p out.
/// @param pkt Publish parameters and payload.
/// @param out Destination buffer.
/// @return Total serialized byte count, or an error code.
[[nodiscard]] core::result<size_t> write_publish(const publish_packet& pkt,
                                                 std::span<uint8_t> out) noexcept;

/// @brief Parse an MQTT v3.1.1 PUBLISH variable header and payload (Section 3.3).
/// @param fixed_flags Low 4 flag bits from the fixed header.
/// @param body Bytes following the fixed header.
/// @return Decoded @ref publish_packet (views borrow from @p body) or an error code.
[[nodiscard]] core::result<publish_packet> parse_publish(uint8_t fixed_flags,
                                                         std::span<const uint8_t> body) noexcept;

/// @brief Serialize an MQTT v3.1.1 PUBACK packet into @p out (4 bytes).
/// @param packet_id Non-zero Packet Identifier being acknowledged.
/// @param out Destination buffer.
/// @return Total serialized byte count (4), or an error code.
[[nodiscard]] core::result<size_t> write_puback(uint16_t packet_id,
                                                std::span<uint8_t> out) noexcept;

/// @brief Parse an MQTT v3.1.1 PUBACK body (must be exactly 2 bytes, non-zero Packet ID).
/// @param body Bytes following the fixed header.
/// @return Decoded Packet Identifier or @ref core::error::malformed_packet.
[[nodiscard]] core::result<uint16_t> parse_puback(std::span<const uint8_t> body) noexcept;

/// @brief Serialize an MQTT v3.1.1 SUBSCRIBE packet for a single topic filter into @p out.
/// @param packet_id Non-zero Packet Identifier.
/// @param topic_filter Non-empty UTF-8 topic filter.
/// @param max_qos Requested maximum QoS level.
/// @param out Destination buffer.
/// @return Total serialized byte count, or an error code.
[[nodiscard]] core::result<size_t> write_subscribe(uint16_t packet_id,
                                                   std::string_view topic_filter, qos max_qos,
                                                   std::span<uint8_t> out) noexcept;

/// @brief Parse an MQTT v3.1.1 SUBACK body (Packet ID + first return code).
/// @param body Bytes following the fixed header (must be >= 3 bytes).
/// @param out_packet_id Receives the non-zero Packet Identifier.
/// @param out_return_code Receives the first return code (0x00, 0x01, 0x02, or 0x80).
/// @return @ref core::error::ok or @ref core::error::malformed_packet.
[[nodiscard]] core::error parse_suback(std::span<const uint8_t> body, uint16_t& out_packet_id,
                                       uint8_t& out_return_code) noexcept;

/// @brief Serialize an MQTT v3.1.1 UNSUBSCRIBE packet for a single topic filter into @p out.
/// @param packet_id Non-zero Packet Identifier.
/// @param topic_filter Non-empty UTF-8 topic filter.
/// @param out Destination buffer.
/// @return Total serialized byte count, or an error code.
[[nodiscard]] core::result<size_t> write_unsubscribe(uint16_t packet_id,
                                                     std::string_view topic_filter,
                                                     std::span<uint8_t> out) noexcept;

/// @brief Parse an MQTT v3.1.1 UNSUBACK body (must be exactly 2 bytes, non-zero Packet ID).
/// @param body Bytes following the fixed header.
/// @return Decoded Packet Identifier or @ref core::error::malformed_packet.
[[nodiscard]] core::result<uint16_t> parse_unsuback(std::span<const uint8_t> body) noexcept;

/// @brief Serialize an MQTT v3.1.1 PINGREQ packet into @p out (2 bytes).
/// @param out Destination buffer.
/// @return Total serialized byte count (2), or @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> write_pingreq(std::span<uint8_t> out) noexcept;

/// @brief Serialize an MQTT v3.1.1 DISCONNECT packet into @p out (2 bytes).
/// @param out Destination buffer.
/// @return Total serialized byte count (2), or @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> write_disconnect(std::span<uint8_t> out) noexcept;

} // namespace charon::mqtt
