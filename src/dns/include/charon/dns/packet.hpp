// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file packet.hpp
/// @brief RFC 1035 / RFC 2181 / RFC 4343 / RFC 6891 DNS wire-format codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::dns
{

/// @brief Standard DNS UDP port (RFC 1035).
inline constexpr uint16_t k_dns_port = 53U;

/// @brief Fixed DNS message header size in octets (RFC 1035 Section 4.1.1).
inline constexpr size_t k_header_size = 12U;

/// @brief Maximum printable FQDN length without trailing dot (RFC 1035).
inline constexpr size_t k_max_name_len = 253U;

/// @brief Maximum single DNS label length in octets (RFC 1035 Section 2.3.4).
inline constexpr size_t k_max_label_len = 63U;

/// @brief Maximum compression pointer hops allowed while decoding a name (loop guard).
inline constexpr size_t k_max_compression_jumps = 16U;

/// @brief Maximum serialized DNS query size in octets (RFC 1035 UDP limit).
inline constexpr size_t k_max_query_size = 512U;

/// @brief EDNS0 UDP payload size advertised in OPT pseudo-RR (RFC 6891).
inline constexpr uint16_t k_edns_udp_payload_size = 1232U;

/// @brief Maximum number of IPv4 A records extracted from a single response.
inline constexpr size_t k_max_answers = 4U;

/// @brief DNS resource record / query types (RFC 1035 / RFC 6891).
enum class qtype : uint16_t
{
    a = 1U,     ///< IPv4 host address.
    cname = 5U, ///< Canonical name alias.
    aaaa = 28U, ///< IPv6 host address.
    opt = 41U,  ///< EDNS0 OPT pseudo-record (RFC 6891).
};

/// @brief DNS query class values (RFC 1035).
enum class qclass : uint16_t
{
    in = 1U, ///< Internet class.
};

/// @brief DNS response codes (RFC 1035 Section 4.1.1).
enum class rcode : uint8_t
{
    no_error = 0U,        ///< No error condition.
    format_error = 1U,    ///< Name server unable to interpret query.
    server_failure = 2U,  ///< Name server internal failure.
    name_error = 3U,      ///< Domain name does not exist (NXDOMAIN).
    not_implemented = 4U, ///< Query type not supported by server.
    refused = 5U,         ///< Server refused query for policy reasons.
};

/// @brief Parameters for serializing an outbound DNS query packet.
struct query_params
{
    uint16_t id{0};              ///< 16-bit transaction identifier.
    std::string_view hostname{}; ///< Hostname to resolve (ASCII, optional trailing dot).
    qtype type{qtype::a};        ///< Requested record type.
    bool include_edns0{true};    ///< Append RFC 6891 OPT pseudo-RR.
};

/// @brief Decoded DNS response header, echoed question, and extracted A records.
struct parsed_response
{
    uint16_t id{0};                                             ///< Echoed 16-bit transaction ID.
    rcode code{rcode::no_error};                                ///< DNS response code (RCODE).
    bool truncated{false};                                      ///< True if TC bit was set.
    std::array<char, k_max_name_len> qname{};                   ///< Decoded question hostname.
    size_t qname_len{0};                                        ///< Valid characters in @ref qname.
    uint16_t qtype_val{0};                                      ///< Echoed QTYPE.
    std::array<netif::ipv4_address, k_max_answers> addresses{}; ///< Extracted IPv4 A records.
    uint8_t address_count{0}; ///< Valid entries in @ref addresses.
    uint32_t min_ttl_s{0};    ///< Minimum TTL across answer RRs.

    /// @brief Return the decoded question hostname as a string_view.
    [[nodiscard]] std::string_view question_name() const noexcept
    {
        return std::string_view(qname.data(), qname_len);
    }
};

// ── name helpers ─────────────────────────────────────────────

/// @brief Compare two ASCII DNS hostnames case-insensitively per RFC 4343, ignoring one trailing
/// dot.
[[nodiscard]] bool names_equal_ci(std::string_view a, std::string_view b) noexcept;

/// @brief Encode a dotted hostname into RFC 1035 wire-format labels terminated by 0x00.
/// @param name Hostname to encode (1..253 chars, optional single trailing dot).
/// @param[out] out Destination buffer.
/// @return Encoded byte count on success, @ref core::error::invalid_argument, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> encode_name(std::string_view name,
                                               std::span<uint8_t> out) noexcept;

/// @brief Decode an RFC 1035 wire-format domain name with compression pointer loop protection.
/// @param packet Complete DNS message buffer (required for resolving compression pointers).
/// @param offset Starting byte offset of the name inside @p packet.
/// @param[out] out_name Destination character buffer (at least @ref k_max_name_len bytes).
/// @param[out] out_len Number of characters written to @p out_name.
/// @return Byte offset immediately following the encoded name in @p packet, or
///         @ref core::error::malformed_packet.
[[nodiscard]] core::result<size_t> decode_name(std::span<const uint8_t> packet, size_t offset,
                                               std::span<char> out_name, size_t& out_len) noexcept;

// ── query / response codec ───────────────────────────────────

/// @brief Serialize a standard DNS query (with optional RFC 6891 EDNS0 OPT record) into @p out.
/// @param params Query ID, hostname, type, and EDNS0 toggle.
/// @param[out] out Destination buffer.
/// @return Serialized byte count on success, or an error code.
[[nodiscard]] core::result<size_t> write_query(const query_params& params,
                                               std::span<uint8_t> out) noexcept;

/// @brief Parse and validate an inbound DNS response message and extract A records (following
/// CNAMEs).
/// @param raw Complete UDP payload beginning at the DNS header.
/// @return Decoded @ref parsed_response, @ref core::error::invalid_length, or
///         @ref core::error::malformed_packet.
[[nodiscard]] core::result<parsed_response> parse_response(std::span<const uint8_t> raw) noexcept;

} // namespace charon::dns
