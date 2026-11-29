// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file packet.hpp
/// @brief Zero-allocation RFC 6762 (mDNS) and RFC 6763 (DNS-SD) wire-format codec.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::mdns
{

/// @brief Standard mDNS UDP port (RFC 6762 Section 5.1).
inline constexpr uint16_t k_mdns_port = 5353U;

/// @brief Standard IPv4 mDNS multicast group address 224.0.0.251 (RFC 6762 Section 5.1).
inline constexpr netif::ipv4_address k_mdns_group =
    netif::ipv4_address::from_octets(224U, 0U, 0U, 251U);

/// @brief IPv4 TTL required for mDNS multicast datagrams (RFC 6762 Section 11).
inline constexpr uint8_t k_mdns_ip_ttl = 255U;

/// @brief Default TTL in seconds for host-specific records (A, SRV) per RFC 6762 Section 10.
inline constexpr uint32_t k_default_host_ttl_s = 120U;

/// @brief Default TTL in seconds for shared/service records (PTR, TXT) per RFC 6762 Section 10.
inline constexpr uint32_t k_default_service_ttl_s = 4500U;

/// @brief Maximum TTL in seconds for legacy unicast responses (RFC 6762 Section 6.7).
inline constexpr uint32_t k_legacy_unicast_max_ttl_s = 10U;

/// @brief Cache-flush bit in RR CLASS field (RFC 6762 Section 10.2).
inline constexpr uint16_t k_cache_flush_bit = 0x8000U;

/// @brief Unicast-response (QU) bit in Question QCLASS field (RFC 6762 Section 5.4).
inline constexpr uint16_t k_unicast_response_bit = 0x8000U;

/// @brief Internet DNS class (IN).
inline constexpr uint16_t k_class_in = 1U;

/// @brief Wildcard DNS class (ANY / *).
inline constexpr uint16_t k_class_any = 255U;

/// @brief Maximum serialized mDNS message size in bytes.
inline constexpr size_t k_max_packet_size = 512U;

/// @brief Maximum stored domain name length in bytes for mDNS records.
inline constexpr size_t k_max_name_len = 128U;

/// @brief Maximum stored TXT RDATA length in bytes.
inline constexpr size_t k_max_txt_len = 128U;

/// @brief mDNS / DNS-SD Resource Record and Question types.
enum class rr_type : uint16_t
{
    a = 1U,     ///< IPv4 host address (RFC 1035).
    ptr = 12U,  ///< Domain name pointer / DNS-SD service browse (RFC 6763).
    txt = 16U,  ///< DNS-SD key=value metadata text strings (RFC 6763).
    srv = 33U,  ///< Service location: priority, weight, port, target (RFC 2782).
    any = 255U, ///< Wildcard query type (ANY / *).
};

/// @brief Decoded mDNS header fields (RFC 6762 Section 18).
struct message_header
{
    uint16_t id{0U};           ///< Transaction ID (0 for multicast; echoed for legacy unicast).
    bool is_response{false};   ///< QR bit (false = query, true = response).
    bool authoritative{false}; ///< AA bit.
    uint16_t qdcount{0U};      ///< Number of entries in Question section.
    uint16_t ancount{0U};      ///< Number of entries in Answer section.
    uint16_t nscount{0U};      ///< Number of entries in Authority section.
    uint16_t arcount{0U};      ///< Number of entries in Additional section.
};

/// @brief Common metadata shared by all serialized Resource Records.
struct rr_common
{
    std::string_view owner{}; ///< Owner domain name.
    uint32_t ttl_s{0U};       ///< Record TTL in seconds (0 = goodbye).
    bool cache_flush{false};  ///< RFC 6762 Section 10.2 cache-flush flag.
};

/// @brief Outbound SRV record fields (RFC 2782).
struct srv_fields
{
    uint16_t priority{0U};     ///< Lower values are preferred.
    uint16_t weight{0U};       ///< Relative weight for equal priority.
    uint16_t port{0U};         ///< Service TCP/UDP port.
    std::string_view target{}; ///< Target hostname (e.g. "sensor.local").
};

/// @brief Mutable cursor tracking the destination buffer and current write offset.
struct rr_writer
{
    std::span<uint8_t> buf{}; ///< Destination packet buffer.
    size_t offset{0U};        ///< Current byte offset inside @ref buf.
};

/// @brief Decoded mDNS Question entry.
struct question
{
    std::array<char, k_max_name_len> name{}; ///< Decoded QNAME.
    size_t name_len{0U};                     ///< Valid character count in @ref name.
    uint16_t qtype{0U};                      ///< Question type.
    uint16_t qclass{0U};                     ///< Question class (with QU bit masked out).
    bool unicast_response{false};            ///< True if RFC 6762 Section 5.4 QU bit was set.
    bool truncated{false};                   ///< True if QNAME exceeded @ref k_max_name_len.

    /// @brief Return QNAME as a non-owning string view.
    [[nodiscard]] std::string_view qname() const noexcept
    {
        return std::string_view(name.data(), name_len);
    }
};

/// @brief Decoded SRV RDATA fields (RFC 2782).
struct srv_rdata
{
    uint16_t priority{0U};                     ///< Lower values are preferred.
    uint16_t weight{0U};                       ///< Relative weight for equal priority.
    uint16_t port{0U};                         ///< Service TCP/UDP port.
    std::array<char, k_max_name_len> target{}; ///< Decoded target hostname.
    size_t target_len{0U};                     ///< Valid character count in @ref target.

    /// @brief Return target hostname as a non-owning string view.
    [[nodiscard]] std::string_view target_name() const noexcept
    {
        return std::string_view(target.data(), target_len);
    }
};

/// @brief Decoded mDNS / DNS-SD Resource Record.
struct resource_record
{
    std::array<char, k_max_name_len> name{};     ///< Owner domain name.
    size_t name_len{0U};                         ///< Valid character count in @ref name.
    uint16_t type{0U};                           ///< RR TYPE.
    uint16_t rr_class{0U};                       ///< RR CLASS (with cache-flush bit masked out).
    bool cache_flush{false};                     ///< RFC 6762 Section 10.2 cache-flush flag.
    bool truncated{false};                       ///< True if owner/target/TXT exceeded static cap.
    uint32_t ttl_s{0U};                          ///< Record TTL in seconds (0 = goodbye).
    netif::ipv4_address a_addr{};                ///< Populated when @ref type == @ref rr_type::a.
    std::array<char, k_max_name_len> ptr_name{}; ///< Populated when @ref type == @ref rr_type::ptr.
    size_t ptr_name_len{0U};                     ///< Valid character count in @ref ptr_name.
    srv_rdata srv{};                             ///< Populated when @ref type == @ref rr_type::srv.
    std::array<uint8_t, k_max_txt_len> txt{};    ///< Populated when @ref type == @ref rr_type::txt.
    size_t txt_len{0U};                          ///< Valid byte count in @ref txt.

    /// @brief Return owner name as a non-owning string view.
    [[nodiscard]] std::string_view owner_name() const noexcept
    {
        return std::string_view(name.data(), name_len);
    }

    /// @brief Return PTR target domain name as a non-owning string view.
    [[nodiscard]] std::string_view ptr_target() const noexcept
    {
        return std::string_view(ptr_name.data(), ptr_name_len);
    }

    /// @brief Return TXT RDATA bytes as a non-owning span.
    [[nodiscard]] std::span<const uint8_t> txt_bytes() const noexcept
    {
        return std::span<const uint8_t>(txt.data(), txt_len);
    }
};

// ── message header & query codec ─────────────────────────────

/// @brief Write a 12-byte mDNS message header into @p out.
/// @param hdr Header flags and section counts.
/// @param out Destination buffer (at least 12 bytes).
/// @return @ref core::error::ok or @ref core::error::invalid_length.
[[nodiscard]] core::error write_header(const message_header& hdr, std::span<uint8_t> out) noexcept;

/// @brief Parse and validate a 12-byte mDNS message header (RFC 6762 Section 18).
/// @param packet Complete mDNS UDP payload.
/// @return Decoded @ref message_header or @ref core::error::invalid_length /
///         @ref core::error::malformed_packet.
[[nodiscard]] core::result<message_header> parse_header(std::span<const uint8_t> packet) noexcept;

/// @brief Serialize a single-question mDNS query into @p out.
/// @param qname Domain name to query (e.g., "device.local" or "_http._tcp.local").
/// @param type Requested RR type.
/// @param unicast_response Set RFC 6762 Section 5.4 QU bit if true.
/// @param out Destination buffer.
/// @return Serialized byte count, @ref core::error::invalid_argument, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::result<size_t> write_query(std::string_view qname, rr_type type,
                                               bool unicast_response,
                                               std::span<uint8_t> out) noexcept;

/// @brief Append a wire-format Question entry to @p writer (used for legacy unicast replies).
/// @param qname Domain name to encode.
/// @param qtype Question RR type.
/// @param qclass Question class (without QU bit).
/// @param[in,out] writer Destination buffer cursor; advanced on success.
/// @return @ref core::error::ok, @ref core::error::invalid_argument, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::error append_question(std::string_view qname, uint16_t qtype, uint16_t qclass,
                                          rr_writer& writer) noexcept;

/// @brief Parse a Question entry at @p offset and advance @p offset past it.
/// @param packet Complete mDNS message buffer.
/// @param[in,out] offset Current byte offset; advanced on success.
/// @param[out] out Decoded @ref question (@ref question::truncated is set if QNAME > 128 B).
/// @return @ref core::error::ok or @ref core::error::malformed_packet.
[[nodiscard]] core::error parse_question(std::span<const uint8_t> packet, size_t& offset,
                                         question& out) noexcept;

// ── resource record codec ────────────────────────────────────

/// @brief Append an IPv4 A resource record to @p writer.
/// @param common Owner name, TTL, and cache-flush flag.
/// @param addr IPv4 address for the A record RDATA.
/// @param[in,out] writer Destination buffer cursor; advanced on success.
/// @return @ref core::error::ok, @ref core::error::invalid_argument, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::error append_a_record(const rr_common& common, netif::ipv4_address addr,
                                          rr_writer& writer) noexcept;

/// @brief Append a DNS-SD PTR resource record to @p writer.
/// @param common Service type owner name, TTL, and cache-flush flag (typically false).
/// @param instance_fqdn Target service instance FQDN (e.g. "node._http._tcp.local").
/// @param[in,out] writer Destination buffer cursor; advanced on success.
/// @return @ref core::error::ok, @ref core::error::invalid_argument, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::error append_ptr_record(const rr_common& common, std::string_view instance_fqdn,
                                            rr_writer& writer) noexcept;

/// @brief Append a DNS-SD SRV resource record to @p writer.
/// @param common Service instance owner name, TTL, and cache-flush flag.
/// @param srv Priority, weight, port, and target hostname.
/// @param[in,out] writer Destination buffer cursor; advanced on success.
/// @return @ref core::error::ok, @ref core::error::invalid_argument, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::error append_srv_record(const rr_common& common, const srv_fields& srv,
                                            rr_writer& writer) noexcept;

/// @brief Append a DNS-SD TXT resource record to @p writer.
/// @param common Service instance owner name, TTL, and cache-flush flag.
/// @param txt_bytes Length-prefixed TXT RDATA (empty emits single 0x00 byte per RFC 6763 §6.1).
/// @param[in,out] writer Destination buffer cursor; advanced on success.
/// @return @ref core::error::ok, @ref core::error::invalid_argument, or
///         @ref core::error::invalid_length.
[[nodiscard]] core::error append_txt_record(const rr_common& common,
                                            std::span<const uint8_t> txt_bytes,
                                            rr_writer& writer) noexcept;

/// @brief Parse a Resource Record at @p offset and advance @p offset past it.
/// @param packet Complete mDNS message buffer.
/// @param[in,out] offset Current byte offset; advanced on success.
/// @param[out] out Decoded @ref resource_record (oversized names/TXT set @ref
///                 resource_record::truncated without aborting subsequent records).
/// @return @ref core::error::ok or @ref core::error::malformed_packet.
[[nodiscard]] core::error parse_record(std::span<const uint8_t> packet, size_t& offset,
                                       resource_record& out) noexcept;

} // namespace charon::mdns
