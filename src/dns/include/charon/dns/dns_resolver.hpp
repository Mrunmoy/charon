// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file dns_resolver.hpp
/// @brief Async RFC 1034 / RFC 1035 / RFC 2308 / RFC 6891 DNS stub resolver with bounded LRU cache.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/dns/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::dns
{

/// @brief Outcome of an asynchronous or cached DNS A-record resolution.
struct resolve_result
{
    core::error status{
        core::error::ok}; ///< Operation result (ok, not_found, timeout, invalid_length).
    rcode dns_rcode{rcode::no_error};                           ///< DNS RCODE from server or cache.
    std::array<netif::ipv4_address, k_max_answers> addresses{}; ///< Resolved IPv4 addresses.
    uint8_t address_count{0}; ///< Valid entries in @ref addresses.
    uint32_t ttl_s{0};        ///< Remaining or original TTL in seconds.
    bool from_cache{false};   ///< True if answered from local cache.
    bool truncated{false};    ///< True if UDP response had TC=1.
};

/// @brief Non-owning observer notified when a DNS resolution completes.
class resolve_observer
{
public:
    /// @brief Invoked when a query succeeds, returns NXDOMAIN/error, or times out.
    /// @param hostname Requested hostname.
    /// @param result Resolution status, RCODE, and resolved IPv4 addresses.
    /// @note Invoked synchronously on cache hit inside @ref dns_resolver::resolve_a, or at the tail
    ///       of @ref dns_resolver::on_udp_datagram / @ref dns_resolver::service after releasing the
    ///       pending slot; issuing a new @ref dns_resolver::resolve_a from inside the callback is
    ///       safe.
    virtual void on_dns_result(std::string_view hostname,
                               const resolve_result& result) noexcept = 0;

protected:
    ~resolve_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref dns_resolver.
struct dns_deps
{
    udp::udp_layer& udp;         ///< Underlying UDP layer (binds ephemeral port per query).
    pal::monotonic_clock& clock; ///< Monotonic millisecond clock for TTLs and retries.
    /// @brief Optional entropy source for 16-bit DNS transaction IDs.
    /// @note RFC 5452 spoofing resistance requires injecting a non-null cryptographic
    ///       @ref pal::entropy_source into both @ref dns_resolver and @ref udp::udp_layer.
    pal::entropy_source* entropy{nullptr};
};

/// @brief Configurable timeouts, retries, and cache TTL bounds for @ref dns_resolver.
struct dns_config
{
    uint32_t query_timeout_ms{2000U}; ///< Per-attempt response timeout in milliseconds.
    uint8_t max_retries{3U};   ///< Total query attempts before reporting @ref core::error::timeout.
    uint32_t min_ttl_s{30U};   ///< Minimum positive cache TTL clamp in seconds.
    uint32_t max_ttl_s{3600U}; ///< Maximum positive cache TTL clamp in seconds.
    uint32_t negative_ttl_s{60U}; ///< RFC 2308 negative cache TTL (NXDOMAIN) in seconds.
    bool enable_edns0{true};      ///< Include RFC 6891 EDNS0 OPT pseudo-RR in queries.
};

/// @brief Cumulative DNS resolver counters.
struct dns_stats
{
    uint32_t queries_sent{0};        ///< Initial DNS queries transmitted.
    uint32_t queries_retried{0};     ///< DNS query retransmissions / failovers sent.
    uint32_t queries_timed_out{0};   ///< Queries that exhausted all retries without a response.
    uint32_t cache_hits{0};          ///< Positive cache hits.
    uint32_t negative_cache_hits{0}; ///< RFC 2308 negative (NXDOMAIN) cache hits.
    uint32_t cache_misses{0};        ///< Queries that missed the cache and went to the wire.
    uint32_t rx_valid{0};            ///< Matched, valid DNS responses processed.
    uint32_t rx_malformed{0};        ///< Inbound datagrams failing DNS packet parsing.
    uint32_t rx_unmatched{
        0}; ///< Responses not matching any active (port, txid, server, qname, qtype).
    uint32_t tx_errors{0};        ///< Query serialization or UDP send errors.
    uint32_t unbind_errors{0};    ///< UDP ephemeral port unbind failures.
    uint32_t entropy_failures{0}; ///< Entropy failures that fell back to sequential TXID.
};

/// @brief Zero-allocation async DNS stub resolver with bounded positive/negative LRU cache.
class dns_resolver final : public udp::datagram_observer
{
public:
    /// @brief Fixed capacity of the positive + negative DNS cache.
    static constexpr size_t k_max_cache_entries = 8U;

    /// @brief Fixed capacity of concurrent in-flight DNS queries.
    static constexpr size_t k_max_pending_queries = 4U;

    /// @brief Maximum configured upstream recursive DNS servers.
    static constexpr size_t k_max_servers = 2U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct a DNS resolver with injected dependencies and configuration.
    /// @param deps UDP layer, monotonic clock, and optional entropy source.
    /// @param cfg Timeout, retry, and cache TTL bounds.
    explicit dns_resolver(dns_deps deps, dns_config cfg = {}) noexcept;

    dns_resolver(const dns_resolver&) = delete;
    dns_resolver& operator=(const dns_resolver&) = delete;
    dns_resolver(dns_resolver&&) = delete;
    dns_resolver& operator=(dns_resolver&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative DNS resolver statistics.
    [[nodiscard]] const dns_stats& stats() const noexcept;

    /// @brief Return the number of currently active in-flight queries.
    [[nodiscard]] size_t pending_count() const noexcept;

    /// @brief Return the number of occupied entries in the DNS cache.
    [[nodiscard]] size_t cache_count() const noexcept;

    // ── configuration ────────────────────────────────────────

    /// @brief Configure up to @ref k_max_servers upstream recursive DNS server IPv4 addresses.
    /// @param servers Non-empty span of non-zero IPv4 server addresses.
    /// @return @ref core::error::ok, @ref core::error::invalid_argument, or
    ///         @ref core::error::invalid_state if queries are currently in flight.
    [[nodiscard]] core::error set_servers(std::span<const netif::ipv4_address> servers) noexcept;

    /// @brief Evict all positive and negative entries from the DNS cache.
    void clear_cache() noexcept;

    /// @brief Cancel all in-flight queries and unbind their ephemeral UDP ports.
    /// @return @ref core::error::ok or the first UDP unbind error encountered.
    [[nodiscard]] core::error cancel_all() noexcept;

    // ── resolution & servicing ───────────────────────────────

    /// @brief Resolve IPv4 A records for @p hostname (synchronously on cache hit, asynchronously on
    /// miss).
    /// @param nif Outbound network interface.
    /// @param hostname ASCII hostname (1..253 characters, optional single trailing dot).
    /// @param observer Non-owning observer (must outlive in-flight query or until @ref cancel_all).
    /// @return @ref core::error::ok, @ref core::error::invalid_argument, @ref
    /// core::error::unreachable
    ///         (no DNS server configured), @ref core::error::table_full, or a UDP error.
    [[nodiscard]] core::error resolve_a(netif::network_interface& nif, std::string_view hostname,
                                        resolve_observer& observer) noexcept;

    /// @brief Process query retransmissions and timeouts for @p nif at the current clock time.
    /// @param nif Network interface used for retransmissions.
    /// @return @ref core::error::ok or the first transmission error encountered.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── udp::datagram_observer interface ─────────────────────

    /// @brief Process an inbound DNS UDP response on a query's bound ephemeral port.
    /// @param info Addressing metadata (src_port must be 53; src_ip and dst_port must match query).
    /// @param payload Raw DNS response message bytes.
    void on_udp_datagram(const udp::datagram_info& info,
                         std::span<const uint8_t> payload) noexcept override;

private:
    struct cache_entry
    {
        bool occupied{false};
        bool negative{false};
        std::array<char, k_max_name_len> name{};
        size_t name_len{0};
        std::array<netif::ipv4_address, k_max_answers> addresses{};
        uint8_t address_count{0};
        core::timestamp_ms expiry_ms{0};
        core::timestamp_ms last_used_ms{0};
    };

    struct pending_query
    {
        bool active{false};
        bool use_edns0{true};
        core::interface_id if_id{0};
        uint16_t txid{0};
        uint16_t local_port{0};
        uint8_t server_idx{0};
        uint8_t attempts_left{0};
        core::timestamp_ms deadline_ms{0};
        std::array<char, k_max_name_len> name{};
        size_t name_len{0};
        resolve_observer* observer{nullptr};
    };

    // ── helpers ──────────────────────────────────────────────

    /// @brief Generate a fresh non-zero 16-bit DNS transaction ID.
    [[nodiscard]] uint16_t next_txid() noexcept;

    /// @brief Look up a non-expired cache entry matching @p hostname (case-insensitive).
    [[nodiscard]] cache_entry* find_cache(std::string_view hostname,
                                          core::timestamp_ms now_ms) noexcept;

    /// @brief Insert or update a positive or negative cache entry using LRU eviction when full.
    void store_cache(std::string_view hostname, bool negative,
                     std::span<const netif::ipv4_address> addrs, uint32_t ttl_s,
                     core::timestamp_ms now_ms) noexcept;

    /// @brief Serialize and transmit a DNS query for @p q to its current server.
    [[nodiscard]] core::error send_query(netif::network_interface& nif,
                                         const pending_query& q) noexcept;

    udp::udp_layer& m_udp;
    pal::monotonic_clock& m_clock;
    pal::entropy_source* m_entropy{nullptr};
    dns_config m_config;
    std::array<netif::ipv4_address, k_max_servers> m_servers{};
    size_t m_server_count{0};
    std::array<cache_entry, k_max_cache_entries> m_cache{};
    std::array<pending_query, k_max_pending_queries> m_pending{};
    uint16_t m_txid_fallback{0x1A2BU};
    dns_stats m_stats{};
};

} // namespace charon::dns
