// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file arp_layer.hpp
/// @brief RFC 826 static ARP cache, resolution, pending TX queue, and aging service.

#pragma once

#include "charon/arp/packet.hpp"
#include "charon/core/error.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace charon::arp
{

/// @brief Injected dependencies for @ref arp_layer.
struct arp_deps
{
    eth::ethernet_layer& eth;      ///< Ethernet layer used for transmitting ARP and flushed frames.
    core::event_publisher& events; ///< Event publisher for @ref core::arp_resolved_event.
    pal::monotonic_clock& clock;   ///< Monotonic clock for cache TTL and retry deadlines.
};

/// @brief Configurable timing parameters for @ref arp_layer.
struct arp_config
{
    uint32_t entry_ttl_ms{300000U};    ///< Lifetime of a resolved cache entry (default 5 min).
    uint32_t retry_interval_ms{1000U}; ///< Interval between ARP request retransmissions.
    uint8_t max_retries{3U};           ///< Retransmission attempts before failing resolution.
};

/// @brief Cumulative ARP layer counters.
struct arp_stats
{
    uint32_t rx_requests{0};       ///< Valid ARP requests received.
    uint32_t rx_replies{0};        ///< Valid ARP replies received.
    uint32_t rx_malformed{0};      ///< Invalid or malformed ARP packets dropped.
    uint32_t tx_requests{0};       ///< ARP requests transmitted.
    uint32_t tx_replies{0};        ///< ARP replies transmitted.
    uint32_t cache_hits{0};        ///< Successful cache lookups.
    uint32_t cache_misses{0};      ///< Cache lookup misses.
    uint32_t cache_expirations{0}; ///< Cache entries expired by timeout.
    uint32_t pending_flushed{0};   ///< Queued TX packets flushed upon resolution.
    uint32_t pending_dropped{0};  ///< Accepted queued TX packets dropped on timeout/eviction/error.
    uint32_t pending_rejected{0}; ///< Outbound packets rejected because the pending queue was full.
};

/// @brief Pending outbound packet waiting for ARP resolution.
struct pending_tx
{
    netif::ipv4_address next_hop{};            ///< IPv4 address being resolved.
    eth::ethertype type{eth::ethertype::ipv4}; ///< EtherType of queued payload.
    core::packet_lease payload{};              ///< Owned packet buffer with L2 headroom.
};

/// @brief Optional non-owning observer notified of every validated inbound ARP packet.
/// @note Used by RFC 5227 Address Conflict Detection (@ref charon::acd::acd_client).
class arp_observer
{
public:
    /// @brief Invoked after an inbound ARP packet passes format and sender-MAC validation.
    /// @param nif Receiving network interface.
    /// @param pkt Decoded ARP packet.
    /// @return @ref core::error::ok or a transmission/processing error.
    [[nodiscard]] virtual core::error on_arp_packet(netif::network_interface& nif,
                                                    const packet& pkt) noexcept = 0;

protected:
    ~arp_observer() noexcept = default;
};

/// @brief Static RFC 826 ARP cache, responder, and bounded pending-packet queue.
/// @note Depends on a true wall-time @ref pal::monotonic_clock for @ref arp_config::entry_ttl_ms
///       and retry intervals; an accelerated clock causes premature
///       @ref arp_stats::cache_expirations and outbound TX failures.
class arp_layer final : public eth::ethertype_handler
{
public:
    /// @brief Fixed capacity of the ARP neighbor cache.
    static constexpr size_t k_max_entries = 16U;

    /// @brief Fixed capacity of packets queued while awaiting ARP resolution.
    static constexpr size_t k_max_pending = 4U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an ARP layer with injected dependencies and timing configuration.
    /// @param deps Injected Ethernet layer, event publisher, and clock.
    /// @param cfg Timing and retry configuration.
    explicit arp_layer(arp_deps deps, arp_config cfg = {}) noexcept;

    arp_layer(const arp_layer&) = delete;
    arp_layer& operator=(const arp_layer&) = delete;
    arp_layer(arp_layer&&) = delete;
    arp_layer& operator=(arp_layer&&) = delete;

    // ── configuration ────────────────────────────────────────

    /// @brief Attach or detach an optional @ref arp_observer (must outlive attachment).
    /// @param observer Non-owning observer pointer, or nullptr to detach.
    void set_observer(arp_observer* observer) noexcept;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative ARP statistics.
    [[nodiscard]] const arp_stats& stats() const noexcept;

    /// @brief Return the number of occupied (incomplete + reachable) cache entries.
    [[nodiscard]] size_t entry_count() const noexcept;

    /// @brief Return the number of currently queued outbound packets.
    [[nodiscard]] size_t pending_count() const noexcept;

    // ── resolution & cache ───────────────────────────────────

    /// @brief Look up @p ip on interface @p if_id in the ARP cache without sending a request.
    /// @param if_id Interface identifier scoping the neighbor entry.
    /// @param ip Target IPv4 address.
    /// @return Resolved MAC address, or @ref core::error::not_found if absent/incomplete/expired.
    [[nodiscard]] core::result<netif::mac_address> lookup(core::interface_id if_id,
                                                          netif::ipv4_address ip) noexcept;

    /// @brief Resolve @p target_ip on @p nif to a MAC address, broadcasting an ARP request if
    ///        uncached.
    /// @param nif Outbound network interface.
    /// @param target_ip Target IPv4 address on the local link.
    /// @return Resolved MAC address, @ref core::error::would_block if an ARP request was sent,
    ///         or an error if transmission failed.
    [[nodiscard]] core::result<netif::mac_address> resolve(netif::network_interface& nif,
                                                           netif::ipv4_address target_ip) noexcept;

    /// @brief Queue an outbound packet waiting for @p tx.next_hop to resolve on @p nif.
    /// @param nif Outbound network interface.
    /// @param tx Pending next-hop IP, EtherType, and owned packet buffer.
    /// @return @ref core::error::ok if queued or transmitted immediately (if already reachable),
    ///         @ref core::error::not_found if no resolution is in progress for @p tx.next_hop,
    ///         or @ref core::error::queue_full if all pending slots are occupied.
    [[nodiscard]] core::error enqueue_pending(netif::network_interface& nif,
                                              pending_tx tx) noexcept;

    /// @brief Process retransmissions and cache expirations for @p nif at the current clock time.
    /// @param nif Network interface whose entries are serviced.
    /// @return @ref core::error::ok or the first transmission/event error encountered.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── ethertype_handler interface ──────────────────────────

    /// @brief Process an inbound RFC 826 ARP payload received from @ref eth::ethernet_layer.
    /// @param nif Receiving network interface.
    /// @param header Decoded Ethernet II header.
    /// @param payload Owned packet buffer positioned at the ARP message.
    /// @return @ref core::error::ok on success, @ref core::error::malformed_packet if the sender
    ///         MAC is multicast/zero or the opcode is invalid, or an underlying codec/TX error.
    /// @note Replies to local-IP requests and flushes pending packets inline during this call.
    [[nodiscard]] core::error on_eth_payload(netif::network_interface& nif,
                                             const eth::frame_header& header,
                                             core::packet_lease payload) noexcept override;

private:
    enum class entry_state : uint8_t
    {
        empty = 0,
        incomplete,
        reachable,
    };

    struct cache_entry
    {
        entry_state state{entry_state::empty};
        core::interface_id if_id{0};
        netif::ipv4_address ip{};
        netif::mac_address mac{};
        core::timestamp_ms deadline_ms{0};
        core::timestamp_ms last_used_ms{0};
        uint8_t retries_left{0};
    };

    struct pending_slot
    {
        bool active{false};
        core::interface_id if_id{0};
        netif::network_interface* nif{nullptr};
        netif::ipv4_address next_hop{};
        eth::ethertype type{eth::ethertype::ipv4};
        core::packet_lease payload{};
    };

    // ── helpers ──────────────────────────────────────────────

    [[nodiscard]] cache_entry* find_entry(core::interface_id if_id,
                                          netif::ipv4_address ip) noexcept;
    [[nodiscard]] cache_entry& allocate_entry(core::timestamp_ms now_ms,
                                              core::error& event_err) noexcept;
    [[nodiscard]] core::error send_request(netif::network_interface& nif,
                                           netif::ipv4_address target_ip) noexcept;
    [[nodiscard]] core::error send_reply(netif::network_interface& nif, const packet& request,
                                         core::packet_lease lease) noexcept;
    [[nodiscard]] core::error flush_pending(core::interface_id if_id, netif::ipv4_address ip,
                                            netif::mac_address mac) noexcept;
    void drop_pending(core::interface_id if_id, netif::ipv4_address ip) noexcept;

    eth::ethernet_layer& m_eth;
    core::event_publisher& m_events;
    pal::monotonic_clock& m_clock;
    arp_config m_config;
    arp_observer* m_observer{nullptr};
    std::array<cache_entry, k_max_entries> m_entries{};
    std::array<pending_slot, k_max_pending> m_pending{};
    arp_stats m_stats{};
    /// @brief Last-hit lookup hint index into @ref m_entries (always re-validated, never trusted).
    uint8_t m_last_hit{0U};
    static_assert(k_max_entries <= 256U, "m_last_hit requires k_max_entries <= 256");
};

} // namespace charon::arp
