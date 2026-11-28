// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file icmpv6_layer.hpp
/// @brief RFC 4443 ICMPv6, RFC 4861 Neighbor Discovery, and RFC 4862 SLAAC/DAD engine.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmpv6/message.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::icmpv6
{

/// @brief SLAAC / Duplicate Address Detection lifecycle state.
enum class slaac_state : uint8_t
{
    idle = 0U,          ///< SLAAC has not been started.
    probing_link_local, ///< Running DAD on the EUI-64 link-local address.
    probing_global,     ///< Running DAD on an RA-derived global address.
    ready,              ///< Address(es) verified and active.
    conflict            ///< Duplicate address conflict detected during DAD.
};

/// @brief Observer interface for ICMPv6 Echo Replies and SLAAC/DAD events.
class icmpv6_observer
{
public:
    /// @brief Invoked when a valid ICMPv6 Echo Reply is received.
    /// @param src Peer IPv6 source address.
    /// @param id Echo identifier.
    /// @param seq Echo sequence number.
    /// @param payload Echo payload bytes.
    virtual void on_echo_reply(const netif::ipv6_address& src, uint16_t id, uint16_t seq,
                               std::span<const uint8_t> payload) noexcept = 0;

    /// @brief Invoked when DAD succeeds and an IPv6 address becomes valid on @p if_id.
    /// @param if_id Interface identifier.
    /// @param addr Newly validated IPv6 address.
    virtual void on_slaac_address_ready(core::interface_id /*if_id*/,
                                        const netif::ipv6_address& /*addr*/) noexcept
    {
    }

    /// @brief Invoked when Duplicate Address Detection detects a conflict on @p if_id.
    /// @param if_id Interface identifier.
    /// @param addr Conflicting IPv6 address.
    virtual void on_dad_conflict(core::interface_id /*if_id*/,
                                 const netif::ipv6_address& /*addr*/) noexcept
    {
    }

protected:
    ~icmpv6_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref icmpv6_layer.
struct icmpv6_deps
{
    eth::ethernet_layer& eth;           ///< Ethernet layer for flushing NDP-queued IPv6 packets.
    ipv6::ipv6_layer& ipv6;             ///< IPv6 layer for transmitting ICMPv6/NDP messages.
    pal::monotonic_clock& clock;        ///< Monotonic millisecond clock for cache and DAD timers.
    icmpv6_observer* observer{nullptr}; ///< Optional observer for echo and SLAAC events.
};

/// @brief Tuning parameters for Neighbor Cache, NS retransmission, and DAD timers.
struct icmpv6_config
{
    uint32_t reachable_time_ms{30000U}; ///< RFC 4861 base reachable time (ms).
    uint32_t dad_wait_ms{1000U};        ///< RFC 4862 RetransTimer wait per DAD probe (ms).
    uint32_t retrans_timer_ms{1000U};   ///< RFC 4861 RetransTimer for NS retries (ms).
    uint8_t max_multicast_solicit{3U};  ///< RFC 4861 MAX_MULTICAST_SOLICIT attempts before drop.
};

/// @brief Cumulative ICMPv6 / NDP / SLAAC statistics.
struct icmpv6_stats
{
    uint32_t rx_echo_requests{0}; ///< Valid Echo Requests received.
    uint32_t rx_echo_replies{0};  ///< Valid Echo Replies received.
    uint32_t tx_echo_requests{0}; ///< Echo Requests transmitted.
    uint32_t tx_echo_replies{0};  ///< Echo Replies transmitted.
    uint32_t rx_ns{0};            ///< Valid Neighbor Solicitations received.
    uint32_t rx_na{0};            ///< Valid Neighbor Advertisements received.
    uint32_t rx_ra{0};            ///< Valid Router Advertisements received.
    uint32_t tx_ns{0};            ///< Neighbor Solicitations transmitted.
    uint32_t tx_na{0};            ///< Neighbor Advertisements transmitted.
    uint32_t tx_rs{0};            ///< Router Solicitations transmitted.
    uint32_t dad_conflicts{0};    ///< Duplicate Address Detection conflicts detected.
    uint32_t pending_expired{0};  ///< Pending TX packets dropped after NS retry exhaustion.
    uint32_t rx_bad_checksum{0};  ///< Messages dropped due to invalid checksum.
    uint32_t rx_malformed{0};     ///< Messages dropped due to bad hop limit, code, or length.
};

/// @brief Combined ICMPv6 Echo, Neighbor Discovery (RFC 4861), and SLAAC/DAD (RFC 4862) layer.
class icmpv6_layer final : public ipv6::protocol_handler, public ipv6::neighbor_resolver
{
public:
    /// @brief Fixed capacity of the Neighbor Cache.
    static constexpr size_t k_cache_capacity = 16U;

    /// @brief Fixed capacity of the pending TX packet queue awaiting Neighbor Advertisement.
    static constexpr size_t k_pending_capacity = 4U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an ICMPv6/NDP/SLAAC layer.
    /// @param deps Injected Ethernet, IPv6, clock, and optional observer dependencies.
    /// @param config Timer tuning configuration.
    explicit icmpv6_layer(icmpv6_deps deps, icmpv6_config config = {}) noexcept;

    icmpv6_layer(const icmpv6_layer&) = delete;
    icmpv6_layer& operator=(const icmpv6_layer&) = delete;
    icmpv6_layer(icmpv6_layer&&) = delete;
    icmpv6_layer& operator=(icmpv6_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative ICMPv6/NDP/SLAAC statistics.
    [[nodiscard]] const icmpv6_stats& stats() const noexcept;

    /// @brief Return the current SLAAC/DAD state.
    [[nodiscard]] slaac_state state() const noexcept;

    // ── active operations ────────────────────────────────────

    /// @brief Start SLAAC on @p nif by deriving EUI-64 link-local and sending a DAD NS probe.
    /// @param nif Target network interface.
    /// @return @ref core::error::ok or an underlying config/TX error.
    [[nodiscard]] core::error start_slaac(netif::network_interface& nif) noexcept;

    /// @brief Send an ICMPv6 Echo Request to @p dst.
    /// @param nif Outbound network interface.
    /// @param dst Destination IPv6 address.
    /// @param id Echo identifier.
    /// @param seq Echo sequence number.
    /// @param payload Optional echo payload bytes.
    /// @return @ref core::error::ok or an underlying allocation/IPv6 error.
    [[nodiscard]] core::error send_echo_request(netif::network_interface& nif,
                                                const netif::ipv6_address& dst, uint16_t id,
                                                uint16_t seq,
                                                std::span<const uint8_t> payload) noexcept;

    /// @brief Send a Router Solicitation (ff02::2, hop limit 255) on @p nif.
    /// @param nif Outbound network interface.
    /// @return @ref core::error::ok or an underlying allocation/IPv6 error.
    [[nodiscard]] core::error send_router_solicitation(netif::network_interface& nif) noexcept;

    /// @brief Advance DAD timers and expire stale Neighbor Cache entries.
    /// @param nif Network interface to service.
    /// @return @ref core::error::ok or an underlying TX/config error.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── ipv6::neighbor_resolver interface ────────────────────

    /// @brief Look up a cached link-layer MAC for @p addr on interface @p if_id.
    /// @param if_id Interface identifier.
    /// @param addr Next-hop IPv6 address.
    /// @return Cached MAC address or @ref core::error::not_found.
    [[nodiscard]] core::result<netif::mac_address>
    lookup(core::interface_id if_id, const netif::ipv6_address& addr) noexcept override;

    /// @brief Queue @p ipv6_packet and transmit a Neighbor Solicitation for @p next_hop.
    /// @param nif Outbound network interface.
    /// @param next_hop Next-hop IPv6 address to resolve.
    /// @param ipv6_packet Owned packet buffer starting at the IPv6 header.
    /// @return @ref core::error::ok, @ref core::error::queue_full, or a TX error.
    [[nodiscard]] core::error resolve_or_queue(netif::network_interface& nif,
                                               const netif::ipv6_address& next_hop,
                                               core::packet_lease ipv6_packet) noexcept override;

    // ── ipv6::protocol_handler interface ─────────────────────

    /// @brief Process an inbound ICMPv6 message delivered by @ref ipv6::ipv6_layer.
    /// @param nif Receiving network interface.
    /// @param hdr Decoded 40-byte IPv6 base header.
    /// @param payload Owned packet buffer positioned at the ICMPv6 header.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error on_ipv6_payload(netif::network_interface& nif,
                                              const ipv6::header& hdr,
                                              core::packet_lease payload) noexcept override;

private:
    struct cache_entry
    {
        bool occupied{false};
        core::interface_id if_id{0};
        netif::ipv6_address addr{};
        netif::mac_address mac{};
        core::timestamp_ms expires_ms{0};
        core::timestamp_ms last_used_ms{0};
    };

    struct pending_entry
    {
        bool occupied{false};
        core::interface_id if_id{0};
        netif::ipv6_address next_hop{};
        core::packet_lease packet{};
        core::timestamp_ms next_retransmit_ms{0};
        uint8_t solicits_sent{0};
    };

    // ── message handlers ─────────────────────────────────────

    /// @brief Respond to a validated inbound ICMPv6 Echo Request.
    [[nodiscard]] core::error handle_echo_request(netif::network_interface& nif,
                                                  const ipv6::header& hdr,
                                                  std::span<const uint8_t> msg) noexcept;

    /// @brief Process a validated inbound Neighbor Solicitation (RFC 4861 §7.2.3 / RFC 4862 §5.4).
    [[nodiscard]] core::error handle_ns(netif::network_interface& nif, const ipv6::header& hdr,
                                        std::span<const uint8_t> msg) noexcept;

    /// @brief Process a validated inbound Neighbor Advertisement (RFC 4861 §7.2.5).
    [[nodiscard]] core::error handle_na(netif::network_interface& nif, const ipv6::header& hdr,
                                        std::span<const uint8_t> msg) noexcept;

    /// @brief Process a validated inbound Router Advertisement (RFC 4861 §6.3.4 / RFC 4862 §5.5).
    [[nodiscard]] core::error handle_ra(netif::network_interface& nif, const ipv6::header& hdr,
                                        std::span<const uint8_t> msg) noexcept;

    // ── TX helpers ───────────────────────────────────────────

    /// @brief Transmit a Neighbor Solicitation (address resolution or DAD probe).
    [[nodiscard]] core::error send_ns(netif::network_interface& nif,
                                      const netif::ipv6_address& target, bool dad_probe) noexcept;

    /// @brief Transmit a Neighbor Advertisement with TLLAO.
    [[nodiscard]] core::error send_na(netif::network_interface& nif, const netif::ipv6_address& dst,
                                      const netif::ipv6_address& target, bool solicited) noexcept;

    /// @brief Insert or update a Neighbor Cache entry (evicting LRU when full) and flush pending
    ///        packets.
    [[nodiscard]] core::error update_cache_and_flush(netif::network_interface& nif,
                                                     const netif::ipv6_address& addr,
                                                     netif::mac_address mac,
                                                     bool allow_override) noexcept;

    /// @brief Return true if a Neighbor Cache entry exists for @p addr on @p if_id.
    [[nodiscard]] bool has_cache_entry(core::interface_id if_id,
                                       const netif::ipv6_address& addr) const noexcept;

    /// @brief Return true if any pending TX packet is awaiting resolution of @p addr on @p if_id.
    [[nodiscard]] bool has_pending_entry(core::interface_id if_id,
                                         const netif::ipv6_address& addr) const noexcept;

    /// @brief Clear a conflicting tentative address and notify the observer.
    [[nodiscard]] core::error handle_dad_conflict(netif::network_interface& nif,
                                                  const netif::ipv6_address& target) noexcept;

    eth::ethernet_layer& m_eth;
    ipv6::ipv6_layer& m_ipv6;
    pal::monotonic_clock& m_clock;
    icmpv6_observer* m_observer{nullptr};
    icmpv6_config m_config{};
    std::array<cache_entry, k_cache_capacity> m_cache{};
    std::array<pending_entry, k_pending_capacity> m_pending{};
    slaac_state m_state{slaac_state::idle};
    core::interface_id m_slaac_if{0};
    core::timestamp_ms m_dad_deadline_ms{0};
    icmpv6_stats m_stats{};
};

} // namespace charon::icmpv6
