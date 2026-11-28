// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file ipv6_layer.hpp
/// @brief RFC 8200 IPv6 RX validation/dispatch and TX routing/encapsulation over Ethernet.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv6/header.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace charon::ipv6
{

/// @brief Abstract Layer-2 neighbor resolver interface (implemented by Neighbor Discovery).
class neighbor_resolver
{
public:
    /// @brief Look up a cached link-layer address for @p addr on interface @p if_id.
    /// @param if_id Interface identifier.
    /// @param addr Next-hop IPv6 address.
    /// @return Cached MAC address or @ref core::error::not_found.
    [[nodiscard]] virtual core::result<netif::mac_address>
    lookup(core::interface_id if_id, const netif::ipv6_address& addr) noexcept = 0;

    /// @brief Initiate neighbor solicitation for @p next_hop and queue @p ipv6_packet for delivery.
    /// @param nif Outbound network interface.
    /// @param next_hop Next-hop IPv6 address to resolve.
    /// @param ipv6_packet Owned packet buffer starting at the IPv6 header.
    /// @return @ref core::error::ok if queued, or an error on queue full / TX failure.
    [[nodiscard]] virtual core::error resolve_or_queue(netif::network_interface& nif,
                                                       const netif::ipv6_address& next_hop,
                                                       core::packet_lease ipv6_packet) noexcept = 0;

protected:
    ~neighbor_resolver() noexcept = default;
};

/// @brief Abstract upper-layer protocol handler registered per IPv6 Next Header value.
class protocol_handler
{
public:
    /// @brief Receive an IPv6 payload with base and extension headers stripped and trimmed.
    /// @param nif Receiving network interface.
    /// @param hdr Decoded 40-byte IPv6 base header.
    /// @param upper_next_hdr Upper-layer Next Header value after walking extension headers.
    /// @param payload Owned packet buffer positioned at the upper-layer payload.
    /// @return @ref core::error::ok or a protocol error code.
    [[nodiscard]] virtual core::error on_ipv6_payload(netif::network_interface& nif,
                                                      const header& hdr, uint8_t upper_next_hdr,
                                                      core::packet_lease payload) noexcept = 0;

protected:
    ~protocol_handler() noexcept = default;
};

/// @brief Injected lower-layer dependencies for @ref ipv6_layer.
struct ipv6_deps
{
    eth::ethernet_layer& eth;             ///< Ethernet layer for L2 framing.
    neighbor_resolver* resolver{nullptr}; ///< Optional neighbor resolver (NDP) for unicast TX.
};

/// @brief Parameters specifying IPv6 encapsulation and routing for outbound packets.
struct tx_params
{
    netif::ipv6_address dst{};                 ///< Destination IPv6 address.
    netif::ipv6_address src{};                 ///< Optional source override (auto-selected if ::).
    next_header next_hdr{next_header::icmpv6}; ///< Upper-layer Next Header value.
    uint8_t hop_limit{k_default_hop_limit};    ///< Hop Limit (must be >= 1).
    uint8_t traffic_class{0};                  ///< Traffic Class (DSCP + ECN).
    uint32_t flow_label{0};                    ///< 20-bit Flow Label.
    bool allow_unspecified_src{false};         ///< Permit :: source (for RFC 4862 DAD probes).
};

/// @brief Cumulative IPv6 layer statistics.
struct ipv6_stats
{
    uint32_t rx_dispatched{0};        ///< Valid packets delivered to an upper-layer handler.
    uint32_t rx_malformed{0};         ///< Packets dropped for bad version, length, or src addr.
    uint32_t rx_filtered{0};          ///< Packets dropped for non-matching destination address.
    uint32_t rx_unhandled{0};         ///< Valid packets with no registered Next Header handler.
    uint32_t rx_fragments_dropped{0}; ///< Fragmented packets dropped (reassembly disabled).
    uint32_t tx_sent{0};              ///< Packets transmitted immediately over Ethernet.
    uint32_t tx_queued_ndp{0};        ///< Packets queued in neighbor resolver awaiting L2 MAC.
    uint32_t tx_errors{0};            ///< Outbound encapsulation, routing, or TX failures.
};

/// @brief Layer-3 IPv6 packet processor and transmitter with static protocol dispatch table.
class ipv6_layer final : public eth::ethertype_handler
{
public:
    /// @brief Fixed compile-time capacity of the IPv6 Next Header dispatch table.
    static constexpr size_t k_max_handlers = 8U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an IPv6 layer bound to Ethernet and optional neighbor resolver.
    /// @param deps Injected lower-layer dependencies.
    explicit ipv6_layer(ipv6_deps deps) noexcept;

    ipv6_layer(const ipv6_layer&) = delete;
    ipv6_layer& operator=(const ipv6_layer&) = delete;
    ipv6_layer(ipv6_layer&&) = delete;
    ipv6_layer& operator=(ipv6_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative IPv6 statistics.
    [[nodiscard]] const ipv6_stats& stats() const noexcept;

    // ── configuration ────────────────────────────────────────

    /// @brief Attach or replace the neighbor resolver (e.g. after constructing NDP).
    /// @param resolver Pointer to resolver (may be nullptr to detach; must outlive layer).
    void set_neighbor_resolver(neighbor_resolver* resolver) noexcept;

    /// @brief Register @p handler for IPv6 @p proto.
    /// @param proto Upper-layer Next Header value.
    /// @param handler Handler receiving matching payloads (must outlive registration).
    /// @return @ref core::error::ok, @ref core::error::already_exists, or
    ///         @ref core::error::table_full.
    [[nodiscard]] core::error register_handler(next_header proto,
                                               protocol_handler& handler) noexcept;

    /// @brief Unregister the handler bound to @p proto.
    /// @param proto Upper-layer Next Header value.
    /// @return @ref core::error::ok or @ref core::error::not_found.
    [[nodiscard]] core::error unregister_handler(next_header proto) noexcept;

    // ── data path ────────────────────────────────────────────

    /// @brief Select the outbound source IPv6 address for @p params on @p nif.
    /// @param nif Outbound network interface.
    /// @param params Outbound TX parameters.
    /// @return Selected source IPv6 address or @ref core::error::invalid_state /
    ///         @ref core::error::invalid_argument.
    [[nodiscard]] core::result<netif::ipv6_address>
    select_source(const netif::network_interface& nif, const tx_params& params) const noexcept;

    /// @brief Encapsulate @p payload in a 40-byte IPv6 header, resolve L2 MAC, and transmit.
    /// @param nif Outbound network interface.
    /// @param params Destination, optional source, Next Header, and hop limit.
    /// @param payload Owned packet buffer with headroom >= Ethernet + IPv6 header size (54 bytes).
    /// @return @ref core::error::ok if sent or queued for NDP, @ref core::error::unreachable if
    ///         no route or resolver is available, or an underlying encapsulation/TX error.
    [[nodiscard]] core::error transmit(netif::network_interface& nif, const tx_params& params,
                                       core::packet_lease payload) noexcept;

    // ── ethertype_handler interface ──────────────────────────

    /// @brief Process an inbound IPv6 packet delivered by @ref eth::ethernet_layer.
    /// @param nif Receiving network interface.
    /// @param eth_hdr Decoded Ethernet II header.
    /// @param payload Owned packet buffer positioned at the IPv6 header.
    /// @return @ref core::error::ok on dispatch or benign filter drop, or an error code.
    [[nodiscard]] core::error on_eth_payload(netif::network_interface& nif,
                                             const eth::frame_header& eth_hdr,
                                             core::packet_lease payload) noexcept override;

private:
    struct handler_entry
    {
        uint8_t next_hdr{0};
        protocol_handler* handler{nullptr};
    };

    // ── helpers ──────────────────────────────────────────────

    [[nodiscard]] bool accept_destination(const netif::network_interface& nif,
                                          const netif::ipv6_address& dst) const noexcept;

    [[nodiscard]] core::result<netif::ipv6_address>
    select_next_hop(const netif::network_interface& nif,
                    const netif::ipv6_address& dst) const noexcept;

    eth::ethernet_layer& m_eth;
    neighbor_resolver* m_resolver{nullptr};
    std::array<handler_entry, k_max_handlers> m_handlers{};
    ipv6_stats m_stats{};
};

} // namespace charon::ipv6
