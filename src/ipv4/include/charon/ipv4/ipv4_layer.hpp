// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file ipv4_layer.hpp
/// @brief IPv4 RX validation/dispatch and TX routing/encapsulation over Ethernet and ARP.

#pragma once

#include "charon/arp/arp_layer.hpp"
#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace charon::ipv4
{

/// @brief Optional IPv4 multicast membership filter (implemented by IGMP).
class multicast_filter
{
public:
    /// @brief Return true if interface @p if_id has joined multicast @p group.
    /// @param if_id Interface identifier.
    /// @param group Multicast IPv4 destination address.
    /// @return True if the interface should accept packets addressed to @p group.
    [[nodiscard]] virtual bool is_member(core::interface_id if_id,
                                         netif::ipv4_address group) const noexcept = 0;

protected:
    ~multicast_filter() noexcept = default;
};

/// @brief Abstract upper-layer protocol handler registered per IPv4 protocol number.
class protocol_handler
{
public:
    /// @brief Receive an IPv4 payload with the IPv4 header stripped and length trimmed.
    /// @param nif Receiving network interface.
    /// @param hdr Decoded IPv4 header.
    /// @param payload Owned packet buffer positioned at the L4 payload.
    /// @return @ref core::error::ok or a protocol error code.
    [[nodiscard]] virtual core::error on_ipv4_payload(netif::network_interface& nif,
                                                      const header& hdr,
                                                      core::packet_lease payload) noexcept = 0;

protected:
    ~protocol_handler() noexcept = default;
};

/// @brief Injected lower-layer dependencies for @ref ipv4_layer.
struct ipv4_deps
{
    eth::ethernet_layer& eth; ///< Ethernet layer for transmitting encapsulated IPv4 packets.
    arp::arp_layer& arp;      ///< ARP layer for next-hop MAC resolution and pending TX queuing.
};

/// @brief Parameters specifying IPv4 encapsulation and routing for outbound packets.
struct tx_params
{
    netif::ipv4_address dst{};      ///< Destination IPv4 address.
    protocol proto{protocol::icmp}; ///< Upper-layer protocol number.
    uint8_t ttl{k_default_ttl};     ///< Time-to-live (defaults to 64).
    uint8_t dscp_ecn{0};            ///< Differentiated services / ECN byte.
    bool dont_fragment{true};       ///< Set DF flag (RFC 6864 atomic datagram semantics).
};

/// @brief Cumulative IPv4 layer counters.
struct ipv4_stats
{
    uint32_t rx_dispatched{0};        ///< Valid datagrams delivered to a protocol handler.
    uint32_t rx_malformed{0};         ///< Datagrams dropped for invalid header or source address.
    uint32_t rx_bad_checksum{0};      ///< Datagrams dropped for invalid header checksum.
    uint32_t rx_filtered{0};          ///< Datagrams dropped for non-matching destination IP.
    uint32_t rx_unhandled{0};         ///< Valid datagrams with no registered protocol handler.
    uint32_t rx_fragments_dropped{0}; ///< Fragmented datagrams dropped (disabled or rejected).
    uint32_t rx_reassembled{0};       ///< Fragmented datagrams successfully reassembled.
    uint32_t tx_sent{0};              ///< Datagrams/fragments transmitted immediately over L2.
    uint32_t tx_fragments{0};         ///< Outbound IPv4 fragments generated when DF=0.
    uint32_t tx_queued_arp{0};        ///< Datagrams queued in ARP pending buffer awaiting MAC.
    uint32_t tx_errors{0};            ///< Outbound encapsulation, routing, or TX failures.
};

class fragment_reassembler;

/// @brief Layer-3 IPv4 packet processor and transmitter with static protocol dispatch table.
class ipv4_layer final : public eth::ethertype_handler
{
public:
    /// @brief Fixed compile-time capacity of the IPv4 protocol handler table.
    static constexpr size_t k_max_handlers = 8U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an IPv4 layer bound to Ethernet and ARP layers.
    /// @param deps Injected Ethernet and ARP dependencies.
    explicit ipv4_layer(ipv4_deps deps) noexcept;

    ipv4_layer(const ipv4_layer&) = delete;
    ipv4_layer& operator=(const ipv4_layer&) = delete;
    ipv4_layer(ipv4_layer&&) = delete;
    ipv4_layer& operator=(ipv4_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative IPv4 statistics.
    [[nodiscard]] const ipv4_stats& stats() const noexcept;

    // ── configuration ────────────────────────────────────────

    /// @brief Register @p handler for IPv4 @p proto.
    /// @param proto Protocol number to bind.
    /// @param handler Handler receiving matching payloads (must outlive registration).
    /// @return @ref core::error::ok, @ref core::error::already_exists, or
    ///         @ref core::error::table_full.
    [[nodiscard]] core::error register_handler(protocol proto, protocol_handler& handler) noexcept;

    /// @brief Unregister the handler bound to @p proto.
    /// @param proto Protocol number to unbind.
    /// @return @ref core::error::ok or @ref core::error::not_found.
    [[nodiscard]] core::error unregister_handler(protocol proto) noexcept;

    /// @brief Attach or detach a multicast group membership filter (e.g. IGMPv2).
    /// @param filter Pointer to filter (may be nullptr to detach; must outlive layer).
    void set_multicast_filter(const multicast_filter* filter) noexcept;

    /// @brief Attach or detach an RFC 815 IPv4 fragment reassembler.
    /// @param reassembler Pointer to reassembler (must outlive @ref ipv4_layer; nullptr disables
    ///        reassembly and causes all fragmented datagrams to be dropped and counted in
    ///        @ref ipv4_stats::rx_fragments_dropped).
    /// @note Callers attaching a reassembler must also call
    ///       @ref fragment_reassembler::expire_timeouts on each service tick and size the interface
    ///       @ref core::packet_pool buffer >= @ref fragment_reassembler::k_max_datagram_size + 64.
    void set_reassembler(fragment_reassembler* reassembler) noexcept;

    // ── data path ────────────────────────────────────────────

    /// @brief Encapsulate @p payload in an IPv4 header, resolve next-hop L2 MAC, and transmit.
    /// @param nif Outbound network interface.
    /// @param params Destination IP, protocol, TTL, and DF flag (when DF=false and payload exceeds
    ///               MTU, fragments automatically into 8-byte-aligned IPv4 fragments).
    /// @param payload Owned packet buffer with headroom >= Ethernet + IPv4 header size (34 bytes).
    /// @note For fragmented unicast TX, the next-hop MAC is resolved up front before sending any
    ///       fragment; if ARP is unresolved, returns @ref core::error::would_block without sending
    ///       partial fragments. If packet-pool or L2 TX fails mid-sequence, earlier fragments may
    ///       already have been transmitted.
    /// @return @ref core::error::ok if sent or queued for ARP, @ref core::error::would_block if
    ///         fragmented unicast TX awaits ARP resolution, @ref core::error::unreachable if
    ///         off-subnet with no gateway, or an underlying headroom/ARP/Ethernet error.
    [[nodiscard]] core::error transmit(netif::network_interface& nif, const tx_params& params,
                                       core::packet_lease payload) noexcept;

    // ── ethertype_handler interface ──────────────────────────

    /// @brief Process an inbound IPv4 datagram delivered by @ref eth::ethernet_layer.
    /// @param nif Receiving network interface.
    /// @param eth_hdr Decoded Ethernet II header.
    /// @param payload Owned packet buffer positioned at the IPv4 header.
    /// @return @ref core::error::ok on dispatch or benign destination filter drop, or an error.
    [[nodiscard]] core::error on_eth_payload(netif::network_interface& nif,
                                             const eth::frame_header& eth_hdr,
                                             core::packet_lease payload) noexcept override;

private:
    enum class delivery_kind : uint8_t
    {
        unicast = 0U,
        broadcast,
        multicast,
    };

    struct l2_route
    {
        delivery_kind kind{delivery_kind::unicast};
        netif::ipv4_address next_hop{};
    };

    struct handler_entry
    {
        uint8_t proto{0};
        protocol_handler* handler{nullptr};
    };

    // ── helpers ──────────────────────────────────────────────

    [[nodiscard]] core::error dispatch_payload(netif::network_interface& nif, const header& hdr,
                                               core::packet_lease payload) noexcept;
    [[nodiscard]] core::error send_encapsulated(netif::network_interface& nif,
                                                netif::ipv4_address dst, const l2_route& route,
                                                core::packet_lease packet) noexcept;
    [[nodiscard]] core::error transmit_fragmented(netif::network_interface& nif,
                                                  const tx_params& params, const l2_route& route,
                                                  size_t max_datagram,
                                                  std::span<const uint8_t> data) noexcept;
    [[nodiscard]] bool accept_destination(const netif::network_interface& nif,
                                          netif::ipv4_address dst) const noexcept;
    [[nodiscard]] protocol_handler** cached_slot(uint8_t proto) noexcept;
    [[nodiscard]] protocol_handler* const* cached_slot(uint8_t proto) const noexcept;
    [[nodiscard]] protocol_handler* find_handler(uint8_t proto) const noexcept;

    eth::ethernet_layer& m_eth;
    arp::arp_layer& m_arp;
    const multicast_filter* m_multicast_filter{nullptr};
    fragment_reassembler* m_reassembler{nullptr};
    std::array<handler_entry, k_max_handlers> m_handlers{};
    protocol_handler* m_icmp_handler{nullptr};
    protocol_handler* m_tcp_handler{nullptr};
    protocol_handler* m_udp_handler{nullptr};
    ipv4_stats m_stats{};
    uint16_t m_next_id{1U};
};

} // namespace charon::ipv4
