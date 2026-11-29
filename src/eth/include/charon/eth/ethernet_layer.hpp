// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file ethernet_layer.hpp
/// @brief Ethernet II RX filtering, EtherType dispatch, and zero-copy TX encapsulation.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace charon::eth
{

/// @brief Abstract upper-layer protocol handler registered per EtherType.
class ethertype_handler
{
public:
    /// @brief Receive a payload packet with the 14-byte Ethernet header already stripped.
    /// @param nif Receiving network interface.
    /// @param header Decoded Ethernet II header.
    /// @param payload Owned packet buffer positioned at the L3/ARP payload.
    /// @return @ref core::error::ok or a protocol error code.
    /// @note Per RFC 894, frames shorter than 60 octets arrive zero-padded to 46 payload octets;
    ///       upper layers must trim @p payload to their own protocol length field.
    [[nodiscard]] virtual core::error on_eth_payload(netif::network_interface& nif,
                                                     const frame_header& header,
                                                     core::packet_lease payload) noexcept = 0;

protected:
    ~ethertype_handler() noexcept = default;
};

/// @brief Parameters specifying Ethernet II encapsulation for outbound packets.
struct tx_params
{
    netif::mac_address dst{};        ///< Destination MAC address.
    ethertype type{ethertype::ipv4}; ///< EtherType to write in the frame header.
    bool has_vlan{false};            ///< True to prepend an IEEE 802.1Q VLAN tag (0x8100).
    vlan_tag vlan{};                 ///< 802.1Q TCI fields when @ref has_vlan is true.
};

/// @brief Cumulative Ethernet layer counters.
struct ethernet_stats
{
    uint32_t rx_dispatched{0}; ///< Valid frames delivered to a registered handler.
    uint32_t rx_filtered{0};   ///< Frames dropped by destination or reflected-source MAC filter.
    uint32_t rx_malformed{0};  ///< Frames dropped due to invalid length, source MAC, or EtherType.
    uint32_t rx_unhandled{0};  ///< Valid frames with no registered EtherType handler.
    uint32_t tx_sent{0};       ///< Frames successfully handed to the interface.
    uint32_t tx_errors{0};     ///< Outbound encapsulation or transmit failures.
};

/// @brief Layer-2 Ethernet II dispatcher and framer with fixed static handler table.
class ethernet_layer
{
public:
    /// @brief Fixed compile-time capacity of the EtherType handler dispatch table.
    static constexpr size_t k_max_handlers = 8U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an Ethernet layer with an empty handler table.
    ethernet_layer() noexcept = default;

    ethernet_layer(const ethernet_layer&) = delete;
    ethernet_layer& operator=(const ethernet_layer&) = delete;
    ethernet_layer(ethernet_layer&&) = delete;
    ethernet_layer& operator=(ethernet_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative Ethernet statistics.
    [[nodiscard]] const ethernet_stats& stats() const noexcept;

    /// @brief Return true if promiscuous RX mode is enabled.
    [[nodiscard]] bool promiscuous() const noexcept;

    /// @brief Return true if default IEEE 802.1Q VLAN tagging and RX filtering is enabled.
    [[nodiscard]] bool vlan_enabled() const noexcept;

    /// @brief Return the configured default IEEE 802.1Q VLAN tag.
    [[nodiscard]] vlan_tag vlan() const noexcept;

    // ── configuration ────────────────────────────────────────

    /// @brief Enable or disable promiscuous mode (accept all valid frames regardless of MAC).
    /// @param enabled True to accept all destination MACs and reflected frames.
    void set_promiscuous(bool enabled) noexcept;

    /// @brief Enable or disable default IEEE 802.1Q VLAN tagging on TX and VID filtering on RX.
    /// @param enabled True to tag untagged TX frames with @p tag and drop non-matching RX frames.
    /// @param tag IEEE 802.1Q tag to apply/match (`vid` in 1..4094, `pcp` in 0..7 when enabled).
    /// @return @ref core::error::ok or @ref core::error::invalid_argument on out-of-range VID/PCP.
    [[nodiscard]] core::error set_vlan(bool enabled, vlan_tag tag = {}) noexcept;

    /// @brief Register @p handler for @p type.
    /// @param type EtherType to bind.
    /// @param handler Handler instance receiving matching payloads.
    /// @return @ref core::error::ok, @ref core::error::already_exists, or
    ///         @ref core::error::table_full.
    /// @note The layer stores a non-owning pointer; @p handler must outlive its registration.
    [[nodiscard]] core::error register_handler(ethertype type, ethertype_handler& handler) noexcept;

    /// @brief Unregister the handler bound to @p type.
    /// @param type EtherType to unbind.
    /// @return @ref core::error::ok or @ref core::error::not_found.
    [[nodiscard]] core::error unregister_handler(ethertype type) noexcept;

    // ── data path ────────────────────────────────────────────

    /// @brief Process one raw Ethernet frame received on @p nif.
    /// @param nif Receiving network interface.
    /// @param frame Owned packet buffer containing the raw Layer-2 frame.
    /// @return @ref core::error::ok on delivery or benign MAC/VLAN filter drop, or an error code.
    [[nodiscard]] core::error on_rx(netif::network_interface& nif,
                                    core::packet_lease frame) noexcept;

    /// @brief Encapsulate @p payload in an Ethernet II header and transmit on @p nif.
    /// @param nif Outbound network interface.
    /// @param params Destination MAC, EtherType, and optional explicit 802.1Q tag.
    /// @param payload Owned packet buffer with at least @ref k_header_size (or @ref
    ///                k_vlan_header_size when VLAN tagging is active) bytes of headroom.
    /// @return @ref core::error::ok or the underlying headroom/interface error.
    [[nodiscard]] core::error transmit(netif::network_interface& nif, const tx_params& params,
                                       core::packet_lease payload) noexcept;

private:
    struct handler_entry
    {
        uint16_t type{0};
        ethertype_handler* handler{nullptr};
    };

    // ── helpers ──────────────────────────────────────────────

    [[nodiscard]] bool accept_destination(const netif::network_interface& nif,
                                          const netif::mac_address& dst) const noexcept;
    [[nodiscard]] ethertype_handler** cached_slot(uint16_t type) noexcept;
    [[nodiscard]] ethertype_handler* const* cached_slot(uint16_t type) const noexcept;
    [[nodiscard]] ethertype_handler* find_handler(uint16_t type) const noexcept;

    std::array<handler_entry, k_max_handlers> m_handlers{};
    ethertype_handler* m_ipv4_handler{nullptr};
    ethertype_handler* m_arp_handler{nullptr};
    ethernet_stats m_stats{};
    vlan_tag m_vlan{};
    bool m_vlan_enabled{false};
    bool m_promiscuous{false};
};

} // namespace charon::eth
