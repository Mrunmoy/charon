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
};

/// @brief Cumulative Ethernet layer counters.
struct ethernet_stats
{
    uint32_t rx_dispatched{0}; ///< Valid frames delivered to a registered handler.
    uint32_t rx_filtered{0};   ///< Frames dropped by destination MAC filter.
    uint32_t rx_malformed{0};  ///< Frames dropped due to invalid length or EtherType.
    uint32_t rx_unhandled{0};  ///< Valid frames with no registered EtherType handler.
    uint32_t tx_sent{0};       ///< Frames successfully handed to the interface.
    uint32_t tx_errors{0};     ///< Outbound encapsulation or transmit failures.
};

/// @brief Layer-2 Ethernet II dispatcher and framer with fixed static handler table.
class ethernet_layer
{
public:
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

    // ── configuration ────────────────────────────────────────

    /// @brief Enable or disable promiscuous mode (accept all destination MACs).
    void set_promiscuous(bool enabled) noexcept;

    /// @brief Register @p handler for @p type.
    /// @return @ref core::error::ok, @ref core::error::already_exists, or @ref
    /// core::error::table_full.
    [[nodiscard]] core::error register_handler(ethertype type, ethertype_handler& handler) noexcept;

    /// @brief Unregister the handler for @p type.
    /// @return @ref core::error::ok or @ref core::error::not_found.
    [[nodiscard]] core::error unregister_handler(ethertype type) noexcept;

    // ── data path ────────────────────────────────────────────

    /// @brief Process one raw Ethernet frame received on @p nif.
    /// @param nif Receiving network interface.
    /// @param frame Owned packet buffer containing the raw Layer-2 frame.
    /// @return @ref core::error::ok on delivery or benign MAC filter drop, or an error code.
    [[nodiscard]] core::error on_rx(netif::network_interface& nif,
                                    core::packet_lease frame) noexcept;

    /// @brief Encapsulate @p payload in an Ethernet II header and transmit on @p nif.
    /// @param nif Outbound network interface.
    /// @param params Destination MAC and EtherType.
    /// @param payload Owned packet buffer with at least @ref k_header_size bytes of headroom.
    /// @return @ref core::error::ok or the underlying headroom/interface error.
    [[nodiscard]] core::error transmit(netif::network_interface& nif, const tx_params& params,
                                       core::packet_lease payload) noexcept;

private:
    struct handler_entry
    {
        uint16_t type{0};
        ethertype_handler* handler{nullptr};
    };

    [[nodiscard]] bool accept_destination(const netif::network_interface& nif,
                                          const netif::mac_address& dst) const noexcept;
    [[nodiscard]] ethertype_handler* find_handler(uint16_t type) const noexcept;

    std::array<handler_entry, k_max_handlers> m_handlers{};
    ethernet_stats m_stats{};
    bool m_promiscuous{false};
};

} // namespace charon::eth
