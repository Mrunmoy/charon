// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file network_interface.hpp
/// @brief Network interface abstraction separating L2 drivers from L3 configuration.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/netif/address.hpp"
#include "charon/pal/frame_driver.hpp"

#include <cstdint>

namespace charon::netif
{

/// @brief Classification of a network interface's layer boundary.
enum class interface_kind : uint8_t
{
    ethernet_l2 = 0,   ///< Layer-2 Ethernet interface supporting ARP/NDP.
    point_to_point_l3, ///< Layer-3 point-to-point interface (e.g., PPP/SLIP/TUN).
};

/// @brief IPv4 interface configuration parameters.
struct ipv4_config
{
    ipv4_address address{ipv4_address::any()}; ///< Local IPv4 address.
    ipv4_address netmask{ipv4_address::any()}; ///< Subnet mask.
    ipv4_address gateway{ipv4_address::any()}; ///< Default gateway.
};

/// @brief IPv6 interface configuration parameters.
struct ipv6_config
{
    ipv6_address link_local{ipv6_address::unspecified()}; ///< Link-local IPv6 address (fe80::/10).
    ipv6_address global{ipv6_address::unspecified()};     ///< Global/ULA IPv6 unicast address.
    ipv6_address gateway{ipv6_address::unspecified()}; ///< Default IPv6 router link-local/global.
    uint8_t prefix_len{64U};                           ///< On-link prefix length for @ref global.
    bool link_local_valid{false};                      ///< True once DAD succeeded or static.
    bool global_valid{false};                          ///< True once DAD/SLAAC succeeded.
};

/// @brief Per-interface traffic and error counters.
struct interface_stats
{
    uint32_t rx_frames{0};              ///< Frames successfully polled from driver.
    uint32_t tx_frames{0};              ///< Frames successfully handed to driver.
    uint32_t rx_drops{0};               ///< RX frames dropped due to pool/length errors.
    uint32_t tx_errors{0};              ///< TX attempts rejected by driver.
    uint32_t link_changes{0};           ///< Observed link state transitions.
    uint32_t event_publish_failures{0}; ///< Event bus publications rejected (e.g. queue full).
};

/// @brief Injected dependencies required to construct a @ref network_interface.
struct interface_deps
{
    pal::frame_driver& driver;     ///< Underlying Layer-2 frame driver.
    core::packet_allocator& pool;  ///< Static packet buffer pool used for RX leasing.
    core::event_publisher& events; ///< Event publisher for link and address notifications.
};

/// @brief Logical network interface binding a @ref pal::frame_driver to a packet pool and event
/// bus.
class network_interface
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct a network interface with injected dependencies.
    /// @param id Unique interface identifier.
    /// @param deps Injected platform and core dependencies.
    /// @param kind Interface layer classification.
    network_interface(core::interface_id id, interface_deps deps,
                      interface_kind kind = interface_kind::ethernet_l2) noexcept;

    network_interface(const network_interface&) = delete;
    network_interface& operator=(const network_interface&) = delete;
    network_interface(network_interface&&) = delete;
    network_interface& operator=(network_interface&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return this interface's identifier.
    [[nodiscard]] core::interface_id id() const noexcept
    {
        return m_id;
    }

    /// @brief Return the interface layer classification.
    [[nodiscard]] interface_kind kind() const noexcept
    {
        return m_kind;
    }

    /// @brief Return the hardware MAC address cached from the driver at construction.
    /// @note The driver's MAC address must be stable prior to constructing @ref network_interface.
    [[nodiscard]] mac_address mac() const noexcept
    {
        return m_mac;
    }

    /// @brief Return the interface MTU in payload bytes cached from the driver at construction.
    /// @note The driver's MTU must be stable prior to constructing @ref network_interface.
    [[nodiscard]] uint16_t mtu() const noexcept
    {
        return m_mtu;
    }

    /// @brief Return the last observed link state.
    [[nodiscard]] bool link_up() const noexcept
    {
        return m_link_up;
    }

    /// @brief Return the current IPv4 configuration.
    [[nodiscard]] const ipv4_config& ipv4() const noexcept
    {
        return m_ipv4;
    }

    /// @brief Return the current IPv6 configuration.
    [[nodiscard]] const ipv6_config& ipv6() const noexcept
    {
        return m_ipv6;
    }

    /// @brief Return cumulative interface statistics.
    [[nodiscard]] const interface_stats& stats() const noexcept
    {
        return m_stats;
    }

    /// @brief Access the packet allocator associated with this interface.
    [[nodiscard]] core::packet_allocator& allocator() noexcept
    {
        return m_pool;
    }

    // ── configuration ────────────────────────────────────────

    /// @brief Update the interface's IPv4 configuration and publish an @ref
    /// core::ipv4_address_event.
    /// @param cfg New IPv4 interface configuration.
    /// @return @ref core::error::ok or the error returned by @ref core::event_publisher::publish.
    [[nodiscard]] core::error set_ipv4_config(const ipv4_config& cfg) noexcept;

    /// @brief Update the interface's IPv6 configuration after validating fields.
    /// @param cfg New IPv6 interface configuration (`prefix_len <= 128`, non-unspecified
    ///            `link_local` must be in `fe80::/10`, and `global`/`gateway` must not be multicast
    ///            or loopback).
    /// @note IPv6 address-change event publication on @ref core::event_publisher is deferred until
    ///       NDP/SLAAC (Milestone 6 part 2) defines the 128-bit event payload.
    /// @return @ref core::error::ok or @ref core::error::invalid_argument.
    [[nodiscard]] core::error set_ipv6_config(const ipv6_config& cfg) noexcept;

    // ── polling & transmission ───────────────────────────────

    /// @brief Refresh link state from the driver and publish @ref core::link_state_event on change.
    /// @return True if link state changed, false if unchanged, or error from event publication.
    [[nodiscard]] core::result<bool> poll_link() noexcept;

    /// @brief Poll the driver for one received frame into a freshly leased @ref core::packet_lease.
    /// @return Owned packet lease containing the raw frame, @ref core::error::would_block if none
    ///         is pending, or an error on pool exhaustion / I/O failure.
    [[nodiscard]] core::result<core::packet_lease> poll_rx() noexcept
    {
        // Lease with zero headroom on RX so the full buffer is available for incoming frames.
        core::result<core::packet_lease> lease = core::acquire_packet(m_pool, 0U);
        if (!lease) [[unlikely]]
        {
            ++m_stats.rx_drops;
            const core::error pub_err =
                m_events.publish(core::resource_exhausted_event{lease.err(), m_id});
            if (pub_err != core::error::ok) [[unlikely]]
            {
                ++m_stats.event_publish_failures;
            }
            return lease.err();
        }

        core::packet_lease& pkt = lease.value();
        core::result<std::span<uint8_t>> tail = pkt->append(pkt->tailroom());
        if (!tail) [[unlikely]]
        {
            ++m_stats.rx_drops;
            return tail.err();
        }

        core::result<size_t> rx = m_driver.recv_frame(tail.value());
        if (!rx) [[unlikely]]
        {
            if (rx.err() != core::error::would_block)
            {
                ++m_stats.rx_drops;
            }
            return rx.err();
        }

        const core::error trim_err = pkt->trim(rx.value());
        if (trim_err != core::error::ok) [[unlikely]]
        {
            ++m_stats.rx_drops;
            return trim_err;
        }

        ++m_stats.rx_frames;
        // Return lease directly without moving out so NRVO avoids a double packet_lease move.
        return lease;
    }

    /// @brief Transmit a frame held in @p pkt through the underlying driver.
    /// @param pkt Owned packet buffer (released when the call returns).
    /// @return @ref core::error::ok or driver error.
    [[nodiscard]] core::error transmit(core::packet_lease pkt) noexcept
    {
        if (!pkt)
        {
            return core::error::invalid_argument;
        }
        const core::error err = m_driver.send_frame(pkt->data());
        if (err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return err;
        }
        ++m_stats.tx_frames;
        return core::error::ok;
    }

private:
    core::interface_id m_id;
    interface_kind m_kind;
    pal::frame_driver& m_driver;
    core::packet_allocator& m_pool;
    core::event_publisher& m_events;
    ipv4_config m_ipv4{};
    ipv6_config m_ipv6{};
    interface_stats m_stats{};
    mac_address m_mac{};
    uint16_t m_mtu{};
    bool m_link_up{false};
};

} // namespace charon::netif
