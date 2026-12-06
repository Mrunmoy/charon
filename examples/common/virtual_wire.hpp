// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file virtual_wire.hpp
/// @brief Zero-allocation in-memory IPv4 node helper for self-contained runnable Charon examples.

#pragma once

#include "charon/arp/arp_layer.hpp"
#include "charon/core/error.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace charon_examples
{

/// @brief Self-contained, caller-owned IPv4 networking node backed by an in-memory mock NIC.
struct ipv4_node
{
    charon::pal::mock::mock_frame_driver<32U> driver;
    charon::core::packet_pool<1600U, 16U, 32U> pool{};
    charon::core::event_bus<8U, 32U> bus{};
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth{};
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::udp::udp_layer udp;
    charon::tcp::tcp_layer tcp;

    /// @brief Construct an IPv4 node bound to @p clk and @p entropy with the given MAC address.
    ipv4_node(const charon::core::interface_id if_id, const std::array<uint8_t, 6> mac,
              charon::pal::monotonic_clock& clk, charon::pal::entropy_source& entropy) noexcept
        : driver(mac)
        , nif(if_id, {driver, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , udp({ipv4, &entropy})
        , tcp({ipv4, clk, &entropy})
    {
    }

    ipv4_node(const ipv4_node&) = delete;
    ipv4_node& operator=(const ipv4_node&) = delete;
    ipv4_node(ipv4_node&&) = delete;
    ipv4_node& operator=(ipv4_node&&) = delete;

    /// @brief Register Ethernet -> ARP/IPv4 and IPv4 -> UDP/TCP handlers, and apply @p cfg.
    [[nodiscard]] charon::core::error init(const charon::netif::ipv4_config& cfg) noexcept
    {
        charon::core::error err = nif.set_ipv4_config(cfg);
        if (err != charon::core::error::ok)
        {
            return err;
        }
        err = eth.register_handler(charon::eth::ethertype::arp, arp);
        if (err != charon::core::error::ok)
        {
            return err;
        }
        err = eth.register_handler(charon::eth::ethertype::ipv4, ipv4);
        if (err != charon::core::error::ok)
        {
            return err;
        }
        err = ipv4.register_handler(charon::ipv4::protocol::udp, udp);
        if (err != charon::core::error::ok)
        {
            return err;
        }
        return ipv4.register_handler(charon::ipv4::protocol::tcp, tcp);
    }

    /// @brief Drain all currently queued RX frames through Ethernet -> ARP/IPv4 -> UDP/TCP.
    [[nodiscard]] size_t drain_rx() noexcept
    {
        size_t processed = 0U;
        for (;;)
        {
            charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
            if (!rx)
            {
                break;
            }
            const charon::core::error err = eth.on_rx(nif, std::move(rx.value()));
            if (err == charon::core::error::ok)
            {
                ++processed;
            }
        }
        while (bus.dispatch() > 0U)
        {
        }
        return processed;
    }

    /// @brief Service ARP and TCP periodic timers.
    [[nodiscard]] charon::core::error service() noexcept
    {
        const charon::core::error arp_err = arp.service(nif);
        if (arp_err != charon::core::error::ok)
        {
            return arp_err;
        }
        return tcp.service(nif);
    }
};

/// @brief Exchange all pending frames between two virtual nodes until the wire goes quiet.
[[nodiscard]] inline size_t pump_wire(ipv4_node& a, ipv4_node& b,
                                      const size_t max_rounds = 32U) noexcept
{
    size_t total_frames = 0U;
    for (size_t round = 0U; round < max_rounds; ++round)
    {
        const size_t a_to_b =
            charon::pal::mock::mock_frame_driver<32U>::transfer_wire(a.driver, b.driver);
        const size_t b_to_a =
            charon::pal::mock::mock_frame_driver<32U>::transfer_wire(b.driver, a.driver);
        const size_t rx_a = a.drain_rx();
        const size_t rx_b = b.drain_rx();
        total_frames += a_to_b + b_to_a;
        if (a_to_b == 0U && b_to_a == 0U && rx_a == 0U && rx_b == 0U)
        {
            break;
        }
    }
    return total_frames;
}

} // namespace charon_examples
