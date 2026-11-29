// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file tls_test_harness.hpp
/// @brief Two-peer @ref charon::tcp::tcp_layer harness shared by TLS tests and benchmarks.

#pragma once

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/tls/tcp_tls_transport.hpp"
#include "charon/tls/tls_session.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace charon::tls::test_harness
{

inline constexpr std::array<uint8_t, 6U> k_mac_client{0x02U, 0x00U, 0x00U, 0x10U, 0x00U, 0x01U};
inline constexpr std::array<uint8_t, 6U> k_mac_server{0x02U, 0x00U, 0x00U, 0x10U, 0x00U, 0x02U};
inline constexpr netif::ipv4_address k_ip_client =
    netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
inline constexpr netif::ipv4_address k_ip_server =
    netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);

/// @brief Complete in-memory IPv4/TCP node backed by a mock Ethernet frame driver.
struct tcp_node
{
    pal::mock::mock_frame_driver<64U> drv;
    core::packet_pool<1600U, 64U, 64U> pool{};
    core::event_bus<8U, 16U> bus{};
    netif::network_interface nif;
    eth::ethernet_layer eth{};
    arp::arp_layer arp;
    ipv4::ipv4_layer ipv4;
    tcp::tcp_layer tcp;

    tcp_node(pal::mock::mock_clock& clk, const std::array<uint8_t, 6U>& mac,
             const netif::ipv4_address ip)
        : drv(mac)
        , nif(0U, {drv, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , tcp({ipv4, clk, nullptr})
    {
        const netif::ipv4_address mask = netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
        const netif::ipv4_address gw = netif::ipv4_address::from_octets(10U, 0U, 0U, 254U);
        init_ok = (nif.set_ipv4_config({ip, mask, gw}) == core::error::ok) &&
                  (eth.register_handler(eth::ethertype::arp, arp) == core::error::ok) &&
                  (eth.register_handler(eth::ethertype::ipv4, ipv4) == core::error::ok) &&
                  (ipv4.register_handler(ipv4::protocol::tcp, tcp) == core::error::ok);
    }

    bool init_ok{false};
};

/// @brief Bridges TCP callbacks directly to a @ref tls_session and its @ref
/// tcp_ciphertext_transport.
class tcp_tls_bridge final : public tcp::tcp_observer
{
public:
    tcp_tls_bridge(tcp_node& node, tls_session& session, const tls_config& cfg) noexcept
        : m_node(node)
        , m_session(session)
        , m_cfg(cfg)
        , m_transport(node.tcp, node.nif)
    {
    }

    [[nodiscard]] tcp_ciphertext_transport& transport() noexcept
    {
        return m_transport;
    }
    [[nodiscard]] tcp::connection_handle handle() const noexcept
    {
        return m_handle;
    }
    [[nodiscard]] core::error last_feed_error() const noexcept
    {
        return m_last_feed_error;
    }

    void on_tcp_connected(const tcp::connection_handle handle) noexcept override
    {
        m_handle = handle;
        m_transport.set_handle(handle);
        if (m_session.state() == tls_state::closed)
        {
            const core::error err = m_session.start_handshake(m_cfg);
            if (err != core::error::ok)
            {
                m_last_feed_error = err;
            }
        }
    }

    void on_tcp_data(const tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (m_session.state() == tls_state::closed || m_session.state() == tls_state::error)
        {
            return;
        }
        const core::error err = m_session.feed_ciphertext(data);
        if (err != core::error::ok)
        {
            m_last_feed_error = err;
        }
    }

    void on_tcp_closed(const tcp::connection_handle handle,
                       const core::error reason) noexcept override
    {
        if (reason == core::error::ok)
        {
            const core::error close_err = m_node.tcp.close(m_node.nif, handle);
            if (close_err != core::error::ok && m_last_feed_error == core::error::ok)
            {
                m_last_feed_error = close_err;
            }
        }
    }

private:
    tcp_node& m_node;
    tls_session& m_session;
    tls_config m_cfg{};
    tcp_ciphertext_transport m_transport;
    tcp::connection_handle m_handle{};
    core::error m_last_feed_error{core::error::ok};
};

/// @brief TLS observer that echoes received plaintext back with bounded backpressure buffering.
class tls_echo_observer final : public tls_observer
{
public:
    explicit tls_echo_observer(tls_session& session) noexcept
        : m_session(session)
    {
    }

    uint32_t connected_count{0U};
    uint32_t closed_count{0U};
    core::error close_reason{core::error::ok};
    size_t echoed_bytes{0U};
    bool overflowed{false};

    void on_tls_connected() noexcept override
    {
        ++connected_count;
    }

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        size_t off = 0U;
        if (m_pending_len == 0U)
        {
            while (off < plaintext.size())
            {
                const core::result<size_t> written =
                    m_session.write_plaintext(plaintext.subspan(off));
                if (!written.has_value() || written.value() == 0U)
                {
                    break;
                }
                off += written.value();
                echoed_bytes += written.value();
            }
        }
        const size_t rem = plaintext.size() - off;
        if (rem > 0U)
        {
            if (m_pending_len + rem <= m_pending.size())
            {
                std::copy_n(plaintext.data() + off, rem, m_pending.data() + m_pending_len);
                m_pending_len += rem;
            }
            else
            {
                overflowed = true;
            }
        }
    }

    void flush() noexcept
    {
        size_t off = 0U;
        while (off < m_pending_len)
        {
            const core::result<size_t> written = m_session.write_plaintext(
                std::span<const uint8_t>{m_pending.data() + off, m_pending_len - off});
            if (!written.has_value() || written.value() == 0U)
            {
                break;
            }
            off += written.value();
            echoed_bytes += written.value();
        }
        if (off > 0U)
        {
            const size_t rem = m_pending_len - off;
            if (rem > 0U)
            {
                std::copy(m_pending.data() + off, m_pending.data() + m_pending_len,
                          m_pending.data());
            }
            m_pending_len = rem;
        }
    }

    [[nodiscard]] bool has_pending() const noexcept
    {
        return m_pending_len > 0U;
    }

    void on_tls_closed(const core::error reason) noexcept override
    {
        ++closed_count;
        close_reason = reason;
    }

private:
    tls_session& m_session;
    std::array<uint8_t, 8192U> m_pending{};
    size_t m_pending_len{0U};
};

/// @brief TLS observer that records all received plaintext bytes and lifecycle events.
class tls_sink_observer final : public tls_observer
{
public:
    uint32_t connected_count{0U};
    uint32_t closed_count{0U};
    core::error close_reason{core::error::ok};
    std::vector<uint8_t> received{};

    void on_tls_connected() noexcept override
    {
        ++connected_count;
    }

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        received.insert(received.end(), plaintext.begin(), plaintext.end());
    }

    void on_tls_closed(const core::error reason) noexcept override
    {
        ++closed_count;
        close_reason = reason;
    }
};

/// @brief Deliver all queued Ethernet frames back and forth between two TCP nodes.
/// @return true if all delivered frames were processed without L2/L3/L4 RX errors.
[[nodiscard]] inline bool pump_nodes(tcp_node& a, tcp_node& b,
                                     const size_t max_rounds = 64U) noexcept
{
    for (size_t round = 0U; round < max_rounds; ++round)
    {
        bool progress = false;
        pal::mock::captured_frame f{};
        while (a.drv.pop_tx(f))
        {
            progress = true;
            if (b.drv.inject_rx(f.span()) != core::error::ok)
            {
                return false;
            }
            core::result<core::packet_lease> rx = b.nif.poll_rx();
            if (!rx.has_value() || b.eth.on_rx(b.nif, std::move(rx.value())) != core::error::ok)
            {
                return false;
            }
        }
        while (b.drv.pop_tx(f))
        {
            progress = true;
            if (a.drv.inject_rx(f.span()) != core::error::ok)
            {
                return false;
            }
            core::result<core::packet_lease> rx = a.nif.poll_rx();
            if (!rx.has_value() || a.eth.on_rx(a.nif, std::move(rx.value())) != core::error::ok)
            {
                return false;
            }
        }
        if (!progress)
        {
            break;
        }
    }
    return true;
}

} // namespace charon::tls::test_harness
