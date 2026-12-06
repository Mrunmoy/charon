// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief TCP echo server demonstrating explicit RX backpressure via @ref
///        charon::tcp::tcp_layer::set_recv_paused.

#include "charon/netif/address.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "virtual_wire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>

namespace
{

/// @brief Echo server with a tiny 64-byte staging buffer that pauses TCP RX when full.
class backpressure_echo_server final : public charon::tcp::tcp_observer
{
public:
    backpressure_echo_server(charon::tcp::tcp_layer& tcp,
                             charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        m_client = handle;
        m_buffered = 0U;
        m_paused = false;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (handle != m_client)
        {
            return;
        }
        const size_t space = m_buf.size() - m_buffered;
        const size_t take = (data.size() < space) ? data.size() : space;
        if (take > 0U)
        {
            std::memcpy(m_buf.data() + m_buffered, data.data(), take);
            m_buffered += take;
        }
        // Pause peer transmission whenever our small consumer buffer is at least half full.
        if (!m_paused && m_buffered >= m_buf.size() / 2U)
        {
            if (m_tcp.set_recv_paused(m_nif, handle, true) == charon::core::error::ok)
            {
                m_paused = true;
                ++m_pause_count;
            }
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        if (handle == m_client)
        {
            const charon::core::error close_err = m_tcp.close(m_nif, handle);
            if (close_err != charon::core::error::ok && close_err != charon::core::error::not_found)
            {
                m_had_error = true;
            }
            m_client = {};
            m_paused = false;
        }
    }

    /// @brief Drain staged bytes back to the peer and resume TCP RX once space is free.
    [[nodiscard]] bool service_drain() noexcept
    {
        if (!m_client.valid() || m_buffered == 0U)
        {
            return !m_had_error;
        }
        const auto sent =
            m_tcp.send(m_nif, m_client, std::span<const uint8_t>(m_buf.data(), m_buffered));
        if (!sent)
        {
            return sent.err() == charon::core::error::would_block;
        }
        const size_t n = sent.value();
        if (n < m_buffered)
        {
            std::memmove(m_buf.data(), m_buf.data() + n, m_buffered - n);
        }
        m_buffered -= n;
        if (m_paused && m_buffered == 0U)
        {
            if (m_tcp.set_recv_paused(m_nif, m_client, false) == charon::core::error::ok)
            {
                m_paused = false;
            }
        }
        return !m_had_error;
    }

    [[nodiscard]] uint32_t pause_count() const noexcept
    {
        return m_pause_count;
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    charon::tcp::connection_handle m_client{};
    std::array<uint8_t, 64U> m_buf{};
    size_t m_buffered{0U};
    bool m_paused{false};
    bool m_had_error{false};
    uint32_t m_pause_count{0U};
};

/// @brief Client observer collecting echoed bytes for end-to-end verification.
class echo_client_observer final : public charon::tcp::tcp_observer
{
public:
    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        m_connected = true;
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        const size_t space = m_rx.size() - m_rx_len;
        const size_t copy_len = (data.size() < space) ? data.size() : space;
        if (copy_len > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, data.data(), copy_len);
            m_rx_len += copy_len;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
        m_closed = true;
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return m_connected;
    }

    [[nodiscard]] bool closed() const noexcept
    {
        return m_closed;
    }

    [[nodiscard]] std::span<const uint8_t> received() const noexcept
    {
        return {m_rx.data(), m_rx_len};
    }

private:
    std::array<uint8_t, 512U> m_rx{};
    size_t m_rx_len{0U};
    bool m_connected{false};
    bool m_closed{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x33445566778899AAULL);

    charon_examples::ipv4_node server_node(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x03U, 0x01U}, clk,
                                           rng);
    charon_examples::ipv4_node client_node(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x03U, 0x02U}, clk,
                                           rng);

    const auto server_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const auto client_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    constexpr uint16_t k_port = 9000U;

    if (server_node.init({server_ip, mask, server_ip}) != charon::core::error::ok ||
        client_node.init({client_ip, mask, server_ip}) != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to initialize nodes\n");
        return 1;
    }

    backpressure_echo_server server_obs(server_node.tcp, server_node.nif);
    echo_client_observer client_obs;

    const auto listener = server_node.tcp.listen({k_port, server_obs});
    if (!listener)
    {
        std::fprintf(stderr, "TCP listen failed\n");
        return 1;
    }

    const auto conn = client_node.tcp.connect(client_node.nif, {server_ip, k_port, 0U, client_obs});
    if (!conn)
    {
        std::fprintf(stderr, "TCP connect failed\n");
        return 1;
    }

    // Complete ARP + 3-way TCP handshake.
    if (charon_examples::pump_wire(client_node, server_node) == 0U || !client_obs.connected())
    {
        std::fprintf(stderr, "TCP handshake did not complete\n");
        return 1;
    }

    // Stream 256 bytes in 48-byte chunks so the server's 64-byte buffer triggers RX backpressure.
    std::array<uint8_t, 256U> tx_pattern{};
    for (size_t i = 0U; i < tx_pattern.size(); ++i)
    {
        tx_pattern[i] = static_cast<uint8_t>((i * 7U + 3U) & 0xFFU);
    }

    size_t sent_offset = 0U;
    for (int step = 0; step < 64 && client_obs.received().size() < tx_pattern.size(); ++step)
    {
        if (sent_offset < tx_pattern.size())
        {
            const size_t remaining = tx_pattern.size() - sent_offset;
            const size_t chunk = (remaining < 48U) ? remaining : 48U;
            const auto res = client_node.tcp.send(
                client_node.nif, conn.value(),
                std::span<const uint8_t>(tx_pattern.data() + sent_offset, chunk));
            if (res)
            {
                sent_offset += res.value();
            }
        }
        const size_t frames = charon_examples::pump_wire(client_node, server_node);
        if (!server_obs.service_drain())
        {
            std::fprintf(stderr, "Server drain failed\n");
            return 1;
        }
        const size_t drain_frames = charon_examples::pump_wire(server_node, client_node);
        if (frames == 0U && drain_frames == 0U)
        {
            clk.advance_ms(50U);
            if (client_node.service() != charon::core::error::ok ||
                server_node.service() != charon::core::error::ok)
            {
                return 1;
            }
        }
    }

    if (client_obs.received().size() != tx_pattern.size() ||
        std::memcmp(client_obs.received().data(), tx_pattern.data(), tx_pattern.size()) != 0)
    {
        std::fprintf(stderr, "Echo data mismatch (received %zu/%zu bytes)\n",
                     client_obs.received().size(), tx_pattern.size());
        return 1;
    }

    // Graceful FIN close.
    if (client_node.tcp.close(client_node.nif, conn.value()) != charon::core::error::ok)
    {
        return 1;
    }
    if (charon_examples::pump_wire(client_node, server_node) == 0U || !client_obs.closed())
    {
        std::fprintf(stderr, "Graceful FIN close did not complete\n");
        return 1;
    }

    std::printf("[tcp_echo_server] OK: echoed %zu bytes with %u RX backpressure pause cycles\n",
                client_obs.received().size(), server_obs.pause_count());
    return 0;
}
