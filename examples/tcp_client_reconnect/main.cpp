// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Resilient outbound TCP client with length-prefixed framing and automatic reconnect.

#include "charon/core/byte_order.hpp"
#include "charon/netif/address.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "virtual_wire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

namespace
{

/// @brief Minimal telemetry collector that replies "ACK" to each 2-byte length-prefixed frame.
class collector_server final : public charon::tcp::tcp_observer
{
public:
    collector_server(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        m_active = handle;
        m_rx_len = 0U;
        ++m_sessions;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        const size_t copy_len =
            (data.size() < m_rx.size() - m_rx_len) ? data.size() : (m_rx.size() - m_rx_len);
        if (copy_len > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, data.data(), copy_len);
            m_rx_len += copy_len;
        }
        // Decode [u16_be length][payload] once complete.
        if (m_rx_len >= 2U)
        {
            const uint16_t frame_len =
                charon::core::load_be16(std::span<const uint8_t, 2U>(m_rx.data(), 2U));
            if (m_rx_len >= static_cast<size_t>(frame_len) + 2U)
            {
                ++m_frames_received;
                m_rx_len = 0U;
                constexpr std::array<uint8_t, 5U> k_ack = {0U, 3U, 'A', 'C', 'K'};
                if (!m_tcp.send(m_nif, handle, k_ack))
                {
                    m_tx_failed = true;
                }
            }
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        if (handle == m_active)
        {
            const charon::core::error err = m_tcp.close(m_nif, handle);
            if (err != charon::core::error::ok && err != charon::core::error::not_found)
            {
                m_tx_failed = true;
            }
            m_active = {};
        }
    }

    /// @brief Simulate an abrupt backend disconnect by sending TCP RST.
    [[nodiscard]] charon::core::error drop_active_client() noexcept
    {
        const charon::tcp::connection_handle target = m_active;
        m_active = {};
        return m_tcp.abort(m_nif, target);
    }

    [[nodiscard]] uint32_t sessions() const noexcept
    {
        return m_sessions;
    }

    [[nodiscard]] uint32_t frames_received() const noexcept
    {
        return m_frames_received;
    }

    [[nodiscard]] bool had_error() const noexcept
    {
        return m_tx_failed;
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    charon::tcp::connection_handle m_active{};
    std::array<uint8_t, 128U> m_rx{};
    size_t m_rx_len{0U};
    uint32_t m_sessions{0U};
    uint32_t m_frames_received{0U};
    bool m_tx_failed{false};
};

/// @brief Embedded outbound telemetry client with automatic backoff & reconnect state machine.
class reconnecting_client final : public charon::tcp::tcp_observer
{
public:
    enum class state : uint8_t
    {
        idle,
        connecting,
        connected,
        backoff_wait,
    };

    reconnecting_client(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif,
                        charon::pal::monotonic_clock& clk,
                        const charon::netif::ipv4_address remote_ip,
                        const uint16_t remote_port) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_clk(clk)
        , m_remote_ip(remote_ip)
        , m_remote_port(remote_port)
    {
    }

    [[nodiscard]] charon::core::error start() noexcept
    {
        const auto h = m_tcp.connect(m_nif, {m_remote_ip, m_remote_port, 0U, *this});
        if (!h)
        {
            return h.err();
        }
        m_handle = h.value();
        m_state = state::connecting;
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::error send_record(const std::string_view payload) noexcept
    {
        if (m_state != state::connected || payload.size() > 60U)
        {
            return charon::core::error::invalid_state;
        }
        std::array<uint8_t, 64U> frame{};
        charon::core::store_be16(std::span<uint8_t, 2U>(frame.data(), 2U),
                                 static_cast<uint16_t>(payload.size()));
        std::memcpy(frame.data() + 2U, payload.data(), payload.size());
        const auto res = m_tcp.send(m_nif, m_handle,
                                    std::span<const uint8_t>(frame.data(), payload.size() + 2U));
        return res ? charon::core::error::ok : res.err();
    }

    [[nodiscard]] charon::core::error service() noexcept
    {
        if (m_state == state::backoff_wait && m_clk.now_ms() >= m_reconnect_at_ms)
        {
            return start();
        }
        return charon::core::error::ok;
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        if (handle == m_handle)
        {
            m_state = state::connected;
        }
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (data.size() >= 5U && data[2] == 'A' && data[3] == 'C' && data[4] == 'K')
        {
            ++m_acks;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error reason) noexcept override
    {
        if (handle == m_handle)
        {
            m_handle = {};
            m_last_close_reason = reason;
            if (m_state != state::idle)
            {
                ++m_disconnects;
                m_state = state::backoff_wait;
                m_reconnect_at_ms = m_clk.now_ms() + 1000U; // 1 s reconnect backoff
            }
        }
    }

    [[nodiscard]] state current_state() const noexcept
    {
        return m_state;
    }

    [[nodiscard]] uint32_t acks() const noexcept
    {
        return m_acks;
    }

    [[nodiscard]] uint32_t disconnects() const noexcept
    {
        return m_disconnects;
    }

    [[nodiscard]] charon::core::error close_gracefully() noexcept
    {
        m_state = state::idle;
        return m_tcp.close(m_nif, m_handle);
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    charon::pal::monotonic_clock& m_clk;
    charon::netif::ipv4_address m_remote_ip;
    uint16_t m_remote_port;
    charon::tcp::connection_handle m_handle{};
    state m_state{state::idle};
    charon::core::timestamp_ms m_reconnect_at_ms{0U};
    charon::core::error m_last_close_reason{charon::core::error::ok};
    uint32_t m_acks{0U};
    uint32_t m_disconnects{0U};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x445566778899AABBULL);

    charon_examples::ipv4_node server_node(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x04U, 0x01U}, clk,
                                           rng);
    charon_examples::ipv4_node client_node(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x04U, 0x02U}, clk,
                                           rng);

    const auto server_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const auto client_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    constexpr uint16_t k_port = 9100U;

    if (server_node.init({server_ip, mask, server_ip}) != charon::core::error::ok ||
        client_node.init({client_ip, mask, server_ip}) != charon::core::error::ok)
    {
        return 1;
    }

    collector_server server_obs(server_node.tcp, server_node.nif);
    if (!server_node.tcp.listen({k_port, server_obs}))
    {
        return 1;
    }

    reconnecting_client client(client_node.tcp, client_node.nif, clk, server_ip, k_port);

    // Session 1: connect, send telemetry record, receive ACK.
    if (client.start() != charon::core::error::ok ||
        charon_examples::pump_wire(client_node, server_node) == 0U ||
        client.current_state() != reconnecting_client::state::connected)
    {
        std::fprintf(stderr, "Session 1 connect failed\n");
        return 1;
    }
    if (client.send_record("seq=1,vbat=3.72V") != charon::core::error::ok ||
        charon_examples::pump_wire(client_node, server_node) == 0U || client.acks() != 1U)
    {
        std::fprintf(stderr, "Session 1 telemetry exchange failed\n");
        return 1;
    }

    // Server abruptly drops the connection (RST); client enters backoff_wait.
    if (server_obs.drop_active_client() != charon::core::error::ok ||
        charon_examples::pump_wire(server_node, client_node) == 0U ||
        client.current_state() != reconnecting_client::state::backoff_wait)
    {
        std::fprintf(stderr, "Expected client to enter backoff_wait after RST\n");
        return 1;
    }

    // Advance past 1 s reconnect backoff and service client -> Session 2 connects automatically.
    clk.advance_ms(1000U);
    if (client.service() != charon::core::error::ok ||
        charon_examples::pump_wire(client_node, server_node) == 0U ||
        client.current_state() != reconnecting_client::state::connected)
    {
        std::fprintf(stderr, "Session 2 auto-reconnect failed\n");
        return 1;
    }

    // Session 2: send second telemetry record, receive ACK, then close cleanly.
    if (client.send_record("seq=2,vbat=3.71V") != charon::core::error::ok ||
        charon_examples::pump_wire(client_node, server_node) == 0U || client.acks() != 2U)
    {
        std::fprintf(stderr, "Session 2 telemetry exchange failed\n");
        return 1;
    }

    if (client.close_gracefully() != charon::core::error::ok ||
        charon_examples::pump_wire(client_node, server_node) == 0U || server_obs.had_error())
    {
        return 1;
    }

    std::printf(
        "[tcp_client_reconnect] OK: %u records ACKed across %u sessions (%u RST recovery)\n",
        client.acks(), server_obs.sessions(), client.disconnects());
    return 0;
}
