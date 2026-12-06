// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief IPv6 bring-up example: RFC 4862 SLAAC/DAD + RFC 4443 ICMPv6 ping + RFC 9293 TCPv6.

#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/tcp6_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>
#include <utility>

namespace
{

/// @brief Observer tracking SLAAC address readiness and ICMPv6 Echo Replies.
class ipv6_events final : public charon::icmpv6::icmpv6_observer
{
public:
    void on_echo_reply(const charon::netif::ipv6_address& /*src*/, const uint16_t id,
                       const uint16_t seq, const std::span<const uint8_t> payload) noexcept override
    {
        if (id == 0x1234U && seq == 1U && payload.size() == 4U)
        {
            m_pong_received = true;
        }
    }

    void on_slaac_address_ready(const charon::core::interface_id /*if_id*/,
                                const charon::netif::ipv6_address& addr) noexcept override
    {
        m_link_local = addr;
        m_slaac_ready = true;
    }

    [[nodiscard]] bool slaac_ready() const noexcept
    {
        return m_slaac_ready;
    }
    [[nodiscard]] bool pong_received() const noexcept
    {
        return m_pong_received;
    }
    [[nodiscard]] const charon::netif::ipv6_address& link_local() const noexcept
    {
        return m_link_local;
    }

private:
    charon::netif::ipv6_address m_link_local{};
    bool m_slaac_ready{false};
    bool m_pong_received{false};
};

/// @brief Minimal TCPv6 echo server observer.
class tcp6_echo_server final : public charon::tcp::tcp_observer
{
public:
    tcp6_echo_server(charon::tcp::tcp6_layer& tcp6, charon::netif::network_interface& nif) noexcept
        : m_tcp6(tcp6)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override {}

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (!m_tcp6.send(m_nif, handle, data))
        {
            m_had_error = true;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        const charon::core::error err = m_tcp6.close(m_nif, handle);
        if (err != charon::core::error::ok && err != charon::core::error::not_found)
        {
            m_had_error = true;
        }
    }

    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::tcp::tcp6_layer& m_tcp6;
    charon::netif::network_interface& m_nif;
    bool m_had_error{false};
};

/// @brief Captures echoed TCPv6 stream bytes on the client side.
class tcp6_echo_client final : public charon::tcp::tcp_observer
{
public:
    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        m_connected = true;
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        const size_t n = (data.size() < m_buf.size()) ? data.size() : m_buf.size();
        if (n > 0U)
        {
            std::memcpy(m_buf.data(), data.data(), n);
        }
        m_len = n;
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return m_connected;
    }
    [[nodiscard]] std::string_view text() const noexcept
    {
        return {m_buf.data(), m_len};
    }

private:
    std::array<char, 64U> m_buf{};
    size_t m_len{0U};
    bool m_connected{false};
};

/// @brief Self-contained IPv6 node bundling Ethernet, IPv6, ICMPv6/NDP/SLAAC, and TCPv6.
struct ipv6_node
{
    charon::pal::mock::mock_frame_driver<32U> driver;
    charon::core::packet_pool<1600U, 16U, 32U> pool{};
    charon::core::event_bus<8U, 32U> bus{};
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth{};
    charon::ipv6::ipv6_layer ipv6;
    ipv6_events events{};
    charon::icmpv6::icmpv6_layer icmpv6;
    charon::tcp::tcp6_layer tcp6;

    ipv6_node(const charon::core::interface_id if_id, const std::array<uint8_t, 6> mac,
              charon::pal::monotonic_clock& clk, charon::pal::entropy_source& rng) noexcept
        : driver(mac)
        , nif(if_id, {driver, pool, bus})
        , ipv6({eth, nullptr})
        , icmpv6({eth, ipv6, clk, &events})
        , tcp6({ipv6, clk, &rng})
    {
    }

    [[nodiscard]] charon::core::error init() noexcept
    {
        ipv6.set_neighbor_resolver(&icmpv6);
        charon::core::error err = eth.register_handler(charon::eth::ethertype::ipv6, ipv6);
        if (err != charon::core::error::ok)
        {
            return err;
        }
        err = ipv6.register_handler(charon::ipv6::next_header::icmpv6, icmpv6);
        if (err != charon::core::error::ok)
        {
            return err;
        }
        return ipv6.register_handler(charon::ipv6::next_header::tcp, tcp6);
    }

    void drain_rx() noexcept
    {
        while (auto rx = nif.poll_rx())
        {
            const charon::core::error err = eth.on_rx(nif, std::move(rx.value()));
            if (err != charon::core::error::ok)
            {
                break;
            }
        }
    }
};

void pump_v6(ipv6_node& a, ipv6_node& b) noexcept
{
    for (int round = 0; round < 16; ++round)
    {
        const size_t ab =
            charon::pal::mock::mock_frame_driver<32U>::transfer_wire(a.driver, b.driver);
        const size_t ba =
            charon::pal::mock::mock_frame_driver<32U>::transfer_wire(b.driver, a.driver);
        a.drain_rx();
        b.drain_rx();
        if (ab == 0U && ba == 0U)
        {
            break;
        }
    }
}

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0xCCDDEEFF00112233ULL);

    ipv6_node server(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0CU, 0x01U}, clk, rng);
    ipv6_node client(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0CU, 0x02U}, clk, rng);
    if (server.init() != charon::core::error::ok || client.init() != charon::core::error::ok)
    {
        return 1;
    }

    // 1. Start RFC 4862 SLAAC / DAD on both nodes and advance past the 1 s DAD wait.
    if (server.icmpv6.start_slaac(server.nif) != charon::core::error::ok ||
        client.icmpv6.start_slaac(client.nif) != charon::core::error::ok)
    {
        return 1;
    }
    pump_v6(client, server);
    clk.advance_ms(1100U);
    if (server.icmpv6.service(server.nif) != charon::core::error::ok ||
        client.icmpv6.service(client.nif) != charon::core::error::ok)
    {
        return 1;
    }
    if (!server.events.slaac_ready() || !client.events.slaac_ready())
    {
        std::fprintf(stderr, "IPv6 SLAAC/DAD did not complete\n");
        return 1;
    }

    // 2. Send ICMPv6 Echo Request (triggers NDP Neighbor Solicitation/Advertisement first).
    constexpr std::array<uint8_t, 4U> k_ping = {'P', 'I', 'N', 'G'};
    if (client.icmpv6.send_echo_request(client.nif, server.events.link_local(), 0x1234U, 1U,
                                        k_ping) != charon::core::error::ok)
    {
        return 1;
    }
    pump_v6(client, server);
    if (!client.events.pong_received())
    {
        std::fprintf(stderr, "ICMPv6 Echo Reply not received\n");
        return 1;
    }

    // 3. Open TCPv6 connection over link-local IPv6, exchange payload, and close cleanly.
    constexpr uint16_t k_port = 7777U;
    tcp6_echo_server srv_obs(server.tcp6, server.nif);
    tcp6_echo_client cli_obs;
    if (!server.tcp6.listen({k_port, srv_obs}))
    {
        return 1;
    }
    const auto conn =
        client.tcp6.connect(client.nif, {server.events.link_local(), k_port, 0U, cli_obs});
    if (!conn)
    {
        return 1;
    }
    pump_v6(client, server);
    if (!cli_obs.connected())
    {
        std::fprintf(stderr, "TCPv6 handshake failed\n");
        return 1;
    }

    constexpr std::string_view k_msg = "hello-ipv6";
    const auto msg_bytes =
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(k_msg.data()), k_msg.size());
    if (!client.tcp6.send(client.nif, conn.value(), msg_bytes))
    {
        return 1;
    }
    pump_v6(client, server);
    if (cli_obs.text() != k_msg || srv_obs.had_error())
    {
        std::fprintf(stderr, "TCPv6 echo mismatch\n");
        return 1;
    }

    if (client.tcp6.close(client.nif, conn.value()) != charon::core::error::ok)
    {
        return 1;
    }
    pump_v6(client, server);

    std::printf("[ipv6_dual_stack] OK: SLAAC/DAD ready, ICMPv6 ping OK, TCPv6 echoed '%.*s'\n",
                static_cast<int>(cli_obs.text().size()), cli_obs.text().data());
    return 0;
}
