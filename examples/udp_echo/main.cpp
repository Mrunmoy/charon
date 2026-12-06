// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Zero-allocation UDP client/server echo example using @ref charon::udp::udp_layer.

#include "charon/netif/address.hpp"
#include "charon/udp/udp_layer.hpp"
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

/// @brief Echoes every received UDP datagram back to its sender.
class udp_echo_server final : public charon::udp::datagram_observer
{
public:
    explicit udp_echo_server(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const charon::udp::send_params reply{
            info.dst_port,
            info.src_ip,
            info.src_port,
        };
        if (m_udp.send(info.nif, reply, payload) == charon::core::error::ok)
        {
            ++m_echoed;
        }
    }

    [[nodiscard]] uint32_t echoed_count() const noexcept
    {
        return m_echoed;
    }

private:
    charon::udp::udp_layer& m_udp;
    uint32_t m_echoed{0U};
};

/// @brief Captures the most recent UDP reply for verification.
class udp_reply_capture final : public charon::udp::datagram_observer
{
public:
    void on_udp_datagram(const charon::udp::datagram_info& /*info*/,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const size_t copy_len = (payload.size() < m_buf.size()) ? payload.size() : m_buf.size();
        if (copy_len > 0U)
        {
            std::memcpy(m_buf.data(), payload.data(), copy_len);
        }
        m_len = copy_len;
        ++m_received;
    }

    [[nodiscard]] std::string_view last_text() const noexcept
    {
        return {m_buf.data(), m_len};
    }

    [[nodiscard]] uint32_t received_count() const noexcept
    {
        return m_received;
    }

private:
    std::array<char, 128U> m_buf{};
    size_t m_len{0U};
    uint32_t m_received{0U};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x1122334455667788ULL);

    charon_examples::ipv4_node server_node(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x01U, 0x01U}, clk,
                                           rng);
    charon_examples::ipv4_node client_node(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x01U, 0x02U}, clk,
                                           rng);

    const auto server_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const auto client_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    if (server_node.init({server_ip, mask, server_ip}) != charon::core::error::ok ||
        client_node.init({client_ip, mask, server_ip}) != charon::core::error::ok)
    {
        std::fprintf(stderr, "Failed to initialize nodes\n");
        return 1;
    }

    // Bind fixed port 7000 on server and an ephemeral port (0) on client.
    constexpr uint16_t k_echo_port = 7000U;
    udp_echo_server server_obs(server_node.udp);
    udp_reply_capture client_obs;

    const auto server_port = server_node.udp.bind({k_echo_port, server_ip, server_obs});
    const auto client_port = client_node.udp.bind({0U, client_ip, client_obs});
    if (!server_port || !client_port)
    {
        std::fprintf(stderr, "Failed to bind UDP endpoints\n");
        return 1;
    }

    constexpr std::array<std::string_view, 3U> k_messages = {
        "temp=23.4C",
        "humidity=48%",
        "pressure=1013hPa",
    };

    for (const std::string_view msg : k_messages)
    {
        const auto bytes =
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
        const charon::udp::send_params tx{client_port.value(), server_ip, k_echo_port};
        if (client_node.udp.send(client_node.nif, tx, bytes) != charon::core::error::ok)
        {
            std::fprintf(stderr, "UDP send failed\n");
            return 1;
        }
        const size_t frames = charon_examples::pump_wire(client_node, server_node);
        if (frames == 0U || client_obs.last_text() != msg)
        {
            std::fprintf(stderr, "Echo mismatch: expected '%.*s', got '%.*s'\n",
                         static_cast<int>(msg.size()), msg.data(),
                         static_cast<int>(client_obs.last_text().size()),
                         client_obs.last_text().data());
            return 1;
        }
    }

    if (server_node.udp.unbind(server_port.value(), server_ip) != charon::core::error::ok ||
        client_node.udp.unbind(client_port.value(), client_ip) != charon::core::error::ok)
    {
        std::fprintf(stderr, "UDP unbind failed\n");
        return 1;
    }

    std::printf("[udp_echo] OK: echoed %u datagrams via ephemeral port %u -> %u\n",
                client_obs.received_count(), static_cast<unsigned>(client_port.value()),
                static_cast<unsigned>(server_port.value()));
    return 0;
}
