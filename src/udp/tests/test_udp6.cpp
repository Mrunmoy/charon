// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/udp/header.hpp"
#include "charon/udp/udp6_layer.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_mac_a = {0x02U, 0xA6U, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_mac_b = {0x02U, 0xA6U, 0x00U, 0x00U, 0x00U, 0x02U};

struct v6_udp_node
{
    charon::pal::mock::mock_clock& clk;
    charon::pal::mock::mock_frame_driver<32U> drv;
    charon::core::packet_pool<1600U, 32U, 64U> pool;
    charon::core::event_bus<8U, 16U> bus;
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth;
    charon::ipv6::ipv6_layer ipv6;
    charon::icmpv6::icmpv6_layer icmpv6;
    charon::udp::udp6_layer udp6;
    charon::netif::ipv6_address ll;

    v6_udp_node(charon::pal::mock::mock_clock& clock_ref, const std::array<uint8_t, 6> mac)
        : clk(clock_ref)
        , drv(mac)
        , nif(0U, {drv, pool, bus})
        , ipv6({eth, nullptr})
        , icmpv6({eth, ipv6, clk, nullptr})
        , udp6({ipv6, nullptr})
        , ll(charon::netif::ipv6_address::from_eui64_link_local({mac}))
    {
        ipv6.set_neighbor_resolver(&icmpv6);
        EXPECT_EQ(
            nif.set_ipv6_config({ll, charon::netif::ipv6_address::unspecified(),
                                 charon::netif::ipv6_address::unspecified(), 64U, true, false}),
            charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv6, ipv6),
                  charon::core::error::ok);
        EXPECT_EQ(ipv6.register_handler(charon::ipv6::next_header::icmpv6, icmpv6),
                  charon::core::error::ok);
        EXPECT_EQ(ipv6.register_handler(charon::ipv6::next_header::udp, udp6),
                  charon::core::error::ok);
    }
};

class udp6_echo_observer final : public charon::udp::datagram6_observer
{
public:
    charon::udp::udp6_layer& udp6;
    uint32_t rx_count{0U};
    std::vector<uint8_t> last_payload{};

    explicit udp6_echo_observer(charon::udp::udp6_layer& layer)
        : udp6(layer)
    {
    }

    void on_udp6_datagram(const charon::udp::datagram6_info& info,
                          const std::span<const uint8_t> payload) noexcept override
    {
        ++rx_count;
        last_payload.assign(payload.begin(), payload.end());
        const charon::core::error tx_err =
            udp6.send(info.nif, {info.dst_port, info.src_ip, info.src_port}, payload);
        EXPECT_EQ(tx_err, charon::core::error::ok);
    }
};

class udp6_sink final : public charon::udp::datagram6_observer
{
public:
    uint32_t rx_count{0U};
    std::vector<uint8_t> last_payload{};

    void on_udp6_datagram(const charon::udp::datagram6_info& /*info*/,
                          const std::span<const uint8_t> payload) noexcept override
    {
        ++rx_count;
        last_payload.assign(payload.begin(), payload.end());
    }
};

} // namespace

TEST(udp6_codec, rfc8200_checksum_zero_rejected_and_round_trip)
{
    const charon::netif::ipv6_address src =
        charon::netif::ipv6_address::from_eui64_link_local({k_mac_a});
    const charon::netif::ipv6_address dst =
        charon::netif::ipv6_address::from_eui64_link_local({k_mac_b});

    std::array<uint8_t, charon::udp::k_header_size + 4U> seg{};
    seg[8] = 'v';
    seg[9] = '6';
    seg[10] = 'o';
    seg[11] = 'k';

    ASSERT_EQ(charon::udp::write_ipv6_segment_header({5000U, 6000U}, {src, dst}, seg),
              charon::core::error::ok);
    const charon::core::result<charon::udp::header> parsed =
        charon::udp::parse_ipv6_header({src, dst}, seg);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().src_port, 5000U);
    EXPECT_EQ(parsed.value().dst_port, 6000U);
    EXPECT_NE(parsed.value().checksum, 0U);

    // RFC 8200 Section 8.1: Zero checksum over IPv6 MUST be rejected.
    charon::core::store_be16(std::span<uint8_t>(seg).subspan<6U, 2U>(), 0U);
    EXPECT_EQ(charon::udp::parse_ipv6_header({src, dst}, seg).err(),
              charon::core::error::bad_checksum);
}

TEST(udp6_layer, two_peer_ndp_resolved_udp6_echo_over_wire)
{
    charon::pal::mock::mock_clock clk{1000U};
    v6_udp_node client{clk, k_mac_a};
    v6_udp_node server{clk, k_mac_b};

    udp6_echo_observer echo{server.udp6};
    udp6_sink client_sink;

    ASSERT_TRUE(
        server.udp6.bind({7000U, charon::netif::ipv6_address::unspecified(), echo}).has_value());
    const charon::core::result<uint16_t> client_port =
        client.udp6.bind({0U, charon::netif::ipv6_address::unspecified(), client_sink});
    ASSERT_TRUE(client_port.has_value());

    const std::array<uint8_t, 12U> msg = {'h', 'e', 'l', 'l', 'o', '-', 'i', 'p', 'v', '6', '!', 0};
    ASSERT_EQ(client.udp6.send(client.nif, {client_port.value(), server.ll, 7000U}, msg),
              charon::core::error::ok);

    // Pump Ethernet frames between client and server (resolves NDP NS/NA + delivers UDP6 + echo).
    for (size_t round = 0U; round < 16U; ++round)
    {
        bool moved = false;
        charon::pal::mock::captured_frame f{};
        while (client.drv.pop_tx(f))
        {
            moved = true;
            ASSERT_EQ(server.drv.inject_rx(f.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = server.nif.poll_rx();
            ASSERT_TRUE(rx.has_value());
            EXPECT_EQ(server.eth.on_rx(server.nif, std::move(rx.value())), charon::core::error::ok);
        }
        while (server.drv.pop_tx(f))
        {
            moved = true;
            ASSERT_EQ(client.drv.inject_rx(f.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = client.nif.poll_rx();
            ASSERT_TRUE(rx.has_value());
            EXPECT_EQ(client.eth.on_rx(client.nif, std::move(rx.value())), charon::core::error::ok);
        }
        if (!moved)
        {
            break;
        }
    }

    EXPECT_EQ(echo.rx_count, 1U);
    EXPECT_EQ(client_sink.rx_count, 1U);
    ASSERT_EQ(client_sink.last_payload.size(), msg.size());
    EXPECT_TRUE(std::equal(msg.begin(), msg.end(), client_sink.last_payload.begin()));

    EXPECT_EQ(server.udp6.bound_count(), 1U);
    EXPECT_EQ(client.udp6.bound_count(), 1U);
    EXPECT_EQ(server.udp6.unbind(7000U), charon::core::error::ok);
    EXPECT_EQ(client.udp6.unbind(client_port.value()), charon::core::error::ok);
    EXPECT_EQ(server.udp6.bound_count(), 0U);
    EXPECT_EQ(client.udp6.bound_count(), 0U);
}
