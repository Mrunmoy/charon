// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <variant>

namespace
{

class event_counter final : public charon::core::event_observer
{
public:
    void on_event(const charon::core::network_event& event) noexcept override
    {
        if (std::holds_alternative<charon::core::link_state_event>(event))
        {
            ++m_link_events;
            m_last_link_up = std::get<charon::core::link_state_event>(event).up;
        }
        else if (std::holds_alternative<charon::core::ipv4_address_event>(event))
        {
            ++m_addr_events;
        }
        else if (std::holds_alternative<charon::core::resource_exhausted_event>(event))
        {
            ++m_exhaust_events;
        }
    }

    size_t m_link_events{0};
    size_t m_addr_events{0};
    size_t m_exhaust_events{0};
    bool m_last_link_up{false};
};

} // namespace

TEST(netif_address, mac_and_ipv4_predicates)
{
    using charon::netif::ipv4_address;
    using charon::netif::mac_address;

    EXPECT_TRUE(mac_address::broadcast().is_broadcast());
    EXPECT_TRUE(mac_address::broadcast().is_multicast());
    EXPECT_TRUE(mac_address::zero().is_zero());

    const ipv4_address ip = ipv4_address::from_octets(192U, 168U, 1U, 10U);
    const ipv4_address peer = ipv4_address::from_octets(192U, 168U, 1U, 20U);
    const ipv4_address mask = ipv4_address::from_octets(255U, 255U, 255U, 0U);
    EXPECT_EQ(ip.octet(0U), 192U);
    EXPECT_EQ(ip.octet(3U), 10U);
    EXPECT_TRUE(ip.same_subnet(peer, mask));
    EXPECT_EQ(ip.subnet_broadcast(mask), ipv4_address::from_octets(192U, 168U, 1U, 255U));
    EXPECT_TRUE(ipv4_address::from_octets(224U, 0U, 0U, 1U).is_multicast());
    EXPECT_TRUE(ipv4_address::loopback().is_loopback());
}

TEST(netif_interface, link_events_rx_tx_and_pool_exhaustion)
{
    charon::pal::mock::mock_frame_driver<4U> driver;
    charon::core::packet_pool<256U, 2U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    event_counter obs;
    ASSERT_TRUE(bus.subscribe(obs).has_value());

    charon::netif::network_interface nif(1U, {driver, pool, bus});
    EXPECT_TRUE(nif.link_up());

    // Link transition publishes event.
    driver.set_link_up(false);
    const auto link_down_res = nif.poll_link();
    ASSERT_TRUE(link_down_res.has_value());
    EXPECT_TRUE(link_down_res.value());
    EXPECT_FALSE(nif.link_up());
    EXPECT_EQ(bus.dispatch(), 1U);
    EXPECT_EQ(obs.m_link_events, 1U);
    EXPECT_FALSE(obs.m_last_link_up);

    // IPv4 config publishes event.
    EXPECT_EQ(nif.set_ipv4_config({charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U),
                                   charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
                                   charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U)}),
              charon::core::error::ok);
    EXPECT_EQ(bus.dispatch(), 1U);
    EXPECT_EQ(obs.m_addr_events, 1U);

    // Bring link back up, inject frame, poll_rx succeeds.
    driver.set_link_up(true);
    const auto link_up_res = nif.poll_link();
    ASSERT_TRUE(link_up_res.has_value());
    EXPECT_TRUE(link_up_res.value());
    const std::array<uint8_t, 5> frame = {1U, 2U, 3U, 4U, 5U};
    ASSERT_EQ(driver.inject_rx(frame), charon::core::error::ok);
    auto rx_pkt = nif.poll_rx();
    ASSERT_TRUE(rx_pkt.has_value());
    EXPECT_EQ(rx_pkt.value()->length(), 5U);
    EXPECT_EQ(nif.stats().rx_frames, 1U);

    // Transmit packet back out (releases lease).
    EXPECT_EQ(nif.transmit(std::move(rx_pkt.value())), charon::core::error::ok);
    EXPECT_EQ(nif.stats().tx_frames, 1U);
    EXPECT_EQ(pool.available(), 2U);

    // Exhaust pool and verify poll_rx publishes resource_exhausted_event.
    auto hold1 = pool.acquire(0U);
    auto hold2 = pool.acquire(0U);
    ASSERT_TRUE(hold1.has_value());
    ASSERT_TRUE(hold2.has_value());
    EXPECT_EQ(nif.poll_rx().err(), charon::core::error::no_buffer);
    EXPECT_GE(bus.dispatch(), 1U);
    EXPECT_EQ(obs.m_exhaust_events, 1U);
    EXPECT_EQ(nif.stats().rx_drops, 1U);
}
