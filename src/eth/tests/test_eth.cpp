// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <utility>

namespace
{

class capture_handler final : public charon::eth::ethertype_handler
{
public:
    [[nodiscard]] charon::core::error
    on_eth_payload(charon::netif::network_interface& /*nif*/,
                   const charon::eth::frame_header& header,
                   charon::core::packet_lease payload) noexcept override
    {
        ++m_calls;
        m_last_header = header;
        m_last_len = payload->length();
        if (m_last_len > 0U)
        {
            m_first_byte = payload->data()[0];
        }
        return m_return_err;
    }

    size_t m_calls{0};
    charon::eth::frame_header m_last_header{};
    size_t m_last_len{0};
    uint8_t m_first_byte{0};
    charon::core::error m_return_err{charon::core::error::ok};
};

} // namespace

TEST(eth_frame, parse_and_serialize_round_trip)
{
    const charon::eth::frame_header expected{
        {{0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU}},
        {{0x02U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U}},
        static_cast<uint16_t>(charon::eth::ethertype::arp),
    };

    std::array<uint8_t, charon::eth::k_header_size> raw{};
    EXPECT_EQ(charon::eth::write_header(expected, raw), charon::core::error::ok);
    EXPECT_EQ(raw[12], 0x08U);
    EXPECT_EQ(raw[13], 0x06U);

    const auto parsed = charon::eth::parse_header(raw);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().dst, expected.dst);
    EXPECT_EQ(parsed.value().src, expected.src);
    EXPECT_EQ(parsed.value().type, expected.type);
}

TEST(eth_frame, rejects_truncated_and_8023_length_frames)
{
    const std::array<uint8_t, 13> short_frame{};
    EXPECT_EQ(charon::eth::parse_header(short_frame).err(), charon::core::error::invalid_length);

    std::array<uint8_t, 14> ieee_8023{};
    ieee_8023[12] = 0x00U;
    ieee_8023[13] = 0x40U; // Length = 64 (< 0x0600)
    EXPECT_EQ(charon::eth::parse_header(ieee_8023).err(),
              charon::core::error::unsupported_protocol);

    const charon::eth::frame_header bad_hdr{
        charon::netif::mac_address::broadcast(),
        charon::netif::mac_address::zero(),
        0x0500U,
    };
    EXPECT_EQ(charon::eth::write_header(bad_hdr, ieee_8023), charon::core::error::invalid_argument);
}

TEST(eth_layer, tx_encapsulation_padding_and_rx_dispatch_over_wire)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::pal::mock::mock_frame_driver<8U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<8U> drv_b(mac_b);
    charon::core::packet_pool<1600U, 4U, 64U> pool_a;
    charon::core::packet_pool<1600U, 4U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    capture_handler ipv4_handler;
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ipv4_handler),
              charon::core::error::ok);
    EXPECT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ipv4_handler),
              charon::core::error::already_exists);

    // Transmit a short 4-byte payload from A to B; Ethernet pads to 60 bytes.
    auto lease = pool_a.acquire(64U);
    ASSERT_TRUE(lease.has_value());
    const std::array<uint8_t, 4> payload = {0x45U, 0x00U, 0x00U, 0x14U};
    ASSERT_EQ(lease.value()->append_bytes(payload), charon::core::error::ok);

    const charon::eth::tx_params params{{mac_b}, charon::eth::ethertype::ipv4};
    ASSERT_EQ(eth_a.transmit(nif_a, params, std::move(lease.value())), charon::core::error::ok);
    EXPECT_EQ(eth_a.stats().tx_sent, 1U);
    EXPECT_EQ(pool_a.available(), 4U);

    // Transfer over virtual wire and receive on B.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 1U);
    auto rx_frame = nif_b.poll_rx();
    ASSERT_TRUE(rx_frame.has_value());
    EXPECT_EQ(rx_frame.value()->length(), charon::eth::k_min_frame_size);

    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(rx_frame.value())), charon::core::error::ok);
    EXPECT_EQ(ipv4_handler.m_calls, 1U);
    EXPECT_EQ(ipv4_handler.m_last_header.src, charon::netif::mac_address{mac_a});
    EXPECT_EQ(ipv4_handler.m_last_header.dst, charon::netif::mac_address{mac_b});
    EXPECT_EQ(ipv4_handler.m_last_len, charon::eth::k_min_frame_size - charon::eth::k_header_size);
    EXPECT_EQ(ipv4_handler.m_first_byte, 0x45U);
    EXPECT_EQ(pool_b.available(), 4U);
}

TEST(eth_layer, filters_foreign_unicast_and_propagates_handler_errors)
{
    const std::array<uint8_t, 6> local_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> foreign_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x99U};

    charon::pal::mock::mock_frame_driver<4U> drv(local_mac);
    charon::core::packet_pool<256U, 4U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});

    charon::eth::ethernet_layer eth;
    capture_handler handler;
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, handler), charon::core::error::ok);

    // Frame addressed to a foreign unicast MAC is filtered cleanly.
    auto pkt = pool.acquire(0U);
    ASSERT_TRUE(pkt.has_value());
    auto span = pkt.value()->append(charon::eth::k_min_frame_size);
    ASSERT_TRUE(span.has_value());
    const charon::eth::frame_header foreign_hdr{
        {foreign_mac},
        charon::netif::mac_address::zero(),
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };
    ASSERT_EQ(charon::eth::write_header(foreign_hdr, span.value()), charon::core::error::ok);
    EXPECT_EQ(eth.on_rx(nif, std::move(pkt.value())), charon::core::error::ok);
    EXPECT_EQ(handler.m_calls, 0U);
    EXPECT_EQ(eth.stats().rx_filtered, 1U);

    // Promiscuous mode accepts the foreign unicast frame and propagates handler error.
    eth.set_promiscuous(true);
    handler.m_return_err = charon::core::error::malformed_packet;
    auto pkt2 = pool.acquire(0U);
    ASSERT_TRUE(pkt2.has_value());
    auto span2 = pkt2.value()->append(charon::eth::k_min_frame_size);
    ASSERT_TRUE(span2.has_value());
    ASSERT_EQ(charon::eth::write_header(foreign_hdr, span2.value()), charon::core::error::ok);
    EXPECT_EQ(eth.on_rx(nif, std::move(pkt2.value())), charon::core::error::malformed_packet);
    EXPECT_EQ(handler.m_calls, 1U);
}
