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
#include <span>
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

[[nodiscard]] charon::core::packet_lease
make_frame(charon::core::packet_allocator& pool, const charon::eth::frame_header& hdr,
           const size_t total_len = charon::eth::k_min_frame_size)
{
    charon::core::result<charon::core::packet_lease> lease = charon::core::acquire_packet(pool, 0U);
    EXPECT_TRUE(lease.has_value());
    charon::core::result<std::span<uint8_t>> span = lease.value()->append(total_len);
    EXPECT_TRUE(span.has_value());
    EXPECT_EQ(charon::eth::write_header(hdr, span.value()), charon::core::error::ok);
    return std::move(lease.value());
}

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

    const charon::core::result<charon::eth::frame_header> parsed = charon::eth::parse_header(raw);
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

    charon::core::result<charon::core::packet_lease> lease = pool_a.acquire(64U);
    ASSERT_TRUE(lease.has_value());
    const std::array<uint8_t, 4> payload = {0x45U, 0x00U, 0x00U, 0x14U};
    ASSERT_EQ(lease.value()->append_bytes(payload), charon::core::error::ok);

    const charon::eth::tx_params params{{mac_b}, charon::eth::ethertype::ipv4};
    ASSERT_EQ(eth_a.transmit(nif_a, params, std::move(lease.value())), charon::core::error::ok);
    EXPECT_EQ(eth_a.stats().tx_sent, 1U);
    EXPECT_EQ(pool_a.available(), 4U);

    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> rx_frame = nif_b.poll_rx();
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

TEST(eth_layer, mac_filtering_source_validation_and_error_propagation)
{
    const std::array<uint8_t, 6> local_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> peer_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U};
    const std::array<uint8_t, 6> foreign_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x99U};
    const std::array<uint8_t, 6> mcast_mac = {0x01U, 0x00U, 0x5EU, 0x00U, 0x00U, 0x01U};

    charon::pal::mock::mock_frame_driver<4U> drv(local_mac);
    charon::core::packet_pool<1600U, 4U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});

    charon::eth::ethernet_layer eth;
    capture_handler handler;
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, handler), charon::core::error::ok);

    // Reject multicast source MAC (IEEE 802.3 requires unicast src).
    const charon::eth::frame_header bad_src_hdr{
        {local_mac},
        {mcast_mac},
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, bad_src_hdr)), charon::core::error::malformed_packet);
    EXPECT_EQ(eth.stats().rx_malformed, 1U);

    // Filter reflected frames sourced from our own MAC.
    const charon::eth::frame_header reflected_hdr{
        charon::netif::mac_address::broadcast(),
        {local_mac},
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, reflected_hdr)), charon::core::error::ok);
    EXPECT_EQ(eth.stats().rx_filtered, 1U);
    EXPECT_EQ(handler.m_calls, 0U);

    // Accept broadcast and multicast destinations from a valid unicast peer.
    const charon::eth::frame_header bcast_hdr{
        charon::netif::mac_address::broadcast(),
        {peer_mac},
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, bcast_hdr)), charon::core::error::ok);
    const charon::eth::frame_header mcast_hdr{
        {mcast_mac},
        {peer_mac},
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, mcast_hdr)), charon::core::error::ok);
    EXPECT_EQ(handler.m_calls, 2U);

    // Foreign unicast filtered normally, accepted in promiscuous mode, propagates handler error.
    const charon::eth::frame_header foreign_hdr{
        {foreign_mac},
        {peer_mac},
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, foreign_hdr)), charon::core::error::ok);
    EXPECT_EQ(eth.stats().rx_filtered, 2U);

    eth.set_promiscuous(true);
    handler.m_return_err = charon::core::error::malformed_packet;
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, foreign_hdr)), charon::core::error::malformed_packet);
    EXPECT_EQ(handler.m_calls, 3U);
}

TEST(eth_layer, handler_table_limits_and_error_paths)
{
    const std::array<uint8_t, 6> local_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> peer_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::pal::mock::mock_frame_driver<4U> drv(local_mac);
    charon::core::packet_pool<1600U, 4U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});

    charon::eth::ethernet_layer eth;
    capture_handler handler;

    // Fill all k_max_handlers slots, verify table_full and unregister.
    for (uint16_t i = 0U; i < charon::eth::ethernet_layer::k_max_handlers; ++i)
    {
        const charon::eth::ethertype type = static_cast<charon::eth::ethertype>(0x8800U + i);
        EXPECT_EQ(eth.register_handler(type, handler), charon::core::error::ok);
    }
    EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, handler),
              charon::core::error::table_full);
    EXPECT_EQ(eth.unregister_handler(charon::eth::ethertype::ipv4), charon::core::error::not_found);
    EXPECT_EQ(eth.unregister_handler(static_cast<charon::eth::ethertype>(0x8800U)),
              charon::core::error::ok);

    // Unhandled EtherType returns unsupported_protocol.
    const charon::eth::frame_header arp_hdr{
        {local_mac},
        {peer_mac},
        static_cast<uint16_t>(charon::eth::ethertype::arp),
    };
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, arp_hdr)), charon::core::error::unsupported_protocol);
    EXPECT_EQ(eth.stats().rx_unhandled, 1U);

    // Null leases rejected.
    EXPECT_EQ(eth.on_rx(nif, charon::core::packet_lease{}), charon::core::error::invalid_argument);
    const charon::eth::tx_params params{{peer_mac}, charon::eth::ethertype::ipv4};
    EXPECT_EQ(eth.transmit(nif, params, charon::core::packet_lease{}),
              charon::core::error::invalid_argument);

    // Oversize RX frame (> 1514 bytes) rejected.
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, arp_hdr, charon::eth::k_header_size + 1501U)),
              charon::core::error::invalid_length);

    // Oversize TX payload (> 1500 bytes) rejected.
    charon::core::result<charon::core::packet_lease> big_tx = pool.acquire(64U);
    ASSERT_TRUE(big_tx.has_value());
    ASSERT_TRUE(big_tx.value()->append(1501U).has_value());
    EXPECT_EQ(eth.transmit(nif, params, std::move(big_tx.value())),
              charon::core::error::invalid_length);

    // Missing headroom on TX rejected.
    charon::core::result<charon::core::packet_lease> no_headroom = pool.acquire(0U);
    ASSERT_TRUE(no_headroom.has_value());
    EXPECT_EQ(eth.transmit(nif, params, std::move(no_headroom.value())),
              charon::core::error::invalid_length);
}

TEST(eth_layer, ipv4_cached_handler_register_unregister_reregister_and_other_type)
{
    const std::array<uint8_t, 6> local_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> peer_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::pal::mock::mock_frame_driver<4U> drv(local_mac);
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});

    charon::eth::ethernet_layer eth;
    capture_handler ipv4_first;
    capture_handler ipv4_second;
    capture_handler arp_handler;

    const charon::eth::frame_header ipv4_hdr{
        {local_mac},
        {peer_mac},
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };
    const charon::eth::frame_header arp_hdr{
        {local_mac},
        {peer_mac},
        static_cast<uint16_t>(charon::eth::ethertype::arp),
    };

    // Register IPv4 and non-IPv4 (ARP) handlers; both dispatch cleanly.
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4_first),
              charon::core::error::ok);
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp_handler),
              charon::core::error::ok);
    EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4_second),
              charon::core::error::already_exists);

    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, ipv4_hdr)), charon::core::error::ok);
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, arp_hdr)), charon::core::error::ok);
    EXPECT_EQ(ipv4_first.m_calls, 1U);
    EXPECT_EQ(arp_handler.m_calls, 1U);

    // Unregister IPv4: cache must be cleared so subsequent IPv4 is unhandled (no stale dispatch),
    // while ARP continues dispatching normally.
    ASSERT_EQ(eth.unregister_handler(charon::eth::ethertype::ipv4), charon::core::error::ok);
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, ipv4_hdr)),
              charon::core::error::unsupported_protocol);
    EXPECT_EQ(ipv4_first.m_calls, 1U);
    EXPECT_EQ(eth.stats().rx_unhandled, 1U);
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, arp_hdr)), charon::core::error::ok);
    EXPECT_EQ(arp_handler.m_calls, 2U);

    // Re-register IPv4 with a different handler: dispatch resumes to the new handler.
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4_second),
              charon::core::error::ok);
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, ipv4_hdr)), charon::core::error::ok);
    EXPECT_EQ(ipv4_first.m_calls, 1U);
    EXPECT_EQ(ipv4_second.m_calls, 1U);

    // Unregister and re-register ARP to verify m_arp_handler cache invalidation as well.
    capture_handler arp_second;
    ASSERT_EQ(eth.unregister_handler(charon::eth::ethertype::arp), charon::core::error::ok);
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, arp_hdr)), charon::core::error::unsupported_protocol);
    EXPECT_EQ(arp_handler.m_calls, 2U);
    EXPECT_EQ(eth.stats().rx_unhandled, 2U);
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp_second),
              charon::core::error::ok);
    EXPECT_EQ(eth.on_rx(nif, make_frame(pool, arp_hdr)), charon::core::error::ok);
    EXPECT_EQ(arp_handler.m_calls, 2U);
    EXPECT_EQ(arp_second.m_calls, 1U);
}

TEST(eth_layer, vlan_8021q_tagging_round_trip_and_validation)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::pal::mock::mock_frame_driver<4U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<4U> drv_b(mac_b);
    charon::core::packet_pool<1600U, 4U, 64U> pool_a;
    charon::core::packet_pool<1600U, 4U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    capture_handler rx_ipv4;
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, rx_ipv4),
              charon::core::error::ok);

    charon::core::result<charon::core::packet_lease> tx = pool_a.acquire(64U);
    ASSERT_TRUE(tx.has_value());
    charon::core::result<std::span<uint8_t>> body = tx.value()->append(4U);
    ASSERT_TRUE(body.has_value());
    body.value()[0] = 0xAAU;
    body.value()[1] = 0xBBU;
    body.value()[2] = 0xCCU;
    body.value()[3] = 0xDDU;

    const charon::eth::tx_params params{
        {mac_b}, charon::eth::ethertype::ipv4, true, {100U, 5U, true}};
    ASSERT_EQ(eth_a.transmit(nif_a, params, std::move(tx.value())), charon::core::error::ok);

    ASSERT_EQ(charon::pal::mock::mock_frame_driver<4U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
    ASSERT_TRUE(rx.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);

    EXPECT_EQ(rx_ipv4.m_calls, 1U);
    EXPECT_TRUE(rx_ipv4.m_last_header.has_vlan);
    EXPECT_EQ(rx_ipv4.m_last_header.vlan.vid, 100U);
    EXPECT_EQ(rx_ipv4.m_last_header.vlan.pcp, 5U);
    EXPECT_TRUE(rx_ipv4.m_last_header.vlan.dei);
    EXPECT_EQ(rx_ipv4.m_last_header.type, static_cast<uint16_t>(charon::eth::ethertype::ipv4));
    EXPECT_EQ(rx_ipv4.m_first_byte, 0xAAU);

    // Reserved VID 4095, PCP > 7, short output span, truncated tag, and QinQ double-tag rejected.
    std::array<uint8_t, charon::eth::k_vlan_header_size> raw{};
    charon::eth::frame_header bad_hdr{{mac_b},
                                      {mac_a},
                                      static_cast<uint16_t>(charon::eth::ethertype::ipv4),
                                      true,
                                      {4095U, 0U, false}};
    EXPECT_EQ(charon::eth::write_header(bad_hdr, raw), charon::core::error::invalid_argument);

    bad_hdr.vlan = {42U, 8U, false}; // PCP > 7
    EXPECT_EQ(charon::eth::write_header(bad_hdr, raw), charon::core::error::invalid_argument);

    bad_hdr.vlan = {42U, 3U, false};
    EXPECT_EQ(charon::eth::write_header(bad_hdr, std::span<uint8_t>(raw).first(17U)),
              charon::core::error::invalid_length);
    ASSERT_EQ(charon::eth::write_header(bad_hdr, raw), charon::core::error::ok);

    // Truncated tagged header (< 18 bytes with TPID 0x8100).
    EXPECT_EQ(charon::eth::parse_header(std::span<const uint8_t>(raw).first(16U)).err(),
              charon::core::error::invalid_length);

    // Double-tagged (0x8100 and 0x88A8) rejected as unsupported_protocol.
    raw[16] = 0x81U;
    raw[17] = 0x00U;
    EXPECT_EQ(charon::eth::parse_header(raw).err(), charon::core::error::unsupported_protocol);
    raw[16] = 0x88U;
    raw[17] = 0xA8U;
    EXPECT_EQ(charon::eth::parse_header(raw).err(), charon::core::error::unsupported_protocol);

    // Reserved VID 4095 on parse.
    raw[14] = 0x0FU;
    raw[15] = 0xFFU;
    raw[16] = 0x08U;
    raw[17] = 0x00U;
    EXPECT_EQ(charon::eth::parse_header(raw).err(), charon::core::error::malformed_packet);

    // Oversize tagged frame (> 18 + 1500 = 1518 bytes) rejected and counted in rx_malformed.
    charon::core::result<charon::core::packet_lease> oversize = pool_b.acquire(0U);
    ASSERT_TRUE(oversize.has_value());
    charon::core::result<std::span<uint8_t>> obuf =
        oversize.value()->append(charon::eth::k_vlan_header_size + 1501U);
    ASSERT_TRUE(obuf.has_value());
    ASSERT_EQ(charon::eth::write_header(bad_hdr, obuf.value()), charon::core::error::ok);
    const uint32_t malformed_before = eth_b.stats().rx_malformed;
    EXPECT_EQ(eth_b.on_rx(nif_b, std::move(oversize.value())), charon::core::error::invalid_length);
    EXPECT_EQ(eth_b.stats().rx_malformed, malformed_before + 1U);
}

TEST(eth_layer, set_vlan_tags_tx_and_filters_rx_vid)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::pal::mock::mock_frame_driver<8U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<8U> drv_b(mac_b);
    charon::core::packet_pool<1600U, 8U, 64U> pool_a;
    charon::core::packet_pool<1600U, 8U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    capture_handler rx_ipv4;
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, rx_ipv4),
              charon::core::error::ok);

    // Invalid VID (0, 4095) and PCP (>7) are rejected.
    EXPECT_EQ(eth_a.set_vlan(true, {0U, 0U, false}), charon::core::error::invalid_argument);
    EXPECT_EQ(eth_a.set_vlan(true, {4095U, 0U, false}), charon::core::error::invalid_argument);
    EXPECT_EQ(eth_a.set_vlan(true, {100U, 8U, false}), charon::core::error::invalid_argument);

    ASSERT_EQ(eth_a.set_vlan(true, {100U, 3U, false}), charon::core::error::ok);
    ASSERT_EQ(eth_b.set_vlan(true, {100U, 0U, false}), charon::core::error::ok);
    EXPECT_TRUE(eth_a.vlan_enabled());
    EXPECT_EQ(eth_a.vlan().vid, 100U);

    // Untagged tx_params from upper layer automatically gets VID 100 and is accepted by eth_b.
    {
        charon::core::result<charon::core::packet_lease> tx = pool_a.acquire(64U);
        ASSERT_TRUE(tx.has_value());
        ASSERT_TRUE(tx.value()->append(4U).has_value());
        const charon::eth::tx_params params{{mac_b}, charon::eth::ethertype::ipv4};
        ASSERT_EQ(eth_a.transmit(nif_a, params, std::move(tx.value())), charon::core::error::ok);
        ASSERT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 1U);
        charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
        ASSERT_TRUE(rx.has_value());
        ASSERT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
        EXPECT_EQ(rx_ipv4.m_calls, 1U);
        EXPECT_TRUE(rx_ipv4.m_last_header.has_vlan);
        EXPECT_EQ(rx_ipv4.m_last_header.vlan.vid, 100U);
        EXPECT_EQ(rx_ipv4.m_last_header.vlan.pcp, 3U);
    }

    // Wrong VID (200) and untagged frame are both filtered out by eth_b (VID 100).
    {
        charon::core::result<charon::core::packet_lease> tx = pool_a.acquire(64U);
        ASSERT_TRUE(tx.has_value());
        ASSERT_TRUE(tx.value()->append(4U).has_value());
        const charon::eth::tx_params wrong_vid{
            {mac_b}, charon::eth::ethertype::ipv4, true, {200U, 0U, false}};
        ASSERT_EQ(eth_a.transmit(nif_a, wrong_vid, std::move(tx.value())), charon::core::error::ok);

        ASSERT_EQ(eth_a.set_vlan(false), charon::core::error::ok);
        charon::core::result<charon::core::packet_lease> tx2 = pool_a.acquire(64U);
        ASSERT_TRUE(tx2.has_value());
        ASSERT_TRUE(tx2.value()->append(4U).has_value());
        const charon::eth::tx_params untagged{{mac_b}, charon::eth::ethertype::ipv4};
        ASSERT_EQ(eth_a.transmit(nif_a, untagged, std::move(tx2.value())), charon::core::error::ok);

        ASSERT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 2U);
        const uint32_t filtered_before = eth_b.stats().rx_filtered;
        for (int i = 0; i < 2; ++i)
        {
            charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
            ASSERT_TRUE(rx.has_value());
            ASSERT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
        }
        EXPECT_EQ(rx_ipv4.m_calls, 1U);
        EXPECT_EQ(eth_b.stats().rx_filtered, filtered_before + 2U);
    }
}
