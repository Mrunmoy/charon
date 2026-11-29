// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/udp/header.hpp"
#include "charon/udp/udp_layer.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace
{

class datagram_recorder final : public charon::udp::datagram_observer
{
public:
    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        ++count;
        src_ip = info.src_ip;
        dst_ip = info.dst_ip;
        src_port = info.src_port;
        dst_port = info.dst_port;
        payload_len = std::min(payload.size(), last_payload.size());
        std::copy_n(payload.begin(), payload_len, last_payload.begin());
    }

    size_t count{0};
    charon::netif::ipv4_address src_ip{};
    charon::netif::ipv4_address dst_ip{};
    uint16_t src_port{0};
    uint16_t dst_port{0};
    std::array<uint8_t, 64> last_payload{};
    size_t payload_len{0};
};

class echo_server final : public charon::udp::datagram_observer
{
public:
    explicit echo_server(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        ++received;
        const charon::udp::send_params reply{
            info.dst_port,
            info.src_ip,
            info.src_port,
        };
        last_err = m_udp.send(info.nif, reply, payload);
    }

    size_t received{0};
    charon::core::error last_err{charon::core::error::ok};

private:
    charon::udp::udp_layer& m_udp;
};

class failing_entropy final : public charon::pal::entropy_source
{
public:
    [[nodiscard]] charon::core::error fill_bytes(std::span<uint8_t> /*out*/) noexcept override
    {
        return charon::core::error::io_error;
    }
};

} // namespace

TEST(udp_header, round_trip_checksum_zero_mapping_and_validation)
{
    // Independent fixed test vector:
    // src=192.168.1.1, dst=192.168.1.2, proto=17, len=12, sport=5001 (0x1389), dport=53 (0x0035),
    // payload="abcd" (0x6162, 0x6364) -> expected RFC 768 checksum = 0xA3FD.
    const charon::udp::ipv4_endpoints vec_ep{
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 1U),
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 2U),
    };
    std::array<uint8_t, 12> vec_seg{
        0x13U, 0x89U, 0x00U, 0x35U, 0x00U, 0x0CU, 0xA3U, 0xFDU, 'a', 'b', 'c', 'd',
    };
    const charon::core::result<charon::udp::header> vec_parsed =
        charon::udp::parse_header(vec_ep, vec_seg);
    ASSERT_TRUE(vec_parsed.has_value());
    EXPECT_EQ(vec_parsed.value().src_port, 5001U);
    EXPECT_EQ(vec_parsed.value().dst_port, 53U);
    EXPECT_EQ(vec_parsed.value().length, 12U);
    EXPECT_EQ(vec_parsed.value().checksum, 0xA3FDU);

    std::array<uint8_t, 12> vec_out{};
    vec_out[8] = 'a';
    vec_out[9] = 'b';
    vec_out[10] = 'c';
    vec_out[11] = 'd';
    ASSERT_EQ(charon::udp::write_segment_header({5001U, 53U}, vec_ep, vec_out),
              charon::core::error::ok);
    EXPECT_EQ(vec_out, vec_seg);

    const charon::udp::ipv4_endpoints ep{
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 10U),
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 20U),
    };

    // Normal odd-length payload round-trip.
    std::array<uint8_t, 13> seg{};
    seg[8] = 'h';
    seg[9] = 'e';
    seg[10] = 'l';
    seg[11] = 'l';
    seg[12] = 'o';

    ASSERT_EQ(charon::udp::write_segment_header({12345U, 53U}, ep, seg), charon::core::error::ok);
    const uint16_t wire_csum =
        charon::core::load_be16(std::span<const uint8_t>(seg).subspan<6U, 2U>());
    EXPECT_NE(wire_csum, 0U);

    const charon::core::result<charon::udp::header> parsed = charon::udp::parse_header(ep, seg);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().src_port, 12345U);
    EXPECT_EQ(parsed.value().dst_port, 53U);
    EXPECT_EQ(parsed.value().length, 13U);
    EXPECT_EQ(parsed.value().checksum, wire_csum);

    // Flipping a payload bit triggers bad_checksum.
    seg[12] ^= 0x01U;
    EXPECT_EQ(charon::udp::parse_header(ep, seg).err(), charon::core::error::bad_checksum);

    // RFC 768: Zero checksum on wire means omitted over IPv4 and is accepted.
    charon::core::store_be16(std::span<uint8_t>(seg).subspan<6U, 2U>(), 0U);
    const charon::core::result<charon::udp::header> no_csum = charon::udp::parse_header(ep, seg);
    ASSERT_TRUE(no_csum.has_value());
    EXPECT_EQ(no_csum.value().checksum, 0U);

    // RFC 768: A payload whose raw one's-complement checksum is 0x0000 MUST be encoded as 0xFFFF.
    std::array<uint8_t, 10> zero_seg{};
    const charon::udp::port_pair zports{1000U, 2000U};
    ASSERT_EQ(charon::udp::write_segment_header(zports, ep, zero_seg), charon::core::error::ok);
    const uint16_t base_csum =
        charon::core::load_be16(std::span<const uint8_t>(zero_seg).subspan<6U, 2U>());
    charon::core::store_be16(std::span<uint8_t>(zero_seg).subspan<8U, 2U>(), base_csum);
    ASSERT_EQ(charon::udp::write_segment_header(zports, ep, zero_seg), charon::core::error::ok);
    EXPECT_EQ(charon::core::load_be16(std::span<const uint8_t>(zero_seg).subspan<6U, 2U>()),
              0xFFFFU);
    const charon::core::result<charon::udp::header> zparsed =
        charon::udp::parse_header(ep, zero_seg);
    ASSERT_TRUE(zparsed.has_value());
    EXPECT_EQ(zparsed.value().checksum, 0xFFFFU);

    // Invalid lengths: truncated buffer, header length < 8, header length > buffer size.
    const std::array<uint8_t, 7> short_buf{};
    EXPECT_EQ(charon::udp::parse_header(ep, short_buf).err(), charon::core::error::invalid_length);

    std::array<uint8_t, 8> bad_len{};
    charon::core::store_be16(std::span<uint8_t>(bad_len).subspan<4U, 2U>(), 7U);
    EXPECT_EQ(charon::udp::parse_header(ep, bad_len).err(), charon::core::error::invalid_length);
    charon::core::store_be16(std::span<uint8_t>(bad_len).subspan<4U, 2U>(), 12U);
    EXPECT_EQ(charon::udp::parse_header(ep, bad_len).err(), charon::core::error::invalid_length);
}

TEST(udp_layer, end_to_end_two_peer_echo_and_zero_copy_send)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0x20U, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 20U, 0U, 1U);
    const charon::netif::ipv4_address ip_b =
        charon::netif::ipv4_address::from_octets(10U, 20U, 0U, 2U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_entropy rng(0x12345678U);
    charon::pal::mock::mock_frame_driver<16U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<16U> drv_b(mac_b);
    charon::core::packet_pool<1600U, 8U, 64U> pool_a;
    charon::core::packet_pool<1600U, 8U, 64U> pool_b;
    charon::core::event_bus<4U, 16U> bus_a;
    charon::core::event_bus<4U, 16U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});
    ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    ASSERT_EQ(nif_b.set_ipv4_config({ip_b, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a({eth_a, bus_a, clk});
    charon::arp::arp_layer arp_b({eth_b, bus_b, clk});
    charon::ipv4::ipv4_layer ipv4_a({eth_a, arp_a});
    charon::ipv4::ipv4_layer ipv4_b({eth_b, arp_b});
    charon::udp::udp_layer udp_a({ipv4_a, &rng});
    charon::udp::udp_layer udp_b({ipv4_b, nullptr});

    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ipv4_a),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_a.register_handler(charon::ipv4::protocol::udp, udp_a), charon::core::error::ok);

    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ipv4_b),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_b.register_handler(charon::ipv4::protocol::udp, udp_b), charon::core::error::ok);

    datagram_recorder client_rx;
    const charon::core::result<uint16_t> client_port =
        udp_a.bind({0U, charon::netif::ipv4_address::any(), client_rx});
    ASSERT_TRUE(client_port.has_value());
    EXPECT_GE(client_port.value(), charon::udp::k_ephemeral_port_min);

    echo_server server(udp_b);
    const charon::core::result<uint16_t> srv_port =
        udp_b.bind({7000U, charon::netif::ipv4_address::any(), server});
    ASSERT_TRUE(srv_port.has_value());
    EXPECT_EQ(srv_port.value(), 7000U);

    // Send a 9-byte payload from Peer A to Peer B's echo server.
    const std::array<uint8_t, 9> msg = {'c', 'h', 'a', 'r', 'o', 'n', 'U', 'D', 'P'};
    ASSERT_EQ(udp_a.send(nif_a, {client_port.value(), ip_b, 7000U}, msg), charon::core::error::ok);

    // Pump virtual wire (ARP req -> ARP rep -> UDP req -> UDP echo).
    size_t total_frames_moved = 0U;
    for (int round = 0; round < 4; ++round)
    {
        total_frames_moved +=
            charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b);
        while (true)
        {
            charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
            if (!rx)
            {
                EXPECT_EQ(rx.err(), charon::core::error::would_block);
                break;
            }
            EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
        }

        total_frames_moved +=
            charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a);
        while (true)
        {
            charon::core::result<charon::core::packet_lease> rx = nif_a.poll_rx();
            if (!rx)
            {
                EXPECT_EQ(rx.err(), charon::core::error::would_block);
                break;
            }
            EXPECT_EQ(eth_a.on_rx(nif_a, std::move(rx.value())), charon::core::error::ok);
        }
    }
    EXPECT_EQ(total_frames_moved, 4U);

    EXPECT_EQ(server.received, 1U);
    EXPECT_EQ(server.last_err, charon::core::error::ok);
    EXPECT_EQ(client_rx.count, 1U);
    EXPECT_EQ(client_rx.src_ip, ip_b);
    EXPECT_EQ(client_rx.dst_ip, ip_a);
    EXPECT_EQ(client_rx.src_port, 7000U);
    EXPECT_EQ(client_rx.dst_port, client_port.value());
    ASSERT_EQ(client_rx.payload_len, msg.size());
    EXPECT_TRUE(std::equal(msg.begin(), msg.end(), client_rx.last_payload.begin()));

    // Zero-copy empty datagram via send_buffer().
    charon::core::result<charon::core::packet_lease> empty_buf = pool_a.acquire(48U);
    ASSERT_TRUE(empty_buf.has_value());
    ASSERT_EQ(
        udp_a.send_buffer(nif_a, {client_port.value(), ip_b, 7000U}, std::move(empty_buf.value())),
        charon::core::error::ok);
    const size_t moved1 = charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b);
    EXPECT_EQ(moved1, 1U);
    charon::core::result<charon::core::packet_lease> rx_b = nif_b.poll_rx();
    ASSERT_TRUE(rx_b.has_value());
    EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx_b.value())), charon::core::error::ok);
    const size_t moved2 = charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a);
    EXPECT_EQ(moved2, 1U);
    charon::core::result<charon::core::packet_lease> rx_a = nif_a.poll_rx();
    ASSERT_TRUE(rx_a.has_value());
    EXPECT_EQ(eth_a.on_rx(nif_a, std::move(rx_a.value())), charon::core::error::ok);

    EXPECT_EQ(client_rx.count, 2U);
    EXPECT_EQ(client_rx.payload_len, 0U);
    EXPECT_EQ(pool_a.available(), 8U);
    EXPECT_EQ(pool_b.available(), 8U);
}

TEST(udp_layer, endpoint_table_precedence_and_error_paths)
{
    const std::array<uint8_t, 6> mac = {0x02U, 0x30U, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address local_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    failing_entropy bad_rng;
    charon::pal::mock::mock_frame_driver<8U> drv(mac);
    charon::core::packet_pool<256U, 4U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({local_ip, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    charon::udp::udp_layer udp({ipv4, &bad_rng});

    datagram_recorder wild_rec;
    datagram_recorder exact_rec;

    // Bind wildcard and exact-IP on the same port: exact-IP takes precedence for unicast.
    ASSERT_TRUE(udp.bind({5000U, charon::netif::ipv4_address::any(), wild_rec}).has_value());
    ASSERT_EQ(udp.bind({5000U, charon::netif::ipv4_address::any(), wild_rec}).err(),
              charon::core::error::already_exists);
    ASSERT_TRUE(udp.bind({5000U, local_ip, exact_rec}).has_value());

    charon::ipv4::header ip_hdr{};
    ip_hdr.src = peer_ip;
    ip_hdr.dst = local_ip;
    ip_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::udp);

    // Unicast to local_ip:5000 with trailing bytes beyond UDP length exercises trim(hdr.length).
    charon::core::result<charon::core::packet_lease> p1 = pool.acquire(0U);
    ASSERT_TRUE(p1.has_value());
    charon::core::result<std::span<uint8_t>> s1 = p1.value()->append(14U);
    ASSERT_TRUE(s1.has_value());
    s1.value()[8] = 0xAAU;
    s1.value()[9] = 0xBBU;
    s1.value()[10] = 0xDEU;
    s1.value()[11] = 0xADU;
    s1.value()[12] = 0xBEU;
    s1.value()[13] = 0xEFU;
    ASSERT_EQ(charon::udp::write_segment_header({4000U, 5000U}, {peer_ip, local_ip},
                                                s1.value().first(10U)),
              charon::core::error::ok);
    EXPECT_EQ(udp.on_ipv4_payload(nif, ip_hdr, std::move(p1.value())), charon::core::error::ok);
    EXPECT_EQ(exact_rec.count, 1U);
    EXPECT_EQ(exact_rec.payload_len, 2U);
    EXPECT_EQ(exact_rec.last_payload[0], 0xAAU);
    EXPECT_EQ(exact_rec.last_payload[1], 0xBBU);
    EXPECT_EQ(wild_rec.count, 0U);

    // Broadcast to 255.255.255.255:5000 hits wild_rec.
    charon::ipv4::header bcast_ip = ip_hdr;
    bcast_ip.dst = charon::netif::ipv4_address::broadcast();
    charon::core::result<charon::core::packet_lease> p2 = pool.acquire(0U);
    ASSERT_TRUE(p2.has_value());
    charon::core::result<std::span<uint8_t>> s2 = p2.value()->append(8U);
    ASSERT_TRUE(s2.has_value());
    ASSERT_EQ(
        charon::udp::write_segment_header({4000U, 5000U}, {peer_ip, bcast_ip.dst}, s2.value()),
        charon::core::error::ok);
    EXPECT_EQ(udp.on_ipv4_payload(nif, bcast_ip, std::move(p2.value())), charon::core::error::ok);
    EXPECT_EQ(wild_rec.count, 1U);

    // Unbound port increments rx_no_port and returns ok.
    charon::core::result<charon::core::packet_lease> p3 = pool.acquire(0U);
    ASSERT_TRUE(p3.has_value());
    charon::core::result<std::span<uint8_t>> s3 = p3.value()->append(8U);
    ASSERT_TRUE(s3.has_value());
    ASSERT_EQ(charon::udp::write_segment_header({4000U, 9999U}, {peer_ip, local_ip}, s3.value()),
              charon::core::error::ok);
    EXPECT_EQ(udp.on_ipv4_payload(nif, ip_hdr, std::move(p3.value())), charon::core::error::ok);
    EXPECT_EQ(udp.stats().rx_no_port, 1U);

    // Zero dst_port is rejected as malformed_packet.
    charon::core::result<charon::core::packet_lease> p4 = pool.acquire(0U);
    ASSERT_TRUE(p4.has_value());
    charon::core::result<std::span<uint8_t>> s4 = p4.value()->append(8U);
    ASSERT_TRUE(s4.has_value());
    ASSERT_EQ(charon::udp::write_segment_header({4000U, 0U}, {peer_ip, local_ip}, s4.value()),
              charon::core::error::ok);
    EXPECT_EQ(udp.on_ipv4_payload(nif, ip_hdr, std::move(p4.value())),
              charon::core::error::malformed_packet);
    EXPECT_EQ(udp.stats().rx_malformed, 1U);

    // Bad checksum increments rx_bad_checksum.
    charon::core::result<charon::core::packet_lease> p5 = pool.acquire(0U);
    ASSERT_TRUE(p5.has_value());
    charon::core::result<std::span<uint8_t>> s5 = p5.value()->append(8U);
    ASSERT_TRUE(s5.has_value());
    ASSERT_EQ(charon::udp::write_segment_header({4000U, 5000U}, {peer_ip, local_ip}, s5.value()),
              charon::core::error::ok);
    s5.value()[6] ^= 0xFFU;
    EXPECT_EQ(udp.on_ipv4_payload(nif, ip_hdr, std::move(p5.value())),
              charon::core::error::bad_checksum);
    EXPECT_EQ(udp.stats().rx_bad_checksum, 1U);

    // Fill remaining 6 endpoint slots using failing_entropy: increments entropy_failures and falls
    // back to sequential ephemeral ports starting at k_ephemeral_port_min.
    for (size_t i = 0U; i < 6U; ++i)
    {
        const charon::core::result<uint16_t> p =
            udp.bind({0U, charon::netif::ipv4_address::any(), wild_rec});
        ASSERT_TRUE(p.has_value());
        EXPECT_EQ(p.value(), static_cast<uint16_t>(charon::udp::k_ephemeral_port_min + i));
    }
    EXPECT_EQ(udp.stats().entropy_failures, 6U);
    // Ephemeral bind on a full table fails without calling entropy or advancing the cursor.
    EXPECT_EQ(udp.bind({0U, charon::netif::ipv4_address::any(), wild_rec}).err(),
              charon::core::error::table_full);
    EXPECT_EQ(udp.stats().entropy_failures, 6U);

    // Test unbind error paths: port 0 (invalid_argument), never-bound port (not_found),
    // valid unbind (ok), and duplicate unbind (not_found).
    EXPECT_EQ(udp.unbind(0U), charon::core::error::invalid_argument);
    EXPECT_EQ(udp.unbind(12345U), charon::core::error::not_found);
    EXPECT_EQ(udp.unbind(5000U, local_ip), charon::core::error::ok);
    EXPECT_EQ(udp.unbind(5000U, local_ip), charon::core::error::not_found);

    // Invalid TX params increment tx_errors.
    EXPECT_EQ(udp.send(nif, {0U, peer_ip, 5000U}, {}), charon::core::error::invalid_argument);
    EXPECT_EQ(udp.send(nif, {5000U, peer_ip, 0U}, {}), charon::core::error::invalid_argument);
    EXPECT_EQ(udp.send(nif, {5000U, charon::netif::ipv4_address::any(), 5000U}, {}),
              charon::core::error::invalid_argument);

    // send_buffer with insufficient headroom (< 8 bytes for UDP) fails and increments tx_errors.
    charon::core::result<charon::core::packet_lease> low_hr = pool.acquire(4U);
    ASSERT_TRUE(low_hr.has_value());
    EXPECT_EQ(udp.send_buffer(nif, {5000U, peer_ip, 5001U}, std::move(low_hr.value())),
              charon::core::error::invalid_length);
    EXPECT_EQ(udp.stats().tx_errors, 4U);
}

TEST(udp_layer, endpoint_metadata_single_wildcard_and_unbind_transitions)
{
    const charon::netif::mac_address local_mac{{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x11U}};
    const charon::netif::ipv4_address local_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);

    charon::pal::mock::mock_frame_driver<4U> drv(local_mac.octets);
    charon::pal::mock::mock_clock clk;
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({local_ip,
                                   charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
                                   charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ip({eth, arp});
    charon::udp::udp_layer udp({ip, nullptr});

    const auto send_to_port = [&](const uint16_t dst_port) -> charon::core::error
    {
        charon::core::result<charon::core::packet_lease> pkt = pool.acquire(0U);
        EXPECT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> seg = pkt.value()->append(8U);
        EXPECT_TRUE(seg.has_value());
        EXPECT_EQ(
            charon::udp::write_segment_header({4000U, dst_port}, {peer_ip, local_ip}, seg.value()),
            charon::core::error::ok);
        charon::ipv4::header ip_hdr{};
        ip_hdr.src = peer_ip;
        ip_hdr.dst = local_ip;
        ip_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::udp);
        return udp.on_ipv4_payload(nif, ip_hdr, std::move(pkt.value()));
    };

    // 0 bound endpoints -> immediate rx_no_port.
    EXPECT_EQ(send_to_port(6000U), charon::core::error::ok);
    EXPECT_EQ(udp.stats().rx_no_port, 1U);

    // 1 bound endpoint (single-endpoint O(1) path) -> matches bound port, rejects others.
    datagram_recorder rec_a;
    datagram_recorder rec_b;
    ASSERT_TRUE(udp.bind({6000U, charon::netif::ipv4_address::any(), rec_a}).has_value());
    EXPECT_EQ(send_to_port(6000U), charon::core::error::ok);
    EXPECT_EQ(rec_a.count, 1U);
    EXPECT_EQ(send_to_port(6001U), charon::core::error::ok);
    EXPECT_EQ(udp.stats().rx_no_port, 2U);

    // 2 wildcard-only endpoints (m_exact_ip_count == 0 short-circuit) -> both deliver.
    ASSERT_TRUE(udp.bind({6001U, charon::netif::ipv4_address::any(), rec_b}).has_value());
    EXPECT_EQ(send_to_port(6000U), charon::core::error::ok);
    EXPECT_EQ(send_to_port(6001U), charon::core::error::ok);
    EXPECT_EQ(rec_a.count, 2U);
    EXPECT_EQ(rec_b.count, 1U);

    // Bind an exact-IP endpoint alongside the wildcard on port 6001: exact-IP must win
    // (m_exact_ip_count == 1), then unbind it so m_exact_ip_count returns to 0 and wildcard wins.
    datagram_recorder rec_exact;
    ASSERT_TRUE(udp.bind({6001U, local_ip, rec_exact}).has_value());
    EXPECT_EQ(send_to_port(6001U), charon::core::error::ok);
    EXPECT_EQ(rec_exact.count, 1U);
    EXPECT_EQ(rec_b.count, 1U);
    ASSERT_EQ(udp.unbind(6001U, local_ip), charon::core::error::ok);
    EXPECT_EQ(send_to_port(6001U), charon::core::error::ok);
    EXPECT_EQ(rec_exact.count, 1U);
    EXPECT_EQ(rec_b.count, 2U);

    // Unbind first slot (index 0): remaining endpoint is at index 1 -> single-endpoint O(1)
    // path must track index 1 cleanly!
    ASSERT_EQ(udp.unbind(6000U), charon::core::error::ok);
    EXPECT_EQ(send_to_port(6000U), charon::core::error::ok);
    EXPECT_EQ(rec_a.count, 2U);
    EXPECT_EQ(udp.stats().rx_no_port, 3U);
    EXPECT_EQ(send_to_port(6001U), charon::core::error::ok);
    EXPECT_EQ(rec_b.count, 3U);

    // Unbind last remaining endpoint -> back to 0 bound endpoints.
    EXPECT_EQ(udp.bound_count(), 1U);
    ASSERT_EQ(udp.unbind(6001U), charon::core::error::ok);
    EXPECT_EQ(udp.bound_count(), 0U);
    EXPECT_EQ(send_to_port(6001U), charon::core::error::ok);
    EXPECT_EQ(rec_b.count, 3U);
    EXPECT_EQ(udp.stats().rx_no_port, 4U);
}
