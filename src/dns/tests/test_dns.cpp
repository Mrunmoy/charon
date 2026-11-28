// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/dns/dns_resolver.hpp"
#include "charon/dns/packet.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/udp/udp_layer.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

namespace
{

class dns_result_recorder final : public charon::dns::resolve_observer
{
public:
    void on_dns_result(const std::string_view hostname,
                       const charon::dns::resolve_result& result) noexcept override
    {
        ++count;
        last_len = std::min(hostname.size(), last_host.size());
        std::copy_n(hostname.begin(), last_len, last_host.begin());
        last_result = result;
    }

    size_t count{0};
    std::array<char, 64> last_host{};
    size_t last_len{0};
    charon::dns::resolve_result last_result{};
};

// Minimal RFC 1035 mock DNS server over charon::udp for virtual-wire integration tests.
class mock_dns_server final : public charon::udp::datagram_observer
{
public:
    mock_dns_server(charon::udp::udp_layer& udp,
                    const charon::netif::ipv4_address answer_ip) noexcept
        : m_udp(udp)
        , m_answer_ip(answer_ip)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        ++rx_queries;
        if (silent || payload.size() < charon::dns::k_header_size)
        {
            return;
        }
        const uint16_t id = charon::core::load_be16(payload.subspan<0U, 2U>());
        std::array<char, charon::dns::k_max_name_len> qname{};
        size_t qname_len = 0U;
        const charon::core::result<size_t> qend =
            charon::dns::decode_name(payload, charon::dns::k_header_size, qname, qname_len);
        if (!qend || qend.value() + 4U > payload.size())
        {
            return;
        }
        const std::string_view host(qname.data(), qname_len);

        std::array<uint8_t, 512> resp{};
        const uint16_t send_id = spoof_bad_id ? static_cast<uint16_t>(id ^ 0xFFFFU) : id;
        charon::core::store_be16(std::span<uint8_t>(resp).subspan<0U, 2U>(), send_id);

        const bool is_known = charon::dns::names_equal_ci(host, "example.com");
        const uint16_t flags = is_known ? 0x8180U : 0x8183U; // QR=1, RD=1, RA=1, NOERROR / NXDOMAIN
        charon::core::store_be16(std::span<uint8_t>(resp).subspan<2U, 2U>(), flags);
        charon::core::store_be16(std::span<uint8_t>(resp).subspan<4U, 2U>(), 1U); // QDCOUNT
        charon::core::store_be16(std::span<uint8_t>(resp).subspan<6U, 2U>(),
                                 is_known ? 1U : 0U); // ANCOUNT

        // Echo question section verbatim.
        const size_t qsec_len = (qend.value() + 4U) - charon::dns::k_header_size;
        std::copy_n(payload.begin() + static_cast<std::ptrdiff_t>(charon::dns::k_header_size),
                    qsec_len,
                    resp.begin() + static_cast<std::ptrdiff_t>(charon::dns::k_header_size));
        size_t pos = charon::dns::k_header_size + qsec_len;

        if (is_known)
        {
            // Compressed pointer to QNAME at offset 12 (0xC00C).
            resp[pos++] = 0xC0U;
            resp[pos++] = 0x0CU;
            charon::core::store_be16(std::span<uint8_t>(resp).subspan(pos, 2U).first<2U>(),
                                     static_cast<uint16_t>(charon::dns::qtype::a));
            pos += 2U;
            charon::core::store_be16(std::span<uint8_t>(resp).subspan(pos, 2U).first<2U>(),
                                     static_cast<uint16_t>(charon::dns::qclass::in));
            pos += 2U;
            charon::core::store_be32(std::span<uint8_t>(resp).subspan(pos, 4U).first<4U>(), 120U);
            pos += 4U;
            charon::core::store_be16(std::span<uint8_t>(resp).subspan(pos, 2U).first<2U>(), 4U);
            pos += 2U;
            charon::core::store_be32(std::span<uint8_t>(resp).subspan(pos, 4U).first<4U>(),
                                     m_answer_ip.value);
            pos += 4U;
        }

        const charon::core::error err =
            m_udp.send(info.nif, {charon::dns::k_dns_port, info.src_ip, info.src_port},
                       std::span<const uint8_t>(resp).first(pos));
        EXPECT_EQ(err, charon::core::error::ok);
    }

    bool silent{false};
    bool spoof_bad_id{false};
    size_t rx_queries{0};

private:
    charon::udp::udp_layer& m_udp;
    charon::netif::ipv4_address m_answer_ip;
};

void pump_wire(charon::pal::mock::mock_frame_driver<16U>& drv_a,
               charon::netif::network_interface& nif_a, charon::eth::ethernet_layer& eth_a,
               charon::pal::mock::mock_frame_driver<16U>& drv_b,
               charon::netif::network_interface& nif_b, charon::eth::ethernet_layer& eth_b)
{
    for (int round = 0; round < 4; ++round)
    {
        const size_t ab = charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b);
        if (ab > 0U)
        {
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
        }

        const size_t ba = charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a);
        if (ba > 0U)
        {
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
    }
}

} // namespace

TEST(dns_packet, name_codec_compression_loop_guard_and_cname_chain)
{
    // RFC 4343 case-insensitive comparison with optional trailing dot.
    EXPECT_TRUE(charon::dns::names_equal_ci("Example.COM", "example.com."));
    EXPECT_FALSE(charon::dns::names_equal_ci("a.example.com", "b.example.com"));

    // Encode / decode round-trip.
    std::array<uint8_t, 64> wire{};
    const charon::core::result<size_t> wlen = charon::dns::encode_name("api.example.com.", wire);
    ASSERT_TRUE(wlen.has_value());
    EXPECT_EQ(wlen.value(), 17U);

    std::array<char, charon::dns::k_max_name_len> decoded{};
    size_t dlen = 0U;
    const charon::core::result<size_t> next = charon::dns::decode_name(
        std::span<const uint8_t>(wire).first(wlen.value()), 0U, decoded, dlen);
    ASSERT_TRUE(next.has_value());
    EXPECT_EQ(next.value(), 17U);
    EXPECT_EQ(std::string_view(decoded.data(), dlen), "api.example.com");

    // Invalid names rejected.
    EXPECT_EQ(charon::dns::encode_name("", wire).err(), charon::core::error::invalid_argument);
    EXPECT_EQ(charon::dns::encode_name("a..b", wire).err(), charon::core::error::invalid_argument);

    // Security: self-referential compression pointer and 2-node loop rejected.
    const std::array<uint8_t, 4> self_loop = {0xC0U, 0x00U, 0x00U, 0x00U};
    EXPECT_EQ(charon::dns::decode_name(self_loop, 0U, decoded, dlen).err(),
              charon::core::error::malformed_packet);
    const std::array<uint8_t, 4> two_loop = {0xC0U, 0x02U, 0xC0U, 0x00U};
    EXPECT_EQ(charon::dns::decode_name(two_loop, 0U, decoded, dlen).err(),
              charon::core::error::malformed_packet);
    const std::array<uint8_t, 4> reserved_bits = {0x40U, 0x01U, 'a', 0x00U};
    EXPECT_EQ(charon::dns::decode_name(reserved_bits, 0U, decoded, dlen).err(),
              charon::core::error::malformed_packet);

    // write_query with EDNS0 OPT pseudo-RR.
    std::array<uint8_t, charon::dns::k_max_query_size> qbuf{};
    const charon::core::result<size_t> qlen =
        charon::dns::write_query({.id = 0xBEEFU,
                                  .hostname = "example.com",
                                  .type = charon::dns::qtype::a,
                                  .include_edns0 = true},
                                 qbuf);
    ASSERT_TRUE(qlen.has_value());
    EXPECT_EQ(charon::core::load_be16(std::span<const uint8_t>(qbuf).subspan<0U, 2U>()), 0xBEEFU);
    EXPECT_EQ(charon::core::load_be16(std::span<const uint8_t>(qbuf).subspan<10U, 2U>()), 1U);

    // parse_response with CNAME -> A chain + RFC 2181 MSB-set TTL sanitized to 0.
    // Question: www.ex.co (offset 12); Answer 1: CNAME -> ex.co (offset 16); Answer 2:
    // A 93.184.216.34.
    const std::array<uint8_t, 61> cname_resp = {
        0x12U,
        0x34U, // ID
        0x81U,
        0x80U, // QR=1, RD=1, RA=1, NOERROR
        0x00U,
        0x01U, // QDCOUNT=1
        0x00U,
        0x02U, // ANCOUNT=2
        0x00U,
        0x00U, // NSCOUNT=0
        0x00U,
        0x00U, // ARCOUNT=0
        // Offset 12: 3 "www" 2 "ex" 2 "co" 0 (11 bytes) + QTYPE=A + QCLASS=IN
        3U,
        'w',
        'w',
        'w',
        2U,
        'e',
        'x',
        2U,
        'c',
        'o',
        0U,
        0x00U,
        0x01U,
        0x00U,
        0x01U,
        // Answer 1: NAME=ptr(12), TYPE=CNAME(5), CLASS=IN(1), TTL=300, RDLEN=2, RDATA=ptr(16)
        0xC0U,
        0x0CU,
        0x00U,
        0x05U,
        0x00U,
        0x01U,
        0x00U,
        0x00U,
        0x01U,
        0x2CU,
        0x00U,
        0x02U,
        0xC0U,
        0x10U,
        // Answer 2: NAME=ptr(16), TYPE=A(1), CLASS=IN(1), TTL=0x80000005 (MSB set -> 0), RDLEN=4
        0xC0U,
        0x10U,
        0x00U,
        0x01U,
        0x00U,
        0x01U,
        0x80U,
        0x00U,
        0x00U,
        0x05U,
        0x00U,
        0x04U,
        93U,
        184U,
        216U,
        34U,
        // Trailing padding byte to make 61 (not read)
        0x00U,
    };
    const charon::core::result<charon::dns::parsed_response> parsed =
        charon::dns::parse_response(std::span<const uint8_t>(cname_resp).first(60U));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().id, 0x1234U);
    EXPECT_EQ(parsed.value().question_name(), "www.ex.co");
    ASSERT_EQ(parsed.value().address_count, 1U);
    EXPECT_EQ(parsed.value().addresses[0],
              charon::netif::ipv4_address::from_octets(93U, 184U, 216U, 34U));
    EXPECT_EQ(parsed.value().min_ttl_s, 0U);
}

TEST(dns_resolver, end_to_end_query_positive_and_negative_cache_over_wire)
{
    const std::array<uint8_t, 6> mac_c = {0x02U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_s = {0x02U, 0xD2U, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address ip_c =
        charon::netif::ipv4_address::from_octets(10U, 10U, 0U, 2U);
    const charon::netif::ipv4_address ip_s =
        charon::netif::ipv4_address::from_octets(10U, 10U, 0U, 1U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    const charon::netif::ipv4_address expected_ip =
        charon::netif::ipv4_address::from_octets(93U, 184U, 216U, 34U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_entropy rng(0x55AA1234U);
    charon::pal::mock::mock_frame_driver<16U> drv_c(mac_c);
    charon::pal::mock::mock_frame_driver<16U> drv_s(mac_s);
    charon::core::packet_pool<1600U, 8U, 64U> pool_c;
    charon::core::packet_pool<1600U, 8U, 64U> pool_s;
    charon::core::event_bus<4U, 16U> bus_c;
    charon::core::event_bus<4U, 16U> bus_s;

    charon::netif::network_interface nif_c(0U, {drv_c, pool_c, bus_c});
    charon::netif::network_interface nif_s(1U, {drv_s, pool_s, bus_s});
    ASSERT_EQ(nif_c.set_ipv4_config({ip_c, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    ASSERT_EQ(nif_s.set_ipv4_config({ip_s, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_c;
    charon::eth::ethernet_layer eth_s;
    charon::arp::arp_layer arp_c({eth_c, bus_c, clk});
    charon::arp::arp_layer arp_s({eth_s, bus_s, clk});
    charon::ipv4::ipv4_layer ipv4_c({eth_c, arp_c});
    charon::ipv4::ipv4_layer ipv4_s({eth_s, arp_s});
    charon::udp::udp_layer udp_c({ipv4_c, &rng});
    charon::udp::udp_layer udp_s({ipv4_s, nullptr});

    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::arp, arp_c), charon::core::error::ok);
    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::ipv4, ipv4_c),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_c.register_handler(charon::ipv4::protocol::udp, udp_c), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::arp, arp_s), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::ipv4, ipv4_s),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_s.register_handler(charon::ipv4::protocol::udp, udp_s), charon::core::error::ok);

    mock_dns_server server(udp_s, expected_ip);
    ASSERT_TRUE(udp_s.bind({charon::dns::k_dns_port, charon::netif::ipv4_address::any(), server})
                    .has_value());

    charon::dns::dns_resolver resolver({udp_c, clk, &rng});
    const std::array<charon::netif::ipv4_address, 1> servers = {ip_s};
    ASSERT_EQ(resolver.set_servers(servers), charon::core::error::ok);

    // 1. Live A-record query over virtual wire.
    dns_result_recorder rec;
    ASSERT_EQ(resolver.resolve_a(nif_c, "example.com", rec), charon::core::error::ok);
    EXPECT_EQ(resolver.pending_count(), 1U);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);

    EXPECT_EQ(resolver.pending_count(), 0U);
    EXPECT_EQ(rec.count, 1U);
    EXPECT_EQ(rec.last_result.status, charon::core::error::ok);
    EXPECT_FALSE(rec.last_result.from_cache);
    ASSERT_EQ(rec.last_result.address_count, 1U);
    EXPECT_EQ(rec.last_result.addresses[0], expected_ip);
    EXPECT_EQ(server.rx_queries, 1U);

    // 2. RFC 4343 case-insensitive positive cache hit (0 wire frames).
    ASSERT_EQ(resolver.resolve_a(nif_c, "EXAMPLE.COM.", rec), charon::core::error::ok);
    EXPECT_EQ(rec.count, 2U);
    EXPECT_TRUE(rec.last_result.from_cache);
    EXPECT_EQ(rec.last_result.addresses[0], expected_ip);
    EXPECT_EQ(resolver.stats().cache_hits, 1U);
    EXPECT_EQ(server.rx_queries, 1U);

    // 3. NXDOMAIN query + RFC 2308 negative cache hit.
    ASSERT_EQ(resolver.resolve_a(nif_c, "missing.example", rec), charon::core::error::ok);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(rec.count, 3U);
    EXPECT_EQ(rec.last_result.status, charon::core::error::not_found);
    EXPECT_EQ(rec.last_result.dns_rcode, charon::dns::rcode::name_error);
    EXPECT_FALSE(rec.last_result.from_cache);

    ASSERT_EQ(resolver.resolve_a(nif_c, "MISSING.EXAMPLE", rec), charon::core::error::ok);
    EXPECT_EQ(rec.count, 4U);
    EXPECT_TRUE(rec.last_result.from_cache);
    EXPECT_EQ(rec.last_result.status, charon::core::error::not_found);
    EXPECT_EQ(resolver.stats().negative_cache_hits, 1U);
    EXPECT_EQ(server.rx_queries, 2U);

    // 4. Advance clock past 120 s TTL -> cache entry expires and queries wire again.
    clk.advance_ms(121000U);
    ASSERT_EQ(resolver.resolve_a(nif_c, "example.com", rec), charon::core::error::ok);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(server.rx_queries, 3U);
    EXPECT_FALSE(rec.last_result.from_cache);
    EXPECT_EQ(pool_c.available(), 8U);
    EXPECT_EQ(pool_s.available(), 8U);
}

TEST(dns_resolver, retries_timeout_anti_spoofing_and_validation)
{
    const std::array<uint8_t, 6> mac_c = {0x02U, 0xD1U, 0x00U, 0x00U, 0x00U, 0x03U};
    const std::array<uint8_t, 6> mac_s = {0x02U, 0xD2U, 0x00U, 0x00U, 0x00U, 0x04U};
    const charon::netif::ipv4_address ip_c =
        charon::netif::ipv4_address::from_octets(10U, 11U, 0U, 2U);
    const charon::netif::ipv4_address ip_s =
        charon::netif::ipv4_address::from_octets(10U, 11U, 0U, 1U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<16U> drv_c(mac_c);
    charon::pal::mock::mock_frame_driver<16U> drv_s(mac_s);
    charon::core::packet_pool<1600U, 8U, 64U> pool_c;
    charon::core::packet_pool<1600U, 8U, 64U> pool_s;
    charon::core::event_bus<4U, 16U> bus_c;
    charon::core::event_bus<4U, 16U> bus_s;

    charon::netif::network_interface nif_c(0U, {drv_c, pool_c, bus_c});
    charon::netif::network_interface nif_s(1U, {drv_s, pool_s, bus_s});
    ASSERT_EQ(nif_c.set_ipv4_config({ip_c, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    ASSERT_EQ(nif_s.set_ipv4_config({ip_s, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_c;
    charon::eth::ethernet_layer eth_s;
    charon::arp::arp_layer arp_c({eth_c, bus_c, clk});
    charon::arp::arp_layer arp_s({eth_s, bus_s, clk});
    charon::ipv4::ipv4_layer ipv4_c({eth_c, arp_c});
    charon::ipv4::ipv4_layer ipv4_s({eth_s, arp_s});
    charon::udp::udp_layer udp_c({ipv4_c, nullptr});
    charon::udp::udp_layer udp_s({ipv4_s, nullptr});

    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::arp, arp_c), charon::core::error::ok);
    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::ipv4, ipv4_c),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_c.register_handler(charon::ipv4::protocol::udp, udp_c), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::arp, arp_s), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::ipv4, ipv4_s),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_s.register_handler(charon::ipv4::protocol::udp, udp_s), charon::core::error::ok);

    mock_dns_server server(udp_s, charon::netif::ipv4_address::from_octets(1U, 2U, 3U, 4U));
    ASSERT_TRUE(udp_s.bind({charon::dns::k_dns_port, charon::netif::ipv4_address::any(), server})
                    .has_value());

    charon::dns::dns_resolver resolver({udp_c, clk, nullptr});
    dns_result_recorder rec;

    // Unreachable before servers are configured; invalid servers rejected.
    EXPECT_EQ(resolver.resolve_a(nif_c, "example.com", rec), charon::core::error::unreachable);
    const std::array<charon::netif::ipv4_address, 1> bad_srv = {charon::netif::ipv4_address::any()};
    EXPECT_EQ(resolver.set_servers(bad_srv), charon::core::error::invalid_argument);

    const std::array<charon::netif::ipv4_address, 1> good_srv = {ip_s};
    ASSERT_EQ(resolver.set_servers(good_srv), charon::core::error::ok);

    // Spoofed TXID response is rejected (rx_unmatched) and query stays pending.
    server.spoof_bad_id = true;
    ASSERT_EQ(resolver.resolve_a(nif_c, "example.com", rec), charon::core::error::ok);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(resolver.stats().rx_unmatched, 1U);
    EXPECT_EQ(resolver.pending_count(), 1U);
    EXPECT_EQ(rec.count, 0U);

    // Silence server and advance through 2 retries + final timeout (3 attempts total).
    server.silent = true;
    clk.advance_ms(2000U);
    ASSERT_EQ(resolver.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(resolver.stats().queries_retried, 1U);
    clk.advance_ms(2000U);
    ASSERT_EQ(resolver.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(resolver.stats().queries_retried, 2U);
    clk.advance_ms(2000U);
    ASSERT_EQ(resolver.service(nif_c), charon::core::error::ok);

    EXPECT_EQ(resolver.stats().queries_timed_out, 1U);
    EXPECT_EQ(resolver.pending_count(), 0U);
    EXPECT_EQ(rec.count, 1U);
    EXPECT_EQ(rec.last_result.status, charon::core::error::timeout);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(pool_c.available(), 8U);
    EXPECT_EQ(pool_s.available(), 8U);
}
