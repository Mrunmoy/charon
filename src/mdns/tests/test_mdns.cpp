// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/dns/packet.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/mdns/mdns_responder.hpp"
#include "charon/mdns/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/udp/udp_layer.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_node_a_mac = {0x02U, 0x77U, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_node_b_mac = {0x02U, 0x77U, 0x00U, 0x00U, 0x00U, 0x02U};

struct mdns_node
{
    charon::pal::mock::mock_clock& clk;
    charon::pal::mock::mock_frame_driver<32U> drv;
    charon::core::packet_pool<1600U, 32U, 64U> pool;
    charon::core::event_bus<8U, 16U> bus;
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::igmp::igmp_layer igmp;
    charon::udp::udp_layer udp;

    mdns_node(charon::pal::mock::mock_clock& clock_ref, const std::array<uint8_t, 6> mac,
              const charon::netif::ipv4_address ip)
        : clk(clock_ref)
        , drv(mac)
        , nif(0U, {drv, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , igmp({ipv4, clk, nullptr})
        , udp({ipv4, nullptr})
    {
        const charon::netif::ipv4_address mask =
            charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
        EXPECT_EQ(nif.set_ipv4_config({ip, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp), charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4),
                  charon::core::error::ok);
        EXPECT_EQ(ipv4.register_handler(charon::ipv4::protocol::igmp, igmp),
                  charon::core::error::ok);
        EXPECT_EQ(ipv4.register_handler(charon::ipv4::protocol::udp, udp), charon::core::error::ok);
        ipv4.set_multicast_filter(&igmp);
    }
};

struct mdns_wire
{
    charon::pal::mock::mock_clock clk{1000U};
    charon::netif::ipv4_address ip_a = charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 10U);
    charon::netif::ipv4_address ip_b = charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 20U);
    mdns_node a{clk, k_node_a_mac, ip_a};
    mdns_node b{clk, k_node_b_mac, ip_b};

    void pump(const size_t max_rounds = 16U)
    {
        for (size_t round = 0U; round < max_rounds; ++round)
        {
            bool moved = false;
            charon::pal::mock::captured_frame f{};
            while (a.drv.pop_tx(f))
            {
                moved = true;
                EXPECT_EQ(b.drv.inject_rx(f.span()), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = b.nif.poll_rx();
                ASSERT_TRUE(rx.has_value());
                const charon::core::error rx_err = b.eth.on_rx(b.nif, std::move(rx.value()));
                EXPECT_EQ(rx_err, charon::core::error::ok);
            }
            while (b.drv.pop_tx(f))
            {
                moved = true;
                EXPECT_EQ(a.drv.inject_rx(f.span()), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = a.nif.poll_rx();
                ASSERT_TRUE(rx.has_value());
                const charon::core::error rx_err = a.eth.on_rx(a.nif, std::move(rx.value()));
                EXPECT_EQ(rx_err, charon::core::error::ok);
            }
            if (!moved)
            {
                break;
            }
        }
    }

    void prime_arp()
    {
        const std::array<uint8_t, 1U> dummy = {0U};
        const charon::core::error err = a.udp.send(a.nif, {9999U, ip_b, 9999U}, dummy);
        EXPECT_TRUE(err == charon::core::error::ok || err == charon::core::error::would_block);
        pump();
    }
};

class record_collector final : public charon::mdns::mdns_observer
{
public:
    std::vector<charon::mdns::resource_record> records{};

    void on_mdns_record(const charon::mdns::resource_record& rr) noexcept override
    {
        records.push_back(rr);
    }
};

class raw_udp_capture final : public charon::udp::datagram_observer
{
public:
    std::vector<std::vector<uint8_t>> datagrams{};

    void on_udp_datagram(const charon::udp::datagram_info& /*info*/,
                         const std::span<const uint8_t> payload) noexcept override
    {
        datagrams.emplace_back(payload.begin(), payload.end());
    }
};

} // namespace

TEST(mdns_packet, query_and_rr_a_ptr_srv_txt_round_trip)
{
    std::array<uint8_t, charon::mdns::k_max_packet_size> buf{};

    // 1. Query with QU bit set.
    const charon::core::result<size_t> qlen =
        charon::mdns::write_query("sensor.local", charon::mdns::rr_type::a, true, buf);
    ASSERT_TRUE(qlen.has_value());

    const charon::core::result<charon::mdns::message_header> qhdr =
        charon::mdns::parse_header(std::span<const uint8_t>(buf.data(), qlen.value()));
    ASSERT_TRUE(qhdr.has_value());
    EXPECT_FALSE(qhdr.value().is_response);
    EXPECT_EQ(qhdr.value().qdcount, 1U);

    size_t qoff = charon::dns::k_header_size;
    charon::mdns::question q{};
    ASSERT_EQ(
        charon::mdns::parse_question(std::span<const uint8_t>(buf.data(), qlen.value()), qoff, q),
        charon::core::error::ok);
    EXPECT_EQ(q.qname(), "sensor.local");
    EXPECT_EQ(q.qtype, static_cast<uint16_t>(charon::mdns::rr_type::a));
    EXPECT_EQ(q.qclass, charon::mdns::k_class_in);
    EXPECT_TRUE(q.unicast_response);
    EXPECT_EQ(qoff, qlen.value());

    // 2. Non-zero OPCODE or RCODE must be rejected per RFC 6762 Section 18.3.
    std::array<uint8_t, 12U> bad_hdr{};
    bad_hdr[2] = 0x08U; // OPCODE = 1
    EXPECT_EQ(charon::mdns::parse_header(bad_hdr).err(), charon::core::error::malformed_packet);
    bad_hdr[2] = 0x00U;
    bad_hdr[3] = 0x03U; // RCODE = NXDOMAIN
    EXPECT_EQ(charon::mdns::parse_header(bad_hdr).err(), charon::core::error::malformed_packet);

    // 3. Response containing A, PTR, SRV, and TXT (including empty RFC 6763 Section 6.1 TXT).
    charon::mdns::rr_writer writer{buf, charon::dns::k_header_size};
    const charon::netif::ipv4_address addr =
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 42U);
    ASSERT_EQ(charon::mdns::append_a_record({"sensor.local", 120U, true}, addr, writer),
              charon::core::error::ok);
    ASSERT_EQ(charon::mdns::append_ptr_record({"_http._tcp.local", 4500U, false},
                                              "node1._http._tcp.local", writer),
              charon::core::error::ok);
    ASSERT_EQ(charon::mdns::append_srv_record({"node1._http._tcp.local", 120U, true},
                                              {0U, 0U, 8080U, "sensor.local"}, writer),
              charon::core::error::ok);
    ASSERT_EQ(charon::mdns::append_txt_record({"node1._http._tcp.local", 4500U, true}, {}, writer),
              charon::core::error::ok);
    ASSERT_EQ(charon::mdns::write_header({0U, true, true, 0U, 4U, 0U, 0U}, buf),
              charon::core::error::ok);

    const std::span<const uint8_t> pkt(buf.data(), writer.offset);
    size_t roff = charon::dns::k_header_size;

    charon::mdns::resource_record rr_a{};
    ASSERT_EQ(charon::mdns::parse_record(pkt, roff, rr_a), charon::core::error::ok);
    EXPECT_EQ(rr_a.owner_name(), "sensor.local");
    EXPECT_EQ(rr_a.a_addr, addr);
    EXPECT_TRUE(rr_a.cache_flush);
    EXPECT_EQ(rr_a.ttl_s, 120U);

    charon::mdns::resource_record rr_ptr{};
    ASSERT_EQ(charon::mdns::parse_record(pkt, roff, rr_ptr), charon::core::error::ok);
    EXPECT_EQ(rr_ptr.owner_name(), "_http._tcp.local");
    EXPECT_EQ(rr_ptr.ptr_target(), "node1._http._tcp.local");

    charon::mdns::resource_record rr_srv{};
    ASSERT_EQ(charon::mdns::parse_record(pkt, roff, rr_srv), charon::core::error::ok);
    EXPECT_EQ(rr_srv.srv.port, 8080U);
    EXPECT_EQ(rr_srv.srv.target_name(), "sensor.local");

    charon::mdns::resource_record rr_txt{};
    ASSERT_EQ(charon::mdns::parse_record(pkt, roff, rr_txt), charon::core::error::ok);
    ASSERT_EQ(rr_txt.txt_bytes().size(), 1U);
    EXPECT_EQ(rr_txt.txt_bytes()[0], 0x00U);
    EXPECT_EQ(roff, writer.offset);
}

TEST(mdns_packet, malformed_rr_compression_loop_srv_short_and_oversized_txt_skip)
{
    // 1. Compression pointer self-loop must be rejected as malformed_packet.
    const std::array<uint8_t, 14U> loop_pkt = {
        0x00U, 0x00U, 0x84U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0xC0U, 0x0CU,
    };
    size_t off = 12U;
    charon::mdns::resource_record rr{};
    EXPECT_EQ(charon::mdns::parse_record(loop_pkt, off, rr), charon::core::error::malformed_packet);

    // 2. Truncated RR (rdlength claims 20 bytes past end of packet).
    const std::array<uint8_t, 25U> trunc_rr = {
        0x00U, 0x00U, 0x84U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        'a',   0x00U, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x78U, 0x00U, 0x14U,
    };
    off = 12U;
    EXPECT_EQ(charon::mdns::parse_record(trunc_rr, off, rr), charon::core::error::malformed_packet);

    // 3. SRV with rdlength < 7 must be rejected.
    const std::array<uint8_t, 30U> short_srv = {
        0x00U, 0x00U, 0x84U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x01U, 'a',   0x00U, 0x00U, 0x21U, 0x00U, 0x01U, 0x00U,
        0x00U, 0x00U, 0x78U, 0x00U, 0x05U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
    };
    off = 12U;
    EXPECT_EQ(charon::mdns::parse_record(short_srv, off, rr),
              charon::core::error::malformed_packet);

    // 4. Oversized TXT record (> k_max_txt_len) sets truncated=true and still parses following A.
    std::vector<uint8_t> pkt(12U, 0U);
    ASSERT_EQ(charon::mdns::write_header({0U, true, true, 0U, 2U, 0U, 0U}, pkt),
              charon::core::error::ok);
    // Append TXT RR with rdlength = 160 (> 128).
    pkt.insert(pkt.end(),
               {1U, 't', 0U, 0x00U, 0x10U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x78U, 0x00U, 160U});
    pkt.insert(pkt.end(), 160U, static_cast<uint8_t>('z'));
    // Append valid A RR immediately after.
    const size_t a_start = pkt.size();
    pkt.resize(a_start + 64U, 0U);
    charon::mdns::rr_writer w{pkt, a_start};
    const charon::netif::ipv4_address expected_ip =
        charon::netif::ipv4_address::from_octets(10U, 1U, 2U, 3U);
    ASSERT_EQ(charon::mdns::append_a_record({"ok.local", 120U, true}, expected_ip, w),
              charon::core::error::ok);
    pkt.resize(w.offset);

    off = 12U;
    ASSERT_EQ(charon::mdns::parse_record(pkt, off, rr), charon::core::error::ok);
    EXPECT_TRUE(rr.truncated);
    EXPECT_EQ(rr.txt_bytes().size(), charon::mdns::k_max_txt_len);

    ASSERT_EQ(charon::mdns::parse_record(pkt, off, rr), charon::core::error::ok);
    EXPECT_FALSE(rr.truncated);
    EXPECT_EQ(rr.owner_name(), "ok.local");
    EXPECT_EQ(rr.a_addr, expected_ip);
}

TEST(mdns_responder, two_peer_hostname_a_query_and_dnssd_discovery_over_multicast)
{
    mdns_wire wire;
    record_collector collector;

    charon::mdns::mdns_responder responder_a({wire.a.udp, &wire.a.igmp, nullptr});
    charon::mdns::mdns_responder querier_b({wire.b.udp, &wire.b.igmp, &collector});

    const std::array<uint8_t, 10U> txt_kv = {9U, 'p', 'a', 't', 'h', '=', '/', 'a', 'p', 'i'};
    ASSERT_EQ(responder_a.register_service({"charon-web", "_http._tcp.local", 8080U, txt_kv}),
              charon::core::error::ok);
    ASSERT_EQ(responder_a.start(wire.a.nif, "sensor.local"), charon::core::error::ok);
    ASSERT_EQ(querier_b.start(wire.b.nif, "browser.local"), charon::core::error::ok);
    wire.pump();

    EXPECT_TRUE(wire.a.igmp.is_member(wire.a.nif.id(), charon::mdns::k_mdns_group));
    EXPECT_TRUE(wire.b.igmp.is_member(wire.b.nif.id(), charon::mdns::k_mdns_group));

    // 1. Peer B queries sensor.local (A) over 224.0.0.251:5353.
    ASSERT_EQ(querier_b.query("SENSOR.LOCAL", charon::mdns::rr_type::a), charon::core::error::ok);
    wire.pump();

    ASSERT_EQ(collector.records.size(), 1U);
    EXPECT_EQ(collector.records[0].owner_name(), "sensor.local");
    EXPECT_EQ(collector.records[0].a_addr, wire.ip_a);
    EXPECT_EQ(responder_a.stats().tx_responses, 1U);

    // 2. Peer B browses _http._tcp.local (PTR) and receives PTR (Answer) + SRV/TXT/A (Additional).
    collector.records.clear();
    ASSERT_EQ(querier_b.query("_http._tcp.local", charon::mdns::rr_type::ptr),
              charon::core::error::ok);
    wire.pump();

    ASSERT_EQ(collector.records.size(), 4U);
    EXPECT_EQ(collector.records[0].type, static_cast<uint16_t>(charon::mdns::rr_type::ptr));
    EXPECT_EQ(collector.records[0].ptr_target(), "charon-web._http._tcp.local");
    EXPECT_EQ(collector.records[1].type, static_cast<uint16_t>(charon::mdns::rr_type::srv));
    EXPECT_EQ(collector.records[1].srv.port, 8080U);
    EXPECT_EQ(collector.records[1].srv.target_name(), "sensor.local");
    EXPECT_EQ(collector.records[2].type, static_cast<uint16_t>(charon::mdns::rr_type::txt));
    EXPECT_EQ(collector.records[2].txt_bytes().size(), txt_kv.size());
    EXPECT_EQ(collector.records[3].type, static_cast<uint16_t>(charon::mdns::rr_type::a));
    EXPECT_EQ(collector.records[3].a_addr, wire.ip_a);
}

TEST(mdns_responder, unicast_qu_response_announce_and_goodbye_ttl_zero)
{
    mdns_wire wire;
    record_collector collector;

    charon::mdns::mdns_responder responder_a({wire.a.udp, &wire.a.igmp, nullptr});
    charon::mdns::mdns_responder querier_b({wire.b.udp, &wire.b.igmp, &collector});

    ASSERT_EQ(responder_a.register_service({"mqtt1", "_mqtt._tcp.local", 1883U, {}}),
              charon::core::error::ok);
    ASSERT_EQ(responder_a.start(wire.a.nif, "broker.local"), charon::core::error::ok);
    ASSERT_EQ(querier_b.start(wire.b.nif, "client.local"), charon::core::error::ok);
    wire.prime_arp();

    // 1. Unsolicited announce() delivers A + PTR + SRV + TXT to peer B.
    ASSERT_EQ(responder_a.announce(), charon::core::error::ok);
    wire.pump();
    ASSERT_EQ(collector.records.size(), 4U);
    EXPECT_EQ(collector.records[0].ttl_s, charon::mdns::k_default_host_ttl_s);

    // 2. QU unicast query resolves broker.local deterministically in one pump (ARP primed).
    collector.records.clear();
    ASSERT_EQ(querier_b.query("broker.local", charon::mdns::rr_type::a, true),
              charon::core::error::ok);
    wire.pump();
    ASSERT_EQ(collector.records.size(), 1U);
    EXPECT_EQ(collector.records[0].a_addr, wire.ip_a);

    // 3. stop() broadcasts goodbye records with TTL == 0 and leaves IGMP group.
    collector.records.clear();
    ASSERT_EQ(responder_a.stop(), charon::core::error::ok);
    wire.pump();

    EXPECT_FALSE(responder_a.active());
    EXPECT_FALSE(wire.a.igmp.is_member(wire.a.nif.id(), charon::mdns::k_mdns_group));
    ASSERT_EQ(collector.records.size(), 4U);
    for (const charon::mdns::resource_record& rr : collector.records)
    {
        EXPECT_EQ(rr.ttl_s, 0U);
    }
}

TEST(mdns_responder, legacy_unicast_query_and_non_5353_response_filtering)
{
    mdns_wire wire;
    record_collector collector;
    raw_udp_capture legacy_client;

    charon::mdns::mdns_responder responder_a({wire.a.udp, &wire.a.igmp, &collector});
    ASSERT_EQ(responder_a.start(wire.a.nif, "legacy.local"), charon::core::error::ok);
    ASSERT_TRUE(
        wire.b.udp.bind({54321U, charon::netif::ipv4_address::any(), legacy_client}).has_value());
    wire.prime_arp();

    // 1. RFC 6762 Section 6.7: Legacy unicast query from port 54321 with ID 0x1234.
    std::array<uint8_t, 64U> query_buf{};
    const charon::core::result<size_t> qlen =
        charon::mdns::write_query("legacy.local", charon::mdns::rr_type::a, false, query_buf);
    ASSERT_TRUE(qlen.has_value());
    charon::core::store_be16(std::span<uint8_t>(query_buf).subspan<0U, 2U>(), 0x1234U);

    ASSERT_EQ(wire.b.udp.send(wire.b.nif,
                              {54321U, charon::mdns::k_mdns_group, charon::mdns::k_mdns_port,
                               charon::mdns::k_mdns_ip_ttl, true},
                              std::span<const uint8_t>(query_buf.data(), qlen.value())),
              charon::core::error::ok);
    wire.pump();

    ASSERT_EQ(legacy_client.datagrams.size(), 1U);
    const std::span<const uint8_t> reply = legacy_client.datagrams[0];
    const charon::core::result<charon::mdns::message_header> rhdr =
        charon::mdns::parse_header(reply);
    ASSERT_TRUE(rhdr.has_value());
    EXPECT_EQ(rhdr.value().id, 0x1234U);
    EXPECT_TRUE(rhdr.value().is_response);
    EXPECT_EQ(rhdr.value().qdcount, 1U);
    EXPECT_EQ(rhdr.value().ancount, 1U);

    size_t roff = charon::dns::k_header_size;
    charon::mdns::question echoed_q{};
    ASSERT_EQ(charon::mdns::parse_question(reply, roff, echoed_q), charon::core::error::ok);
    EXPECT_EQ(echoed_q.qname(), "legacy.local");

    charon::mdns::resource_record ans{};
    ASSERT_EQ(charon::mdns::parse_record(reply, roff, ans), charon::core::error::ok);
    EXPECT_FALSE(ans.cache_flush);
    EXPECT_LE(ans.ttl_s, charon::mdns::k_legacy_unicast_max_ttl_s);
    EXPECT_EQ(ans.a_addr, wire.ip_a);

    // 2. RFC 6762 Section 6/11: Response from non-5353 source port MUST be silently ignored.
    std::array<uint8_t, 64U> spoof_resp{};
    charon::mdns::rr_writer w{spoof_resp, charon::dns::k_header_size};
    ASSERT_EQ(charon::mdns::append_a_record(
                  {"spoof.local", 120U, true},
                  charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 99U), w),
              charon::core::error::ok);
    ASSERT_EQ(charon::mdns::write_header({0U, true, true, 0U, 1U, 0U, 0U}, spoof_resp),
              charon::core::error::ok);
    ASSERT_EQ(wire.b.udp.send(wire.b.nif,
                              {54321U, charon::mdns::k_mdns_group, charon::mdns::k_mdns_port,
                               charon::mdns::k_mdns_ip_ttl, true},
                              std::span<const uint8_t>(spoof_resp.data(), w.offset)),
              charon::core::error::ok);
    wire.pump();
    EXPECT_TRUE(collector.records.empty());
    EXPECT_EQ(responder_a.stats().rx_responses, 0U);
}

TEST(mdns_responder, announce_overflow_returns_error_and_validation_guards_hold)
{
    mdns_wire wire;
    charon::mdns::mdns_responder responder({wire.a.udp, nullptr, nullptr});

    EXPECT_EQ(responder.start(wire.a.nif, "example.com"), charon::core::error::invalid_argument);
    EXPECT_EQ(responder.start(wire.a.nif, ".local"), charon::core::error::invalid_argument);
    EXPECT_EQ(responder.register_service({"bad.name", "_http._tcp.local", 80U, {}}),
              charon::core::error::invalid_argument);
    EXPECT_EQ(responder.register_service({"ok", "_http._tcp.local", 0U, {}}),
              charon::core::error::invalid_argument);
    EXPECT_EQ(responder.register_service({"ok", "_http._tcp.com", 80U, {}}),
              charon::core::error::invalid_argument);

    // Register 4 services with 120-byte TXT records so announce() exceeds k_max_packet_size (512).
    std::array<uint8_t, 120U> big_txt{};
    big_txt[0] = 119U;
    big_txt.fill('a');
    big_txt[0] = 119U;
    for (size_t i = 0U; i < charon::mdns::mdns_responder::k_max_services; ++i)
    {
        const std::string name = "svc" + std::to_string(i);
        EXPECT_EQ(responder.register_service({name, "_http._tcp.local", 80U, big_txt}),
                  charon::core::error::ok);
    }
    EXPECT_EQ(responder.register_service({"overflow", "_http._tcp.local", 80U, {}}),
              charon::core::error::table_full);

    ASSERT_EQ(responder.start(wire.a.nif, "big.local"), charon::core::error::ok);
    EXPECT_EQ(responder.announce(), charon::core::error::invalid_length);
}
