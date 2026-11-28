// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/sntp/sntp_client.hpp"
#include "charon/udp/udp_layer.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <utility>

namespace
{

class sntp_recorder final : public charon::sntp::sntp_observer
{
public:
    void on_sntp_sync(const charon::sntp::sync_result& res) noexcept override
    {
        ++sync_count;
        last_res = res;
    }

    void on_sntp_error(const charon::core::error err) noexcept override
    {
        ++error_count;
        last_err = err;
    }

    size_t sync_count{0};
    charon::sntp::sync_result last_res{};
    size_t error_count{0};
    charon::core::error last_err{charon::core::error::ok};
};

class mock_sntp_server final : public charon::udp::datagram_observer
{
public:
    mock_sntp_server(charon::udp::udp_layer& udp, const uint64_t server_unix_ms) noexcept
        : m_udp(udp)
        , m_unix_ms(server_unix_ms)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const charon::core::result<charon::sntp::packet> req = charon::sntp::parse_packet(payload);
        if (!req)
        {
            return;
        }

        charon::sntp::packet rep{};
        rep.leap_indicator = reply_li;
        rep.version = 4U;
        rep.mode = 4U; // Server
        rep.stratum = reply_stratum;
        rep.orig_ts = spoof_nonce ? charon::sntp::ntp_timestamp{1U, 2U} : req.value().tx_ts;
        rep.rx_ts = charon::sntp::ntp_timestamp::from_unix_ms(m_unix_ms);
        rep.tx_ts = rep.rx_ts;

        std::array<uint8_t, charon::sntp::k_packet_size> wire{};
        ASSERT_EQ(charon::sntp::write_packet(rep, wire), charon::core::error::ok);
        EXPECT_EQ(
            m_udp.send(info.nif, {charon::sntp::k_server_port, info.src_ip, info.src_port}, wire),
            charon::core::error::ok);
    }

    uint8_t reply_stratum{2U};
    uint8_t reply_li{0U};
    bool spoof_nonce{false};

private:
    charon::udp::udp_layer& m_udp;
    uint64_t m_unix_ms{0};
};

struct two_peer_sntp
{
    static constexpr std::array<uint8_t, 6> k_mac_a = {0x02U, 0x01U, 0x00U, 0x00U, 0x00U, 0x01U};
    static constexpr std::array<uint8_t, 6> k_mac_b = {0x02U, 0x02U, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::netif::ipv4_address ip_a{charon::netif::ipv4_address::from_octets(10U, 20U, 0U, 1U)};
    charon::netif::ipv4_address ip_b{charon::netif::ipv4_address::from_octets(10U, 20U, 0U, 2U)};
    charon::netif::ipv4_address mask{
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U)};

    charon::pal::mock::mock_clock clk{1000U};
    charon::pal::mock::mock_entropy rng{0xCAFEBABEU};
    charon::pal::mock::mock_frame_driver<16U> drv_a{k_mac_a};
    charon::pal::mock::mock_frame_driver<16U> drv_b{k_mac_b};
    charon::core::packet_pool<1600U, 8U, 64U> pool_a;
    charon::core::packet_pool<1600U, 8U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a{0U, {drv_a, pool_a, bus_a}};
    charon::netif::network_interface nif_b{1U, {drv_b, pool_b, bus_b}};

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a{{eth_a, bus_a, clk}};
    charon::arp::arp_layer arp_b{{eth_b, bus_b, clk}};
    charon::ipv4::ipv4_layer ipv4_a{{eth_a, arp_a}};
    charon::ipv4::ipv4_layer ipv4_b{{eth_b, arp_b}};
    charon::udp::udp_layer udp_a{{ipv4_a, &rng}};
    charon::udp::udp_layer udp_b{{ipv4_b, nullptr}};

    void wire_up()
    {
        ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        ASSERT_EQ(nif_b.set_ipv4_config({ip_b, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a),
                  charon::core::error::ok);
        ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ipv4_a),
                  charon::core::error::ok);
        ASSERT_EQ(ipv4_a.register_handler(charon::ipv4::protocol::udp, udp_a),
                  charon::core::error::ok);
        ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b),
                  charon::core::error::ok);
        ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ipv4_b),
                  charon::core::error::ok);
        ASSERT_EQ(ipv4_b.register_handler(charon::ipv4::protocol::udp, udp_b),
                  charon::core::error::ok);
    }

    void pump()
    {
        for (int r = 0; r < 6; ++r)
        {
            const size_t ab =
                charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b);
            while (ab > 0U)
            {
                charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
                if (!rx)
                {
                    break;
                }
                EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
            }
            const size_t ba =
                charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a);
            while (ba > 0U)
            {
                charon::core::result<charon::core::packet_lease> rx = nif_a.poll_rx();
                if (!rx)
                {
                    break;
                }
                EXPECT_EQ(eth_a.on_rx(nif_a, std::move(rx.value())), charon::core::error::ok);
            }
            if (ab == 0U && ba == 0U)
            {
                break;
            }
        }
    }
};

} // namespace

TEST(sntp_codec, timestamp_conversion_era0_era1_and_packet_round_trip)
{
    // Era 0 timestamp (year 2026).
    constexpr uint64_t k_unix_ms_2026 = 1795890000500ULL;
    const charon::sntp::ntp_timestamp ts0 =
        charon::sntp::ntp_timestamp::from_unix_ms(k_unix_ms_2026);
    ASSERT_TRUE((ts0.seconds & 0x80000000U) != 0U);
    const charon::core::result<uint64_t> round0 = ts0.to_unix_ms();
    ASSERT_TRUE(round0.has_value());
    EXPECT_EQ(round0.value(), k_unix_ms_2026);

    // Era 1 timestamp (year 2040, after 2036-02-07 NTP 32-bit rollover).
    constexpr uint64_t k_unix_ms_2040 = 2208988800500ULL;
    const charon::sntp::ntp_timestamp ts1 =
        charon::sntp::ntp_timestamp::from_unix_ms(k_unix_ms_2040);
    ASSERT_EQ(ts1.seconds & 0x80000000U, 0U);
    const charon::core::result<uint64_t> round1 = ts1.to_unix_ms();
    ASSERT_TRUE(round1.has_value());
    EXPECT_EQ(round1.value(), k_unix_ms_2040);

    // Unset timestamp (0, 0) rejected.
    const charon::sntp::ntp_timestamp unset{0U, 0U};
    EXPECT_EQ(unset.to_unix_ms().err(), charon::core::error::invalid_argument);

    charon::sntp::packet pkt{};
    pkt.leap_indicator = 1U;
    pkt.version = 4U;
    pkt.mode = 4U;
    pkt.stratum = 2U;
    pkt.tx_ts = ts0;

    std::array<uint8_t, charon::sntp::k_packet_size> wire{};
    ASSERT_EQ(charon::sntp::write_packet(pkt, wire), charon::core::error::ok);
    const charon::core::result<charon::sntp::packet> parsed = charon::sntp::parse_packet(wire);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value(), pkt);
    EXPECT_EQ(charon::sntp::parse_packet(std::span<const uint8_t>(wire).first(47U)).err(),
              charon::core::error::invalid_length);
}

TEST(sntp_client, end_to_end_sync_anti_spoofing_kod_and_timeout)
{
    two_peer_sntp f;
    f.wire_up();

    constexpr uint64_t k_server_time_ms = 1795891234500ULL;
    mock_sntp_server server(f.udp_b, k_server_time_ms);
    ASSERT_TRUE(
        f.udp_b.bind({charon::sntp::k_server_port, charon::netif::ipv4_address::any(), server})
            .has_value());

    sntp_recorder obs;
    charon::sntp::sntp_client client({f.udp_a, f.clk, &f.rng, &obs});

    // 1. Clean end-to-end sync over UDP/IPv4/ARP/Ethernet.
    ASSERT_EQ(client.start_sync(f.nif_a, f.ip_b), charon::core::error::ok);
    EXPECT_TRUE(client.busy());
    EXPECT_EQ(client.start_sync(f.nif_a, f.ip_b), charon::core::error::invalid_state);

    f.clk.advance_ms(40U);
    f.pump();

    EXPECT_FALSE(client.busy());
    EXPECT_EQ(obs.sync_count, 1U);
    EXPECT_EQ(obs.last_res.unix_time_ms, k_server_time_ms);
    EXPECT_EQ(obs.last_res.round_trip_ms, 40U);
    EXPECT_EQ(obs.last_res.stratum, 2U);

    // 2. Spoofed originate nonce, LI == 3, and stratum > 15 are rejected.
    server.spoof_nonce = true;
    ASSERT_EQ(client.start_sync(f.nif_a, f.ip_b), charon::core::error::ok);
    f.pump();
    EXPECT_TRUE(client.busy());
    EXPECT_EQ(client.stats().rx_rejected, 1U);
    ASSERT_EQ(client.cancel(), charon::core::error::ok);

    server.spoof_nonce = false;
    server.reply_li = 3U;
    ASSERT_EQ(client.start_sync(f.nif_a, f.ip_b), charon::core::error::ok);
    f.pump();
    EXPECT_TRUE(client.busy());
    EXPECT_EQ(client.stats().rx_rejected, 2U);
    ASSERT_EQ(client.cancel(), charon::core::error::ok);

    server.reply_li = 0U;
    server.reply_stratum = 16U;
    ASSERT_EQ(client.start_sync(f.nif_a, f.ip_b), charon::core::error::ok);
    f.pump();
    EXPECT_TRUE(client.busy());
    EXPECT_EQ(client.stats().rx_rejected, 3U);
    ASSERT_EQ(client.cancel(), charon::core::error::ok);

    // 3. Kiss-o'-Death (stratum == 0) notifies error::invalid_state and stops cleanly.
    server.reply_stratum = 0U;
    ASSERT_EQ(client.start_sync(f.nif_a, f.ip_b), charon::core::error::ok);
    f.pump();
    EXPECT_FALSE(client.busy());
    EXPECT_EQ(client.stats().rx_kod, 1U);
    EXPECT_EQ(obs.error_count, 1U);
    EXPECT_EQ(obs.last_err, charon::core::error::invalid_state);

    // 4. Unreachable server retries max_retries (3) times (4 total TX) then times out cleanly.
    ASSERT_EQ(f.udp_b.unbind(charon::sntp::k_server_port), charon::core::error::ok);
    const uint32_t tx_before = client.stats().tx_requests;
    ASSERT_EQ(client.start_sync(f.nif_a, f.ip_b), charon::core::error::ok);
    for (int i = 0; i < 4; ++i)
    {
        f.clk.advance_ms(2000U);
        ASSERT_EQ(client.service(f.nif_a), charon::core::error::ok);
    }
    EXPECT_FALSE(client.busy());
    EXPECT_EQ(client.stats().tx_requests - tx_before, 4U);
    EXPECT_EQ(client.stats().timeouts, 1U);
    EXPECT_EQ(obs.error_count, 2U);
    EXPECT_EQ(obs.last_err, charon::core::error::timeout);

    // 5. Fallback nonce (no entropy source) records entropy_failures and destructor unbinds port.
    {
        charon::sntp::sntp_client no_rng_client({f.udp_a, f.clk, nullptr, &obs});
        ASSERT_EQ(no_rng_client.start_sync(f.nif_a, f.ip_b), charon::core::error::ok);
        EXPECT_EQ(no_rng_client.stats().entropy_failures, 1U);
        // Destroyed while busy -> destructor unbinds UDP port cleanly.
    }
    EXPECT_EQ(f.pool_a.available(), 8U);
    EXPECT_EQ(f.pool_b.available(), 8U);
}
