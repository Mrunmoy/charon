// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dhcp/message.hpp"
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
#include <utility>

namespace
{

class dhcp_event_recorder final : public charon::dhcp::dhcp_observer
{
public:
    void on_dhcp_event(const charon::dhcp::dhcp_event event,
                       const charon::dhcp::lease_info& lease) noexcept override
    {
        ++count;
        last_event = event;
        last_lease = lease;
        if (event == charon::dhcp::dhcp_event::lease_bound)
        {
            ++bound_count;
        }
        else if (event == charon::dhcp::dhcp_event::lease_renewed)
        {
            ++renewed_count;
        }
        else if (event == charon::dhcp::dhcp_event::lease_lost)
        {
            ++lost_count;
        }
    }

    size_t count{0};
    size_t bound_count{0};
    size_t renewed_count{0};
    size_t lost_count{0};
    charon::dhcp::dhcp_event last_event{charon::dhcp::dhcp_event::lease_bound};
    charon::dhcp::lease_info last_lease{};
};

// Minimal RFC 2131 mock DHCPv4 server over charon::udp for virtual-wire integration tests.
class mock_dhcp_server final : public charon::udp::datagram_observer
{
public:
    mock_dhcp_server(charon::udp::udp_layer& udp, const charon::netif::ipv4_address server_ip,
                     const charon::netif::ipv4_address offer_ip) noexcept
        : m_udp(udp)
        , m_server_ip(server_ip)
        , m_offer_ip(offer_ip)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const charon::core::result<charon::dhcp::parsed_message> parsed =
            charon::dhcp::parse_message(payload);
        if (!parsed)
        {
            return;
        }
        const charon::dhcp::parsed_message& req = parsed.value();
        if (req.type == charon::dhcp::message_type::discover)
        {
            ++rx_discover;
            if (!silent)
            {
                send_reply(info.nif, req, charon::dhcp::message_type::offer);
            }
        }
        else if (req.type == charon::dhcp::message_type::request)
        {
            ++rx_request;
            if (!silent)
            {
                const charon::dhcp::message_type reply_type =
                    send_nak ? charon::dhcp::message_type::nak : charon::dhcp::message_type::ack;
                send_reply(info.nif, req, reply_type);
            }
        }
        else if (req.type == charon::dhcp::message_type::release)
        {
            ++rx_release;
        }
        else if (req.type == charon::dhcp::message_type::decline)
        {
            ++rx_decline;
        }
    }

    bool silent{false};
    bool send_nak{false};
    uint32_t lease_time_s{120U};
    size_t rx_discover{0};
    size_t rx_request{0};
    size_t rx_release{0};
    size_t rx_decline{0};

private:
    void send_reply(charon::netif::network_interface& nif, const charon::dhcp::parsed_message& req,
                    const charon::dhcp::message_type type) noexcept
    {
        std::array<uint8_t, 300> buf{};
        buf[0] = static_cast<uint8_t>(charon::dhcp::bootp_op::reply);
        buf[1] = 1U;
        buf[2] = 6U;
        charon::core::store_be32(std::span<uint8_t>(buf).subspan<4U, 4U>(), req.xid);
        charon::core::store_be16(std::span<uint8_t>(buf).subspan<10U, 2U>(), req.flags);
        if (type != charon::dhcp::message_type::nak)
        {
            charon::core::store_be32(std::span<uint8_t>(buf).subspan<16U, 4U>(), m_offer_ip.value);
        }
        std::copy_n(req.chaddr.octets.begin(), 6U, buf.begin() + 28);
        charon::core::store_be32(std::span<uint8_t>(buf).subspan<236U, 4U>(),
                                 charon::dhcp::k_magic_cookie);

        size_t pos = charon::dhcp::k_min_message_size;
        buf[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::message_type);
        buf[pos++] = 1U;
        buf[pos++] = static_cast<uint8_t>(type);

        buf[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::server_id);
        buf[pos++] = 4U;
        charon::core::store_be32(std::span<uint8_t>(buf).subspan(pos, 4U).first<4U>(),
                                 m_server_ip.value);
        pos += 4U;

        if (type != charon::dhcp::message_type::nak)
        {
            buf[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::subnet_mask);
            buf[pos++] = 4U;
            const charon::netif::ipv4_address mask =
                charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
            charon::core::store_be32(std::span<uint8_t>(buf).subspan(pos, 4U).first<4U>(),
                                     mask.value);
            pos += 4U;

            buf[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::router);
            buf[pos++] = 4U;
            charon::core::store_be32(std::span<uint8_t>(buf).subspan(pos, 4U).first<4U>(),
                                     m_server_ip.value);
            pos += 4U;

            buf[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::dns_server);
            buf[pos++] = 8U;
            const charon::netif::ipv4_address dns1 =
                charon::netif::ipv4_address::from_octets(1U, 1U, 1U, 1U);
            const charon::netif::ipv4_address dns2 =
                charon::netif::ipv4_address::from_octets(8U, 8U, 8U, 8U);
            charon::core::store_be32(std::span<uint8_t>(buf).subspan(pos, 4U).first<4U>(),
                                     dns1.value);
            pos += 4U;
            charon::core::store_be32(std::span<uint8_t>(buf).subspan(pos, 4U).first<4U>(),
                                     dns2.value);
            pos += 4U;

            buf[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::lease_time);
            buf[pos++] = 4U;
            charon::core::store_be32(std::span<uint8_t>(buf).subspan(pos, 4U).first<4U>(),
                                     lease_time_s);
            pos += 4U;
        }
        buf[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::end);

        const charon::netif::ipv4_address dst =
            (!req.ciaddr.is_unspecified() && (req.flags & charon::dhcp::k_flag_broadcast) == 0U)
                ? req.ciaddr
                : charon::netif::ipv4_address::broadcast();
        const charon::core::error err =
            m_udp.send(nif, {charon::dhcp::k_server_port, dst, charon::dhcp::k_client_port},
                       std::span<const uint8_t>(buf).first(pos));
        EXPECT_EQ(err, charon::core::error::ok);
    }

    charon::udp::udp_layer& m_udp;
    charon::netif::ipv4_address m_server_ip;
    charon::netif::ipv4_address m_offer_ip;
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

TEST(dhcp_message, round_trip_options_overload_and_validation)
{
    const charon::netif::mac_address mac{{0x02U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U}};
    const charon::netif::ipv4_address req_ip =
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 42U);
    const charon::netif::ipv4_address srv_ip =
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 1U);

    std::array<uint8_t, charon::dhcp::k_max_tx_message_size> buf{};
    const charon::dhcp::build_params params{
        charon::dhcp::message_type::request,
        0xCAFEBABEU,
        12U,
        charon::dhcp::k_flag_broadcast,
        mac,
        charon::netif::ipv4_address::any(),
        req_ip,
        srv_ip,
        true,
    };
    const charon::core::result<size_t> written = charon::dhcp::write_message(params, buf);
    ASSERT_TRUE(written.has_value());
    EXPECT_GT(written.value(), charon::dhcp::k_min_message_size);

    const charon::core::result<charon::dhcp::parsed_message> parsed =
        charon::dhcp::parse_message(std::span<const uint8_t>(buf).first(written.value()));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().op, charon::dhcp::bootp_op::request);
    EXPECT_EQ(parsed.value().xid, 0xCAFEBABEU);
    EXPECT_EQ(parsed.value().chaddr, mac);
    EXPECT_EQ(parsed.value().type, charon::dhcp::message_type::request);
    EXPECT_EQ(parsed.value().server_id, srv_ip);

    // RFC 2131 / RFC 3396 Option 52 (Option Overload = 3: parse both file and sname fields).
    std::array<uint8_t, 260> overloaded{};
    overloaded[0] = static_cast<uint8_t>(charon::dhcp::bootp_op::reply);
    overloaded[1] = 1U;
    overloaded[2] = 6U;
    charon::core::store_be32(std::span<uint8_t>(overloaded).subspan<236U, 4U>(),
                             charon::dhcp::k_magic_cookie);
    // Main options: Option 53 (OFFER) + Option 52 (overload = 3) + End.
    overloaded[240] = static_cast<uint8_t>(charon::dhcp::option_code::message_type);
    overloaded[241] = 1U;
    overloaded[242] = static_cast<uint8_t>(charon::dhcp::message_type::offer);
    overloaded[243] = static_cast<uint8_t>(charon::dhcp::option_code::option_overload);
    overloaded[244] = 1U;
    overloaded[245] = 3U;
    overloaded[246] = static_cast<uint8_t>(charon::dhcp::option_code::end);
    // File field (offset 108): Option 51 (lease_time = 3600) + End.
    overloaded[108] = static_cast<uint8_t>(charon::dhcp::option_code::lease_time);
    overloaded[109] = 4U;
    charon::core::store_be32(std::span<uint8_t>(overloaded).subspan<110U, 4U>(), 3600U);
    overloaded[114] = static_cast<uint8_t>(charon::dhcp::option_code::end);
    // Sname field (offset 44): Option 1 (subnet_mask = 255.255.255.0) + End.
    overloaded[44] = static_cast<uint8_t>(charon::dhcp::option_code::subnet_mask);
    overloaded[45] = 4U;
    charon::core::store_be32(std::span<uint8_t>(overloaded).subspan<46U, 4U>(), 0xFFFFFF00U);
    overloaded[50] = static_cast<uint8_t>(charon::dhcp::option_code::end);

    const charon::core::result<charon::dhcp::parsed_message> ov =
        charon::dhcp::parse_message(overloaded);
    ASSERT_TRUE(ov.has_value());
    EXPECT_EQ(ov.value().lease_time_s, 3600U);
    EXPECT_EQ(ov.value().subnet_mask,
              charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U));

    // Validation failures: truncated message, bad magic cookie, truncated option, missing opt 53.
    const std::array<uint8_t, 200> too_short{};
    EXPECT_EQ(charon::dhcp::parse_message(too_short).err(), charon::core::error::invalid_length);

    std::array<uint8_t, 250> bad_cookie = {};
    bad_cookie[0] = 2U;
    bad_cookie[1] = 1U;
    bad_cookie[2] = 6U;
    EXPECT_EQ(charon::dhcp::parse_message(bad_cookie).err(), charon::core::error::malformed_packet);

    charon::core::store_be32(std::span<uint8_t>(bad_cookie).subspan<236U, 4U>(),
                             charon::dhcp::k_magic_cookie);
    bad_cookie[240] = static_cast<uint8_t>(charon::dhcp::option_code::end);
    EXPECT_EQ(charon::dhcp::parse_message(bad_cookie).err(), charon::core::error::malformed_packet);

    bad_cookie[240] = static_cast<uint8_t>(charon::dhcp::option_code::lease_time);
    bad_cookie[241] = 200U; // exceeds remaining span
    EXPECT_EQ(charon::dhcp::parse_message(bad_cookie).err(), charon::core::error::malformed_packet);
}

TEST(dhcp_client, full_dora_renewal_rebinding_and_expiry_over_wire)
{
    const std::array<uint8_t, 6> mac_c = {0x02U, 0xCCU, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_s = {0x02U, 0x55U, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address srv_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 50U, 1U);
    const charon::netif::ipv4_address offer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 50U, 100U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_entropy rng(0xDEADBEEFU);
    charon::pal::mock::mock_frame_driver<16U> drv_c(mac_c);
    charon::pal::mock::mock_frame_driver<16U> drv_s(mac_s);
    charon::core::packet_pool<1600U, 8U, 64U> pool_c;
    charon::core::packet_pool<1600U, 8U, 64U> pool_s;
    charon::core::event_bus<4U, 16U> bus_c;
    charon::core::event_bus<4U, 16U> bus_s;

    charon::netif::network_interface nif_c(0U, {drv_c, pool_c, bus_c});
    charon::netif::network_interface nif_s(1U, {drv_s, pool_s, bus_s});
    // Server has static IP; client starts unconfigured (0.0.0.0).
    ASSERT_EQ(nif_s.set_ipv4_config({srv_ip, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_c;
    charon::eth::ethernet_layer eth_s;
    charon::arp::arp_layer arp_c({eth_c, bus_c, clk});
    charon::arp::arp_layer arp_s({eth_s, bus_s, clk});
    charon::ipv4::ipv4_layer ip_c({eth_c, arp_c});
    charon::ipv4::ipv4_layer ip_s({eth_s, arp_s});
    charon::udp::udp_layer udp_c({ip_c, &rng});
    charon::udp::udp_layer udp_s({ip_s, nullptr});

    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::arp, arp_c), charon::core::error::ok);
    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::ipv4, ip_c), charon::core::error::ok);
    ASSERT_EQ(ip_c.register_handler(charon::ipv4::protocol::udp, udp_c), charon::core::error::ok);

    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::arp, arp_s), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::ipv4, ip_s), charon::core::error::ok);
    ASSERT_EQ(ip_s.register_handler(charon::ipv4::protocol::udp, udp_s), charon::core::error::ok);

    mock_dhcp_server server(udp_s, srv_ip, offer_ip);
    ASSERT_TRUE(
        udp_s.bind({charon::dhcp::k_server_port, charon::netif::ipv4_address::any(), server})
            .has_value());

    charon::dhcp::dhcp_client client({udp_c, clk, &rng});
    dhcp_event_recorder rec;

    // Start DORA: client broadcasts DHCPDISCOVER.
    ASSERT_EQ(client.start(nif_c, &rec), charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::selecting);
    EXPECT_EQ(client.stats().tx_discover, 1U);

    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);

    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::bound);
    EXPECT_EQ(rec.bound_count, 1U);
    EXPECT_EQ(nif_c.ipv4().address, offer_ip);
    EXPECT_EQ(nif_c.ipv4().netmask, mask);
    EXPECT_EQ(nif_c.ipv4().gateway, srv_ip);
    EXPECT_EQ(client.lease().dns_count, 2U);
    EXPECT_EQ(client.lease().t1_s, 60U);
    EXPECT_EQ(client.lease().t2_s, 105U);
    EXPECT_EQ(server.rx_discover, 1U);
    EXPECT_EQ(server.rx_request, 1U);

    // Advance to T1 (60 s): client unicasts DHCPREQUEST and renews lease.
    clk.advance_ms(60000U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::renewing);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::bound);
    EXPECT_EQ(rec.renewed_count, 1U);

    // Silence server and advance through T1 -> T2 -> lease expiry.
    server.silent = true;
    clk.advance_ms(60000U); // T1
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::renewing);

    clk.advance_ms(45000U); // T2 (105 s)
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::rebinding);

    clk.advance_ms(15000U); // Expiry (120 s)
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(rec.lost_count, 1U);
    EXPECT_TRUE(nif_c.ipv4().address.is_unspecified());
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::selecting);

    // Drain any queued TX and verify zero leaked buffers.
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(client.stop(), charon::core::error::ok);
    EXPECT_EQ(pool_c.available(), 8U);
    EXPECT_EQ(pool_s.available(), 8U);
}

TEST(dhcp_client, handles_nak_decline_release_and_retry_backoff)
{
    const std::array<uint8_t, 6> mac_c = {0x02U, 0xCCU, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_s = {0x02U, 0x55U, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address srv_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 60U, 1U);
    const charon::netif::ipv4_address offer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 60U, 10U);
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
    ASSERT_EQ(nif_s.set_ipv4_config({srv_ip, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_c;
    charon::eth::ethernet_layer eth_s;
    charon::arp::arp_layer arp_c({eth_c, bus_c, clk});
    charon::arp::arp_layer arp_s({eth_s, bus_s, clk});
    charon::ipv4::ipv4_layer ip_c({eth_c, arp_c});
    charon::ipv4::ipv4_layer ip_s({eth_s, arp_s});
    charon::udp::udp_layer udp_c({ip_c, nullptr});
    charon::udp::udp_layer udp_s({ip_s, nullptr});

    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::arp, arp_c), charon::core::error::ok);
    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::ipv4, ip_c), charon::core::error::ok);
    ASSERT_EQ(ip_c.register_handler(charon::ipv4::protocol::udp, udp_c), charon::core::error::ok);

    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::arp, arp_s), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::ipv4, ip_s), charon::core::error::ok);
    ASSERT_EQ(ip_s.register_handler(charon::ipv4::protocol::udp, udp_s), charon::core::error::ok);

    mock_dhcp_server server(udp_s, srv_ip, offer_ip);
    ASSERT_TRUE(
        udp_s.bind({charon::dhcp::k_server_port, charon::netif::ipv4_address::any(), server})
            .has_value());

    charon::dhcp::dhcp_client client({udp_c, clk, nullptr});
    EXPECT_EQ(client.release(nif_c), charon::core::error::invalid_state);
    EXPECT_EQ(client.decline(nif_c), charon::core::error::invalid_state);

    // Server silent: verify SELECTING exponential backoff (4s, 8s).
    server.silent = true;
    ASSERT_EQ(client.start(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.stats().tx_discover, 1U);
    clk.advance_ms(3999U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.stats().tx_discover, 1U);
    clk.advance_ms(1U); // 4000ms
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.stats().tx_discover, 2U);
    clk.advance_ms(8000U); // next backoff doubled to 8000ms
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.stats().tx_discover, 3U);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);

    // Server replies with OFFER then NAK -> client receives NAK, increments rx_nak, and restarts
    // SELECTING with a fresh xid.
    server.silent = false;
    server.send_nak = true;
    const uint32_t xid_before_nak = client.xid();
    clk.advance_ms(16000U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    // Single-step wire: DISCOVER -> OFFER -> REQUEST -> NAK (4 hops, stop server before next
    // DISCOVER so exact rx_nak == 1 and selecting state can be asserted).
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_c, drv_s), 1U);
    {
        charon::core::result<charon::core::packet_lease> rx = nif_s.poll_rx();
        ASSERT_TRUE(rx.has_value());
        EXPECT_EQ(eth_s.on_rx(nif_s, std::move(rx.value())), charon::core::error::ok);
    }
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_s, drv_c), 1U);
    {
        charon::core::result<charon::core::packet_lease> rx = nif_c.poll_rx();
        ASSERT_TRUE(rx.has_value());
        EXPECT_EQ(eth_c.on_rx(nif_c, std::move(rx.value())), charon::core::error::ok);
    }
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::requesting);
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_c, drv_s), 1U);
    {
        charon::core::result<charon::core::packet_lease> rx = nif_s.poll_rx();
        ASSERT_TRUE(rx.has_value());
        EXPECT_EQ(eth_s.on_rx(nif_s, std::move(rx.value())), charon::core::error::ok);
    }
    server.silent = true;
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_s, drv_c), 1U);
    {
        charon::core::result<charon::core::packet_lease> rx = nif_c.poll_rx();
        ASSERT_TRUE(rx.has_value());
        EXPECT_EQ(eth_c.on_rx(nif_c, std::move(rx.value())), charon::core::error::ok);
    }
    EXPECT_EQ(client.stats().rx_nak, 1U);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::selecting);
    EXPECT_NE(client.xid(), xid_before_nak);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);

    // Allow ACK -> client binds, then decline() sends DHCPDECLINE and holds off for 10 s.
    server.silent = false;
    server.send_nak = false;
    clk.advance_ms(64000U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    ASSERT_EQ(client.state(), charon::dhcp::dhcp_state::bound);

    const uint32_t discovers_before_decline = client.stats().tx_discover;
    ASSERT_EQ(client.decline(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.stats().tx_decline, 1U);
    EXPECT_TRUE(nif_c.ipv4().address.is_unspecified());
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::selecting);
    EXPECT_EQ(client.stats().tx_discover, discovers_before_decline);

    // Before 10 s hold-off elapses, service() MUST NOT transmit DHCPDISCOVER.
    clk.advance_ms(9999U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.stats().tx_discover, discovers_before_decline);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(server.rx_decline, 1U);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::selecting);

    // Once 10 s hold-off elapses, discovery resumes and binds.
    clk.advance_ms(1U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.stats().tx_discover, discovers_before_decline + 1U);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    ASSERT_EQ(client.state(), charon::dhcp::dhcp_state::bound);

    // release() sends DHCPRELEASE, clears IP, and stops client.
    ASSERT_EQ(client.release(nif_c), charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::idle);
    EXPECT_TRUE(nif_c.ipv4().address.is_unspecified());
    EXPECT_EQ(client.stats().tx_release, 1U);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    EXPECT_EQ(server.rx_release, 1U);
    EXPECT_EQ(pool_c.available(), 8U);
    EXPECT_EQ(pool_s.available(), 8U);
}

TEST(dhcp_client, observer_stop_on_lease_lost_stays_idle)
{
    class stop_on_lost final : public charon::dhcp::dhcp_observer
    {
    public:
        explicit stop_on_lost(charon::dhcp::dhcp_client& c) noexcept
            : m_client(c)
        {
        }
        void on_dhcp_event(const charon::dhcp::dhcp_event event,
                           const charon::dhcp::lease_info& /*lease*/) noexcept override
        {
            if (event == charon::dhcp::dhcp_event::lease_lost)
            {
                ++lost_count;
                stop_err = m_client.stop();
            }
        }
        size_t lost_count{0};
        charon::core::error stop_err{charon::core::error::ok};

    private:
        charon::dhcp::dhcp_client& m_client;
    };

    const std::array<uint8_t, 6> mac_c = {0x02U, 0xCCU, 0x00U, 0x00U, 0x00U, 0x03U};
    const std::array<uint8_t, 6> mac_s = {0x02U, 0x55U, 0x00U, 0x00U, 0x00U, 0x04U};
    const charon::netif::ipv4_address srv_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 70U, 1U);
    const charon::netif::ipv4_address offer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 70U, 20U);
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
    ASSERT_EQ(nif_s.set_ipv4_config({srv_ip, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_c;
    charon::eth::ethernet_layer eth_s;
    charon::arp::arp_layer arp_c({eth_c, bus_c, clk});
    charon::arp::arp_layer arp_s({eth_s, bus_s, clk});
    charon::ipv4::ipv4_layer ip_c({eth_c, arp_c});
    charon::ipv4::ipv4_layer ip_s({eth_s, arp_s});
    charon::udp::udp_layer udp_c({ip_c, nullptr});
    charon::udp::udp_layer udp_s({ip_s, nullptr});

    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::arp, arp_c), charon::core::error::ok);
    ASSERT_EQ(eth_c.register_handler(charon::eth::ethertype::ipv4, ip_c), charon::core::error::ok);
    ASSERT_EQ(ip_c.register_handler(charon::ipv4::protocol::udp, udp_c), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::arp, arp_s), charon::core::error::ok);
    ASSERT_EQ(eth_s.register_handler(charon::eth::ethertype::ipv4, ip_s), charon::core::error::ok);
    ASSERT_EQ(ip_s.register_handler(charon::ipv4::protocol::udp, udp_s), charon::core::error::ok);

    mock_dhcp_server server(udp_s, srv_ip, offer_ip);
    ASSERT_TRUE(
        udp_s.bind({charon::dhcp::k_server_port, charon::netif::ipv4_address::any(), server})
            .has_value());

    charon::dhcp::dhcp_client client({udp_c, clk, nullptr});
    stop_on_lost obs(client);
    ASSERT_EQ(client.start(nif_c, &obs), charon::core::error::ok);
    pump_wire(drv_c, nif_c, eth_c, drv_s, nif_s, eth_s);
    ASSERT_EQ(client.state(), charon::dhcp::dhcp_state::bound);

    // Silence server and expire lease: observer calls stop(), client MUST remain idle.
    server.silent = true;
    clk.advance_ms(60000U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    clk.advance_ms(45000U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    clk.advance_ms(15000U);
    ASSERT_EQ(client.service(nif_c), charon::core::error::ok);
    EXPECT_EQ(obs.lost_count, 1U);
    EXPECT_EQ(obs.stop_err, charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::dhcp::dhcp_state::idle);
}
