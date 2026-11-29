// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/dhcp/message.hpp"
#include "charon/dns/packet.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/http/codec.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/icmpv6/message.hpp"
#include "charon/ipv6/header.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/sntp/sntp_client.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_host_mac = {0x02U, 0x66U, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_peer_mac = {0x02U, 0x66U, 0x00U, 0x00U, 0x00U, 0x02U};

[[nodiscard]] std::span<const uint8_t> as_bytes(const std::string_view text) noexcept
{
    return std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

} // namespace

// ── RFC 8200 / 5095 / 6946 IPv6 extension header & address rules ─

TEST(conformance_ipv6_app, rfc8200_rfc5095_rfc6946_ipv6_extension_headers_and_loopback_guards)
{
    // 1. RFC 5095: Routing Header Type 0 (RH0) with Segments Left > 0 MUST be rejected.
    std::array<uint8_t, 24U> rh0_payload{};
    rh0_payload[0] = static_cast<uint8_t>(charon::ipv6::next_header::icmpv6);
    rh0_payload[1] = 2U; // Hdr Ext Len = 2 -> (2 + 1) * 8 = 24 bytes.
    rh0_payload[2] = 0U; // Routing Type 0 (deprecated RH0).
    rh0_payload[3] = 1U; // Segments Left = 1.
    const charon::core::result<charon::ipv6::parsed_chain> rh0_res =
        charon::ipv6::walk_extension_headers(
            static_cast<uint8_t>(charon::ipv6::next_header::routing), rh0_payload);
    EXPECT_FALSE(rh0_res.has_value());
    EXPECT_EQ(rh0_res.err(), charon::core::error::unsupported_protocol);

    // 2. RFC 6946: Atomic fragment (Fragment Offset == 0 && M == 0) MUST pass through safely.
    std::array<uint8_t, 12U> atomic_frag{};
    atomic_frag[0] = static_cast<uint8_t>(charon::ipv6::next_header::icmpv6);
    // Offset = 0, M = 0 (bytes [2..3] = 0x0000), Identification = 0x11223344.
    atomic_frag[4] = 0x11U;
    atomic_frag[5] = 0x22U;
    atomic_frag[6] = 0x33U;
    atomic_frag[7] = 0x44U;
    const charon::core::result<charon::ipv6::parsed_chain> atomic_res =
        charon::ipv6::walk_extension_headers(
            static_cast<uint8_t>(charon::ipv6::next_header::fragment), atomic_frag);
    ASSERT_TRUE(atomic_res.has_value());
    EXPECT_EQ(atomic_res.value().upper_next_header,
              static_cast<uint8_t>(charon::ipv6::next_header::icmpv6));
    EXPECT_EQ(atomic_res.value().payload_offset, 8U);

    // 3. Non-atomic IPv6 fragment (M == 1) MUST be flagged as fragmented.
    atomic_frag[3] = 0x01U; // M flag = 1.
    const charon::core::result<charon::ipv6::parsed_chain> non_atomic =
        charon::ipv6::walk_extension_headers(
            static_cast<uint8_t>(charon::ipv6::next_header::fragment), atomic_frag);
    ASSERT_TRUE(non_atomic.has_value());
    EXPECT_TRUE(non_atomic.value().fragmented);

    // 4. RFC 4291 / 8200: Loopback ::1 and multicast source MUST be rejected on RX.
    charon::pal::mock::mock_frame_driver<8U> drv{k_host_mac};
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif{0U, {drv, pool, bus}};
    charon::eth::ethernet_layer eth;
    charon::ipv6::ipv6_layer ipv6{{eth, nullptr}};
    const charon::netif::ipv6_address ll =
        charon::netif::ipv6_address::from_eui64_link_local({k_host_mac});
    ASSERT_EQ(nif.set_ipv6_config({ll, charon::netif::ipv6_address::unspecified(),
                                   charon::netif::ipv6_address::unspecified(), 64U, true, false}),
              charon::core::error::ok);
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::ipv6, ipv6), charon::core::error::ok);

    auto inject_v6 = [&](const charon::netif::ipv6_address& src,
                         const charon::netif::ipv6_address& dst) -> charon::core::error
    {
        std::array<uint8_t, charon::eth::k_header_size + charon::ipv6::k_header_size> raw{};
        const charon::eth::frame_header eh{
            {k_host_mac}, {k_peer_mac}, static_cast<uint16_t>(charon::eth::ethertype::ipv6)};
        EXPECT_EQ(charon::eth::write_header(eh, raw), charon::core::error::ok);
        charon::ipv6::header h{};
        h.payload_length = 0U;
        h.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::no_next_header);
        h.hop_limit = 64U;
        h.src = src;
        h.dst = dst;
        EXPECT_EQ(charon::ipv6::write_header(
                      h, std::span<uint8_t>(raw).subspan(charon::eth::k_header_size)),
                  charon::core::error::ok);
        const charon::core::error push_err = drv.inject_rx(raw);
        if (push_err != charon::core::error::ok)
        {
            ADD_FAILURE() << "drv.inject_rx failed";
            return push_err;
        }
        charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
        if (!rx.has_value())
        {
            ADD_FAILURE() << "nif.poll_rx failed";
            return rx.err();
        }
        return eth.on_rx(nif, std::move(rx.value()));
    };

    EXPECT_EQ(inject_v6(charon::netif::ipv6_address::loopback(), ll),
              charon::core::error::malformed_packet);
    EXPECT_EQ(inject_v6(charon::netif::ipv6_address::all_nodes_link_local(), ll),
              charon::core::error::malformed_packet);
}

// ── RFC 4861 / 4862 ICMPv6 & NDP security conformance ────────

TEST(conformance_ipv6_app, rfc4861_ndp_hop_limit_255_and_zero_length_option_guards)
{
    // 1. RFC 4861 §4.6: Zero-length NDP option MUST be rejected (prevents infinite loop).
    const std::array<uint8_t, 8U> zero_len_opt = {1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    const charon::core::result<charon::icmpv6::ndp_options> bad_opt =
        charon::icmpv6::parse_ndp_options(zero_len_opt);
    EXPECT_FALSE(bad_opt.has_value());
    EXPECT_EQ(bad_opt.err(), charon::core::error::malformed_packet);

    // 2. RFC 4861 §7.1.1: Neighbor Solicitation with Hop Limit != 255 MUST be dropped.
    charon::pal::mock::mock_clock clk{0U};
    charon::pal::mock::mock_frame_driver<8U> drv{k_host_mac};
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif{0U, {drv, pool, bus}};
    charon::eth::ethernet_layer eth;
    charon::ipv6::ipv6_layer ipv6{{eth, nullptr}};
    charon::icmpv6::icmpv6_layer icmpv6{{eth, ipv6, clk, nullptr}};
    const charon::netif::ipv6_address local_ll =
        charon::netif::ipv6_address::from_eui64_link_local({k_host_mac});
    const charon::netif::ipv6_address peer_ll =
        charon::netif::ipv6_address::from_eui64_link_local({k_peer_mac});
    ASSERT_EQ(nif.set_ipv6_config({local_ll, charon::netif::ipv6_address::unspecified(),
                                   charon::netif::ipv6_address::unspecified(), 64U, true, false}),
              charon::core::error::ok);
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::ipv6, ipv6), charon::core::error::ok);
    ASSERT_EQ(ipv6.register_handler(charon::ipv6::next_header::icmpv6, icmpv6),
              charon::core::error::ok);

    // Construct NS targeting local_ll with Hop Limit = 64 (invalid for NDP; must be 255).
    std::array<uint8_t, 24U> ns_msg{};
    ns_msg[0] = static_cast<uint8_t>(charon::icmpv6::message_type::neighbor_solicitation);
    std::copy(local_ll.octets.begin(), local_ll.octets.end(), ns_msg.begin() + 8);
    const uint16_t csum = charon::icmpv6::compute_checksum(peer_ll, local_ll, ns_msg);
    charon::core::store_be16(std::span<uint8_t>(ns_msg).subspan<2U, 2U>(), csum);

    std::vector<uint8_t> frame(
        charon::eth::k_header_size + charon::ipv6::k_header_size + ns_msg.size(), 0U);
    const charon::eth::frame_header eh{
        {k_host_mac}, {k_peer_mac}, static_cast<uint16_t>(charon::eth::ethertype::ipv6)};
    ASSERT_EQ(charon::eth::write_header(eh, frame), charon::core::error::ok);
    charon::ipv6::header ip6h{};
    ip6h.payload_length = static_cast<uint16_t>(ns_msg.size());
    ip6h.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::icmpv6);
    ip6h.hop_limit = 64U; // MUST be 255 per RFC 4861!
    ip6h.src = peer_ll;
    ip6h.dst = local_ll;
    ASSERT_EQ(charon::ipv6::write_header(
                  ip6h, std::span<uint8_t>(frame).subspan(charon::eth::k_header_size)),
              charon::core::error::ok);
    std::copy(ns_msg.begin(), ns_msg.end(),
              frame.begin() + static_cast<std::ptrdiff_t>(charon::eth::k_header_size +
                                                          charon::ipv6::k_header_size));

    ASSERT_EQ(drv.inject_rx(frame), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
    ASSERT_TRUE(rx.has_value());
    EXPECT_EQ(eth.on_rx(nif, std::move(rx.value())), charon::core::error::malformed_packet);
    EXPECT_EQ(drv.tx_pending(), 0U);
}

// ── RFC 2131 / 1035 / 4343 / 4330 / 9110 / 9112 App conformance ─

TEST(conformance_ipv6_app, rfc2131_rfc1035_rfc4330_rfc9112_application_protocol_guards)
{
    // 1. RFC 2131 / 2132: DHCPv4 packet with invalid magic cookie MUST be rejected.
    std::array<uint8_t, 240U> bad_dhcp{};
    bad_dhcp[0] = 2U; // BOOTREPLY
    bad_dhcp[1] = 1U; // Ethernet
    bad_dhcp[2] = 6U; // HLEN
    bad_dhcp[236] = 0x63U;
    bad_dhcp[237] = 0x82U;
    bad_dhcp[238] = 0x53U;
    bad_dhcp[239] = 0x00U; // Near-miss cookie (must be 99.130.83.99 / 0x63.0x82.0x53.0x63).
    EXPECT_EQ(charon::dhcp::parse_message(bad_dhcp).err(), charon::core::error::malformed_packet);

    // 2. RFC 1035 §4.1.4 & RFC 4343: DNS compression pointer self-loop MUST be rejected;
    //    ASCII QNAME comparison MUST be case-insensitive.
    const std::array<uint8_t, 14U> dns_loop = {
        0x00U, 0x01U, 0x81U, 0x80U, 0x00U, 0x01U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xC0U, 0x0CU, // Pointer to offset 12 (self-loop!).
    };
    std::array<char, charon::dns::k_max_name_len> name_buf{};
    size_t name_len = 0U;
    EXPECT_EQ(charon::dns::decode_name(dns_loop, 12U, name_buf, name_len).err(),
              charon::core::error::malformed_packet);
    EXPECT_TRUE(charon::dns::names_equal_ci("Example.COM.", "example.com"));

    // 3. RFC 4330: Truncated SNTP packet (< 48 B) MUST be rejected.
    const std::array<uint8_t, 32U> short_sntp{};
    EXPECT_EQ(charon::sntp::parse_packet(short_sntp).err(), charon::core::error::invalid_length);

    // 4. RFC 9110 / 9112: HTTP/1.1 CL+TE response smuggling, conflicting Content-Length,
    //    obs-fold, whitespace before colon, and CR/LF request injection MUST be rejected.
    const std::string_view cl_te_smuggle = "HTTP/1.1 200 OK\r\n"
                                           "Content-Length: 4\r\n"
                                           "Transfer-Encoding: chunked\r\n\r\n"
                                           "0\r\n\r\n";
    EXPECT_EQ(charon::http::parse_response(as_bytes(cl_te_smuggle)).err(),
              charon::core::error::malformed_packet);

    const std::string_view conflicting_cl = "HTTP/1.1 200 OK\r\n"
                                            "Content-Length: 4\r\n"
                                            "Content-Length: 8\r\n\r\n";
    EXPECT_EQ(charon::http::parse_response(as_bytes(conflicting_cl)).err(),
              charon::core::error::malformed_packet);

    const std::string_view obs_fold = "HTTP/1.1 200 OK\r\n"
                                      "X-Header: foo\r\n"
                                      " bar\r\n\r\n";
    EXPECT_EQ(charon::http::parse_response(as_bytes(obs_fold)).err(),
              charon::core::error::malformed_packet);

    const std::string_view ws_before_colon = "HTTP/1.1 200 OK\r\n"
                                             "Content-Length : 0\r\n\r\n";
    EXPECT_EQ(charon::http::parse_response(as_bytes(ws_before_colon)).err(),
              charon::core::error::malformed_packet);

    std::array<uint8_t, 256U> req_buf{};
    const charon::http::request injected_req{
        charon::http::method::get, "/ok\r\nInjected: 1", "example.com", {}, {},
    };
    EXPECT_EQ(charon::http::write_request(injected_req, req_buf).err(),
              charon::core::error::invalid_argument);
}
