// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/arp/packet.hpp"
#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmp/packet.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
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
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_host_mac = {0x02U, 0x10U, 0x20U, 0x30U, 0x40U, 0x01U};
constexpr std::array<uint8_t, 6> k_peer_mac = {0x02U, 0x10U, 0x20U, 0x30U, 0x40U, 0x02U};

class udp_capture final : public charon::udp::datagram_observer
{
public:
    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        ++rx_count;
        last_src_port = info.src_port;
        last_dst_port = info.dst_port;
        last_payload.assign(payload.begin(), payload.end());
    }

    size_t rx_count{0};
    uint16_t last_src_port{0};
    uint16_t last_dst_port{0};
    std::vector<uint8_t> last_payload;
};

struct l2_l3_stack
{
    const charon::netif::ipv4_address local_ip{
        charon::netif::ipv4_address::from_octets(192U, 168U, 10U, 1U)};
    const charon::netif::ipv4_address peer_ip{
        charon::netif::ipv4_address::from_octets(192U, 168U, 10U, 2U)};
    const charon::netif::ipv4_address netmask{
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U)};

    charon::pal::mock::mock_clock clk{1000U};
    charon::pal::mock::mock_entropy rng{0xCAFEBABEU};
    charon::pal::mock::mock_frame_driver<16U> drv{k_host_mac};
    charon::core::packet_pool<1600U, 16U, 64U> pool;
    charon::core::event_bus<4U, 16U> bus;
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::icmp::icmp_layer icmp;
    charon::udp::udp_layer udp;

    l2_l3_stack()
        : nif(0U, {drv, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , icmp(ipv4)
        , udp({ipv4, &rng})
    {
        EXPECT_EQ(
            nif.set_ipv4_config({local_ip, netmask,
                                 charon::netif::ipv4_address::from_octets(192U, 168U, 10U, 254U)}),
            charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp), charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4),
                  charon::core::error::ok);
        EXPECT_EQ(ipv4.register_handler(charon::ipv4::protocol::icmp, icmp),
                  charon::core::error::ok);
        EXPECT_EQ(ipv4.register_handler(charon::ipv4::protocol::udp, udp), charon::core::error::ok);
    }

    [[nodiscard]] charon::core::error inject(const std::span<const uint8_t> raw_frame) noexcept
    {
        const charon::core::error push_err = drv.inject_rx(raw_frame);
        if (push_err != charon::core::error::ok)
        {
            return push_err;
        }
        charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
        if (!rx)
        {
            return rx.err();
        }
        return eth.on_rx(nif, std::move(rx.value()));
    }

    void prime_peer_arp()
    {
        std::array<uint8_t, charon::eth::k_header_size + charon::arp::k_packet_size> frame{};
        const charon::eth::frame_header eh{
            {k_host_mac}, {k_peer_mac}, static_cast<uint16_t>(charon::eth::ethertype::arp)};
        ASSERT_EQ(charon::eth::write_header(eh, frame), charon::core::error::ok);
        const charon::arp::packet req{charon::arp::opcode::request,
                                      {k_peer_mac},
                                      peer_ip,
                                      charon::netif::mac_address::zero(),
                                      local_ip};
        ASSERT_EQ(charon::arp::write_packet(
                      req, std::span<uint8_t>(frame).subspan(charon::eth::k_header_size)),
                  charon::core::error::ok);
        ASSERT_EQ(inject(frame), charon::core::error::ok);
        // Drain the ARP reply so TX queue starts empty for subsequent assertions.
        ASSERT_EQ(drv.tx_pending(), 1U);
        charon::pal::mock::captured_frame reply{};
        ASSERT_TRUE(drv.pop_tx(reply));
        EXPECT_GE(reply.length, charon::eth::k_min_frame_size);
    }
};

[[nodiscard]] std::vector<uint8_t> build_eth_ipv4_frame(
    const charon::netif::mac_address dst_mac, const charon::netif::mac_address src_mac,
    const charon::netif::ipv4_address src_ip, const charon::netif::ipv4_address dst_ip,
    const charon::ipv4::protocol proto, const std::span<const uint8_t> payload,
    const size_t ip_option_bytes = 0U, const size_t trailing_pad = 0U)
{
    const size_t ihl = charon::ipv4::k_min_header_size + ip_option_bytes;
    const size_t total_len = ihl + payload.size();
    std::vector<uint8_t> frame(charon::eth::k_header_size + total_len + trailing_pad, 0U);
    const charon::eth::frame_header eh{dst_mac, src_mac,
                                       static_cast<uint16_t>(charon::eth::ethertype::ipv4)};
    EXPECT_EQ(charon::eth::write_header(eh, frame), charon::core::error::ok);

    const std::span<uint8_t> ip = std::span<uint8_t>(frame).subspan(charon::eth::k_header_size);
    ip[0] = static_cast<uint8_t>((4U << 4U) | (ihl / 4U));
    charon::core::store_be16(ip.subspan<2U, 2U>(), static_cast<uint16_t>(total_len));
    ip[8] = 64U;
    ip[9] = static_cast<uint8_t>(proto);
    charon::core::store_be32(ip.subspan<12U, 4U>(), src_ip.value);
    charon::core::store_be32(ip.subspan<16U, 4U>(), dst_ip.value);
    // Fill any IPv4 option bytes with NOP (0x01) per RFC 791.
    for (size_t i = charon::ipv4::k_min_header_size; i < ihl; ++i)
    {
        ip[i] = 0x01U;
    }
    const uint16_t csum = charon::core::internet_checksum(ip.subspan(0U, ihl));
    charon::core::store_be16(ip.subspan<10U, 2U>(), csum);

    std::copy(payload.begin(), payload.end(), ip.begin() + static_cast<std::ptrdiff_t>(ihl));
    return frame;
}

} // namespace

// ── RFC 894 / IEEE 802.3 / IEEE 802.1Q Ethernet conformance ──

TEST(conformance_l2_l3, rfc894_and_8021q_ethernet_framing_and_filtering_guards)
{
    l2_l3_stack st;

    // 1. IEEE 802.3 length field (< 0x0600) MUST be rejected as unsupported_protocol.
    std::array<uint8_t, 60U> len_frame{};
    std::copy(k_host_mac.begin(), k_host_mac.end(), len_frame.begin());
    std::copy(k_peer_mac.begin(), k_peer_mac.end(), len_frame.begin() + 6);
    len_frame[12] = 0x05U;
    len_frame[13] = 0xDCU; // 1500 (802.3 length, not Ethernet II EtherType).
    EXPECT_EQ(st.inject(len_frame), charon::core::error::unsupported_protocol);

    // 2. Multicast source MAC MUST be rejected as malformed_packet (IEEE 802.3).
    std::array<uint8_t, 60U> mcast_src = len_frame;
    mcast_src[6] = 0x01U; // I/G bit set in source MAC.
    mcast_src[12] = 0x08U;
    mcast_src[13] = 0x00U;
    EXPECT_EQ(st.inject(mcast_src), charon::core::error::malformed_packet);

    // 3. Reflected frame sourced from our own MAC MUST be silently filtered when non-promiscuous.
    std::array<uint8_t, 60U> self_src = len_frame;
    std::copy(k_host_mac.begin(), k_host_mac.end(), self_src.begin() + 6);
    self_src[12] = 0x08U;
    self_src[13] = 0x00U;
    const uint32_t filtered_before = st.eth.stats().rx_filtered;
    EXPECT_EQ(st.inject(self_src), charon::core::error::ok);
    EXPECT_EQ(st.eth.stats().rx_filtered, filtered_before + 1U);

    // 4. IEEE 802.1Q reserved VID 4095 MUST be rejected, and QinQ (0x88A8 / nested 0x8100)
    // rejected.
    std::array<uint8_t, 64U> bad_vlan{};
    std::copy(k_host_mac.begin(), k_host_mac.end(), bad_vlan.begin());
    std::copy(k_peer_mac.begin(), k_peer_mac.end(), bad_vlan.begin() + 6);
    bad_vlan[12] = 0x81U;
    bad_vlan[13] = 0x00U;
    bad_vlan[14] = 0x0FU;
    bad_vlan[15] = 0xFFU; // VID 4095 (reserved).
    bad_vlan[16] = 0x08U;
    bad_vlan[17] = 0x00U;
    EXPECT_EQ(st.inject(bad_vlan), charon::core::error::malformed_packet);

    bad_vlan[14] = 0x00U;
    bad_vlan[15] = 0x64U; // VID 100.
    bad_vlan[16] = 0x88U;
    bad_vlan[17] = 0xA8U; // S-TAG QinQ inner type.
    EXPECT_EQ(st.inject(bad_vlan), charon::core::error::unsupported_protocol);
}

// ── RFC 826 ARP conformance ──────────────────────────────────

TEST(conformance_l2_l3, rfc826_arp_validation_cache_isolation_and_60b_reply)
{
    l2_l3_stack st;

    // 1. Unsolicited ARP reply for another target IP MUST NOT pollute an empty ARP cache.
    std::array<uint8_t, charon::eth::k_header_size + charon::arp::k_packet_size> frame{};
    const charon::eth::frame_header eh{
        {k_host_mac}, {k_peer_mac}, static_cast<uint16_t>(charon::eth::ethertype::arp)};
    ASSERT_EQ(charon::eth::write_header(eh, frame), charon::core::error::ok);
    const charon::arp::packet other_target{
        charon::arp::opcode::reply,
        {k_peer_mac},
        st.peer_ip,
        {k_host_mac},
        charon::netif::ipv4_address::from_octets(192U, 168U, 10U, 99U),
    };
    ASSERT_EQ(charon::arp::write_packet(
                  other_target, std::span<uint8_t>(frame).subspan(charon::eth::k_header_size)),
              charon::core::error::ok);
    EXPECT_EQ(st.inject(frame), charon::core::error::ok);
    EXPECT_EQ(st.arp.entry_count(), 0U);
    EXPECT_EQ(st.drv.tx_pending(), 0U);

    // 2. Multicast or all-zero sender MAC MUST be rejected as malformed_packet.
    charon::arp::packet bad_sha = other_target;
    bad_sha.target_ip = st.local_ip;
    bad_sha.sender_mac = charon::netif::mac_address::zero();
    ASSERT_EQ(charon::arp::write_packet(
                  bad_sha, std::span<uint8_t>(frame).subspan(charon::eth::k_header_size)),
              charon::core::error::ok);
    EXPECT_EQ(st.inject(frame), charon::core::error::malformed_packet);
    EXPECT_EQ(st.arp.entry_count(), 0U);

    bad_sha.sender_mac = charon::netif::mac_address{{0x01U, 0x00U, 0x5EU, 0x00U, 0x00U, 0x01U}};
    ASSERT_EQ(charon::arp::write_packet(
                  bad_sha, std::span<uint8_t>(frame).subspan(charon::eth::k_header_size)),
              charon::core::error::ok);
    EXPECT_EQ(st.inject(frame), charon::core::error::malformed_packet);
    EXPECT_EQ(st.arp.entry_count(), 0U);

    // 3. Valid ARP request targeting local IP MUST populate cache and transmit >= 60 B padded
    // reply.
    st.prime_peer_arp();
    EXPECT_EQ(st.arp.entry_count(), 1U);
    const charon::core::result<charon::netif::mac_address> resolved =
        st.arp.lookup(st.nif.id(), st.peer_ip);
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(resolved.value(), charon::netif::mac_address{k_peer_mac});
}

// ── RFC 791 / RFC 1122 IPv4 conformance ──────────────────────

TEST(conformance_l2_l3, rfc791_and_rfc1122_ipv4_validation_options_and_pad_trimming)
{
    l2_l3_stack st;
    udp_capture cap;
    ASSERT_TRUE(st.udp.bind({7000U, charon::netif::ipv4_address::any(), cap}).has_value());

    // Build a valid 5-byte UDP datagram.
    std::array<uint8_t, charon::udp::k_header_size + 5U> udp_seg{};
    const std::array<uint8_t, 5U> body = {'h', 'e', 'l', 'l', 'o'};
    std::copy(body.begin(), body.end(), udp_seg.begin() + charon::udp::k_header_size);
    ASSERT_EQ(charon::udp::write_segment_header({6000U, 7000U}, {st.peer_ip, st.local_ip}, udp_seg),
              charon::core::error::ok);

    // 1. Valid IPv4 datagram with 8 bytes of NOP options (IHL=7, 28 B) + 18 B trailing Ethernet
    // padding MUST be accepted, options skipped, and trailing padding trimmed.
    const std::vector<uint8_t> opt_frame =
        build_eth_ipv4_frame({k_host_mac}, {k_peer_mac}, st.peer_ip, st.local_ip,
                             charon::ipv4::protocol::udp, udp_seg, 8U, 18U);
    EXPECT_EQ(st.inject(opt_frame), charon::core::error::ok);
    ASSERT_EQ(cap.rx_count, 1U);
    EXPECT_EQ(cap.last_payload.size(), 5U);
    EXPECT_EQ(cap.last_payload[0], 'h');

    // Prove IPv4 actually trimmed the 18 trailing Ethernet pad bytes: a UDP length claiming the
    // full padded span (13 + 18 = 31 B) must be rejected by UDP as invalid_length.
    std::vector<uint8_t> overlong_udp_frame = opt_frame;
    constexpr size_t udp_off = charon::eth::k_header_size + charon::ipv4::k_min_header_size + 8U;
    const std::span<uint8_t> udp_span = std::span<uint8_t>(overlong_udp_frame).subspan(udp_off);
    charon::core::store_be16(udp_span.subspan<4U, 2U>(), 31U);
    charon::core::store_be16(udp_span.subspan<6U, 2U>(), 0U);
    EXPECT_EQ(st.inject(overlong_udp_frame), charon::core::error::invalid_length);
    EXPECT_EQ(cap.rx_count, 1U);

    // 2. RFC 1122 §3.2.1.2: Corrupted IPv4 header checksum MUST be discarded.
    std::vector<uint8_t> bad_csum = opt_frame;
    bad_csum[charon::eth::k_header_size + 10U] ^= 0xFFU;
    EXPECT_EQ(st.inject(bad_csum), charon::core::error::bad_checksum);
    EXPECT_EQ(cap.rx_count, 1U);

    // 3. RFC 1122 §3.2.1.3: Broadcast or multicast source IP MUST be discarded.
    const std::vector<uint8_t> bcast_src =
        build_eth_ipv4_frame({k_host_mac}, {k_peer_mac}, charon::netif::ipv4_address::broadcast(),
                             st.local_ip, charon::ipv4::protocol::udp, udp_seg);
    EXPECT_EQ(st.inject(bcast_src), charon::core::error::malformed_packet);
    const std::vector<uint8_t> mcast_src = build_eth_ipv4_frame(
        {k_host_mac}, {k_peer_mac}, charon::netif::ipv4_address::from_octets(224U, 0U, 0U, 1U),
        st.local_ip, charon::ipv4::protocol::udp, udp_seg);
    EXPECT_EQ(st.inject(mcast_src), charon::core::error::malformed_packet);
    EXPECT_EQ(cap.rx_count, 1U);
}

// ── RFC 792 / RFC 1122 §3.2.2.6 / RFC 6633 / RFC 6918 ICMPv4 ─

TEST(conformance_l2_l3, rfc792_rfc1122_rfc6633_icmpv4_rules)
{
    l2_l3_stack st;
    st.prime_peer_arp();

    constexpr size_t k_icmp_msg_len = charon::icmp::k_header_size + 4U;
    auto make_icmp = [](const uint8_t type, const uint8_t code)
    {
        std::array<uint8_t, k_icmp_msg_len> msg{};
        msg[8] = 0xDE;
        msg[9] = 0xAD;
        msg[10] = 0xBE;
        msg[11] = 0xEF;
        const charon::icmp::header hdr{type, code, 0U, 0x1234U, 0x0007U};
        EXPECT_EQ(charon::icmp::write_message_header(hdr, msg), charon::core::error::ok);
        return msg;
    };

    // 1. RFC 1122 §3.2.2.6: Broadcast Echo Request MUST NOT elicit an Echo Reply.
    const std::array<uint8_t, k_icmp_msg_len> echo_req =
        make_icmp(static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U);
    const std::vector<uint8_t> bcast_echo = build_eth_ipv4_frame(
        charon::netif::mac_address::broadcast(), {k_peer_mac}, st.peer_ip,
        charon::netif::ipv4_address::broadcast(), charon::ipv4::protocol::icmp, echo_req);
    EXPECT_EQ(st.inject(bcast_echo), charon::core::error::ok);
    EXPECT_EQ(st.drv.tx_pending(), 0U);

    // 2. RFC 6633 / 6918: Source Quench (4) and deprecated types (15..18) MUST be silently ignored.
    const std::array<uint8_t, k_icmp_msg_len> quench =
        make_icmp(static_cast<uint8_t>(charon::icmp::message_type::source_quench), 0U);
    const std::vector<uint8_t> quench_frame = build_eth_ipv4_frame(
        {k_host_mac}, {k_peer_mac}, st.peer_ip, st.local_ip, charon::ipv4::protocol::icmp, quench);
    EXPECT_EQ(st.inject(quench_frame), charon::core::error::ok);
    EXPECT_EQ(st.icmp.stats().rx_deprecated_ignored, 1U);
    EXPECT_EQ(st.drv.tx_pending(), 0U);

    // 3. RFC 1122 §3.2.2: Unknown ICMP type MUST be silently discarded.
    const std::array<uint8_t, k_icmp_msg_len> unknown = make_icmp(250U, 0U);
    const std::vector<uint8_t> unknown_frame = build_eth_ipv4_frame(
        {k_host_mac}, {k_peer_mac}, st.peer_ip, st.local_ip, charon::ipv4::protocol::icmp, unknown);
    EXPECT_EQ(st.inject(unknown_frame), charon::core::error::ok);
    EXPECT_EQ(st.icmp.stats().rx_unknown_ignored, 1U);
    EXPECT_EQ(st.drv.tx_pending(), 0U);

    // 4. Valid unicast Echo Request MUST produce an Echo Reply preserving ID, seq, and payload.
    const std::vector<uint8_t> unicast_echo =
        build_eth_ipv4_frame({k_host_mac}, {k_peer_mac}, st.peer_ip, st.local_ip,
                             charon::ipv4::protocol::icmp, echo_req);
    EXPECT_EQ(st.inject(unicast_echo), charon::core::error::ok);
    ASSERT_EQ(st.drv.tx_pending(), 1U);
    charon::pal::mock::captured_frame reply_frame{};
    ASSERT_TRUE(st.drv.pop_tx(reply_frame));
    const std::span<const uint8_t> reply_span = reply_frame.span();
    const charon::core::result<charon::ipv4::header> rip =
        charon::ipv4::parse_header(reply_span.subspan(charon::eth::k_header_size));
    ASSERT_TRUE(rip.has_value());
    const std::span<const uint8_t> ricmp_bytes =
        reply_span.subspan(charon::eth::k_header_size + rip.value().ihl_bytes,
                           static_cast<size_t>(rip.value().total_length) - rip.value().ihl_bytes);
    const charon::core::result<charon::icmp::header> ricmp =
        charon::icmp::parse_header(ricmp_bytes);
    ASSERT_TRUE(ricmp.has_value());
    EXPECT_EQ(ricmp.value().type, static_cast<uint8_t>(charon::icmp::message_type::echo_reply));
    EXPECT_EQ(ricmp.value().id, 0x1234U);
    EXPECT_EQ(ricmp.value().seq, 0x0007U);
    EXPECT_EQ(ricmp_bytes[8], 0xDEU);
    EXPECT_EQ(ricmp_bytes[11], 0xEFU);
}

// ── RFC 768 UDP conformance ──────────────────────────────────

TEST(conformance_l2_l3, rfc768_udp_checksum_zero_omission_and_0xffff_tx_encoding)
{
    l2_l3_stack st;
    udp_capture cap;
    ASSERT_TRUE(st.udp.bind({8080U, charon::netif::ipv4_address::any(), cap}).has_value());

    // 1. RFC 768: Transmitted UDP checksum of 0x0000 means omitted over IPv4 -> MUST be accepted.
    std::array<uint8_t, charon::udp::k_header_size + 3U> zero_csum_udp{};
    charon::core::store_be16(std::span<uint8_t>(zero_csum_udp).subspan<0U, 2U>(), 4000U);
    charon::core::store_be16(std::span<uint8_t>(zero_csum_udp).subspan<2U, 2U>(), 8080U);
    charon::core::store_be16(std::span<uint8_t>(zero_csum_udp).subspan<4U, 2U>(), 11U);
    // bytes [6..7] left 0x0000.
    zero_csum_udp[8] = 'A';
    zero_csum_udp[9] = 'B';
    zero_csum_udp[10] = 'C';
    const std::vector<uint8_t> frame =
        build_eth_ipv4_frame({k_host_mac}, {k_peer_mac}, st.peer_ip, st.local_ip,
                             charon::ipv4::protocol::udp, zero_csum_udp);
    EXPECT_EQ(st.inject(frame), charon::core::error::ok);
    ASSERT_EQ(cap.rx_count, 1U);
    EXPECT_EQ(cap.last_payload.size(), 3U);

    // 2. Destination port 0 MUST be rejected as malformed_packet.
    std::array<uint8_t, charon::udp::k_header_size + 3U> zero_port_udp = zero_csum_udp;
    charon::core::store_be16(std::span<uint8_t>(zero_port_udp).subspan<2U, 2U>(), 0U);
    const std::vector<uint8_t> bad_port_frame =
        build_eth_ipv4_frame({k_host_mac}, {k_peer_mac}, st.peer_ip, st.local_ip,
                             charon::ipv4::protocol::udp, zero_port_udp);
    EXPECT_EQ(st.inject(bad_port_frame), charon::core::error::malformed_packet);
    EXPECT_EQ(cap.rx_count, 1U);

    // 3. RFC 768: If computed checksum is 0x0000 on TX, it MUST be encoded as 0xFFFF.
    std::array<uint8_t, charon::udp::k_header_size + 2U> tx_seg{};
    const charon::udp::ipv4_endpoints ep{st.local_ip, st.peer_ip};
    const charon::udp::port_pair ports{8080U, 4000U};
    // Solve for the 2-byte payload whose 1's-complement sum with pseudo-header + UDP header is
    // 0xFFFF (so ~sum == 0x0000 -> encoded as 0xFFFF).
    const uint32_t partial =
        charon::ipv4::pseudo_header_sum(ep.src, ep.dst, charon::ipv4::protocol::udp, 10U) +
        static_cast<uint32_t>(ports.src) + static_cast<uint32_t>(ports.dst) + 10U;
    const uint16_t complement = charon::core::finalize_word_sum(partial);
    charon::core::store_be16(std::span<uint8_t>(tx_seg).subspan<8U, 2U>(), complement);
    ASSERT_EQ(charon::udp::write_segment_header(ports, ep, tx_seg), charon::core::error::ok);
    const uint16_t encoded_csum =
        charon::core::load_be16(std::span<const uint8_t>(tx_seg).subspan<6U, 2U>());
    EXPECT_EQ(encoded_csum, 0xFFFFU);
}
