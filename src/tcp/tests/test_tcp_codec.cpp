// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/byte_order.hpp"
#include "charon/tcp/congestion.hpp"
#include "charon/tcp/header.hpp"
#include "charon/tcp/rtt.hpp"
#include "charon/tcp/seq.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>

TEST(tcp_seq, modulo_2_32_wraparound_comparisons)
{
    EXPECT_TRUE(charon::tcp::seq_lt(0xFFFFFFF0U, 0x00000010U));
    EXPECT_TRUE(charon::tcp::seq_gt(0x00000010U, 0xFFFFFFF0U));
    EXPECT_EQ(charon::tcp::seq_diff(0x00000010U, 0xFFFFFFF0U), 32);
    EXPECT_TRUE(charon::tcp::seq_le(100U, 100U));
    EXPECT_TRUE(charon::tcp::seq_ge(100U, 100U));
    EXPECT_TRUE(charon::tcp::seq_in_half_open(0x00000005U, 0xFFFFFFF0U, 0x00000010U));
    EXPECT_FALSE(charon::tcp::seq_in_half_open(0x00000010U, 0xFFFFFFF0U, 0x00000010U));
    EXPECT_TRUE(charon::tcp::seq_in_closed(0x00000010U, 0xFFFFFFF0U, 0x00000010U));
}

TEST(tcp_header, fixed_checksum_vector_options_round_trip_and_validation)
{
    // Independent fixed test vector:
    // src=192.168.1.1, dst=192.168.1.2, proto=6, len=20, sport=5000 (0x1388), dport=80 (0x0050),
    // seq=1, ack=0, doff=5, flags=SYN(0x02), wnd=8192 (0x2000) -> expected checksum = 0xF8B5.
    const charon::tcp::ipv4_endpoints vec_ep{
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 1U),
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 2U),
    };
    const std::array<uint8_t, 20> vec_syn = {
        0x13U, 0x88U, 0x00U, 0x50U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x50U, 0x02U, 0x20U, 0x00U, 0xF8U, 0xB5U, 0x00U, 0x00U,
    };
    const charon::core::result<charon::tcp::header> vec_parsed =
        charon::tcp::parse_header(vec_ep, vec_syn);
    ASSERT_TRUE(vec_parsed.has_value());
    EXPECT_EQ(vec_parsed.value().src_port, 5000U);
    EXPECT_EQ(vec_parsed.value().dst_port, 80U);
    EXPECT_EQ(vec_parsed.value().seq_num, 1U);
    EXPECT_EQ(vec_parsed.value().flags, charon::tcp::k_flag_syn);
    EXPECT_EQ(vec_parsed.value().window, 8192U);
    EXPECT_EQ(vec_parsed.value().checksum, 0xF8B5U);

    // Serialize SYN with MSS, Window Scale (clamped to 14), SACK-Permitted, Timestamps, + payload.
    charon::tcp::header hdr{};
    hdr.src_port = 51000U;
    hdr.dst_port = 443U;
    hdr.seq_num = 0x11223344U;
    hdr.ack_num = 0x55667788U;
    hdr.flags = static_cast<uint8_t>(charon::tcp::k_flag_syn | charon::tcp::k_flag_ack);
    hdr.window = 32768U;
    hdr.options.has_mss = true;
    hdr.options.mss = 1460U;
    hdr.options.has_window_scale = true;
    hdr.options.window_scale = 20U; // RFC 7323 §2.3 clamps > 14 to 14
    hdr.options.sack_permitted = true;
    hdr.options.has_timestamps = true;
    hdr.options.ts_val = 1000U;
    hdr.options.ts_ecr = 900U;

    const size_t expected_hdr_len =
        charon::tcp::k_min_header_size + charon::tcp::encoded_options_size(hdr.options);
    EXPECT_EQ(expected_hdr_len, 40U); // 20 + round4(4 + 3 + 2 + 10 = 19) = 40

    std::array<uint8_t, 45> seg{};
    seg[40] = 'h';
    seg[41] = 'e';
    seg[42] = 'l';
    seg[43] = 'l';
    seg[44] = 'o';

    const charon::core::result<size_t> written =
        charon::tcp::write_segment_header(hdr, vec_ep, seg);
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), 40U);

    const charon::core::result<charon::tcp::header> parsed = charon::tcp::parse_header(vec_ep, seg);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().header_bytes, 40U);
    EXPECT_TRUE(parsed.value().options.has_mss);
    EXPECT_EQ(parsed.value().options.mss, 1460U);
    EXPECT_TRUE(parsed.value().options.has_window_scale);
    EXPECT_EQ(parsed.value().options.window_scale, 14U);
    EXPECT_TRUE(parsed.value().options.sack_permitted);
    EXPECT_TRUE(parsed.value().options.has_timestamps);
    EXPECT_EQ(parsed.value().options.ts_val, 1000U);
    EXPECT_EQ(parsed.value().options.ts_ecr, 900U);

    // SACK blocks round-trip.
    charon::tcp::header sack_hdr{};
    sack_hdr.src_port = 80U;
    sack_hdr.dst_port = 51000U;
    sack_hdr.flags = charon::tcp::k_flag_ack;
    sack_hdr.options.sack_count = 2U;
    sack_hdr.options.sack_blocks[0] = {1000U, 2000U};
    sack_hdr.options.sack_blocks[1] = {3000U, 4500U};
    std::array<uint8_t, 40> sack_seg{};
    const charon::core::result<size_t> sack_len =
        charon::tcp::write_segment_header(sack_hdr, vec_ep, sack_seg);
    ASSERT_TRUE(sack_len.has_value());
    EXPECT_EQ(sack_len.value(), 40U);
    const charon::core::result<charon::tcp::header> sack_parsed =
        charon::tcp::parse_header(vec_ep, sack_seg);
    ASSERT_TRUE(sack_parsed.has_value());
    ASSERT_EQ(sack_parsed.value().options.sack_count, 2U);
    EXPECT_EQ(sack_parsed.value().options.sack_blocks[0].left_edge, 1000U);
    EXPECT_EQ(sack_parsed.value().options.sack_blocks[1].right_edge, 4500U);

    // Bit flip triggers bad_checksum; truncated buffer / invalid option length rejected.
    seg[44] ^= 0x01U;
    EXPECT_EQ(charon::tcp::parse_header(vec_ep, seg).err(), charon::core::error::bad_checksum);
    const std::array<uint8_t, 19> short_buf{};
    EXPECT_EQ(charon::tcp::parse_header(vec_ep, short_buf).err(),
              charon::core::error::invalid_length);
}

TEST(tcp_rtt, rfc6298_jacobson_karels_and_exponential_backoff)
{
    charon::tcp::rtt_estimator rtt;
    EXPECT_FALSE(rtt.initialized());
    EXPECT_EQ(rtt.rto_ms(), 1000U);

    // First sample R = 400 ms -> SRTT = 400, RTTVAR = 200, RTO = 400 + 800 = 1200 ms.
    rtt.update(400U);
    EXPECT_TRUE(rtt.initialized());
    EXPECT_EQ(rtt.srtt_ms(), 400U);
    EXPECT_EQ(rtt.rttvar_ms(), 200U);
    EXPECT_EQ(rtt.rto_ms(), 1200U);

    // Small RTT sample R = 20 ms clamps RTO to 1000 ms floor (RFC 6298 §2.4).
    rtt.reset();
    rtt.update(20U);
    EXPECT_EQ(rtt.srtt_ms(), 20U);
    EXPECT_EQ(rtt.rto_ms(), 1000U);

    // Subsequent sample converges smoothly.
    rtt.update(60U);
    EXPECT_EQ(rtt.srtt_ms(), 25U);
    EXPECT_EQ(rtt.rto_ms(), 1000U);

    // Backoff doubles up to 60 s cap (RFC 6298 §5.5).
    rtt.backoff();
    EXPECT_EQ(rtt.rto_ms(), 2000U);
    for (int i = 0; i < 10; ++i)
    {
        rtt.backoff();
    }
    EXPECT_EQ(rtt.rto_ms(), charon::tcp::k_max_rto_ms);
}

TEST(tcp_congestion, rfc5681_slow_start_ca_newreno_recovery_and_timeout)
{
    charon::tcp::newreno_controller cc(1460U);
    // RFC 5681 §3.1: For SMSS = 1460 (1095 < SMSS <= 2190), IW = min(3 * 1460, 4380) = 4380.
    EXPECT_EQ(cc.cwnd(), 4380U);
    EXPECT_FALSE(cc.in_recovery());

    // Slow start grows cwnd by 1 SMSS per full-segment ACK.
    EXPECT_EQ(cc.on_new_ack(1461U, 1460U), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.cwnd(), 5840U);

    // 3 duplicate ACKs enter NewReno Fast Recovery and request fast_retransmit.
    EXPECT_EQ(cc.on_dup_ack(14600U, 20000U), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.on_dup_ack(14600U, 20000U), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.on_dup_ack(14600U, 20000U), charon::tcp::cc_action::fast_retransmit);
    EXPECT_TRUE(cc.in_recovery());
    EXPECT_EQ(cc.ssthresh(), 7300U);
    EXPECT_EQ(cc.cwnd(), 7300U + 4380U);

    // Additional dup ACK inflates cwnd by 1 SMSS.
    EXPECT_EQ(cc.on_dup_ack(14600U, 20000U), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.cwnd(), 7300U + 5840U);

    // NewReno partial ACK (< recover 20000) keeps recovery active and requests fast_retransmit.
    EXPECT_EQ(cc.on_new_ack(16000U, 1460U), charon::tcp::cc_action::fast_retransmit);
    EXPECT_TRUE(cc.in_recovery());

    // Full ACK (>= recover 20000) exits Fast Recovery with cwnd = ssthresh.
    EXPECT_EQ(cc.on_new_ack(20000U, 4000U), charon::tcp::cc_action::none);
    EXPECT_FALSE(cc.in_recovery());
    EXPECT_EQ(cc.cwnd(), 7300U);

    // Congestion Avoidance: 5 full-segment ACKs (7300 bytes) grow cwnd by 1 SMSS.
    for (int i = 0; i < 5; ++i)
    {
        EXPECT_EQ(cc.on_new_ack(20000U + static_cast<uint32_t>((i + 1) * 1460), 1460U),
                  charon::tcp::cc_action::none);
    }
    EXPECT_EQ(cc.cwnd(), 7300U + 1460U);

    // RTO timeout resets cwnd to 1 SMSS and ssthresh = max(flight/2, 2*SMSS).
    cc.on_timeout(10000U, 30000U);
    EXPECT_EQ(cc.cwnd(), 1460U);
    EXPECT_EQ(cc.ssthresh(), 5000U);
    EXPECT_FALSE(cc.in_recovery());
}
