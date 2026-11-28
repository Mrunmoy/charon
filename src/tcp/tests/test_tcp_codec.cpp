// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/byte_order.hpp"
#include "charon/tcp/congestion.hpp"
#include "charon/tcp/header.hpp"
#include "charon/tcp/rtt.hpp"
#include "charon/tcp/seq.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace
{

// Helper to stamp a valid IPv4/TCP checksum on a synthetic test segment.
void stamp_checksum(const charon::tcp::ipv4_endpoints& ep, std::span<uint8_t> seg) noexcept
{
    charon::core::store_be16(seg.subspan<16U, 2U>(), 0U);
    const uint16_t csum = charon::tcp::compute_ipv4_checksum(ep, seg);
    charon::core::store_be16(seg.subspan<16U, 2U>(), csum);
}

} // namespace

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
    EXPECT_EQ(expected_hdr_len, 40U);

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

    // Bit flip triggers bad_checksum; truncated buffer triggers invalid_length.
    seg[44] ^= 0x01U;
    EXPECT_EQ(charon::tcp::parse_header(vec_ep, seg).err(), charon::core::error::bad_checksum);
    const std::array<uint8_t, 19> short_buf{};
    EXPECT_EQ(charon::tcp::parse_header(vec_ep, short_buf).err(),
              charon::core::error::invalid_length);
}

TEST(tcp_header, option_parser_error_paths_unknown_skip_and_overflow)
{
    const charon::tcp::ipv4_endpoints ep{
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U),
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U),
    };

    // Data offset < 5 (doff = 4 -> 16B) and > segment size (doff = 7 -> 28B on 20B buf).
    std::array<uint8_t, 20> bad_doff{};
    bad_doff[12] = 0x40U;
    stamp_checksum(ep, bad_doff);
    EXPECT_EQ(charon::tcp::parse_header(ep, bad_doff).err(), charon::core::error::invalid_length);
    bad_doff[12] = 0x70U;
    stamp_checksum(ep, bad_doff);
    EXPECT_EQ(charon::tcp::parse_header(ep, bad_doff).err(), charon::core::error::invalid_length);

    // Table-driven malformed 4-byte option areas (24-byte TCP header, doff = 6).
    const std::array<std::array<uint8_t, 4>, 9> bad_opts = {{
        {0x02U, 0x00U, 0x00U, 0x00U}, // len == 0
        {0x02U, 0x01U, 0x00U, 0x00U}, // len == 1 (< 2)
        {0x02U, 0x08U, 0x05U, 0xB4U}, // len exceeds options area
        {0x01U, 0x01U, 0x01U, 0x02U}, // kind at last byte with no length byte
        {0x02U, 0x03U, 0x05U, 0x00U}, // MSS len != 4
        {0x03U, 0x04U, 0x07U, 0x00U}, // Window Scale len != 3
        {0x08U, 0x04U, 0x00U, 0x00U}, // Timestamps len != 10
        {0x05U, 0x02U, 0x00U, 0x00U}, // SACK len == 2 (0 blocks)
        {0x05U, 0x03U, 0x00U, 0x00U}, // SACK len not multiple of 8 + 2
    }};
    for (const std::array<uint8_t, 4>& opt : bad_opts)
    {
        std::array<uint8_t, 24> pkt{};
        pkt[12] = 0x60U; // doff = 6 (24 bytes)
        std::copy(opt.begin(), opt.end(), pkt.begin() + 20);
        stamp_checksum(ep, pkt);
        EXPECT_EQ(charon::tcp::parse_header(ep, pkt).err(), charon::core::error::malformed_packet);
    }

    // Valid NOP + unknown option (kind=99, len=4) + MSS(1400) + EOL skipped/parsed cleanly.
    std::array<uint8_t, 32> mixed{};
    mixed[12] = 0x80U; // doff = 8 (32 bytes, 12 bytes of options)
    mixed[20] = 0x01U; // NOP
    mixed[21] = 99U;   // unknown kind
    mixed[22] = 4U;    // unknown len
    mixed[23] = 0xAAU;
    mixed[24] = 0xBBU;
    mixed[25] = 0x02U; // MSS
    mixed[26] = 4U;
    mixed[27] = 0x05U;
    mixed[28] = 0x78U; // 1400
    mixed[29] = 0x00U; // EOL (stops scan even if trailing bytes exist)
    mixed[30] = 0x02U; // garbage after EOL ignored
    mixed[31] = 0x00U;
    stamp_checksum(ep, mixed);
    const charon::core::result<charon::tcp::header> ok_mixed = charon::tcp::parse_header(ep, mixed);
    ASSERT_TRUE(ok_mixed.has_value());
    EXPECT_TRUE(ok_mixed.value().options.has_mss);
    EXPECT_EQ(ok_mixed.value().options.mss, 1400U);

    // write_segment_header returns invalid_length when options exceed 40 bytes.
    charon::tcp::header overflow_hdr{};
    overflow_hdr.options.has_mss = true;
    overflow_hdr.options.mss = 1460U;
    overflow_hdr.options.has_timestamps = true;
    overflow_hdr.options.sack_count = 4U; // 4 + 10 + 34 = 48 > 40
    std::array<uint8_t, 80> big_buf{};
    EXPECT_EQ(charon::tcp::write_segment_header(overflow_hdr, ep, big_buf).err(),
              charon::core::error::invalid_length);
}

TEST(tcp_rtt, rfc6298_jacobson_karels_fixed_point_and_exponential_backoff)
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

    // Scaled fixed-point convergence: SRTT=20 fed steady 27 ms samples converges to 27 (no drift).
    rtt.reset();
    rtt.update(20U);
    EXPECT_EQ(rtt.srtt_ms(), 20U);
    EXPECT_EQ(rtt.rto_ms(), 1000U);
    for (int i = 0; i < 40; ++i)
    {
        rtt.update(27U);
    }
    EXPECT_EQ(rtt.srtt_ms(), 27U);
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

TEST(tcp_congestion, rfc5681_slow_start_ca_newreno_recovery_and_timeout_recover_gate)
{
    charon::tcp::newreno_controller cc(1460U, 1000U);
    // RFC 3390: For SMSS = 1460, IW = min(4 * 1460, max(2 * 1460, 4380)) = 4380.
    EXPECT_EQ(cc.cwnd(), 4380U);
    EXPECT_FALSE(cc.in_recovery());

    // Slow start grows cwnd by 1 SMSS per full-segment ACK.
    EXPECT_EQ(cc.on_new_ack(2460U, 1460U), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.cwnd(), 5840U);

    // 3 duplicate ACKs (> recover 1000) enter NewReno Fast Recovery and request fast_retransmit.
    const charon::tcp::dup_ack_params d1{2460U, 14600U, 20000U};
    EXPECT_EQ(cc.on_dup_ack(d1), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.on_dup_ack(d1), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.on_dup_ack(d1), charon::tcp::cc_action::fast_retransmit);
    EXPECT_TRUE(cc.in_recovery());
    EXPECT_EQ(cc.ssthresh(), 7300U);
    EXPECT_EQ(cc.cwnd(), 7300U + 4380U);

    // Additional dup ACK inflates cwnd by 1 SMSS.
    EXPECT_EQ(cc.on_dup_ack(d1), charon::tcp::cc_action::none);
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

    // RTO timeout sets recover = 30000, cwnd = 1 SMSS, ssthresh = max(flight/2, 2*SMSS).
    cc.on_timeout(10000U, 30000U);
    EXPECT_EQ(cc.cwnd(), 1460U);
    EXPECT_EQ(cc.ssthresh(), 5000U);
    EXPECT_FALSE(cc.in_recovery());

    // RFC 6582 §3.2 step 1: 3 dup ACKs with ack_num <= recover (30000) MUST NOT re-enter recovery.
    const charon::tcp::dup_ack_params pre_recover{25000U, 5000U, 30000U};
    EXPECT_EQ(cc.on_dup_ack(pre_recover), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.on_dup_ack(pre_recover), charon::tcp::cc_action::none);
    EXPECT_EQ(cc.on_dup_ack(pre_recover), charon::tcp::cc_action::none);
    EXPECT_FALSE(cc.in_recovery());
    EXPECT_EQ(cc.ssthresh(), 5000U);
}
