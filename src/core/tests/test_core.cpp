// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/core/error.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/fixed_vector.hpp"
#include "charon/core/object_pool.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/core/ring_buffer.hpp"
#include "charon/core/timer_scheduler.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace
{

struct tracked_move_only
{
    int value{0};
    int* live_count{nullptr};

    tracked_move_only() noexcept = default;

    tracked_move_only(const int v, int* const counter) noexcept
        : value(v)
        , live_count(counter)
    {
        if (live_count != nullptr)
        {
            ++(*live_count);
        }
    }

    ~tracked_move_only() noexcept
    {
        if (live_count != nullptr)
        {
            --(*live_count);
        }
    }

    tracked_move_only(const tracked_move_only&) = delete;
    tracked_move_only& operator=(const tracked_move_only&) = delete;

    tracked_move_only(tracked_move_only&& other) noexcept
        : value(other.value)
        , live_count(other.live_count)
    {
        other.live_count = nullptr;
    }

    tracked_move_only& operator=(tracked_move_only&& other) noexcept
    {
        if (this != &other)
        {
            if (live_count != nullptr)
            {
                --(*live_count);
            }
            value = other.value;
            live_count = other.live_count;
            other.live_count = nullptr;
        }
        return *this;
    }
};

class recording_observer final : public charon::core::event_observer
{
public:
    void on_event(const charon::core::network_event& event) noexcept override
    {
        ++m_count;
        m_last = event;
        if (m_republish_bus != nullptr && m_count == 1U)
        {
            m_last_publish_err =
                m_republish_bus->publish(charon::core::link_state_event{9U, false});
        }
    }

    size_t m_count{0};
    charon::core::network_event m_last{};
    charon::core::event_publisher* m_republish_bus{nullptr};
    charon::core::error m_last_publish_err{charon::core::error::ok};
};

} // namespace

// ── error & result ───────────────────────────────────────────

TEST(core_result, holds_value_and_error)
{
    using charon::core::error;
    using charon::core::result;

    EXPECT_EQ(charon::core::to_string(error::ok), "ok");
    EXPECT_EQ(charon::core::to_string(error::no_buffer), "no_buffer");

    const result<int> ok_res{42};
    EXPECT_TRUE(ok_res.has_value());
    EXPECT_TRUE(static_cast<bool>(ok_res));
    EXPECT_EQ(ok_res.err(), error::ok);
    EXPECT_EQ(ok_res.value(), 42);
    EXPECT_EQ(ok_res.value_or(0), 42);

    const result<int> err_res{error::no_buffer};
    EXPECT_FALSE(err_res.has_value());
    EXPECT_EQ(err_res.err(), error::no_buffer);
    EXPECT_EQ(err_res.value_or(99), 99);
}

TEST(core_result, supports_move_only_types_without_leaks)
{
    int live = 0;
    {
        charon::core::result<tracked_move_only> res{tracked_move_only{7, &live}};
        ASSERT_TRUE(res.has_value());
        EXPECT_EQ(live, 1);
        tracked_move_only moved = std::move(res).value();
        EXPECT_EQ(moved.value, 7);
        EXPECT_EQ(live, 1);
    }
    EXPECT_EQ(live, 0);
}

// ── byte_order / reader / writer ─────────────────────────────

TEST(core_byte_order, round_trip_and_bounds_check)
{
    std::array<uint8_t, 16> buf{};
    charon::core::byte_writer writer(buf);

    EXPECT_EQ(writer.write_u8(0xAAU), charon::core::error::ok);
    EXPECT_EQ(writer.write_be16(0x1234U), charon::core::error::ok);
    EXPECT_EQ(writer.write_be32(0x89ABCDEFU), charon::core::error::ok);
    EXPECT_EQ(writer.write_be64(0x0102030405060708ULL), charon::core::error::ok);
    EXPECT_EQ(writer.write_u8(0x55U), charon::core::error::ok);
    EXPECT_EQ(writer.remaining(), 0U);
    EXPECT_EQ(writer.write_u8(0x00U), charon::core::error::invalid_length);

    charon::core::byte_reader reader(writer.written_span());
    EXPECT_EQ(reader.read_u8().value(), 0xAAU);
    EXPECT_EQ(reader.read_be16().value(), 0x1234U);
    EXPECT_EQ(reader.read_be32().value(), 0x89ABCDEFU);
    EXPECT_EQ(reader.read_be64().value(), 0x0102030405060708ULL);
    EXPECT_EQ(reader.read_u8().value(), 0x55U);
    EXPECT_EQ(reader.read_u8().err(), charon::core::error::invalid_length);
}

// ── RFC 1071 checksum ────────────────────────────────────────

TEST(core_checksum, rfc1071_section3_worked_example_and_streaming)
{
    // RFC 1071 Section 3 example: 00 01 f2 03 f4 f5 f6 f7 -> sum 0xddf2, checksum ~0xddf2 = 0x220d
    const std::array<uint8_t, 8> sample = {0x00U, 0x01U, 0xF2U, 0x03U, 0xF4U, 0xF5U, 0xF6U, 0xF7U};
    EXPECT_EQ(charon::core::internet_checksum(sample), 0x220DU);

    // Split across odd-length chunks: [3 bytes] + [2 bytes] + [3 bytes]
    charon::core::checksum_accumulator acc;
    acc.add_bytes(std::span<const uint8_t>(sample.data(), 3U));
    acc.add_bytes(std::span<const uint8_t>(sample.data() + 3U, 2U));
    acc.add_bytes(std::span<const uint8_t>(sample.data() + 5U, 3U));
    EXPECT_EQ(acc.finalize(), 0x220DU);

    // Verify with checksum appended
    std::array<uint8_t, 10> with_cksum{};
    for (size_t i = 0U; i < sample.size(); ++i)
    {
        with_cksum[i] = sample[i];
    }
    charon::core::store_be16(std::span<uint8_t, 2>(with_cksum.data() + 8U, 2U), 0x220DU);
    EXPECT_TRUE(charon::core::verify_checksum(with_cksum));
    with_cksum[2] ^= 0x01U;
    EXPECT_FALSE(charon::core::verify_checksum(with_cksum));
}

TEST(core_checksum, odd_length_buffer)
{
    const std::array<uint8_t, 3> odd = {0x12U, 0x34U, 0x56U};
    // Words: 0x1234 + 0x5600 = 0x6834 -> ~0x6834 = 0x97CB
    EXPECT_EQ(charon::core::internet_checksum(odd), 0x97CBU);
}

TEST(core_checksum, long_stream_does_not_overflow_accumulator)
{
    // Stream >132 KiB of 0xFF words: one's-complement sum of all-ones is 0xFFFF -> checksum 0x0000.
    std::array<uint8_t, 1024> chunk{};
    chunk.fill(0xFFU);
    charon::core::checksum_accumulator acc;
    for (size_t i = 0U; i < 140U; ++i)
    {
        acc.add_bytes(chunk);
    }
    EXPECT_EQ(acc.finalize(), 0x0000U);
}

TEST(core_checksum, unaligned_offsets_mod4_lengths_streaming_odd_and_reference_equivalence)
{
    auto ref_checksum = [](const std::span<const uint8_t> data) noexcept -> uint16_t
    {
        uint32_t sum = 0U;
        size_t i = 0U;
        while (i + 1U < data.size())
        {
            sum += (static_cast<uint32_t>(data[i]) << 8U) | static_cast<uint32_t>(data[i + 1U]);
            i += 2U;
        }
        if (i < data.size())
        {
            sum += static_cast<uint32_t>(data[i]) << 8U;
        }
        while ((sum >> 16U) != 0U)
        {
            sum = (sum & 0xFFFFU) + (sum >> 16U);
        }
        return static_cast<uint16_t>(~sum);
    };

    // Build a deterministic 4096-byte pattern and test unaligned offsets 0..3 and lengths 0..31.
    std::array<uint8_t, 4100> buf{};
    for (size_t i = 0U; i < buf.size(); ++i)
    {
        buf[i] = static_cast<uint8_t>((i * 73U + 19U) & 0xFFU);
    }

    for (size_t off = 0U; off < 4U; ++off)
    {
        for (size_t len = 0U; len < 32U; ++len)
        {
            const std::span<const uint8_t> slice(buf.data() + off, len);
            EXPECT_EQ(charon::core::internet_checksum(slice), ref_checksum(slice))
                << "off=" << off << " len=" << len;
        }
        const std::span<const uint8_t> large(buf.data() + off, 4096U);
        EXPECT_EQ(charon::core::internet_checksum(large), ref_checksum(large)) << "off=" << off;
    }

    // Carry odd_pending across multiple odd-length chunks (1 + 3 + 5 + 7 + 1 = 17 bytes).
    const std::span<const uint8_t> stream_slice(buf.data() + 1U, 17U);
    charon::core::checksum_accumulator acc;
    acc.add_bytes(stream_slice.subspan(0U, 1U));
    acc.add_bytes(stream_slice.subspan(1U, 3U));
    acc.add_bytes(stream_slice.subspan(4U, 5U));
    acc.add_bytes(stream_slice.subspan(9U, 7U));
    acc.add_bytes(stream_slice.subspan(16U, 1U));
    EXPECT_EQ(acc.finalize(), ref_checksum(stream_slice));

    // All-0xFF odd and even buffers (maximum carry propagation).
    std::array<uint8_t, 37> all_ff{};
    all_ff.fill(0xFFU);
    EXPECT_EQ(charon::core::internet_checksum(all_ff), ref_checksum(all_ff));
    EXPECT_EQ(charon::core::internet_checksum(std::span<const uint8_t>(all_ff).first(36U)),
              0x0000U);

    // Streaming with m_odd_pending=true across tail lengths 0..17 (exercises pairs, >=4, >=2, ==1).
    for (size_t tail = 0U; tail <= 17U; ++tail)
    {
        const std::span<const uint8_t> full(buf.data(), 1U + tail);
        charon::core::checksum_accumulator odd_acc;
        odd_acc.add_bytes(full.first(1U));
        odd_acc.add_bytes(full.subspan(1U));
        EXPECT_EQ(odd_acc.finalize(), ref_checksum(full)) << "tail=" << tail;
    }

    // Interleave add_u16 / add_u32 with both even and odd-aligned add_bytes streams.
    {
        const std::array<uint8_t, 12> expected = {0x12U, 0x34U, 0x56U, 0x78U, 0x9AU, 0xBCU,
                                                  0xDEU, 0xF0U, 0x11U, 0x22U, 0x33U, 0x44U};
        charon::core::checksum_accumulator even_acc;
        even_acc.add_u16(0x1234U);
        even_acc.add_u32(0x56789ABCU);
        even_acc.add_bytes(std::span<const uint8_t>(expected).subspan(6U, 2U));
        even_acc.add_u32(0x11223344U);
        EXPECT_EQ(even_acc.finalize(), ref_checksum(expected));

        charon::core::checksum_accumulator odd_acc;
        odd_acc.add_bytes(std::span<const uint8_t>(expected).subspan(0U, 1U)); // odd_pending=true
        odd_acc.add_u16(0x3456U);
        odd_acc.add_u32(0x789ABCDEU);
        odd_acc.add_bytes(std::span<const uint8_t>(expected).subspan(7U, 1U)); // odd_pending=false
        odd_acc.add_u32(0x11223344U);
        EXPECT_EQ(odd_acc.finalize(), ref_checksum(expected));
    }
}

TEST(core_checksum, rfc1624_checksum_adjust_matches_full_recomputation_and_wraps)
{
    std::array<uint8_t, 12> msg = {0x08U, 0x00U, 0x00U, 0x00U, 0x12U, 0x34U,
                                   0x00U, 0x01U, 0xAAU, 0xBBU, 0xCCU, 0xDDU};
    const uint16_t orig = charon::core::internet_checksum(msg);
    const uint16_t updated = charon::core::checksum_adjust(orig, 0x0800U, 0x0000U);
    msg[0] = 0x00U;
    EXPECT_EQ(updated, charon::core::internet_checksum(msg));

    // Wrap-around case: choose payload so orig checksum is >= 0xF800 (wrap when adding 0x0800).
    std::array<uint8_t, 8> wrap_msg = {0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x02U};
    const uint16_t wrap_orig = charon::core::internet_checksum(wrap_msg);
    ASSERT_GE(wrap_orig, 0xF700U);
    const uint16_t wrap_upd = charon::core::checksum_adjust(wrap_orig, 0x0800U, 0x0000U);
    wrap_msg[0] = 0x00U;
    wrap_msg[2] = static_cast<uint8_t>((wrap_upd >> 8U) & 0xFFU);
    wrap_msg[3] = static_cast<uint8_t>(wrap_upd & 0xFFU);
    EXPECT_TRUE(charon::core::verify_checksum(wrap_msg));
}

TEST(core_checksum, verify_checksum_20_matches_generic_and_rejects_corruption)
{
    // Standard IPv4 header: valid, payload bit-flip rejected, checksum field bit-flip rejected.
    std::array<uint8_t, 20> hdr20 = {0x45U, 0x00U, 0x00U, 0x3CU, 0x1CU, 0x46U, 0x40U,
                                     0x00U, 0x40U, 0x06U, 0x00U, 0x00U, 0xACU, 0x10U,
                                     0x0AU, 0x63U, 0xACU, 0x10U, 0x0AU, 0x0CU};
    const uint16_t hcsum = charon::core::internet_checksum(hdr20);
    hdr20[10] = static_cast<uint8_t>((hcsum >> 8U) & 0xFFU);
    hdr20[11] = static_cast<uint8_t>(hcsum & 0xFFU);
    EXPECT_TRUE(charon::core::verify_checksum_20(hdr20));
    EXPECT_EQ(charon::core::verify_checksum_20(hdr20), charon::core::verify_checksum(hdr20));

    std::array<uint8_t, 20> bad_payload = hdr20;
    bad_payload[19] ^= 0x01U;
    EXPECT_FALSE(charon::core::verify_checksum_20(bad_payload));
    EXPECT_EQ(charon::core::verify_checksum_20(bad_payload),
              charon::core::verify_checksum(bad_payload));

    std::array<uint8_t, 20> bad_csum = hdr20;
    bad_csum[10] ^= 0x04U;
    EXPECT_FALSE(charon::core::verify_checksum_20(bad_csum));
    EXPECT_EQ(charon::core::verify_checksum_20(bad_csum), charon::core::verify_checksum(bad_csum));

    // Edge headers: all-zero, all-0xFF, and carry-heavy patterns must match verify_checksum.
    std::array<uint8_t, 20> zero20{};
    EXPECT_EQ(charon::core::verify_checksum_20(zero20), charon::core::verify_checksum(zero20));
    zero20[10] = 0xFFU;
    zero20[11] = 0xFFU;
    EXPECT_TRUE(charon::core::verify_checksum_20(zero20));
    EXPECT_EQ(charon::core::verify_checksum_20(zero20), charon::core::verify_checksum(zero20));

    std::array<uint8_t, 20> ff20{};
    ff20.fill(0xFFU);
    EXPECT_TRUE(charon::core::verify_checksum_20(ff20));
    EXPECT_EQ(charon::core::verify_checksum_20(ff20), charon::core::verify_checksum(ff20));

    std::array<uint8_t, 20> carry20{};
    carry20.fill(0xFEU);
    carry20[10] = 0x00U;
    carry20[11] = 0x00U;
    const uint16_t ccsum = charon::core::internet_checksum(carry20);
    carry20[10] = static_cast<uint8_t>((ccsum >> 8U) & 0xFFU);
    carry20[11] = static_cast<uint8_t>(ccsum & 0xFFU);
    EXPECT_TRUE(charon::core::verify_checksum_20(carry20));
    EXPECT_EQ(charon::core::verify_checksum_20(carry20), charon::core::verify_checksum(carry20));

    // Deterministic varied headers (both valid and corrupted).
    uint32_t rng = 0x12345678U;
    for (uint32_t trial = 0U; trial < 32U; ++trial)
    {
        std::array<uint8_t, 20> buf{};
        for (uint8_t& byte : buf)
        {
            rng = (rng * 1664525U) + 1013904223U;
            byte = static_cast<uint8_t>(rng >> 24U);
        }
        EXPECT_EQ(charon::core::verify_checksum_20(buf), charon::core::verify_checksum(buf));
        buf[10] = 0x00U;
        buf[11] = 0x00U;
        const uint16_t ck = charon::core::internet_checksum(buf);
        buf[10] = static_cast<uint8_t>((ck >> 8U) & 0xFFU);
        buf[11] = static_cast<uint8_t>(ck & 0xFFU);
        EXPECT_TRUE(charon::core::verify_checksum_20(buf));
        EXPECT_EQ(charon::core::verify_checksum_20(buf), charon::core::verify_checksum(buf));
    }
}

TEST(core_checksum, streaming_add_u16_and_add_u32_no_overflow)
{
    // Over 65,536 calls to add_u16(0xFFFF) would wrap an unfolded uint32_t accumulator.
    constexpr uint32_t k_u16_calls = 70000U;
    charon::core::checksum_accumulator acc16;
    for (uint32_t i = 0U; i < k_u16_calls; ++i)
    {
        acc16.add_u16(0xFFFFU);
    }
    acc16.add_u16(0x1234U);
    const std::array<uint8_t, 2> ref_bytes = {0x12U, 0x34U};
    EXPECT_EQ(acc16.finalize(), charon::core::internet_checksum(ref_bytes));

    // Over 32,768 calls to add_u32(0xFFFFFFFF) would wrap an unfolded uint32_t accumulator.
    constexpr uint32_t k_u32_calls = 40000U;
    charon::core::checksum_accumulator acc32;
    for (uint32_t i = 0U; i < k_u32_calls; ++i)
    {
        acc32.add_u32(0xFFFFFFFFU);
    }
    acc32.add_u32(0x12345678U);
    const std::array<uint8_t, 4> ref32_bytes = {0x12U, 0x34U, 0x56U, 0x78U};
    EXPECT_EQ(acc32.finalize(), charon::core::internet_checksum(ref32_bytes));
}

TEST(core_checksum, internet_checksum_seeded_matches_accumulator_and_handles_large_blocks)
{
    // Compare seeded checksum against streaming accumulator across even, odd, and empty spans.
    const std::array<uint8_t, 15> sample = {0x12U, 0x34U, 0x56U, 0x78U, 0x9AU, 0xBCU, 0xDEU, 0xF0U,
                                            0xFEU, 0xDCU, 0xBAU, 0x98U, 0x76U, 0x54U, 0x32U};
    const uint32_t seed_u32_a = 0xC0A8010AU;
    const uint32_t seed_u32_b = 0xC0A80114U;
    const uint16_t seed_proto = 17U;

    for (size_t len = 0U; len <= sample.size(); ++len)
    {
        const uint16_t udp_len = static_cast<uint16_t>(8U + len);
        const uint32_t seed = (seed_u32_a >> 16U) + (seed_u32_a & 0xFFFFU) + (seed_u32_b >> 16U) +
                              (seed_u32_b & 0xFFFFU) + static_cast<uint32_t>(seed_proto) +
                              static_cast<uint32_t>(udp_len);

        charon::core::checksum_accumulator acc;
        acc.add_u32(seed_u32_a);
        acc.add_u32(seed_u32_b);
        acc.add_u16(seed_proto);
        acc.add_u16(udp_len);
        acc.add_bytes(std::span<const uint8_t>(sample).first(len));

        EXPECT_EQ(charon::core::internet_checksum_seeded(
                      seed, std::span<const uint8_t>(sample).first(len)),
                  acc.finalize());
    }

    // Exercise the > 64 KiB multi-block accumulation path (70,001 bytes) against an independent
    // byte-pair RFC 1071 reference calculation.
    std::vector<uint8_t> large(70001U, 0xFEU);
    large[0] = 0x12U;
    large[32768] = 0x34U;
    large[70000] = 0x56U;
    uint32_t ref_sum = 0U;
    for (size_t i = 0U; i + 1U < large.size(); i += 2U)
    {
        ref_sum += (static_cast<uint32_t>(large[i]) << 8U) | static_cast<uint32_t>(large[i + 1U]);
        ref_sum = (ref_sum & 0xFFFFU) + (ref_sum >> 16U);
    }
    if ((large.size() & 1U) != 0U)
    {
        ref_sum += static_cast<uint32_t>(large.back()) << 8U;
        ref_sum = (ref_sum & 0xFFFFU) + (ref_sum >> 16U);
    }
    ref_sum = (ref_sum & 0xFFFFU) + (ref_sum >> 16U);
    const uint16_t expected_large = static_cast<uint16_t>(~ref_sum);
    EXPECT_EQ(charon::core::internet_checksum(large), expected_large);
}

// ── ring_buffer ──────────────────────────────────────────────

TEST(core_ring_buffer, fifo_wraparound_and_exhaustion)
{
    int live = 0;
    {
        charon::core::ring_buffer<tracked_move_only, 4U> rb;
        EXPECT_TRUE(rb.empty());
        EXPECT_EQ(rb.emplace(1, &live), charon::core::error::ok);
        EXPECT_EQ(rb.emplace(2, &live), charon::core::error::ok);
        EXPECT_EQ(rb.emplace(3, &live), charon::core::error::ok);
        EXPECT_EQ(rb.emplace(4, &live), charon::core::error::ok);
        EXPECT_TRUE(rb.full());
        EXPECT_EQ(rb.emplace(5, &live), charon::core::error::queue_full);
        EXPECT_EQ(live, 4);

        tracked_move_only out;
        ASSERT_TRUE(rb.pop(out));
        EXPECT_EQ(out.value, 1);
        ASSERT_TRUE(rb.pop(out));
        EXPECT_EQ(out.value, 2);

        EXPECT_EQ(rb.emplace(5, &live), charon::core::error::ok);
        EXPECT_EQ(rb.emplace(6, &live), charon::core::error::ok);
        EXPECT_EQ(rb.size(), 4U);

        ASSERT_TRUE(rb.pop(out));
        EXPECT_EQ(out.value, 3);
    }
    EXPECT_EQ(live, 0);
}

// ── fixed_vector ─────────────────────────────────────────────

TEST(core_fixed_vector, push_erase_swap_and_capacity)
{
    charon::core::fixed_vector<int, 3U> vec;
    EXPECT_EQ(vec.push_back(10), charon::core::error::ok);
    EXPECT_EQ(vec.push_back(20), charon::core::error::ok);
    EXPECT_EQ(vec.push_back(30), charon::core::error::ok);
    EXPECT_EQ(vec.push_back(40), charon::core::error::table_full);

    EXPECT_EQ(vec.erase_swap(0U), charon::core::error::ok);
    EXPECT_EQ(vec.size(), 2U);
    EXPECT_EQ(vec[0], 30);
    EXPECT_EQ(vec[1], 20);
    EXPECT_EQ(vec.erase_swap(5U), charon::core::error::invalid_argument);
}

// ── object_pool ──────────────────────────────────────────────

TEST(core_object_pool, lease_exhaustion_and_raii_return)
{
    int live = 0;
    charon::core::object_pool<tracked_move_only, 2U> pool;
    EXPECT_EQ(pool.available(), 2U);

    {
        auto l1 = pool.acquire(100, &live);
        auto l2 = pool.acquire(200, &live);
        ASSERT_TRUE(l1.has_value());
        ASSERT_TRUE(l2.has_value());
        EXPECT_EQ(pool.available(), 0U);
        EXPECT_EQ(live, 2);

        auto l3 = pool.acquire(300, &live);
        EXPECT_FALSE(l3.has_value());
        EXPECT_EQ(l3.err(), charon::core::error::no_buffer);
    }

    EXPECT_EQ(pool.available(), 2U);
    EXPECT_EQ(live, 0);
}

// ── packet_buffer & packet_pool ──────────────────────────────

TEST(core_packet_buffer, headroom_prepend_pull_alignment_and_exhaustion)
{
    charon::core::packet_pool<256U, 2U, 64U> pool;

    auto p1_res = pool.acquire(64U);
    auto p2_res = pool.acquire(64U);
    ASSERT_TRUE(p1_res.has_value());
    ASSERT_TRUE(p2_res.has_value());
    EXPECT_EQ(pool.available(), 0U);
    EXPECT_EQ(pool.acquire(64U).err(), charon::core::error::no_buffer);

    charon::core::packet_lease pkt = std::move(p1_res.value());
    // Verify 64-byte alignment of backing storage.
    const auto base_addr = reinterpret_cast<uintptr_t>(pkt->data().data() - pkt->headroom());
    EXPECT_EQ(base_addr % 64U, 0U);

    const std::array<uint8_t, 4> payload = {0xDE, 0xAD, 0xBE, 0xEF};
    EXPECT_EQ(pkt->append_bytes(payload), charon::core::error::ok);
    EXPECT_EQ(pkt->length(), 4U);

    auto hdr = pkt->prepend(2U);
    ASSERT_TRUE(hdr.has_value());
    hdr.value()[0] = 0x11U;
    hdr.value()[1] = 0x22U;
    EXPECT_EQ(pkt->length(), 6U);
    EXPECT_EQ(pkt->data()[0], 0x11U);
    EXPECT_EQ(pkt->data()[2], 0xDEU);

    EXPECT_EQ(pkt->pull(2U), charon::core::error::ok);
    EXPECT_EQ(pkt->length(), 4U);
    EXPECT_EQ(pkt->data()[0], 0xDEU);
    EXPECT_EQ(pkt->pull(10U), charon::core::error::invalid_length);

    pkt.reset();
    EXPECT_EQ(pool.available(), 1U);
}

// ── event_bus ────────────────────────────────────────────────

TEST(core_event_bus, non_recursive_dispatch_and_overflow)
{
    charon::core::event_bus<2U, 4U> bus;
    recording_observer obs1;
    recording_observer obs2;
    obs1.m_republish_bus = &bus;

    auto h1 = bus.subscribe(obs1);
    auto h2 = bus.subscribe(obs2);
    ASSERT_TRUE(h1.has_value());
    ASSERT_TRUE(h2.has_value());
    EXPECT_EQ(bus.subscribe(obs1).err(), charon::core::error::table_full);

    EXPECT_EQ(bus.publish(charon::core::link_state_event{1U, true}), charon::core::error::ok);
    // obs1 republishes a second event during dispatch; both are delivered without recursion.
    const size_t dispatched = bus.dispatch();
    EXPECT_EQ(dispatched, 2U);
    EXPECT_EQ(obs1.m_count, 2U);
    EXPECT_EQ(obs2.m_count, 2U);

    EXPECT_EQ(bus.unsubscribe(h2.value()), charon::core::error::ok);
    EXPECT_EQ(bus.unsubscribe(h2.value()), charon::core::error::not_found);

    // Fill queue to test overflow accounting.
    for (size_t i = 0U; i < 4U; ++i)
    {
        EXPECT_EQ(bus.publish(charon::core::link_state_event{1U, true}), charon::core::error::ok);
    }
    EXPECT_EQ(bus.publish(charon::core::link_state_event{1U, true}),
              charon::core::error::queue_full);
    EXPECT_EQ(bus.dropped_events(), 1U);
}

// ── timer_scheduler ──────────────────────────────────────────

TEST(core_timer_scheduler, oneshot_periodic_cancel_and_wraparound)
{
    charon::core::timer_scheduler<2U> sched;
    int oneshot_hits = 0;
    int periodic_hits = 0;

    auto inc = [](void* const ctx, const charon::core::timestamp_ms /*now*/) noexcept
    { ++(*static_cast<int*>(ctx)); };

    const charon::core::timestamp_ms near_max = std::numeric_limits<uint64_t>::max() - 10ULL;
    auto h1 = sched.schedule_once(near_max, 20U, inc, &oneshot_hits);
    auto h2 = sched.schedule_periodic(near_max, 15U, inc, &periodic_hits);
    ASSERT_TRUE(h1.has_value());
    ASSERT_TRUE(h2.has_value());
    EXPECT_EQ(sched.schedule_once(near_max, 5U, inc, &oneshot_hits).err(),
              charon::core::error::timer_full);

    // Advance across uint64_t wraparound: near_max + 15 == 4
    EXPECT_EQ(sched.service(near_max + 10ULL), 0U);
    EXPECT_EQ(sched.service(near_max + 15ULL), 1U);
    EXPECT_EQ(periodic_hits, 1);
    EXPECT_EQ(oneshot_hits, 0);

    // Advance to near_max + 20: oneshot fires and frees its slot.
    EXPECT_EQ(sched.service(near_max + 20ULL), 1U);
    EXPECT_EQ(oneshot_hits, 1);
    EXPECT_EQ(sched.active_count(), 1U);

    // Stale handle cancel fails even if slot is reused.
    auto h3 = sched.schedule_once(near_max + 20ULL, 100U, inc, &oneshot_hits);
    ASSERT_TRUE(h3.has_value());
    EXPECT_EQ(sched.cancel(h1.value()), charon::core::error::not_found);
    EXPECT_EQ(sched.cancel(h2.value()), charon::core::error::ok);
    EXPECT_EQ(sched.cancel(h3.value()), charon::core::error::ok);
    EXPECT_EQ(sched.active_count(), 0U);
}
