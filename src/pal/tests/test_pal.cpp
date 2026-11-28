// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/pal/critical_section.hpp"
#include "charon/pal/linux_platform.hpp"
#include "charon/pal/logger.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>

TEST(pal_mock, clock_and_entropy_are_deterministic)
{
    charon::pal::mock::mock_clock clk(100U);
    EXPECT_EQ(clk.now_ms(), 100U);
    clk.advance_ms(250U);
    EXPECT_EQ(clk.now_ms(), 350U);

    charon::pal::mock::mock_entropy e1(0x1234ULL);
    charon::pal::mock::mock_entropy e2(0x1234ULL);
    uint32_t v1 = 0U;
    uint32_t v2 = 0U;
    ASSERT_EQ(e1.next_u32(v1), charon::core::error::ok);
    ASSERT_EQ(e2.next_u32(v2), charon::core::error::ok);
    EXPECT_EQ(v1, v2);

    e1.set_fail(true);
    EXPECT_EQ(e1.next_u32(v1), charon::core::error::io_error);
}

TEST(pal_mock, frame_driver_wire_transfer_and_impairments)
{
    charon::pal::mock::mock_frame_driver<8U> peer_a;
    charon::pal::mock::mock_frame_driver<8U> peer_b;

    const std::array<uint8_t, 4> frame = {0x01U, 0x02U, 0x03U, 0x04U};
    EXPECT_EQ(peer_a.send_frame(frame), charon::core::error::ok);
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(peer_a, peer_b), 1U);

    std::array<uint8_t, 16> rx{};
    auto n = peer_b.recv_frame(rx);
    ASSERT_TRUE(n.has_value());
    EXPECT_EQ(n.value(), 4U);
    EXPECT_EQ(rx[3], 0x04U);

    // Corruption impairment flips last byte.
    peer_a.corrupt_next_tx();
    EXPECT_EQ(peer_a.send_frame(frame), charon::core::error::ok);
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(peer_a, peer_b), 1U);
    n = peer_b.recv_frame(rx);
    ASSERT_TRUE(n.has_value());
    EXPECT_EQ(rx[3], static_cast<uint8_t>(0x04U ^ 0xFFU));

    // Drop impairment silently drops one frame.
    peer_a.drop_next_tx();
    EXPECT_EQ(peer_a.send_frame(frame), charon::core::error::ok);
    EXPECT_EQ(peer_a.tx_pending(), 0U);

    // Link down rejects TX.
    peer_a.set_link_up(false);
    EXPECT_EQ(peer_a.send_frame(frame), charon::core::error::link_down);
}

TEST(pal_linux, monotonic_clock_and_entropy)
{
    charon::pal::linux_adapter::linux_clock clk;
    const charon::core::timestamp_ms t0 = clk.now_ms();
    const charon::core::timestamp_ms t1 = clk.now_ms();
    EXPECT_GE(t1, t0);

    charon::pal::linux_adapter::linux_entropy ent;
    std::array<uint8_t, 16> buf{};
    EXPECT_EQ(ent.fill_bytes(buf), charon::core::error::ok);

    charon::pal::null_critical_section cs;
    {
        charon::pal::critical_guard guard(cs);
    }
    charon::pal::null_logger log;
    log.log(charon::pal::log_level::info, "test", "noop");
}
