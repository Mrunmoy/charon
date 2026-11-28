// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/pal/msos_adapter.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace
{

struct fake_rtos_hal
{
    std::array<uint8_t, 6> mac{0x02U, 0x4DU, 0x53U, 0x4FU, 0x53U, 0x01U};
    std::array<uint8_t, 64> rx_buf{};
    size_t rx_len{0};
    size_t tx_count{0};
    bool link{true};
    uint64_t ticks{12345ULL};
    uint32_t rng_val{0xDEADBEEFU};
    bool fail_io{false};
};

int32_t hal_send(void* const ctx, const uint8_t* const data, const size_t len) noexcept
{
    fake_rtos_hal* const hal = static_cast<fake_rtos_hal*>(ctx);
    if (hal->fail_io || data == nullptr || len == 0U)
    {
        return -1;
    }
    ++hal->tx_count;
    return 0;
}

int32_t hal_recv(void* const ctx, uint8_t* const dst, const size_t max_len) noexcept
{
    fake_rtos_hal* const hal = static_cast<fake_rtos_hal*>(ctx);
    if (hal->fail_io)
    {
        return -1;
    }
    if (hal->rx_len == 0U)
    {
        return 0;
    }
    const size_t n = std::min(hal->rx_len, max_len);
    std::copy_n(hal->rx_buf.begin(), n, dst);
    hal->rx_len = 0U;
    return static_cast<int32_t>(n);
}

bool hal_link(void* const ctx) noexcept
{
    return static_cast<const fake_rtos_hal*>(ctx)->link;
}

void hal_mac(void* const ctx, uint8_t out_mac[6]) noexcept
{
    const fake_rtos_hal* const hal = static_cast<const fake_rtos_hal*>(ctx);
    std::copy(hal->mac.begin(), hal->mac.end(), out_mac);
}

uint64_t hal_ticks(void* const ctx) noexcept
{
    return static_cast<const fake_rtos_hal*>(ctx)->ticks;
}

int32_t hal_rng(void* const ctx, uint32_t* const out) noexcept
{
    fake_rtos_hal* const hal = static_cast<fake_rtos_hal*>(ctx);
    if (hal->fail_io || out == nullptr)
    {
        return -1;
    }
    *out = hal->rng_val;
    return 0;
}

} // namespace

TEST(msos_adapter, frame_driver_clock_and_entropy_round_trip)
{
    fake_rtos_hal hal{};
    const charon::pal::msos::driver_ops ops{&hal, hal_send, hal_recv, hal_link, hal_mac, 1500U};
    charon::pal::msos::rtos_frame_driver drv(ops);
    charon::pal::msos::rtos_clock clk(hal_ticks, &hal);
    charon::pal::msos::rtos_entropy rng(hal_rng, &hal);

    EXPECT_TRUE(drv.link_up());
    EXPECT_EQ(drv.mac_address(), hal.mac);
    EXPECT_EQ(drv.mtu(), 1500U);
    EXPECT_EQ(clk.now_ms(), 12345U);

    uint32_t rnd = 0U;
    ASSERT_EQ(rng.next_u32(rnd), charon::core::error::ok);
    EXPECT_EQ(rnd, 0xDEADBEEFU);

    const std::array<uint8_t, 4> tx_data = {1U, 2U, 3U, 4U};
    ASSERT_EQ(drv.send_frame(tx_data), charon::core::error::ok);
    EXPECT_EQ(hal.tx_count, 1U);

    // Empty RX queue returns would_block.
    std::array<uint8_t, 64> dst{};
    EXPECT_EQ(drv.recv_frame(dst).err(), charon::core::error::would_block);

    // Queued frame returns exact byte count.
    hal.rx_buf[0] = 0xAAU;
    hal.rx_buf[1] = 0xBBU;
    hal.rx_len = 2U;
    const charon::core::result<size_t> rx = drv.recv_frame(dst);
    ASSERT_TRUE(rx.has_value());
    EXPECT_EQ(rx.value(), 2U);
    EXPECT_EQ(dst[0], 0xAAU);
    EXPECT_EQ(dst[1], 0xBBU);

    // I/O errors propagate cleanly.
    hal.fail_io = true;
    EXPECT_EQ(drv.send_frame(tx_data), charon::core::error::io_error);
    EXPECT_EQ(drv.recv_frame(dst).err(), charon::core::error::io_error);
    EXPECT_EQ(rng.next_u32(rnd), charon::core::error::io_error);
}
