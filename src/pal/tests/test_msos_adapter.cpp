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
    std::array<uint32_t, 2> rng_words{0x11223344U, 0x55667788U};
    size_t rng_idx{0};
    int32_t send_rc{0};
    int32_t recv_override_rc{0};
    bool use_recv_override{false};
    bool fail_rng{false};
};

// Intentionally non-noexcept plain C-style functions to verify C-ABI callback compatibility.
int32_t hal_send(void* const ctx, const uint8_t* const data, const size_t len)
{
    fake_rtos_hal* const hal = static_cast<fake_rtos_hal*>(ctx);
    if (hal->send_rc != 0)
    {
        return hal->send_rc;
    }
    if (data == nullptr || len == 0U)
    {
        return -1;
    }
    ++hal->tx_count;
    return 0;
}

int32_t hal_recv(void* const ctx, uint8_t* const dst, const size_t max_len)
{
    fake_rtos_hal* const hal = static_cast<fake_rtos_hal*>(ctx);
    if (hal->use_recv_override)
    {
        return hal->recv_override_rc;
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

bool hal_link(void* const ctx)
{
    return static_cast<const fake_rtos_hal*>(ctx)->link;
}

void hal_mac(void* const ctx, uint8_t out_mac[6])
{
    const fake_rtos_hal* const hal = static_cast<const fake_rtos_hal*>(ctx);
    std::copy(hal->mac.begin(), hal->mac.end(), out_mac);
}

uint64_t hal_ticks(void* const ctx)
{
    return static_cast<const fake_rtos_hal*>(ctx)->ticks;
}

int32_t hal_rng(void* const ctx, uint32_t* const out)
{
    fake_rtos_hal* const hal = static_cast<fake_rtos_hal*>(ctx);
    if (hal->fail_rng || out == nullptr)
    {
        return -1;
    }
    *out = hal->rng_words[hal->rng_idx % hal->rng_words.size()];
    ++hal->rng_idx;
    return 0;
}

} // namespace

TEST(msos_adapter, create_rejects_null_callbacks_and_zero_mtu)
{
    fake_rtos_hal hal{};
    const charon::pal::msos::driver_ops valid_ops{&hal,     hal_send, hal_recv,
                                                  hal_link, hal_mac,  1500U};
    ASSERT_TRUE(charon::pal::msos::rtos_frame_driver::create(valid_ops).has_value());

    charon::pal::msos::driver_ops missing_send = valid_ops;
    missing_send.send_frame = nullptr;
    EXPECT_EQ(charon::pal::msos::rtos_frame_driver::create(missing_send).err(),
              charon::core::error::invalid_argument);

    charon::pal::msos::driver_ops missing_recv = valid_ops;
    missing_recv.recv_frame = nullptr;
    EXPECT_EQ(charon::pal::msos::rtos_frame_driver::create(missing_recv).err(),
              charon::core::error::invalid_argument);

    charon::pal::msos::driver_ops missing_link = valid_ops;
    missing_link.link_up = nullptr;
    EXPECT_EQ(charon::pal::msos::rtos_frame_driver::create(missing_link).err(),
              charon::core::error::invalid_argument);

    charon::pal::msos::driver_ops missing_mac = valid_ops;
    missing_mac.get_mac = nullptr;
    EXPECT_EQ(charon::pal::msos::rtos_frame_driver::create(missing_mac).err(),
              charon::core::error::invalid_argument);

    charon::pal::msos::driver_ops zero_mtu = valid_ops;
    zero_mtu.mtu = 0U;
    EXPECT_EQ(charon::pal::msos::rtos_frame_driver::create(zero_mtu).err(),
              charon::core::error::invalid_argument);

    EXPECT_EQ(charon::pal::msos::rtos_clock::create(nullptr).err(),
              charon::core::error::invalid_argument);
    EXPECT_TRUE(charon::pal::msos::rtos_clock::create(hal_ticks, &hal).has_value());

    EXPECT_EQ(charon::pal::msos::rtos_entropy::create(nullptr).err(),
              charon::core::error::invalid_argument);
    EXPECT_TRUE(charon::pal::msos::rtos_entropy::create(hal_rng, &hal).has_value());
}

TEST(msos_adapter, null_callbacks_report_invalid_state_and_safe_defaults)
{
    const charon::pal::msos::driver_ops empty_ops{};
    charon::pal::msos::rtos_frame_driver drv(empty_ops);
    EXPECT_FALSE(drv.valid());

    const std::array<uint8_t, 4> tx = {1U, 2U, 3U, 4U};
    std::array<uint8_t, 16> rx{};
    EXPECT_EQ(drv.send_frame(tx), charon::core::error::invalid_state);
    EXPECT_EQ(drv.recv_frame(rx).err(), charon::core::error::invalid_state);
    EXPECT_FALSE(drv.link_up());
    const std::array<uint8_t, 6> zero_mac{};
    EXPECT_EQ(drv.mac_address(), zero_mac);

    const charon::pal::msos::rtos_clock clk(nullptr);
    EXPECT_FALSE(clk.valid());
    EXPECT_EQ(clk.now_ms(), 0U);

    charon::pal::msos::rtos_entropy rng(nullptr);
    EXPECT_FALSE(rng.valid());
    EXPECT_EQ(rng.fill_bytes(rx), charon::core::error::invalid_state);
}

TEST(msos_adapter, send_frame_maps_ok_busy_negative_and_positive_codes)
{
    fake_rtos_hal hal{};
    const charon::pal::msos::driver_ops ops{&hal, hal_send, hal_recv, hal_link, hal_mac, 1500U};
    charon::pal::msos::rtos_frame_driver drv(ops);
    const std::array<uint8_t, 4> tx = {1U, 2U, 3U, 4U};

    hal.send_rc = 0;
    EXPECT_EQ(drv.send_frame(tx), charon::core::error::ok);
    EXPECT_EQ(hal.tx_count, 1U);

    hal.send_rc = charon::pal::msos::k_tx_busy;
    EXPECT_EQ(drv.send_frame(tx), charon::core::error::would_block);

    hal.send_rc = -1;
    EXPECT_EQ(drv.send_frame(tx), charon::core::error::io_error);

    hal.send_rc = 7; // Positive return code is a contract violation.
    EXPECT_EQ(drv.send_frame(tx), charon::core::error::io_error);
}

TEST(msos_adapter, recv_frame_handles_empty_valid_negative_and_oversized_counts)
{
    fake_rtos_hal hal{};
    const charon::pal::msos::driver_ops ops{&hal, hal_send, hal_recv, hal_link, hal_mac, 1500U};
    charon::pal::msos::rtos_frame_driver drv(ops);
    std::array<uint8_t, 16> dst{};

    // Empty queue -> would_block.
    EXPECT_EQ(drv.recv_frame(dst).err(), charon::core::error::would_block);

    // Valid frame -> exact length and payload.
    hal.rx_buf[0] = 0xAAU;
    hal.rx_buf[1] = 0xBBU;
    hal.rx_len = 2U;
    const charon::core::result<size_t> rx = drv.recv_frame(dst);
    ASSERT_TRUE(rx.has_value());
    EXPECT_EQ(rx.value(), 2U);
    EXPECT_EQ(dst[0], 0xAAU);
    EXPECT_EQ(dst[1], 0xBBU);

    // Negative return -> io_error.
    hal.use_recv_override = true;
    hal.recv_override_rc = -5;
    EXPECT_EQ(drv.recv_frame(dst).err(), charon::core::error::io_error);

    // Count exceeding dst.size() -> io_error.
    hal.recv_override_rc = static_cast<int32_t>(dst.size() + 1U);
    EXPECT_EQ(drv.recv_frame(dst).err(), charon::core::error::io_error);
}

TEST(msos_adapter, link_state_mac_custom_mtu_and_clock)
{
    fake_rtos_hal hal{};
    hal.link = false;
    hal.ticks = 0x0000000100000005ULL; // >32-bit widened tick value.
    const charon::pal::msos::driver_ops ops{&hal, hal_send, hal_recv, hal_link, hal_mac, 1280U};
    const charon::pal::msos::rtos_frame_driver drv(ops);
    const charon::pal::msos::rtos_clock clk(hal_ticks, &hal);

    EXPECT_TRUE(drv.valid());
    EXPECT_FALSE(drv.link_up());
    EXPECT_EQ(drv.mac_address(), hal.mac);
    EXPECT_EQ(drv.mtu(), 1280U);
    EXPECT_TRUE(clk.valid());
    EXPECT_EQ(clk.now_ms(), 0x0000000100000005ULL);
}

TEST(msos_adapter, entropy_fill_bytes_lengths_endianness_and_io_error)
{
    fake_rtos_hal hal{};
    charon::pal::msos::rtos_entropy rng(hal_rng, &hal);
    EXPECT_TRUE(rng.valid());

    // Length 0: succeeds without invoking RNG callback.
    ASSERT_EQ(rng.fill_bytes({}), charon::core::error::ok);
    EXPECT_EQ(hal.rng_idx, 0U);

    // Length 3: first 3 big-endian bytes of 0x11223344.
    std::array<uint8_t, 3> buf3{};
    ASSERT_EQ(rng.fill_bytes(buf3), charon::core::error::ok);
    EXPECT_EQ(buf3, (std::array<uint8_t, 3>{0x11U, 0x22U, 0x33U}));

    // Length 5: 0x55667788 followed by MSB 0x11 of next word.
    std::array<uint8_t, 5> buf5{};
    ASSERT_EQ(rng.fill_bytes(buf5), charon::core::error::ok);
    EXPECT_EQ(buf5, (std::array<uint8_t, 5>{0x55U, 0x66U, 0x77U, 0x88U, 0x11U}));

    // Length 8: full two words in big-endian order.
    hal.rng_idx = 0U;
    std::array<uint8_t, 8> buf8{};
    ASSERT_EQ(rng.fill_bytes(buf8), charon::core::error::ok);
    EXPECT_EQ(buf8,
              (std::array<uint8_t, 8>{0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U, 0x88U}));

    // next_u32 round-trip matches big-endian encoding.
    hal.rng_idx = 0U;
    uint32_t word = 0U;
    ASSERT_EQ(rng.next_u32(word), charon::core::error::ok);
    EXPECT_EQ(word, 0x11223344U);

    // Hardware TRNG failure propagates as io_error.
    hal.fail_rng = true;
    EXPECT_EQ(rng.fill_bytes(buf3), charon::core::error::io_error);
}
