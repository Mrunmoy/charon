// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file msos_adapter.hpp
/// @brief Zero-allocation PAL adapters bridging RTOS HAL callbacks (e.g. ms-os IFrameDriver,
///        SysTick clock, and hardware TRNG) into @ref charon::pal interfaces.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/frame_driver.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::pal::msos
{

/// @brief C-ABI-friendly RTOS Ethernet MAC driver operations table (matches ms-os IFrameDriver).
struct driver_ops
{
    void* ctx{nullptr}; ///< Opaque driver instance pointer passed to every callback.

    /// @brief Transmit one raw Ethernet frame. Returns 0 on success, negative on error.
    int32_t (*send_frame)(void* ctx, const uint8_t* data, size_t len) noexcept {nullptr};

    /// @brief Poll one received Ethernet frame into @p dst.
    /// @return Bytes copied (>0), 0 if no frame is queued, or negative on error.
    int32_t (*recv_frame)(void* ctx, uint8_t* dst, size_t max_len) noexcept {nullptr};

    /// @brief Return true if PHY link is up.
    bool (*link_up)(void* ctx) noexcept {nullptr};

    /// @brief Copy the 6-byte hardware MAC address into @p out_mac.
    void (*get_mac)(void* ctx, uint8_t out_mac[6]) noexcept {nullptr};

    uint16_t mtu{1500U}; ///< Interface L3 MTU in bytes.
};

/// @brief Adapter exposing an RTOS @ref driver_ops table as a @ref charon::pal::frame_driver.
class rtos_frame_driver final : public frame_driver
{
public:
    /// @brief Construct an adapter around @p ops.
    /// @param ops Non-owning RTOS driver callback table (context must outlive adapter).
    explicit rtos_frame_driver(const driver_ops ops) noexcept
        : m_ops(ops)
    {
    }

    /// @brief Transmit a raw Layer-2 frame through the RTOS driver.
    [[nodiscard]] core::error send_frame(const std::span<const uint8_t> frame) noexcept override
    {
        if (m_ops.send_frame == nullptr)
        {
            return core::error::invalid_state;
        }
        const int32_t rc = m_ops.send_frame(m_ops.ctx, frame.data(), frame.size());
        return (rc == 0) ? core::error::ok : core::error::io_error;
    }

    /// @brief Poll one received Layer-2 frame from the RTOS driver.
    [[nodiscard]] core::result<size_t> recv_frame(const std::span<uint8_t> dst) noexcept override
    {
        if (m_ops.recv_frame == nullptr)
        {
            return core::error::invalid_state;
        }
        const int32_t rc = m_ops.recv_frame(m_ops.ctx, dst.data(), dst.size());
        if (rc == 0)
        {
            return core::error::would_block;
        }
        if (rc < 0 || static_cast<size_t>(rc) > dst.size())
        {
            return core::error::io_error;
        }
        return static_cast<size_t>(rc);
    }

    /// @brief Query current PHY link state from the RTOS driver.
    [[nodiscard]] bool link_up() const noexcept override
    {
        return (m_ops.link_up != nullptr) && m_ops.link_up(m_ops.ctx);
    }

    /// @brief Return the 6-byte hardware MAC address reported by the RTOS driver.
    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override
    {
        std::array<uint8_t, 6> mac{};
        if (m_ops.get_mac != nullptr)
        {
            m_ops.get_mac(m_ops.ctx, mac.data());
        }
        return mac;
    }

    /// @brief Return the configured interface MTU in bytes.
    [[nodiscard]] uint16_t mtu() const noexcept override
    {
        return m_ops.mtu;
    }

private:
    driver_ops m_ops{};
};

/// @brief Adapter exposing an RTOS tick function (e.g. ms-os SysTick) as a @ref monotonic_clock.
class rtos_clock final : public monotonic_clock
{
public:
    using tick_fn = uint64_t (*)(void* ctx) noexcept;

    /// @brief Construct a monotonic clock adapter.
    /// @param fn Callback returning monotonic milliseconds since boot.
    /// @param ctx Opaque user context passed to @p fn.
    explicit rtos_clock(const tick_fn fn, void* const ctx = nullptr) noexcept
        : m_fn(fn)
        , m_ctx(ctx)
    {
    }

    /// @brief Return current monotonic time in milliseconds.
    [[nodiscard]] core::timestamp_ms now_ms() const noexcept override
    {
        return (m_fn != nullptr) ? static_cast<core::timestamp_ms>(m_fn(m_ctx)) : 0U;
    }

private:
    tick_fn m_fn{nullptr};
    void* m_ctx{nullptr};
};

/// @brief Adapter exposing an RTOS hardware TRNG callback as an @ref entropy_source.
class rtos_entropy final : public entropy_source
{
public:
    using rng_fn = int32_t (*)(void* ctx, uint32_t* out) noexcept;

    /// @brief Construct a hardware entropy adapter.
    /// @param fn Callback filling `*out` with 32 random bits; returns 0 on success.
    /// @param ctx Opaque user context passed to @p fn.
    explicit rtos_entropy(const rng_fn fn, void* const ctx = nullptr) noexcept
        : m_fn(fn)
        , m_ctx(ctx)
    {
    }

    /// @brief Fill @p out with hardware entropy bytes using the 32-bit RTOS TRNG callback.
    [[nodiscard]] core::error fill_bytes(const std::span<uint8_t> out) noexcept override
    {
        if (m_fn == nullptr)
        {
            return core::error::invalid_state;
        }
        size_t pos = 0U;
        while (pos < out.size())
        {
            uint32_t word = 0U;
            if (m_fn(m_ctx, &word) != 0)
            {
                return core::error::io_error;
            }
            for (size_t b = 0U; b < 4U && pos < out.size(); ++b)
            {
                out[pos++] = static_cast<uint8_t>((word >> ((3U - b) * 8U)) & 0xFFU);
            }
        }
        return core::error::ok;
    }

private:
    rng_fn m_fn{nullptr};
    void* m_ctx{nullptr};
};

} // namespace charon::pal::msos
