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

/// @brief Return code from `driver_ops::send_frame` indicating the TX ring is temporarily full.
///        Mapped to @ref core::error::would_block so upper layers can retry or back off.
inline constexpr int32_t k_tx_busy = -11;

/// @brief C-ABI-friendly RTOS Ethernet MAC driver operations table (matches ms-os IFrameDriver).
///
/// @note Function-pointer types intentionally omit `noexcept` so plain C functions and
/// non-`noexcept`
///       vendor C++ thunks can be assigned directly without casts. Callbacks must never throw
///       (charon compiles with `-fno-exceptions`).
struct driver_ops
{
    void* ctx{nullptr}; ///< Opaque driver instance pointer passed to every callback.

    /// @brief Transmit one raw Ethernet frame.
    /// @return `0` on success, @ref k_tx_busy if the TX ring is full (mapped to `would_block`),
    ///         or any other negative value on hard I/O failure (mapped to `io_error`). Positive
    ///         return values are treated as a contract violation and mapped to `io_error`.
    int32_t (*send_frame)(void* ctx, const uint8_t* data, size_t len){nullptr};

    /// @brief Poll one received Ethernet frame into @p dst.
    /// @return Bytes copied (`1..max_len`), `0` if no frame is queued (`would_block`), or negative
    ///         on error (`io_error`). Returning a count greater than `max_len` is mapped to
    ///         `io_error`.
    int32_t (*recv_frame)(void* ctx, uint8_t* dst, size_t max_len){nullptr};

    /// @brief Return true if PHY link is up.
    bool (*link_up)(void* ctx){nullptr};

    /// @brief Copy the 6-byte hardware MAC address into @p out_mac.
    void (*get_mac)(void* ctx, uint8_t out_mac[6]){nullptr};

    uint16_t mtu{1500U}; ///< Interface L3 MTU in bytes (must be non-zero).
};

/// @brief Adapter exposing an RTOS @ref driver_ops table as a @ref charon::pal::frame_driver.
class rtos_frame_driver final : public frame_driver
{
public:
    /// @brief Validate @p ops and construct an @ref rtos_frame_driver.
    /// @param ops Non-owning RTOS driver callback table (context must outlive adapter).
    /// @return Constructed driver or @ref core::error::invalid_argument if any required callback
    ///         is null or `mtu == 0`.
    [[nodiscard]] static core::result<rtos_frame_driver> create(const driver_ops& ops) noexcept
    {
        if (ops.send_frame == nullptr || ops.recv_frame == nullptr || ops.link_up == nullptr ||
            ops.get_mac == nullptr || ops.mtu == 0U)
        {
            return core::error::invalid_argument;
        }
        return rtos_frame_driver(ops);
    }

    /// @brief Construct an adapter around @p ops.
    /// @param ops Non-owning RTOS driver callback table (context must outlive adapter).
    /// @note Prefer @ref create() or verify @ref valid() at wiring time so missing callbacks are
    ///       caught immediately rather than degrading silently at runtime.
    explicit rtos_frame_driver(const driver_ops& ops) noexcept
        : m_ops(ops)
    {
    }

    /// @brief Return true if all required callbacks are non-null and `mtu > 0`.
    [[nodiscard]] bool valid() const noexcept
    {
        return m_ops.send_frame != nullptr && m_ops.recv_frame != nullptr &&
               m_ops.link_up != nullptr && m_ops.get_mac != nullptr && m_ops.mtu > 0U;
    }

    /// @brief Transmit a raw Layer-2 frame through the RTOS driver.
    /// @note Thread-context only (must not be called from ISR unless the underlying driver
    /// permits).
    [[nodiscard]] core::error send_frame(const std::span<const uint8_t> frame) noexcept override
    {
        if (m_ops.send_frame == nullptr)
        {
            return core::error::invalid_state;
        }
        const int32_t rc = m_ops.send_frame(m_ops.ctx, frame.data(), frame.size());
        if (rc == 0)
        {
            return core::error::ok;
        }
        if (rc == k_tx_busy)
        {
            return core::error::would_block;
        }
        return core::error::io_error;
    }

    /// @brief Poll one received Layer-2 frame from the RTOS driver.
    /// @note Thread-context only (must not be called from ISR unless the underlying driver
    /// permits).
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
    /// @brief C-ABI-friendly monotonic millisecond callback (must not throw).
    using tick_fn = uint64_t (*)(void* ctx);

    /// @brief Validate @p fn and construct an @ref rtos_clock.
    /// @param fn Callback returning monotonic milliseconds since boot (must be non-null).
    /// @param ctx Opaque user context passed to @p fn.
    /// @return Constructed clock or @ref core::error::invalid_argument if @p fn is null.
    [[nodiscard]] static core::result<rtos_clock> create(const tick_fn fn,
                                                         void* const ctx = nullptr) noexcept
    {
        if (fn == nullptr)
        {
            return core::error::invalid_argument;
        }
        return rtos_clock(fn, ctx);
    }

    /// @brief Construct a monotonic clock adapter.
    /// @param fn Callback returning monotonic milliseconds since boot.
    /// @param ctx Opaque user context passed to @p fn.
    /// @note Prefer @ref create() or verify @ref valid() at wiring time; a null callback causes
    ///       @ref now_ms() to return 0 and stalls all protocol timers.
    explicit rtos_clock(const tick_fn fn, void* const ctx = nullptr) noexcept
        : m_fn(fn)
        , m_ctx(ctx)
    {
    }

    /// @brief Return true if a non-null tick callback is installed.
    [[nodiscard]] bool valid() const noexcept
    {
        return m_fn != nullptr;
    }

    /// @brief Return current monotonic time in milliseconds.
    /// @note Callback contract:
    ///       - Must be strictly non-decreasing (monotonic).
    ///       - If the underlying RTOS tick counter is 32-bit (wraps every ~49.7 days at 1 kHz),
    ///         the callback must widen it to 64 bits before returning.
    ///       - Invoked from the networking thread context; ISR safety is not required unless the
    ///         integrator drives charon from an ISR.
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
    /// @brief C-ABI-friendly 32-bit TRNG callback returning `0` on success (must not throw).
    using rng_fn = int32_t (*)(void* ctx, uint32_t* out);

    /// @brief Validate @p fn and construct an @ref rtos_entropy.
    /// @param fn Callback filling `*out` with 32 random bits; returns `0` on success.
    /// @param ctx Opaque user context passed to @p fn.
    /// @return Constructed entropy source or @ref core::error::invalid_argument if @p fn is null.
    [[nodiscard]] static core::result<rtos_entropy> create(const rng_fn fn,
                                                           void* const ctx = nullptr) noexcept
    {
        if (fn == nullptr)
        {
            return core::error::invalid_argument;
        }
        return rtos_entropy(fn, ctx);
    }

    /// @brief Construct a hardware entropy adapter.
    /// @param fn Callback filling `*out` with 32 random bits; returns `0` on success.
    /// @param ctx Opaque user context passed to @p fn.
    /// @note Prefer @ref create() or verify @ref valid() at wiring time.
    explicit rtos_entropy(const rng_fn fn, void* const ctx = nullptr) noexcept
        : m_fn(fn)
        , m_ctx(ctx)
    {
    }

    /// @brief Return true if a non-null TRNG callback is installed.
    [[nodiscard]] bool valid() const noexcept
    {
        return m_fn != nullptr;
    }

    /// @brief Fill @p out with hardware entropy bytes using the 32-bit RTOS TRNG callback.
    /// @warning On platforms without a hardware TRNG (e.g. ms-os Zynq-7000 where `hal::rngRead`
    ///          returns `kNoSys`), the callback returns non-zero and `fill_bytes()` returns
    ///          @ref core::error::io_error, causing TCP ISN, DNS TXID, and DHCP XID generation to
    ///          fail. Supply a seeded CSPRNG adapter on such targets.
    /// @note Thread-context only (do not invoke from ISR if the TRNG peripheral blocks).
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
