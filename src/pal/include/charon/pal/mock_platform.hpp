// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file mock_platform.hpp
/// @brief Deterministic, allocation-free mock PAL implementations for TDD and simulation.

#pragma once

#include "charon/core/ring_buffer.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/frame_driver.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace charon::pal::mock
{

/// @brief Deterministic mock clock whose time advances only when explicitly commanded.
class mock_clock final : public monotonic_clock
{
public:
    /// @brief Construct a mock clock starting at @p initial_ms.
    explicit constexpr mock_clock(const core::timestamp_ms initial_ms = 0U) noexcept
        : m_now_ms(initial_ms)
    {
    }

    [[nodiscard]] core::timestamp_ms now_ms() const noexcept override
    {
        return m_now_ms;
    }

    /// @brief Advance the simulated clock by @p delta_ms milliseconds.
    void advance_ms(const uint64_t delta_ms) noexcept
    {
        m_now_ms += delta_ms;
    }

    /// @brief Set the simulated clock to an exact timestamp (useful for wraparound tests).
    void set_ms(const core::timestamp_ms value_ms) noexcept
    {
        m_now_ms = value_ms;
    }

private:
    core::timestamp_ms m_now_ms;
};

/// @brief Deterministic PRNG entropy source strictly for repeatable unit/integration tests.
/// @warning NEVER use in production builds.
class mock_entropy final : public entropy_source
{
public:
    /// @brief Construct with a non-zero 64-bit seed.
    explicit constexpr mock_entropy(const uint64_t seed = 0x5EED1234CAFEBABEULL) noexcept
        : m_state(seed != 0U ? seed : 0x1ULL)
    {
    }

    /// @brief Force subsequent @ref fill_bytes calls to fail with @ref core::error::io_error.
    void set_fail(const bool fail) noexcept
    {
        m_fail = fail;
    }

    [[nodiscard]] core::error fill_bytes(const std::span<uint8_t> out) noexcept override
    {
        if (m_fail)
        {
            return core::error::io_error;
        }
        size_t i = 0U;
        while (i < out.size())
        {
            uint64_t val = next_u64();
            for (size_t b = 0U; b < 8U && i < out.size(); ++b, ++i)
            {
                out[i] = static_cast<uint8_t>((val >> (b * 8U)) & 0xFFU);
            }
        }
        return core::error::ok;
    }

private:
    uint64_t next_u64() noexcept
    {
        uint64_t x = m_state;
        x ^= x >> 12U;
        x ^= x << 25U;
        x ^= x >> 27U;
        m_state = x;
        return x * 0x2545F4914F6CDD1DULL;
    }

    uint64_t m_state;
    bool m_fail{false};
};

/// @brief Fixed-capacity frame storage used by @ref mock_frame_driver.
struct captured_frame
{
    static constexpr size_t k_max_frame_bytes = 1600U;

    std::array<uint8_t, k_max_frame_bytes> bytes{};
    size_t length{0};

    /// @brief Return a const view of the valid frame bytes.
    [[nodiscard]] std::span<const uint8_t> span() const noexcept
    {
        return {bytes.data(), length};
    }
};

/// @brief In-memory, allocation-free mock Layer-2 frame driver with capture and link control.
/// @tparam QueueDepth Power-of-two capacity of both RX and TX capture queues.
template <size_t QueueDepth = 16U>
class mock_frame_driver final : public frame_driver
{
public:
    /// @brief Construct with a MAC address and initial link state.
    explicit mock_frame_driver(const std::array<uint8_t, 6> mac = {0x02U, 0x00U, 0x00U, 0x00U,
                                                                   0x00U, 0x01U},
                               const bool link_up_initial = true) noexcept
        : m_mac(mac)
        , m_link_up(link_up_initial)
    {
    }

    // ── frame_driver interface ───────────────────────────────

    [[nodiscard]] core::error send_frame(const std::span<const uint8_t> frame) noexcept override
    {
        if (!m_link_up)
        {
            return core::error::link_down;
        }
        if (frame.size() > captured_frame::k_max_frame_bytes)
        {
            return core::error::invalid_length;
        }
        if (m_drop_next_tx)
        {
            m_drop_next_tx = false;
            return core::error::ok;
        }
        captured_frame cap{};
        cap.length = frame.size();
        if (!frame.empty())
        {
            std::memcpy(cap.bytes.data(), frame.data(), frame.size());
        }
        if (m_corrupt_next_tx && cap.length > 0U)
        {
            cap.bytes[cap.length - 1U] ^= 0xFFU;
            m_corrupt_next_tx = false;
        }
        const core::error err = m_tx_queue.push(cap);
        if (err != core::error::ok)
        {
            return err;
        }
        if (m_duplicate_next_tx)
        {
            m_duplicate_next_tx = false;
            return m_tx_queue.push(cap);
        }
        return core::error::ok;
    }

    [[nodiscard]] core::result<size_t> recv_frame(const std::span<uint8_t> dst) noexcept override
    {
        if (!m_link_up || m_rx_queue.empty())
        {
            return core::error::would_block;
        }
        const captured_frame& front = m_rx_queue.front();
        if (front.length > dst.size())
        {
            const bool dropped = m_rx_queue.drop_front();
            if (!dropped)
            {
                return core::error::io_error;
            }
            return core::error::invalid_length;
        }
        const size_t len = front.length;
        if (len > 0U)
        {
            std::memcpy(dst.data(), front.bytes.data(), len);
        }
        if (!m_rx_queue.drop_front())
        {
            return core::error::io_error;
        }
        return len;
    }

    [[nodiscard]] bool link_up() const noexcept override
    {
        return m_link_up;
    }

    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override
    {
        return m_mac;
    }

    // ── test harness controls ────────────────────────────────

    /// @brief Toggle simulated link state.
    void set_link_up(const bool up) noexcept
    {
        m_link_up = up;
    }

    /// @brief Drop the next transmitted frame silently (simulates wire loss).
    void drop_next_tx() noexcept
    {
        m_drop_next_tx = true;
    }

    /// @brief Flip bits in the next transmitted frame (simulates wire corruption).
    void corrupt_next_tx() noexcept
    {
        m_corrupt_next_tx = true;
    }

    /// @brief Duplicate the next transmitted frame (simulates wire duplication).
    void duplicate_next_tx() noexcept
    {
        m_duplicate_next_tx = true;
    }

    /// @brief Inject a frame into the driver's RX queue for the stack to receive.
    [[nodiscard]] core::error inject_rx(const std::span<const uint8_t> frame) noexcept
    {
        if (frame.size() > captured_frame::k_max_frame_bytes)
        {
            return core::error::invalid_length;
        }
        captured_frame cap{};
        cap.length = frame.size();
        if (!frame.empty())
        {
            std::memcpy(cap.bytes.data(), frame.data(), frame.size());
        }
        return m_rx_queue.push(cap);
    }

    /// @brief Pop the oldest transmitted frame captured by the driver.
    [[nodiscard]] bool pop_tx(captured_frame& out) noexcept
    {
        return m_tx_queue.pop(out);
    }

    /// @brief Number of captured TX frames waiting to be inspected.
    [[nodiscard]] size_t tx_pending() const noexcept
    {
        return m_tx_queue.size();
    }

    /// @brief Number of injected RX frames waiting to be polled by the stack.
    [[nodiscard]] size_t rx_pending() const noexcept
    {
        return m_rx_queue.size();
    }

    /// @brief Pump all pending TX frames from @p src directly into @p dst's RX queue.
    static size_t transfer_wire(mock_frame_driver& src, mock_frame_driver& dst) noexcept
    {
        size_t moved = 0U;
        captured_frame frame{};
        while (src.pop_tx(frame))
        {
            if (dst.inject_rx(frame.span()) == core::error::ok)
            {
                ++moved;
            }
        }
        return moved;
    }

private:
    std::array<uint8_t, 6> m_mac;
    bool m_link_up;
    bool m_drop_next_tx{false};
    bool m_corrupt_next_tx{false};
    bool m_duplicate_next_tx{false};
    core::ring_buffer<captured_frame, QueueDepth> m_rx_queue{};
    core::ring_buffer<captured_frame, QueueDepth> m_tx_queue{};
};

} // namespace charon::pal::mock
