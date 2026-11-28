// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file timer_scheduler.hpp
/// @brief Bounded, allocation-free, wraparound-safe timer scheduler.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace charon::core
{

/// @brief Monotonic timestamp in milliseconds.
using timestamp_ms = uint64_t;

/// @brief Non-allocating timer callback signature.
using timer_callback = void (*)(void* context, timestamp_ms now_ms) noexcept;

/// @brief Generational handle identifying a scheduled timer.
struct timer_handle
{
    uint16_t slot{0};       ///< Internal slot index.
    uint16_t generation{0}; ///< Non-zero generation counter (0 denotes invalid).

    /// @brief Return true if this handle is non-empty.
    [[nodiscard]] constexpr bool valid() const noexcept
    {
        return generation != 0U;
    }
};

/// @brief Compare two monotonic timestamps safely across wraparound.
/// @return True if @p now is at or after @p deadline.
[[nodiscard]] constexpr bool time_reached(const timestamp_ms now,
                                          const timestamp_ms deadline) noexcept
{
    return static_cast<int64_t>(now - deadline) >= 0;
}

/// @brief Abstract timer scheduling interface for protocol modules.
class timer_service
{
public:
    /// @brief Schedule a one-shot timer firing at @p now_ms + @p delay_ms.
    [[nodiscard]] virtual result<timer_handle> schedule_once(timestamp_ms now_ms, uint32_t delay_ms,
                                                             timer_callback cb,
                                                             void* context) noexcept = 0;

    /// @brief Schedule a repeating timer firing every @p interval_ms (must be > 0).
    [[nodiscard]] virtual result<timer_handle> schedule_periodic(timestamp_ms now_ms,
                                                                 uint32_t interval_ms,
                                                                 timer_callback cb,
                                                                 void* context) noexcept = 0;

    /// @brief Cancel an active timer.
    /// @return @ref error::ok if cancelled, or @ref error::not_found if stale/inactive.
    [[nodiscard]] virtual error cancel(timer_handle handle) noexcept = 0;

protected:
    ~timer_service() noexcept = default;
};

/// @brief Statically allocated timer scheduler with bounded O(MaxTimers) service step.
/// @tparam MaxTimers Compile-time maximum concurrent timers.
template <size_t MaxTimers = 32U>
class timer_scheduler final : public timer_service
{
public:
    static_assert(MaxTimers > 0U, "MaxTimers must be non-zero");
    static_assert(MaxTimers <= 0xFFFFU, "MaxTimers must fit in uint16_t");

    static constexpr size_t k_max_timers = MaxTimers;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an empty timer scheduler.
    timer_scheduler() noexcept = default;

    timer_scheduler(const timer_scheduler&) = delete;
    timer_scheduler& operator=(const timer_scheduler&) = delete;
    timer_scheduler(timer_scheduler&&) = delete;
    timer_scheduler& operator=(timer_scheduler&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Number of currently active timers.
    [[nodiscard]] size_t active_count() const noexcept
    {
        return m_active_count;
    }

    /// @brief Maximum concurrent timers supported.
    [[nodiscard]] static constexpr size_t capacity() noexcept
    {
        return k_max_timers;
    }

    // ── scheduling ───────────────────────────────────────────

    [[nodiscard]] result<timer_handle> schedule_once(const timestamp_ms now_ms,
                                                     const uint32_t delay_ms,
                                                     const timer_callback cb,
                                                     void* const context) noexcept override
    {
        if (cb == nullptr)
        {
            return error::invalid_argument;
        }
        return allocate_slot(now_ms + static_cast<timestamp_ms>(delay_ms), 0U, cb, context);
    }

    [[nodiscard]] result<timer_handle> schedule_periodic(const timestamp_ms now_ms,
                                                         const uint32_t interval_ms,
                                                         const timer_callback cb,
                                                         void* const context) noexcept override
    {
        if (cb == nullptr || interval_ms == 0U)
        {
            return error::invalid_argument;
        }
        return allocate_slot(now_ms + static_cast<timestamp_ms>(interval_ms), interval_ms, cb,
                             context);
    }

    [[nodiscard]] error cancel(const timer_handle handle) noexcept override
    {
        if (!handle.valid() || handle.slot >= k_max_timers)
        {
            return error::not_found;
        }
        timer_slot& slot = m_slots[handle.slot];
        if (!slot.active || slot.generation != handle.generation)
        {
            return error::not_found;
        }
        deactivate(slot);
        return error::ok;
    }

    // ── execution ────────────────────────────────────────────

    /// @brief Fire all timers whose deadline has been reached at @p now_ms.
    /// @param now_ms Current monotonic time in milliseconds.
    /// @return Number of timer callbacks invoked.
    /// @note Callbacks may safely schedule or cancel timers during execution.
    size_t service(const timestamp_ms now_ms) noexcept
    {
        size_t fired = 0U;
        for (size_t i = 0U; i < k_max_timers; ++i)
        {
            timer_slot& slot = m_slots[i];
            if (!slot.active || !time_reached(now_ms, slot.deadline_ms))
            {
                continue;
            }

            const timer_callback cb = slot.callback;
            void* const ctx = slot.context;

            if (slot.interval_ms > 0U)
            {
                slot.deadline_ms = now_ms + static_cast<timestamp_ms>(slot.interval_ms);
            }
            else
            {
                deactivate(slot);
            }

            cb(ctx, now_ms);
            ++fired;
        }
        return fired;
    }

private:
    struct timer_slot
    {
        timestamp_ms deadline_ms{0};
        uint32_t interval_ms{0};
        timer_callback callback{nullptr};
        void* context{nullptr};
        uint16_t generation{0};
        bool active{false};
    };

    result<timer_handle> allocate_slot(const timestamp_ms deadline_ms, const uint32_t interval_ms,
                                       const timer_callback cb, void* const context) noexcept
    {
        for (size_t i = 0U; i < k_max_timers; ++i)
        {
            if (!m_slots[i].active)
            {
                timer_slot& slot = m_slots[i];
                ++slot.generation;
                if (slot.generation == 0U)
                {
                    slot.generation = 1U;
                }
                slot.deadline_ms = deadline_ms;
                slot.interval_ms = interval_ms;
                slot.callback = cb;
                slot.context = context;
                slot.active = true;
                ++m_active_count;
                return timer_handle{static_cast<uint16_t>(i), slot.generation};
            }
        }
        return error::timer_full;
    }

    void deactivate(timer_slot& slot) noexcept
    {
        slot.active = false;
        slot.callback = nullptr;
        slot.context = nullptr;
        --m_active_count;
    }

    std::array<timer_slot, k_max_timers> m_slots{};
    size_t m_active_count{0};
};

} // namespace charon::core
