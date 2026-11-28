// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file monotonic_clock.hpp
/// @brief Platform abstraction for a monotonic millisecond clock.

#pragma once

#include "charon/core/timer_scheduler.hpp"

namespace charon::pal
{

/// @brief Monotonic time source injected into the networking stack.
class monotonic_clock
{
public:
    /// @brief Return the current monotonic timestamp in milliseconds.
    [[nodiscard]] virtual core::timestamp_ms now_ms() const noexcept = 0;

protected:
    ~monotonic_clock() noexcept = default;
};

} // namespace charon::pal
