// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file monotonic_clock.hpp
/// @brief Platform abstraction for a monotonic millisecond clock.

#pragma once

#include "charon/core/timer_scheduler.hpp"

namespace charon::pal
{

/// @brief Monotonic time source injected into the networking stack.
/// @note Implementations MUST track real monotonic wall time (e.g. hardware timer / microsecond
///       counter with fractional sub-millisecond remainder accumulation). When polled faster than
///       1 ms, @ref now_ms MUST return the unchanged millisecond count until a real millisecond
///       elapses — NEVER synthesize a fallback increment (e.g. `+10 ms` on zero-delta polls), as
///       accelerating stack time silently expires ARP neighbor entries
///       (@ref charon::arp::arp_stats::cache_expirations), IPv4 reassembly slots
///       (@ref charon::ipv4::reassembly_stats::reassembly_timeouts), and TCP RTO/TIME-WAIT timers.
class monotonic_clock
{
public:
    /// @brief Return the current monotonic timestamp in real wall-clock milliseconds.
    [[nodiscard]] virtual core::timestamp_ms now_ms() const noexcept = 0;

protected:
    ~monotonic_clock() noexcept = default;
};

} // namespace charon::pal
