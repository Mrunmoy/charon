// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file seq.hpp
/// @brief RFC 9293 Section 3.3.2 32-bit modulo-2^32 TCP sequence number arithmetic.

#pragma once

#include <cstdint>

namespace charon::tcp
{

/// @brief Return signed distance (a - b) in modulo-2^32 sequence space.
[[nodiscard]] constexpr int32_t seq_diff(const uint32_t a, const uint32_t b) noexcept
{
    return static_cast<int32_t>(a - b);
}

/// @brief Return true if sequence number @p a precedes @p b in modulo-2^32 space.
[[nodiscard]] constexpr bool seq_lt(const uint32_t a, const uint32_t b) noexcept
{
    return seq_diff(a, b) < 0;
}

/// @brief Return true if sequence number @p a precedes or equals @p b in modulo-2^32 space.
[[nodiscard]] constexpr bool seq_le(const uint32_t a, const uint32_t b) noexcept
{
    return seq_diff(a, b) <= 0;
}

/// @brief Return true if sequence number @p a follows @p b in modulo-2^32 space.
[[nodiscard]] constexpr bool seq_gt(const uint32_t a, const uint32_t b) noexcept
{
    return seq_diff(a, b) > 0;
}

/// @brief Return true if sequence number @p a follows or equals @p b in modulo-2^32 space.
[[nodiscard]] constexpr bool seq_ge(const uint32_t a, const uint32_t b) noexcept
{
    return seq_diff(a, b) >= 0;
}

/// @brief Return true if @p x lies in the half-open interval [lo, hi) in modulo-2^32 space.
[[nodiscard]] constexpr bool seq_in_half_open(const uint32_t x, const uint32_t lo,
                                              const uint32_t hi) noexcept
{
    return static_cast<uint32_t>(x - lo) < static_cast<uint32_t>(hi - lo);
}

/// @brief Return true if @p x lies in the closed interval [lo, hi] in modulo-2^32 space.
[[nodiscard]] constexpr bool seq_in_closed(const uint32_t x, const uint32_t lo,
                                           const uint32_t hi) noexcept
{
    return static_cast<uint32_t>(x - lo) <= static_cast<uint32_t>(hi - lo);
}

} // namespace charon::tcp
