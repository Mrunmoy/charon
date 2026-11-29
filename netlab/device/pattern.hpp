// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file pattern.hpp
/// @brief Shared deterministic payload byte generator for NetLab virtual devices.

#pragma once

#include <cstdint>

namespace charon::netlab
{

/// @brief Generate a deterministic pseudo-random byte for @p seed and stream @p offset.
/// @param seed Per-stream 32-bit seed.
/// @param offset Byte offset within the stream.
/// @return Deterministic byte value in [0, 255].
[[nodiscard]] constexpr uint8_t pattern_byte(const uint32_t seed, const uint32_t offset) noexcept
{
    uint32_t x = seed ^ (offset * 2654435761U);
    x ^= x >> 16U;
    x *= 0x7FEB352DU;
    x ^= x >> 15U;
    return static_cast<uint8_t>(x & 0xFFU);
}

} // namespace charon::netlab
