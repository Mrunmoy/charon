// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file entropy_source.hpp
/// @brief Platform abstraction for cryptographic/protocol entropy generation.

#pragma once

#include "charon/core/error.hpp"

#include <cstdint>
#include <span>

namespace charon::pal
{

/// @brief Entropy source for TCP ISNs, DHCP XIDs, DNS TXIDs, and ephemeral ports.
/// @warning Deterministic implementations must ONLY be used in tests, never in production.
class entropy_source
{
public:
    /// @brief Fill @p out with unpredictable random bytes.
    /// @param[out] out Destination span to fill.
    /// @return @ref core::error::ok on success or an I/O error if entropy is unavailable.
    [[nodiscard]] virtual core::error fill_bytes(std::span<uint8_t> out) noexcept = 0;

    /// @brief Convenience helper returning a random 32-bit unsigned integer.
    [[nodiscard]] core::error next_u32(uint32_t& out) noexcept
    {
        uint8_t bytes[4]{};
        const core::error err = fill_bytes(bytes);
        if (err != core::error::ok)
        {
            return err;
        }
        out = (static_cast<uint32_t>(bytes[0]) << 24U) | (static_cast<uint32_t>(bytes[1]) << 16U) |
              (static_cast<uint32_t>(bytes[2]) << 8U) | static_cast<uint32_t>(bytes[3]);
        return core::error::ok;
    }

protected:
    ~entropy_source() noexcept = default;
};

} // namespace charon::pal
