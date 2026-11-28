// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file logger.hpp
/// @brief Allocation-free, zero-overhead diagnostic logging abstraction.

#pragma once

#include <cstdint>
#include <string_view>

namespace charon::pal
{

/// @brief Diagnostic severity levels.
enum class log_level : uint8_t
{
    error = 0, ///< Unrecoverable or unexpected error condition.
    warn,      ///< Recoverable anomaly or resource exhaustion.
    info,      ///< Lifecycle and state transitions.
    debug,     ///< Detailed packet/state diagnostics.
};

/// @brief Platform logger interface injected optionally into stack modules.
class logger
{
public:
    /// @brief Emit a pre-formatted log line without heap allocation.
    /// @param level Severity level.
    /// @param module Short module identifier (e.g., "arp", "tcp").
    /// @param message Human-readable message text.
    virtual void log(log_level level, std::string_view module,
                     std::string_view message) noexcept = 0;

protected:
    ~logger() noexcept = default;
};

/// @brief No-op logger suitable for minimal embedded builds or silent tests.
class null_logger final : public logger
{
public:
    void log(const log_level /*level*/, const std::string_view /*module*/,
             const std::string_view /*message*/) noexcept override
    {
    }
};

} // namespace charon::pal
