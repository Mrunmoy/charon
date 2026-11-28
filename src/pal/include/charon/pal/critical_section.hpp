// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file critical_section.hpp
/// @brief Platform critical section abstraction and RAII lock guard.

#pragma once

namespace charon::pal
{

/// @brief Platform critical section (IRQ mask on bare-metal/RTOS, mutex on host).
class critical_section
{
public:
    /// @brief Enter the critical section.
    virtual void enter() noexcept = 0;

    /// @brief Leave the critical section.
    virtual void exit() noexcept = 0;

protected:
    ~critical_section() noexcept = default;
};

/// @brief No-op critical section for single-threaded cooperative execution.
class null_critical_section final : public critical_section
{
public:
    void enter() noexcept override {}

    void exit() noexcept override {}
};

/// @brief RAII scope guard entering a @ref critical_section on construction and exiting on scope
/// exit.
class critical_guard
{
public:
    /// @brief Enter @p section immediately.
    explicit critical_guard(critical_section& section) noexcept
        : m_section(section)
    {
        m_section.enter();
    }

    /// @brief Exit the critical section.
    ~critical_guard() noexcept
    {
        m_section.exit();
    }

    critical_guard(const critical_guard&) = delete;
    critical_guard& operator=(const critical_guard&) = delete;
    critical_guard(critical_guard&&) = delete;
    critical_guard& operator=(critical_guard&&) = delete;

private:
    critical_section& m_section;
};

} // namespace charon::pal
