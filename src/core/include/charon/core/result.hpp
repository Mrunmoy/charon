// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file result.hpp
/// @brief Allocation-free, exception-free result type for charon.

#pragma once

#include "charon/core/error.hpp"

#include <cassert>
#include <new>
#include <type_traits>
#include <utility>

namespace charon::core
{

/// @brief Discriminated union holding either a value of type @p T or a @ref error.
/// @tparam T Value type stored on success. Must not be @ref error or a reference.
template <typename T>
class [[nodiscard]] result
{
public:
    using value_type = T;
    using error_type = charon::core::error;

    static_assert(!std::is_same_v<std::remove_cv_t<T>, error_type>,
                  "result<error> is ambiguous; return error directly");
    static_assert(!std::is_reference_v<T>, "result<T> does not support reference types");

    // ── construction ─────────────────────────────────────────

    /// @brief Construct a successful result by copying @p value.
    constexpr result(const T& value) noexcept(std::is_nothrow_copy_constructible_v<T>)
        : m_error(error_type::ok)
        , m_has_value(true)
    {
        ::new (storage_ptr()) T(value);
    }

    /// @brief Construct a successful result by moving @p value.
    constexpr result(T&& value) noexcept(std::is_nothrow_move_constructible_v<T>)
        : m_error(error_type::ok)
        , m_has_value(true)
    {
        ::new (storage_ptr()) T(std::move(value));
    }

    /// @brief Construct an error result.
    /// @param err Failure code (must not be @ref error::ok).
    constexpr result(const error_type err) noexcept
        : m_error(err)
        , m_has_value(false)
    {
        assert(err != error_type::ok);
    }

    /// @brief Destroy the contained value if present.
    ~result() noexcept(std::is_nothrow_destructible_v<T>)
    {
        destroy();
    }

    result(const result& other) noexcept(std::is_nothrow_copy_constructible_v<T>)
        requires std::is_copy_constructible_v<T>
        : m_error(other.m_error)
        , m_has_value(other.m_has_value)
    {
        if (m_has_value)
        {
            ::new (storage_ptr()) T(*other.value_ptr());
        }
    }

    result(result&& other) noexcept(std::is_nothrow_move_constructible_v<T>)
        requires std::is_move_constructible_v<T>
        : m_error(other.m_error)
        , m_has_value(other.m_has_value)
    {
        if (m_has_value)
        {
            ::new (storage_ptr()) T(std::move(*other.value_ptr()));
        }
    }

    result& operator=(const result& other) noexcept(std::is_nothrow_copy_constructible_v<T>)
        requires std::is_copy_constructible_v<T>
    {
        if (this != &other)
        {
            destroy();
            m_error = other.m_error;
            m_has_value = other.m_has_value;
            if (m_has_value)
            {
                ::new (storage_ptr()) T(*other.value_ptr());
            }
        }
        return *this;
    }

    result& operator=(result&& other) noexcept(std::is_nothrow_move_constructible_v<T>)
        requires std::is_move_constructible_v<T>
    {
        if (this != &other)
        {
            destroy();
            m_error = other.m_error;
            m_has_value = other.m_has_value;
            if (m_has_value)
            {
                ::new (storage_ptr()) T(std::move(*other.value_ptr()));
            }
        }
        return *this;
    }

    // ── observers ────────────────────────────────────────────

    /// @brief Return true if this result holds a value.
    [[nodiscard]] constexpr bool has_value() const noexcept
    {
        return m_has_value;
    }

    /// @brief Contextual boolean conversion equivalent to @ref has_value.
    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return m_has_value;
    }

    /// @brief Return the error code (@ref error::ok when @ref has_value is true).
    [[nodiscard]] constexpr error_type err() const noexcept
    {
        return m_error;
    }

    /// @brief Access the stored value (precondition: @ref has_value is true).
    [[nodiscard]] T& value() & noexcept
    {
        assert(m_has_value);
        return *value_ptr();
    }

    /// @brief Access the stored value (precondition: @ref has_value is true).
    [[nodiscard]] const T& value() const& noexcept
    {
        assert(m_has_value);
        return *value_ptr();
    }

    /// @brief Move the stored value out (precondition: @ref has_value is true).
    [[nodiscard]] T&& value() && noexcept
    {
        assert(m_has_value);
        return std::move(*value_ptr());
    }

    /// @brief Return the stored value or @p fallback if this result holds an error.
    [[nodiscard]] T value_or(T fallback) const& noexcept(std::is_nothrow_copy_constructible_v<T>)
    {
        return m_has_value ? *value_ptr() : std::move(fallback);
    }

private:
    void* storage_ptr() noexcept
    {
        return static_cast<void*>(m_storage);
    }

    const void* storage_ptr() const noexcept
    {
        return static_cast<const void*>(m_storage);
    }

    T* value_ptr() noexcept
    {
        return std::launder(reinterpret_cast<T*>(m_storage));
    }

    const T* value_ptr() const noexcept
    {
        return std::launder(reinterpret_cast<const T*>(m_storage));
    }

    void destroy() noexcept(std::is_nothrow_destructible_v<T>)
    {
        if (m_has_value)
        {
            value_ptr()->~T();
            m_has_value = false;
        }
    }

    alignas(T) unsigned char m_storage[sizeof(T)]{};
    error_type m_error;
    bool m_has_value;
};

} // namespace charon::core
