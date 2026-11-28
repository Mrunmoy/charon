// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file object_pool.hpp
/// @brief Fixed-capacity O(1) static object pool with RAII lease ownership.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <new>
#include <type_traits>
#include <utility>

namespace charon::core
{

/// @brief Abstract release callback interface used by @ref pool_lease.
/// @tparam T Managed object type.
template <typename T>
class pool_releaser
{
public:
    /// @brief Destroy @p obj and return its slot to the owning pool.
    virtual void release_object(T* obj) noexcept = 0;

protected:
    ~pool_releaser() noexcept = default;
};

/// @brief Move-only RAII lease owning a single object from a static @ref object_pool.
/// @tparam T Managed object type.
template <typename T>
class pool_lease
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct an empty (null) lease.
    constexpr pool_lease() noexcept = default;

    /// @brief Construct a lease owning @p ptr managed by @p owner.
    constexpr pool_lease(T* ptr, pool_releaser<T>* owner) noexcept
        : m_ptr(ptr)
        , m_owner(owner)
    {
    }

    /// @brief Release the leased object back to its pool if valid.
    ~pool_lease() noexcept
    {
        reset();
    }

    pool_lease(const pool_lease&) = delete;
    pool_lease& operator=(const pool_lease&) = delete;

    /// @brief Transfer ownership from @p other.
    constexpr pool_lease(pool_lease&& other) noexcept
        : m_ptr(other.m_ptr)
        , m_owner(other.m_owner)
    {
        other.m_ptr = nullptr;
        other.m_owner = nullptr;
    }

    /// @brief Transfer ownership from @p other, releasing any currently held object.
    pool_lease& operator=(pool_lease&& other) noexcept
    {
        if (this != &other)
        {
            reset();
            m_ptr = other.m_ptr;
            m_owner = other.m_owner;
            other.m_ptr = nullptr;
            other.m_owner = nullptr;
        }
        return *this;
    }

    // ── observers ────────────────────────────────────────────

    /// @brief Return true if this lease owns an object.
    [[nodiscard]] constexpr bool valid() const noexcept
    {
        return m_ptr != nullptr;
    }

    /// @brief Contextual boolean conversion equivalent to @ref valid.
    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return m_ptr != nullptr;
    }

    /// @brief Raw pointer to the owned object (nullptr if empty).
    [[nodiscard]] constexpr T* get() const noexcept
    {
        return m_ptr;
    }

    /// @brief Dereference operator (precondition: valid()).
    [[nodiscard]] T& operator*() const noexcept
    {
        assert(m_ptr != nullptr);
        return *m_ptr;
    }

    /// @brief Member access operator (precondition: valid()).
    [[nodiscard]] T* operator->() const noexcept
    {
        assert(m_ptr != nullptr);
        return m_ptr;
    }

    // ── modifiers ────────────────────────────────────────────

    /// @brief Release the leased object immediately.
    void reset() noexcept
    {
        if (m_ptr != nullptr && m_owner != nullptr)
        {
            m_owner->release_object(m_ptr);
        }
        m_ptr = nullptr;
        m_owner = nullptr;
    }

private:
    T* m_ptr{nullptr};
    pool_releaser<T>* m_owner{nullptr};
};

/// @brief Statically backed O(1) object pool with explicit RAII leasing.
/// @tparam T Object type.
/// @tparam Capacity Compile-time slot count.
template <typename T, size_t Capacity>
class object_pool final : private pool_releaser<T>
{
public:
    using value_type = T;
    using lease_type = pool_lease<T>;

    static_assert(Capacity > 0U, "Capacity must be non-zero");

    static constexpr size_t k_capacity = Capacity;
    static constexpr size_t k_invalid_index = Capacity;

    // ── construction ─────────────────────────────────────────

    /// @brief Initialize the free list with all @p Capacity slots available.
    object_pool() noexcept
    {
        for (size_t i = 0U; i < k_capacity; ++i)
        {
            m_next_free[i] = (i + 1U < k_capacity) ? (i + 1U) : k_invalid_index;
            m_in_use[i] = false;
        }
        m_free_head = 0U;
    }

    /// @brief Assert that all leased objects were returned before pool destruction.
    ~object_pool() noexcept
    {
        assert(m_used == 0U);
    }

    object_pool(const object_pool&) = delete;
    object_pool& operator=(const object_pool&) = delete;
    object_pool(object_pool&&) = delete;
    object_pool& operator=(object_pool&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Total slot capacity.
    [[nodiscard]] static constexpr size_t capacity() noexcept
    {
        return k_capacity;
    }

    /// @brief Number of currently leased objects.
    [[nodiscard]] size_t used() const noexcept
    {
        return m_used;
    }

    /// @brief Number of available free slots.
    [[nodiscard]] size_t available() const noexcept
    {
        return k_capacity - m_used;
    }

    // ── leasing ──────────────────────────────────────────────

    /// @brief Construct an object of type @p T in a free slot and return an RAII lease.
    /// @return @ref pool_lease on success, or @ref error::no_buffer when exhausted.
    template <typename... Args>
    [[nodiscard]] result<lease_type>
    acquire(Args&&... args) noexcept(std::is_nothrow_constructible_v<T, Args...>)
    {
        if (m_free_head == k_invalid_index)
        {
            return error::no_buffer;
        }
        const size_t idx = m_free_head;
        m_free_head = m_next_free[idx];
        m_in_use[idx] = true;
        ++m_used;

        T* ptr = ::new (static_cast<void*>(m_storage[idx].bytes)) T(std::forward<Args>(args)...);
        return lease_type(ptr, this);
    }

private:
    struct alignas(T) storage_slot
    {
        unsigned char bytes[sizeof(T)];
    };

    void release_object(T* obj) noexcept override
    {
        assert(obj != nullptr);
        const auto* base = reinterpret_cast<const unsigned char*>(&m_storage[0]);
        const auto* raw = reinterpret_cast<const unsigned char*>(obj);
        assert(raw >= base);
        const size_t byte_offset = static_cast<size_t>(raw - base);
        assert(byte_offset % sizeof(storage_slot) == 0U);
        const size_t idx = byte_offset / sizeof(storage_slot);
        assert(idx < k_capacity);
        assert(m_in_use[idx]);

        obj->~T();
        m_in_use[idx] = false;
        m_next_free[idx] = m_free_head;
        m_free_head = idx;
        --m_used;
    }

    std::array<storage_slot, k_capacity> m_storage{};
    std::array<size_t, k_capacity> m_next_free{};
    std::array<bool, k_capacity> m_in_use{};
    size_t m_free_head{k_invalid_index};
    size_t m_used{0};
};

} // namespace charon::core
