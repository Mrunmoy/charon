// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file ring_buffer.hpp
/// @brief Fixed-capacity, allocation-free ring buffer supporting move-only types.

#pragma once

#include "charon/core/error.hpp"

#include <cassert>
#include <cstddef>
#include <new>
#include <type_traits>
#include <utility>

namespace charon::core
{

/// @brief Bounded power-of-two FIFO ring buffer backed by static inline storage.
/// @tparam T Element type (may be move-only, e.g., @ref packet_lease).
/// @tparam Capacity Power-of-two maximum number of elements.
template <typename T, size_t Capacity>
class ring_buffer
{
public:
    using value_type = T;

    static_assert(Capacity > 0U, "Capacity must be non-zero");
    static_assert((Capacity & (Capacity - 1U)) == 0U, "Capacity must be a power of two");

    static constexpr size_t k_capacity = Capacity;
    static constexpr size_t k_mask = Capacity - 1U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an empty ring buffer.
    ring_buffer() noexcept = default;

    /// @brief Destroy all remaining elements in FIFO order.
    ~ring_buffer() noexcept(std::is_nothrow_destructible_v<T>)
    {
        clear();
    }

    ring_buffer(const ring_buffer&) = delete;
    ring_buffer& operator=(const ring_buffer&) = delete;
    ring_buffer(ring_buffer&&) = delete;
    ring_buffer& operator=(ring_buffer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Number of elements currently stored.
    [[nodiscard]] size_t size() const noexcept
    {
        return m_count;
    }

    /// @brief Maximum number of elements that can be stored.
    [[nodiscard]] static constexpr size_t capacity() noexcept
    {
        return k_capacity;
    }

    /// @brief Return true if the ring buffer is empty.
    [[nodiscard]] bool empty() const noexcept
    {
        return m_count == 0U;
    }

    /// @brief Return true if the ring buffer is full.
    [[nodiscard]] bool full() const noexcept
    {
        return m_count == k_capacity;
    }

    /// @brief Peek at the oldest element without removing it (precondition: not empty).
    [[nodiscard]] T& front() noexcept
    {
        assert(m_count > 0U);
        return *slot_ptr(m_tail);
    }

    /// @brief Peek at the oldest element without removing it (precondition: not empty).
    [[nodiscard]] const T& front() const noexcept
    {
        assert(m_count > 0U);
        return *slot_ptr(m_tail);
    }

    // ── modifiers ────────────────────────────────────────────

    /// @brief Construct a new element in place at the back of the queue.
    /// @return @ref error::ok on success or @ref error::queue_full if full.
    template <typename... Args>
    [[nodiscard]] error
    emplace(Args&&... args) noexcept(std::is_nothrow_constructible_v<T, Args...>)
    {
        if (m_count == k_capacity)
        {
            return error::queue_full;
        }
        ::new (raw_slot(m_head)) T(std::forward<Args>(args)...);
        m_head = (m_head + 1U) & k_mask;
        ++m_count;
        return error::ok;
    }

    /// @brief Push an element by copy into the queue.
    [[nodiscard]] error push(const T& value) noexcept(std::is_nothrow_copy_constructible_v<T>)
    {
        return emplace(value);
    }

    /// @brief Push an element by move into the queue.
    [[nodiscard]] error push(T&& value) noexcept(std::is_nothrow_move_constructible_v<T>)
    {
        return emplace(std::move(value));
    }

    /// @brief Pop the oldest element into @p out.
    /// @param[out] out Destination receiving the popped element.
    /// @return True if an element was popped, false if empty.
    [[nodiscard]] bool pop(T& out) noexcept(std::is_nothrow_move_assignable_v<T> &&
                                            std::is_nothrow_destructible_v<T>)
    {
        if (m_count == 0U)
        {
            return false;
        }
        T* slot = slot_ptr(m_tail);
        out = std::move(*slot);
        slot->~T();
        m_tail = (m_tail + 1U) & k_mask;
        --m_count;
        return true;
    }

    /// @brief Remove and destroy the oldest element without copying it out.
    /// @return True if an element was discarded, false if empty.
    [[nodiscard]] bool drop_front() noexcept(std::is_nothrow_destructible_v<T>)
    {
        if (m_count == 0U)
        {
            return false;
        }
        slot_ptr(m_tail)->~T();
        m_tail = (m_tail + 1U) & k_mask;
        --m_count;
        return true;
    }

    /// @brief Destroy all elements and reset indices.
    void clear() noexcept(std::is_nothrow_destructible_v<T>)
    {
        while (m_count > 0U)
        {
            slot_ptr(m_tail)->~T();
            m_tail = (m_tail + 1U) & k_mask;
            --m_count;
        }
        m_head = 0U;
        m_tail = 0U;
    }

private:
    struct alignas(T) storage_slot
    {
        unsigned char bytes[sizeof(T)];
    };

    void* raw_slot(const size_t idx) noexcept
    {
        return static_cast<void*>(m_storage[idx].bytes);
    }

    T* slot_ptr(const size_t idx) noexcept
    {
        return std::launder(reinterpret_cast<T*>(m_storage[idx].bytes));
    }

    const T* slot_ptr(const size_t idx) const noexcept
    {
        return std::launder(reinterpret_cast<const T*>(m_storage[idx].bytes));
    }

    storage_slot m_storage[k_capacity]{};
    size_t m_head{0};
    size_t m_tail{0};
    size_t m_count{0};
};

} // namespace charon::core
