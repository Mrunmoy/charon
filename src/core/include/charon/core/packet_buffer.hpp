// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file packet_buffer.hpp
/// @brief Zero-copy static packet buffer with headroom, tailroom, and RAII lease.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::core
{

/// @brief Default headroom reserved for Ethernet + VLAN + IPv6 + TCP headers.
inline constexpr size_t k_default_headroom = 64U;

/// @brief Default DMA/cache-line alignment for static packet backing storage.
inline constexpr size_t k_default_packet_alignment = 64U;

/// @brief Default total buffer capacity per packet slot (headroom + 1518B frame + pad).
inline constexpr size_t k_default_packet_capacity = 1600U;

class packet_buffer;

/// @brief Abstract pool interface for leasing and returning @ref packet_buffer objects.
class packet_allocator
{
public:
    /// @brief Acquire a zero-length packet buffer with @p headroom bytes reserved.
    /// @param headroom Initial headroom offset in bytes.
    /// @return Pointer to leased buffer or @ref error::no_buffer if exhausted.
    [[nodiscard]] virtual result<packet_buffer*>
    acquire_raw(size_t headroom = k_default_headroom) noexcept = 0;

    /// @brief Return a previously acquired packet buffer to the pool.
    virtual void release_raw(packet_buffer* buf) noexcept = 0;

    /// @brief Number of currently free buffers in this pool.
    [[nodiscard]] virtual size_t available() const noexcept = 0;

    /// @brief Total number of buffers owned by this pool.
    [[nodiscard]] virtual size_t capacity() const noexcept = 0;

protected:
    ~packet_allocator() noexcept = default;
};

/// @brief Non-allocating packet view with adjustable headroom and payload bounds.
class packet_buffer
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Bind this metadata object to a static backing byte array.
    /// @param backing Pre-allocated backing storage span.
    /// @param headroom Initial offset of payload start.
    /// @note If @p headroom exceeds `backing.size()`, it is clamped to `backing.size()`.
    packet_buffer(const std::span<uint8_t> backing, const size_t headroom) noexcept
        : m_backing(backing)
        , m_start(headroom <= backing.size() ? headroom : backing.size())
        , m_end(m_start)
    {
    }

    packet_buffer(const packet_buffer&) = delete;
    packet_buffer& operator=(const packet_buffer&) = delete;
    packet_buffer(packet_buffer&&) = delete;
    packet_buffer& operator=(packet_buffer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Current active payload bytes (mutable).
    [[nodiscard]] std::span<uint8_t> data() noexcept
    {
        return m_backing.subspan(m_start, m_end - m_start);
    }

    /// @brief Current active payload bytes (const).
    [[nodiscard]] std::span<const uint8_t> data() const noexcept
    {
        return m_backing.subspan(m_start, m_end - m_start);
    }

    /// @brief Active payload length in bytes.
    [[nodiscard]] size_t length() const noexcept
    {
        return m_end - m_start;
    }

    /// @brief Total backing capacity in bytes.
    [[nodiscard]] size_t capacity() const noexcept
    {
        return m_backing.size();
    }

    /// @brief Bytes available before the current payload start.
    [[nodiscard]] size_t headroom() const noexcept
    {
        return m_start;
    }

    /// @brief Bytes available after the current payload end.
    [[nodiscard]] size_t tailroom() const noexcept
    {
        return m_backing.size() - m_end;
    }

    // ── modifiers ────────────────────────────────────────────

    /// @brief Reset the buffer to zero length at @p headroom offset.
    /// @return @ref error::ok or @ref error::invalid_length if @p headroom exceeds capacity.
    [[nodiscard]] error reset(const size_t headroom = k_default_headroom) noexcept
    {
        if (headroom > m_backing.size())
        {
            return error::invalid_length;
        }
        m_start = headroom;
        m_end = headroom;
        return error::ok;
    }

    /// @brief Reserve @p len bytes in headroom at the front and return a writable span.
    /// @return Writable span for the new header, or @ref error::invalid_length.
    [[nodiscard]] result<std::span<uint8_t>> prepend(const size_t len) noexcept
    {
        if (len > m_start)
        {
            return error::invalid_length;
        }
        m_start -= len;
        return m_backing.subspan(m_start, len);
    }

    /// @brief Reserve @p len bytes in tailroom at the end and return a writable span.
    /// @return Writable span for appended bytes, or @ref error::invalid_length.
    [[nodiscard]] result<std::span<uint8_t>> append(const size_t len) noexcept
    {
        if (len > tailroom())
        {
            return error::invalid_length;
        }
        const size_t old_end = m_end;
        m_end += len;
        return m_backing.subspan(old_end, len);
    }

    /// @brief Copy @p bytes onto the end of the active payload.
    [[nodiscard]] error append_bytes(std::span<const uint8_t> bytes) noexcept;

    /// @brief Strip @p len bytes from the front (e.g., removing L2/L3 headers on RX).
    /// @return @ref error::ok or @ref error::invalid_length if @p len > length().
    [[nodiscard]] error pull(const size_t len) noexcept
    {
        if (len > length())
        {
            return error::invalid_length;
        }
        m_start += len;
        return error::ok;
    }

    /// @brief Truncate the active payload to @p new_len bytes.
    /// @return @ref error::ok or @ref error::invalid_length if @p new_len > length().
    [[nodiscard]] error trim(const size_t new_len) noexcept
    {
        if (new_len > length())
        {
            return error::invalid_length;
        }
        m_end = m_start + new_len;
        return error::ok;
    }

private:
    std::span<uint8_t> m_backing;
    size_t m_start;
    size_t m_end;
};

/// @brief Move-only RAII handle enforcing exclusive ownership of a leased @ref packet_buffer.
class packet_lease
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct an empty lease.
    constexpr packet_lease() noexcept = default;

    /// @brief Construct a lease owning @p buf from @p owner.
    constexpr packet_lease(packet_buffer* buf, packet_allocator* owner) noexcept
        : m_buf(buf)
        , m_owner(owner)
    {
    }

    /// @brief Return the buffer to its pool if still owned.
    ~packet_lease() noexcept
    {
        reset();
    }

    packet_lease(const packet_lease&) = delete;
    packet_lease& operator=(const packet_lease&) = delete;

    /// @brief Move-construct, transferring exclusive ownership.
    constexpr packet_lease(packet_lease&& other) noexcept
        : m_buf(other.m_buf)
        , m_owner(other.m_owner)
    {
        other.m_buf = nullptr;
        other.m_owner = nullptr;
    }

    /// @brief Move-assign, releasing any previously owned buffer.
    packet_lease& operator=(packet_lease&& other) noexcept
    {
        if (this != &other)
        {
            reset();
            m_buf = other.m_buf;
            m_owner = other.m_owner;
            other.m_buf = nullptr;
            other.m_owner = nullptr;
        }
        return *this;
    }

    // ── observers ────────────────────────────────────────────

    /// @brief Return true if this lease owns a packet buffer.
    [[nodiscard]] constexpr bool valid() const noexcept
    {
        return m_buf != nullptr;
    }

    /// @brief Boolean conversion equivalent to @ref valid.
    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return m_buf != nullptr;
    }

    /// @brief Access the underlying @ref packet_buffer pointer.
    [[nodiscard]] constexpr packet_buffer* get() const noexcept
    {
        return m_buf;
    }

    /// @brief Dereference owned buffer (precondition: valid()).
    [[nodiscard]] packet_buffer& operator*() const noexcept
    {
        assert(m_buf != nullptr);
        return *m_buf;
    }

    /// @brief Member access on owned buffer (precondition: valid()).
    [[nodiscard]] packet_buffer* operator->() const noexcept
    {
        assert(m_buf != nullptr);
        return m_buf;
    }

    // ── modifiers ────────────────────────────────────────────

    /// @brief Immediately return the owned buffer to its pool.
    void reset() noexcept
    {
        if (m_buf != nullptr && m_owner != nullptr)
        {
            m_owner->release_raw(m_buf);
        }
        m_buf = nullptr;
        m_owner = nullptr;
    }

private:
    packet_buffer* m_buf{nullptr};
    packet_allocator* m_owner{nullptr};
};

/// @brief Acquire a @ref packet_lease from any @ref packet_allocator.
[[nodiscard]] inline result<packet_lease>
acquire_packet(packet_allocator& alloc, const size_t headroom = k_default_headroom) noexcept
{
    result<packet_buffer*> raw = alloc.acquire_raw(headroom);
    if (!raw)
    {
        return raw.err();
    }
    return packet_lease(raw.value(), &alloc);
}

/// @brief Statically allocated, DMA/cache-line aligned pool of @ref packet_buffer slots.
/// @tparam BufferSize Byte size of each backing buffer.
/// @tparam Count Number of preallocated packet buffers.
/// @tparam Alignment Byte alignment of each backing buffer (must be a power of two).
template <size_t BufferSize = k_default_packet_capacity, size_t Count = 16U,
          size_t Alignment = k_default_packet_alignment>
class packet_pool final : public packet_allocator
{
public:
    static_assert(BufferSize > 0U, "BufferSize must be non-zero");
    static_assert(Count > 0U, "Count must be non-zero");
    static_assert((Alignment & (Alignment - 1U)) == 0U && Alignment > 0U,
                  "Alignment must be a power of two");

    static constexpr size_t k_buffer_size = BufferSize;
    static constexpr size_t k_count = Count;
    static constexpr size_t k_alignment = Alignment;
    static constexpr size_t k_invalid_index = Count;

    // ── construction ─────────────────────────────────────────

    /// @brief Initialize all static packet slots and free list.
    packet_pool() noexcept
    {
        for (size_t i = 0U; i < k_count; ++i)
        {
            ::new (static_cast<void*>(m_meta[i].bytes))
                packet_buffer(std::span<uint8_t>(m_data[i].bytes, k_buffer_size), 0U);
            m_next_free[i] = (i + 1U < k_count) ? (i + 1U) : k_invalid_index;
            m_in_use[i] = false;
        }
        m_free_head = 0U;
    }

    /// @brief Destroy metadata slots (asserts no leaked leases).
    ~packet_pool() noexcept
    {
        assert(m_used == 0U);
        for (size_t i = 0U; i < k_count; ++i)
        {
            meta_ptr(i)->~packet_buffer();
        }
    }

    packet_pool(const packet_pool&) = delete;
    packet_pool& operator=(const packet_pool&) = delete;
    packet_pool(packet_pool&&) = delete;
    packet_pool& operator=(packet_pool&&) = delete;

    // ── leasing ──────────────────────────────────────────────

    /// @brief Acquire an RAII @ref packet_lease with @p headroom bytes reserved.
    [[nodiscard]] result<packet_lease> acquire(const size_t headroom = k_default_headroom) noexcept
    {
        return acquire_packet(*this, headroom);
    }

    [[nodiscard]] result<packet_buffer*>
    acquire_raw(const size_t headroom = k_default_headroom) noexcept override
    {
        if (headroom > k_buffer_size)
        {
            return error::invalid_length;
        }
        if (m_free_head == k_invalid_index)
        {
            return error::no_buffer;
        }
        const size_t idx = m_free_head;
        m_free_head = m_next_free[idx];
        m_in_use[idx] = true;
        ++m_used;

        packet_buffer* buf = meta_ptr(idx);
        const error err = buf->reset(headroom);
        if (err != error::ok)
        {
            release_raw(buf);
            return err;
        }
        return buf;
    }

    void release_raw(packet_buffer* buf) noexcept override
    {
        assert(buf != nullptr);
        const auto* base = reinterpret_cast<const unsigned char*>(&m_meta[0]);
        const auto* raw = reinterpret_cast<const unsigned char*>(buf);
        assert(raw >= base);
        const size_t byte_offset = static_cast<size_t>(raw - base);
        assert(byte_offset % sizeof(meta_slot) == 0U);
        const size_t idx = byte_offset / sizeof(meta_slot);
        assert(idx < k_count);
        assert(m_in_use[idx]);

        m_in_use[idx] = false;
        m_next_free[idx] = m_free_head;
        m_free_head = idx;
        --m_used;
    }

    [[nodiscard]] size_t available() const noexcept override
    {
        return k_count - m_used;
    }

    [[nodiscard]] size_t capacity() const noexcept override
    {
        return k_count;
    }

private:
    struct alignas(Alignment) aligned_block
    {
        uint8_t bytes[BufferSize];
    };

    struct alignas(packet_buffer) meta_slot
    {
        unsigned char bytes[sizeof(packet_buffer)];
    };

    packet_buffer* meta_ptr(const size_t idx) noexcept
    {
        return std::launder(reinterpret_cast<packet_buffer*>(m_meta[idx].bytes));
    }

    std::array<aligned_block, k_count> m_data{};
    std::array<meta_slot, k_count> m_meta{};
    std::array<size_t, k_count> m_next_free{};
    std::array<bool, k_count> m_in_use{};
    size_t m_free_head{k_invalid_index};
    size_t m_used{0};
};

} // namespace charon::core
