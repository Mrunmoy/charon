// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file rx_ring.hpp
/// @brief Fixed-capacity, allocation-free circular byte buffer for bridging push-based
///        @ref charon::tls::tls_session::feed_ciphertext calls to pull-based TLS BIO callbacks.

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace charon::tls
{

/// @brief Fixed-capacity circular byte buffer with zero dynamic allocation.
/// @tparam Capacity Maximum number of buffered ciphertext bytes.
template <size_t Capacity>
class rx_ring
{
public:
    static_assert(Capacity > 0U, "rx_ring Capacity must be non-zero");

    /// @brief Return maximum number of bytes the ring can hold.
    [[nodiscard]] constexpr size_t capacity() const noexcept
    {
        return Capacity;
    }

    /// @brief Return number of bytes currently buffered.
    [[nodiscard]] size_t size() const noexcept
    {
        return m_size;
    }

    /// @brief Return number of free bytes available for writing.
    [[nodiscard]] size_t free_space() const noexcept
    {
        return Capacity - m_size;
    }

    /// @brief Return true when no bytes are buffered.
    [[nodiscard]] bool empty() const noexcept
    {
        return m_size == 0U;
    }

    /// @brief Discard all buffered bytes and zero the storage.
    void clear() noexcept
    {
        m_buf.fill(0U);
        m_head = 0U;
        m_size = 0U;
    }

    /// @brief Append up to @p data.size() bytes into the ring.
    /// @param data Input bytes to enqueue.
    /// @return Number of bytes actually enqueued (less than @p data.size() if full).
    [[nodiscard]] size_t push(const std::span<const uint8_t> data) noexcept
    {
        const size_t to_write = std::min(data.size(), free_space());
        if (to_write == 0U)
        {
            return 0U;
        }
        const size_t tail = (m_head + m_size) % Capacity;
        const size_t first = std::min(to_write, Capacity - tail);
        std::memcpy(m_buf.data() + tail, data.data(), first);
        const size_t second = to_write - first;
        if (second > 0U)
        {
            std::memcpy(m_buf.data(), data.data() + first, second);
        }
        m_size += to_write;
        return to_write;
    }

    /// @brief Pop up to @p out.size() bytes from the ring.
    /// @param out Destination buffer.
    /// @return Number of bytes actually read.
    [[nodiscard]] size_t pop(const std::span<uint8_t> out) noexcept
    {
        const size_t to_read = std::min(out.size(), m_size);
        if (to_read == 0U)
        {
            return 0U;
        }
        const size_t first = std::min(to_read, Capacity - m_head);
        std::memcpy(out.data(), m_buf.data() + m_head, first);
        const size_t second = to_read - first;
        if (second > 0U)
        {
            std::memcpy(out.data() + first, m_buf.data(), second);
        }
        m_head = (m_head + to_read) % Capacity;
        m_size -= to_read;
        return to_read;
    }

private:
    std::array<uint8_t, Capacity> m_buf{};
    size_t m_head{0U};
    size_t m_size{0U};
};

} // namespace charon::tls
