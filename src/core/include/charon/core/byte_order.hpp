// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file byte_order.hpp
/// @brief Endian-safe, bounds-checked packet serialization and parsing helpers.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

namespace charon::core
{

namespace detail
{

[[nodiscard]] constexpr uint16_t load_be16_unchecked(const uint8_t* ptr) noexcept
{
    return static_cast<uint16_t>((static_cast<uint16_t>(ptr[0]) << 8U) |
                                 static_cast<uint16_t>(ptr[1]));
}

[[nodiscard]] constexpr uint32_t load_be32_unchecked(const uint8_t* ptr) noexcept
{
    return (static_cast<uint32_t>(ptr[0]) << 24U) | (static_cast<uint32_t>(ptr[1]) << 16U) |
           (static_cast<uint32_t>(ptr[2]) << 8U) | static_cast<uint32_t>(ptr[3]);
}

[[nodiscard]] constexpr uint64_t load_be64_unchecked(const uint8_t* ptr) noexcept
{
    return (static_cast<uint64_t>(load_be32_unchecked(ptr)) << 32U) |
           static_cast<uint64_t>(load_be32_unchecked(ptr + 4));
}

constexpr void store_be16_unchecked(uint8_t* ptr, const uint16_t val) noexcept
{
    ptr[0] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
    ptr[1] = static_cast<uint8_t>(val & 0xFFU);
}

constexpr void store_be32_unchecked(uint8_t* ptr, const uint32_t val) noexcept
{
    ptr[0] = static_cast<uint8_t>((val >> 24U) & 0xFFU);
    ptr[1] = static_cast<uint8_t>((val >> 16U) & 0xFFU);
    ptr[2] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
    ptr[3] = static_cast<uint8_t>(val & 0xFFU);
}

constexpr void store_be64_unchecked(uint8_t* ptr, const uint64_t val) noexcept
{
    store_be32_unchecked(ptr, static_cast<uint32_t>((val >> 32U) & 0xFFFFFFFFU));
    store_be32_unchecked(ptr + 4, static_cast<uint32_t>(val & 0xFFFFFFFFU));
}

} // namespace detail

// ── big-endian load / store ──────────────────────────────────

/// @brief Decode an unsigned 16-bit big-endian integer from a fixed 2-byte span.
[[nodiscard]] constexpr uint16_t load_be16(const std::span<const uint8_t, 2> bytes) noexcept
{
    return detail::load_be16_unchecked(bytes.data());
}

/// @brief Decode an unsigned 32-bit big-endian integer from a fixed 4-byte span.
[[nodiscard]] constexpr uint32_t load_be32(const std::span<const uint8_t, 4> bytes) noexcept
{
    return detail::load_be32_unchecked(bytes.data());
}

/// @brief Decode an unsigned 64-bit big-endian integer from a fixed 8-byte span.
[[nodiscard]] constexpr uint64_t load_be64(const std::span<const uint8_t, 8> bytes) noexcept
{
    return detail::load_be64_unchecked(bytes.data());
}

/// @brief Encode an unsigned 16-bit integer into a fixed 2-byte span in big-endian order.
constexpr void store_be16(const std::span<uint8_t, 2> bytes, const uint16_t val) noexcept
{
    detail::store_be16_unchecked(bytes.data(), val);
}

/// @brief Encode an unsigned 32-bit integer into a fixed 4-byte span in big-endian order.
constexpr void store_be32(const std::span<uint8_t, 4> bytes, const uint32_t val) noexcept
{
    detail::store_be32_unchecked(bytes.data(), val);
}

/// @brief Encode an unsigned 64-bit integer into a fixed 8-byte span in big-endian order.
constexpr void store_be64(const std::span<uint8_t, 8> bytes, const uint64_t val) noexcept
{
    detail::store_be64_unchecked(bytes.data(), val);
}

// ── byte_reader ──────────────────────────────────────────────

/// @brief Bounds-checked cursor for parsing untrusted network packet octets.
class byte_reader
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Create a reader over @p data starting at offset 0.
    constexpr explicit byte_reader(const std::span<const uint8_t> data) noexcept
        : m_data(data)
        , m_offset(0)
    {
    }

    // ── observers ────────────────────────────────────────────

    /// @brief Number of unread bytes remaining.
    [[nodiscard]] constexpr size_t remaining() const noexcept
    {
        return m_data.size() - m_offset;
    }

    /// @brief Current cursor offset from the start of the buffer.
    [[nodiscard]] constexpr size_t offset() const noexcept
    {
        return m_offset;
    }

    /// @brief Return a non-owning view of all unread bytes.
    [[nodiscard]] constexpr std::span<const uint8_t> remaining_span() const noexcept
    {
        return m_data.subspan(m_offset);
    }

    // ── reading ──────────────────────────────────────────────

    /// @brief Read a single octet.
    [[nodiscard]] result<uint8_t> read_u8() noexcept
    {
        if (remaining() < 1U)
        {
            return error::invalid_length;
        }
        const uint8_t val = m_data[m_offset];
        m_offset += 1U;
        return val;
    }

    /// @brief Read a 16-bit big-endian integer.
    [[nodiscard]] result<uint16_t> read_be16() noexcept
    {
        if (remaining() < 2U)
        {
            return error::invalid_length;
        }
        const uint16_t val = detail::load_be16_unchecked(m_data.data() + m_offset);
        m_offset += 2U;
        return val;
    }

    /// @brief Read a 32-bit big-endian integer.
    [[nodiscard]] result<uint32_t> read_be32() noexcept
    {
        if (remaining() < 4U)
        {
            return error::invalid_length;
        }
        const uint32_t val = detail::load_be32_unchecked(m_data.data() + m_offset);
        m_offset += 4U;
        return val;
    }

    /// @brief Read a 64-bit big-endian integer.
    [[nodiscard]] result<uint64_t> read_be64() noexcept
    {
        if (remaining() < 8U)
        {
            return error::invalid_length;
        }
        const uint64_t val = detail::load_be64_unchecked(m_data.data() + m_offset);
        m_offset += 8U;
        return val;
    }

    /// @brief Read @p count bytes as a non-owning view without copying.
    [[nodiscard]] result<std::span<const uint8_t>> read_bytes(const size_t count) noexcept
    {
        if (remaining() < count)
        {
            return error::invalid_length;
        }
        const std::span<const uint8_t> slice = m_data.subspan(m_offset, count);
        m_offset += count;
        return slice;
    }

    /// @brief Advance the cursor by @p count bytes.
    [[nodiscard]] error skip(const size_t count) noexcept
    {
        if (remaining() < count)
        {
            return error::invalid_length;
        }
        m_offset += count;
        return error::ok;
    }

private:
    std::span<const uint8_t> m_data;
    size_t m_offset;
};

// ── byte_writer ──────────────────────────────────────────────

/// @brief Bounds-checked cursor for serializing network headers and payloads.
class byte_writer
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Create a writer over @p data starting at offset 0.
    constexpr explicit byte_writer(const std::span<uint8_t> data) noexcept
        : m_data(data)
        , m_offset(0)
    {
    }

    // ── observers ────────────────────────────────────────────

    /// @brief Number of bytes still available to write.
    [[nodiscard]] constexpr size_t remaining() const noexcept
    {
        return m_data.size() - m_offset;
    }

    /// @brief Number of bytes written so far.
    [[nodiscard]] constexpr size_t written() const noexcept
    {
        return m_offset;
    }

    /// @brief Non-owning view of the bytes written so far.
    [[nodiscard]] constexpr std::span<const uint8_t> written_span() const noexcept
    {
        return m_data.subspan(0, m_offset);
    }

    // ── writing ──────────────────────────────────────────────

    /// @brief Write a single octet.
    [[nodiscard]] error write_u8(const uint8_t val) noexcept
    {
        if (remaining() < 1U)
        {
            return error::invalid_length;
        }
        m_data[m_offset] = val;
        m_offset += 1U;
        return error::ok;
    }

    /// @brief Write a 16-bit big-endian integer.
    [[nodiscard]] error write_be16(const uint16_t val) noexcept
    {
        if (remaining() < 2U)
        {
            return error::invalid_length;
        }
        detail::store_be16_unchecked(m_data.data() + m_offset, val);
        m_offset += 2U;
        return error::ok;
    }

    /// @brief Write a 32-bit big-endian integer.
    [[nodiscard]] error write_be32(const uint32_t val) noexcept
    {
        if (remaining() < 4U)
        {
            return error::invalid_length;
        }
        detail::store_be32_unchecked(m_data.data() + m_offset, val);
        m_offset += 4U;
        return error::ok;
    }

    /// @brief Write a 64-bit big-endian integer.
    [[nodiscard]] error write_be64(const uint64_t val) noexcept
    {
        if (remaining() < 8U)
        {
            return error::invalid_length;
        }
        detail::store_be64_unchecked(m_data.data() + m_offset, val);
        m_offset += 8U;
        return error::ok;
    }

    /// @brief Copy @p bytes into the output buffer (safe for overlapping ranges).
    [[nodiscard]] error write_bytes(const std::span<const uint8_t> bytes) noexcept
    {
        if (remaining() < bytes.size())
        {
            return error::invalid_length;
        }
        if (!bytes.empty())
        {
            std::memmove(m_data.data() + m_offset, bytes.data(), bytes.size());
            m_offset += bytes.size();
        }
        return error::ok;
    }

    /// @brief Zero-fill @p count bytes.
    [[nodiscard]] error write_zeros(const size_t count) noexcept
    {
        if (remaining() < count)
        {
            return error::invalid_length;
        }
        if (count > 0U)
        {
            std::memset(m_data.data() + m_offset, 0, count);
            m_offset += count;
        }
        return error::ok;
    }

private:
    std::span<uint8_t> m_data;
    size_t m_offset;
};

} // namespace charon::core
