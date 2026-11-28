// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/packet_buffer.hpp"

#include <cstring>

namespace charon::core
{

// ── construction ─────────────────────────────────────────────

packet_buffer::packet_buffer(const std::span<uint8_t> backing, const size_t headroom) noexcept
    : m_backing(backing)
    , m_start(headroom <= backing.size() ? headroom : backing.size())
    , m_end(m_start)
{
}

// ── observers ────────────────────────────────────────────────

std::span<uint8_t> packet_buffer::data() noexcept
{
    return m_backing.subspan(m_start, m_end - m_start);
}

std::span<const uint8_t> packet_buffer::data() const noexcept
{
    return m_backing.subspan(m_start, m_end - m_start);
}

size_t packet_buffer::length() const noexcept
{
    return m_end - m_start;
}

size_t packet_buffer::capacity() const noexcept
{
    return m_backing.size();
}

size_t packet_buffer::headroom() const noexcept
{
    return m_start;
}

size_t packet_buffer::tailroom() const noexcept
{
    return m_backing.size() - m_end;
}

// ── modifiers ────────────────────────────────────────────────

error packet_buffer::reset(const size_t headroom) noexcept
{
    if (headroom > m_backing.size())
    {
        return error::invalid_length;
    }
    m_start = headroom;
    m_end = headroom;
    return error::ok;
}

result<std::span<uint8_t>> packet_buffer::prepend(const size_t len) noexcept
{
    if (len > m_start)
    {
        return error::invalid_length;
    }
    m_start -= len;
    return m_backing.subspan(m_start, len);
}

result<std::span<uint8_t>> packet_buffer::append(const size_t len) noexcept
{
    if (len > tailroom())
    {
        return error::invalid_length;
    }
    const size_t old_end = m_end;
    m_end += len;
    return m_backing.subspan(old_end, len);
}

error packet_buffer::append_bytes(const std::span<const uint8_t> bytes) noexcept
{
    result<std::span<uint8_t>> dst = append(bytes.size());
    if (!dst)
    {
        return dst.err();
    }
    if (!bytes.empty())
    {
        std::memcpy(dst.value().data(), bytes.data(), bytes.size());
    }
    return error::ok;
}

error packet_buffer::pull(const size_t len) noexcept
{
    if (len > length())
    {
        return error::invalid_length;
    }
    m_start += len;
    return error::ok;
}

error packet_buffer::trim(const size_t new_len) noexcept
{
    if (new_len > length())
    {
        return error::invalid_length;
    }
    m_end = m_start + new_len;
    return error::ok;
}

} // namespace charon::core
