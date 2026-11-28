// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/packet_buffer.hpp"

#include <cstring>

namespace charon::core
{

// ── modifiers ────────────────────────────────────────────────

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

} // namespace charon::core
