// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/icmp/packet.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"

namespace charon::icmp
{

// ── codec ────────────────────────────────────────────────────

core::result<header> parse_header(const std::span<const uint8_t> message) noexcept
{
    if (message.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    if (!core::verify_checksum(message))
    {
        return core::error::bad_checksum;
    }

    core::byte_reader reader(message);
    const core::result<uint8_t> type = reader.read_u8();
    if (!type)
    {
        return type.err();
    }
    const core::result<uint8_t> code = reader.read_u8();
    if (!code)
    {
        return code.err();
    }
    const core::result<uint16_t> checksum = reader.read_be16();
    if (!checksum)
    {
        return checksum.err();
    }
    const core::result<uint16_t> id = reader.read_be16();
    if (!id)
    {
        return id.err();
    }
    const core::result<uint16_t> seq = reader.read_be16();
    if (!seq)
    {
        return seq.err();
    }

    header hdr{};
    hdr.type = type.value();
    hdr.code = code.value();
    hdr.checksum = checksum.value();
    hdr.id = id.value();
    hdr.seq = seq.value();
    return hdr;
}

core::error write_message_header(const header& hdr, const std::span<uint8_t> full_message) noexcept
{
    if (full_message.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    core::byte_writer writer(full_message.first<k_header_size>());
    core::error err = writer.write_u8(hdr.type);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_u8(hdr.code);
    if (err != core::error::ok)
    {
        return err;
    }
    // Checksum placeholder (offset 2..3) zeroed prior to calculation.
    err = writer.write_be16(0U);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be16(hdr.id);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be16(hdr.seq);
    if (err != core::error::ok)
    {
        return err;
    }

    const uint16_t cksum = core::internet_checksum(full_message);
    core::store_be16(full_message.first<k_header_size>().subspan<2U, 2U>(), cksum);
    return core::error::ok;
}

} // namespace charon::icmp
