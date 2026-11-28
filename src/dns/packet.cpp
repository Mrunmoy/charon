// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/dns/packet.hpp"

#include "charon/core/byte_order.hpp"

#include <algorithm>
#include <limits>

namespace charon::dns
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr uint16_t k_flag_qr = 0x8000U;
inline constexpr uint16_t k_flag_opcode_mask = 0x7800U;
inline constexpr uint16_t k_flag_tc = 0x0200U;
inline constexpr uint16_t k_flag_rd = 0x0100U;
inline constexpr uint16_t k_flag_rcode_mask = 0x000FU;
inline constexpr size_t k_edns_opt_size = 11U;

[[nodiscard]] constexpr char ascii_lower(const char ch) noexcept
{
    return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : ch;
}

[[nodiscard]] constexpr std::string_view strip_trailing_dot(const std::string_view name) noexcept
{
    if (!name.empty() && name.back() == '.')
    {
        return name.substr(0U, name.size() - 1U);
    }
    return name;
}

// RFC 2181 Section 8: TTLs are unsigned 31-bit values; values with MSB set MUST be treated as 0.
[[nodiscard]] constexpr uint32_t sanitize_ttl(const uint32_t raw_ttl) noexcept
{
    return ((raw_ttl & 0x80000000U) != 0U) ? 0U : raw_ttl;
}

} // namespace

// ── name helpers ─────────────────────────────────────────────

bool names_equal_ci(const std::string_view a, const std::string_view b) noexcept
{
    const std::string_view na = strip_trailing_dot(a);
    const std::string_view nb = strip_trailing_dot(b);
    if (na.size() != nb.size())
    {
        return false;
    }
    for (size_t i = 0U; i < na.size(); ++i)
    {
        if (ascii_lower(na[i]) != ascii_lower(nb[i]))
        {
            return false;
        }
    }
    return true;
}

core::result<size_t> encode_name(const std::string_view name, const std::span<uint8_t> out) noexcept
{
    const std::string_view trimmed = strip_trailing_dot(name);
    if (trimmed.empty() || trimmed.size() > k_max_name_len)
    {
        return core::error::invalid_argument;
    }
    // Wire length is trimmed.size() + 2 (leading label length + terminating 0x00).
    if (out.size() < trimmed.size() + 2U)
    {
        return core::error::invalid_length;
    }

    size_t write_pos = 0U;
    size_t label_start = 0U;
    while (label_start < trimmed.size())
    {
        size_t dot = trimmed.find('.', label_start);
        if (dot == std::string_view::npos)
        {
            dot = trimmed.size();
        }
        const size_t label_len = dot - label_start;
        if (label_len == 0U || label_len > k_max_label_len)
        {
            return core::error::invalid_argument;
        }
        out[write_pos++] = static_cast<uint8_t>(label_len);
        for (size_t i = 0U; i < label_len; ++i)
        {
            out[write_pos++] = static_cast<uint8_t>(trimmed[label_start + i]);
        }
        label_start = dot + 1U;
    }

    // Reject trailing empty label (e.g., "example..com" or "example.com..").
    if (trimmed.back() == '.')
    {
        return core::error::invalid_argument;
    }

    out[write_pos++] = 0U;
    return write_pos;
}

core::result<size_t> decode_name(const std::span<const uint8_t> packet, const size_t offset,
                                 const std::span<char> out_name, size_t& out_len) noexcept
{
    if (offset >= packet.size())
    {
        return core::error::malformed_packet;
    }

    size_t pos = offset;
    size_t end_offset = 0U;
    bool jumped = false;
    size_t jumps = 0U;
    size_t written = 0U;

    while (true)
    {
        if (pos >= packet.size())
        {
            return core::error::malformed_packet;
        }
        const uint8_t len = packet[pos];
        if (len == 0U)
        {
            if (!jumped)
            {
                end_offset = pos + 1U;
            }
            break;
        }

        const uint8_t prefix = static_cast<uint8_t>(len & 0xC0U);
        if (prefix == 0xC0U)
        {
            // RFC 1035 Section 4.1.4 compression pointer (2 bytes).
            if (pos + 1U >= packet.size())
            {
                return core::error::malformed_packet;
            }
            if (++jumps > k_max_compression_jumps)
            {
                return core::error::malformed_packet;
            }
            const size_t target =
                (static_cast<size_t>(len & 0x3FU) << 8U) | static_cast<size_t>(packet[pos + 1U]);
            // Guard against out-of-bounds or self-referential pointers.
            if (target >= packet.size() || target == pos)
            {
                return core::error::malformed_packet;
            }
            if (!jumped)
            {
                end_offset = pos + 2U;
                jumped = true;
            }
            pos = target;
            continue;
        }

        if (prefix != 0U)
        {
            // Reserved label types 0x40 and 0x80 are invalid in RFC 1035.
            return core::error::malformed_packet;
        }

        ++pos;
        if (static_cast<size_t>(len) > (packet.size() - pos))
        {
            return core::error::malformed_packet;
        }

        if (written > 0U)
        {
            if (written >= out_name.size())
            {
                return core::error::malformed_packet;
            }
            out_name[written++] = '.';
        }
        if (static_cast<size_t>(len) > (out_name.size() - written))
        {
            return core::error::malformed_packet;
        }
        for (size_t i = 0U; i < len; ++i)
        {
            out_name[written++] = static_cast<char>(packet[pos + i]);
        }
        pos += len;
    }

    out_len = written;
    return end_offset;
}

// ── query / response codec ───────────────────────────────────

core::result<size_t> write_query(const query_params& params, const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_header_size + 5U)
    {
        return core::error::invalid_length;
    }

    std::fill_n(out.begin(), k_header_size, uint8_t{0U});
    core::store_be16(out.subspan<0U, 2U>(), params.id);
    core::store_be16(out.subspan<2U, 2U>(), k_flag_rd);
    core::store_be16(out.subspan<4U, 2U>(), 1U); // QDCOUNT = 1
    core::store_be16(out.subspan<10U, 2U>(), params.include_edns0 ? 1U : 0U);

    const core::result<size_t> name_len = encode_name(params.hostname, out.subspan(k_header_size));
    if (!name_len)
    {
        return name_len.err();
    }

    size_t pos = k_header_size + name_len.value();
    const size_t tail_needed = 4U + (params.include_edns0 ? k_edns_opt_size : 0U);
    if (tail_needed > (out.size() - pos))
    {
        return core::error::invalid_length;
    }

    core::store_be16(out.subspan(pos, 2U).first<2U>(), static_cast<uint16_t>(params.type));
    pos += 2U;
    core::store_be16(out.subspan(pos, 2U).first<2U>(), static_cast<uint16_t>(qclass::in));
    pos += 2U;

    if (params.include_edns0)
    {
        // RFC 6891 OPT pseudo-RR: NAME=0x00, TYPE=41, CLASS=UDP payload size, TTL=0, RDLEN=0.
        out[pos++] = 0U;
        core::store_be16(out.subspan(pos, 2U).first<2U>(), static_cast<uint16_t>(qtype::opt));
        pos += 2U;
        core::store_be16(out.subspan(pos, 2U).first<2U>(), k_edns_udp_payload_size);
        pos += 2U;
        core::store_be32(out.subspan(pos, 4U).first<4U>(), 0U);
        pos += 4U;
        core::store_be16(out.subspan(pos, 2U).first<2U>(), 0U);
        pos += 2U;
    }

    return pos;
}

core::result<parsed_response> parse_response(const std::span<const uint8_t> raw) noexcept
{
    if (raw.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    const uint16_t id = core::load_be16(raw.subspan<0U, 2U>());
    const uint16_t flags = core::load_be16(raw.subspan<2U, 2U>());
    const uint16_t qdcount = core::load_be16(raw.subspan<4U, 2U>());
    const uint16_t ancount = core::load_be16(raw.subspan<6U, 2U>());

    // Must be a standard query response (QR == 1, OPCODE == 0) with exactly 1 question.
    if ((flags & k_flag_qr) == 0U || (flags & k_flag_opcode_mask) != 0U || qdcount != 1U)
    {
        return core::error::malformed_packet;
    }

    parsed_response resp{};
    resp.id = id;
    resp.code = static_cast<rcode>(flags & k_flag_rcode_mask);
    resp.truncated = ((flags & k_flag_tc) != 0U);

    const core::result<size_t> after_qname =
        decode_name(raw, k_header_size, resp.qname, resp.qname_len);
    if (!after_qname)
    {
        return after_qname.err();
    }

    size_t pos = after_qname.value();
    if (4U > (raw.size() - pos))
    {
        return core::error::malformed_packet;
    }
    resp.qtype_val = core::load_be16(raw.subspan(pos, 2U).first<2U>());
    const uint16_t qclass_val = core::load_be16(raw.subspan(pos + 2U, 2U).first<2U>());
    pos += 4U;
    if (qclass_val != static_cast<uint16_t>(qclass::in))
    {
        return core::error::malformed_packet;
    }

    // Track active target name so CNAME aliases resolve to their A records.
    std::array<char, k_max_name_len> target_name = resp.qname;
    size_t target_len = resp.qname_len;
    bool has_ttl = false;
    uint32_t min_ttl = std::numeric_limits<uint32_t>::max();

    std::array<char, k_max_name_len> rr_name{};
    for (uint16_t i = 0U; i < ancount; ++i)
    {
        size_t rr_name_len = 0U;
        const core::result<size_t> after_rr_name = decode_name(raw, pos, rr_name, rr_name_len);
        if (!after_rr_name)
        {
            return after_rr_name.err();
        }
        pos = after_rr_name.value();
        if (10U > (raw.size() - pos))
        {
            return core::error::malformed_packet;
        }

        const uint16_t rr_type = core::load_be16(raw.subspan(pos, 2U).first<2U>());
        const uint16_t rr_class = core::load_be16(raw.subspan(pos + 2U, 2U).first<2U>());
        const uint32_t rr_ttl =
            sanitize_ttl(core::load_be32(raw.subspan(pos + 4U, 4U).first<4U>()));
        const uint16_t rdlength = core::load_be16(raw.subspan(pos + 8U, 2U).first<2U>());
        pos += 10U;

        if (static_cast<size_t>(rdlength) > (raw.size() - pos))
        {
            return core::error::malformed_packet;
        }

        const std::string_view owner_sv(rr_name.data(), rr_name_len);
        const std::string_view target_sv(target_name.data(), target_len);

        if (rr_class == static_cast<uint16_t>(qclass::in) && names_equal_ci(owner_sv, target_sv))
        {
            if (rr_type == static_cast<uint16_t>(qtype::cname))
            {
                std::array<char, k_max_name_len> alias{};
                size_t alias_len = 0U;
                const core::result<size_t> cname_end = decode_name(raw, pos, alias, alias_len);
                if (!cname_end || cname_end.value() != (pos + rdlength))
                {
                    return core::error::malformed_packet;
                }
                target_name = alias;
                target_len = alias_len;
                min_ttl = std::min(min_ttl, rr_ttl);
                has_ttl = true;
            }
            else if (rr_type == static_cast<uint16_t>(qtype::a) && rdlength == 4U)
            {
                if (resp.address_count < k_max_answers)
                {
                    resp.addresses[resp.address_count++] =
                        netif::ipv4_address{core::load_be32(raw.subspan(pos, 4U).first<4U>())};
                }
                min_ttl = std::min(min_ttl, rr_ttl);
                has_ttl = true;
            }
        }
        pos += rdlength;
    }

    resp.min_ttl_s = has_ttl ? min_ttl : 0U;
    return resp;
}

} // namespace charon::dns
