// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/dhcp/message.hpp"

#include "charon/core/byte_order.hpp"

#include <algorithm>

namespace charon::dhcp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr uint8_t k_htype_ethernet = 1U;
inline constexpr uint8_t k_hlen_ethernet = 6U;
inline constexpr size_t k_sname_offset = 44U;
inline constexpr size_t k_sname_len = 64U;
inline constexpr size_t k_file_offset = 108U;
inline constexpr size_t k_file_len = 128U;
inline constexpr size_t k_cookie_offset = 236U;

struct option_scan_state
{
    bool has_msg_type{false};
    uint8_t overload{0U};
};

[[nodiscard]] core::error parse_option_block(const std::span<const uint8_t> block,
                                             const bool allow_overload, parsed_message& msg,
                                             option_scan_state& state) noexcept
{
    size_t pos = 0U;
    while (pos < block.size())
    {
        const uint8_t code = block[pos++];
        if (code == static_cast<uint8_t>(option_code::pad))
        {
            continue;
        }
        if (code == static_cast<uint8_t>(option_code::end))
        {
            return core::error::ok;
        }
        if (pos >= block.size())
        {
            return core::error::malformed_packet;
        }
        const uint8_t len = block[pos++];
        if (static_cast<size_t>(len) > (block.size() - pos))
        {
            return core::error::malformed_packet;
        }

        const std::span<const uint8_t> val = block.subspan(pos, len);
        pos += len;

        switch (static_cast<option_code>(code))
        {
            case option_code::subnet_mask:
                if (len == 4U)
                {
                    msg.subnet_mask = netif::ipv4_address{core::load_be32(val.first<4U>())};
                }
                break;
            case option_code::router:
                if (len >= 4U && (len % 4U) == 0U && msg.router.is_unspecified())
                {
                    msg.router = netif::ipv4_address{core::load_be32(val.first<4U>())};
                }
                break;
            case option_code::dns_server:
                if (len >= 4U && (len % 4U) == 0U)
                {
                    for (size_t off = 0U;
                         off + 4U <= val.size() && msg.dns_count < k_max_dns_servers; off += 4U)
                    {
                        msg.dns_servers[msg.dns_count++] =
                            netif::ipv4_address{core::load_be32(val.subspan(off, 4U).first<4U>())};
                    }
                }
                break;
            case option_code::lease_time:
                if (len == 4U)
                {
                    msg.lease_time_s = core::load_be32(val.first<4U>());
                }
                break;
            case option_code::option_overload:
                // RFC 2131 Section 4.1: Option 52 is only valid in the main options field.
                if (allow_overload && len == 1U)
                {
                    state.overload = val[0];
                }
                break;
            case option_code::message_type:
                if (len != 1U || val[0] < static_cast<uint8_t>(message_type::discover) ||
                    val[0] > static_cast<uint8_t>(message_type::inform))
                {
                    return core::error::malformed_packet;
                }
                msg.type = static_cast<message_type>(val[0]);
                state.has_msg_type = true;
                break;
            case option_code::server_id:
                if (len == 4U)
                {
                    msg.server_id = netif::ipv4_address{core::load_be32(val.first<4U>())};
                }
                break;
            case option_code::renewal_time:
                if (len == 4U)
                {
                    msg.t1_s = core::load_be32(val.first<4U>());
                }
                break;
            case option_code::rebinding_time:
                if (len == 4U)
                {
                    msg.t2_s = core::load_be32(val.first<4U>());
                }
                break;
            default: break;
        }
    }
    return core::error::ok;
}

} // namespace

core::result<parsed_message> parse_message(const std::span<const uint8_t> raw) noexcept
{
    if (raw.size() < k_min_message_size)
    {
        return core::error::invalid_length;
    }

    const uint8_t op = raw[0];
    if (op != static_cast<uint8_t>(bootp_op::request) &&
        op != static_cast<uint8_t>(bootp_op::reply))
    {
        return core::error::malformed_packet;
    }

    if (raw[1] != k_htype_ethernet || raw[2] != k_hlen_ethernet)
    {
        return core::error::malformed_packet;
    }

    if (core::load_be32(raw.subspan<k_cookie_offset, 4U>()) != k_magic_cookie)
    {
        return core::error::malformed_packet;
    }

    parsed_message msg{};
    msg.op = static_cast<bootp_op>(op);
    msg.xid = core::load_be32(raw.subspan<4U, 4U>());
    msg.flags = core::load_be16(raw.subspan<10U, 2U>());
    msg.ciaddr = netif::ipv4_address{core::load_be32(raw.subspan<12U, 4U>())};
    msg.yiaddr = netif::ipv4_address{core::load_be32(raw.subspan<16U, 4U>())};
    msg.siaddr = netif::ipv4_address{core::load_be32(raw.subspan<20U, 4U>())};
    std::copy_n(raw.begin() + 28, 6U, msg.chaddr.octets.begin());

    option_scan_state state{};
    const core::error opt_err =
        parse_option_block(raw.subspan(k_min_message_size), true, msg, state);
    if (opt_err != core::error::ok)
    {
        return opt_err;
    }

    // RFC 2131 Section 4.1: Parse overloaded `file` (bit 0) and `sname` (bit 1) fields.
    if ((state.overload & 0x01U) != 0U)
    {
        const core::error file_err =
            parse_option_block(raw.subspan<k_file_offset, k_file_len>(), false, msg, state);
        if (file_err != core::error::ok)
        {
            return file_err;
        }
    }
    if ((state.overload & 0x02U) != 0U)
    {
        const core::error sname_err =
            parse_option_block(raw.subspan<k_sname_offset, k_sname_len>(), false, msg, state);
        if (sname_err != core::error::ok)
        {
            return sname_err;
        }
    }

    if (!state.has_msg_type)
    {
        return core::error::malformed_packet;
    }

    return msg;
}

core::result<size_t> write_message(const build_params& params,
                                   const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_max_tx_message_size)
    {
        return core::error::invalid_length;
    }

    // RFC 951 / RFC 1542: Zero-fill entire 300-byte minimum BOOTP message area.
    std::fill_n(out.begin(), k_max_tx_message_size, uint8_t{0U});
    out[0] = static_cast<uint8_t>(bootp_op::request);
    out[1] = k_htype_ethernet;
    out[2] = k_hlen_ethernet;
    core::store_be32(out.subspan<4U, 4U>(), params.xid);
    core::store_be16(out.subspan<8U, 2U>(), params.secs);
    core::store_be16(out.subspan<10U, 2U>(), params.flags);
    core::store_be32(out.subspan<12U, 4U>(), params.ciaddr.value);
    std::copy_n(params.client_mac.octets.begin(), 6U, out.begin() + 28);
    core::store_be32(out.subspan<k_cookie_offset, 4U>(), k_magic_cookie);

    size_t pos = k_min_message_size;

    // Option 53: DHCP Message Type (3 bytes).
    out[pos++] = static_cast<uint8_t>(option_code::message_type);
    out[pos++] = 1U;
    out[pos++] = static_cast<uint8_t>(params.type);

    // Option 50: Requested IP Address (6 bytes).
    if (!params.requested_ip.is_unspecified())
    {
        out[pos++] = static_cast<uint8_t>(option_code::requested_ip);
        out[pos++] = 4U;
        core::store_be32(out.subspan(pos, 4U).first<4U>(), params.requested_ip.value);
        pos += 4U;
    }

    // Option 54: Server Identifier (6 bytes).
    if (!params.server_id.is_unspecified())
    {
        out[pos++] = static_cast<uint8_t>(option_code::server_id);
        out[pos++] = 4U;
        core::store_be32(out.subspan(pos, 4U).first<4U>(), params.server_id.value);
        pos += 4U;
    }

    // Option 55: Parameter Request List (8 bytes).
    if (params.include_prl)
    {
        out[pos++] = static_cast<uint8_t>(option_code::param_request_list);
        out[pos++] = 6U;
        out[pos++] = static_cast<uint8_t>(option_code::subnet_mask);
        out[pos++] = static_cast<uint8_t>(option_code::router);
        out[pos++] = static_cast<uint8_t>(option_code::dns_server);
        out[pos++] = static_cast<uint8_t>(option_code::lease_time);
        out[pos++] = static_cast<uint8_t>(option_code::renewal_time);
        out[pos++] = static_cast<uint8_t>(option_code::rebinding_time);
    }

    // Option 255: End (trailing bytes up to 300 are already zero-padded).
    out[pos] = static_cast<uint8_t>(option_code::end);
    return k_max_tx_message_size;
}

} // namespace charon::dhcp
