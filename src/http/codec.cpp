// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/http/codec.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace charon::http
{

namespace
{

[[nodiscard]] constexpr char to_lower_ascii(const char c) noexcept
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

/// @brief RFC 9110 Section 5.6.2 `tchar` check for HTTP header field-name tokens.
[[nodiscard]] constexpr bool is_tchar(const char c) noexcept
{
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
    {
        return true;
    }
    switch (c)
    {
        case '!':
        case '#':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '*':
        case '+':
        case '-':
        case '.':
        case '^':
        case '_':
        case '`':
        case '|':
        case '~': return true;
        default: return false;
    }
}

[[nodiscard]] bool is_valid_token(const std::string_view sv) noexcept
{
    if (sv.empty())
    {
        return false;
    }
    for (const char c : sv)
    {
        if (!is_tchar(c))
        {
            return false;
        }
    }
    return true;
}

/// @brief RFC 9110 Section 5.5: Reject CR, LF, NUL, DEL, and control bytes other than HTAB.
[[nodiscard]] bool has_invalid_field_chars(const std::string_view sv) noexcept
{
    for (const char c : sv)
    {
        const unsigned char u = static_cast<unsigned char>(c);
        if ((u < 0x20U && u != '\t') || u == 0x7FU)
        {
            return true;
        }
    }
    return false;
}

[[nodiscard]] std::string_view trim_ows(std::string_view sv) noexcept
{
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t'))
    {
        sv.remove_prefix(1U);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t'))
    {
        sv.remove_suffix(1U);
    }
    return sv;
}

[[nodiscard]] std::string_view last_comma_token(const std::string_view sv) noexcept
{
    const size_t comma = sv.rfind(',');
    if (comma == std::string_view::npos)
    {
        return trim_ows(sv);
    }
    return trim_ows(sv.substr(comma + 1U));
}

[[nodiscard]] std::string_view method_string(const method m) noexcept
{
    switch (m)
    {
        case method::get: return "GET";
        case method::post: return "POST";
        case method::put: return "PUT";
        case method::del: return "DELETE";
        case method::head: return "HEAD";
    }
    return "";
}

[[nodiscard]] core::error append_str(const std::span<uint8_t> out, size_t& pos,
                                     const std::string_view s) noexcept
{
    if (s.size() > (out.size() - pos))
    {
        return core::error::invalid_length;
    }
    for (const char c : s)
    {
        out[pos++] = static_cast<uint8_t>(c);
    }
    return core::error::ok;
}

[[nodiscard]] core::error append_uint(const std::span<uint8_t> out, size_t& pos,
                                      size_t value) noexcept
{
    std::array<char, 24> digits{};
    size_t n = 0U;
    if (value == 0U)
    {
        digits[n++] = '0';
    }
    else
    {
        while (value > 0U && n < digits.size())
        {
            digits[n++] = static_cast<char>('0' + (value % 10U));
            value /= 10U;
        }
    }
    if (n > (out.size() - pos))
    {
        return core::error::invalid_length;
    }
    for (size_t i = n; i > 0U; --i)
    {
        out[pos++] = static_cast<uint8_t>(digits[i - 1U]);
    }
    return core::error::ok;
}

[[nodiscard]] core::result<size_t> parse_decimal_size(const std::string_view sv) noexcept
{
    if (sv.empty())
    {
        return core::error::malformed_packet;
    }
    size_t val = 0U;
    constexpr size_t k_max = std::numeric_limits<size_t>::max();
    for (const char c : sv)
    {
        if (c < '0' || c > '9')
        {
            return core::error::malformed_packet;
        }
        const size_t digit = static_cast<size_t>(c - '0');
        if (val > ((k_max - digit) / 10U))
        {
            return core::error::overflow;
        }
        val = (val * 10U) + digit;
    }
    return val;
}

} // namespace

// ── helpers ──────────────────────────────────────────────────

bool iequals_ascii(const std::string_view a, const std::string_view b) noexcept
{
    if (a.size() != b.size())
    {
        return false;
    }
    for (size_t i = 0U; i < a.size(); ++i)
    {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i]))
        {
            return false;
        }
    }
    return true;
}

core::result<std::string_view>
response_view::find_header(const std::string_view name) const noexcept
{
    for (size_t i = 0U; i < header_count; ++i)
    {
        if (iequals_ascii(headers[i].name, name))
        {
            return headers[i].value;
        }
    }
    return core::error::not_found;
}

// ── write_request ────────────────────────────────────────────

core::result<size_t> write_request(const request& req, const std::span<uint8_t> out) noexcept
{
    const std::string_view meth_sv = method_string(req.meth);
    if (meth_sv.empty() || req.target.empty() || req.host.empty() ||
        has_invalid_field_chars(req.target) || has_invalid_field_chars(req.host) ||
        req.target.find(' ') != std::string_view::npos)
    {
        return core::error::invalid_argument;
    }

    size_t pos = 0U;
    core::error err = append_str(out, pos, meth_sv);
    if (err != core::error::ok)
    {
        return err;
    }
    err = append_str(out, pos, " ");
    if (err != core::error::ok)
    {
        return err;
    }
    err = append_str(out, pos, req.target);
    if (err != core::error::ok)
    {
        return err;
    }
    err = append_str(out, pos, " HTTP/1.1\r\nHost: ");
    if (err != core::error::ok)
    {
        return err;
    }
    err = append_str(out, pos, req.host);
    if (err != core::error::ok)
    {
        return err;
    }
    err = append_str(out, pos, "\r\n");
    if (err != core::error::ok)
    {
        return err;
    }

    for (const header_view& h : req.headers)
    {
        // RFC 9110 §5.6.2 & §5.5: Validate token name and value; serializer owns framing headers.
        if (!is_valid_token(h.name) || has_invalid_field_chars(h.value) ||
            iequals_ascii(h.name, "Host") || iequals_ascii(h.name, "Content-Length") ||
            iequals_ascii(h.name, "Transfer-Encoding"))
        {
            return core::error::invalid_argument;
        }
        err = append_str(out, pos, h.name);
        if (err != core::error::ok)
        {
            return err;
        }
        err = append_str(out, pos, ": ");
        if (err != core::error::ok)
        {
            return err;
        }
        err = append_str(out, pos, h.value);
        if (err != core::error::ok)
        {
            return err;
        }
        err = append_str(out, pos, "\r\n");
        if (err != core::error::ok)
        {
            return err;
        }
    }

    if (!req.body.empty())
    {
        err = append_str(out, pos, "Content-Length: ");
        if (err != core::error::ok)
        {
            return err;
        }
        err = append_uint(out, pos, req.body.size());
        if (err != core::error::ok)
        {
            return err;
        }
        err = append_str(out, pos, "\r\n");
        if (err != core::error::ok)
        {
            return err;
        }
    }

    err = append_str(out, pos, "\r\n");
    if (err != core::error::ok)
    {
        return err;
    }

    if (!req.body.empty())
    {
        if (req.body.size() > (out.size() - pos))
        {
            return core::error::invalid_length;
        }
        std::copy(req.body.begin(), req.body.end(), out.begin() + static_cast<std::ptrdiff_t>(pos));
        pos += req.body.size();
    }

    return pos;
}

// ── parse_response ───────────────────────────────────────────

core::result<response_view> parse_response(const std::span<const uint8_t> data) noexcept
{
    const std::string_view text(reinterpret_cast<const char*>(data.data()), data.size());
    const size_t header_end = text.find("\r\n\r\n");
    if (header_end == std::string_view::npos)
    {
        return core::error::would_block;
    }

    const size_t first_crlf = text.find("\r\n");
    if (first_crlf == std::string_view::npos || first_crlf < 12U)
    {
        return core::error::malformed_packet;
    }

    const std::string_view status_line = text.substr(0U, first_crlf);
    if (!status_line.starts_with("HTTP/1.1 ") && !status_line.starts_with("HTTP/1.0 "))
    {
        return core::error::malformed_packet;
    }

    const std::string_view code_sv = status_line.substr(9U, 3U);
    const core::result<size_t> code_val = parse_decimal_size(code_sv);
    if (!code_val || code_val.value() < 100U || code_val.value() > 599U)
    {
        return core::error::malformed_packet;
    }

    response_view out{};
    out.status_code = static_cast<uint16_t>(code_val.value());
    if (status_line.size() > 13U && status_line[12] == ' ')
    {
        out.reason = status_line.substr(13U);
        if (has_invalid_field_chars(out.reason))
        {
            return core::error::malformed_packet;
        }
    }
    else if (status_line.size() != 12U && status_line[12] != ' ')
    {
        return core::error::malformed_packet;
    }

    bool has_transfer_encoding = false;
    size_t pos = first_crlf + 2U;
    while (pos < header_end)
    {
        const size_t line_end = text.find("\r\n", pos);
        if (line_end == std::string_view::npos || line_end > header_end)
        {
            return core::error::malformed_packet;
        }
        const std::string_view line = text.substr(pos, line_end - pos);
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0U)
        {
            return core::error::malformed_packet;
        }

        const std::string_view name = line.substr(0U, colon);
        // RFC 9110 §5.6.2 & RFC 9112 §5.1-5.2: Reject obs-fold, whitespace, and non-tchar names.
        if (!is_valid_token(name))
        {
            return core::error::malformed_packet;
        }

        const std::string_view value = trim_ows(line.substr(colon + 1U));
        if (has_invalid_field_chars(value))
        {
            return core::error::malformed_packet;
        }

        if (out.header_count >= k_max_headers)
        {
            return core::error::table_full;
        }
        out.headers[out.header_count++] = {name, value};

        if (iequals_ascii(name, "Content-Length"))
        {
            const core::result<size_t> cl = parse_decimal_size(value);
            if (!cl)
            {
                return cl.err();
            }
            if (out.has_content_length && out.content_length != cl.value())
            {
                // RFC 9112 Section 6.3: Reject conflicting duplicate Content-Length headers.
                return core::error::malformed_packet;
            }
            out.has_content_length = true;
            out.content_length = cl.value();
        }
        else if (iequals_ascii(name, "Transfer-Encoding"))
        {
            has_transfer_encoding = true;
            // RFC 9112 Section 6.3: chunked is active when it is the final transfer coding.
            out.chunked = iequals_ascii(last_comma_token(value), "chunked");
        }

        pos = line_end + 2U;
    }

    // RFC 9112 Section 6.3: Reject any Transfer-Encoding combined with Content-Length.
    if (has_transfer_encoding && out.has_content_length)
    {
        return core::error::malformed_packet;
    }

    out.header_bytes = header_end + 4U;
    out.body = data.subspan(out.header_bytes);
    return out;
}

} // namespace charon::http
