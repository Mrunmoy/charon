// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file codec.hpp
/// @brief RFC 9110 / RFC 9112 zero-allocation HTTP/1.1 request serializer and response parser.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::http
{

/// @brief Maximum HTTP header fields parsed into a @ref response_view.
inline constexpr size_t k_max_headers = 16U;

/// @brief Supported HTTP/1.1 request methods (RFC 9110 Section 9).
enum class method : uint8_t
{
    get = 0U, ///< HTTP GET.
    post,     ///< HTTP POST.
    put,      ///< HTTP PUT.
    del,      ///< HTTP DELETE.
    head      ///< HTTP HEAD.
};

/// @brief Non-owning HTTP header name/value pair.
struct header_view
{
    std::string_view name{};  ///< Field name (ASCII case-insensitive).
    std::string_view value{}; ///< Trimmed field value (OWS stripped).
};

/// @brief Parameters for serializing an HTTP/1.1 request.
struct request
{
    method meth{method::get};               ///< HTTP method.
    std::string_view target{"/"};           ///< Request-target (e.g. "/api/v1/status").
    std::string_view host{};                ///< Required Host header value (RFC 9112 §3.2).
    std::span<const header_view> headers{}; ///< Optional extra headers.
    std::span<const uint8_t> body{};        ///< Optional request payload.
};

/// @brief Zero-copy view of a parsed HTTP/1.1 response header block and available body slice.
struct response_view
{
    uint16_t status_code{0};                          ///< 3-digit HTTP status code (100..599).
    std::string_view reason{};                        ///< Optional reason phrase.
    std::array<header_view, k_max_headers> headers{}; ///< Parsed header name/value views.
    size_t header_count{0};                           ///< Number of valid entries in @ref headers.
    bool has_content_length{false};                   ///< True if Content-Length was present.
    size_t content_length{0};                         ///< Parsed Content-Length value.
    bool chunked{false};             ///< True if Transfer-Encoding includes chunked.
    size_t header_bytes{0};          ///< Total header block bytes including CRLFCRLF.
    std::span<const uint8_t> body{}; ///< Available body bytes following headers.

    /// @brief Look up the first header matching @p name (ASCII case-insensitive, RFC 9110 §5.1).
    /// @param name Header field name to search for.
    /// @return Header value or @ref core::error::not_found.
    [[nodiscard]] core::result<std::string_view> find_header(std::string_view name) const noexcept;
};

/// @brief ASCII case-insensitive equality comparison for HTTP header names/tokens.
/// @param a First string.
/// @param b Second string.
/// @return True if equal ignoring ASCII case.
[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept;

/// @brief Serialize an HTTP/1.1 @p req into @p out without dynamic allocation.
/// @param req Request parameters (`target` and `host` must be non-empty and free of CR/LF).
/// @param out Destination buffer.
/// @return Number of bytes written, @ref core::error::invalid_argument on CR/LF injection or
///         missing host/target, or @ref core::error::invalid_length if @p out is too small.
[[nodiscard]] core::result<size_t> write_request(const request& req,
                                                 std::span<uint8_t> out) noexcept;

/// @brief Parse an HTTP/1.1 (or HTTP/1.0) response header block from @p data without copying.
/// @param data Raw bytes received from TCP stream.
/// @return Decoded @ref response_view, @ref core::error::would_block if `\r\n\r\n` has not yet
///         arrived, @ref core::error::table_full if more than @ref k_max_headers headers appear,
///         or @ref core::error::malformed_packet on syntax errors or CL+TE smuggling.
[[nodiscard]] core::result<response_view> parse_response(std::span<const uint8_t> data) noexcept;

} // namespace charon::http
