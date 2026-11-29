// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file error.hpp
/// @brief Strongly typed error codes for the charon networking stack.

#pragma once

#include <cstdint>
#include <string_view>

namespace charon::core
{

/// @brief Error codes returned by all fallible charon operations.
enum class error : uint8_t
{
    ok = 0,               ///< Operation succeeded.
    invalid_argument,     ///< Caller passed an invalid argument.
    invalid_length,       ///< Buffer or packet length is invalid or truncated.
    bad_checksum,         ///< Packet or header checksum verification failed.
    malformed_packet,     ///< Packet header or option violates specification.
    unsupported_protocol, ///< EtherType, IP protocol, or option is unsupported.
    no_buffer,            ///< Static packet or object pool is exhausted.
    queue_full,           ///< Bounded queue or event buffer is full.
    table_full,           ///< Static protocol table (ARP, DNS, etc.) is full.
    timer_full,           ///< Static timer scheduler has no free slots.
    no_socket,            ///< Static socket or connection control block pool exhausted.
    not_found,            ///< Requested entry, handle, or route was not found.
    already_exists,       ///< Duplicate registration or address binding.
    addr_in_use,          ///< Local endpoint address/port is already bound.
    not_connected,        ///< Operation requires an established connection.
    link_down,            ///< Network interface link is currently down.
    would_block,          ///< Non-blocking operation cannot complete immediately.
    timeout,              ///< Operation or protocol timer expired.
    unreachable,          ///< Destination host or network is unreachable.
    io_error,             ///< Underlying platform driver reported an I/O error.
    invalid_state,        ///< Operation is not permitted in the current state.
    overflow,             ///< Arithmetic or capacity overflow detected.
    tls_verify_failed,    ///< TLS peer certificate chain or hostname verification failed.
    tls_error,            ///< TLS handshake, record-layer, or fatal alert failure.
};

// ── diagnostics ──────────────────────────────────────────────

/// @brief Convert an error code to a human-readable static string.
/// @param err Error code to format.
/// @return Non-owning string view naming the error.
[[nodiscard]] constexpr std::string_view to_string(const error err) noexcept
{
    switch (err)
    {
        case error::ok: return "ok";
        case error::invalid_argument: return "invalid_argument";
        case error::invalid_length: return "invalid_length";
        case error::bad_checksum: return "bad_checksum";
        case error::malformed_packet: return "malformed_packet";
        case error::unsupported_protocol: return "unsupported_protocol";
        case error::no_buffer: return "no_buffer";
        case error::queue_full: return "queue_full";
        case error::table_full: return "table_full";
        case error::timer_full: return "timer_full";
        case error::no_socket: return "no_socket";
        case error::not_found: return "not_found";
        case error::already_exists: return "already_exists";
        case error::addr_in_use: return "addr_in_use";
        case error::not_connected: return "not_connected";
        case error::link_down: return "link_down";
        case error::would_block: return "would_block";
        case error::timeout: return "timeout";
        case error::unreachable: return "unreachable";
        case error::io_error: return "io_error";
        case error::invalid_state: return "invalid_state";
        case error::overflow: return "overflow";
        case error::tls_verify_failed: return "tls_verify_failed";
        case error::tls_error: return "tls_error";
    }
    return "unknown";
}

} // namespace charon::core
