// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file tls_session.hpp
/// @brief Zero-allocation TLS transport boundary interface for pluggable crypto engines
///        (e.g. mbedTLS, wolfSSL, BearSSL) layered over @ref charon::tcp::tcp_layer.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::tls
{

/// @brief Lifecycle state of a TLS session.
enum class tls_state : uint8_t
{
    closed = 0U, ///< Session is inactive or cleanly shut down.
    handshaking, ///< TLS handshake is in progress.
    established, ///< Record layer is authenticated and encrypted.
    closing,     ///< close_notify alert sent; awaiting peer shutdown.
    error        ///< Fatal TLS alert or verification failure occurred.
};

/// @brief TLS session configuration passed when initiating a handshake.
struct tls_config
{
    std::string_view server_name{}; ///< SNI hostname (RFC 6066) and certificate subject check.
    bool verify_peer{true};         ///< Enforce peer certificate chain & hostname verification.
};

/// @brief Application observer notified of decrypted TLS lifecycle and payload events.
class tls_observer
{
public:
    /// @brief Invoked once the TLS handshake succeeds and peer verification passes.
    virtual void on_tls_connected() noexcept = 0;

    /// @brief Invoked when decrypted application plaintext is available.
    /// @param plaintext Transient, non-owning view of decrypted application bytes valid only for
    ///                  the duration of this callback; the backend may securely zeroize the
    ///                  backing buffer immediately upon return. Callers requiring persistence
    ///                  must copy the bytes before returning. Observers may invoke
    ///                  @ref tls_session::write_plaintext, @ref tls_session::close_notify, or
    ///                  session reset from callbacks, but must not reentrantly invoke
    ///                  @ref tls_session::feed_ciphertext or @ref tls_session::start_handshake.
    virtual void on_tls_data(std::span<const uint8_t> plaintext) noexcept = 0;

    /// @brief Invoked when the TLS session closes cleanly (@ref core::error::ok) or fails.
    /// @param reason Close or alert error code.
    virtual void on_tls_closed(core::error reason) noexcept = 0;

protected:
    ~tls_observer() noexcept = default;
};

/// @brief Abstract ciphertext transport sink implemented by a TCP connection adapter.
class ciphertext_transport
{
public:
    /// @brief Transmit encrypted TLS record bytes over the underlying stream transport.
    /// @param ciphertext Encrypted record bytes.
    /// @return Number of bytes accepted for transmission or an error code.
    [[nodiscard]] virtual core::result<size_t>
    send_ciphertext(std::span<const uint8_t> ciphertext) noexcept = 0;

protected:
    ~ciphertext_transport() noexcept = default;
};

/// @brief Injected transport and observer dependencies bound to a @ref tls_session.
struct tls_session_deps
{
    ciphertext_transport& transport; ///< Underlying stream transport for encrypted records.
    tls_observer& observer;          ///< Application observer for decrypted plaintext & lifecycle.
};

/// @brief Pluggable, allocation-free TLS session engine boundary (mbedTLS / wolfSSL / BearSSL).
class tls_session
{
public:
    /// @brief Bind the ciphertext transport sink and plaintext observer before handshaking.
    /// @param deps Non-owning references to transport and observer (must outlive session).
    /// @return @ref core::error::ok or @ref core::error::invalid_state if already active.
    [[nodiscard]] virtual core::error bind(const tls_session_deps& deps) noexcept = 0;

    /// @brief Return the current TLS session state.
    [[nodiscard]] virtual tls_state state() const noexcept = 0;

    /// @brief Begin a client TLS handshake using @p cfg.
    /// @param cfg SNI hostname and peer verification settings.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] virtual core::error start_handshake(const tls_config& cfg) noexcept = 0;

    /// @brief Feed raw encrypted bytes received from TCP into the TLS record engine.
    /// @param ciphertext Incoming encrypted record bytes.
    /// @return @ref core::error::ok or an alert/record error.
    [[nodiscard]] virtual core::error
    feed_ciphertext(std::span<const uint8_t> ciphertext) noexcept = 0;

    /// @brief Encrypt and transmit @p plaintext through the bound @ref ciphertext_transport.
    /// @param plaintext Application bytes to encrypt and send.
    /// @return Number of plaintext bytes consumed or an error code.
    [[nodiscard]] virtual core::result<size_t>
    write_plaintext(std::span<const uint8_t> plaintext) noexcept = 0;

    /// @brief Send a TLS `close_notify` alert to gracefully terminate the session.
    /// @return @ref core::error::ok or an underlying transport error.
    [[nodiscard]] virtual core::error close_notify() noexcept = 0;

protected:
    ~tls_session() noexcept = default;
};

} // namespace charon::tls
