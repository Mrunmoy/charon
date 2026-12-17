// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file mbedtls_session.hpp
/// @brief Concrete @ref charon::tls::tls_session adapter backed by Mbed TLS 3.6 LTS.

#pragma once

#include "charon/tls/rx_ring.hpp"
#include "charon/tls/tls_credentials.hpp"
#include "charon/tls/tls_session.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <span>

namespace charon::tls
{

/// @brief Concrete @ref tls_session implementation backed by Mbed TLS 3.6 LTS.
///
/// Supports both client and server roles, TLS 1.2 and TLS 1.3, PEM CA/certificate/key
/// configuration, SNI & X.509 hostname verification, and custom pull/push BIO callbacks
/// backed by a fixed-size circular RX ring buffer.
class mbedtls_session final : public tls_session
{
public:
    /// @brief Capacity of the static ciphertext RX ring (fits a full 16 KiB TLS record + header).
    static constexpr size_t k_rx_ring_capacity = 20480U;

    /// @brief Size of the member plaintext scratch buffer used when draining decrypted records.
    static constexpr size_t k_plaintext_chunk_size = 4096U;

    /// @brief Maximum PEM buffer size accepted for NUL-terminated parsing (reuses member buffer).
    static constexpr size_t k_max_pem_bytes = k_plaintext_chunk_size;

    /// @brief Maximum SNI hostname length (RFC 6066).
    static constexpr size_t k_max_sni_len = 255U;

    /// @brief Construct an idle Mbed TLS session for @p role.
    /// @param role Endpoint role (client or server).
    explicit mbedtls_session(tls_role role = tls_role::client) noexcept;

    /// @brief Destroy the session and release all Mbed TLS contexts.
    ~mbedtls_session() noexcept;

    mbedtls_session(const mbedtls_session&) = delete;
    mbedtls_session& operator=(const mbedtls_session&) = delete;
    mbedtls_session(mbedtls_session&&) = delete;
    mbedtls_session& operator=(mbedtls_session&&) = delete;

    /// @brief Configure PEM credentials (CA root and optional own certificate/key).
    /// @param creds Non-owning PEM views parsed immediately into Mbed TLS contexts.
    /// @return @ref core::error::ok or @ref core::error::invalid_argument / @ref
    /// core::error::invalid_state.
    [[nodiscard]] core::error set_credentials(const tls_credentials& creds) noexcept;

    /// @brief Reset the session back to @ref tls_state::closed, clearing buffers and SSL state.
    void reset() noexcept;

    /// @brief Advance a stalled handshake or pending read (e.g. after TCP TX window opens).
    /// @return @ref core::error::ok or a fatal TLS error.
    [[nodiscard]] core::error service() noexcept;

    /// @copydoc tls_session::bind
    [[nodiscard]] core::error bind(const tls_session_deps& deps) noexcept override;

    /// @copydoc tls_session::state
    [[nodiscard]] tls_state state() const noexcept override;

    /// @copydoc tls_session::start_handshake
    [[nodiscard]] core::error start_handshake(const tls_config& cfg) noexcept override;

    /// @copydoc tls_session::feed_ciphertext
    [[nodiscard]] core::error
    feed_ciphertext(std::span<const uint8_t> ciphertext) noexcept override;

    /// @copydoc tls_session::write_plaintext
    [[nodiscard]] core::result<size_t>
    write_plaintext(std::span<const uint8_t> plaintext) noexcept override;

    /// @copydoc tls_session::close_notify
    [[nodiscard]] core::error close_notify() noexcept override;

    /// @brief Return the last raw Mbed TLS error code (0 when none).
    [[nodiscard]] int last_backend_error() const noexcept
    {
        return m_last_err;
    }

private:
    [[nodiscard]] core::error ensure_rng() noexcept;
    [[nodiscard]] core::error drive_state_machine() noexcept;
    [[nodiscard]] core::error fail_session(int mbedtls_err, core::error mapped) noexcept;

    static int bio_send(void* ctx, const unsigned char* buf, size_t len) noexcept;
    static int bio_recv(void* ctx, unsigned char* buf, size_t len) noexcept;

    tls_role m_role{tls_role::client};
    ciphertext_transport* m_transport{nullptr};
    tls_observer* m_observer{nullptr};
    tls_state m_state{tls_state::closed};
    int m_last_err{0};
    bool m_has_ca{false};
    bool m_has_own_cert{false};
    bool m_rng_seeded{false};
    bool m_in_callback{false};

    mbedtls_ssl_context m_ssl{};
    mbedtls_ssl_config m_conf{};
    mbedtls_entropy_context m_entropy{};
    mbedtls_ctr_drbg_context m_drbg{};
    mbedtls_x509_crt m_ca_cert{};
    mbedtls_x509_crt m_own_cert{};
    mbedtls_pk_context m_own_key{};

    rx_ring<k_rx_ring_capacity> m_rx_ring{};
    std::array<uint8_t, k_plaintext_chunk_size> m_plaintext_buf{};
};

} // namespace charon::tls
