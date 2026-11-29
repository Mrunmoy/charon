// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file wolfssl_session.cpp
/// @brief Implementation of @ref charon::tls::wolfssl_session over wolfSSL.

#include "charon/tls/wolfssl_session.hpp"

#include <array>
#include <cstring>

namespace charon::tls
{

namespace
{

[[nodiscard]] core::error map_wolfssl_error(const int err) noexcept
{
    switch (err)
    {
        case WOLFSSL_ERROR_WANT_READ:
        case WOLFSSL_ERROR_WANT_WRITE: return core::error::would_block;
        case ASN_SIG_CONFIRM_E:
        case ASN_NO_SIGNER_E:
        case DOMAIN_NAME_MISMATCH:
        case ASN_BEFORE_DATE_E:
        case ASN_AFTER_DATE_E: return core::error::tls_verify_failed;
        case FATAL_ERROR: return core::error::io_error;
        default: return core::error::tls_error;
    }
}

} // namespace

// ── lifecycle ────────────────────────────────────────────────────────────────

wolfssl_session::wolfssl_session(const tls_role role) noexcept
    : m_role(role)
{
}

wolfssl_session::~wolfssl_session() noexcept
{
    m_rx_ring.clear();
    m_plaintext_buf.fill(0U);
    if (m_ssl != nullptr)
    {
        wolfSSL_free(m_ssl);
        m_ssl = nullptr;
    }
    if (m_ctx != nullptr)
    {
        wolfSSL_CTX_free(m_ctx);
        m_ctx = nullptr;
    }
    if (m_lib_init)
    {
        const int rc = wolfSSL_Cleanup();
        if (rc != WOLFSSL_SUCCESS)
        {
            m_last_err = rc;
        }
        m_lib_init = false;
    }
}

core::error wolfssl_session::ensure_ctx() noexcept
{
    if (!m_lib_init)
    {
        const int rc = wolfSSL_Init();
        if (rc != WOLFSSL_SUCCESS)
        {
            m_last_err = rc;
            return core::error::invalid_state;
        }
        m_lib_init = true;
    }
    if (m_ctx != nullptr)
    {
        return core::error::ok;
    }
    WOLFSSL_METHOD* const method =
        (m_role == tls_role::server) ? wolfTLS_server_method() : wolfTLS_client_method();
    if (method == nullptr)
    {
        return core::error::invalid_state;
    }
    m_ctx = wolfSSL_CTX_new(method);
    if (m_ctx == nullptr)
    {
        return core::error::no_buffer;
    }
    wolfSSL_CTX_SetIOSend(m_ctx, &wolfssl_session::bio_send);
    wolfSSL_CTX_SetIORecv(m_ctx, &wolfssl_session::bio_recv);
    return core::error::ok;
}

void wolfssl_session::reset() noexcept
{
    m_rx_ring.clear();
    m_plaintext_buf.fill(0U);
    if (m_ssl != nullptr)
    {
        wolfSSL_free(m_ssl);
        m_ssl = nullptr;
    }
    m_state = tls_state::closed;
    m_last_err = 0;
}

core::error wolfssl_session::set_credentials(const tls_credentials& creds) noexcept
{
    if (m_state != tls_state::closed && m_state != tls_state::error)
    {
        return core::error::invalid_state;
    }

    // Recreate context so stale CA/cert/key material is never retained across calls.
    if (m_ssl != nullptr)
    {
        wolfSSL_free(m_ssl);
        m_ssl = nullptr;
    }
    if (m_ctx != nullptr)
    {
        wolfSSL_CTX_free(m_ctx);
        m_ctx = nullptr;
    }
    m_has_ca = false;

    const core::error ctx_err = ensure_ctx();
    if (ctx_err != core::error::ok)
    {
        return ctx_err;
    }

    if (!creds.ca_cert_pem.empty())
    {
        const int rc = wolfSSL_CTX_load_verify_buffer(
            m_ctx, reinterpret_cast<const unsigned char*>(creds.ca_cert_pem.data()),
            static_cast<long>(creds.ca_cert_pem.size()), WOLFSSL_FILETYPE_PEM);
        if (rc != WOLFSSL_SUCCESS)
        {
            m_last_err = rc;
            return core::error::malformed_packet;
        }
        m_has_ca = true;
    }

    if (!creds.own_cert_pem.empty() || !creds.own_key_pem.empty())
    {
        if (creds.own_cert_pem.empty() || creds.own_key_pem.empty())
        {
            return core::error::invalid_argument;
        }
        int rc = wolfSSL_CTX_use_certificate_buffer(
            m_ctx, reinterpret_cast<const unsigned char*>(creds.own_cert_pem.data()),
            static_cast<long>(creds.own_cert_pem.size()), WOLFSSL_FILETYPE_PEM);
        if (rc != WOLFSSL_SUCCESS)
        {
            m_last_err = rc;
            return core::error::malformed_packet;
        }
        rc = wolfSSL_CTX_use_PrivateKey_buffer(
            m_ctx, reinterpret_cast<const unsigned char*>(creds.own_key_pem.data()),
            static_cast<long>(creds.own_key_pem.size()), WOLFSSL_FILETYPE_PEM);
        if (rc != WOLFSSL_SUCCESS)
        {
            m_last_err = rc;
            return core::error::malformed_packet;
        }
    }

    return core::error::ok;
}

// ── tls_session interface ────────────────────────────────────────────────────

core::error wolfssl_session::bind(const tls_session_deps& deps) noexcept
{
    if (m_state != tls_state::closed && m_state != tls_state::error)
    {
        return core::error::invalid_state;
    }
    m_transport = &deps.transport;
    m_observer = &deps.observer;
    return core::error::ok;
}

tls_state wolfssl_session::state() const noexcept
{
    return m_state;
}

core::error wolfssl_session::start_handshake(const tls_config& cfg) noexcept
{
    if (m_transport == nullptr || m_observer == nullptr)
    {
        return core::error::invalid_state;
    }
    if (m_state != tls_state::closed && m_state != tls_state::error)
    {
        return core::error::invalid_state;
    }
    if (cfg.server_name.size() > k_max_sni_len)
    {
        return core::error::invalid_argument;
    }
    if (m_role == tls_role::client && cfg.verify_peer && cfg.server_name.empty())
    {
        return core::error::invalid_argument;
    }

    reset();

    const core::error ctx_err = ensure_ctx();
    if (ctx_err != core::error::ok)
    {
        return ctx_err;
    }

    if (m_role == tls_role::client)
    {
        wolfSSL_CTX_set_verify(m_ctx, cfg.verify_peer ? WOLFSSL_VERIFY_PEER : WOLFSSL_VERIFY_NONE,
                               nullptr);
    }
    else
    {
        const int mode = (cfg.verify_peer && m_has_ca)
                             ? (WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                             : WOLFSSL_VERIFY_NONE;
        wolfSSL_CTX_set_verify(m_ctx, mode, nullptr);
    }

    m_ssl = wolfSSL_new(m_ctx);
    if (m_ssl == nullptr)
    {
        return core::error::no_buffer;
    }

    wolfSSL_SetIOReadCtx(m_ssl, this);
    wolfSSL_SetIOWriteCtx(m_ssl, this);

    if (m_role == tls_role::client && !cfg.server_name.empty())
    {
        std::array<char, k_max_sni_len + 1U> sni_buf{};
        std::memcpy(sni_buf.data(), cfg.server_name.data(), cfg.server_name.size());
        sni_buf[cfg.server_name.size()] = '\0';

        const int sni_rc = wolfSSL_UseSNI(m_ssl, WOLFSSL_SNI_HOST_NAME, sni_buf.data(),
                                          static_cast<unsigned short>(cfg.server_name.size()));
        if (sni_rc != WOLFSSL_SUCCESS)
        {
            m_last_err = sni_rc;
            return core::error::invalid_argument;
        }
        if (cfg.verify_peer)
        {
            const int dom_rc = wolfSSL_check_domain_name(m_ssl, sni_buf.data());
            if (dom_rc != WOLFSSL_SUCCESS)
            {
                m_last_err = dom_rc;
                return core::error::invalid_argument;
            }
        }
    }

    m_state = tls_state::handshaking;
    return drive_state_machine();
}

core::error wolfssl_session::feed_ciphertext(const std::span<const uint8_t> ciphertext) noexcept
{
    if (m_state == tls_state::closed || m_state == tls_state::error)
    {
        return core::error::invalid_state;
    }

    size_t offset = 0U;
    while (offset < ciphertext.size())
    {
        const size_t pushed = m_rx_ring.push(ciphertext.subspan(offset));
        if (pushed == 0U)
        {
            const core::error err = drive_state_machine();
            if (err != core::error::ok)
            {
                return err;
            }
            if (m_rx_ring.free_space() == 0U)
            {
                return core::error::no_buffer;
            }
            continue;
        }
        offset += pushed;
        const core::error err = drive_state_machine();
        if (err != core::error::ok)
        {
            return err;
        }
        if (m_state == tls_state::closed || m_state == tls_state::error)
        {
            break;
        }
    }
    return core::error::ok;
}

core::error wolfssl_session::service() noexcept
{
    if (m_state == tls_state::closed || m_state == tls_state::error)
    {
        return core::error::ok;
    }
    return drive_state_machine();
}

core::result<size_t>
wolfssl_session::write_plaintext(const std::span<const uint8_t> plaintext) noexcept
{
    if (m_state != tls_state::established || m_ssl == nullptr)
    {
        return core::error::invalid_state;
    }
    if (plaintext.empty())
    {
        return size_t{0U};
    }

    size_t total_written = 0U;
    while (total_written < plaintext.size())
    {
        const int rc = wolfSSL_write(m_ssl, plaintext.data() + total_written,
                                     static_cast<int>(plaintext.size() - total_written));
        if (rc > 0)
        {
            total_written += static_cast<size_t>(rc);
            continue;
        }
        const int err = wolfSSL_get_error(m_ssl, rc);
        if (err == WOLFSSL_ERROR_WANT_WRITE || err == WOLFSSL_ERROR_WANT_READ)
        {
            if (total_written > 0U)
            {
                return total_written;
            }
            return core::error::would_block;
        }
        if (err == WOLFSSL_ERROR_ZERO_RETURN)
        {
            m_state = tls_state::closed;
            if (m_observer != nullptr)
            {
                m_observer->on_tls_closed(core::error::ok);
            }
            return core::error::not_connected;
        }
        return fail_session(err, map_wolfssl_error(err));
    }
    return total_written;
}

core::error wolfssl_session::close_notify() noexcept
{
    if (m_state == tls_state::closed || m_state == tls_state::error || m_ssl == nullptr)
    {
        return core::error::invalid_state;
    }
    m_state = tls_state::closing;
    const int rc = wolfSSL_shutdown(m_ssl);
    if (rc == WOLFSSL_SUCCESS)
    {
        m_state = tls_state::closed;
        if (m_observer != nullptr)
        {
            m_observer->on_tls_closed(core::error::ok);
        }
        return core::error::ok;
    }
    if (rc == WOLFSSL_SHUTDOWN_NOT_DONE)
    {
        // Outbound close_notify sent; stay in closing until peer's close_notify arrives.
        return core::error::ok;
    }
    const int err = wolfSSL_get_error(m_ssl, rc);
    if (err == WOLFSSL_ERROR_WANT_WRITE || err == WOLFSSL_ERROR_WANT_READ)
    {
        return core::error::would_block;
    }
    return fail_session(err, map_wolfssl_error(err));
}

// ── state machine & IO callbacks ─────────────────────────────────────────────

core::error wolfssl_session::drive_state_machine() noexcept
{
    if (m_ssl == nullptr)
    {
        return core::error::invalid_state;
    }

    if (m_state == tls_state::handshaking)
    {
        const int rc =
            (m_role == tls_role::server) ? wolfSSL_accept(m_ssl) : wolfSSL_connect(m_ssl);
        if (rc == WOLFSSL_SUCCESS)
        {
            m_state = tls_state::established;
            if (m_observer != nullptr)
            {
                m_observer->on_tls_connected();
            }
        }
        else
        {
            const int err = wolfSSL_get_error(m_ssl, rc);
            if (err == WOLFSSL_ERROR_WANT_READ || err == WOLFSSL_ERROR_WANT_WRITE)
            {
                return core::error::ok;
            }
            return fail_session(err, map_wolfssl_error(err));
        }
    }

    while (m_state == tls_state::established || m_state == tls_state::closing)
    {
        const int rc =
            wolfSSL_read(m_ssl, m_plaintext_buf.data(), static_cast<int>(m_plaintext_buf.size()));
        if (rc > 0)
        {
            if (m_observer != nullptr)
            {
                m_observer->on_tls_data(
                    std::span<const uint8_t>{m_plaintext_buf.data(), static_cast<size_t>(rc)});
            }
            continue;
        }
        const int err = wolfSSL_get_error(m_ssl, rc);
        if (err == WOLFSSL_ERROR_WANT_READ || err == WOLFSSL_ERROR_WANT_WRITE)
        {
            return core::error::ok;
        }
        if (err == WOLFSSL_ERROR_ZERO_RETURN)
        {
            m_state = tls_state::closed;
            if (m_observer != nullptr)
            {
                m_observer->on_tls_closed(core::error::ok);
            }
            return core::error::ok;
        }
        return fail_session(err, map_wolfssl_error(err));
    }

    return core::error::ok;
}

core::error wolfssl_session::fail_session(const int wolf_err, const core::error mapped) noexcept
{
    m_last_err = wolf_err;
    m_state = tls_state::error;
    if (m_observer != nullptr)
    {
        m_observer->on_tls_closed(mapped);
    }
    return mapped;
}

int wolfssl_session::bio_send(WOLFSSL* /*ssl*/, char* const buf, const int sz,
                              void* const ctx) noexcept
{
    wolfssl_session* const self = static_cast<wolfssl_session*>(ctx);
    if (self == nullptr || self->m_transport == nullptr || sz < 0)
    {
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    if (sz == 0)
    {
        return 0;
    }
    const core::result<size_t> sent = self->m_transport->send_ciphertext(
        std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(sz)});
    if (!sent.has_value())
    {
        if (sent.err() == core::error::would_block || sent.err() == core::error::no_buffer)
        {
            return WOLFSSL_CBIO_ERR_WANT_WRITE;
        }
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    if (sent.value() == 0U)
    {
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return static_cast<int>(sent.value());
}

int wolfssl_session::bio_recv(WOLFSSL* /*ssl*/, char* const buf, const int sz,
                              void* const ctx) noexcept
{
    wolfssl_session* const self = static_cast<wolfssl_session*>(ctx);
    if (self == nullptr || sz < 0)
    {
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    if (sz == 0)
    {
        return 0;
    }
    const size_t n = self->m_rx_ring.pop(
        std::span<uint8_t>{reinterpret_cast<uint8_t*>(buf), static_cast<size_t>(sz)});
    if (n == 0U)
    {
        return WOLFSSL_CBIO_ERR_WANT_READ;
    }
    return static_cast<int>(n);
}

} // namespace charon::tls
