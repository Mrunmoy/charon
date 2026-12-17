// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file mbedtls_session.cpp
/// @brief Implementation of @ref charon::tls::mbedtls_session over Mbed TLS 3.6 LTS.

#include "charon/tls/mbedtls_session.hpp"

#include <cstring>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

namespace charon::tls
{

namespace
{

constexpr char k_drbg_pers[] = "charon_mbedtls";

struct callback_guard final
{
    bool& flag;
    bool prev;

    explicit callback_guard(bool& f) noexcept
        : flag(f)
        , prev(f)
    {
        flag = true;
    }

    ~callback_guard() noexcept
    {
        flag = prev;
    }

    callback_guard(const callback_guard&) = delete;
    callback_guard& operator=(const callback_guard&) = delete;
};

void reset_ssl_and_config(mbedtls_ssl_context& ssl, mbedtls_ssl_config& conf) noexcept
{
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_ssl_config_init(&conf);
}

void reset_credentials(mbedtls_x509_crt& ca_cert, mbedtls_x509_crt& own_cert,
                       mbedtls_pk_context& own_key) noexcept
{
    mbedtls_x509_crt_free(&ca_cert);
    mbedtls_x509_crt_init(&ca_cert);
    mbedtls_x509_crt_free(&own_cert);
    mbedtls_x509_crt_init(&own_cert);
    mbedtls_pk_free(&own_key);
    mbedtls_pk_init(&own_key);
}

[[nodiscard]] core::error parse_pem_crt(mbedtls_x509_crt& crt, const std::string_view pem,
                                        std::span<uint8_t> scratch) noexcept
{
    if (pem.empty() || pem.size() >= scratch.size())
    {
        return core::error::invalid_argument;
    }
    std::memcpy(scratch.data(), pem.data(), pem.size());
    scratch[pem.size()] = 0U;
    const int rc = mbedtls_x509_crt_parse(&crt, scratch.data(), pem.size() + 1U);
    mbedtls_platform_zeroize(scratch.data(), pem.size() + 1U);
    return (rc == 0) ? core::error::ok : core::error::malformed_packet;
}

[[nodiscard]] core::error parse_pem_key(mbedtls_pk_context& pk, const std::string_view pem,
                                        mbedtls_ctr_drbg_context& drbg,
                                        std::span<uint8_t> scratch) noexcept
{
    if (pem.empty() || pem.size() >= scratch.size())
    {
        return core::error::invalid_argument;
    }
    std::memcpy(scratch.data(), pem.data(), pem.size());
    scratch[pem.size()] = 0U;
    const int rc = mbedtls_pk_parse_key(&pk, scratch.data(), pem.size() + 1U, nullptr, 0U,
                                        mbedtls_ctr_drbg_random, &drbg);
    mbedtls_platform_zeroize(scratch.data(), pem.size() + 1U);
    return (rc == 0) ? core::error::ok : core::error::malformed_packet;
}

[[nodiscard]] core::error map_mbedtls_error(const int rc) noexcept
{
    switch (rc)
    {
        case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED: return core::error::tls_verify_failed;
        case MBEDTLS_ERR_SSL_WANT_READ:
        case MBEDTLS_ERR_SSL_WANT_WRITE: return core::error::would_block;
        case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE: return core::error::io_error;
        default: return core::error::tls_error;
    }
}

} // namespace

// ── lifecycle ────────────────────────────────────────────────────────────────

mbedtls_session::mbedtls_session(const tls_role role) noexcept
    : m_role(role)
{
    mbedtls_ssl_init(&m_ssl);
    mbedtls_ssl_config_init(&m_conf);
    mbedtls_entropy_init(&m_entropy);
    mbedtls_ctr_drbg_init(&m_drbg);
    mbedtls_x509_crt_init(&m_ca_cert);
    mbedtls_x509_crt_init(&m_own_cert);
    mbedtls_pk_init(&m_own_key);
}

mbedtls_session::~mbedtls_session() noexcept
{
    m_rx_ring.clear();
    mbedtls_platform_zeroize(m_plaintext_buf.data(), m_plaintext_buf.size());
    mbedtls_ssl_free(&m_ssl);
    mbedtls_ssl_config_free(&m_conf);
    mbedtls_x509_crt_free(&m_ca_cert);
    mbedtls_x509_crt_free(&m_own_cert);
    mbedtls_pk_free(&m_own_key);
    mbedtls_ctr_drbg_free(&m_drbg);
    mbedtls_entropy_free(&m_entropy);
}

core::error mbedtls_session::ensure_rng() noexcept
{
    if (m_rng_seeded)
    {
        return core::error::ok;
    }
    const psa_status_t psa_rc = psa_crypto_init();
    if (psa_rc != PSA_SUCCESS)
    {
        m_last_err = static_cast<int>(psa_rc);
        return core::error::invalid_state;
    }
    const int rc = mbedtls_ctr_drbg_seed(&m_drbg, mbedtls_entropy_func, &m_entropy,
                                         reinterpret_cast<const unsigned char*>(k_drbg_pers),
                                         sizeof(k_drbg_pers) - 1U);
    if (rc != 0)
    {
        m_last_err = rc;
        return core::error::invalid_state;
    }
    m_rng_seeded = true;
    return core::error::ok;
}

void mbedtls_session::reset() noexcept
{
    m_rx_ring.clear();
    mbedtls_platform_zeroize(m_plaintext_buf.data(), m_plaintext_buf.size());
    reset_ssl_and_config(m_ssl, m_conf);
    m_state = tls_state::closed;
    m_last_err = 0;
}

core::error mbedtls_session::set_credentials(const tls_credentials& creds) noexcept
{
    if (m_state != tls_state::closed && m_state != tls_state::error)
    {
        return core::error::invalid_state;
    }

    const core::error rng_err = ensure_rng();
    if (rng_err != core::error::ok)
    {
        return rng_err;
    }

    reset_credentials(m_ca_cert, m_own_cert, m_own_key);
    m_has_ca = false;
    m_has_own_cert = false;

    auto rollback_creds = [this]() noexcept
    {
        reset_credentials(m_ca_cert, m_own_cert, m_own_key);
        m_has_ca = false;
        m_has_own_cert = false;
        mbedtls_platform_zeroize(m_plaintext_buf.data(), m_plaintext_buf.size());
    };

    if (!creds.ca_cert_pem.empty())
    {
        const core::error err = parse_pem_crt(m_ca_cert, creds.ca_cert_pem, m_plaintext_buf);
        if (err != core::error::ok)
        {
            rollback_creds();
            return err;
        }
        m_has_ca = true;
    }

    if (!creds.own_cert_pem.empty() || !creds.own_key_pem.empty())
    {
        if (creds.own_cert_pem.empty() || creds.own_key_pem.empty())
        {
            rollback_creds();
            return core::error::invalid_argument;
        }
        const core::error cert_err = parse_pem_crt(m_own_cert, creds.own_cert_pem, m_plaintext_buf);
        if (cert_err != core::error::ok)
        {
            rollback_creds();
            return cert_err;
        }
        const core::error key_err =
            parse_pem_key(m_own_key, creds.own_key_pem, m_drbg, m_plaintext_buf);
        if (key_err != core::error::ok)
        {
            rollback_creds();
            return key_err;
        }
        m_has_own_cert = true;
    }

    return core::error::ok;
}

// ── tls_session interface ────────────────────────────────────────────────────

core::error mbedtls_session::bind(const tls_session_deps& deps) noexcept
{
    if (m_state != tls_state::closed && m_state != tls_state::error)
    {
        return core::error::invalid_state;
    }
    m_transport = &deps.transport;
    m_observer = &deps.observer;
    return core::error::ok;
}

tls_state mbedtls_session::state() const noexcept
{
    return m_state;
}

core::error mbedtls_session::start_handshake(const tls_config& cfg) noexcept
{
    if (m_in_callback || m_transport == nullptr || m_observer == nullptr)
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

    const core::error rng_err = ensure_rng();
    if (rng_err != core::error::ok)
    {
        return rng_err;
    }

    const int endpoint =
        (m_role == tls_role::server) ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;
    int rc = mbedtls_ssl_config_defaults(&m_conf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0)
    {
        reset_ssl_and_config(m_ssl, m_conf);
        m_last_err = rc;
        return core::error::invalid_state;
    }

    mbedtls_ssl_conf_rng(&m_conf, mbedtls_ctr_drbg_random, &m_drbg);

    if (m_role == tls_role::client)
    {
        const int authmode =
            cfg.verify_peer ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE;
        mbedtls_ssl_conf_authmode(&m_conf, authmode);
        if (m_has_ca)
        {
            mbedtls_ssl_conf_ca_chain(&m_conf, &m_ca_cert, nullptr);
        }
    }
    else
    {
        const int authmode =
            (cfg.verify_peer && m_has_ca) ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE;
        mbedtls_ssl_conf_authmode(&m_conf, authmode);
        if (m_has_ca)
        {
            mbedtls_ssl_conf_ca_chain(&m_conf, &m_ca_cert, nullptr);
        }
    }

    if (m_has_own_cert)
    {
        rc = mbedtls_ssl_conf_own_cert(&m_conf, &m_own_cert, &m_own_key);
        if (rc != 0)
        {
            reset_ssl_and_config(m_ssl, m_conf);
            m_last_err = rc;
            return core::error::invalid_argument;
        }
    }

    rc = mbedtls_ssl_setup(&m_ssl, &m_conf);
    if (rc != 0)
    {
        reset_ssl_and_config(m_ssl, m_conf);
        m_last_err = rc;
        return core::error::invalid_state;
    }

    if (m_role == tls_role::client && !cfg.server_name.empty())
    {
        std::array<char, k_max_sni_len + 1U> sni_buf{};
        std::memcpy(sni_buf.data(), cfg.server_name.data(), cfg.server_name.size());
        sni_buf[cfg.server_name.size()] = '\0';
        rc = mbedtls_ssl_set_hostname(&m_ssl, sni_buf.data());
        if (rc != 0)
        {
            reset_ssl_and_config(m_ssl, m_conf);
            m_last_err = rc;
            return core::error::invalid_argument;
        }
    }

    mbedtls_ssl_set_bio(&m_ssl, this, &mbedtls_session::bio_send, &mbedtls_session::bio_recv,
                        nullptr);

    m_state = tls_state::handshaking;
    return drive_state_machine();
}

core::error mbedtls_session::feed_ciphertext(const std::span<const uint8_t> ciphertext) noexcept
{
    if (m_in_callback || m_state == tls_state::closed || m_state == tls_state::error)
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

core::error mbedtls_session::service() noexcept
{
    if (m_in_callback)
    {
        return core::error::invalid_state;
    }
    if (m_state == tls_state::closed || m_state == tls_state::error)
    {
        return core::error::ok;
    }
    return drive_state_machine();
}

core::result<size_t>
mbedtls_session::write_plaintext(const std::span<const uint8_t> plaintext) noexcept
{
    if (m_state != tls_state::established)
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
        const int rc = mbedtls_ssl_write(&m_ssl, plaintext.data() + total_written,
                                         plaintext.size() - total_written);
        if (rc > 0)
        {
            total_written += static_cast<size_t>(rc);
            continue;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_WANT_READ)
        {
            if (total_written > 0U)
            {
                return total_written;
            }
            return core::error::would_block;
        }
        if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
        {
            m_rx_ring.clear();
            mbedtls_platform_zeroize(m_plaintext_buf.data(), m_plaintext_buf.size());
            m_state = tls_state::closed;
            if (m_observer != nullptr)
            {
                const callback_guard guard{m_in_callback};
                m_observer->on_tls_closed(core::error::ok);
            }
            return core::error::not_connected;
        }
        return fail_session(rc, map_mbedtls_error(rc));
    }
    return total_written;
}

core::error mbedtls_session::close_notify() noexcept
{
    if (m_state == tls_state::closed || m_state == tls_state::error)
    {
        return core::error::invalid_state;
    }
    m_state = tls_state::closing;
    const int rc = mbedtls_ssl_close_notify(&m_ssl);
    if (rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_WANT_READ)
    {
        return core::error::would_block;
    }
    if (rc != 0)
    {
        return fail_session(rc, map_mbedtls_error(rc));
    }
    m_rx_ring.clear();
    mbedtls_platform_zeroize(m_plaintext_buf.data(), m_plaintext_buf.size());
    m_state = tls_state::closed;
    if (m_observer != nullptr)
    {
        const callback_guard guard{m_in_callback};
        m_observer->on_tls_closed(core::error::ok);
    }
    return core::error::ok;
}

// ── state machine & BIO callbacks ────────────────────────────────────────────

core::error mbedtls_session::drive_state_machine() noexcept
{
    if (m_state == tls_state::handshaking)
    {
        const int rc = mbedtls_ssl_handshake(&m_ssl);
        if (rc == 0)
        {
            m_state = tls_state::established;
            if (m_observer != nullptr)
            {
                const callback_guard guard{m_in_callback};
                m_observer->on_tls_connected();
            }
        }
        else if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            return core::error::ok;
        }
        else
        {
            return fail_session(rc, map_mbedtls_error(rc));
        }
    }

    while (m_state == tls_state::established || m_state == tls_state::closing)
    {
        const int rc = mbedtls_ssl_read(&m_ssl, m_plaintext_buf.data(), m_plaintext_buf.size());
        if (rc > 0)
        {
            const size_t n = static_cast<size_t>(rc);
            if (m_observer != nullptr)
            {
                const callback_guard guard{m_in_callback};
                m_observer->on_tls_data(std::span<const uint8_t>{m_plaintext_buf.data(), n});
            }
            mbedtls_platform_zeroize(m_plaintext_buf.data(), n);
            continue;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            return core::error::ok;
        }
        if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || rc == 0)
        {
            m_rx_ring.clear();
            mbedtls_platform_zeroize(m_plaintext_buf.data(), m_plaintext_buf.size());
            m_state = tls_state::closed;
            if (m_observer != nullptr)
            {
                const callback_guard guard{m_in_callback};
                m_observer->on_tls_closed(core::error::ok);
            }
            return core::error::ok;
        }
        return fail_session(rc, map_mbedtls_error(rc));
    }

    return core::error::ok;
}

core::error mbedtls_session::fail_session(const int mbedtls_err, const core::error mapped) noexcept
{
    m_rx_ring.clear();
    mbedtls_platform_zeroize(m_plaintext_buf.data(), m_plaintext_buf.size());
    m_last_err = mbedtls_err;
    m_state = tls_state::error;
    if (m_observer != nullptr)
    {
        const callback_guard guard{m_in_callback};
        m_observer->on_tls_closed(mapped);
    }
    return mapped;
}

int mbedtls_session::bio_send(void* const ctx, const unsigned char* const buf,
                              const size_t len) noexcept
{
    mbedtls_session* const self = static_cast<mbedtls_session*>(ctx);
    if (self == nullptr || self->m_transport == nullptr)
    {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    const core::result<size_t> sent =
        self->m_transport->send_ciphertext(std::span<const uint8_t>{buf, len});
    if (!sent.has_value())
    {
        if (sent.err() == core::error::would_block || sent.err() == core::error::no_buffer)
        {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    if (sent.value() == 0U)
    {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    return static_cast<int>(sent.value());
}

int mbedtls_session::bio_recv(void* const ctx, unsigned char* const buf, const size_t len) noexcept
{
    mbedtls_session* const self = static_cast<mbedtls_session*>(ctx);
    if (self == nullptr)
    {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    const size_t n = self->m_rx_ring.pop(std::span<uint8_t>{buf, len});
    if (n == 0U)
    {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return static_cast<int>(n);
}

} // namespace charon::tls
