// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/tls/tls_session.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>

namespace
{

class recording_ciphertext_sink final : public charon::tls::ciphertext_transport
{
public:
    [[nodiscard]] charon::core::result<size_t>
    send_ciphertext(const std::span<const uint8_t> ciphertext) noexcept override
    {
        tx_bytes += ciphertext.size();
        return ciphertext.size();
    }

    size_t tx_bytes{0};
};

class recording_tls_observer final : public charon::tls::tls_observer
{
public:
    void on_tls_connected() noexcept override
    {
        ++connected;
    }

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        rx_bytes += plaintext.size();
    }

    void on_tls_closed(const charon::core::error reason) noexcept override
    {
        ++closed;
        close_reason = reason;
    }

    size_t connected{0};
    size_t rx_bytes{0};
    size_t closed{0};
    charon::core::error close_reason{charon::core::error::ok};
};

class loopback_tls_session final : public charon::tls::tls_session
{
public:
    [[nodiscard]] charon::core::error
    bind(const charon::tls::tls_session_deps& deps) noexcept override
    {
        if (m_state != charon::tls::tls_state::closed)
        {
            return charon::core::error::invalid_state;
        }
        m_transport = &deps.transport;
        m_obs = &deps.observer;
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::tls::tls_state state() const noexcept override
    {
        return m_state;
    }

    [[nodiscard]] charon::core::error
    start_handshake(const charon::tls::tls_config& cfg) noexcept override
    {
        if (m_transport == nullptr || m_obs == nullptr)
        {
            return charon::core::error::invalid_state;
        }
        if (cfg.server_name.empty())
        {
            return charon::core::error::invalid_argument;
        }
        m_state = charon::tls::tls_state::established;
        m_obs->on_tls_connected();
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::error
    feed_ciphertext(const std::span<const uint8_t> ciphertext) noexcept override
    {
        if (m_obs == nullptr)
        {
            return charon::core::error::invalid_state;
        }
        m_obs->on_tls_data(ciphertext);
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::result<size_t>
    write_plaintext(const std::span<const uint8_t> plaintext) noexcept override
    {
        if (m_transport == nullptr || m_state != charon::tls::tls_state::established)
        {
            return charon::core::error::invalid_state;
        }
        return m_transport->send_ciphertext(plaintext);
    }

    [[nodiscard]] charon::core::error close_notify() noexcept override
    {
        m_state = charon::tls::tls_state::closed;
        if (m_obs != nullptr)
        {
            m_obs->on_tls_closed(charon::core::error::ok);
        }
        return charon::core::error::ok;
    }

private:
    charon::tls::ciphertext_transport* m_transport{nullptr};
    charon::tls::tls_observer* m_obs{nullptr};
    charon::tls::tls_state m_state{charon::tls::tls_state::closed};
};

} // namespace

TEST(tls_boundary, bind_handshake_data_and_close_lifecycle)
{
    recording_ciphertext_sink sink;
    recording_tls_observer obs;
    loopback_tls_session sess;

    EXPECT_EQ(sess.state(), charon::tls::tls_state::closed);
    EXPECT_EQ(sess.start_handshake({"example.com", true}), charon::core::error::invalid_state);

    ASSERT_EQ(sess.bind({sink, obs}), charon::core::error::ok);
    EXPECT_EQ(sess.start_handshake({"", true}), charon::core::error::invalid_argument);
    ASSERT_EQ(sess.start_handshake({"example.com", true}), charon::core::error::ok);
    EXPECT_EQ(sess.state(), charon::tls::tls_state::established);
    EXPECT_EQ(obs.connected, 1U);

    const std::array<uint8_t, 3> data = {1U, 2U, 3U};
    const charon::core::result<size_t> written = sess.write_plaintext(data);
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), 3U);
    EXPECT_EQ(sink.tx_bytes, 3U);

    ASSERT_EQ(sess.feed_ciphertext(data), charon::core::error::ok);
    EXPECT_EQ(obs.rx_bytes, 3U);

    ASSERT_EQ(sess.close_notify(), charon::core::error::ok);
    EXPECT_EQ(obs.closed, 1U);
}
