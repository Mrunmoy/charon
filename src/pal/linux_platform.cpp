// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/pal/linux_platform.hpp"

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <ctime>

namespace charon::pal::linux_adapter
{

// ── linux_clock ──────────────────────────────────────────────

core::timestamp_ms linux_clock::now_ms() const noexcept
{
    struct timespec ts{};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        return 0U;
    }
    const uint64_t sec_ms = static_cast<uint64_t>(ts.tv_sec) * 1000ULL;
    const uint64_t nsec_ms = static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
    return sec_ms + nsec_ms;
}

// ── linux_entropy ────────────────────────────────────────────

core::error linux_entropy::fill_bytes(const std::span<uint8_t> out) noexcept
{
    size_t offset = 0U;
    while (offset < out.size())
    {
        const ssize_t n = ::getrandom(out.data() + offset, out.size() - offset, 0U);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return core::error::io_error;
        }
        offset += static_cast<size_t>(n);
    }
    return core::error::ok;
}

// ── linux_tap_driver ─────────────────────────────────────────

linux_tap_driver::linux_tap_driver(const std::array<uint8_t, 6> mac) noexcept
    : m_mac(mac)
{
}

linux_tap_driver::~linux_tap_driver() noexcept
{
    close();
}

core::error linux_tap_driver::open(const std::string_view if_name) noexcept
{
    if (if_name.empty() || if_name.size() >= IFNAMSIZ)
    {
        return core::error::invalid_argument;
    }
    if (m_fd >= 0)
    {
        close();
    }

    const int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    if (fd < 0)
    {
        return core::error::io_error;
    }

    struct ifreq ifr{};
    ifr.ifr_flags = static_cast<short>(IFF_TAP | IFF_NO_PI);
    std::memcpy(ifr.ifr_name, if_name.data(), if_name.size());
    ifr.ifr_name[if_name.size()] = '\0';

    if (::ioctl(fd, TUNSETIFF, &ifr) < 0)
    {
        ::close(fd);
        return core::error::io_error;
    }

    m_fd = fd;
    return core::error::ok;
}

void linux_tap_driver::close() noexcept
{
    if (m_fd >= 0)
    {
        ::close(m_fd);
        m_fd = -1;
    }
}

bool linux_tap_driver::is_open() const noexcept
{
    return m_fd >= 0;
}

core::error linux_tap_driver::send_frame(const std::span<const uint8_t> frame) noexcept
{
    if (m_fd < 0)
    {
        return core::error::link_down;
    }
    const ssize_t written = ::write(m_fd, frame.data(), frame.size());
    if (written < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
        {
            return core::error::would_block;
        }
        return core::error::io_error;
    }
    if (static_cast<size_t>(written) != frame.size())
    {
        return core::error::io_error;
    }
    return core::error::ok;
}

core::result<size_t> linux_tap_driver::recv_frame(const std::span<uint8_t> dst) noexcept
{
    if (m_fd < 0)
    {
        return core::error::link_down;
    }
    const ssize_t n = ::read(m_fd, dst.data(), dst.size());
    if (n < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
        {
            return core::error::would_block;
        }
        return core::error::io_error;
    }
    return static_cast<size_t>(n);
}

bool linux_tap_driver::link_up() const noexcept
{
    return m_fd >= 0;
}

std::array<uint8_t, 6> linux_tap_driver::mac_address() const noexcept
{
    return m_mac;
}

} // namespace charon::pal::linux_adapter
