// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file event_bus.hpp
/// @brief Bounded, allocation-free, non-recursive event bus for charon.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/core/ring_buffer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <variant>

namespace charon::core
{

/// @brief Identifier for a registered network interface.
using interface_id = uint8_t;

/// @brief Event emitted when a network interface link transitions up or down.
struct link_state_event
{
    interface_id if_id{0}; ///< Interface identifier.
    bool up{false};        ///< True when link is established, false when lost.
};

/// @brief Event emitted when an IPv4 address is assigned or changed.
struct ipv4_address_event
{
    interface_id if_id{0}; ///< Interface identifier.
    uint32_t address{0};   ///< IPv4 address in host byte order.
    uint32_t netmask{0};   ///< Subnet mask in host byte order.
};

/// @brief Event emitted when an ARP resolution completes or fails.
struct arp_resolved_event
{
    interface_id if_id{0};        ///< Interface identifier.
    uint32_t ipv4_addr{0};        ///< Target IPv4 address in host byte order.
    std::array<uint8_t, 6> mac{}; ///< Resolved MAC address (zeroed on failure).
    bool resolved{false};         ///< True if resolved, false if timed out.
};

/// @brief Event emitted when a static resource pool or queue is exhausted.
struct resource_exhausted_event
{
    error err{error::no_buffer}; ///< Specific exhaustion error code.
    uint8_t subsystem_id{0};     ///< Originating subsystem tag.
};

/// @brief Event emitted on a protocol-level error.
struct protocol_error_event
{
    interface_id if_id{0};              ///< Interface identifier.
    error err{error::malformed_packet}; ///< Protocol error code.
};

/// @brief Discriminated union of all asynchronous stack events.
using network_event = std::variant<link_state_event, ipv4_address_event, arp_resolved_event,
                                   resource_exhausted_event, protocol_error_event>;

/// @brief Abstract observer interface for receiving stack events without heap allocation.
class event_observer
{
public:
    /// @brief Handle a dispatched network event.
    /// @param event Dispatched event payload.
    /// @note Executed synchronously in the stack's service context. Must not block.
    /// @note Under @c -fno-exceptions, inspect @p event using @c std::get_if or
    ///       @c std::holds_alternative rather than @c std::get.
    virtual void on_event(const network_event& event) noexcept = 0;

protected:
    ~event_observer() noexcept = default;
};

/// @brief Generational handle identifying a subscription in an @ref event_bus.
struct subscription_handle
{
    uint16_t slot{0};       ///< Subscriber slot index.
    uint16_t generation{0}; ///< Non-zero generation counter (0 denotes invalid).

    /// @brief Return true if this handle refers to a valid subscription.
    [[nodiscard]] constexpr bool valid() const noexcept
    {
        return generation != 0U;
    }
};

/// @brief Abstract publishing interface allowing protocol modules to emit events without
/// knowing the concrete bus capacities.
class event_publisher
{
public:
    /// @brief Enqueue @p event for deferred, non-recursive delivery.
    /// @return @ref error::ok or @ref error::queue_full if the event queue is full.
    [[nodiscard]] virtual error publish(const network_event& event) noexcept = 0;

protected:
    ~event_publisher() noexcept = default;
};

/// @brief Statically allocated, non-recursive publish/subscribe event bus.
/// @tparam MaxSubscribers Maximum concurrent observers.
/// @tparam QueueCapacity Power-of-two capacity of the pending event ring buffer.
template <size_t MaxSubscribers = 16U, size_t QueueCapacity = 32U>
class event_bus final : public event_publisher
{
public:
    static_assert(MaxSubscribers > 0U, "MaxSubscribers must be non-zero");
    static_assert(MaxSubscribers <= 0xFFFFU, "MaxSubscribers must fit in uint16_t");
    static_assert(QueueCapacity > 0U && (QueueCapacity & (QueueCapacity - 1U)) == 0U,
                  "QueueCapacity must be a non-zero power of two");

    static constexpr size_t k_max_subscribers = MaxSubscribers;
    static constexpr size_t k_queue_capacity = QueueCapacity;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an empty event bus.
    event_bus() noexcept = default;

    event_bus(const event_bus&) = delete;
    event_bus& operator=(const event_bus&) = delete;
    event_bus(event_bus&&) = delete;
    event_bus& operator=(event_bus&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Number of queued events waiting for dispatch.
    [[nodiscard]] size_t pending_events() const noexcept
    {
        return m_queue.size();
    }

    /// @brief Number of active subscribers.
    [[nodiscard]] size_t subscriber_count() const noexcept
    {
        return m_subscriber_count;
    }

    /// @brief Total number of events dropped due to queue overflow.
    [[nodiscard]] uint32_t dropped_events() const noexcept
    {
        return m_dropped_events;
    }

    // ── subscriptions ────────────────────────────────────────

    /// @brief Register @p observer to receive future dispatched events.
    /// @return Subscription handle or @ref error::table_full if full.
    [[nodiscard]] result<subscription_handle> subscribe(event_observer& observer) noexcept
    {
        for (size_t i = 0U; i < k_max_subscribers; ++i)
        {
            subscriber_slot& slot = m_subscribers[i];
            if (slot.observer == nullptr)
            {
                ++slot.generation;
                if (slot.generation == 0U)
                {
                    slot.generation = 1U;
                }
                slot.observer = &observer;
                ++m_subscriber_count;
                return subscription_handle{static_cast<uint16_t>(i), slot.generation};
            }
        }
        return error::table_full;
    }

    /// @brief Unregister the subscriber identified by @p handle in O(1).
    /// @return @ref error::ok or @ref error::not_found.
    [[nodiscard]] error unsubscribe(const subscription_handle handle) noexcept
    {
        if (!handle.valid() || handle.slot >= k_max_subscribers)
        {
            return error::not_found;
        }
        subscriber_slot& slot = m_subscribers[handle.slot];
        if (slot.observer == nullptr || slot.generation != handle.generation)
        {
            return error::not_found;
        }
        slot.observer = nullptr;
        --m_subscriber_count;
        return error::ok;
    }

    // ── publishing & dispatching ─────────────────────────────

    [[nodiscard]] error publish(const network_event& event) noexcept override
    {
        const error err = m_queue.push(event);
        if (err != error::ok)
        {
            ++m_dropped_events;
        }
        return err;
    }

    /// @brief Dispatch up to @p max_events queued events without unbounded recursion.
    /// @param max_events Maximum events to deliver in this call (defaults to queue capacity).
    /// @return Number of events dispatched.
    /// @note If called reentrantly during an active dispatch, returns 0 immediately.
    size_t dispatch(const size_t max_events = k_queue_capacity) noexcept
    {
        if (m_dispatching)
        {
            return 0U;
        }
        m_dispatching = true;

        size_t dispatched = 0U;
        network_event ev{};
        while (dispatched < max_events && m_queue.pop(ev))
        {
            for (size_t i = 0U; i < k_max_subscribers; ++i)
            {
                event_observer* obs = m_subscribers[i].observer;
                if (obs != nullptr)
                {
                    obs->on_event(ev);
                }
            }
            ++dispatched;
        }

        m_dispatching = false;
        return dispatched;
    }

private:
    struct subscriber_slot
    {
        event_observer* observer{nullptr};
        uint16_t generation{0};
    };

    std::array<subscriber_slot, k_max_subscribers> m_subscribers{};
    ring_buffer<network_event, k_queue_capacity> m_queue{};
    size_t m_subscriber_count{0};
    uint32_t m_dropped_events{0};
    bool m_dispatching{false};
};

} // namespace charon::core
