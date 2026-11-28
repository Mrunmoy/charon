# Charon Architecture

**Contract Version:** `0.1.0-m0` (frozen for Milestone 1+)

`charon` is a native modern C++20 embedded networking stack designed from the ground up for deterministic execution, zero dynamic memory allocation, `-fno-exceptions`, and `-fno-rtti`. It targets bare-metal MCUs, RTOSes (including `ms-os` as a future lwIP replacement), and Linux host simulation.

## 1. Layered Architecture

Dependencies point strictly downward. Protocol modules never depend on RTOS APIs, Linux APIs, or MCU HALs.

```mermaid
flowchart TD
    app["Application / Socket Facade (charon::socket)"]
    app_proto["Application & Config Protocols (DHCP, DNS, SNTP, HTTP, MQTT, TLS Adapter)"]
    transport["Transport Layer (charon::udp, charon::tcp)"]
    network["Network Layer (charon::ipv4, charon::icmp, charon::ipv6, charon::ndp, charon::multicast)"]
    link["Link Layer (charon::eth, charon::arp, charon::netif)"]
    core["Core Infrastructure (charon::core: error, result, byte_order, static containers, packet_buffer, event_bus, timer_wheel)"]
    pal["Platform Abstraction Layer (charon::pal: clock, entropy, lock, log, frame_driver)"]
    adapters["Platform Adapters (mock_adapter, linux_tap, msos_adapter, bare_metal)"]

    app --> transport
    app_proto --> transport
    app_proto --> network
    transport --> network
    network --> link
    link --> core
    transport --> core
    network --> core
    app_proto --> core
    core --> pal
    adapters -.implements.-> pal
```

## 2. Component Dependency Boundaries

```mermaid
flowchart LR
    core["charon::core"]
    pal["charon::pal"]
    netif["charon::netif"]
    eth["charon::eth"]
    arp["charon::arp"]
    ipv4["charon::ipv4"]
    icmp["charon::icmp"]
    udp["charon::udp"]
    tcp["charon::tcp"]

    pal --> core
    netif --> core
    netif --> pal
    eth --> netif
    arp --> eth
    ipv4 --> eth
    ipv4 --> arp
    icmp --> ipv4
    udp --> ipv4
    tcp --> ipv4
```

## 3. Core Shared Contracts (Frozen for Milestone 1)

### 3.1 Error Handling (`charon::core::error` & `result<T>`)
- All fallible operations return `[[nodiscard]] error` or `[[nodiscard]] result<T>`.
- No exceptions, no `errno` globals.
- Distinct error codes for resource exhaustion (`no_buffer`, `table_full`, `queue_full`, `no_socket`, `timer_full`), validation (`invalid_length`, `bad_checksum`, `malformed_packet`, `invalid_argument`), and protocol states (`not_connected`, `would_block`, `timeout`, `addr_in_use`, `unreachable`).

### 3.2 Packet Buffer & Ownership Model (`charon::core::packet_buffer`, `packet_lease`)
- Backed exclusively by statically allocated `packet_pool<BufferSize, Count, Alignment>` instances (default alignment 64 bytes for DMA/cache-line safety).
- Each buffer reserves configurable **headroom** (e.g., 64 bytes for Ethernet + VLAN + IP + TCP headers) and **tailroom**, enabling zero-copy header prepend on TX and zero-copy header stripping (`advance()`/`pull()`) on RX.
- Ownership is enforced via move-only RAII `packet_lease`. Moving a `packet_lease` transfers exclusive ownership across layers; destroying a `packet_lease` deterministically returns the backing slot to its owning `packet_pool`.

```mermaid
flowchart LR
    pool["static packet_pool"] -->|lease| driver["frame_driver (RX)"]
    driver -->|move packet_lease| eth["eth::on_frame"]
    eth -->|strip L2, move| ipv4["ipv4::on_packet"]
    ipv4 -->|strip L3, move| l4["udp / tcp / icmp"]
    l4 -->|deliver or drop| release["~packet_lease() -> return to pool"]
```

### 3.3 Packet Reception & Transmission Flows

```mermaid
sequenceDiagram
    participant Drv as pal::frame_driver
    participant Nif as netif
    participant Eth as eth::layer
    participant Ip as ipv4::layer
    participant Udp as udp::layer

    Drv->>Nif: poll_rx() -> packet_lease
    Nif->>Eth: on_rx(netif&, packet_lease)
    Eth->>Ip: dispatch(ethertype::ipv4, packet_lease)
    Ip->>Udp: dispatch(ip_proto::udp, packet_lease)
    Udp-->>Nif: invoke bound observer (non-blocking)
```

```mermaid
sequenceDiagram
    participant App as Application / L4
    participant Ip as ipv4::layer
    participant Arp as arp::table
    participant Eth as eth::layer
    participant Drv as pal::frame_driver

    App->>Ip: transmit(dst_ip, packet_lease)
    Ip->>Arp: resolve(next_hop_ip)
    alt MAC cached
        Arp-->>Ip: mac_address
        Ip->>Eth: transmit(dst_mac, ethertype::ipv4, packet_lease)
        Eth->>Drv: send_frame(span)
    else MAC pending
        Arp-->>Ip: pending (packet queued in bounded ARP pending slot)
        Arp->>Eth: send ARP request
    end
```

### 3.4 Event-Driven Execution & Dispatching (`charon::core::event_bus`)
- Single-owner, non-blocking reactor model: all protocol state mutations occur in one execution context (bare-metal main loop, dedicated RTOS `netd` task, or test driver).
- ISRs only enqueue RX descriptors or post lightweight notifications; no protocol parsing runs in ISR context.
- Bounded static `event_bus<MaxSubscribers, QueueCapacity>`:
  - Uses `std::variant` for strongly typed network events (`link_up`, `link_down`, `ipv4_assigned`, `arp_resolved`, `udp_received`, `tcp_connected`, `tcp_data`, `tcp_closed`, `resource_exhausted`, etc.).
  - Allocation-free callable binding (`delegate` / observer interface pointer + context, never `std::function`).
  - Reentrancy guard: events published during dispatch are queued into the bounded ring buffer rather than recursively dispatched; overflow increments a diagnostic counter and returns `error::queue_full`.

```mermaid
flowchart LR
    pub["Protocol Module"] -->|publish(event)| queue["bounded ring_buffer<event, N>"]
    loop["stack::service()"] -->|pop| queue
    queue -->|dispatch non-recursively| sub1["Observer 1"]
    queue -->|dispatch non-recursively| sub2["Observer 2"]
```

### 3.5 Timer Wheel / Scheduler (`charon::core::timer_scheduler`)
- Externally driven by `pal::monotonic_clock` (`uint64_t now_ms()`).
- Fixed-capacity intrusive or slot-based timer pool (`timer_scheduler<MaxTimers>`).
- Supports one-shot and periodic timers, cancellation by `timer_handle`, and wraparound-safe deadline comparison.
- `service(now_ms)` fires due timers in bounded time without real-time sleeps or background threads.

### 3.6 Memory Pool Ownership

```mermaid
flowchart TD
    root["Composition Root (App / Test Fixture)"]
    root --> pp["packet_pool (static backing array)"]
    root --> eb["event_bus (static ring + subscriber array)"]
    root --> ts["timer_scheduler (static timer slots)"]
    root --> tables["Protocol Tables (ARP cache, UDP endpoints, TCP PCBs, DNS cache)"]
    pp -.leased via packet_lease.-> tables
```

### 3.7 Platform Integration (`charon::pal`)

```mermaid
flowchart LR
    stack["charon stack"] --> clk["pal::monotonic_clock"]
    stack --> ent["pal::entropy_source"]
    stack --> drv["pal::frame_driver"]
    stack --> log["pal::logger"]
    stack --> crit["pal::critical_section"]

    clk -.-> mock_clk["mock_clock (TDD)"]
    clk -.-> linux_clk["linux_clock (CLOCK_MONOTONIC)"]
    clk -.-> msos_clk["msos_clock (kernel::tickCount / hal::clockUs)"]

    drv -.-> mock_drv["mock_frame_driver (in-memory wire)"]
    drv -.-> tap_drv["linux_tap_driver (/dev/net/tun)"]
    drv -.-> gem_drv["msos_gem_driver (ms-os IFrameDriver)"]
```

## 4. `ms-os` Integration Alignment
`ms-os` already defines `IFrameDriver` (`sendFrame`, `recvFrame`, `linkUp`, `getMac`) and `INetEngine`. `charon::pal::frame_driver` mirrors those exact semantics so a thin `msos_frame_driver` adapter and `charon_net_engine` facade can replace `LwipEngine` in `ms-os` without altering `NetService`, `EngineSocketBackend`, or `NetdService`.
