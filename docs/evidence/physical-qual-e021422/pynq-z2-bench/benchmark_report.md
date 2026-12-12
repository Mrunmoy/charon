# Charon Performance & Resource Benchmark — pynq-z2

- **Timestamp (UTC)**: `2026-12-12T12:07:32Z`
- **Git Revision**: `0383ad9a5cd7-dirty`
- **Target**: `192.168.8.194` via `enp0s31f6`

## TCP Echo Throughput

| Mode | Duration (s) | TX (Mbps) | RX (Mbps) | Bidirectional (Mbps) |
| :--- | :---: | :---: | :---: | :---: |
| Full-duplex Echo | 5.009 | 94.849 | 94.843 | 189.692 |

## UDP Echo Throughput

| Frame Size (B) | RX Throughput (Mbps) | RX PPS | TX PPS | Loss (%) | Corrupt |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 64 | 37.351 | 72950.5 | 74926.2 | 2.64 | 0 |
| 512 | 79.97 | 19524.0 | 19948.1 | 2.13 | 0 |
| 1400 | 88.08 | 7864.3 | 7864.3 | 0.0 | 0 |

## Observed RTT Latency Distributions (Observed Latency — NOT Formal WCET)

| Protocol | Samples | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| ICMPv4 Echo (64B) | 50 | 0.108 | 0.155 | 0.2 | 31.32 | 56.8 |
| UDP Echo (64B) | 50 | 0.093 | 0.107 | 0.142 | 0.173 | 0.182 |
| TCP Echo (64B) | 50 | 0.106 | 0.111 | 0.147 | 0.154 | 0.159 |

## Board Resource & Cycle Telemetry (Post-Benchmark `/status`)

| Metric | Value |
| :--- | :---: |
| `pkt_proc_cycles` | `13239` |
| `cache_maint_cycles` | `528` |
| `dma_cycles` | `3216` |
| `cpu_pct` | `51` |
| `pool_free / pool_total` | `63 / 64` |
| `stack_hwm_bytes` | `9816` |
| `heap_alloc_count` (must be 0) | `0` |
