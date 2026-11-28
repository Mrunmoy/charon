# Charon Performance Report

All numbers reported here are measured directly on host or target builds; no synthetic or estimated figures are recorded.

## 1. Measurement Methodology
- Host microbenchmarks (throughput, per-packet latency, checksum speed, pool lease/release cost) run with `host-release` (`-O3`).
- Embedded flash/RAM footprint measured from `arm-none-eabi-size` and linker `.map` files.
- Comparison baseline: `ms-os` lwIP 2.2.0 (`NO_SYS=1`).

## 2. Recorded Benchmarks

| Benchmark | Profile | Result | Notes |
|---|---|---|---|
| *Pending Milestone 1+ implementation* | — | — | Will be populated once core & protocol modules are built |
