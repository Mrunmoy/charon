# Contributing to Charon

## Branch & PR Workflow

- `main` is protected — branch off `main` and open a Pull Request.
- Keep commits clean and linear (`feat(...)`, `fix(...)`, `docs(...)`, `test(...)`, `ci(...)`, `chore(...)`).
- Every merged PR to `main` automatically triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) once `CI` succeeds, publishing a new patch release.

## Hard Engineering Invariants

See [`docs/CODING_STANDARD.md`](docs/CODING_STANDARD.md) and [`docs/DESIGN_DECISIONS.md`](docs/DESIGN_DECISIONS.md) for full details:

- **Zero dynamic allocation:** No `new`/`malloc` anywhere in `src/` static libraries, `-fno-exceptions`, `-fno-rtti`, and `0 B` library static RAM (caller-owned storage).
- **Hygiene:** No relative `#include ".."` paths and no silenced `(void)` casts (`[[nodiscard]]` errors must be handled).
- **Formatting:** Format all C++ changes with `clang-format` (`.clang-format`).
- **Specs:** Do not commit downloaded RFC texts or copyrighted PDFs — keep local copies under gitignored `references/` (populated via `tools/fetch_rfcs.py`).

## Required Checks Before Opening a PR

```bash
./tools/build.sh          # host-debug, host-sanitizers, MinSizeRel + charon_verify_no_alloc, ARM Cortex-M4F
./tools/build.sh format   # clang-format + static hygiene (or format-fix)
```

When modifying protocol layers, flow control, or Linux TAP/NetLab code, also run:

```bash
./tools/build.sh netlab   # NetLab M1, M2 (tc/netem faults), and M5 (20-device scale)
```

## Licensing

Contributions are submitted under the repository's MIT License ([`LICENSE`](LICENSE)), with SPDX license headers on all source files.
