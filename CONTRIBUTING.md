# Contributing to Crystal Node

Crystal Node (`العقد البلوري`) is a deterministic, tamper-evident flight recorder and forensic analysis workstation for critical embedded systems. It consists of:

- A zero-dependency C99 embedded recording library (`crystal_node/`).
- The `.crystal` v0.1 binary recording format (`docs/binary-specification.md`).
- A TypeScript/React forensic workstation and integrity verification engine (`src/`).

Technical correctness, safety, reproducibility, and verifiable evidence take priority over speed or feature volume.

---

## 1. Development Environment Requirements

### C99 Embedded Library (`crystal_node/`)
- A C99-compliant compiler (`gcc` or `clang`). Builds compile with `-std=c99 -Wall -Wextra -Werror`.
- `make` **or** `cmake >= 3.16` (with `ctest` when using CMake).
- A POSIX host environment (Linux/macOS) for host compilation and test execution.

### TypeScript Forensic Workstation (`src/`)
- Node.js `>= 20` and `npm`.
- Project dependencies installed from `package.json` (`tsx` is included in `devDependencies` for running TypeScript unit tests, and `typescript` provides `tsc --noEmit`).

---

## 2. Build, Lint, and Test Commands

The commands below match the actual `crystal_node/Makefile`, `crystal_node/CMakeLists.txt`, and `package.json` in this repository.

### C99 Library (Make)

From the repository root:

```bash
# Build unit tests and the reference turbine valve example
make -C crystal_node all

# Build and run the C99 host test suite
make -C crystal_node test

# Build and run the turbine valve example capture generator
# Note: writes crystal_node/examples/turbine_valve/turbine_valve_capture.crystal
# and overwrites the existing file using host runtime timestamps.
make -C crystal_node example

# Remove build output and the generated example capture
make -C crystal_node clean
```

### C99 Library (CMake >= 3.16)

From the repository root:

```bash
cmake -S crystal_node -B crystal_node/build
cmake --build crystal_node/build
ctest --test-dir crystal_node/build --output-on-failure
```

### TypeScript Forensic Workstation

`package.json` currently defines the following scripts (it does **not** define a `"test"` script):

```bash
# Start the local development server on port 3000
npm run dev

# Build the production web bundle
npm run build

# Preview the production web bundle locally
npm run preview

# Run TypeScript type checking (tsc --noEmit)
npm run lint

# Remove dist and server.js artifacts
npm run clean
```

### Running TypeScript Tests

Run the `node:test` suites directly via `tsx`:

```bash
npx tsx --test src/engine/*.test.ts
```

> **Note:** Running `make -C crystal_node example` regenerates `crystal_node/examples/turbine_valve/turbine_valve_capture.crystal` using `clock_gettime(CLOCK_MONOTONIC)`. Do not overwrite checked-in sample `.crystal` files unnecessarily in unrelated changes.

---

## 3. Contribution Quality Rules

1. **Keep changes minimal and focused.** Avoid unrelated refactoring, formatting churn, or edits outside the stated task scope.
2. **Add or update tests when changing behavior.** Bug fixes should include a regression test that fails before the fix and passes after it. Do not delete or weaken existing tests to make a build pass.
3. **Report what was actually executed.** List the exact commands run and their observed results. If a check could not be run, state that explicitly.
4. **Never claim unperformed hardware testing.** Host POSIX test results do not validate embedded hardware targets.
5. **Respect licensing and provenance.** Original project-owned code uses `Apache-2.0` (`LICENSES/Apache-2.0.txt`) and original project-owned docs/specifications use `CC-BY-4.0` (`LICENSES/CC-BY-4.0.txt`). Do not add project SPDX headers to third-party, template, or provenance-pending files (see `README.md` under **Licensing**).

---

## 4. Specification Change Policy (`.crystal` v0.1)

The `.crystal` v0.1 specification (`docs/binary-specification.md`) is a controlled interface:

- **No silent format changes.** Do not modify field offsets, field sizes, endianness, CRC32C coverage, chained SHA-256 epoch hash construction, epoch boundaries, EOF trailer semantics, or Pure Binary vs. Archive mode framing as part of a normal bug fix.
- **Documented proposal and review required.** Any change to `.crystal` v0.1 requires a documented proposal and explicit maintainer review before implementation.
- **Breaking changes must be explicit.** Changes that break backward compatibility or parser/encoder interoperability must be called out clearly, justified, and discussed before any code is altered.
- **Disagreements must be surfaced, not assumed.** If the specification and an implementation disagree, report the discrepancy instead of silently choosing one side.

---

## 5. Evidence Levels

When reporting findings, fixes, or verification results, label claims using accurate evidence levels:

- **`EXECUTED`:** Confirmed by actually running a command, test suite, or executable probe in the stated environment.
- **`STATIC`:** Established by source-code inspection or static analysis only (not executed at runtime).
- **`HARDWARE-VERIFIED`:** Reproduced and verified on the actual target physical hardware, with the hardware model, toolchain, firmware configuration, and test setup documented.

Do not describe `STATIC` inspection as `EXECUTED` testing, and do not describe POSIX host execution as `HARDWARE-VERIFIED`.

---

## 6. Host Tests vs. Target Hardware Status

Passing `make -C crystal_node test`, `ctest`, `npx tsx --test src/engine/*.test.ts`, or `npm run lint` / `npm run build` validates **only** the host environment where those commands ran.

- Passing host tests does **not** certify or validate **ESP32** (`ESP_PLATFORM`), **STM32** (`USE_HAL_DRIVER`), or any other microcontroller or hardware platform.
- Target-specific constraints—including interrupt latency, ISR stack usage, DMA interaction, NOR flash erase/program behavior, and power-loss brownout timing—require dedicated on-target validation.

---

## 7. Pull Request and Review Flow

1. **Scope:** Open one focused pull request per cohesive change (fix, feature, test, or docs update). Avoid bundling unrelated edits or binary sample regenerations.
2. **Description:** Include:
   - The problem or objective and the exact files changed.
   - Confirmation of whether `.crystal` v0.1, serialization, or public APIs are affected.
   - Verification commands run, observed output summary, and the applicable evidence level (`EXECUTED`, `STATIC`, `HARDWARE-VERIFIED`).
   - Known limitations or checks that were not run.
3. **Review:** Changes undergo technical review for correctness, safety boundaries, fail-safe decoder behavior, specification compatibility, and license/provenance compliance.
4. **No premature claims:** Do not mark issues as hardware-validated, certified, or standards-compliant without corresponding evidence.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
