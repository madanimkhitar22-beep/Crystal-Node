# Crystal Node (`العقد البلوري`) — Technical Documentation

**Version:** Specification v0.1 (Pure Binary + Hybrid Event Sourcing)  
**Target Domains:** Industrial IoT (IIoT), Energy Grid Inverters, PLC/RTU Controllers, Medical & Safety-Critical Firmware

---

## Overview

**Crystal Node** is an open, hardware-agnostic black-box recording specification and C99 embedded SDK designed to make firmware execution **forensically auditable** after field incidents.

Instead of emitting lossy ASCII printf logs that overwrite buffers or silently break under brownout conditions, Crystal Node records compact binary frames containing:
- Microsecond hardware timestamps (`esp_timer`, `DWT->CYCCNT`, or `CLOCK_MONOTONIC`)
- Core CPU execution context (`PC`, `SP`, `R0`, `R1`, ALU status flags)
- Deterministic invariant evaluation (`crystal_check_invariant`)
- Fixed-point sensor, actuator, and RAM delta payloads

Frames are batched into **Chained `SHA-256` Epochs** (a sequential hash chain, not a classical Merkle tree) sealed with Castagnoli `CRC32C` per frame and chained `FIPS 180-4 SHA-256` per epoch.

---

## Design Principles

1. **Zero Dynamic Allocation (`malloc`-free):** All ring buffers, SHA-256 contexts, and serialization scratchpads live in statically bounded RAM.
2. **Bounded Real-Time Overhead:** Level-1 frame integrity uses table-driven Castagnoli `CRC32C` (~10 hardware cycles or ~60 ns @ 168 MHz), deferring expensive `SHA-256` sealing to Epoch batch boundaries (~98.7% CPU reduction at 64-frame epochs).
3. **Brownout Honesty (`INCOMPLETE_EPOCH`):** A sudden loss of supply rail voltage triggers an emergency tail flush marked with `CRYSTAL_FLAG_INCOMPLETE_EPOCH` (`0xDEAD0001` EOF status), preserving chained `SHA-256` integrity checks for every preceding sealed epoch (without claiming origin authentication; see `SECURITY.md`).
4. **Pure Binary Wire Parity:** The C99 SDK and the browser-based forensic analyzer share the exact same little-endian `.crystal` v0.1 byte specification.

---

## Verification Scope Matrix

| Layer | Implementation Status | Verified On |
|---|---|---|
| Core C99 State Machine & Encoder | Complete (`crystal_node.c`) | GCC `-std=c99 -Werror` |
| Castagnoli `CRC32C` & `SHA-256` | Complete (`crystal_crc32c.c`, `crystal_sha256.c`) | Standard FIPS/IETF test vectors |
| `.crystal` v0.1 Pure Binary Decoder | Complete (`crystalBinary.ts`) | End-to-end C99 binary round-trip |
| POSIX Host Port | Complete (`port/posix_port.c`) | Linux container (`make test`) |
| ESP32 / STM32 Hardware Ports | Implemented (`port/esp32_port.c`, `port/stm32_port.c`) | Pending physical bench flash |

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
