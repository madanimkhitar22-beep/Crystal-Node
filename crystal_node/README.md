# Crystal Node (`العقد البلوري`) — C99 Embedded Flight Recorder SDK (v0.1)

Zero-dependency C99 static library implementing **Hybrid Event Sourcing**, **Castagnoli CRC32C**, **Chained FIPS 180-4 SHA-256 Epoch Hashing** (sequential hash chain, not a classical Merkle tree), and the open **`.crystal` Binary Specification v0.1**.

## Build & Verify (Host GCC / Clang)

```bash
make test
make example
```

Or with CMake:

```bash
cmake -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

## Target Integration

- **ESP32 / ESP-IDF**: Define `ESP_PLATFORM` (`esp_timer` + `esp_partition`).
- **STM32 HAL (Cortex-M4/M7)**: Define `USE_HAL_DRIVER` (`DWT->CYCCNT` + `HAL_FLASH_Program`).
- **Host / CI**: Default POSIX `CLOCK_MONOTONIC` + deterministic flash image file output.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
