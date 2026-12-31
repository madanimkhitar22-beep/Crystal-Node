# Limitations, Determinism Boundaries, and Known Issues

Engineering trust requires stating explicitly what Crystal Node **does not** do and where physical hardware limits apply.

---

## 1. Determinism Boundaries

Crystal Node does **not** claim cycle-accurate full-silicon CPU emulation in software.

- **What is captured:** Discrete instrumented events (`crystal_record_frame`), boundary CPU registers (`PC`, `SP`, `R0`, `R1`, ALU flags), invariant checks, and explicit payload snapshots.
- **What is not captured automatically:** Uninstrumented instructions between two `crystal_record_frame()` calls, cache line evictions, speculative branch predictor state, or DMA bus transfers unless explicitly logged via a bus/DMA callback.
- **Practical impact:** Replay determinism holds at the **recorded event granularity** (`Event Sourcing + Delta`), not at instruction-by-instruction hardware trace (ARM ETM / Nexus) granularity.

---

## 2. Ring Buffer Wrap-Around Behavior

- The RAM ring buffer (`CRYSTAL_RING_BUFFER_FRAMES`, default `256`) overwrites oldest un-flushed slots if frames arrive faster than `crystal_epoch_seal_and_flush()` drains them—though default behavior flushes synchronously at every `CRYSTAL_EPOCH_BATCH_SIZE` (`64` frames).
- If an external caller modifies `CRYSTAL_EPOCH_BATCH_SIZE > CRYSTAL_RING_BUFFER_FRAMES`, older frames in the ring will overwrite before chained `SHA-256` epoch sealing. Keep `CRYSTAL_RING_BUFFER_FRAMES >= 2 * CRYSTAL_EPOCH_BATCH_SIZE`.

---

## 3. NOR Flash Wear and Sector Header Updates

- **Current v0.1 Header Update Behavior:** `crystal_node.c` rewrites the 64-byte File Header at flash offset `0x0000` whenever an epoch flushes so `total_epochs` and `total_frames` remain current.
- **Physical NOR Flash Constraint:** On real SPI/internal NOR flash (ESP32, STM32), bits can only transition `1 -> 0` without a 4 KB sector erase. Updating a counter in place on bare NOR flash requires either:
  1. Backing the partition header in RTC/BKPSRAM until `crystal_seal_and_close()`, or
  2. Scanning linear Epoch Headers from `0x0040` on power-up recovery instead of overwriting offset `0x0000` mid-stream.
- **Status:** Marked as an explicit v0.2 NOR-flash append-only recovery enhancement.

---

## 4. Brownout Capacitor Hold-Up Budget

`crystal_brownout_isr_flush()` computes a chained `SHA-256` epoch hash and programs the final epoch + 16-byte EOF trailer.

- On STM32 @ 168 MHz (software SHA-256 + 482B–2KB flash write), hold-up time requires roughly **1.5–4 ms** of bulk capacitor charge after PVD (Programmable Voltage Detector) trip.
- If the power rail collapses faster than flash page programming time (~1.5 ms), the final incomplete epoch is lost; all previously sealed epochs remain intact and verifiable.

---

## 5. Hardware Bench Verification Status

| Platform | Compile Status | Physical Hardware Execution |
|---|---|---|
| POSIX Host (`gcc` / `clang`) | Compiled & tested (`-Werror`) | Executed in CI (`make test example`) |
| ESP32 / ESP-IDF (`esp32_port.c`) | API-aligned against `esp_timer` / `esp_partition` | **Pending physical board bench capture** |
| STM32 HAL (`stm32_port.c`) | API-aligned against `DWT->CYCCNT` / `HAL_FLASH` | **Pending physical board bench capture** |

---

## 6. Concurrency Model

- `crystal_port_enter_critical()` disables interrupts on STM32 (`PRIMASK`) and takes a spinlock on ESP32 (`portENTER_CRITICAL`).
- While per-frame CRC32C takes microseconds or nanoseconds, an Epoch boundary flush runs software `SHA-256` inside the critical section. Latency-hard ISRs (< 50 µs budget) should defer `crystal_epoch_seal_and_flush()` to a dedicated high-priority RTOS telemetry task rather than sealing inside the ISR.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
