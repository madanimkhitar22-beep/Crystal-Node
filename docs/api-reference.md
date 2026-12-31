# C99 SDK API Reference (`crystal_node.h`)

All public symbols live in `crystal_node/include/crystal_node.h`. The SDK compiles cleanly under `-std=c99 -Wall -Wextra -Werror` with zero external libraries.

---

## 1. Enumerations & Constants

### Target Architectures (`crystal_target_arch_t`)

| Enumerator | Value | Description |
|---|---|---|
| `CRYSTAL_TARGET_ARM_CORTEX_M4` | `1` | ARM Cortex-M4 / STM32F4 |
| `CRYSTAL_TARGET_STM32` | `1` | Alias for STM32 HAL targets |
| `CRYSTAL_TARGET_ESP32` | `2` | Espressif ESP32 / Xtensa FreeRTOS |
| `CRYSTAL_TARGET_RISC_V` | `3` | RISC-V embedded motion/control targets |
| `CRYSTAL_TARGET_PLC` | `4` | Industrial PLC / RTU controller |

### Event Types (`crystal_event_type_t`)

| Enumerator | Value | Intended Use |
|---|---|---|
| `CRYSTAL_EVENT_BOOT_INIT` | `1` | Startup initialization and safety baseline |
| `CRYSTAL_EVENT_INTERRUPT_ISR` | `2` | Hardware interrupt entry / preemption |
| `CRYSTAL_EVENT_SENSOR_ADC` | `3` | Analog/digital sensor sampling |
| `CRYSTAL_EVENT_ACTUATOR_PWM` | `4` | Valve, relay, PWM, or motor output actuation |
| `CRYSTAL_EVENT_COMM_BUS_RX` | `5` | CAN / Modbus / UART frame reception |
| `CRYSTAL_EVENT_COMM_BUS_TX` | `6` | Fieldbus transmission |
| `CRYSTAL_EVENT_STATE_MUTATION` | `7` | Shared memory / setpoint mutation |
| `CRYSTAL_EVENT_WATCHDOG_KICK` | `8` | Watchdog or periodic supervisor heartbeat |
| `CRYSTAL_EVENT_INVARIANT_BREACH` | `9` | Automatically emitted when `crystal_check_invariant` fails |
| `CRYSTAL_EVENT_SYSTEM_PANIC` | `10` | Hard fault or emergency trip |

### CPU & Invariant Flags (`flags_bitmask`)

- `CRYSTAL_CPU_ZERO` (`1u << 0`)
- `CRYSTAL_CPU_CARRY` (`1u << 1`)
- `CRYSTAL_CPU_NEGATIVE` (`1u << 2`)
- `CRYSTAL_CPU_OVERFLOW` (`1u << 3`)
- `CRYSTAL_CPU_IRQ_ENABLED` (`1u << 4`)
- `CRYSTAL_INVARIANT_PASSED` (`1u << 5`)

---

## 2. Core Recorder Functions

### `crystal_init`
```c
int crystal_init(crystal_target_arch_t arch, uint32_t clock_hz);
```
Resets internal ring state, configures the platform clock rate, initializes the flash writer at offset `0`, sets genesis `parent_merkle[32]` (legacy identifier for the chained `SHA-256` epoch link) to `0x00`, and writes the initial 64-byte File Header. Returns `0` on success.

### `crystal_record_frame`
```c
int crystal_record_frame(
    crystal_event_type_t event_type,
    uint32_t pc,
    uint32_t sp,
    const void *payload,
    uint16_t payload_len
);
```
Thread/ISR-safe wrapper around `crystal_record_frame_ex`. Automatically previews up to 4 little-endian payload bytes into `r0`, assigns default `CRYSTAL_CPU_IRQ_ENABLED` and `CRYSTAL_INVARIANT_PASSED` flags (unless `INVARIANT_BREACH` or `SYSTEM_PANIC`), computes Level-1 `CRC32C`, and triggers an epoch flush when `frames_in_epoch >= CRYSTAL_EPOCH_BATCH_SIZE`.

### `crystal_record_frame_ex`
```c
int crystal_record_frame_ex(
    crystal_event_type_t event_type,
    uint32_t pc,
    uint32_t sp,
    uint32_t r0,
    uint32_t r1,
    uint8_t flags_bitmask,
    const void *payload,
    uint16_t payload_len
);
```
Records a frame with explicit CPU register values (`r0`, `r1`) and custom ALU/invariant bitmask inside a critical section (`crystal_port_enter_critical()` / `crystal_port_exit_critical()`). Returns `0` on success, or `-1` if uninitialized or already sealed.

### `crystal_check_invariant`
```c
bool crystal_check_invariant(
    bool condition,
    uint32_t pc,
    uint32_t sp,
    const void *snapshot_data,
    uint16_t snapshot_len
);
```
Evaluates a runtime safety condition. If `condition == true`, returns `true` with zero flash allocation. If `condition == false`, records a `CRYSTAL_EVENT_INVARIANT_BREACH` frame containing `snapshot_data` and **immediately seals the active Epoch** so forensic evidence is persisted before any subsequent crash.

### `crystal_seal_and_close`
```c
int crystal_seal_and_close(void);
```
Flushes remaining buffered frames into a final Epoch (`flags = 0x00`), updates the File Header counters, and appends the 16-byte `CRYS_EOF` trailer with status `CRYSTAL_EOF_STATUS_NORMAL` (`0x00000000`).

### `crystal_brownout_isr_flush`
```c
int crystal_brownout_isr_flush(void);
```
Designed for Programmable Voltage Detector (PVD) or Brownout Detector (BOD) interrupts. Flushes buffered frames into a tail Epoch marked with `INCOMPLETE_EPOCH` (`0x01`), sets `CRYSTAL_FLAG_INCOMPLETE_EPOCH` in the File Header, and appends the `CRYS_EOF` trailer with status `CRYSTAL_EOF_STATUS_BROWNOUT` (`0xDEAD0001`).

### Inspection & Export Helpers

```c
size_t crystal_dump_binary(FILE *out_stream, size_t chunk_size);
int crystal_write_to_file(const char *path);
const uint8_t *crystal_get_flash_image(size_t *out_size);
crystal_stats_t crystal_get_stats(void);
```

- `crystal_get_stats()` returns `total_frames`, `total_epochs`, `bytes_written`, `sealed`, and `brownout_flagged`.
- `crystal_get_flash_image(&len)` exposes the contiguous serialized `.crystal` buffer in RAM for UART/DMA streaming or unit verification.

---

## 3. Cryptographic & Portability Primitives

| Function | Purpose |
|---|---|
| `crystal_crc32c(data, len)` | Table-driven Castagnoli CRC32C (`0x82F63B78`) |
| `crystal_sha256(data, len, hash)` | One-shot FIPS 180-4 SHA-256 digest |
| `crystal_encode_file_header(...)` | Strict LE 64-byte header serializer |
| `crystal_encode_epoch_header(...)` | Strict LE 48-byte epoch header serializer with `header_crc32c` |
| `crystal_encode_frame_bytes(...)` | Serializes frame header + payload and writes frame `crc32c` |
| `crystal_encode_eof_trailer(...)` | Appends `"CRYS_EOF"` + status + whole-file `CRC32C` |
| `crystal_port_*()` | Hardware abstraction hooks (see [Platform Ports](./platform-ports.md)) |

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
