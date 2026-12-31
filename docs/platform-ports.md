# Platform Ports (POSIX, ESP32, STM32)

Crystal Node isolates all hardware-specific timing, critical sections, and non-volatile flash access behind 7 functions declared in `crystal_node/include/crystal_node.h` and routed through `crystal_node/src/crystal_port.c`.

---

## 1. Hardware Abstraction Contract

Every platform port must implement:

```c
uint64_t crystal_port_timestamp_us(void);
void     crystal_port_enter_critical(void);
void     crystal_port_exit_critical(void);
int      crystal_port_flash_erase_region(uint32_t offset, size_t len);
int      crystal_port_flash_program(uint32_t offset, const uint8_t *data, size_t len);
int      crystal_port_flash_read(uint32_t offset, uint8_t *out_data, size_t len);
void     crystal_port_set_clock_hz(uint32_t clock_hz); /* handled in crystal_port.c */
```

---

## 2. Port Implementations

### A. POSIX Host Port (`port/posix_port.c`) — **Verified in CI**

Used when neither `ESP_PLATFORM` nor `USE_HAL_DRIVER` is defined.
- **Timestamp:** `clock_gettime(CLOCK_MONOTONIC)` normalized to microseconds since `crystal_init()`.
- **Critical Section:** Reentrant depth counter (`g_critical_depth`) for single-process deterministic tests.
- **Flash Backing:** Static 64 KB SRAM array (`g_host_flash_backing[CRYSTAL_FLASH_BUFFER_BYTES]`), erased to `0xFF`.

Compile and run tests locally:
```bash
make -C crystal_node clean test example
```

### B. ESP32 / ESP-IDF Port (`port/esp32_port.c`) — **API-Aligned (Hardware Bench Pending)**

Activated automatically when building inside ESP-IDF (`-DESP_PLATFORM`).
- **Timestamp:** `(uint64_t)esp_timer_get_time()`.
- **Critical Section:** FreeRTOS spinlock (`portENTER_CRITICAL(&g_crystal_spinlock)` / `portEXIT_CRITICAL`).
- **Flash Partition:** Searches `esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "crystal_log")`.

Add a custom data partition entry to your ESP-IDF `partitions.csv`:
```csv
crystal_log, data, spiffs, , 64K,
```

### C. STM32 HAL Port (`port/stm32_port.c`) — **API-Aligned (Hardware Bench Pending)**

Activated when STM32Cube HAL defines `USE_HAL_DRIVER` (Cortex-M4 / M7).
- **Timestamp:** ARM CoreDebug `DWT->CYCCNT` divided by `clock_hz / 1000000u`.
- **Critical Section:** Saves and masks `PRIMASK` via `__get_PRIMASK()` / `__disable_irq()` and restores via `__set_PRIMASK()`.
- **Flash Program:** Unlocks `HAL_FLASH`, programs 32-bit aligned words (`FLASH_TYPEPROGRAM_WORD`), and locks flash on completion.

> **Important STM32 Flash Note:** `crystal_node.c` updates the 64-byte File Header at offset `0x0000` upon epoch flush. On bare STM32 internal flash where bits only clear (`1 -> 0`) without a sector erase, store the 64-byte File Header in Backup SRAM (`BKPSRAM`) during runtime or allocate sector 0 exclusively as scratch before sealing (see [Limitations](./limitations.md)).

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
