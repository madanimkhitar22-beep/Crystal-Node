# System Architecture & Determinism Boundaries

Crystal Node (`العقد البلوري`) separates **high-frequency deterministic capture** on constrained embedded targets from **post-mortem cryptographic auditing and replay** on an engineering workstation.

---

## 1. Hybrid Event Sourcing + Differential Snapshots

Recording full SRAM on every control loop iteration is impossible on 64–512 KB microcontrollers. Conversely, recording only unstructured variable logs hides interrupt timing and bus corruption.

Crystal Node uses a **Hybrid Capture Model** inside `crystal_node.c`:

| Subsystem | Capture Mechanism | Wire Representation |
|---|---|---|
| **Control & Sensor Inputs** | Event Sourcing (`CRYSTAL_EVENT_SENSOR_ADC`, `COMM_BUS_RX`) | Monotonic `timestamp_us` + `event_type` + LE payload |
| **Execution Context** | Boundary CPU Snapshot | `pc`, `sp`, `r0`, `r1`, `flags_bitmask` (`Z/C/N/V/IE/INVARIANT`) |
| **Safety Assertions** | Inline Invariant Evaluator (`crystal_check_invariant`) | Immediate frame capture + synchronous Epoch seal on failure |
| **State Mutations** | Differential Snapshots (`STATE_MUTATION`, `ACTUATOR_PWM`) | Changed variable bytes only (`payload_len` up to `32` bytes default) |

---

## 2. Static Memory & Zero-Allocation Guarantee

All runtime buffers reside in static BSS memory (`crystal_recorder_state_t g_rec`) inside `crystal_node.c`:

```text
+-------------------------------------------------------------------+
| crystal_recorder_state_t (Static RAM, zero malloc/free)           |
|  +-- ring[CRYSTAL_RING_BUFFER_FRAMES]   (256 x 64B slots ~16 KB)  |
|  +-- parent_merkle[32]                  (Chained SHA-256 link)    |
|  +-- flash_write_cursor                 (Monotonic flash offset)  |
+-------------------------------------------------------------------+
         |
         |  Every CRYSTAL_EPOCH_BATCH_SIZE (64 frames)
         |  OR on invariant failure / brownout flush
         v
+-------------------------------------------------------------------+
| crystal_flash_writer.c -> crystal_port_flash_program()            |
|  +-- 64B File Header (offset 0x0000)                              |
|  +-- 48B Epoch Header + K serialized frames                       |
|  +-- 16B CRYS_EOF Trailer (Normal 0x00000000 / Brownout 0xDEAD0001|
+-------------------------------------------------------------------+
```

### Configurable Compile-Time Bounds (`crystal_node.h`)

| Macro | Default | Purpose |
|---|---|---|
| `CRYSTAL_RING_BUFFER_FRAMES` | `256u` | Circular frame buffer depth in RAM |
| `CRYSTAL_EPOCH_BATCH_SIZE` | `64u` | Frame count threshold triggering SHA-256 epoch flush |
| `CRYSTAL_MAX_PAYLOAD_BYTES` | `32u` | Maximum variable payload bytes per frame |
| `CRYSTAL_FLASH_BUFFER_BYTES` | `65536u` | Backing flash image capacity (`64 KB`) for host/RAM simulation |

---

## 3. End-to-End Pipeline (C99 Firmware -> Workstation)

```text
[Embedded Target (C99)]
  crystal_init() -> crystal_record_frame() -> crystal_check_invariant() -> crystal_seal_and_close()
         |
         v  (Strict Little-Endian Pure Binary .crystal v0.1)
[Transport: UART / SWD / Flash Partition / SD Card]
         |
         v
[Browser Workstation (TypeScript)]
  decodeCrystalBinary() -> auditCryptographicChain() -> Replay & Root-Cause Analyzer
```

1. **C99 Encoder (`crystal_binary_encoder.c`)** serializes unaligned little-endian bytes explicitly (`write_u16_le`, `write_u32_le`, `write_u64_le`) so wire output is identical across ARM Cortex-M4, Xtensa LX6 (ESP32), RISC-V, and x86_64 POSIX hosts.
2. **TypeScript Decoder (`crystalBinary.ts`)** reads the exact same byte offsets via `DataView(..., true)` and validates `magic`, `version`, per-frame `CRC32C`, Epoch `header_crc32c`, chained `SHA-256` epoch hashes (legacy field `merkle_root`), and the `CRYS_EOF` trailer.

---

## 4. Determinism Boundary

Crystal Node supports deterministic replay **across all recorded boundary events and invariant checks**:
- Every frame fixes an explicit causal ordering (`frame_id`, `timestamp_us`, `pc`, `sp`, `r0`, `r1`, `payload`).
- Uninstrumented instructions executing *between* two `crystal_record_frame()` calls are outside the capture boundary. Critical ISRs, DMA completions, and actuator writes must be instrumented explicitly at entry/exit.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
