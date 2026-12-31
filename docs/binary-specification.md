# `.crystal` Binary Format Specification v0.1

**Status:** Normative Draft (v0.1)  
**Byte Order:** Strict Little-Endian (`LE`) for all multi-byte integer fields  
**Alignment:** Unaligned byte-packed wire format (no compiler struct padding assumed)

---

## 1. Container Layout Overview

A `.crystal` v0.1 Pure Binary stream (`FLAG_PURE_BINARY` set) consists of four sequential regions:

```text
+--------------------------------------------------+
| File Header (64 bytes, offset 0x0000..0x003F)    |
+--------------------------------------------------+
| Epoch Block #0:                                  |
|   Epoch Header (48 bytes)                        |
|   Frame #1 (32B Header + payload_len bytes)      |
|   ...                                            |
|   Frame #K (32B Header + payload_len bytes)      |
+--------------------------------------------------+
| Epoch Block #1 ... #N-1                          |
+--------------------------------------------------+
| EOF Trailer (16 bytes)                           |
+--------------------------------------------------+
```

> **Note on Web Archive Mode:** When `FLAG_PURE_BINARY` (`0x00000008`) is cleared (`0`), a `uint32_t meta_len` followed by `meta_len` UTF-8 JSON bytes precedes Epoch Block #0 for rich UI scenario portability. Embedded C99 targets always emit Pure Binary (`FLAG_PURE_BINARY = 1`).

---

## 2. File Header (64 Bytes)

| Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `0x00` | 12 | `magic` | `char[12]` | Exact ASCII `"CRYSTALNODE\0"` (`43 52 59 53 54 41 4C 4E 4F 44 45 00`) |
| `0x0C` | 2 | `version` | `uint16_t` | Format version `0x0001` (v0.1) |
| `0x0E` | 1 | `arch` | `uint8_t` | `1=ARM_CORTEX_M4`, `2=ESP32_XTENSA`, `3=RISC_V`, `4=INDUSTRIAL_PLC` |
| `0x0F` | 4 | `clock_mhz` | `uint32_t` | Core MCU clock frequency in MHz (e.g. `168`) |
| `0x13` | 8 | `start_timestamp_us` | `uint64_t` | Microsecond monotonic timestamp at recorder init |
| `0x1B` | 4 | `total_epochs` | `uint32_t` | Count of serialized Epoch Blocks |
| `0x1F` | 4 | `total_frames` | `uint32_t` | Total frame records across all epochs |
| `0x23` | 4 | `flags` | `uint32_t` | Bitmask (see Section 2.1) |
| `0x27` | 25 | `reserved` | `uint8_t[25]` | Must be zero (`0x00`) |

### 2.1 Header Flags Bitmask (`offset 0x23`)

| Bit | Constant | Value | Meaning |
|---|---|---|---|
| 0 | `CRYSTAL_FLAG_INCOMPLETE_EPOCH` | `0x00000001` | Final epoch flushed via power-loss brownout ISR |
| 1 | `CRYSTAL_FLAG_EPOCH_SHA256` | `0x00000002` | Epoch headers carry chained FIPS 180-4 SHA-256 epoch hashes |
| 2 | `CRYSTAL_FLAG_EVENT_SOURCING` | `0x00000004` | Hybrid Event Sourcing + differential payloads enabled |
| 3 | `CRYSTAL_FLAG_PURE_BINARY` | `0x00000008` | Pure binary struct stream (no embedded JSON metadata) |

---

## 3. Epoch Header (48 Bytes)

| Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `+0` | 4 | `epoch_index` | `uint32_t` | Zero-based sequential epoch index |
| `+4` | 1 | `frame_count` | `uint8_t` | Number of frames inside this epoch (`1..255`) |
| `+5` | 1 | `flags` | `uint8_t` | Bit 0 (`0x01`): `INCOMPLETE_EPOCH` (Brownout tail) |
| `+6` | 4 | `start_frame_id` | `uint32_t` | `frame_id` of first frame in this epoch |
| `+10` | 32 | `merkle_root` | `uint8_t[32]` | Chained SHA-256 digest (Section 3.1) |
| `+42` | 4 | `header_crc32c` | `uint32_t` | Castagnoli CRC32C over bytes `+0..41` (42 bytes) |
| `+46` | 2 | `reserved` | `uint8_t[2]` | Zero (`0x0000`) |

### 3.1 Chained `SHA-256` Epoch Hash Formula (Legacy Field Name: `merkle_root`)

> **Terminology note:** In v0.1, this construction is a **sequential chained `SHA-256` epoch hash**, **not** a classical binary Merkle tree, and it is **unkeyed/unsigned** (it detects accidental corruption or partial edits, not origin authentication or an adversary who rewrites data and recomputes the chain). Field names `merkle_root` and `parent_merkle` are kept verbatim for v0.1 compatibility.

Before Epoch `#0`, `parent_merkle[32]` is initialized to 32 zero bytes (`0x00`). For each Epoch:

```text
merkle_root = SHA256(
    parent_merkle[32]         ||
    epoch_index_le[4]         ||
    frame_count[1]            ||
    frame_0_wire_bytes[...]   ||
    ...                       ||
    frame_{K-1}_wire_bytes[...]
)
```

After sealing, `parent_merkle` is updated to `merkle_root`. Modifying any frame bit or reordering epochs breaks every subsequent chained epoch hash unless recomputed across the affected suffix of the recording.

---

## 4. Frame Record (`32 + payload_len` Bytes)

| Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `+0` | 4 | `frame_id` | `uint32_t` | Monotonic 1-based frame counter |
| `+4` | 4 | `timestamp_us` | `uint32_t` | Microseconds since boot / init |
| `+8` | 1 | `event_type` | `uint8_t` | Enum `1..10` (`BOOT_INIT` .. `SYSTEM_PANIC`) |
| `+9` | 4 | `pc` | `uint32_t` | Program Counter register |
| `+13` | 4 | `sp` | `uint32_t` | Stack Pointer register |
| `+17` | 4 | `r0` | `uint32_t` | General-purpose register R0 / sampled value preview |
| `+21` | 4 | `r1` | `uint32_t` | General-purpose register R1 / auxiliary word |
| `+25` | 1 | `flags_bitmask` | `uint8_t` | Bit 0=Z, 1=C, 2=N, 3=V, 4=IE, 5=`INVARIANT_PASSED` |
| `+26` | 4 | `crc32c` | `uint32_t` | Castagnoli CRC32C (Section 4.1) |
| `+30` | 2 | `payload_len` | `uint16_t` | Variable payload length in bytes (`0..32` default) |
| `+32` | `payload_len` | `payload` | `uint8_t[]` | Captured little-endian variable / sensor / delta bytes |

### 4.1 Per-Frame Castagnoli `CRC32C` Formula

Using Castagnoli polynomial `0x82F63B78` (initial XOR `0xFFFFFFFF`, final XOR `0xFFFFFFFF`), CRC32C covers all frame bytes **excluding** the 4-byte `crc32c` field itself (`+26..29`):

```text
frame_crc32c = CRC32C( frame_bytes[0..25] || frame_bytes[30 .. 31 + payload_len] )
```

---

## 5. EOF Trailer (16 Bytes)

| Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `+0` | 8 | `eof_magic` | `char[8]` | Exact ASCII `"CRYS_EOF"` |
| `+8` | 4 | `eof_status` | `uint32_t` | `0x00000000` (`NORMAL_EOF`) or `0xDEAD0001` (`INCOMPLETE_BROWNOUT_EOF`) |
| `+12` | 4 | `file_crc32c` | `uint32_t` | Castagnoli CRC32C over entire file prefix `bytes[0 .. eof_offset + 11]` |

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
