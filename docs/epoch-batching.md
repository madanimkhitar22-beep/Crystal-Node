# 3-Tier Epoch Batching & Cryptographic Integrity

Running `SHA-256` on every microcontroller control-loop frame would consume thousands of CPU cycles per sample and starve deterministic real-time tasks. **Crystal Node** solves this through **3-Tier Epoch Batching**.

---

## 1. The Three Verification Tiers

| Tier | Scope | Algorithm | Cost @ 168 MHz Cortex-M4 | Trigger |
|---|---|---|---|---|
| **Level 1** | Single Frame (`32B + payload`) | Castagnoli `CRC32C` (`0x82F63B78`) | ~10 hardware cycles (~60 ns) | Every `crystal_record_frame()` |
| **Level 2** | Epoch Batch (default `64` frames) | Chained `FIPS 180-4 SHA-256` Epoch Hash | ~45 µs once per 64 frames | Buffer reaches `64` frames or Invariant Breach |
| **Level 3** | Entire `.crystal` File | `CRYS_EOF` Whole-File `CRC32C` | Single pass on close/brownout | `crystal_seal_and_close()` or `crystal_brownout_isr_flush()` |

---

## 2. Cycle Savings Calculation

Comparing naive per-frame `SHA-256` against 64-frame Epoch Batching at `168 MHz`:

- **Naive per-frame SHA-256 (64 frames):**  
  `64 × 60 µs = 3,840.0 µs`
- **Crystal Node 3-Tier Epoch Batching (64 frames):**  
  `(64 × 0.06 µs CRC32C) + 45.0 µs SHA-256 = 48.8 µs`
- **CPU Cycle Reduction:**  
  `(3,840.0 - 48.8) / 3,840.0 = 98.7%` cycle savings (`-98.7% Cycles`)

This allows safety-critical control loops running at 1–20 kHz to maintain per-frame bit-integrity verification without missing real-time deadlines.

---

## 3. Chained `SHA-256` Epoch Linking

> *Note:* This is a **sequential chained `SHA-256` hash**, **not** a classical binary Merkle tree. The legacy field name `merkle_root` is kept for v0.1 compatibility.

Each Epoch Header embeds a 32-byte chained `SHA-256` epoch hash (legacy field `merkle_root`) computed by chaining the previous epoch's digest:

```text
Epoch #0:  H0 = SHA256( 0x00..00 || 0x00000000 || count_0 || frames_0... )
Epoch #1:  H1 = SHA256( H0       || 0x00000001 || count_1 || frames_1... )
Epoch #2:  H2 = SHA256( H1       || 0x00000002 || count_2 || frames_2... )
```

Because `H0` feeds into `H1` and `H1` feeds into `H2`:
1. Altering a single sensor value in Frame `#2` invalidates Frame `#2`'s Level-1 `CRC32C`.
2. Recomputing only Frame `#2`'s `CRC32C` still breaks Epoch `#0`'s chained hash (`H0`), which breaks `H1`, `H2`, and the `CRYS_EOF` trailer.
3. Deleting or reordering whole Epochs breaks the chain immediately unless an adversary with write access recomputes the remaining hashes and EOF checksum (see `SECURITY.md`).

---

## 4. Brownout Recovery (`INCOMPLETE_EPOCH`)

In industrial deployments, a machine failure is frequently followed milliseconds later by main power disconnection.

When a Programmable Voltage Detector (PVD) fires `crystal_brownout_isr_flush()`:
1. All un-sealed frames currently sitting in the RAM ring buffer are packed into a final Epoch with `epoch.flags = 0x01` (`INCOMPLETE_EPOCH`).
2. The File Header sets `CRYSTAL_FLAG_INCOMPLETE_EPOCH` (`0x00000001`).
3. The 16-byte trailer writes `eof_status = 0xDEAD0001`.

The forensic analyzer checks all complete preceding Epochs against their recorded chained `SHA-256` hashes while transparently surfacing the power-loss tail boundary instead of rejecting the entire capture solely because of the brownout flag.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
