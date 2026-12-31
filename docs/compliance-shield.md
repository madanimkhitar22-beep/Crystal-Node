# Compliance Shield & Non-Negligence Evidence Review

In safety-critical deployments, documenting **what firmware did** during an external disturbance is often just as valuable as finding a software bug. Crystal Node provides a tamper-evident integrity trail (unkeyed `CRC32C` and chained `SHA-256` epoch hash) designed to support post-incident engineering reviews, warranty disputes, and functional-safety evidence packages within the limits documented in [`SECURITY.md`](../SECURITY.md).

---

## 1. The Non-Negligence Evidence Workflow

Consider an industrial utility inverter damaged during a grid transient:
- **Without Crystal Node:** Only charred power electronics and volatile RAM remain. The utility blames "faulty inverter firmware"; the OEM has no microsecond trace of reaction latency.
- **With Crystal Node:** The flash partition preserves chained `SHA-256` epochs containing:
  1. Nominal operation frames (`780.2V` DC bus, `50.00 Hz`).
  2. The external transient frame (`1,420.5V` DC bus spike at `T = 50,012 µs`).
  3. The protective actuator frame (`igbt_gate_disable_all()`, `contactor_emergency_open()` completed at `T = 50,030 µs`, latency = `18 µs`).
  4. Consistent `CRC32C` + chained `SHA-256` epoch hash verification (detects accidental corruption or partial edits; does **not** authenticate recording origin or prevent full rewrite and recomputation).

---

## 2. Functional Safety Alignment (Reference Mapping)

> **Disclaimer:** Crystal Node v0.1 is an open specification and C99 SDK; adopting it does **not** automatically certify a product under IEC 61508 or ISO 26262 without full system-level safety validation by an accredited assessor.

| Standard Concept | How Crystal Node Supports Evidence Generation |
|---|---|
| **IEC 61508 (Industrial Safety)** | Captures deterministic safety invariant checks (`crystal_check_invariant`), failure timestamps, and defensive isolation actions in tamper-evident non-volatile storage. |
| **ISO 26262 (Automotive / Motion)** | Records bounded-overhead diagnostic frames (`PC`, `SP`, bus CRC flags, brownout status) suitable for post-event fault tree reconstruction. |
| **Warranty & Insurance Forensics** | Helps distinguish `EXTERNAL_INTERFERENCE` and `HUMAN_OPERATION` from `SOFTWARE_FAULT` using unkeyed chained `SHA-256` epoch hash lineage (not digitally signed; see `SECURITY.md`). |

---

## 3. Integrity Chain Properties (Within v0.1 Limits)

To support engineering reviews, a `.crystal` archive exported to a third-party auditor is designed to provide:
1. **Self-Contained Verification:** Auditors do not need proprietary cloud access; the 64B header, 48B epoch headers, raw frame bytes, and 16B `CRYS_EOF` trailer can be verified locally against each other.
2. **Bit-Level Sensitivity:** Flipping a single bit in any register, timestamp, or sensor payload breaks both Level-1 `CRC32C` and Level-2 chained `SHA-256` epoch continuity unless the affected checksums and subsequent chain hashes are recomputed.
3. **Explicit Shutdown Status Marker:** Normal shutdown vs. emergency brownout flush is explicitly encoded in `eof_status` (`0x00000000` vs. `0xDEAD0001`). This detects accidental truncation, though an attacker with write access can still rewrite both content and EOF trailer checksums (see `SECURITY.md`).

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
