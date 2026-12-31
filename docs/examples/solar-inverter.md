# Case Study: Grid-Tie Solar Inverter (`solar-inverter-grid-surge`)

This scenario illustrates how Crystal Node's **Compliance Shield** supports post-incident engineering analysis of liability disputes between equipment OEMs and grid operators (within the integrity limits documented in `SECURITY.md`).

---

## 1. Incident Context

- **Facility:** Al-Noor 40MW Utility Solar Substation
- **Target Controller:** `ARM_CORTEX_M4` @ `168 MHz`
- **Dispute:** After a substation switching event damaged power electronics, the utility claimed inverter firmware failed to isolate the DC link bus.

---

## 2. Recorded Flight Timeline

| Frame | Timestamp (`µs`) | Event | `DC Bus` Sensor | Safety Invariant (`<= 1000.0V`) |
|---|---|---|---|---|
| `#1` | `50,000` | `BOOT_INIT` (`mppt_grid_sync_loop`) | `780.2 V` (`50.00 Hz`) | **PASS** |
| `#2` | `50,012` | `SENSOR_ADC` (`ADC1_2_IRQHandler`) | **`1,420.5 V`** (`53.8 Hz`) | **BREACH** — Analog Watchdog `AWD1` fires in `12 µs` |
| `#3` | `50,030` | `ACTUATOR_PWM` (`igbt_gate_disable_all`) | `940.0 V` (falling) | **ISOLATED** — Contactor opened & IGBT gates disabled |

---

## 3. Forensic Verdict (`EXTERNAL_INTERFERENCE`)

1. **Isolation Latency:** Only `18 µs` elapsed between sensing the external `1,420.5V` surge (`T = 50,012 µs`) and verifying `GPIO D2 = LOW` / `IGBT PWM = DISABLED` (`T = 50,030 µs`).
2. **Integrity Consistency:** Every frame passes `CRC32C` and chained `SHA-256` epoch hash verification (note: the unkeyed v0.1 hash chain checks internal consistency and does not prove device origin or resist full rewrite and recomputation).
3. **Classification Outcome:** Primary classification is `EXTERNAL_INTERFERENCE` within the recorded boundary, indicating no captured internal invariant breach.

Explore this incident interactively in the **Replay**, **Epoch Audit**, and **Safety Shield** tabs by selecting the `ARM : inverter` preset.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
