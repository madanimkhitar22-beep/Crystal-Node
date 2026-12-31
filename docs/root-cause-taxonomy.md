# Root-Cause Taxonomy (5-Category Forensic Matrix)

When an industrial machine trips or suffers hardware damage, vendors, operators, and insurers often fall into finger-pointing because plaintext logs lack causal proof. Crystal Node classifies every analyzed incident using a strict **5-Category Root-Cause Taxonomy**.

---

## 1. Classification Categories

| Code | Meaning | Typical Evidence Pattern in `.crystal` |
|---|---|---|
| `SOFTWARE_FAULT` | Firmware logic bug, priority inversion, race condition, or missed CRC check | Valid sensor inputs paired with delayed/missing actuator write, mutex race (`R0=0`), or NVIC preemption |
| `EXTERNAL_INTERFERENCE` | Grid power surge, spot-welder EMI burst, or fieldbus corruption outside MCU control | Sudden external ADC/bus spike (`crcValid=false` or voltage overshoot) followed by rapid compliant firmware trip |
| `HUMAN_OPERATION` | Manual override, SCADA setpoint change, or maintenance lockout interaction | `COMM_BUS_RX` / `STATE_MUTATION` setpoint command immediately preceding abnormal state transition |
| `ENVIRONMENTAL` | Over-temperature ambient drift, coolant loss, or mechanical limit wear | Gradual thermal/pressure climb with nominal firmware control loop response |
| `INDETERMINATE` | Evidence truncated prior to fault boundary (e.g., power lost mid-boot before epoch seal) | `INCOMPLETE_EPOCH` without an invariant breach or complete causal chain |

---

## 2. How Primary vs. Contributing Causes Work

Every `ScenarioIncident` separates the **Primary Root Cause** from **Contributing Factors**:

- **Turbine Safety Valve (`steam-turbine-priority-inversion`):**  
  - *Primary:* `SOFTWARE_FAULT` (`NVIC_SetPriority(EXTI4_IRQn, 0x0F)` caused UART TX to preempt the emergency relief valve ISR).  
  - *Contributing:* `ENVIRONMENTAL` (steam pressure climb above 850 PSI).
- **Chemical Reactor Coolant (`chemical-reactor-mutex-race`):**  
  - *Primary:* `SOFTWARE_FAULT` (unlocked shared `target_pump_duty` between ESP32 Core 0 and Core 1).  
  - *Contributing:* `HUMAN_OPERATION` (manual SCADA setpoint update triggered the concurrent write race).
- **Robotic Gantry (`robotic-gantry-can-crc`):**  
  - *Primary:* `EXTERNAL_INTERFERENCE` (spot-welder EMI corrupted CAN bit 5).  
  - *Contributing:* `SOFTWARE_FAULT` (`=` assignment typo instead of `==` bypassed CRC rejection).
- **Grid-Tie Solar Inverter (`solar-inverter-grid-surge`):**  
  - *Primary:* `EXTERNAL_INTERFERENCE` (external 1,420V substation surge).  
  - *Contributing:* `ENVIRONMENTAL` — **Zero internal software fault detected** (Firmware isolated IGBT gates in `18 µs`).

---

## 3. Pure Binary `.crystal` Classification

When loading a raw C99 `.crystal` file directly from hardware (such as `turbine_valve_capture.crystal`):
- If any frame carries `CRYSTAL_EVENT_INVARIANT_BREACH` or `CRYSTAL_EVENT_SYSTEM_PANIC`, the analyzer flags the capture and highlights the exact violating frame ID, microsecond timestamp, `PC`/`SP`, and payload hex snapshot.
- If all invariants pass and an `INCOMPLETE_EPOCH` brownout flag is present, the analyzer records the power-loss boundary explicitly without mislabeling it as firmware negligence.

---

`SPDX-License-Identifier: CC-BY-4.0` — This documentation is licensed under Creative Commons Attribution 4.0 International (`LICENSES/CC-BY-4.0.txt`).
