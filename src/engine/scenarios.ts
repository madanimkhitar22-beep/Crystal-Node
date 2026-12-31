// SPDX-License-Identifier: Apache-2.0
/**
 * Crystal Node - Industrial Incident Scenarios
 * Grounded in real embedded systems architecture (STM32, ESP32, RISC-V)
 */

import { ScenarioIncident, FlightFrame, EventSourceTrace } from '../types/flightRecord';
import { computeFrameCrc32c, computeFramePayloadHash } from './crypto';

function synthesizeEventTraces(raw: Omit<FlightFrame, 'prevBlockHash' | 'blockHash' | 'crc32c' | 'epochIndex'>): EventSourceTrace[] {
  if (raw.eventTraces && raw.eventTraces.length > 0) return raw.eventTraces;
  const traces: EventSourceTrace[] = [
    { kind: 'HW_TIMER', detail: `DWT_CYCCNT @ ${raw.timestampUs}µs`, cycles: 12 },
  ];
  if (raw.eventType === 'INTERRUPT_ISR' || raw.eventType === 'INVARIANT_BREACH') {
    traces.push({ kind: 'ISR_TRACE', detail: `IRQ Entry -> ${raw.functionCall || 'ISR'}`, cycles: 148, priority: raw.eventType === 'INTERRUPT_ISR' ? 15 : 0 });
  } else if (raw.eventType === 'SENSOR_ADC') {
    traces.push({ kind: 'DMA_TRANSFER', detail: 'DMA1_Stream0 -> 0x20000100 (16B)', cycles: 42 });
    traces.push({ kind: 'ADC_SAMPLE', detail: '12-bit SAR Conversion Complete', cycles: 28 });
  } else if (raw.eventType === 'COMM_BUS_RX' || raw.eventType === 'COMM_BUS_TX') {
    traces.push({ kind: 'BUS_FRAME', detail: `${raw.peripherals.busStatus.protocol} RX/TX`, cycles: 210 });
  } else {
    traces.push({ kind: 'ADC_SAMPLE', detail: 'Background Watchdog & Sensor Poll', cycles: 34 });
  }
  return traces;
}

// Helper to seal a series of frames into a continuous CRC32C + Epoch Merkle chain
function sealFramesChain(
  rawFrames: Omit<FlightFrame, 'prevBlockHash' | 'blockHash' | 'crc32c' | 'epochIndex'>[],
  epochSize = 3
): FlightFrame[] {
  const sealed: FlightFrame[] = [];
  let prevHash = '0000000000000000000000000000000000000000000000000000000000000000';

  rawFrames.forEach((raw, idx) => {
    const withTraces = {
      ...raw,
      eventTraces: synthesizeEventTraces(raw),
      prevBlockHash: prevHash,
    };
    const crc32c = computeFrameCrc32c(withTraces);
    const blockHash = computeFramePayloadHash(withTraces);
    const finalFrame: FlightFrame = {
      ...withTraces,
      epochIndex: Math.floor(idx / epochSize),
      crc32c,
      blockHash,
    };
    sealed.push(finalFrame);
    prevHash = blockHash;
  });

  return sealed;
}

// -------------------------------------------------------------
// Scenario 1: Turbine Overpressure (STM32 Priority Inversion)
// -------------------------------------------------------------
const scenario1FramesRaw: Omit<FlightFrame, 'prevBlockHash' | 'blockHash'>[] = [
  {
    frameId: 1,
    timestampUs: 104200,
    eventType: 'BOOT_INIT',
    eventDescription: {
      en: 'System nominal: Core clock 168MHz. Safety monitor active.',
      ar: 'النظام في حالة اسمية: تردد المعالج 168 ميجاهرتز. مراقب الأمان نشط.',
    },
    functionCall: 'main() -> sys_init()',
    registers: {
      pc: '0x080011A4',
      sp: '0x2001FFC0',
      lr: '0x08000412',
      r0: '0x00000000',
      r1: '0x080032F0',
      r2: '0x00000001',
      r3: '0x20000100',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: true, carry: false, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pinA0: { label: 'Pressure Sensor ADC', state: true, mode: 'INPUT' },
        pinB4: { label: 'Emergency Relief Valve Solenoid', state: false, mode: 'OUTPUT' },
        pinC13: { label: 'Main Steam Throttle', state: true, mode: 'OUTPUT' },
      },
      sensors: {
        pressure: { name: 'Steam Chamber Pressure', value: 720.5, unit: 'PSI', min: 0, max: 1200, safeMax: 850 },
        temperature: { name: 'Exhaust Temp', value: 312.4, unit: '°C', min: 0, max: 600, safeMax: 450 },
      },
      actuators: {
        reliefValve: { name: 'Emergency Bleed Valve', state: 'CLOSED', value: 0, unit: '%' },
        throttle: { name: 'Main Intake Gate', state: 'OPEN', value: 78, unit: '%' },
      },
      busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x01 0x03 0x00 0x10', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x20000100', oldValueHex: '0x0000', newValueHex: '0x02D0', symbol: 'chamber_pressure_raw' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'TURBINE_PRESSURE_MAX_850',
      expression: 'sensors.pressure <= 850.0',
    },
  },
  {
    frameId: 2,
    timestampUs: 108450,
    eventType: 'SENSOR_ADC',
    eventDescription: {
      en: 'ADC read cycle: Rapid pressure climb detected (795 PSI).',
      ar: 'دورة قراءة محول الإشارة (ADC): رصد ارتفاع سريع في الضغط (795 رطل/بوصة²).',
    },
    functionCall: 'adc_read_channel(CH1_PRESSURE)',
    registers: {
      pc: '0x080018BC',
      sp: '0x2001FFB4',
      lr: '0x080011DC',
      r0: '0x0000031B',
      r1: '0x4446C000',
      r2: '0x00000001',
      r3: '0x20000100',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: false, carry: true, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pinA0: { label: 'Pressure Sensor ADC', state: true, mode: 'INPUT' },
        pinB4: { label: 'Emergency Relief Valve Solenoid', state: false, mode: 'OUTPUT' },
        pinC13: { label: 'Main Steam Throttle', state: true, mode: 'OUTPUT' },
      },
      sensors: {
        pressure: { name: 'Steam Chamber Pressure', value: 795.0, unit: 'PSI', min: 0, max: 1200, safeMax: 850 },
        temperature: { name: 'Exhaust Temp', value: 318.2, unit: '°C', min: 0, max: 600, safeMax: 450 },
      },
      actuators: {
        reliefValve: { name: 'Emergency Bleed Valve', state: 'CLOSED', value: 0, unit: '%' },
        throttle: { name: 'Main Intake Gate', state: 'OPEN', value: 78, unit: '%' },
      },
      busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x01 0x03 0x00 0x12', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x20000100', oldValueHex: '0x02D0', newValueHex: '0x031B', symbol: 'chamber_pressure_raw' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'TURBINE_PRESSURE_MAX_850',
      expression: 'sensors.pressure <= 850.0',
    },
  },
  {
    frameId: 3,
    timestampUs: 112100,
    eventType: 'COMM_BUS_TX',
    eventDescription: {
      en: 'Low-priority telemetry task enters critical section, locking bus.',
      ar: 'مهمة إرسال القياسات منخفضة الأولوية تدخل المنطقة الحرجة وتحتجز الناقل.',
    },
    functionCall: 'modbus_flush_tx_buffer()',
    registers: {
      pc: '0x08004210',
      sp: '0x2001FFA0',
      lr: '0x080018E0',
      r0: '0x20005400',
      r1: '0x00000080',
      r2: '0x00000000',
      r3: '0x40004400',
      r4: '0x00000001',
      r5: '0x00000000',
      flags: { zero: false, carry: false, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pinA0: { label: 'Pressure Sensor ADC', state: true, mode: 'INPUT' },
        pinB4: { label: 'Emergency Relief Valve Solenoid', state: false, mode: 'OUTPUT' },
        pinC13: { label: 'Main Steam Throttle', state: true, mode: 'OUTPUT' },
      },
      sensors: {
        pressure: { name: 'Steam Chamber Pressure', value: 835.2, unit: 'PSI', min: 0, max: 1200, safeMax: 850 },
        temperature: { name: 'Exhaust Temp', value: 325.0, unit: '°C', min: 0, max: 600, safeMax: 450 },
      },
      actuators: {
        reliefValve: { name: 'Emergency Bleed Valve', state: 'CLOSED', value: 0, unit: '%' },
        throttle: { name: 'Main Intake Gate', state: 'OPEN', value: 78, unit: '%' },
      },
      busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x01 0x10 0x00 0x01 0x00 0x04', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x20000104', oldValueHex: '0x00', newValueHex: '0x01', symbol: 'tx_busy_flag' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'TURBINE_PRESSURE_MAX_850',
      expression: 'sensors.pressure <= 850.0',
    },
  },
  {
    frameId: 4,
    timestampUs: 115200,
    eventType: 'INTERRUPT_ISR',
    eventDescription: {
      en: 'Pressure hits 862 PSI! Hardware comparator raises EXTI4 interrupt for emergency valve.',
      ar: 'الضغط يتجاوز 862 رطل/بوصة²! المقارن العتادي يطلق مقاطعة EXTI4 لصمام الطوارئ.',
    },
    functionCall: 'EXTI4_IRQHandler()',
    registers: {
      pc: '0x080005C0',
      sp: '0x2001FF68',
      lr: '0xFFFFFFF9',
      r0: '0x00000010',
      r1: '0x40010400',
      r2: '0x0000035E',
      r3: '0x00000000',
      r4: '0x00000001',
      r5: '0x00000000',
      flags: { zero: false, carry: false, negative: false, overflow: false, interruptEnabled: false },
    },
    peripherals: {
      gpio: {
        pinA0: { label: 'Pressure Sensor ADC', state: true, mode: 'INPUT' },
        pinB4: { label: 'Emergency Relief Valve Solenoid', state: false, mode: 'OUTPUT' },
        pinC13: { label: 'Main Steam Throttle', state: true, mode: 'OUTPUT' },
      },
      sensors: {
        pressure: { name: 'Steam Chamber Pressure', value: 862.0, unit: 'PSI', min: 0, max: 1200, safeMax: 850 },
        temperature: { name: 'Exhaust Temp', value: 330.4, unit: '°C', min: 0, max: 600, safeMax: 450 },
      },
      actuators: {
        reliefValve: { name: 'Emergency Bleed Valve', state: 'PENDING_TRIGGER', value: 0, unit: '%' },
        throttle: { name: 'Main Intake Gate', state: 'OPEN', value: 78, unit: '%' },
      },
      busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x01 0x10 (BUSY)', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x20000120', oldValueHex: '0x00', newValueHex: '0x01', symbol: 'valve_isr_pending' },
    ],
    invariantCheck: {
      passed: false,
      ruleName: 'TURBINE_PRESSURE_MAX_850',
      expression: 'sensors.pressure <= 850.0',
      violationDetails: {
        en: 'Pressure 862.0 PSI exceeded safety ceiling (850.0 PSI). Relief valve not yet opened.',
        ar: 'الضغط (862.0 رطل/بوصة²) تجاوز الحد الأقصى للأمان (850.0). صمام التنفيس لم يفتح بعد.',
      },
    },
  },
  {
    frameId: 5,
    timestampUs: 118800,
    eventType: 'INVARIANT_BREACH',
    eventDescription: {
      en: 'Priority Inversion Bug: EXTI4 ISR is preempted by UART TX interrupt due to flawed NVIC priority configuration.',
      ar: 'خلل انعكاس الأولوية: تم تعليق مقاطعة صمام الأمان لصالح مقاطعة UART بسبب ترتيب خاطئ في أولويات NVIC.',
    },
    functionCall: 'USART1_IRQHandler() [PREEMPTION CONFLICT]',
    registers: {
      pc: '0x080007A0',
      sp: '0x2001FF40',
      lr: '0xFFFFFFF1',
      r0: '0x40013800',
      r1: '0x000000F0',
      r2: '0x0000035E',
      r3: '0x00000001',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: true, carry: false, negative: false, overflow: false, interruptEnabled: false },
    },
    peripherals: {
      gpio: {
        pinA0: { label: 'Pressure Sensor ADC', state: true, mode: 'INPUT' },
        pinB4: { label: 'Emergency Relief Valve Solenoid', state: false, mode: 'OUTPUT' }, // Still closed!
        pinC13: { label: 'Main Steam Throttle', state: true, mode: 'OUTPUT' },
      },
      sensors: {
        pressure: { name: 'Steam Chamber Pressure', value: 914.8, unit: 'PSI', min: 0, max: 1200, safeMax: 850 },
        temperature: { name: 'Exhaust Temp', value: 348.6, unit: '°C', min: 0, max: 600, safeMax: 450 },
      },
      actuators: {
        reliefValve: { name: 'Emergency Bleed Valve', state: 'STALLED_IN_QUEUE', value: 0, unit: '%' },
        throttle: { name: 'Main Intake Gate', state: 'OPEN', value: 78, unit: '%' },
      },
      busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x01 0x10 0xAA 0xBB', crcValid: true },
    },
    memoryDeltas: [
      { address: '0xE000E400', oldValueHex: '0x00', newValueHex: '0x40', symbol: 'NVIC_IPR_EXTI4 (LOW_PRIO)' },
    ],
    invariantCheck: {
      passed: false,
      ruleName: 'TURBINE_PRESSURE_MAX_850',
      expression: 'sensors.pressure <= 850.0',
      violationDetails: {
        en: 'Pressure surged to 914.8 PSI! Bleed valve solenoid unactuated due to NVIC deadlock.',
        ar: 'الضغط ارتفع لـ 914.8 رطل/بوصة²! صمام الأمان محجوب بسبب قفل أولويات المقاطعات.',
      },
    },
  },
  {
    frameId: 6,
    timestampUs: 122400,
    eventType: 'SYSTEM_PANIC',
    eventDescription: {
      en: 'Watchdog timer trip! Chamber pressure 952 PSI triggers emergency hard trip.',
      ar: 'انطلاق مؤقت الحراسة (Watchdog)! ضغط الغرفة 952 رطل/بوصة² يفرض إيقافاً اضطرارياً.',
    },
    functionCall: 'HardFault_Handler() -> emergency_trip()',
    registers: {
      pc: '0x08000300',
      sp: '0x2001FEF0',
      lr: '0xFFFFFFF9',
      r0: '0xDEADBEEF',
      r1: '0x000003B8',
      r2: '0x00000001',
      r3: '0x40003000',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: false, carry: false, negative: true, overflow: true, interruptEnabled: false },
    },
    peripherals: {
      gpio: {
        pinA0: { label: 'Pressure Sensor ADC', state: true, mode: 'INPUT' },
        pinB4: { label: 'Emergency Relief Valve Solenoid', state: true, mode: 'OUTPUT' }, // Finally actuated
        pinC13: { label: 'Main Steam Throttle', state: false, mode: 'OUTPUT' }, // Shut off
      },
      sensors: {
        pressure: { name: 'Steam Chamber Pressure', value: 952.0, unit: 'PSI', min: 0, max: 1200, safeMax: 850 },
        temperature: { name: 'Exhaust Temp', value: 362.1, unit: '°C', min: 0, max: 600, safeMax: 450 },
      },
      actuators: {
        reliefValve: { name: 'Emergency Bleed Valve', state: 'HARD_TRIP_OPEN', value: 100, unit: '%' },
        throttle: { name: 'Main Intake Gate', state: 'TRIPPED_CLOSED', value: 0, unit: '%' },
      },
      busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0xFF 0xFF PANIC', crcValid: false },
    },
    memoryDeltas: [
      { address: '0x20000000', oldValueHex: '0x00000000', newValueHex: '0xDEADBEEF', symbol: 'crash_dump_magic' },
    ],
    invariantCheck: {
      passed: false,
      ruleName: 'TURBINE_PRESSURE_MAX_850',
      expression: 'sensors.pressure <= 850.0',
      violationDetails: {
        en: 'System Panic tripped at 952.0 PSI. Post-mortem flight recorder captured exact sequence.',
        ar: 'انطلق الإيقاف الاضطراري عند 952.0. الصندوق الأسود وثّق التسلسل الميكروثانية بميكروثانية.',
      },
    },
  },
];

// -------------------------------------------------------------
// Scenario 2: Chemical Reactor Coolant Pump (ESP32 Race Condition)
// -------------------------------------------------------------
const scenario2FramesRaw: Omit<FlightFrame, 'prevBlockHash' | 'blockHash'>[] = [
  {
    frameId: 1,
    timestampUs: 200100,
    eventType: 'BOOT_INIT',
    eventDescription: {
      en: 'ESP32 Dual-Core initialized. FreeRTOS PID coolant controller running on Core 0.',
      ar: 'تهيئة معالج ESP32 ثنائي النواة. نظام FreeRTOS يشغل متحكم التبريد على النواة 0.',
    },
    functionCall: 'app_main() -> xTaskCreatePinnedToCore()',
    registers: {
      pc: '0x400812F4',
      sp: '0x3FFE4200',
      lr: '0x40080E90',
      r0: '0x00000000',
      r1: '0x3FFE1000',
      r2: '0x00000064',
      r3: '0x3FFB5000',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: true, carry: false, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pin18: { label: 'Coolant Pump PWM Gate', state: true, mode: 'PWM' },
        pin21: { label: 'Thermal Sensor PT100 ADC', state: true, mode: 'INPUT' },
        pin22: { label: 'Emergency Nitrogen Dump', state: false, mode: 'OUTPUT' },
      },
      sensors: {
        temperature: { name: 'Reactor Core Temp', value: 74.2, unit: '°C', min: 0, max: 200, safeMax: 95 },
        flowRate: { name: 'Coolant Flow Rate', value: 145.0, unit: 'L/min', min: 0, max: 300 },
      },
      actuators: {
        pumpPwm: { name: 'Glycol Circulation Pump', state: 'NOMINAL', value: 75, unit: '%' },
        nitrogenDump: { name: 'N2 Quench Valve', state: 'STANDBY', value: 0, unit: '%' },
      },
      busStatus: { protocol: 'CAN_2.0B', lastPacket: 'ID: 0x320 DATA: [0x4A, 0x00, 0x91]', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x3FFB5004', oldValueHex: '0x00', newValueHex: '0x4B', symbol: 'target_pump_duty' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'REACTOR_TEMP_BELOW_95',
      expression: 'sensors.temperature < 95.0',
    },
  },
  {
    frameId: 2,
    timestampUs: 204300,
    eventType: 'STATE_MUTATION',
    eventDescription: {
      en: 'Core 1 Modbus task receives external setpoint adjustment command.',
      ar: 'النواة 1 عبر مهمة Modbus تستقبل أمراً خارجياً لتعديل نقطة التشغيل.',
    },
    functionCall: 'core1_network_worker()',
    registers: {
      pc: '0x400824B0',
      sp: '0x3FFE41C0',
      lr: '0x40081320',
      r0: '0x3FFB5004',
      r1: '0x00000055',
      r2: '0x00000000',
      r3: '0x00000001',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: false, carry: true, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pin18: { label: 'Coolant Pump PWM Gate', state: true, mode: 'PWM' },
        pin21: { label: 'Thermal Sensor PT100 ADC', state: true, mode: 'INPUT' },
        pin22: { label: 'Emergency Nitrogen Dump', state: false, mode: 'OUTPUT' },
      },
      sensors: {
        temperature: { name: 'Reactor Core Temp', value: 78.5, unit: '°C', min: 0, max: 200, safeMax: 95 },
        flowRate: { name: 'Coolant Flow Rate', value: 140.2, unit: 'L/min', min: 0, max: 300 },
      },
      actuators: {
        pumpPwm: { name: 'Glycol Circulation Pump', state: 'NOMINAL', value: 75, unit: '%' },
        nitrogenDump: { name: 'N2 Quench Valve', state: 'STANDBY', value: 0, unit: '%' },
      },
      busStatus: { protocol: 'CAN_2.0B', lastPacket: 'ID: 0x320 DATA: [0x50, 0x01, 0x22]', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x3FFB5004', oldValueHex: '0x4B', newValueHex: '0x00', symbol: 'target_pump_duty (UNLOCKED MUTEX RACE)' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'REACTOR_TEMP_BELOW_95',
      expression: 'sensors.temperature < 95.0',
    },
  },
  {
    frameId: 3,
    timestampUs: 208900,
    eventType: 'ACTUATOR_PWM',
    eventDescription: {
      en: 'Race Condition Corruption: Mutex omitted! Pump duty erroneously dropped to 0%. Flow halts!',
      ar: 'تلف بيانات سباق المعالجة: نسيان Mutex أدى لتصفير سرعة المضخة إلى 0%! توقف التدفق تماماً!',
    },
    functionCall: 'ledc_set_duty(LEDC_CHANNEL_0, duty=0)',
    registers: {
      pc: '0x40083110',
      sp: '0x3FFE4180',
      lr: '0x40082500',
      r0: '0x00000000', // 0 duty cycle!
      r1: '0x3FF59000',
      r2: '0x00000000',
      r3: '0x00000000',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: true, carry: false, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pin18: { label: 'Coolant Pump PWM Gate', state: false, mode: 'PWM' },
        pin21: { label: 'Thermal Sensor PT100 ADC', state: true, mode: 'INPUT' },
        pin22: { label: 'Emergency Nitrogen Dump', state: false, mode: 'OUTPUT' },
      },
      sensors: {
        temperature: { name: 'Reactor Core Temp', value: 89.1, unit: '°C', min: 0, max: 200, safeMax: 95 },
        flowRate: { name: 'Coolant Flow Rate', value: 4.5, unit: 'L/min', min: 0, max: 300 },
      },
      actuators: {
        pumpPwm: { name: 'Glycol Circulation Pump', state: 'HALTED_ERRONEOUS', value: 0, unit: '%' },
        nitrogenDump: { name: 'N2 Quench Valve', state: 'STANDBY', value: 0, unit: '%' },
      },
      busStatus: { protocol: 'CAN_2.0B', lastPacket: 'ID: 0x320 DATA: [0x00, 0x00, 0x00]', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x3FF59014', oldValueHex: '0x00000400', newValueHex: '0x00000000', symbol: 'LEDC_DUTY_REG' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'REACTOR_TEMP_BELOW_95',
      expression: 'sensors.temperature < 95.0',
    },
  },
  {
    frameId: 4,
    timestampUs: 213500,
    eventType: 'INVARIANT_BREACH',
    eventDescription: {
      en: 'Thermal runaway: Reactor core temperature spikes past 98.4°C without active circulation.',
      ar: 'تسارع حراري: درجة حرارة قلب المفاعل تقفز متجاوزة 98.4 مئوية مع انعدام دوران سائل التبريد.',
    },
    functionCall: 'pid_safety_evaluator()',
    registers: {
      pc: '0x400840A0',
      sp: '0x3FFE4100',
      lr: '0x40083140',
      r0: '0x00000062', // 98 deg
      r1: '0x0000005F', // 95 limit
      r2: '0x00000001',
      r3: '0x3FFB5100',
      r4: '0x00000001',
      r5: '0x00000000',
      flags: { zero: false, carry: true, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pin18: { label: 'Coolant Pump PWM Gate', state: false, mode: 'PWM' },
        pin21: { label: 'Thermal Sensor PT100 ADC', state: true, mode: 'INPUT' },
        pin22: { label: 'Emergency Nitrogen Dump', state: true, mode: 'OUTPUT' }, // Interlock fired
      },
      sensors: {
        temperature: { name: 'Reactor Core Temp', value: 98.4, unit: '°C', min: 0, max: 200, safeMax: 95 },
        flowRate: { name: 'Coolant Flow Rate', value: 0.0, unit: 'L/min', min: 0, max: 300 },
      },
      actuators: {
        pumpPwm: { name: 'Glycol Circulation Pump', state: 'STALLED', value: 0, unit: '%' },
        nitrogenDump: { name: 'N2 Quench Valve', state: 'EMERGENCY_VENTING', value: 100, unit: '%' },
      },
      busStatus: { protocol: 'CAN_2.0B', lastPacket: 'ID: 0x001 ALARM_HEAT', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x3FFB5100', oldValueHex: '0x00', newValueHex: '0xFF', symbol: 'thermal_interlock_fired' },
    ],
    invariantCheck: {
      passed: false,
      ruleName: 'REACTOR_TEMP_BELOW_95',
      expression: 'sensors.temperature < 95.0',
      violationDetails: {
        en: 'Temperature 98.4°C exceeded 95.0°C safety envelope! Cryogenic N2 quench activated.',
        ar: 'درجة الحرارة (98.4 مئوية) تجاوزت الحد الآمن (95.0 مئوية)! تم إطلاق تفريغ النيتروجين للطوارئ.',
      },
    },
  },
];

// -------------------------------------------------------------
// Scenario 3: Robotic Gantry Axis Controller (CAN CRC Corruption)
// -------------------------------------------------------------
const scenario3FramesRaw: Omit<FlightFrame, 'prevBlockHash' | 'blockHash'>[] = [
  {
    frameId: 1,
    timestampUs: 310000,
    eventType: 'BOOT_INIT',
    eventDescription: {
      en: 'RISC-V Motion Subsystem synchronized at 160MHz. Linear encoder calibrated.',
      ar: 'نظام التحكم الحركي RISC-V متزامن عند 160 ميجاهرتز. المشفر الخطي معاير.',
    },
    functionCall: 'motion_controller_init()',
    registers: {
      pc: '0x20000100',
      sp: '0x8000FF00',
      lr: '0x200000A0',
      r0: '0x00000000',
      r1: '0x000001A4',
      r2: '0x80001000',
      r3: '0x00000000',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: true, carry: false, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pinOpto1: { label: 'Hardware Limit Switch +X', state: false, mode: 'INPUT' },
        pinBrake: { label: 'Electromagnetic Holding Brake', state: false, mode: 'OUTPUT' },
        pinServo: { label: 'Brushless Servo Enable', state: true, mode: 'OUTPUT' },
      },
      sensors: {
        positionMm: { name: 'Gantry Axis Position', value: 420.0, unit: 'mm', min: 0, max: 1000, safeMax: 950 },
        velocityMms: { name: 'Axis Velocity', value: 250.0, unit: 'mm/s', min: 0, max: 1200 },
        motorCurrent: { name: 'Servo Phase Current', value: 3.4, unit: 'A', min: 0, max: 20 },
      },
      actuators: {
        servoDrive: { name: 'Axis 1 Servo Power', state: 'FORWARD_RUN', value: 45, unit: '%' },
        brake: { name: 'Safety Brake Solenoid', state: 'DISENGAGED', value: 0, unit: '%' },
      },
      busStatus: { protocol: 'CAN_2.0B', lastPacket: 'ID: 0x101 POS: 420mm', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x80001004', oldValueHex: '0x00000100', newValueHex: '0x000001A4', symbol: 'axis_pos_mm' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'GANTRY_SAFE_ZONE_950MM',
      expression: 'sensors.positionMm <= 950.0',
    },
  },
  {
    frameId: 2,
    timestampUs: 314200,
    eventType: 'COMM_BUS_RX',
    eventDescription: {
      en: 'Electromagnetic burst from adjacent spot-welder corrupts incoming CAN frame bit 5.',
      ar: 'شحنة كهرومغناطيسية من وحدة لحام مجاورة تتسبب في تشويه البت رقم 5 بحزمة CAN.',
    },
    functionCall: 'can_rx_interrupt_handler()',
    registers: {
      pc: '0x20000450',
      sp: '0x8000FEE0',
      lr: '0x20000120',
      r0: '0x000003FD', // Corrupted target position 1021mm instead of 520mm!
      r1: '0x000000E2', // Received checksum
      r2: '0x000000B4', // Expected checksum (Mismatch!)
      r3: '0x80002000',
      r4: '0x00000001',
      r5: '0x00000000',
      flags: { zero: false, carry: false, negative: false, overflow: false, interruptEnabled: false },
    },
    peripherals: {
      gpio: {
        pinOpto1: { label: 'Hardware Limit Switch +X', state: false, mode: 'INPUT' },
        pinBrake: { label: 'Electromagnetic Holding Brake', state: false, mode: 'OUTPUT' },
        pinServo: { label: 'Brushless Servo Enable', state: true, mode: 'OUTPUT' },
      },
      sensors: {
        positionMm: { name: 'Gantry Axis Position', value: 680.0, unit: 'mm', min: 0, max: 1000, safeMax: 950 },
        velocityMms: { name: 'Axis Velocity', value: 850.0, unit: 'mm/s', min: 0, max: 1200 },
        motorCurrent: { name: 'Servo Phase Current', value: 7.8, unit: 'A', min: 0, max: 20 },
      },
      actuators: {
        servoDrive: { name: 'Axis 1 Servo Power', state: 'ACCELERATING', value: 90, unit: '%' },
        brake: { name: 'Safety Brake Solenoid', state: 'DISENGAGED', value: 0, unit: '%' },
      },
      busStatus: { protocol: 'CAN_2.0B', lastPacket: 'ID: 0x101 BAD_CRC (0xE2!=0xB4)', crcValid: false },
    },
    memoryDeltas: [
      { address: '0x80002010', oldValueHex: '0x0208', newValueHex: '0x03FD', symbol: 'target_waypoint_mm (CORRUPTED)' },
    ],
    invariantCheck: {
      passed: true,
      ruleName: 'GANTRY_SAFE_ZONE_950MM',
      expression: 'sensors.positionMm <= 950.0',
    },
  },
  {
    frameId: 3,
    timestampUs: 319800,
    eventType: 'INVARIANT_BREACH',
    eventDescription: {
      en: 'Logic bug: Assignment `=` instead of `==` in CAN validation bypassed CRC rejection! Position breached 968mm limit.',
      ar: 'خطأ برمجي: استخدام معامل الإسناد `=` بدلاً من المقارنة `==` مرر الحزمة التالفة! المحور يخترق حد الأمان عند 968 مم.',
    },
    functionCall: 'step_interpolator_execute()',
    registers: {
      pc: '0x200008E0',
      sp: '0x8000FEA0',
      lr: '0x20000480',
      r0: '0x000003C8', // 968mm
      r1: '0x000003B6', // 950mm limit
      r2: '0x00000001',
      r3: '0x00000000',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: { zero: false, carry: true, negative: false, overflow: false, interruptEnabled: true },
    },
    peripherals: {
      gpio: {
        pinOpto1: { label: 'Hardware Limit Switch +X', state: true, mode: 'INPUT' }, // Physically tripped!
        pinBrake: { label: 'Electromagnetic Holding Brake', state: true, mode: 'OUTPUT' }, // Clamp applied
        pinServo: { label: 'Brushless Servo Enable', state: false, mode: 'OUTPUT' }, // Disabled
      },
      sensors: {
        positionMm: { name: 'Gantry Axis Position', value: 968.0, unit: 'mm', min: 0, max: 1000, safeMax: 950 },
        velocityMms: { name: 'Axis Velocity', value: 0.0, unit: 'mm/s', min: 0, max: 1200 },
        motorCurrent: { name: 'Servo Phase Current', value: 16.5, unit: 'A', min: 0, max: 20 },
      },
      actuators: {
        servoDrive: { name: 'Axis 1 Servo Power', state: 'TRIPPED', value: 0, unit: '%' },
        brake: { name: 'Safety Brake Solenoid', state: 'EMERGENCY_CLAMP', value: 100, unit: '%' },
      },
      busStatus: { protocol: 'CAN_2.0B', lastPacket: 'ID: 0x000 EMERGENCY_HALT', crcValid: true },
    },
    memoryDeltas: [
      { address: '0x80001004', oldValueHex: '0x000001A4', newValueHex: '0x000003C8', symbol: 'axis_pos_mm' },
      { address: '0x80000010', oldValueHex: '0x00', newValueHex: '0x01', symbol: 'estop_optocoupler_latched' },
    ],
    invariantCheck: {
      passed: false,
      ruleName: 'GANTRY_SAFE_ZONE_950MM',
      expression: 'sensors.positionMm <= 950.0',
      violationDetails: {
        en: 'Gantry traveled to 968.0mm, breaching 950.0mm buffer limit into physical optical barrier.',
        ar: 'تحرك الجسر إلى 968.0 مم متجاوزاً منطقة الأمان المحددة بـ 950.0 مم واصطدم بحاجز الحماية البصري.',
      },
    },
  },
];

// Pre-seal all scenarios with cryptographic SHA-256 chains
export const SCENARIOS: ScenarioIncident[] = [
  {
    id: 'steam-turbine-priority-inversion',
    title: {
      en: 'Turbine Safety Valve: ISR Priority Inversion Heisenbug',
      ar: 'صمام أمان التوربين: انعكاس أولوية المقاطعات (Heisenbug)',
    },
    facility: {
      en: 'Regional Co-generation Plant Unit 4',
      ar: 'محطة التوليد المشترك الإقليمية - الوحدة 4',
    },
    targetMCU: 'ARM_CORTEX_M4',
    clockSpeedMHz: 168,
    severity: 'CRITICAL',
    summary: {
      en: 'A high-pressure emergency relief valve failed to open on time because its hardware ISR was lower in NVIC priority than a background UART Modbus logging routine.',
      ar: 'فشل صمام تنفيس الضغط العالي في الفتح بالوقت المناسب لأن مقاطعة الأمان العتادية تم ضبطها في جدول NVIC بأولوية أقل من روتين تسجيل سجلات UART.',
    },
    rootCause: {
      en: 'NVIC_SetPriority(EXTI4_IRQn, 0x0F) assigned lowest priority to critical pressure relief, allowing non-critical telemetry stream to starve the actuator valve handler.',
      ar: 'تم تعيين أولوية EXTI4_IRQn إلى 0x0F (الأدنى) بدلاً من 0x00 (الأعلى)، مما سمح لتدفق بيانات المراقبة بتعطيل استجابة صمام التنفيس لحظة وصول الضغط لـ 862 رطل/بوصة².',
    },
    classification: {
      primary: 'SOFTWARE_FAULT',
      contributing: ['ENVIRONMENTAL'],
      nonNegligenceStatement: {
        en: 'Hardware pressure comparator and ADC operated within spec; delay was isolated to NVIC interrupt priority misconfiguration.',
        ar: 'عملت الحساسات والمقارن العتادي ضمن المواصفات القياسية؛ التأخير ناجم حصراً عن إعداد أولوية مقاطعة NVIC برمجياً.',
      },
    },
    cPatchSnippet: `// FIX: Assign Highest Priority (0x00) to Safety Valve Hardware Interrupt
NVIC_SetPriority(EXTI4_IRQn, 0x00); // Critical Emergency Actuator
NVIC_SetPriority(USART1_IRQn, 0x0E); // Non-critical Telemetry Stream
NVIC_EnableIRQ(EXTI4_IRQn);`,
    frames: sealFramesChain(scenario1FramesRaw),
  },
  {
    id: 'chemical-reactor-mutex-race',
    title: {
      en: 'Polymer Reactor Coolant: Dual-Core Mutex Race Condition',
      ar: 'تبريد مفاعل البوليمر: سباق معالجة بين النواتين (Race Condition)',
    },
    facility: {
      en: 'Specialty Chemical Synthesis Reactor 2',
      ar: 'مفاعل تصنيع البوليمرات الخاصة 2',
    },
    targetMCU: 'ESP32_XTENSA',
    clockSpeedMHz: 240,
    severity: 'HIGH',
    summary: {
      en: 'Dual-core ESP32 controller zeroed the glycol circulation pump duty cycle during remote setpoint adjustment due to missing mutex lock around shared memory.',
      ar: 'تسبب معالج ESP32 ثنائي النواة في تصفير مضخة تبريد الجليكول أثناء استقبال أمر خارجي لتحديث السرعة بسبب إغفال قفل Mutex على الذاكرة المشتركة.',
    },
    rootCause: {
      en: 'Core 1 interrupted Core 0 in the middle of a 16-bit struct write, leaving target pump duty register at 0x0000, immediately starving cooling loop.',
      ar: 'قاطعت النواة 1 كتابة النواة 0 لمتغير السرعة في منتصف العملية، مما تسبب في كتابة القيمة 0x0000 وإيقاف تدفق التبريد وارتفاع الحرارة لـ 98.4 مئوية.',
    },
    classification: {
      primary: 'SOFTWARE_FAULT',
      contributing: ['HUMAN_OPERATION'],
      nonNegligenceStatement: {
        en: 'Triggered during manual SCADA setpoint update (Human Operation) interacting with an unlocked shared memory variable between Core 0 and Core 1.',
        ar: 'وقع الحادث أثناء تعديل نقطة التشغيل يدوياً من غرفة SCADA متزامناً مع كتابة غير محمية بقفل Mutex بين النواتين.',
      },
    },
    cPatchSnippet: `// FIX: Wrap Shared Coolant State with FreeRTOS Mutex
if (xSemaphoreTake(xCoolantMutex, pdMS_TO_TICKS(5)) == pdTRUE) {
    g_reactor_state.target_pump_duty = clamped_new_duty;
    xSemaphoreGive(xCoolantMutex);
} else {
    ESP_LOGE(TAG, "Coolant state mutex lock timeout!");
}`,
    frames: sealFramesChain(scenario2FramesRaw),
  },
  {
    id: 'robotic-gantry-can-crc',
    title: {
      en: 'Robotic Axis Gantry: Spot-Welder EMI & CAN CRC Bypass',
      ar: 'محور الجسر الروبوتي: تداخل EMI وتمرير حزمة CAN تالفة',
    },
    facility: {
      en: 'Automotive Battery Cell Assembly Gantry',
      ar: 'خط تجميع خلايا بطاريات المركبات - المحور الآلي',
    },
    targetMCU: 'RISC_V',
    clockSpeedMHz: 160,
    severity: 'CRITICAL',
    summary: {
      en: 'An electromagnetic burst corrupted a CAN motion packet, and an assignment typo (= instead of ==) bypassed the CRC guard, driving the axis into the optical barrier.',
      ar: 'نبضة كهرومغناطيسية شوهت حزمة CAN، وبسبب خطأ (= بدل ==) تم تمرير الحزمة التالفة ليتجاوز المحور حاجز الأمان.',
    },
    rootCause: {
      en: 'Expression `if (rx_packet.crc = calculated_crc)` always evaluated truthy while overwriting received checksum, passing corrupted 1021mm target through filter.',
      ar: 'العبارة الشرطية قامت بإسناد القيمة وإرجاع صواب دائماً، مما ألغى ميزة كشف الخطأ العتادي وسمح بموقع غير صالح بلغ 968 مم.',
    },
    classification: {
      primary: 'EXTERNAL_INTERFERENCE',
      contributing: ['SOFTWARE_FAULT'],
      nonNegligenceStatement: {
        en: 'External spot-welder EMI burst corrupted CAN bit 5 (0xE2 != 0xB4); firmware patch enforces strict CRC rejection.',
        ar: 'تسببت نبضة كهرومغناطيسية خارجية من جهاز لحام مجاور في تشويه الحزمة؛ التحديث البرمجي يضمن رفض الحزم المشوهة فوراً.',
      },
    },
    cPatchSnippet: `// FIX: Strict Equality Comparison & Compiler Warning Flags
if (rx_packet.crc == calculated_crc) {
    apply_motion_trajectory(rx_packet.waypoint_mm);
} else {
    can_flag_transmission_anomaly(&rx_packet);
}`,
    frames: sealFramesChain(scenario3FramesRaw),
  },
  {
    id: 'solar-inverter-grid-surge',
    title: {
      en: 'Grid-Tie Inverter: External Grid Surge & Firmware Proof of Shield',
      ar: 'عاكس الطاقة الشمسية: إثبات براءة البرمجيات أمام صدمة الشبكة الكهربائية',
    },
    facility: {
      en: 'Al-Noor 40MW Utility Solar Substation',
      ar: 'محطة النور الفرعية للطاقة الشمسية - 40 ميجاواط',
    },
    targetMCU: 'ARM_CORTEX_M4',
    clockSpeedMHz: 168,
    severity: 'WARNING',
    summary: {
      en: 'Utility claimed firmware failure damaged IGBT bridge. Crystal Node flight frames prove an external 1,420V substation surge occurred and firmware isolated the relay in 18µs.',
      ar: 'ادّعت شركة التوزيع أن خللاً برمجياً أتلف العاكس. سجلات العقد البلوري تثبت وقوع صدمة جهد خارجية (1420V) وأن البرنامج فصل القاطع في 18 ميكروثانية.',
    },
    rootCause: {
      en: 'NO SOFTWARE FAULT. External utility transformer tap failure injected 1,420V DC-link transient. Firmware invariant triggered IGBT gate lock & contactor trip within 18 microseconds.',
      ar: 'لا يوجد خلل برمجي. تسبب عطل في محول الشبكة الخارجية بارتفاع مفاجئ للجهد إلى 1420 فولت؛ استجاب المراقب البرمجي وفصل التغذية خلال 18 ميكروثانية لحماية النظام.',
    },
    classification: {
      primary: 'EXTERNAL_INTERFERENCE',
      contributing: ['ENVIRONMENTAL'],
      nonNegligenceStatement: {
        en: 'PROOF OF NON-NEGLIGENCE: Firmware executed emergency isolation 18µs after external 1,420V grid transient. Zero internal logic errors detected.',
        ar: 'درع البراءة (إثبات عدم الإهمال): نفّذ البرنامج العزل الطارئ خلال 18 ميكروثانية من رصد صدمة الشبكة الخارجية (1420V) دون أي خطأ برمجي.',
      },
    },
    cPatchSnippet: `// VERIFIED COMPLIANT: Hardware Overvoltage Isolation Executed in 18us
// No firmware patch required. Evidence sealed in Epoch Merkle Root.
if (dc_bus_mv > DC_BUS_SAFE_LIMIT_MV) {
    igbt_gate_disable_all();      // Executed at T+18us
    contactor_emergency_open();   // Verified GPIO Pin D2 = HIGH
}`,
    frames: sealFramesChain([
      {
        frameId: 1,
        timestampUs: 50000,
        eventType: 'BOOT_INIT',
        eventDescription: {
          en: 'Grid-Tie Inverter synchronized at 50.00 Hz. DC Bus nominal at 780V.',
          ar: 'العاكس متزامن مع الشبكة عند 50.00 هرتز. جهد الناقل المستمر مستقر عند 780 فولت.',
        },
        functionCall: 'mppt_grid_sync_loop()',
        eventTraces: [
          { kind: 'HW_TIMER', detail: 'TIM1 PWM Sync 20kHz', cycles: 14 },
          { kind: 'ADC_SAMPLE', detail: 'DC Link Bus Voltage = 780.2V', cycles: 24 },
        ],
        registers: {
          pc: '0x08002100',
          sp: '0x2001FF00',
          lr: '0x08001900',
          r0: '0x0000030C',
          r1: '0x000003E8',
          r2: '0x00000001',
          r3: '0x40010000',
          r4: '0x00000000',
          r5: '0x00000000',
          flags: { zero: false, carry: true, negative: false, overflow: false, interruptEnabled: true },
        },
        peripherals: {
          gpio: {
            pinD2: { label: 'AC Contactor Trip Relay', state: true, mode: 'OUTPUT' },
            pinE8: { label: 'IGBT Bridge Gate Enable', state: true, mode: 'PWM' },
          },
          sensors: {
            dcBusV: { name: 'DC Link Bus Voltage', value: 780.2, unit: 'V', min: 0, max: 1600, safeMax: 1000 },
            gridHz: { name: 'Grid Frequency', value: 50.0, unit: 'Hz', min: 45, max: 55 },
          },
          actuators: {
            igbtPwm: { name: '3-Phase IGBT Inverter', state: 'GRID_LOCKED', value: 92, unit: '%' },
          },
          busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x02 0x04 BUS_OK', crcValid: true },
        },
        memoryDeltas: [
          { address: '0x20000400', oldValueHex: '0x030B', newValueHex: '0x030C', symbol: 'dc_bus_volts' },
        ],
        invariantCheck: {
          passed: true,
          ruleName: 'DC_BUS_SURGE_MAX_1000V',
          expression: 'sensors.dcBusV <= 1000.0',
        },
      },
      {
        frameId: 2,
        timestampUs: 50012,
        eventType: 'SENSOR_ADC',
        eventDescription: {
          en: 'External Substation Surge! DC Bus jumps to 1,420.5V in 12µs.',
          ar: 'صدمة كهربائية من المحطة الفرعية الخارجية! جهد الناقل يقفز إلى 1420.5 فولت خلال 12 ميكروثانية.',
        },
        functionCall: 'ADC1_2_IRQHandler()',
        eventTraces: [
          { kind: 'ISR_TRACE', detail: 'Analog Watchdog AWD1 Triggered', cycles: 16, priority: 0 },
          { kind: 'DMA_TRANSFER', detail: 'DMA2_Stream0 -> 0x20000400 (1,420V)', cycles: 22 },
        ],
        registers: {
          pc: '0x08000480',
          sp: '0x2001FEC0',
          lr: '0xFFFFFFF9',
          r0: '0x0000058C', // 1420V
          r1: '0x000003E8', // 1000V limit
          r2: '0x00000001',
          r3: '0x40012000',
          r4: '0x00000000',
          r5: '0x00000000',
          flags: { zero: false, carry: true, negative: false, overflow: false, interruptEnabled: false },
        },
        peripherals: {
          gpio: {
            pinD2: { label: 'AC Contactor Trip Relay', state: true, mode: 'OUTPUT' },
            pinE8: { label: 'IGBT Bridge Gate Enable', state: true, mode: 'PWM' },
          },
          sensors: {
            dcBusV: { name: 'DC Link Bus Voltage', value: 1420.5, unit: 'V', min: 0, max: 1600, safeMax: 1000 },
            gridHz: { name: 'Grid Frequency', value: 53.8, unit: 'Hz', min: 45, max: 55 },
          },
          actuators: {
            igbtPwm: { name: '3-Phase IGBT Inverter', state: 'SURGE_DETECTED', value: 92, unit: '%' },
          },
          busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x02 0x04 GRID_SPIKE', crcValid: true },
        },
        memoryDeltas: [
          { address: '0x20000400', oldValueHex: '0x030C', newValueHex: '0x058C', symbol: 'dc_bus_volts (EXTERNAL_SURGE)' },
        ],
        invariantCheck: {
          passed: false,
          ruleName: 'DC_BUS_SURGE_MAX_1000V',
          expression: 'sensors.dcBusV <= 1000.0',
          violationDetails: {
            en: 'External 1,420.5V transient exceeded 1,000V threshold. Emergency shutdown initiated immediately.',
            ar: 'صدمة جهد خارجية (1420.5 فولت) تجاوزت الحد الآمن. تم بدء الإغلاق الوقائي فوراً.',
          },
        },
      },
      {
        frameId: 3,
        timestampUs: 50030,
        eventType: 'ACTUATOR_PWM',
        eventDescription: {
          en: 'IGBT gates disabled and AC contactor opened in 18µs. Hardware protected!',
          ar: 'تم إيقاف بوابات IGBT وفتح القاطع الرئيسي خلال 18 ميكروثانية. تمت حماية العتاد بنجاح!',
        },
        functionCall: 'igbt_gate_disable_all() -> contactor_emergency_open()',
        eventTraces: [
          { kind: 'HW_TIMER', detail: 'Isolation Latency = 18µs', cycles: 3024 },
          { kind: 'ISR_TRACE', detail: 'Fault Latched to Backup SRAM', cycles: 48, priority: 0 },
        ],
        registers: {
          pc: '0x08000510',
          sp: '0x2001FEC0',
          lr: '0x080004A0',
          r0: '0x00000000',
          r1: '0x00000000',
          r2: '0x00000001',
          r3: '0x40020C00',
          r4: '0x00000001',
          r5: '0x00000000',
          flags: { zero: true, carry: false, negative: false, overflow: false, interruptEnabled: false },
        },
        peripherals: {
          gpio: {
            pinD2: { label: 'AC Contactor Trip Relay', state: false, mode: 'OUTPUT' },
            pinE8: { label: 'IGBT Bridge Gate Enable', state: false, mode: 'PWM' },
          },
          sensors: {
            dcBusV: { name: 'DC Link Bus Voltage', value: 940.0, unit: 'V', min: 0, max: 1600, safeMax: 1000 },
            gridHz: { name: 'Grid Frequency', value: 50.0, unit: 'Hz', min: 45, max: 55 },
          },
          actuators: {
            igbtPwm: { name: '3-Phase IGBT Inverter', state: 'SAFELY_ISOLATED', value: 0, unit: '%' },
          },
          busStatus: { protocol: 'MODBUS_RTU', lastPacket: '0x02 0x06 TRIP_SEALED', crcValid: true },
        },
        memoryDeltas: [
          { address: '0x20000410', oldValueHex: '0x00', newValueHex: '0x01', symbol: 'non_negligence_trip_latch' },
        ],
        invariantCheck: {
          passed: true,
          ruleName: 'DC_BUS_SURGE_MAX_1000V',
          expression: 'sensors.dcBusV <= 1000.0',
        },
      },
    ]),
  },
];

// Interactive Diagnostic Challenge Items (as requested in prompt section 10)
export const BUG_CHALLENGES = [
  {
    id: 'challenge-1',
    incidentTitle: 'Steam Turbine Pressure Spike Mystery',
    targetMcu: 'STM32F4 (ARM Cortex-M4)',
    scenarioId: 'steam-turbine-priority-inversion',
    incidentDescription:
      'The plant shut down with an overpressure emergency trip. Field logs were blamed on a faulty sensor, but the physical gauge confirmed pressure crossed 950 PSI. Use the flight recorder to pinpoint why the safety valve failed to open at 850 PSI.',
    options: [
      {
        id: 'opt-a',
        hypothesis: 'The emergency valve solenoid burned out physically before pressure reached 800 PSI.',
        isCorrect: false,
        explanation: 'Incorrect. The GPIO inspector shows Pin B4 was never energized until the watchdog hard trip at Frame #6.',
      },
      {
        id: 'opt-b',
        hypothesis: 'NVIC Priority Inversion: EXTI4 hardware interrupt was starved by lower-priority telemetry logging.',
        isCorrect: true,
        explanation: 'Correct! Frame #5 reveals EXTI4 was preempted by USART1_IRQHandler because its priority was set to 0x0F in NVIC_IPR.',
      },
      {
        id: 'opt-c',
        hypothesis: 'A memory leak exhausted RAM heap at address 0x2001FFC0.',
        isCorrect: false,
        explanation: 'Incorrect. Stack Pointer SP remained stable within safe limits throughout the flight frames.',
      },
      {
        id: 'opt-d',
        hypothesis: 'The ADC calibration offset was inverted in main().',
        isCorrect: false,
        explanation: 'Incorrect. Sensor raw readings aligned precisely with converted PSI figures in memory deltas.',
      },
    ],
  },
  {
    id: 'challenge-2',
    incidentTitle: 'Polymer Reactor Overheat Glitch',
    targetMcu: 'ESP32-S3 (Xtensa Dual-Core)',
    scenarioId: 'chemical-reactor-mutex-race',
    incidentDescription:
      'The glycol pump stopped completely right after a routine setpoint adjustment from the SCADA room. Plant operators suspect an external network attack or corrupted firmware flash.',
    options: [
      {
        id: 'opt-a',
        hypothesis: 'Unprotected shared memory write (Race Condition) between Core 0 and Core 1 zeroed the pump PWM register.',
        isCorrect: true,
        explanation: 'Bingo! Frame #2 and #3 show Core 1 mutated target_pump_duty without a FreeRTOS mutex lock, overwriting LEDC_DUTY to 0.',
      },
      {
        id: 'opt-b',
        hypothesis: 'Core 0 entered a watchdog hang due to floating point division by zero.',
        isCorrect: false,
        explanation: 'Incorrect. Neither PC register nor flags indicate any division trap.',
      },
      {
        id: 'opt-c',
        hypothesis: 'PT100 RTD temperature probe lost ground connection.',
        isCorrect: false,
        explanation: 'Incorrect. Pin 21 ADC readings continued to climb continuously and smoothly.',
      },
    ],
  },
];
