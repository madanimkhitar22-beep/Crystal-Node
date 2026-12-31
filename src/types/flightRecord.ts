// SPDX-License-Identifier: Apache-2.0
/**
 * Crystal Node (العقد البلوري) - Core Type Definitions
 * Deterministic Embedded Flight Recorder & Forensic Tamper-Evident Engine
 */

export type ArchitectureType = 'ESP32_XTENSA' | 'ARM_CORTEX_M4' | 'RISC_V' | 'INDUSTRIAL_PLC';

export type EventType =
  | 'BOOT_INIT'
  | 'INTERRUPT_ISR'
  | 'SENSOR_ADC'
  | 'ACTUATOR_PWM'
  | 'COMM_BUS_RX'
  | 'COMM_BUS_TX'
  | 'STATE_MUTATION'
  | 'WATCHDOG_KICK'
  | 'INVARIANT_BREACH'
  | 'SYSTEM_PANIC';

export interface CpuRegisters {
  pc: string; // Program Counter (hex)
  sp: string; // Stack Pointer (hex)
  lr: string; // Link Register (hex)
  r0: string; // Argument / return
  r1: string;
  r2: string;
  r3: string;
  r4: string;
  r5: string;
  flags: {
    zero: boolean;
    carry: boolean;
    negative: boolean;
    overflow: boolean;
    interruptEnabled: boolean;
  };
}

export interface PeripheralState {
  gpio: { [pin: string]: { label: string; state: boolean; mode: 'INPUT' | 'OUTPUT' | 'PWM' } };
  sensors: { [key: string]: { name: string; value: number; unit: string; min: number; max: number; safeMax?: number } };
  actuators: { [key: string]: { name: string; state: string; value: number; unit: string } };
  busStatus: {
    protocol: 'CAN_2.0B' | 'MODBUS_RTU' | 'SPI' | 'I2C';
    lastPacket: string;
    crcValid: boolean;
  };
}

export type RootCauseCategory =
  | 'SOFTWARE_FAULT'
  | 'EXTERNAL_INTERFERENCE'
  | 'HUMAN_OPERATION'
  | 'ENVIRONMENTAL'
  | 'INDETERMINATE';

export interface EventSourceTrace {
  kind: 'ISR_TRACE' | 'DMA_TRANSFER' | 'HW_TIMER' | 'ADC_SAMPLE' | 'BUS_FRAME';
  detail: string;
  cycles: number;
  priority?: number;
}

export interface MemoryDelta {
  address: string;
  oldValueHex: string;
  newValueHex: string;
  symbol?: string;
}

export interface FlightFrame {
  frameId: number;
  timestampUs: number; // microsecond timestamp
  epochIndex?: number;
  crc32c?: string; // Level-1 lightweight frame checksum (8-char hex)
  eventType: EventType;
  eventDescription: {
    en: string;
    ar: string;
  };
  functionCall?: string;
  eventTraces?: EventSourceTrace[];
  registers: CpuRegisters;
  peripherals: PeripheralState;
  memoryDeltas: MemoryDelta[];
  invariantCheck: {
    passed: boolean;
    ruleName: string;
    expression: string;
    violationDetails?: {
      en: string;
      ar: string;
    };
  };
  prevBlockHash: string;
  blockHash: string;
  isTampered?: boolean;
  /** Present when decoded from Pure Binary C99 .crystal stream */
  binaryCrcValid?: boolean;
  rawFrameBytes?: Uint8Array;
  rawPayloadHex?: string;
}

export interface EpochBlock {
  epochIndex: number;
  startFrameId: number;
  frameCount: number;
  merkleRoot: string;
  parentEpochHash: string;
  headerCrc32c: string;
  incompleteBrownout: boolean;
  trustedTimestampUs: number;
  frames: FlightFrame[];
  merkleValid?: boolean;
  headerCrcValid?: boolean;
  /** Original 48-byte serialized epoch header when decoded from binary buffer */
  rawHeaderBytes?: Uint8Array;
}

export interface RootCauseClassification {
  primary: RootCauseCategory;
  contributing: RootCauseCategory[];
  nonNegligenceStatement: {
    en: string;
    ar: string;
  };
}

export type EofErrorCode =
  | 'EOF_MISSING'
  | 'EOF_MAGIC_INVALID'
  | 'EOF_STATUS_INVALID'
  | 'EOF_CRC_MISMATCH'
  | 'EOF_TRAILING_BYTES'
  | 'EOF_MISSING_VALIDATION'
  | 'EOF_MALFORMED_VALIDATION'
  | 'EOF_BROWNOUT_MISMATCH'
  | 'EOF_RAW_BUFFER_REQUIRED'
  | 'EOF_OFFSET_MISMATCH'
  | 'EOF_METADATA_MISMATCH';

export type EofVerificationSource = 'RAW_BYTES' | 'METADATA_ONLY' | 'SIMULATED_PRESET';
export type EofCheckStatus = 'VERIFIED' | 'FAILED' | 'NOT_CHECKED' | 'NOT_APPLICABLE';
export type IntegrityCheckStatus = 'VERIFIED' | 'FAILED' | 'NOT_VERIFIED';
export type AuditVerificationStatus = 'VERIFIED' | 'PARTIAL' | 'UNVERIFIED' | 'SIMULATED' | 'FAILED';

export interface EofValidationResult {
  present: boolean;
  magicValid: boolean;
  statusCode: number;
  statusValid: boolean;
  crcValid: boolean;
  trailingByteCount: number;
  isValid: boolean;
  mode?: 'BINARY' | 'SIMULATED_PRESET';
  verificationSource?: EofVerificationSource;
  eofOffset?: number;
  expectedCrc32c?: string;
  actualCrc32c?: string;
  errorCode?: EofErrorCode;
  reason?: {
    en: string;
    ar: string;
  };
}

export interface ScenarioIncident {
  id: string;
  title: {
    en: string;
    ar: string;
  };
  facility: {
    en: string;
    ar: string;
  };
  targetMCU: ArchitectureType;
  clockSpeedMHz: number;
  severity: 'CRITICAL' | 'HIGH' | 'WARNING';
  summary: {
    en: string;
    ar: string;
  };
  rootCause: {
    en: string;
    ar: string;
  };
  classification: RootCauseClassification;
  cPatchSnippet: string;
  frames: FlightFrame[];
  isPureBinary?: boolean;
  binaryEpochs?: EpochBlock[];
  eofCrcValid?: boolean;
  eofValidation?: EofValidationResult;
}

export type RecordingCompleteness = 'COMPLETE' | 'INCOMPLETE_BROWNOUT' | 'EMPTY' | 'INVALID';
export type AuditVerificationScope = 'PURE_BINARY' | 'WEB_ARCHIVE' | 'SIMULATED_PRESET' | 'EMPTY';

export interface TamperAuditResult {
  isValid: boolean;
  integrityValid: boolean;
  integrityCheckStatus?: IntegrityCheckStatus;
  structureValid: boolean;
  completeness: RecordingCompleteness;
  brownoutDetected: boolean;
  eofVerified: boolean;
  eofCheckStatus?: EofCheckStatus;
  headerCrcVerified: boolean;
  epochDigestVerified?: boolean;
  verificationStatus?: AuditVerificationStatus;
  verificationScope: AuditVerificationScope;
  limitations?: string[];
  tamperedFrameId: number | null;
  tamperedEpochIndex?: number | null;
  incompleteBrownoutDetected?: boolean;
  eofValidation?: EofValidationResult;
  expectedHash?: string;
  actualHash?: string;
  inspectedBlocksCount: number;
  inspectedEpochsCount?: number;
  explanation: {
    en: string;
    ar: string;
  };
}

export interface DiagnosticChallenge {
  id: string;
  incidentTitle: string;
  incidentDescription: string;
  targetMcu: string;
  scenarioId: string;
  options: {
    id: string;
    hypothesis: string;
    isCorrect: boolean;
    explanation: string;
  }[];
}
