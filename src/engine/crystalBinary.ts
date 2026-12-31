// SPDX-License-Identifier: Apache-2.0
/**
 * Crystal Node Binary Specification v0.1 (.crystal)
 * Real Uint8Array Binary Encoder, Decoder, and Byte-Layout Inspector.
 */

import { ArchitectureType, EofValidationResult, EpochBlock, EventType, FlightFrame, ScenarioIncident } from '../types/flightRecord';
import {
  buildEpochChain,
  computePureBinaryFrameCrc32c,
  crc32c,
  sha256Bytes,
  validateBrownoutConsistency,
  verifyRawEofTrailer,
} from './crypto';

export const CRYSTAL_MAGIC = 'CRYSTALNODE\0'; // 12 bytes
export const CRYSTAL_VERSION = 0x0001;
export const CRYSTAL_FILE_HEADER_SIZE = 64;
export const CRYSTAL_EPOCH_HEADER_SIZE = 48;
export const CRYSTAL_FRAME_HEADER_SIZE = 32;
export const CRYSTAL_EOF_TRAILER_SIZE = 16;
export const CRYSTAL_EOF_MARKER = 'CRYS_EOF'; // 8 bytes
export const CRYSTAL_EOF_STATUS_NORMAL = 0x00000000;
export const CRYSTAL_EOF_STATUS_BROWNOUT = 0xdead0001;

export const FLAG_INCOMPLETE_EPOCH = 0x00000001;
export const FLAG_EPOCH_BATCHED_SHA256 = 0x00000002;
export const FLAG_HYBRID_EVENT_SOURCING = 0x00000004;
export const FLAG_PURE_BINARY = 0x00000008;

const ARCH_TO_CODE: Record<ArchitectureType, number> = {
  ARM_CORTEX_M4: 1,
  ESP32_XTENSA: 2,
  RISC_V: 3,
  INDUSTRIAL_PLC: 4,
};

const CODE_TO_ARCH: Record<number, ArchitectureType> = {
  1: 'ARM_CORTEX_M4',
  2: 'ESP32_XTENSA',
  3: 'RISC_V',
  4: 'INDUSTRIAL_PLC',
};

const EVENT_TO_CODE: Record<EventType, number> = {
  BOOT_INIT: 1,
  INTERRUPT_ISR: 2,
  SENSOR_ADC: 3,
  ACTUATOR_PWM: 4,
  COMM_BUS_RX: 5,
  COMM_BUS_TX: 6,
  STATE_MUTATION: 7,
  WATCHDOG_KICK: 8,
  INVARIANT_BREACH: 9,
  SYSTEM_PANIC: 10,
};

const CODE_TO_EVENT: Record<number, EventType> = {
  1: 'BOOT_INIT',
  2: 'INTERRUPT_ISR',
  3: 'SENSOR_ADC',
  4: 'ACTUATOR_PWM',
  5: 'COMM_BUS_RX',
  6: 'COMM_BUS_TX',
  7: 'STATE_MUTATION',
  8: 'WATCHDOG_KICK',
  9: 'INVARIANT_BREACH',
  10: 'SYSTEM_PANIC',
};

function hexToBytes32(hex: string): Uint8Array {
  const out = new Uint8Array(32);
  const clean = hex.replace(/^0x/, '').padStart(64, '0').slice(0, 64);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function parseHexUint32(hex: string): number {
  return (parseInt(hex.replace(/^0x/i, ''), 16) || 0) >>> 0;
}

function formatUint32Hex(val: number): string {
  return '0x' + (val >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

function buildHeaderHexDump(buffer: Uint8Array): string[] {
  const headerHexDump: string[] = [];
  for (let row = 0; row < CRYSTAL_FILE_HEADER_SIZE; row += 16) {
    const slice = Array.from(buffer.subarray(row, row + 16))
      .map(b => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ');
    headerHexDump.push(`0x${row.toString(16).padStart(4, '0').toUpperCase()}:  ${slice}`);
  }
  return headerHexDump;
}

export interface CrystalBinaryInspection {
  totalBytes: number;
  headerHexDump: string[];
  magic: string;
  version: string;
  arch: ArchitectureType;
  clockMHz: number;
  startTimestampUs: number;
  totalEpochs: number;
  totalFrames: number;
  isPureBinary: boolean;
  eofCrcValid: boolean;
  trailingByteCount: number;
  parsedEofOffset?: number;
  eofValidation: EofValidationResult;
  flags: {
    incompleteEpoch: boolean;
    epochBatchedSha256: boolean;
    hybridEventSourcing: boolean;
    pureBinary: boolean;
  };
  epochs: {
    epochIndex: number;
    byteOffset: number;
    frameCount: number;
    startFrameId: number;
    merkleRootHex: string;
    headerCrc32cHex: string;
    incompleteBrownout: boolean;
    merkleValid?: boolean;
    headerCrcValid?: boolean;
  }[];
  eofStatus: 'NORMAL_EOF' | 'INCOMPLETE_BROWNOUT_EOF' | 'INVALID_EOF';
}

export interface DecodedCrystalFile {
  inspection: CrystalBinaryInspection;
  scenario: ScenarioIncident;
  epochs: EpochBlock[];
}

export interface ParsedCrystalHeader {
  version: number;
  arch: ArchitectureType;
  clockMHz: number;
  startTimestampUs: number;
  totalEpochs: number;
  totalFrames: number;
  headerFlags: number;
  isPureBinary: boolean;
}

/**
 * Parses and validates the 64-byte Crystal Node v0.1 binary file header.
 */
export function parseFileHeader(buffer: Uint8Array): ParsedCrystalHeader {
  if (buffer.length < CRYSTAL_FILE_HEADER_SIZE + 16) {
    throw new Error('Invalid .crystal file: buffer smaller than minimum 64B header + 16B EOF size.');
  }
  const decoder = new TextDecoder();
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  const magicStr = decoder.decode(buffer.subarray(0, 12));
  if (magicStr !== CRYSTAL_MAGIC) {
    throw new Error(`Invalid .crystal magic header: expected CRYSTALNODE, got "${magicStr.replace(/\0/g, '')}"`);
  }

  const version = view.getUint16(12, true);
  if (version !== CRYSTAL_VERSION) {
    throw new Error(`Unsupported .crystal version: 0x${version.toString(16)}`);
  }

  const arch = CODE_TO_ARCH[view.getUint8(14)] || 'ARM_CORTEX_M4';
  const clockMHz = view.getUint32(15, true) || 168;
  const startTimestampUs = Number(view.getBigUint64(19, true));
  const totalEpochs = view.getUint32(27, true);
  const totalFrames = view.getUint32(31, true);
  const headerFlags = view.getUint32(35, true);
  const isPureBinary = (headerFlags & FLAG_PURE_BINARY) !== 0;

  return {
    version,
    arch,
    clockMHz,
    startTimestampUs,
    totalEpochs,
    totalFrames,
    headerFlags,
    isPureBinary,
  };
}

/**
 * Handles brownout / INCOMPLETE_EPOCH detection across Epoch header flags and EOF status.
 */
export function handleIncompleteEpoch(epochFlags: number, eofCode: number): boolean {
  return (epochFlags & 0x01) !== 0 || eofCode === 0xdead0001;
}

/**
 * Verifies Level-2 SHA-256 Epoch Merkle Root against serialized Pure Binary frames.
 */
export function verifyMerkleEpoch(
  epochIndex: number,
  frameCount: number,
  parentEpochHashHex: string,
  expectedMerkleRootHex: string,
  concatenatedFrameBytes: Uint8Array
): boolean {
  const merkleInput = new Uint8Array(32 + 4 + 1 + concatenatedFrameBytes.length);
  merkleInput.set(hexToBytes32(parentEpochHashHex), 0);
  const dv = new DataView(merkleInput.buffer);
  dv.setUint32(32, epochIndex, true);
  merkleInput[36] = frameCount & 0xff;
  merkleInput.set(concatenatedFrameBytes, 37);

  const computed = sha256Bytes(merkleInput);
  return computed === expectedMerkleRootHex.toLowerCase();
}

/**
 * Reconstructs a full FlightFrame from a Pure Binary C99 frame record.
 */
export function reconstructFrame(
  rawFrameBytes: Uint8Array,
  epochIndex: number,
  prevNumericValue: number | null,
  prevBlockHash: string
): { frame: FlightFrame; numericValue: number | null } {
  const view = new DataView(rawFrameBytes.buffer, rawFrameBytes.byteOffset, rawFrameBytes.byteLength);
  const frameId = view.getUint32(0, true);
  const timestampUs = view.getUint32(4, true);
  const eventType = CODE_TO_EVENT[view.getUint8(8)] || 'STATE_MUTATION';
  const pc = formatUint32Hex(view.getUint32(9, true));
  const sp = formatUint32Hex(view.getUint32(13, true));
  const r0 = formatUint32Hex(view.getUint32(17, true));
  const r1 = formatUint32Hex(view.getUint32(21, true));
  const bitmask = view.getUint8(25);
  const storedCrcHex = view.getUint32(26, true).toString(16).padStart(8, '0');
  const payloadLen = view.getUint16(30, true);
  const payloadBytes = rawFrameBytes.subarray(32, 32 + payloadLen);

  const recomputedCrc = computePureBinaryFrameCrc32c(rawFrameBytes);
  const binaryCrcValid = recomputedCrc === storedCrcHex;

  let numericValue: number | null = null;
  if (payloadBytes.length >= 2) {
    const pv = new DataView(payloadBytes.buffer, payloadBytes.byteOffset, payloadBytes.byteLength);
    numericValue = payloadBytes.length >= 4 ? pv.getUint32(0, true) : pv.getUint16(0, true);
  }

  const rawPayloadHex = payloadBytes.length > 0 ? '0x' + bytesToHex(payloadBytes).toUpperCase() : '0x0000';
  const invariantPassed =
    (bitmask & (1 << 5)) !== 0 &&
    eventType !== 'INVARIANT_BREACH' &&
    eventType !== 'SYSTEM_PANIC';

  const blockHash = sha256Bytes(rawFrameBytes);

  const sensors: FlightFrame['peripherals']['sensors'] = {};
  if (numericValue !== null && eventType !== 'ACTUATOR_PWM') {
    sensors['adc_ch0'] = {
      name: 'C99 Telemetry Payload (u16/u32)',
      value: numericValue,
      unit: 'UNITS',
      min: 0,
      max: Math.max(1000, numericValue + 100),
      safeMax: 850,
    };
  }

  const oldHex =
    prevNumericValue !== null
      ? '0x' + prevNumericValue.toString(16).toUpperCase().padStart(4, '0')
      : '0x0000';
  const newHex =
    numericValue !== null
      ? '0x' + numericValue.toString(16).toUpperCase().padStart(4, '0')
      : rawPayloadHex;

  const memoryDeltas =
    payloadLen > 0 && prevNumericValue !== numericValue
      ? [
          {
            address: '0x20001000',
            oldValueHex: oldHex,
            newValueHex: newHex,
            symbol: eventType === 'ACTUATOR_PWM' ? 'actuator_cmd' : 'captured_var',
          },
        ]
      : [];

  const frame: FlightFrame = {
    frameId,
    timestampUs,
    epochIndex,
    crc32c: storedCrcHex,
    binaryCrcValid,
    rawFrameBytes: new Uint8Array(rawFrameBytes),
    rawPayloadHex,
    eventType,
    eventDescription: {
      en: `C99 Binary Frame #${frameId} (${eventType}) · PC=${pc}${numericValue !== null ? ` · Val=${numericValue}` : ''}`,
      ar: `إطار ثنائي C99 رقم #${frameId} (${eventType}) · PC=${pc}${numericValue !== null ? ` · القيمة=${numericValue}` : ''}`,
    },
    functionCall:
      eventType === 'INVARIANT_BREACH'
        ? 'crystal_check_invariant()'
        : eventType === 'BOOT_INIT'
        ? 'crystal_init()'
        : 'crystal_record_frame()',
    eventTraces: [
      {
        kind: eventType === 'INTERRUPT_ISR' ? 'ISR_TRACE' : eventType === 'SENSOR_ADC' ? 'ADC_SAMPLE' : 'BUS_FRAME',
        detail: `Pure Binary ${rawFrameBytes.length}B (Payload ${payloadLen}B: ${rawPayloadHex})`,
        cycles: 10,
      },
    ],
    registers: {
      pc,
      sp,
      lr: '0x08001001',
      r0,
      r1,
      r2: '0x00000000',
      r3: '0x00000000',
      r4: '0x00000000',
      r5: '0x00000000',
      flags: {
        zero: (bitmask & (1 << 0)) !== 0,
        carry: (bitmask & (1 << 1)) !== 0,
        negative: (bitmask & (1 << 2)) !== 0,
        overflow: (bitmask & (1 << 3)) !== 0,
        interruptEnabled: (bitmask & (1 << 4)) !== 0,
      },
    },
    peripherals: {
      gpio: {
        PA0: { label: 'Telemetry Capture', state: true, mode: 'INPUT' },
        PB1: { label: 'Safety Trip Relay', state: !invariantPassed, mode: 'OUTPUT' },
      },
      sensors,
      actuators:
        eventType === 'ACTUATOR_PWM'
          ? {
              trip_valve: {
                name: 'Captured Actuator Output',
                state: 'ACTIVE',
                value: numericValue ?? 0,
                unit: 'RAW',
              },
            }
          : {},
      busStatus: {
        protocol: 'SPI',
        lastPacket: `${rawPayloadHex} (${rawFrameBytes.length}B)`,
        crcValid: binaryCrcValid,
      },
    },
    memoryDeltas,
    invariantCheck: {
      passed: invariantPassed,
      ruleName: 'C99_BINARY_INVARIANT',
      expression: invariantPassed ? 'crystal_check_invariant(true)' : 'crystal_check_invariant(false) -> BREACH',
      violationDetails: invariantPassed
        ? undefined
        : {
            en: `Binary invariant breach recorded at Frame #${frameId} (payload=${rawPayloadHex}).`,
            ar: `تم رصد خرق للثابت البرمجي في الإطار #${frameId} (الحمولة=${rawPayloadHex}).`,
          },
    },
    prevBlockHash,
    blockHash,
    isTampered: !binaryCrcValid,
  };

  return { frame, numericValue };
}

/**
 * Parses a single 48-byte Epoch header + its frames from Pure Binary or Web-encoded buffer.
 */
export function parseEpochBlock(
  buffer: Uint8Array,
  startOffset: number,
  prevEpochHash: string,
  prevFrameHash: string,
  prevNumericValue: number | null,
  isPureBinary: boolean
): {
  epoch: EpochBlock;
  epochInspection: CrystalBinaryInspection['epochs'][number];
  nextOffset: number;
  lastFrameHash: string;
  lastNumericValue: number | null;
} {
  if (startOffset + CRYSTAL_EPOCH_HEADER_SIZE > buffer.length) {
    throw new Error(`Truncated .crystal file: cannot read Epoch header at offset ${startOffset}.`);
  }

  const decoder = new TextDecoder();
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  const epochIndex = view.getUint32(startOffset, true);
  const frameCount = view.getUint8(startOffset + 4);
  const epochFlags = view.getUint8(startOffset + 5);
  const startFrameId = view.getUint32(startOffset + 6, true);
  const merkleRoot = bytesToHex(buffer.subarray(startOffset + 10, startOffset + 42));
  const headerCrc32c = view.getUint32(startOffset + 42, true).toString(16).padStart(8, '0');
  const incompleteBrownout = (epochFlags & 0x01) !== 0;

  let offset = startOffset + CRYSTAL_EPOCH_HEADER_SIZE;
  const epochFramesStartOffset = offset;
  const epochFrames: FlightFrame[] = [];
  let runningFrameHash = prevFrameHash;
  let runningNumericVal = prevNumericValue;

  for (let fIdx = 0; fIdx < frameCount; fIdx++) {
    if (offset + CRYSTAL_FRAME_HEADER_SIZE > buffer.length) {
      throw new Error(`Truncated .crystal file: incomplete Frame header inside Epoch #${epochIndex}.`);
    }
    const payloadLen = view.getUint16(offset + 30, true);
    const frameTotalLen = CRYSTAL_FRAME_HEADER_SIZE + payloadLen;
    if (offset + frameTotalLen > buffer.length) {
      throw new Error(`Truncated .crystal file: incomplete Frame payload inside Epoch #${epochIndex}.`);
    }

    if (isPureBinary) {
      const rawFrameSlice = buffer.subarray(offset, offset + frameTotalLen);
      const { frame, numericValue } = reconstructFrame(
        rawFrameSlice,
        epochIndex,
        runningNumericVal,
        runningFrameHash
      );
      epochFrames.push(frame);
      runningFrameHash = frame.blockHash;
      runningNumericVal = numericValue;
      offset += frameTotalLen;
    } else {
      const frameId = view.getUint32(offset, true);
      const timestampUs = view.getUint32(offset + 4, true);
      const eventType = CODE_TO_EVENT[view.getUint8(offset + 8)] || 'STATE_MUTATION';
      const pc = formatUint32Hex(view.getUint32(offset + 9, true));
      const sp = formatUint32Hex(view.getUint32(offset + 13, true));
      const r0 = formatUint32Hex(view.getUint32(offset + 17, true));
      const r1 = formatUint32Hex(view.getUint32(offset + 21, true));
      const bitmask = view.getUint8(offset + 25);
      const crc32cVal = view.getUint32(offset + 26, true).toString(16).padStart(8, '0');
      offset += CRYSTAL_FRAME_HEADER_SIZE;

      const payload = JSON.parse(decoder.decode(buffer.subarray(offset, offset + payloadLen)));
      offset += payloadLen;

      const frame: FlightFrame = {
        frameId,
        timestampUs,
        epochIndex,
        crc32c: crc32cVal,
        eventType,
        eventDescription: payload.desc,
        functionCall: payload.fn,
        eventTraces: payload.traces,
        registers: {
          pc,
          sp,
          lr: payload.lr,
          r0,
          r1,
          r2: payload.r2,
          r3: payload.r3,
          r4: payload.r4,
          r5: payload.r5,
          flags: {
            zero: (bitmask & (1 << 0)) !== 0,
            carry: (bitmask & (1 << 1)) !== 0,
            negative: (bitmask & (1 << 2)) !== 0,
            overflow: (bitmask & (1 << 3)) !== 0,
            interruptEnabled: (bitmask & (1 << 4)) !== 0,
          },
        },
        peripherals: payload.periph,
        memoryDeltas: payload.deltas,
        invariantCheck: payload.inv,
        prevBlockHash: payload.prevHash,
        blockHash: payload.blockHash,
        isTampered: payload.tampered || false,
      };
      epochFrames.push(frame);
      runningFrameHash = frame.blockHash;
    }
  }

  let headerCrcValid: boolean | undefined;
  let merkleValid: boolean | undefined;
  let rawHeaderBytes: Uint8Array | undefined;

  if (isPureBinary) {
    rawHeaderBytes = new Uint8Array(buffer.subarray(startOffset, startOffset + CRYSTAL_EPOCH_HEADER_SIZE));
    const computedHeaderCrc = crc32c(rawHeaderBytes.subarray(0, 42));
    headerCrcValid = computedHeaderCrc === headerCrc32c;
    const rawEpochFrames = buffer.subarray(epochFramesStartOffset, offset);
    merkleValid = verifyMerkleEpoch(epochIndex, frameCount, prevEpochHash, merkleRoot, rawEpochFrames);
  }

  const epoch: EpochBlock = {
    epochIndex,
    startFrameId,
    frameCount,
    merkleRoot,
    parentEpochHash: prevEpochHash,
    headerCrc32c,
    incompleteBrownout,
    trustedTimestampUs: epochFrames[epochFrames.length - 1]?.timestampUs || 0,
    frames: epochFrames,
    headerCrcValid,
    merkleValid,
    rawHeaderBytes,
  };

  return {
    epoch,
    epochInspection: {
      epochIndex,
      byteOffset: startOffset,
      frameCount,
      startFrameId,
      merkleRootHex: merkleRoot,
      headerCrc32cHex: headerCrc32c,
      incompleteBrownout,
      merkleValid,
      headerCrcValid,
    },
    nextOffset: offset,
    lastFrameHash: runningFrameHash,
    lastNumericValue: runningNumericVal,
  };
}

/**
 * Encodes a ScenarioIncident (and its frames) into a strict Crystal Node v0.1 binary buffer (.crystal).
 */
export function encodeCrystalBinary(
  scenario: ScenarioIncident,
  framesOverride?: FlightFrame[],
  options: { epochSize?: number; simulateBrownout?: boolean } = {}
): { buffer: Uint8Array; inspection: CrystalBinaryInspection } {
  const frames = framesOverride || scenario.frames;
  const epochSize = options.epochSize ?? 3;
  const simulateBrownout = Boolean(options.simulateBrownout);

  const epochs = buildEpochChain(frames, epochSize, simulateBrownout);
  const encoder = new TextEncoder();

  const encodedEpochs = epochs.map(epoch => {
    const encodedFrames = epoch.frames.map(f => {
      const compactMeta = JSON.stringify({
        desc: f.eventDescription,
        fn: f.functionCall || '',
        traces: f.eventTraces || [],
        lr: f.registers.lr,
        r2: f.registers.r2,
        r3: f.registers.r3,
        r4: f.registers.r4,
        r5: f.registers.r5,
        periph: f.peripherals,
        deltas: f.memoryDeltas,
        inv: f.invariantCheck,
        prevHash: f.prevBlockHash,
        blockHash: f.blockHash,
        tampered: Boolean(f.isTampered),
      });
      const payloadBytes = encoder.encode(compactMeta);
      return { frame: f, payloadBytes };
    });
    return { epoch, encodedFrames };
  });

  const scenarioMetaBytes = encoder.encode(
    JSON.stringify({
      id: scenario.id,
      title: scenario.title,
      facility: scenario.facility,
      severity: scenario.severity,
      summary: scenario.summary,
      rootCause: scenario.rootCause,
      classification: scenario.classification,
      cPatchSnippet: scenario.cPatchSnippet,
    })
  );

  let totalSize = CRYSTAL_FILE_HEADER_SIZE + 4 + scenarioMetaBytes.length;
  for (const ee of encodedEpochs) {
    totalSize += CRYSTAL_EPOCH_HEADER_SIZE;
    for (const ef of ee.encodedFrames) {
      totalSize += 32 + ef.payloadBytes.length;
    }
  }
  totalSize += 16;

  const buffer = new Uint8Array(totalSize);
  const view = new DataView(buffer.buffer);
  let offset = 0;

  // 1. FILE HEADER (64 bytes)
  buffer.set(encoder.encode(CRYSTAL_MAGIC), 0);
  view.setUint16(12, CRYSTAL_VERSION, true);
  view.setUint8(14, ARCH_TO_CODE[scenario.targetMCU] || 1);
  view.setUint32(15, scenario.clockSpeedMHz, true);
  const startTs = frames[0]?.timestampUs ?? 0;
  view.setBigUint64(19, BigInt(startTs), true);
  view.setUint32(27, epochs.length, true);
  view.setUint32(31, frames.length, true);
  let headerFlags = FLAG_EPOCH_BATCHED_SHA256 | FLAG_HYBRID_EVENT_SOURCING;
  if (simulateBrownout) headerFlags |= FLAG_INCOMPLETE_EPOCH;
  view.setUint32(35, headerFlags, true);
  offset = CRYSTAL_FILE_HEADER_SIZE;

  // Scenario metadata section
  view.setUint32(offset, scenarioMetaBytes.length, true);
  offset += 4;
  buffer.set(scenarioMetaBytes, offset);
  offset += scenarioMetaBytes.length;

  const epochInspections: CrystalBinaryInspection['epochs'] = [];

  for (const { epoch, encodedFrames } of encodedEpochs) {
    const epochByteOffset = offset;
    view.setUint32(offset, epoch.epochIndex, true);
    view.setUint8(offset + 4, epoch.frameCount);
    view.setUint8(offset + 5, epoch.incompleteBrownout ? 0x01 : 0x00);
    view.setUint32(offset + 6, epoch.startFrameId, true);
    buffer.set(hexToBytes32(epoch.merkleRoot), offset + 10);
    view.setUint32(offset + 42, parseHexUint32(epoch.headerCrc32c), true);
    offset += CRYSTAL_EPOCH_HEADER_SIZE;

    epochInspections.push({
      epochIndex: epoch.epochIndex,
      byteOffset: epochByteOffset,
      frameCount: epoch.frameCount,
      startFrameId: epoch.startFrameId,
      merkleRootHex: epoch.merkleRoot,
      headerCrc32cHex: epoch.headerCrc32c,
      incompleteBrownout: epoch.incompleteBrownout,
      merkleValid: true,
      headerCrcValid: true,
    });

    for (const { frame, payloadBytes } of encodedFrames) {
      view.setUint32(offset, frame.frameId, true);
      view.setUint32(offset + 4, frame.timestampUs, true);
      view.setUint8(offset + 8, EVENT_TO_CODE[frame.eventType] || 1);
      view.setUint32(offset + 9, parseHexUint32(frame.registers.pc), true);
      view.setUint32(offset + 13, parseHexUint32(frame.registers.sp), true);
      view.setUint32(offset + 17, parseHexUint32(frame.registers.r0), true);
      view.setUint32(offset + 21, parseHexUint32(frame.registers.r1), true);

      let bitmask = 0;
      if (frame.registers.flags.zero) bitmask |= 1 << 0;
      if (frame.registers.flags.carry) bitmask |= 1 << 1;
      if (frame.registers.flags.negative) bitmask |= 1 << 2;
      if (frame.registers.flags.overflow) bitmask |= 1 << 3;
      if (frame.registers.flags.interruptEnabled) bitmask |= 1 << 4;
      if (frame.invariantCheck.passed) bitmask |= 1 << 5;
      view.setUint8(offset + 25, bitmask);

      const frameCrc = parseHexUint32(frame.crc32c || '00000000');
      view.setUint32(offset + 26, frameCrc, true);
      view.setUint16(offset + 30, payloadBytes.length, true);
      offset += 32;

      buffer.set(payloadBytes, offset);
      offset += payloadBytes.length;
    }
  }

  // 3. EOF TRAILER (16 bytes)
  const eofStatusCode = simulateBrownout ? CRYSTAL_EOF_STATUS_BROWNOUT : CRYSTAL_EOF_STATUS_NORMAL;
  buffer.set(encoder.encode(CRYSTAL_EOF_MARKER), offset);
  view.setUint32(offset + 8, eofStatusCode, true);
  const trailerCrcHex = crc32c(buffer.subarray(0, offset + 12));
  const trailerCrc = parseHexUint32(trailerCrcHex);
  view.setUint32(offset + 12, trailerCrc, true);

  const eofValidation: EofValidationResult = {
    present: true,
    magicValid: true,
    statusCode: eofStatusCode,
    statusValid: true,
    crcValid: true,
    trailingByteCount: 0,
    isValid: true,
    mode: 'BINARY',
    verificationSource: 'RAW_BYTES',
    eofOffset: offset,
    expectedCrc32c: trailerCrcHex,
    actualCrc32c: trailerCrcHex,
  };

  return {
    buffer,
    inspection: {
      totalBytes: buffer.length,
      headerHexDump: buildHeaderHexDump(buffer),
      magic: 'CRYSTALNODE\\0',
      version: '0x0001 (v0.1)',
      arch: scenario.targetMCU,
      clockMHz: scenario.clockSpeedMHz,
      startTimestampUs: startTs,
      totalEpochs: epochs.length,
      totalFrames: frames.length,
      isPureBinary: false,
      eofCrcValid: true,
      trailingByteCount: 0,
      parsedEofOffset: offset,
      eofValidation,
      flags: {
        incompleteEpoch: simulateBrownout,
        epochBatchedSha256: true,
        hybridEventSourcing: true,
        pureBinary: false,
      },
      epochs: epochInspections,
      eofStatus: simulateBrownout ? 'INCOMPLETE_BROWNOUT_EOF' : 'NORMAL_EOF',
    },
  };
}

/**
 * Decodes ANY `.crystal` Uint8Array binary file (Pure Binary C99 SDK primary path OR Web archive)
 * back into verifiable ScenarioIncident + EpochBlocks.
 */
export function decodeCrystalBinary(buffer: Uint8Array): DecodedCrystalFile {
  const header = parseFileHeader(buffer);
  const decoder = new TextDecoder();
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  let offset = CRYSTAL_FILE_HEADER_SIZE;
  let metaJson: Partial<ScenarioIncident> | null = null;

  if (!header.isPureBinary) {
    const metaLen = view.getUint32(offset, true);
    offset += 4;
    metaJson = JSON.parse(decoder.decode(buffer.subarray(offset, offset + metaLen)));
    offset += metaLen;
  }

  const decodedEpochs: EpochBlock[] = [];
  const allFrames: FlightFrame[] = [];
  const epochInspections: CrystalBinaryInspection['epochs'] = [];
  let prevEpochHash = '0000000000000000000000000000000000000000000000000000000000000000';
  let prevFrameHash = '0000000000000000000000000000000000000000000000000000000000000000';
  let prevNumericValue: number | null = null;

  for (let e = 0; e < header.totalEpochs; e++) {
    const parsed = parseEpochBlock(
      buffer,
      offset,
      prevEpochHash,
      prevFrameHash,
      prevNumericValue,
      header.isPureBinary
    );
    decodedEpochs.push(parsed.epoch);
    epochInspections.push(parsed.epochInspection);
    allFrames.push(...parsed.epoch.frames);
    prevEpochHash = parsed.epoch.merkleRoot;
    prevFrameHash = parsed.lastFrameHash;
    prevNumericValue = parsed.lastNumericValue;
    offset = parsed.nextOffset;
  }

  // Verify 16-byte terminal EOF Trailer at exact post-epoch offset (F07 + F12)
  let eofValidation = verifyRawEofTrailer(buffer, offset);
  const eofCode = eofValidation.present && eofValidation.magicValid ? eofValidation.statusCode : 0;
  const headerIncompleteFlag = (header.headerFlags & FLAG_INCOMPLETE_EPOCH) !== 0;

  let incompleteDetected = handleIncompleteEpoch(header.headerFlags, eofCode);
  if (eofValidation.isValid) {
    const consistency = validateBrownoutConsistency(headerIncompleteFlag, decodedEpochs, eofCode);
    incompleteDetected = consistency.brownoutDetected;
    if (!consistency.valid) {
      eofValidation = {
        ...eofValidation,
        isValid: false,
        errorCode: 'EOF_BROWNOUT_MISMATCH',
        reason: consistency.reason,
      };
    }
  }

  const eofCrcValid = eofValidation.crcValid;
  const eofStatus: CrystalBinaryInspection['eofStatus'] = !eofValidation.isValid
    ? 'INVALID_EOF'
    : incompleteDetected
    ? 'INCOMPLETE_BROWNOUT_EOF'
    : 'NORMAL_EOF';
  const hasBreach = allFrames.some(f => !f.invariantCheck.passed || f.eventType === 'INVARIANT_BREACH');

  const scenario: ScenarioIncident = metaJson
    ? {
        id: metaJson.id || 'decoded-crystal-file',
        title: metaJson.title!,
        facility: metaJson.facility!,
        targetMCU: header.arch,
        clockSpeedMHz: header.clockMHz,
        severity: metaJson.severity || 'HIGH',
        summary: metaJson.summary!,
        rootCause: metaJson.rootCause!,
        classification: metaJson.classification!,
        cPatchSnippet: metaJson.cPatchSnippet || '',
        frames: allFrames,
        isPureBinary: false,
        binaryEpochs: decodedEpochs,
        eofCrcValid,
        eofValidation,
      }
    : {
        id: `c99-binary-${header.arch.toLowerCase()}`,
        title: {
          en: `Hardware .crystal Capture (${header.arch} · ${allFrames.length} Frames)`,
          ar: `سجل .crystal ثنائي من C99 (${header.arch} · ${allFrames.length} إطارات)`,
        },
        facility: {
          en: 'Embedded Target / C99 SDK Pure Binary Capture',
          ar: 'عتاد مدمج / ملف ثنائي صرف مولّد من مكتبة C99',
        },
        targetMCU: header.arch,
        clockSpeedMHz: header.clockMHz,
        severity: hasBreach ? 'CRITICAL' : 'WARNING',
        summary: {
          en: `Decoded pure binary .crystal v0.1 stream (${buffer.length} bytes, ${decodedEpochs.length} chained epochs, ${allFrames.length} frames) directly from C99 recorder bytes without JSON metadata.`,
          ar: `تم فك تشفير تدفق .crystal v0.1 الثنائي الصرف (${buffer.length} بايت، ${decodedEpochs.length} حقب متسلسلة، ${allFrames.length} إطارات) مباشرة من بايتات C99 دون أي وسائط JSON.`,
        },
        rootCause: {
          en: hasBreach
            ? `Invariant breach detected inside Pure Binary capture (check breached frame payload & PC register trace).`
            : `All recorded invariants passed across ${allFrames.length} hardware frames.`,
          ar: hasBreach
            ? `تم رصد خرق للثابت البرمجي داخل السجل الثنائي الصرف (راجع الإطار المخترق وقيمة PC وحمولة الحساس).`
            : `كافة الثوابت الأمنية سليمة عبر ${allFrames.length} إطاراً عتادياً.`,
        },
        classification: {
          primary: hasBreach ? 'SOFTWARE_FAULT' : 'INDETERMINATE',
          contributing: [],
          nonNegligenceStatement: {
            en: 'Decoded directly from tamper-evident Castagnoli CRC32C + chained SHA-256 Pure Binary hardware frames.',
            ar: 'تم استخلاص الأدلة مباشرة من الإطارات الثنائية الصرفة المحمية بـ CRC32C وسلسلة SHA-256.',
          },
        },
        cPatchSnippet: `// Inspect PC & captured payload at breached frame\ncrystal_check_invariant(value <= SAFE_LIMIT, pc, sp, &value, sizeof(value));`,
        frames: allFrames,
        isPureBinary: true,
        binaryEpochs: decodedEpochs,
        eofCrcValid,
        eofValidation,
      };

  return {
    inspection: {
      totalBytes: buffer.length,
      headerHexDump: buildHeaderHexDump(buffer),
      magic: 'CRYSTALNODE\\0',
      version: '0x0001 (v0.1)',
      arch: header.arch,
      clockMHz: header.clockMHz,
      startTimestampUs: header.startTimestampUs,
      totalEpochs: header.totalEpochs,
      totalFrames: header.totalFrames,
      isPureBinary: header.isPureBinary,
      eofCrcValid,
      trailingByteCount: eofValidation.trailingByteCount,
      parsedEofOffset: offset,
      eofValidation,
      flags: {
        incompleteEpoch: incompleteDetected,
        epochBatchedSha256: (header.headerFlags & FLAG_EPOCH_BATCHED_SHA256) !== 0,
        hybridEventSourcing: (header.headerFlags & FLAG_HYBRID_EVENT_SOURCING) !== 0,
        pureBinary: header.isPureBinary,
      },
      epochs: epochInspections,
      eofStatus,
    },
    scenario,
    epochs: decodedEpochs,
  };
}
