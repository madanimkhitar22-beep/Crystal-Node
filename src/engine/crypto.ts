// SPDX-License-Identifier: Apache-2.0
/**
 * Crystal Node - Pure Deterministic Cryptographic Chain Engine
 * Provides SHA-256 block hashing, Merkle chaining, and tamper detection.
 */

import { EofValidationResult, EpochBlock, FlightFrame, TamperAuditResult } from '../types/flightRecord';

// Castagnoli CRC32C lookup table (polynomial 0x82F63B78)
const CRC32C_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let crc = i;
    for (let j = 0; j < 8; j++) {
      crc = crc & 1 ? (crc >>> 1) ^ 0x82f63b78 : crc >>> 1;
    }
    table[i] = crc >>> 0;
  }
  return table;
})();

/**
 * Fast CRC32C (Castagnoli) checksum for Level-1 per-frame integrity.
 */
export function crc32c(input: string | Uint8Array): string {
  let crc = 0xffffffff;
  if (typeof input === 'string') {
    for (let i = 0; i < input.length; i++) {
      const byte = input.charCodeAt(i) & 0xff;
      crc = (crc >>> 8) ^ CRC32C_TABLE[(crc ^ byte) & 0xff];
    }
  } else {
    for (let i = 0; i < input.length; i++) {
      crc = (crc >>> 8) ^ CRC32C_TABLE[(crc ^ input[i]) & 0xff];
    }
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0');
}

// Fast pure TypeScript SHA-256 implementation (works in browser & Node.js test runner)
export function sha256(ascii: string): string {
  function rightRotate(value: number, amount: number) {
    return (value >>> amount) | (value << (32 - amount));
  }

  const mathPow = Math.pow;
  const maxWord = mathPow(2, 32);
  let i = 0;
  let j = 0;
  let result = '';

  const words: number[] = [];
  const asciiBitLength = ascii.length * 8;

  const hash: number[] = [];
  const k: number[] = [];
  let primeCounter = 0;

  const isComposite: { [n: number]: boolean } = {};
  for (let candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (let composite = candidate * candidate; composite < 312; composite += candidate) {
        isComposite[composite] = true;
      }
      hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
      k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
    }
  }

  ascii += '\x80';
  while ((ascii.length % 64) - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {
    j = ascii.charCodeAt(i);
    words[i >> 2] |= j << (((3 - i) % 4) * 8);
  }
  words.push((asciiBitLength / maxWord) | 0);
  words.push(asciiBitLength | 0);

  for (j = 0; j < words.length; ) {
    const w = words.slice(j, (j += 16));
    const oldHash = hash.slice(0);

    for (i = 0; i < 64; i++) {
      const s0 = i < 16 ? w[i] : (w[i] =
        (w[i - 16] +
          (rightRotate(w[i - 15], 7) ^ rightRotate(w[i - 15], 18) ^ (w[i - 15] >>> 3)) +
          w[i - 7] +
          (rightRotate(w[i - 2], 17) ^ rightRotate(w[i - 2], 19) ^ (w[i - 2] >>> 10))) |
        0);

      const ch = (hash[4] & hash[5]) ^ (~hash[4] & hash[6]);
      const maj = (hash[0] & hash[1]) ^ (hash[0] & hash[2]) ^ (hash[1] & hash[2]);
      const s1 = rightRotate(hash[4], 6) ^ rightRotate(hash[4], 11) ^ rightRotate(hash[4], 25);
      const s0Temp = rightRotate(hash[0], 2) ^ rightRotate(hash[0], 13) ^ rightRotate(hash[0], 22);
      const t1 = hash[7] + s1 + ch + k[i] + s0;
      const t2 = s0Temp + maj;

      hash[7] = hash[6];
      hash[6] = hash[5];
      hash[5] = hash[4];
      hash[4] = (hash[3] + t1) | 0;
      hash[3] = hash[2];
      hash[2] = hash[1];
      hash[1] = hash[0];
      hash[0] = (t1 + t2) | 0;
    }

    for (i = 0; i < 8; i++) {
      hash[i] = (hash[i] + oldHash[i]) | 0;
    }
  }

  for (i = 0; i < 8; i++) {
    for (j = 3; j + 1; j--) {
      const b = (hash[i] >> (j * 8)) & 255;
      result += (b < 16 ? '0' : '') + b.toString(16);
    }
  }
  return result;
}

/**
 * Pure binary byte-slice FIPS 180-4 SHA-256 (returns 64-char lowercase hex).
 * Produces identical digests to C99 crystal_sha256().
 */
export function sha256Bytes(bytes: Uint8Array): string {
  let binaryStr = '';
  for (let i = 0; i < bytes.length; i++) {
    binaryStr += String.fromCharCode(bytes[i]);
  }
  return sha256(binaryStr);
}

/**
 * Computes Level-1 Castagnoli CRC32C over a Pure Binary C99 frame buffer:
 * frame[0..25] || frame[30..31+payloadLen] (excluding the 4-byte CRC field at 26..29).
 */
export function computePureBinaryFrameCrc32c(rawFrameBytes: Uint8Array): string {
  if (rawFrameBytes.length < 32) return '00000000';
  const stripped = new Uint8Array(rawFrameBytes.length - 4);
  stripped.set(rawFrameBytes.subarray(0, 26), 0);
  stripped.set(rawFrameBytes.subarray(30), 26);
  return crc32c(stripped);
}

export function canonicalFrameString(frame: Omit<FlightFrame, 'blockHash' | 'crc32c' | 'epochIndex'>): string {
  return JSON.stringify({
    id: frame.frameId,
    ts: frame.timestampUs,
    ev: frame.eventType,
    fn: frame.functionCall || '',
    pc: frame.registers.pc,
    sp: frame.registers.sp,
    r0: frame.registers.r0,
    r1: frame.registers.r1,
    flags: frame.registers.flags,
    gpio: Object.entries(frame.peripherals.gpio).map(([k, v]) => `${k}:${v.state}`),
    sensors: Object.entries(frame.peripherals.sensors).map(([k, v]) => `${k}:${v.value}`),
    deltas: frame.memoryDeltas.map(d => `${d.address}:${d.newValueHex}`),
    prev: frame.prevBlockHash,
  });
}

/**
 * Level-1 lightweight per-frame CRC32C checksum (~10 cycles on Cortex-M4).
 */
export function computeFrameCrc32c(frame: Omit<FlightFrame, 'blockHash' | 'crc32c' | 'epochIndex'>): string {
  return crc32c(canonicalFrameString(frame));
}

/**
 * Computes deterministic canonical block hash for a flight frame.
 */
export function computeFramePayloadHash(frame: Omit<FlightFrame, 'blockHash'>): string {
  return sha256(canonicalFrameString(frame));
}

/**
 * Level-2 Epoch Batching: Groups frames into chained Merkle Epochs (up to `epochSize` frames each).
 */
export function buildEpochChain(
  frames: FlightFrame[],
  epochSize = 3,
  lastEpochIncompleteBrownout = false
): EpochBlock[] {
  if (!frames || frames.length === 0) return [];
  const epochs: EpochBlock[] = [];
  let parentEpochHash = '0000000000000000000000000000000000000000000000000000000000000000';

  for (let start = 0, epochIndex = 0; start < frames.length; start += epochSize, epochIndex++) {
    const chunk = frames.slice(start, start + epochSize);
    const isLast = start + epochSize >= frames.length;
    const incomplete = isLast && lastEpochIncompleteBrownout;

    // Build Merkle Root over frame hashes + parent epoch link
    const leaves = chunk.map(f => `${f.frameId}:${f.crc32c || computeFrameCrc32c(f)}:${f.blockHash}`);
    const merkleRoot = sha256(`${epochIndex}|${parentEpochHash}|${leaves.join('|')}`);
    const headerPayload = `${epochIndex}:${chunk[0].frameId}:${chunk.length}:${merkleRoot}:${parentEpochHash}`;
    const headerCrc32c = crc32c(headerPayload);

    epochs.push({
      epochIndex,
      startFrameId: chunk[0].frameId,
      frameCount: chunk.length,
      merkleRoot,
      parentEpochHash,
      headerCrc32c,
      incompleteBrownout: incomplete,
      trustedTimestampUs: chunk[chunk.length - 1].timestampUs,
      frames: chunk.map(f => ({ ...f, epochIndex })),
    });

    parentEpochHash = merkleRoot;
  }

  return epochs;
}

export interface EpochBatchingMetrics {
  perFrameSha256Us: number;
  epochBatchedUs: number;
  cycleSavingsPercent: number;
  frameCrcNs: number;
  epochShaUs: number;
}

/**
 * Computes hardware cryptographic overhead savings of 64-frame Epoch Batching vs per-frame SHA-256.
 */
export function computeEpochBatchingMetrics(clockMHz = 168): EpochBatchingMetrics {
  // On ARM Cortex-M4 @ 168 MHz:
  // CRC32C: ~10 cycles (~60 ns) per frame -> 64 frames = 3.84 us
  // SHA-256: ~6400 cycles (~38-45 us) per block
  const scale = 168 / Math.max(clockMHz, 1);
  const frameCrcNs = Math.round(60 * scale);
  const epochShaUs = Number((45 * scale).toFixed(1));

  // Total time for 64 frames:
  const naive64FramesUs = Number((64 * 60 * scale).toFixed(1)); // ~3,840 us
  const batched64FramesUs = Number(((64 * frameCrcNs) / 1000 + epochShaUs).toFixed(1)); // ~48.8 us
  const savings = Number((((naive64FramesUs - batched64FramesUs) / naive64FramesUs) * 100).toFixed(1));

  return {
    perFrameSha256Us: naive64FramesUs,
    epochBatchedUs: batched64FramesUs,
    cycleSavingsPercent: savings,
    frameCrcNs,
    epochShaUs,
  };
}

const GENESIS_PARENT_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
const HEX64_REGEX = /^[0-9a-fA-F]{64}$/;
const HEX8_REGEX = /^[0-9a-fA-F]{8}$/;
const EOF_MARKER_STR = 'CRYS_EOF';
const EOF_TRAILER_LEN = 16;
const EOF_CODE_NORMAL = 0x00000000;
const EOF_CODE_BROWNOUT = 0xdead0001;

function isValidHex64(value: unknown): value is string {
  return typeof value === 'string' && HEX64_REGEX.test(value);
}

function isValidHex8(value: unknown): value is string {
  return typeof value === 'string' && HEX8_REGEX.test(value);
}

function readUint32LeHex(bytes: Uint8Array, offset: number): string {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return dv.getUint32(offset, true).toString(16).padStart(8, '0');
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

interface RawContainerLayout {
  eofOffset: number;
  totalEpochs: number;
  totalFrames: number;
  headerFlags: number;
  isPureBinary: boolean;
  epochHeaderOffsets: number[];
}

type WebArchiveBindingFailureKind = 'STRUCTURAL' | 'INTEGRITY_MISMATCH';

function collectHeaderAmbiguityWarnings(
  rawBuffer: Uint8Array | undefined,
  headerFlags: number | undefined
): string[] {
  const warnings: string[] = [];
  if (headerFlags !== undefined && (headerFlags & ~0x0f) !== 0) {
    const unknownBits = (headerFlags & ~0x0f) >>> 0;
    warnings.push(
      `File header contains unknown headerFlags bits (unknown=0x${unknownBits.toString(16).toUpperCase()}, full=0x${(headerFlags >>> 0).toString(16).toUpperCase()}); v0.1 policy for unknown flag bits is unspecified (not rejected).`
    );
  }
  if (rawBuffer instanceof Uint8Array && rawBuffer.length >= 64) {
    for (let i = 39; i < 64; i++) {
      if (rawBuffer[i] !== 0) {
        warnings.push(
          'File header reserved bytes [39..63] are non-zero; v0.1 policy for reserved header bytes is unspecified (not rejected).'
        );
        break;
      }
    }
  }
  return warnings;
}

const WEB_ARCHIVE_EVENT_CODES: Record<number, FlightFrame['eventType']> = {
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

function parseHexUint32Strict(hex: unknown): number | null {
  if (typeof hex !== 'string') return null;
  if (!/^0x[0-9a-fA-F]{8}$/.test(hex)) return null;
  return parseInt(hex.slice(2), 16) >>> 0;
}

/**
 * Parses a 32B+payload Pure Binary v0.1 frame slice and strictly binds every
 * wire-defined FlightFrame property against the actual raw bytes.
 * Note: Empty crc32c ('') is permitted only as an uncached JS string so
 * rawFrameBytes[26..29] remains authoritative (regression contract 01B-C);
 * any non-empty malformed or mismatched crc32c is rejected.
 */
function pureBinaryFrameMatchesRawHeader(
  frame: FlightFrame | undefined,
  rawFrame: Uint8Array,
  expectedEpochIndex: number,
  contextLabel: string
):
  | { ok: true }
  | {
      ok: false;
      failureKind: WebArchiveBindingFailureKind;
      expectedValue?: string;
      actualValue?: string;
      reasonEn: string;
      reasonAr: string;
    } {
  if (!frame || typeof frame !== 'object') {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} is missing or not an object.`,
      reasonAr: `${contextLabel} مفقود أو ليس كائناً صالحاً.`,
    };
  }
  if (!(rawFrame instanceof Uint8Array) || rawFrame.length < 32) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} raw frame slice is shorter than 32-byte v0.1 frame header.`,
      reasonAr: `شريحة البايتات الخام في ${contextLabel} أقصر من ترويسة الإطار (32 بايت).`,
    };
  }

  const dv = new DataView(rawFrame.buffer, rawFrame.byteOffset, rawFrame.byteLength);
  const rawFrameId = dv.getUint32(0, true);
  const rawTimestampUs = dv.getUint32(4, true);
  const rawEventCode = dv.getUint8(8);
  const rawEventType = WEB_ARCHIVE_EVENT_CODES[rawEventCode];
  const rawPc = dv.getUint32(9, true);
  const rawSp = dv.getUint32(13, true);
  const rawR0 = dv.getUint32(17, true);
  const rawR1 = dv.getUint32(21, true);
  const rawBitmask = dv.getUint8(25);
  const rawCrcHex = readUint32LeHex(rawFrame, 26);
  const rawPayloadLen = dv.getUint16(30, true);

  if (rawFrame.length !== 32 + rawPayloadLen) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} wire length mismatch: payloadLen declares ${32 + rawPayloadLen}B, slice has ${rawFrame.length}B.`,
      reasonAr: `عدم تطابق طول الإطار السلكي في ${contextLabel}: المصرّح به ${32 + rawPayloadLen} بايت والموجود ${rawFrame.length} بايت.`,
    };
  }
  if (!rawEventType) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} contains unknown wire eventCode (${rawEventCode}); refusing to map unknown event type.`,
      reasonAr: `يحتوي ${contextLabel} على رمز حدث غير معروف (${rawEventCode})؛ تم رفض التحويل التلقائي.`,
    };
  }
  if (frame.epochIndex !== expectedEpochIndex) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} epochIndex mismatch (expected #${expectedEpochIndex}, got #${frame.epochIndex}).`,
      reasonAr: `عدم تطابق epochIndex في ${contextLabel}.`,
    };
  }
  if (!Number.isInteger(frame.frameId) || frame.frameId < 0 || frame.frameId > 0xffffffff) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} frameId is not a valid uint32 integer (${String(frame.frameId)}).`,
      reasonAr: `معرّف الإطار frameId في ${contextLabel} ليس عدداً صحيحاً ضمن نطاق uint32.`,
    };
  }
  if (!Number.isInteger(frame.timestampUs) || frame.timestampUs < 0 || frame.timestampUs > 0xffffffff) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} timestampUs is out of uint32 range (${String(frame.timestampUs)}).`,
      reasonAr: `الطابع الزمني timestampUs في ${contextLabel} خارج نطاق uint32.`,
    };
  }
  if (
    !frame.registers ||
    typeof frame.registers !== 'object' ||
    !frame.registers.flags ||
    typeof frame.registers.flags !== 'object' ||
    !frame.invariantCheck ||
    typeof frame.invariantCheck !== 'object'
  ) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} is missing required register, flags, or invariantCheck objects.`,
      reasonAr: `${contextLabel} يفتقد كائنات السجلات أو الأعلام أو فحص الثابت البرمجي.`,
    };
  }
  const f = frame.registers.flags;
  if (
    typeof f.zero !== 'boolean' ||
    typeof f.carry !== 'boolean' ||
    typeof f.negative !== 'boolean' ||
    typeof f.overflow !== 'boolean' ||
    typeof f.interruptEnabled !== 'boolean' ||
    typeof frame.invariantCheck.passed !== 'boolean'
  ) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} contains non-boolean flag or invariantCheck.passed values.`,
      reasonAr: `يحتوي ${contextLabel} على قيم أعلام غير منطقية.`,
    };
  }
  const parsedPc = parseHexUint32Strict(frame.registers.pc);
  const parsedSp = parseHexUint32Strict(frame.registers.sp);
  const parsedR0 = parseHexUint32Strict(frame.registers.r0);
  const parsedR1 = parseHexUint32Strict(frame.registers.r1);
  if (parsedPc === null || parsedSp === null || parsedR0 === null || parsedR1 === null) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} has malformed uint32 hex register value(s) (expected 0xXXXXXXXX for pc/sp/r0/r1).`,
      reasonAr: `يحتوي ${contextLabel} على قيم سجلات سداسية عشرية غير صالحة (pc/sp/r0/r1).`,
    };
  }
  if (typeof frame.crc32c !== 'string' || (frame.crc32c !== '' && !/^[0-9a-fA-F]{8}$/.test(frame.crc32c))) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} has malformed crc32c string (${String(frame.crc32c)}).`,
      reasonAr: `يحتوي ${contextLabel} على نص crc32c غير صالح.`,
    };
  }
  if (frame.rawPayloadHex !== undefined && typeof frame.rawPayloadHex !== 'string') {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `${contextLabel} rawPayloadHex must be a string when present.`,
      reasonAr: `يجب أن يكون الحقل rawPayloadHex نصاً عند وجوده في ${contextLabel}.`,
    };
  }

  // Compare decoded wire-defined fields directly against parsed raw frame header & payload
  if (frame.frameId !== rawFrameId) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      expectedValue: String(rawFrameId),
      actualValue: String(frame.frameId),
      reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: frameId is ${frame.frameId}, raw wire header has ${rawFrameId}.`,
      reasonAr: `عدم تطابق حقل frameId في ${contextLabel}: القيمة المفكوكة ${frame.frameId} بينما الترويسة الخام ${rawFrameId}.`,
    };
  }
  if (frame.timestampUs !== rawTimestampUs) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      expectedValue: String(rawTimestampUs),
      actualValue: String(frame.timestampUs),
      reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: timestampUs is ${frame.timestampUs}, raw wire header has ${rawTimestampUs}.`,
      reasonAr: `عدم تطابق حقل timestampUs في ${contextLabel}: القيمة المفكوكة ${frame.timestampUs} بينما الترويسة الخام ${rawTimestampUs}.`,
    };
  }
  if (frame.eventType !== rawEventType) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      expectedValue: rawEventType,
      actualValue: String(frame.eventType),
      reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: eventType is ${String(frame.eventType)}, raw wire header encodes ${rawEventType} (${rawEventCode}).`,
      reasonAr: `عدم تطابق حقل eventType في ${contextLabel}: القيمة المفكوكة ${String(frame.eventType)} بينما الترويسة الخام ترمّز ${rawEventType}.`,
    };
  }

  const regChecks: Array<[string, number, number]> = [
    ['pc', rawPc, parsedPc],
    ['sp', rawSp, parsedSp],
    ['r0', rawR0, parsedR0],
    ['r1', rawR1, parsedR1],
  ];
  for (const [name, expected, actual] of regChecks) {
    if (expected !== actual) {
      const expHex = '0x' + expected.toString(16).toUpperCase().padStart(8, '0');
      const actHex = '0x' + actual.toString(16).toUpperCase().padStart(8, '0');
      return {
        ok: false,
        failureKind: 'INTEGRITY_MISMATCH',
        expectedValue: expHex,
        actualValue: actHex,
        reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: register ${name} is ${actHex}, raw wire header has ${expHex}.`,
        reasonAr: `عدم تطابق السجل ${name} في ${contextLabel}: القيمة المفكوكة ${actHex} بينما الترويسة الخام ${expHex}.`,
      };
    }
  }

  const rawFlagBits = rawBitmask & 0x1f;
  const decodedFlagBits =
    (f.zero ? 1 << 0 : 0) |
    (f.carry ? 1 << 1 : 0) |
    (f.negative ? 1 << 2 : 0) |
    (f.overflow ? 1 << 3 : 0) |
    (f.interruptEnabled ? 1 << 4 : 0);
  if (decodedFlagBits !== rawFlagBits) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      expectedValue: `0x${rawFlagBits.toString(16).padStart(2, '0')}`,
      actualValue: `0x${decodedFlagBits.toString(16).padStart(2, '0')}`,
      reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: status flags bitmask is 0x${decodedFlagBits.toString(16).padStart(2, '0')}, raw wire header has 0x${rawFlagBits.toString(16).padStart(2, '0')}.`,
      reasonAr: `عدم تطابق أعلام الحالة في ${contextLabel} مقارنةً بالترويسة الخام.`,
    };
  }

  // Matches reconstructFrame() invariant rule: bit 5 AND event is neither INVARIANT_BREACH nor SYSTEM_PANIC.
  const expectedInvariantPassed =
    (rawBitmask & (1 << 5)) !== 0 &&
    rawEventType !== 'INVARIANT_BREACH' &&
    rawEventType !== 'SYSTEM_PANIC';
  if (frame.invariantCheck.passed !== expectedInvariantPassed) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      expectedValue: String(expectedInvariantPassed),
      actualValue: String(frame.invariantCheck.passed),
      reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: invariantCheck.passed is ${frame.invariantCheck.passed}, expected ${expectedInvariantPassed} from raw bitmask/eventType.`,
      reasonAr: `عدم تطابق invariantCheck.passed في ${contextLabel} مقارنةً ببايتات الترويسة الخام.`,
    };
  }

  if (frame.crc32c !== '' && frame.crc32c.toLowerCase() !== rawCrcHex) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      expectedValue: rawCrcHex,
      actualValue: frame.crc32c,
      reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: crc32c is ${frame.crc32c}, raw wire header [26..29] has ${rawCrcHex}.`,
      reasonAr: `عدم تطابق حقل crc32c في ${contextLabel}: القيمة المفكوكة ${frame.crc32c} بينما الترويسة الخام ${rawCrcHex}.`,
    };
  }

  if (frame.rawPayloadHex !== undefined) {
    const expectedPayloadHex =
      rawPayloadLen > 0
        ? '0x' + bytesToHexLower(rawFrame.subarray(32, 32 + rawPayloadLen))
        : '0x0000';
    if (frame.rawPayloadHex.toLowerCase() !== expectedPayloadHex) {
      return {
        ok: false,
        failureKind: 'INTEGRITY_MISMATCH',
        expectedValue: expectedPayloadHex,
        actualValue: frame.rawPayloadHex,
        reasonEn: `Pure Binary decoded field mismatch in ${contextLabel}: rawPayloadHex is ${frame.rawPayloadHex}, raw wire payload (${rawPayloadLen}B) is ${expectedPayloadHex}.`,
        reasonAr: `عدم تطابق rawPayloadHex في ${contextLabel} مقارنةً بالحمولة الثنائية الخام.`,
      };
    }
  }

  return { ok: true };
}

/**
 * Strict RFC-8259 duplicate-key detector for UTF-8 decoded JSON text.
 * Rejects duplicate keys at any nesting depth before trusting JSON.parse().
 */
function hasDuplicateJsonKeys(jsonText: string): boolean {
  let pos = 0;
  const len = jsonText.length;

  const skipWs = () => {
    while (pos < len) {
      const ch = jsonText.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) pos++;
      else break;
    }
  };

  const parseString = (): string => {
    if (jsonText[pos] !== '"') throw new Error('Expected string');
    const start = pos++;
    while (pos < len) {
      const ch = jsonText[pos++];
      if (ch === '\\') {
        if (pos >= len) throw new Error('Unterminated escape');
        if (jsonText[pos] === 'u') pos += 5;
        else pos += 1;
      } else if (ch === '"') {
        return JSON.parse(jsonText.slice(start, pos)) as string;
      }
    }
    throw new Error('Unterminated string');
  };

  const parseValue = (): boolean => {
    skipWs();
    if (pos >= len) throw new Error('Unexpected end');
    const ch = jsonText[pos];
    if (ch === '{') {
      pos++;
      skipWs();
      if (jsonText[pos] === '}') {
        pos++;
        return false;
      }
      const seen = new Set<string>();
      while (true) {
        skipWs();
        const key = parseString();
        if (seen.has(key)) return true;
        seen.add(key);
        skipWs();
        if (jsonText[pos] !== ':') throw new Error('Expected colon');
        pos++;
        if (parseValue()) return true;
        skipWs();
        if (jsonText[pos] === ',') {
          pos++;
          continue;
        }
        if (jsonText[pos] === '}') {
          pos++;
          return false;
        }
        throw new Error('Expected comma or closing brace');
      }
    }
    if (ch === '[') {
      pos++;
      skipWs();
      if (jsonText[pos] === ']') {
        pos++;
        return false;
      }
      while (true) {
        if (parseValue()) return true;
        skipWs();
        if (jsonText[pos] === ',') {
          pos++;
          continue;
        }
        if (jsonText[pos] === ']') {
          pos++;
          return false;
        }
        throw new Error('Expected comma or closing bracket');
      }
    }
    if (ch === '"') {
      parseString();
      return false;
    }
    if (jsonText.startsWith('true', pos)) {
      pos += 4;
      return false;
    }
    if (jsonText.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (jsonText.startsWith('null', pos)) {
      pos += 4;
      return false;
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(jsonText.slice(pos));
    if (numMatch) {
      pos += numMatch[0].length;
      return false;
    }
    throw new Error('Invalid JSON token');
  };

  const dup = parseValue();
  if (dup) return true;
  skipWs();
  if (pos !== len) throw new Error('Trailing JSON tokens');
  return false;
}

/**
 * Strict structural JSON equality without stripping `undefined` keys, silently
 * coercing `NaN`/`Infinity`, or collapsing `-0` with `0`.
 */
function strictJsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) {
    // Reject -0 vs +0 mismatch and keep primitives strict
    return typeof a === 'number' ? Object.is(a, b) : true;
  }
  if (typeof a === 'number' && !Number.isFinite(a)) return false;
  if (typeof b === 'number' && !Number.isFinite(b)) return false;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (a[i] === undefined || b[i] === undefined) return false;
      if (!strictJsonEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(objB, k)) return false;
    if (objA[k] === undefined || objB[k] === undefined) return false;
    if (!strictJsonEqual(objA[k], objB[k])) return false;
  }
  return true;
}

const KNOWN_WEB_ARCHIVE_PAYLOAD_KEYS = new Set([
  'desc',
  'fn',
  'traces',
  'lr',
  'r2',
  'r3',
  'r4',
  'r5',
  'periph',
  'deltas',
  'inv',
  'prevHash',
  'blockHash',
  'tampered',
]);

/**
 * Checks whether a caller-supplied `FlightFrame` matches a decoded Web Archive frame header & JSON payload
 * without silent coercions, uint32 wrapping, or lossy key stripping.
 */
function frameMatchesWebArchivePayload(
  frame: FlightFrame,
  expectedEpochIndex: number,
  rawHeader: {
    rawFrameId: number;
    rawTimestampUs: number;
    rawEventType: FlightFrame['eventType'] | undefined;
    rawPc: number;
    rawSp: number;
    rawR0: number;
    rawR1: number;
    rawBitmask: number;
    rawCrcHex: string;
  },
  payload: Record<string, unknown>
): { ok: true } | { ok: false; failureKind: WebArchiveBindingFailureKind; reasonEn: string; reasonAr: string } {
  if (frame.epochIndex !== expectedEpochIndex) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `Frame #${frame.frameId} epochIndex mismatch (expected #${expectedEpochIndex}, got #${frame.epochIndex}).`,
      reasonAr: `عدم تطابق epochIndex للإطار #${frame.frameId}.`,
    };
  }
  if (
    !Number.isInteger(frame.timestampUs) ||
    frame.timestampUs < 0 ||
    frame.timestampUs > 0xffffffff
  ) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `Frame #${frame.frameId} timestampUs is out of uint32 range (${frame.timestampUs}).`,
      reasonAr: `الطابع الزمني timestampUs للإطار #${frame.frameId} خارج نطاق uint32 (${frame.timestampUs}).`,
    };
  }
  if (rawHeader.rawTimestampUs !== frame.timestampUs) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      reasonEn: `Frame #${frame.frameId} timestampUs does not match raw header (${frame.timestampUs} vs ${rawHeader.rawTimestampUs}).`,
      reasonAr: `الطابع الزمني timestampUs للإطار #${frame.frameId} لا يطابق الترويسة الخام (${frame.timestampUs} مقابل ${rawHeader.rawTimestampUs}).`,
    };
  }

  const expectedBitmask =
    (frame.registers.flags.zero ? 1 << 0 : 0) |
    (frame.registers.flags.carry ? 1 << 1 : 0) |
    (frame.registers.flags.negative ? 1 << 2 : 0) |
    (frame.registers.flags.overflow ? 1 << 3 : 0) |
    (frame.registers.flags.interruptEnabled ? 1 << 4 : 0) |
    (frame.invariantCheck.passed ? 1 << 5 : 0);

  const parsedPc = parseHexUint32Strict(frame.registers.pc);
  const parsedSp = parseHexUint32Strict(frame.registers.sp);
  const parsedR0 = parseHexUint32Strict(frame.registers.r0);
  const parsedR1 = parseHexUint32Strict(frame.registers.r1);

  if (!rawHeader.rawEventType || parsedPc === null || parsedSp === null || parsedR0 === null || parsedR1 === null) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `Frame #${frame.frameId} binary header does not strictly match caller-supplied frame data.`,
      reasonAr: `ترويسة الإطار #${frame.frameId} لا تطابق بيانات الإطار الممرّرة بشكل صارم.`,
    };
  }

  if (
    rawHeader.rawFrameId !== frame.frameId ||
    rawHeader.rawEventType !== frame.eventType ||
    rawHeader.rawPc !== parsedPc ||
    rawHeader.rawSp !== parsedSp ||
    rawHeader.rawR0 !== parsedR0 ||
    rawHeader.rawR1 !== parsedR1 ||
    (rawHeader.rawBitmask & 0x3f) !== expectedBitmask ||
    rawHeader.rawCrcHex !== (frame.crc32c || '').toLowerCase()
  ) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      reasonEn: `Frame #${frame.frameId} binary header does not strictly match caller-supplied frame data.`,
      reasonAr: `ترويسة الإطار #${frame.frameId} لا تطابق بيانات الإطار الممرّرة بشكل صارم.`,
    };
  }

  if (typeof payload.tampered !== 'boolean') {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `Frame #${frame.frameId} payload field "tampered" must be a boolean matching frame.isTampered.`,
      reasonAr: `حقل "tampered" في حمولة الإطار #${frame.frameId} يجب أن يكون منطقياً ومطابقاً.`,
    };
  }
  if (payload.tampered !== Boolean(frame.isTampered)) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      reasonEn: `Frame #${frame.frameId} payload field "tampered" must be a boolean matching frame.isTampered.`,
      reasonAr: `حقل "tampered" في حمولة الإطار #${frame.frameId} يجب أن يكون منطقياً ومطابقاً.`,
    };
  }
  if (typeof payload.fn !== 'string') {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `Frame #${frame.frameId} payload field "fn" must be a string strictly matching frame.functionCall.`,
      reasonAr: `حقل "fn" في حمولة الإطار #${frame.frameId} يجب أن يكون نصاً مطابقاً.`,
    };
  }
  if (payload.fn !== (frame.functionCall ?? '')) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      reasonEn: `Frame #${frame.frameId} payload field "fn" must be a string strictly matching frame.functionCall.`,
      reasonAr: `حقل "fn" في حمولة الإطار #${frame.frameId} يجب أن يكون نصاً مطابقاً.`,
    };
  }
  if (!Array.isArray(payload.traces)) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `Frame #${frame.frameId} payload field "traces" must be an array strictly matching frame.eventTraces.`,
      reasonAr: `حقل "traces" في حمولة الإطار #${frame.frameId} يجب أن يكون مصفوفة مطابقة.`,
    };
  }
  if (!strictJsonEqual(payload.traces, frame.eventTraces ?? [])) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      reasonEn: `Frame #${frame.frameId} payload field "traces" must be an array strictly matching frame.eventTraces.`,
      reasonAr: `حقل "traces" في حمولة الإطار #${frame.frameId} يجب أن يكون مصفوفة مطابقة.`,
    };
  }

  // lr, r2..r5 are not stored in the 32-byte wire frame header and have no normative v0.1 hex rule;
  // they are strictly compared as opaque UTF-8 strings between payload JSON and caller frame.
  const requiredPayloadKeys = ['prevHash', 'blockHash', 'lr', 'r2', 'r3', 'r4', 'r5', 'desc', 'periph', 'deltas', 'inv'] as const;
  for (const key of requiredPayloadKeys) {
    if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) {
      return {
        ok: false,
        failureKind: 'STRUCTURAL',
        reasonEn: `Frame #${frame.frameId} payload is missing required field "${key}".`,
        reasonAr: `حمولة الإطار #${frame.frameId} تفتقد الحقل الإلزامي "${key}".`,
      };
    }
  }
  if (
    typeof payload.prevHash !== 'string' ||
    typeof payload.blockHash !== 'string' ||
    typeof payload.lr !== 'string' ||
    typeof payload.r2 !== 'string' ||
    typeof payload.r3 !== 'string' ||
    typeof payload.r4 !== 'string' ||
    typeof payload.r5 !== 'string'
  ) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      reasonEn: `Frame #${frame.frameId} payload string field has invalid type.`,
      reasonAr: `أحد الحقول النصية في حمولة الإطار #${frame.frameId} بنوع غير صالح.`,
    };
  }

  if (
    payload.prevHash !== frame.prevBlockHash ||
    payload.blockHash !== frame.blockHash ||
    payload.lr !== frame.registers.lr ||
    payload.r2 !== frame.registers.r2 ||
    payload.r3 !== frame.registers.r3 ||
    payload.r4 !== frame.registers.r4 ||
    payload.r5 !== frame.registers.r5 ||
    !strictJsonEqual(payload.desc, frame.eventDescription) ||
    !strictJsonEqual(payload.periph, frame.peripherals) ||
    !strictJsonEqual(payload.deltas, frame.memoryDeltas) ||
    !strictJsonEqual(payload.inv, frame.invariantCheck)
  ) {
    return {
      ok: false,
      failureKind: 'INTEGRITY_MISMATCH',
      reasonEn: `Frame #${frame.frameId} payload does not strictly match caller-supplied frame data.`,
      reasonAr: `حمولة الإطار #${frame.frameId} لا تطابق بيانات الإطار الممرّرة بشكل صارم.`,
    };
  }

  return { ok: true };
}

/**
 * Binds caller-supplied Web Archive epochs & frames strictly to the exact bytes inside `rawBuffer`
 * (48B epoch headers, 32B frame headers, and UTF-8 JSON payloads). Does NOT invent a new wire rule
 * or promote Web Archive to normative Pure Binary v0.1 verification (F13 preserved).
 */
function verifyWebArchiveRawBinding(
  rawBuffer: Uint8Array,
  rawLayout: RawContainerLayout,
  safeFrames: FlightFrame[],
  verifiedEpochs: EpochBlock[]
):
  | { ok: true; extraWarnings: string[] }
  | { ok: false; failureKind: WebArchiveBindingFailureKind; tamperedEpochIndex: number | null; tamperedFrameId: number | null; en: string; ar: string } {
  if (rawLayout.totalEpochs !== verifiedEpochs.length || rawLayout.epochHeaderOffsets.length !== verifiedEpochs.length) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      tamperedEpochIndex: null,
      tamperedFrameId: null,
      en: `Web Archive rawBuffer binding failed: raw header declares ${rawLayout.totalEpochs} epoch(s), caller supplied ${verifiedEpochs.length}.`,
      ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: ترويسة الملف تصرّح بـ ${rawLayout.totalEpochs} حقبة، والممرّر ${verifiedEpochs.length}.`,
    };
  }
  if (rawLayout.totalFrames !== safeFrames.length) {
    return {
      ok: false,
      failureKind: 'STRUCTURAL',
      tamperedEpochIndex: null,
      tamperedFrameId: null,
      en: `Web Archive rawBuffer binding failed: raw header declares ${rawLayout.totalFrames} frame(s), caller supplied ${safeFrames.length}.`,
      ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: ترويسة الملف تصرّح بـ ${rawLayout.totalFrames} إطار، والممرّر ${safeFrames.length}.`,
    };
  }

  const dv = new DataView(rawBuffer.buffer, rawBuffer.byteOffset, rawBuffer.byteLength);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const extraWarnings: string[] = [];
  const unknownPayloadKeys = new Set<string>();
  let sawFrameUpperFlagBits = false;
  let sawEpochReservedBytes = false;
  let sawEpochUpperFlagBits = false;

  for (let eIdx = 0; eIdx < verifiedEpochs.length; eIdx++) {
    const ep = verifiedEpochs[eIdx];
    const hdrOff = rawLayout.epochHeaderOffsets[eIdx];
    if (hdrOff + 48 > rawBuffer.length) {
      return {
        ok: false,
        failureKind: 'STRUCTURAL',
        tamperedEpochIndex: ep.epochIndex,
        tamperedFrameId: ep.startFrameId ?? null,
        en: `Web Archive rawBuffer binding failed: truncated 48-byte epoch header for Epoch #${ep.epochIndex}.`,
        ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: ترويسة الحقبة #${ep.epochIndex} مبتورة.`,
      };
    }

    const rawEpochIndex = dv.getUint32(hdrOff, true);
    const rawFrameCount = dv.getUint8(hdrOff + 4);
    const rawEpochFlags = dv.getUint8(hdrOff + 5);
    const rawIncomplete = (rawEpochFlags & 0x01) !== 0;
    if ((rawEpochFlags & 0xfe) !== 0) sawEpochUpperFlagBits = true;
    if (rawBuffer[hdrOff + 46] !== 0 || rawBuffer[hdrOff + 47] !== 0) sawEpochReservedBytes = true;
    const rawStartFrameId = dv.getUint32(hdrOff + 6, true);
    const rawMerkleRoot = bytesToHexLower(rawBuffer.subarray(hdrOff + 10, hdrOff + 42));
    const rawHeaderCrc = readUint32LeHex(rawBuffer, hdrOff + 42);

    if (rawEpochIndex !== eIdx || rawEpochIndex !== ep.epochIndex) {
      return {
        ok: false,
        failureKind: 'STRUCTURAL',
        tamperedEpochIndex: ep.epochIndex,
        tamperedFrameId: ep.startFrameId ?? null,
        en: `Web Archive rawBuffer binding failed: Epoch #${ep.epochIndex} metadata does not match the 48-byte header stored in rawBuffer.`,
        ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: بيانات الحقبة #${ep.epochIndex} لا تطابق ترويسة الـ 48 بايت داخل الملف الخام.`,
      };
    }

    if (
      rawFrameCount !== ep.frameCount ||
      rawIncomplete !== Boolean(ep.incompleteBrownout) ||
      rawStartFrameId !== ep.startFrameId ||
      rawMerkleRoot !== ep.merkleRoot.toLowerCase() ||
      rawHeaderCrc !== (ep.headerCrc32c || '').toLowerCase()
    ) {
      return {
        ok: false,
        failureKind: 'INTEGRITY_MISMATCH',
        tamperedEpochIndex: ep.epochIndex,
        tamperedFrameId: ep.startFrameId ?? null,
        en: `Web Archive rawBuffer binding failed: Epoch #${ep.epochIndex} metadata does not match the 48-byte header stored in rawBuffer.`,
        ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: بيانات الحقبة #${ep.epochIndex} لا تطابق ترويسة الـ 48 بايت داخل الملف الخام.`,
      };
    }

    const epFrames = safeFrames.filter(f => f.epochIndex === ep.epochIndex);
    if (epFrames.length !== rawFrameCount) {
      return {
        ok: false,
        failureKind: 'STRUCTURAL',
        tamperedEpochIndex: ep.epochIndex,
        tamperedFrameId: ep.startFrameId ?? null,
        en: `Web Archive rawBuffer binding failed: Epoch #${ep.epochIndex} frame count mismatch against rawBuffer (${rawFrameCount} vs ${epFrames.length}).`,
        ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: عدم تطابق عدد الإطارات في الحقبة #${ep.epochIndex}.`,
      };
    }

    const hasPopulatedEpochFrames = Array.isArray(ep.frames) && ep.frames.length > 0;
    if (hasPopulatedEpochFrames && ep.frames.length !== rawFrameCount) {
      return {
        ok: false,
        failureKind: 'STRUCTURAL',
        tamperedEpochIndex: ep.epochIndex,
        tamperedFrameId: ep.startFrameId ?? null,
        en: `Web Archive rawBuffer binding failed: Epoch #${ep.epochIndex}.frames length (${ep.frames.length}) does not match raw frame count (${rawFrameCount}).`,
        ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: طول ep.frames في الحقبة #${ep.epochIndex} لا يطابق عدد الإطارات الخام.`,
      };
    }

    let fOff = hdrOff + 48;
    for (let fIdx = 0; fIdx < rawFrameCount; fIdx++) {
      const frame = epFrames[fIdx];
      if (fOff + 32 > rawBuffer.length) {
        return {
          ok: false,
          failureKind: 'STRUCTURAL',
          tamperedEpochIndex: ep.epochIndex,
          tamperedFrameId: frame.frameId,
          en: `Web Archive rawBuffer binding failed: truncated frame header at Epoch #${ep.epochIndex}, Frame #${frame.frameId}.`,
          ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: ترويسة الإطار #${frame.frameId} مبتورة.`,
        };
      }

      const rawHeader = {
        rawFrameId: dv.getUint32(fOff, true),
        rawTimestampUs: dv.getUint32(fOff + 4, true),
        rawEventType: WEB_ARCHIVE_EVENT_CODES[dv.getUint8(fOff + 8)],
        rawPc: dv.getUint32(fOff + 9, true),
        rawSp: dv.getUint32(fOff + 13, true),
        rawR0: dv.getUint32(fOff + 17, true),
        rawR1: dv.getUint32(fOff + 21, true),
        rawBitmask: dv.getUint8(fOff + 25),
        rawCrcHex: readUint32LeHex(rawBuffer, fOff + 26),
      };
      if ((rawHeader.rawBitmask & 0xc0) !== 0) sawFrameUpperFlagBits = true;
      const payloadLen = dv.getUint16(fOff + 30, true);
      fOff += 32;

      if (fOff + payloadLen > rawBuffer.length) {
        return {
          ok: false,
          failureKind: 'STRUCTURAL',
          tamperedEpochIndex: ep.epochIndex,
          tamperedFrameId: frame.frameId,
          en: `Web Archive rawBuffer binding failed: truncated frame payload at Epoch #${ep.epochIndex}, Frame #${frame.frameId}.`,
          ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: حمولة الإطار #${frame.frameId} مبتورة.`,
        };
      }

      let payload: Record<string, unknown>;
      try {
        // Fatal UTF-8 decode: rejects invalid byte sequences instead of substituting U+FFFD
        const jsonText = decoder.decode(rawBuffer.subarray(fOff, fOff + payloadLen));
        if (hasDuplicateJsonKeys(jsonText)) {
          return {
            ok: false,
            failureKind: 'STRUCTURAL',
            tamperedEpochIndex: ep.epochIndex,
            tamperedFrameId: frame.frameId,
            en: `Web Archive rawBuffer binding failed: duplicate JSON object key detected at Epoch #${ep.epochIndex}, Frame #${frame.frameId}.`,
            ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: تم رصد مفتاح JSON مكرر عند الإطار #${frame.frameId}.`,
          };
        }
        const parsed = JSON.parse(jsonText);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Frame payload must be a JSON object.');
        }
        payload = parsed as Record<string, unknown>;
      } catch {
        return {
          ok: false,
          failureKind: 'STRUCTURAL',
          tamperedEpochIndex: ep.epochIndex,
          tamperedFrameId: frame.frameId,
          en: `Web Archive rawBuffer binding failed: invalid UTF-8 or malformed JSON payload at Frame #${frame.frameId}.`,
          ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: ترميز UTF-8 غير صالح أو حمولة JSON تالفة عند الإطار #${frame.frameId}.`,
        };
      }
      fOff += payloadLen;

      // Record (do not silently reject) additional unknown JSON keys for compatibility transparency
      for (const k of Object.keys(payload)) {
        if (!KNOWN_WEB_ARCHIVE_PAYLOAD_KEYS.has(k)) unknownPayloadKeys.add(k);
      }

      const frameMatch = frameMatchesWebArchivePayload(frame, ep.epochIndex, rawHeader, payload);
      if (!frameMatch.ok) {
        return {
          ok: false,
          failureKind: frameMatch.failureKind,
          tamperedEpochIndex: ep.epochIndex,
          tamperedFrameId: frame.frameId,
          en: `Web Archive rawBuffer binding failed: ${frameMatch.reasonEn}`,
          ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: ${frameMatch.reasonAr}`,
        };
      }

      // Bind ep.frames[fIdx] directly when caller populates ep.frames
      if (hasPopulatedEpochFrames) {
        const epFrameMatch = frameMatchesWebArchivePayload(ep.frames[fIdx], ep.epochIndex, rawHeader, payload);
        if (!epFrameMatch.ok) {
          return {
            ok: false,
            failureKind: epFrameMatch.failureKind,
            tamperedEpochIndex: ep.epochIndex,
            tamperedFrameId: ep.frames[fIdx]?.frameId ?? frame.frameId,
            en: `Web Archive rawBuffer binding failed: Epoch #${ep.epochIndex}.frames[${fIdx}] does not match rawBuffer (${epFrameMatch.reasonEn})`,
            ar: `فشل ربط بيانات أرشيف الويب بالملف الخام: العنصر ep.frames[${fIdx}] في الحقبة #${ep.epochIndex} لا يطابق الملف الخام.`,
          };
        }
      }
    }
  }

  if (unknownPayloadKeys.size > 0) {
    extraWarnings.push(
      `Additional unbound JSON payload key(s) present (retained for compatibility, NOT verified against caller schema): ${Array.from(unknownPayloadKeys).sort().join(', ')}.`
    );
  }
  if (sawFrameUpperFlagBits) {
    extraWarnings.push(
      'Frame header upper flag bits (6–7) are non-zero; v0.1 policy for reserved/unknown frame flag bits is unspecified (not rejected).'
    );
  }
  if (sawEpochUpperFlagBits) {
    extraWarnings.push(
      'Epoch header upper flag bits (1–7) are non-zero; v0.1 policy for reserved/unknown epoch flag bits is unspecified (not rejected).'
    );
  }
  if (sawEpochReservedBytes) {
    extraWarnings.push(
      'Epoch header reserved bytes [46..47] are non-zero; v0.1 policy for reserved epoch header bytes is unspecified (not rejected).'
    );
  }

  return { ok: true, extraWarnings };
}

/**
 * Walks a raw `.crystal` v0.1 container buffer to determine the exact parsed EOF offset
 * and epoch header offsets without relying on caller-provided metadata.
 */
function parseRawContainerLayout(
  rawBuffer: Uint8Array
): { ok: true; layout: RawContainerLayout } | { ok: false; errorCode: EofValidationResult['errorCode']; reason: { en: string; ar: string } } {
  if (!(rawBuffer instanceof Uint8Array) || rawBuffer.length < 64 + EOF_TRAILER_LEN) {
    return {
      ok: false,
      errorCode: 'EOF_MISSING',
      reason: {
        en: 'Raw .crystal buffer is missing or shorter than minimum 64B header + 16B EOF trailer.',
        ar: 'مخزن .crystal الخام مفقود أو أصغر من الحد الأدنى (ترويسة 64 بايت + ذيل EOF 16 بايت).',
      },
    };
  }

  const decoder = new TextDecoder();
  const magic = decoder.decode(rawBuffer.subarray(0, 12));
  if (magic !== 'CRYSTALNODE\0') {
    return {
      ok: false,
      errorCode: 'EOF_OFFSET_MISMATCH',
      reason: {
        en: 'Raw .crystal buffer has invalid file header magic; cannot establish authoritative EOF offset.',
        ar: 'ترويسة الملف الخام غير صالحة؛ تعذّر تحديد إزاحة EOF الموثوقة.',
      },
    };
  }

  const dv = new DataView(rawBuffer.buffer, rawBuffer.byteOffset, rawBuffer.byteLength);
  const version = dv.getUint16(12, true);
  if (version !== 0x0001) {
    return {
      ok: false,
      errorCode: 'EOF_OFFSET_MISMATCH',
      reason: {
        en: `Unsupported .crystal version 0x${version.toString(16)}; expected 0x0001.`,
        ar: `إصدار .crystal غير مدعوم 0x${version.toString(16)}؛ المتوقع 0x0001.`,
      },
    };
  }

  const totalEpochs = dv.getUint32(27, true);
  const totalFrames = dv.getUint32(31, true);
  const headerFlags = dv.getUint32(35, true);
  const isPureBinary = (headerFlags & 0x08) !== 0;

  let cursor = 64;
  if (!isPureBinary) {
    if (cursor + 4 > rawBuffer.length) {
      return {
        ok: false,
        errorCode: 'EOF_OFFSET_MISMATCH',
        reason: {
          en: 'Truncated Web Archive metadata length field before Epoch #0.',
          ar: 'حقل طول البيانات الوصفية لأرشيف الويب مبتور قبل الحقبة #0.',
        },
      };
    }
    const metaLen = dv.getUint32(cursor, true);
    cursor += 4;
    if (cursor + metaLen > rawBuffer.length) {
      return {
        ok: false,
        errorCode: 'EOF_OFFSET_MISMATCH',
        reason: {
          en: 'Truncated Web Archive metadata payload before Epoch #0.',
          ar: 'حمولة البيانات الوصفية لأرشيف الويب مبتورة قبل الحقبة #0.',
        },
      };
    }
    cursor += metaLen;
  }

  const epochHeaderOffsets: number[] = [];
  let sumFrameCounts = 0;
  for (let e = 0; e < totalEpochs; e++) {
    if (cursor + 48 > rawBuffer.length) {
      return {
        ok: false,
        errorCode: 'EOF_OFFSET_MISMATCH',
        reason: {
          en: `Truncated epoch header at raw offset ${cursor} (Epoch #${e}).`,
          ar: `ترويسة الحقبة مبتورة عند الإزاحة الخام ${cursor} (الحقبة #${e}).`,
        },
      };
    }
    epochHeaderOffsets.push(cursor);
    const frameCount = dv.getUint8(cursor + 4);
    if (frameCount < 1) {
      return {
        ok: false,
        errorCode: 'EOF_OFFSET_MISMATCH',
        reason: {
          en: `Invalid epoch frameCount (0) in Epoch #${e} at raw offset ${cursor}.`,
          ar: `عدد إطارات غير صالح (0) في الحقبة #${e} عند الإزاحة الخام ${cursor}.`,
        },
      };
    }
    sumFrameCounts += frameCount;
    cursor += 48;
    for (let f = 0; f < frameCount; f++) {
      if (cursor + 32 > rawBuffer.length) {
        return {
          ok: false,
          errorCode: 'EOF_OFFSET_MISMATCH',
          reason: {
            en: `Truncated frame header at raw offset ${cursor} (Epoch #${e}).`,
            ar: `ترويسة الإطار مبتورة عند الإزاحة الخام ${cursor} (الحقبة #${e}).`,
          },
        };
      }
      const payloadLen = dv.getUint16(cursor + 30, true);
      if (cursor + 32 + payloadLen > rawBuffer.length) {
        return {
          ok: false,
          errorCode: 'EOF_OFFSET_MISMATCH',
          reason: {
            en: `Truncated frame payload at raw offset ${cursor} (Epoch #${e}).`,
            ar: `حمولة الإطار مبتورة عند الإزاحة الخام ${cursor} (الحقبة #${e}).`,
          },
        };
      }
      cursor += 32 + payloadLen;
    }
  }

  if (totalEpochs === 0 && totalFrames !== 0) {
    return {
      ok: false,
      errorCode: 'EOF_OFFSET_MISMATCH',
      reason: {
        en: `Container header count mismatch: totalEpochs is 0, but totalFrames declares ${totalFrames}.`,
        ar: `تعارض في عدادات ترويسة الملف: totalEpochs يساوي 0 بينما totalFrames يصرّح بـ ${totalFrames}.`,
      },
    };
  }

  if (sumFrameCounts !== totalFrames) {
    return {
      ok: false,
      errorCode: 'EOF_OFFSET_MISMATCH',
      reason: {
        en: `Container header count mismatch: totalFrames declares ${totalFrames}, but parsed epoch headers sum to ${sumFrameCounts} frame(s).`,
        ar: `تعارض في عدادات ترويسة الملف: totalFrames يصرّح بـ ${totalFrames} بينما مجموع إطارات الحقب المقروءة يساوي ${sumFrameCounts}.`,
      },
    };
  }

  return {
    ok: true,
    layout: {
      eofOffset: cursor,
      totalEpochs,
      totalFrames,
      headerFlags,
      isPureBinary,
      epochHeaderOffsets,
    },
  };
}

/**
 * Verifies the 16-byte terminal CRYS_EOF trailer at exact byte offset `eofOffset`
 * against the entire raw `.crystal` buffer.
 */
export function verifyRawEofTrailer(buffer: Uint8Array, eofOffset: number): EofValidationResult {
  if (!Number.isInteger(eofOffset) || eofOffset < 64 || eofOffset + EOF_TRAILER_LEN > buffer.length) {
    const trailingByteCount = Math.max(0, buffer.length - Math.max(0, eofOffset));
    return {
      present: false,
      magicValid: false,
      statusCode: 0,
      statusValid: false,
      crcValid: false,
      trailingByteCount,
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      eofOffset,
      errorCode: 'EOF_MISSING',
      reason: {
        en: `Terminal 16-byte CRYS_EOF trailer is missing or truncated at byte offset ${eofOffset} (${trailingByteCount} remaining byte(s)).`,
        ar: `ذيل CRYS_EOF الطرفي (16 بايت) مفقود أو مبتور عند الإزاحة ${eofOffset} (${trailingByteCount} بايت متبقية).`,
      },
    };
  }

  const decoder = new TextDecoder();
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const eofMagic = decoder.decode(buffer.subarray(eofOffset, eofOffset + 8));
  const trailingByteCount = buffer.length - (eofOffset + EOF_TRAILER_LEN);

  if (eofMagic !== EOF_MARKER_STR) {
    return {
      present: true,
      magicValid: false,
      statusCode: 0,
      statusValid: false,
      crcValid: false,
      trailingByteCount,
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      eofOffset,
      errorCode: 'EOF_MAGIC_INVALID',
      reason: {
        en: `Invalid terminal EOF magic at offset ${eofOffset}: expected "CRYS_EOF".`,
        ar: `معرّف ذيل EOF غير صالح عند الإزاحة ${eofOffset}: المتوقع "CRYS_EOF".`,
      },
    };
  }

  const eofCode = view.getUint32(eofOffset + 8, true);
  const statusValid = eofCode === EOF_CODE_NORMAL || eofCode === EOF_CODE_BROWNOUT;
  const storedEofCrc = view.getUint32(eofOffset + 12, true).toString(16).padStart(8, '0');
  const recomputedEofCrc = crc32c(buffer.subarray(0, eofOffset + 12));
  const crcValid = storedEofCrc === recomputedEofCrc;

  if (!crcValid) {
    return {
      present: true,
      magicValid: true,
      statusCode: eofCode,
      statusValid,
      crcValid: false,
      trailingByteCount,
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      eofOffset,
      expectedCrc32c: recomputedEofCrc,
      actualCrc32c: storedEofCrc,
      errorCode: 'EOF_CRC_MISMATCH',
      reason: {
        en: `EOF trailer CRC32C mismatch at offset ${eofOffset + 12}: expected 0x${recomputedEofCrc.toUpperCase()}, got 0x${storedEofCrc.toUpperCase()}.`,
        ar: `فشل فحص CRC32C لذيل EOF عند الإزاحة ${eofOffset + 12}: المتوقع 0x${recomputedEofCrc.toUpperCase()} والمقروء 0x${storedEofCrc.toUpperCase()}.`,
      },
    };
  }

  if (!statusValid) {
    const statusHex = '0x' + (eofCode >>> 0).toString(16).toUpperCase().padStart(8, '0');
    return {
      present: true,
      magicValid: true,
      statusCode: eofCode,
      statusValid: false,
      crcValid: true,
      trailingByteCount,
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      eofOffset,
      expectedCrc32c: recomputedEofCrc,
      actualCrc32c: storedEofCrc,
      errorCode: 'EOF_STATUS_INVALID',
      reason: {
        en: `Unsupported or invalid EOF status code ${statusHex} (allowed v0.1 values: 0x00000000, 0xDEAD0001).`,
        ar: `رمز حالة ذيل EOF غير مدعوم أو غير صالح ${statusHex} (القيم المسموح بها في v0.1: 0x00000000، 0xDEAD0001).`,
      },
    };
  }

  if (trailingByteCount > 0) {
    return {
      present: true,
      magicValid: true,
      statusCode: eofCode,
      statusValid: true,
      crcValid: true,
      trailingByteCount,
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      eofOffset,
      expectedCrc32c: recomputedEofCrc,
      actualCrc32c: storedEofCrc,
      errorCode: 'EOF_TRAILING_BYTES',
      reason: {
        en: `Non-canonical .crystal file: ${trailingByteCount} unexpected trailing byte(s) found after terminal CRYS_EOF trailer.`,
        ar: `ملف .crystal غير قياسي: تم رصد ${trailingByteCount} بايت إضافية غير متوقعة بعد ذيل CRYS_EOF الطرفي.`,
      },
    };
  }

  return {
    present: true,
    magicValid: true,
    statusCode: eofCode,
    statusValid: true,
    crcValid: true,
    trailingByteCount: 0,
    isValid: true,
    mode: 'BINARY',
    verificationSource: 'RAW_BYTES',
    eofOffset,
    expectedCrc32c: recomputedEofCrc,
    actualCrc32c: storedEofCrc,
  };
}

/**
 * Checks consistency between file header INCOMPLETE_EPOCH flag, epoch incomplete flags,
 * and EOF status code according to existing v0.1 C99/Web Archive semantics.
 *
 * NOTE (v0.1 ambiguity preserved): When `crystal_brownout_isr_flush()` fires with zero
 * unflushed frames in the ring buffer (`crystal_node.c:61-63, 262-270`), the C99 SDK emits
 * `EOF=0xDEAD0001` with `headerIncomplete=false` and no epoch flagged incomplete.
 * That specific combination is NOT rejected here and is treated as an incomplete brownout recording.
 */
export function validateBrownoutConsistency(
  headerIncompleteFlag: boolean,
  epochs: Pick<EpochBlock, 'epochIndex' | 'incompleteBrownout'>[],
  eofStatusCode: number
): { valid: boolean; brownoutDetected: boolean; reason?: { en: string; ar: string } } {
  const anyEpochIncomplete = epochs.some(e => Boolean(e.incompleteBrownout));
  const lastEpochIncomplete = epochs.length > 0 && Boolean(epochs[epochs.length - 1].incompleteBrownout);
  const eofIsBrownout = eofStatusCode === EOF_CODE_BROWNOUT;
  const eofIsNormal = eofStatusCode === EOF_CODE_NORMAL;

  if (!eofIsBrownout && !eofIsNormal) {
    return {
      valid: false,
      brownoutDetected: headerIncompleteFlag || anyEpochIncomplete,
      reason: {
        en: `Invalid EOF status code 0x${(eofStatusCode >>> 0).toString(16).toUpperCase().padStart(8, '0')} during brownout consistency check.`,
        ar: `رمز حالة EOF غير صالح أثناء فحص اتساق الانقطاع الكهربائي.`,
      },
    };
  }

  if (headerIncompleteFlag && eofIsNormal) {
    return {
      valid: false,
      brownoutDetected: true,
      reason: {
        en: 'Contradictory recording flags: file header sets INCOMPLETE_EPOCH, but EOF trailer declares NORMAL_EOF (0x00000000).',
        ar: 'تعارض في وسوم السجل: ترويسة الملف تحدد INCOMPLETE_EPOCH بينما ذيل EOF يصرّح بـ NORMAL_EOF (0x00000000).',
      },
    };
  }

  if (anyEpochIncomplete && eofIsNormal) {
    return {
      valid: false,
      brownoutDetected: true,
      reason: {
        en: 'Contradictory recording flags: epoch header sets INCOMPLETE_EPOCH, but EOF trailer declares NORMAL_EOF (0x00000000).',
        ar: 'تعارض في وسوم السجل: ترويسة حقبة تحدد INCOMPLETE_EPOCH بينما ذيل EOF يصرّح بـ NORMAL_EOF (0x00000000).',
      },
    };
  }

  if (anyEpochIncomplete && !headerIncompleteFlag) {
    return {
      valid: false,
      brownoutDetected: true,
      reason: {
        en: 'Contradictory recording flags: epoch header sets INCOMPLETE_EPOCH, but file header INCOMPLETE_EPOCH flag is cleared.',
        ar: 'تعارض في وسوم السجل: ترويسة حقبة تحدد INCOMPLETE_EPOCH بينما علم INCOMPLETE_EPOCH غير مفعّل في ترويسة الملف.',
      },
    };
  }

  if (headerIncompleteFlag && eofIsBrownout && epochs.length > 0 && !lastEpochIncomplete) {
    return {
      valid: false,
      brownoutDetected: true,
      reason: {
        en: 'Contradictory recording flags: file header and EOF declare INCOMPLETE_BROWNOUT_EOF, but final epoch is not flagged INCOMPLETE_EPOCH.',
        ar: 'تعارض في وسوم السجل: ترويسة الملف وذيل EOF يعلنان انقطاع طاقة لكن الحقبة الأخيرة ليست موسومة بـ INCOMPLETE_EPOCH.',
      },
    };
  }

  return {
    valid: true,
    brownoutDetected: headerIncompleteFlag || anyEpochIncomplete || eofIsBrownout,
  };
}

/**
 * Explicit sentinel representing an interactive preset scenario with no binary .crystal EOF trailer.
 */
export function createSimulatedPresetEofValidation(): EofValidationResult {
  return {
    present: false,
    magicValid: false,
    statusCode: 0,
    statusValid: false,
    crcValid: false,
    trailingByteCount: 0,
    isValid: false,
    mode: 'SIMULATED_PRESET',
    verificationSource: 'SIMULATED_PRESET',
    reason: {
      en: 'Simulated preset scenario has no binary CRYS_EOF trailer; EOF verification is not applicable.',
      ar: 'السيناريو المحاكى لا يحتوي على ذيل CRYS_EOF ثنائي؛ التحقق من ذيل EOF غير قابل للتطبيق.',
    },
  };
}

/**
 * Strictly validates an `EofValidationResult` object without trusting `isValid` alone.
 * Fails closed on undefined, null, non-object, missing fields, invalid types, or contradictory fields.
 */
function validateEofObjectStrict(eofValidation: unknown): {
  ok: boolean;
  normalized?: EofValidationResult;
  failure?: EofValidationResult;
} {
  if (!eofValidation || typeof eofValidation !== 'object' || Array.isArray(eofValidation)) {
    return {
      ok: false,
      failure: {
        present: false,
        magicValid: false,
        statusCode: 0,
        statusValid: false,
        crcValid: false,
        trailingByteCount: 0,
        isValid: false,
        errorCode: 'EOF_MISSING_VALIDATION',
        reason: {
          en: 'Missing mandatory EOF validation result; binary audit fails closed.',
          ar: 'نتيجة التحقق الإلزامي من ذيل EOF مفقودة؛ تم رفض التدقيق الثنائي (Fail-Closed).',
        },
      },
    };
  }

  const e = eofValidation as Partial<EofValidationResult>;

  // Check if caller passed a known failure result first so we preserve its specific errorCode
  const hasExplicitBoolFields =
    typeof e.present === 'boolean' &&
    typeof e.magicValid === 'boolean' &&
    typeof e.statusValid === 'boolean' &&
    typeof e.crcValid === 'boolean' &&
    typeof e.isValid === 'boolean' &&
    typeof e.statusCode === 'number' &&
    Number.isInteger(e.statusCode) &&
    typeof e.trailingByteCount === 'number' &&
    Number.isInteger(e.trailingByteCount) &&
    e.trailingByteCount >= 0;

  if (!hasExplicitBoolFields) {
    return {
      ok: false,
      failure: {
        present: false,
        magicValid: false,
        statusCode: 0,
        statusValid: false,
        crcValid: false,
        trailingByteCount: 0,
        isValid: false,
        errorCode: 'EOF_MALFORMED_VALIDATION',
        reason: {
          en: 'Malformed EOF validation object: required fields are missing or have invalid types.',
          ar: 'كائن التحقق من ذيل EOF غير صالح: الحقول الإلزامية مفقودة أو بأنواع غير صحيحة.',
        },
      },
    };
  }

  if (e.mode === 'SIMULATED_PRESET') {
    return {
      ok: false,
      failure: {
        present: false,
        magicValid: false,
        statusCode: 0,
        statusValid: false,
        crcValid: false,
        trailingByteCount: 0,
        isValid: false,
        mode: 'SIMULATED_PRESET',
        errorCode: 'EOF_MISSING_VALIDATION',
        reason: {
          en: 'Simulated preset marker cannot satisfy mandatory binary EOF validation.',
          ar: 'وسم السيناريو المحاكى لا يفي بمتطلب التحقق الثنائي الإلزامي من ذيل EOF.',
        },
      },
    };
  }

  const statusAllowed = e.statusCode === EOF_CODE_NORMAL || e.statusCode === EOF_CODE_BROWNOUT;
  const crcStringsValid =
    isValidHex8(e.expectedCrc32c) &&
    isValidHex8(e.actualCrc32c) &&
    e.expectedCrc32c.toLowerCase() === e.actualCrc32c.toLowerCase();

  // If the object itself reports failure, return it preserving its errorCode
  if (!e.isValid) {
    return {
      ok: false,
      failure: e as EofValidationResult,
    };
  }

  // Strictly verify every field agrees with isValid === true (never trust isValid boolean alone)
  const fieldsConsistent =
    e.present === true &&
    e.magicValid === true &&
    e.statusValid === true &&
    statusAllowed &&
    e.crcValid === true &&
    e.trailingByteCount === 0 &&
    e.mode === 'BINARY' &&
    e.errorCode === undefined &&
    crcStringsValid;

  if (!fieldsConsistent) {
    return {
      ok: false,
      failure: {
        present: Boolean(e.present),
        magicValid: Boolean(e.magicValid),
        statusCode: e.statusCode!,
        statusValid: Boolean(e.statusValid) && statusAllowed,
        crcValid: Boolean(e.crcValid) && crcStringsValid,
        trailingByteCount: e.trailingByteCount!,
        isValid: false,
        verificationSource: 'METADATA_ONLY',
        expectedCrc32c: typeof e.expectedCrc32c === 'string' ? e.expectedCrc32c : undefined,
        actualCrc32c: typeof e.actualCrc32c === 'string' ? e.actualCrc32c : undefined,
        errorCode: 'EOF_MALFORMED_VALIDATION',
        reason: {
          en: 'Contradictory or incomplete EOF validation fields: cannot accept isValid=true without mode="BINARY", valid present/magic/status/CRC32C, and zero trailing bytes.',
          ar: 'تعارض أو نقص في حقول التحقق من ذيل EOF: لا يمكن قبول isValid=true دون mode="BINARY" وتطابق جميع الحقول وعدم وجود بايتات إضافية.',
        },
      },
    };
  }

  return {
    ok: true,
    normalized: {
      ...(e as EofValidationResult),
      // Caller-supplied object is strictly metadata-only until verified against rawBuffer.
      verificationSource: 'METADATA_ONLY',
    },
  };
}

function makeFailureResult(params: {
  integrityValid: boolean;
  integrityCheckStatus?: TamperAuditResult['integrityCheckStatus'];
  structureValid: boolean;
  brownoutDetected: boolean;
  eofVerified: boolean;
  eofCheckStatus?: TamperAuditResult['eofCheckStatus'];
  headerCrcVerified: boolean;
  epochDigestVerified?: boolean;
  verificationScope: TamperAuditResult['verificationScope'];
  eofValidation?: EofValidationResult;
  tamperedFrameId?: number | null;
  tamperedEpochIndex?: number | null;
  expectedHash?: string;
  actualHash?: string;
  inspectedBlocksCount: number;
  inspectedEpochsCount: number;
  limitations?: string[];
  en: string;
  ar: string;
}): TamperAuditResult {
  const integrityCheckStatus =
    params.integrityCheckStatus ?? (params.integrityValid ? 'VERIFIED' : 'NOT_VERIFIED');
  return {
    isValid: false,
    integrityValid: params.integrityValid,
    integrityCheckStatus,
    structureValid: params.structureValid,
    completeness: 'INVALID',
    brownoutDetected: params.brownoutDetected,
    eofVerified: params.eofVerified,
    eofCheckStatus: params.eofCheckStatus ?? (params.eofVerified ? 'VERIFIED' : 'NOT_CHECKED'),
    headerCrcVerified: params.headerCrcVerified,
    epochDigestVerified: params.epochDigestVerified ?? false,
    verificationStatus: 'FAILED',
    verificationScope: params.verificationScope,
    limitations: params.limitations,
    tamperedFrameId: params.tamperedFrameId ?? null,
    tamperedEpochIndex: params.tamperedEpochIndex ?? null,
    incompleteBrownoutDetected: params.brownoutDetected,
    eofValidation: params.eofValidation,
    expectedHash: params.expectedHash,
    actualHash: params.actualHash,
    inspectedBlocksCount: params.inspectedBlocksCount,
    inspectedEpochsCount: params.inspectedEpochsCount,
    explanation: { en: params.en, ar: params.ar },
  };
}

function makeEofFailureResult(
  eofValidation: EofValidationResult,
  incompleteBrownoutDetected: boolean,
  inspectedBlocksCount: number,
  inspectedEpochsCount: number,
  verificationScope: TamperAuditResult['verificationScope'],
  headerCrcVerified: boolean,
  limitations?: string[],
  epochDigestVerified = false,
  eofTrailerInspected?: boolean
): TamperAuditResult {
  const errCode = eofValidation.errorCode;
  // Unusable/missing EOF evidence or unestablished authoritative EOF offset means EOF was NOT actually inspected.
  const eofOffsetUnestablished =
    (errCode === 'EOF_OFFSET_MISMATCH' || errCode === 'EOF_MISSING') &&
    eofValidation.eofOffset === undefined;
  const eofNotInspected =
    eofTrailerInspected === false ||
    errCode === 'EOF_MISSING_VALIDATION' ||
    errCode === 'EOF_MALFORMED_VALIDATION' ||
    errCode === 'EOF_RAW_BUFFER_REQUIRED' ||
    eofOffsetUnestablished;
  const isChecksumFailure = !eofNotInspected && errCode === 'EOF_CRC_MISMATCH';
  // Only claim verified integrity if cryptographic frame+epoch verification ACTUALLY succeeded
  // AND the failure is solely a trailing-byte or brownout-flag structural contradiction on the raw trailer.
  const preserveVerifiedIntegrity =
    epochDigestVerified &&
    (errCode === 'EOF_TRAILING_BYTES' || errCode === 'EOF_BROWNOUT_MISMATCH');

  return makeFailureResult({
    integrityValid: preserveVerifiedIntegrity,
    integrityCheckStatus: isChecksumFailure
      ? 'FAILED'
      : preserveVerifiedIntegrity
      ? 'VERIFIED'
      : 'NOT_VERIFIED',
    structureValid: false,
    brownoutDetected: incompleteBrownoutDetected,
    eofVerified: false,
    eofCheckStatus: eofNotInspected ? 'NOT_CHECKED' : 'FAILED',
    headerCrcVerified,
    epochDigestVerified,
    verificationScope,
    eofValidation,
    expectedHash: eofValidation.expectedCrc32c,
    actualHash: eofValidation.actualCrc32c,
    inspectedBlocksCount,
    inspectedEpochsCount,
    limitations,
    en: eofValidation.reason?.en || `EOF trailer validation failed (${errCode || 'EOF_INVALID'}).`,
    ar: eofValidation.reason?.ar || `فشل التحقق من ذيل الملف EOF (${errCode || 'EOF_INVALID'}).`,
  });
}

function verifyAuthoritativeEof(
  eofValidation: unknown,
  rawBuffer: Uint8Array | undefined,
  headerIncompleteFlag: boolean,
  epochs: Pick<EpochBlock, 'epochIndex' | 'incompleteBrownout'>[],
  inspectedBlocksCount: number,
  inspectedEpochsCount: number,
  verificationScope: TamperAuditResult['verificationScope'],
  headerCrcVerified: boolean,
  limitations?: string[],
  expectedEofOffset?: number,
  epochDigestVerified = false
):
  | { ok: true; eof: EofValidationResult; brownoutDetected: boolean; rawLayout: RawContainerLayout }
  | { ok: false; result: TamperAuditResult } {
  const strict = validateEofObjectStrict(eofValidation);
  if (!strict.ok || !strict.normalized) {
    const failure = strict.failure!;
    // R01F-03: Never allow a caller-supplied EofValidationResult with isValid:false (e.g. forged EOF_CRC_MISMATCH)
    // to dictate eofCheckStatus='FAILED' or integrityCheckStatus='FAILED' without inspecting rawBuffer.
    if (
      rawBuffer instanceof Uint8Array &&
      failure.errorCode !== 'EOF_MISSING_VALIDATION' &&
      failure.errorCode !== 'EOF_MALFORMED_VALIDATION'
    ) {
      const parsedOnFail = parseRawContainerLayout(rawBuffer);
      if (parsedOnFail.ok) {
        const rawTrailerCheck = verifyRawEofTrailer(rawBuffer, parsedOnFail.layout.eofOffset);
        if (!rawTrailerCheck.isValid) {
          return {
            ok: false,
            result: makeEofFailureResult(
              rawTrailerCheck,
              headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
              inspectedBlocksCount,
              inspectedEpochsCount,
              verificationScope,
              headerCrcVerified,
              limitations,
              epochDigestVerified,
              true
            ),
          };
        }
        // Raw EOF trailer actually passed, so the failure is strictly a caller metadata contradiction.
        const contradictionFailure: EofValidationResult = {
          ...failure,
          isValid: false,
          verificationSource: 'METADATA_ONLY',
          reason: {
            en: `Caller-supplied EOF metadata reported failure (${failure.errorCode || 'EOF_INVALID'}) while raw trailer at offset ${parsedOnFail.layout.eofOffset} passed inspection (metadata contradiction; raw EOF not marked failed).`,
            ar: `أبلغت البيانات الوصفية الممرّرة عن فشل EOF (${failure.errorCode || 'EOF_INVALID'}) بينما نجح فحص الذيل الخام عند الإزاحة ${parsedOnFail.layout.eofOffset} (تعارض وصفي).`,
          },
        };
        return {
          ok: false,
          result: makeEofFailureResult(
            contradictionFailure,
            headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
            inspectedBlocksCount,
            inspectedEpochsCount,
            verificationScope,
            headerCrcVerified,
            limitations,
            epochDigestVerified,
            false
          ),
        };
      }
    }
    const uninspectedFailure: EofValidationResult = {
      ...failure,
      isValid: false,
      verificationSource: 'METADATA_ONLY',
      reason: failure.reason ?? {
        en: `Caller-supplied EOF metadata reported failure (${failure.errorCode || 'EOF_INVALID'}); raw buffer trailer was not inspected.`,
        ar: `أبلغت البيانات الوصفية الممرّرة عن فشل EOF (${failure.errorCode || 'EOF_INVALID'})؛ لم يُفحص ذيل المخزن الخام.`,
      },
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        uninspectedFailure,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        false
      ),
    };
  }

  const metadataEof = strict.normalized;

  // Priority 1: A caller-provided EofValidationResult is NEVER equivalent to raw-byte verification.
  // Authoritative binary verification MUST supply the original rawBuffer.
  if (!(rawBuffer instanceof Uint8Array)) {
    const missingRaw: EofValidationResult = {
      ...metadataEof,
      isValid: false,
      verificationSource: 'METADATA_ONLY',
      errorCode: 'EOF_RAW_BUFFER_REQUIRED',
      reason: {
        en: 'Authoritative raw .crystal buffer is required to verify the terminal CRYS_EOF trailer; metadata-only EofValidationResult cannot satisfy binary EOF verification.',
        ar: 'يلزم توفير مخزن .crystal الخام الأصلي للتحقق من ذيل CRYS_EOF الطرفي؛ لا تكفي نتيجة EofValidationResult الوصفية وحدها.',
      },
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        missingRaw,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        false
      ),
    };
  }

  const parsedLayout = parseRawContainerLayout(rawBuffer);
  if (!parsedLayout.ok) {
    const layoutFailure: EofValidationResult = {
      present: false,
      magicValid: false,
      statusCode: 0,
      statusValid: false,
      crcValid: false,
      trailingByteCount: Math.max(0, rawBuffer.length - 64),
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      errorCode: parsedLayout.errorCode || 'EOF_OFFSET_MISMATCH',
      reason: parsedLayout.reason,
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        layoutFailure,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        false
      ),
    };
  }

  const rawLayout = parsedLayout.layout;
  const terminalOffset = rawBuffer.length - EOF_TRAILER_LEN;

  if (
    expectedEofOffset !== undefined &&
    (!Number.isInteger(expectedEofOffset) || expectedEofOffset !== rawLayout.eofOffset)
  ) {
    const offsetMismatch: EofValidationResult = {
      present: false,
      magicValid: false,
      statusCode: 0,
      statusValid: false,
      crcValid: false,
      trailingByteCount: Math.max(0, rawBuffer.length - (Number.isInteger(expectedEofOffset) ? expectedEofOffset + EOF_TRAILER_LEN : rawLayout.eofOffset + EOF_TRAILER_LEN)),
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      eofOffset: rawLayout.eofOffset,
      errorCode: 'EOF_OFFSET_MISMATCH',
      reason: {
        en: `Supplied EOF offset (${expectedEofOffset}) does not match actual end of decoded epochs (${rawLayout.eofOffset}).`,
        ar: `إزاحة EOF الممرّرة (${expectedEofOffset}) لا تطابق النهاية الفعلية للحقب المفكوكة (${rawLayout.eofOffset}).`,
      },
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        offsetMismatch,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        false
      ),
    };
  }

  if (
    metadataEof.eofOffset !== undefined &&
    (!Number.isInteger(metadataEof.eofOffset) || metadataEof.eofOffset !== rawLayout.eofOffset)
  ) {
    const metaOffsetMismatch: EofValidationResult = {
      present: false,
      magicValid: false,
      statusCode: 0,
      statusValid: false,
      crcValid: false,
      trailingByteCount: Math.max(0, rawBuffer.length - (rawLayout.eofOffset + EOF_TRAILER_LEN)),
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      eofOffset: rawLayout.eofOffset,
      errorCode: 'EOF_OFFSET_MISMATCH',
      reason: {
        en: `Metadata EOF offset (${metadataEof.eofOffset}) does not match actual end of decoded epochs (${rawLayout.eofOffset}).`,
        ar: `إزاحة EOF في البيانات الوصفية (${metadataEof.eofOffset}) لا تطابق النهاية الفعلية للحقب المفكوكة (${rawLayout.eofOffset}).`,
      },
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        metaOffsetMismatch,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        false
      ),
    };
  }

  // Always verify starting at the exact parsed end-of-epochs offset (catches junk before a decoy terminal trailer).
  const rawCheck = verifyRawEofTrailer(rawBuffer, rawLayout.eofOffset);
  if (!rawCheck.isValid) {
    return {
      ok: false,
      result: makeEofFailureResult(
        rawCheck,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        true
      ),
    };
  }

  if (rawLayout.eofOffset !== terminalOffset) {
    const offsetMismatch: EofValidationResult = {
      ...rawCheck,
      isValid: false,
      errorCode: 'EOF_OFFSET_MISMATCH',
      reason: {
        en: `Parsed end-of-epochs EOF offset (${rawLayout.eofOffset}) does not match terminal trailer offset (${terminalOffset}).`,
        ar: `إزاحة EOF عند نهاية الحقب (${rawLayout.eofOffset}) لا تطابق إزاحة الذيل الطرفي (${terminalOffset}).`,
      },
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        offsetMismatch,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        true
      ),
    };
  }

  if (
    rawCheck.statusCode !== metadataEof.statusCode ||
    rawCheck.actualCrc32c?.toLowerCase() !== metadataEof.actualCrc32c?.toLowerCase()
  ) {
    const mismatch: EofValidationResult = {
      ...rawCheck,
      isValid: false,
      errorCode: 'EOF_METADATA_MISMATCH',
      reason: {
        en: 'Raw terminal CRYS_EOF trailer bytes were inspected and valid, but caller-supplied eofValidation metadata contradicts them.',
        ar: 'تم فحص بايتات ذيل CRYS_EOF الخام وهي صالحة، لكن بيانات eofValidation الممرّرة تتعارض معها.',
      },
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        mismatch,
        headerIncompleteFlag || epochs.some(e => Boolean(e.incompleteBrownout)),
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        true
      ),
    };
  }

  const consistency = validateBrownoutConsistency(headerIncompleteFlag, epochs, rawCheck.statusCode);
  if (!consistency.valid) {
    const mismatch: EofValidationResult = {
      ...rawCheck,
      isValid: false,
      errorCode: 'EOF_BROWNOUT_MISMATCH',
      reason: consistency.reason,
    };
    return {
      ok: false,
      result: makeEofFailureResult(
        mismatch,
        consistency.brownoutDetected,
        inspectedBlocksCount,
        inspectedEpochsCount,
        verificationScope,
        headerCrcVerified,
        limitations,
        epochDigestVerified,
        true
      ),
    };
  }

  return {
    ok: true,
    eof: rawCheck,
    brownoutDetected: consistency.brownoutDetected,
    rawLayout,
  };
}

/**
 * Audits an array of flight frames + chained SHA-256 Epoch sequence + mandatory raw-byte EOF verification.
 * Fails closed whenever EOF validation is missing, undefined, malformed, contradictory, or unbacked by rawBuffer.
 * Note: Chained SHA-256 integrity does NOT provide device origin authentication.
 */
export function auditCryptographicChain(
  frames: FlightFrame[],
  epochSize = 3,
  lastEpochIncompleteBrownout = false,
  precomputedBinaryEpochs?: EpochBlock[],
  eofValidation?: EofValidationResult,
  rawBuffer?: Uint8Array,
  expectedEofOffset?: number
): TamperAuditResult {
  return runAuditInternal(
    frames,
    epochSize,
    lastEpochIncompleteBrownout,
    precomputedBinaryEpochs,
    eofValidation,
    rawBuffer,
    false,
    expectedEofOffset
  );
}

/**
 * Explicitly audits an in-memory simulated preset scenario that has NO binary `.crystal` EOF trailer.
 * Never reports `eofVerified: true` or claims binary container verification.
 */
export function auditSimulatedPreset(
  frames: FlightFrame[],
  epochSize = 3,
  lastEpochIncompleteBrownout = false
): TamperAuditResult {
  return runAuditInternal(
    frames,
    epochSize,
    lastEpochIncompleteBrownout,
    undefined,
    createSimulatedPresetEofValidation(),
    undefined,
    true,
    undefined
  );
}

function verifyRawEpochHeaderBytes(
  hdrBytes: Uint8Array,
  ep: EpochBlock
): { ok: true } | { ok: false; expectedHash?: string; actualHash?: string; en: string; ar: string } {
  if (hdrBytes.length !== 48) {
    return {
      ok: false,
      en: `Epoch #${ep.epochIndex} raw header length invalid: expected 48B, got ${hdrBytes.length}B.`,
      ar: `طول ترويسة الحقبة الخام #${ep.epochIndex} غير صالح: المتوقع 48 بايت والموجود ${hdrBytes.length} بايت.`,
    };
  }
  const recomputedHdrCrc = crc32c(hdrBytes.subarray(0, 42));
  const storedRawHdrCrc = readUint32LeHex(hdrBytes, 42);
  if (
    recomputedHdrCrc !== storedRawHdrCrc ||
    (ep.headerCrc32c && ep.headerCrc32c.toLowerCase() !== recomputedHdrCrc)
  ) {
    return {
      ok: false,
      expectedHash: recomputedHdrCrc,
      actualHash: storedRawHdrCrc,
      en: `Epoch #${ep.epochIndex} raw 48-byte header CRC32C mismatch (expected 0x${recomputedHdrCrc.toUpperCase()}, got 0x${storedRawHdrCrc.toUpperCase()}).`,
      ar: `فشل إعادة حساب CRC32C لترويسة الحقبة الخام (48 بايت) عند الحقبة #${ep.epochIndex}.`,
    };
  }

  const hdrDv = new DataView(hdrBytes.buffer, hdrBytes.byteOffset, hdrBytes.byteLength);
  const rawEpochIndex = hdrDv.getUint32(0, true);
  const rawFrameCount = hdrDv.getUint8(4);
  const rawFlags = hdrDv.getUint8(5);
  const rawIncomplete = (rawFlags & 0x01) !== 0;
  const rawStartFrameId = hdrDv.getUint32(6, true);
  const rawMerkleRoot = bytesToHexLower(hdrBytes.subarray(10, 42));

  if (rawEpochIndex !== ep.epochIndex) {
    return {
      ok: false,
      en: `Epoch #${ep.epochIndex} raw header epochIndex mismatch: header encodes #${rawEpochIndex}, metadata declares #${ep.epochIndex}.`,
      ar: `عدم تطابق epochIndex في ترويسة الحقبة الخام #${ep.epochIndex}: الترويسة تحوي #${rawEpochIndex}.`,
    };
  }
  if (rawFrameCount !== ep.frameCount) {
    return {
      ok: false,
      en: `Epoch #${ep.epochIndex} raw header frameCount mismatch: header encodes ${rawFrameCount}, metadata declares ${ep.frameCount}.`,
      ar: `عدم تطابق frameCount في ترويسة الحقبة الخام #${ep.epochIndex}: الترويسة تحوي ${rawFrameCount}.`,
    };
  }
  if (rawIncomplete !== Boolean(ep.incompleteBrownout)) {
    return {
      ok: false,
      en: `Epoch #${ep.epochIndex} raw header INCOMPLETE_EPOCH flag mismatch: header encodes ${rawIncomplete}, metadata declares ${Boolean(ep.incompleteBrownout)}.`,
      ar: `عدم تطابق علم INCOMPLETE_EPOCH في ترويسة الحقبة الخام #${ep.epochIndex}.`,
    };
  }
  if (rawStartFrameId !== ep.startFrameId) {
    return {
      ok: false,
      en: `Epoch #${ep.epochIndex} raw header startFrameId mismatch: header encodes #${rawStartFrameId}, metadata declares #${ep.startFrameId}.`,
      ar: `عدم تطابق startFrameId في ترويسة الحقبة الخام #${ep.epochIndex}: الترويسة تحوي #${rawStartFrameId}.`,
    };
  }
  if (rawMerkleRoot !== ep.merkleRoot.toLowerCase()) {
    return {
      ok: false,
      expectedHash: rawMerkleRoot,
      actualHash: ep.merkleRoot.toLowerCase(),
      en: `Epoch #${ep.epochIndex} raw header epoch digest mismatch: header bytes [10..41] do not match metadata digest.`,
      ar: `عدم تطابق ملخص الحقبة في الترويسة الخام #${ep.epochIndex}: البايتات [10..41] لا تطابق البيانات الوصفية.`,
    };
  }
  return { ok: true };
}

function uint8Equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function runAuditInternal(
  frames: FlightFrame[],
  epochSize: number,
  lastEpochIncompleteBrownout: boolean,
  precomputedBinaryEpochs: EpochBlock[] | undefined,
  eofValidation: EofValidationResult | undefined,
  rawBuffer: Uint8Array | undefined,
  allowSimulatedPreset: boolean,
  expectedEofOffset?: number
): TamperAuditResult {
  const safeFrames = Array.isArray(frames) ? frames : [];
  const hasEpochs = Array.isArray(precomputedBinaryEpochs) && precomputedBinaryEpochs.length > 0;

  // Reject ambiguous simulated preset calls that mix binary metadata or raw buffers
  if (allowSimulatedPreset && (rawBuffer !== undefined || hasEpochs)) {
    return makeFailureResult({
      integrityValid: false,
      structureValid: false,
      brownoutDetected: lastEpochIncompleteBrownout,
      eofVerified: false,
      eofCheckStatus: 'NOT_CHECKED',
      headerCrcVerified: false,
      epochDigestVerified: false,
      verificationScope: 'SIMULATED_PRESET',
      eofValidation,
      inspectedBlocksCount: 0,
      inspectedEpochsCount: 0,
      en: 'Ambiguous audit call: simulated preset mode cannot accept raw binary buffers or precomputed epoch metadata.',
      ar: 'استدعاء تدقيق غامض: وضع المحاكاة لا يقبل مخازن ثنائية خام أو بيانات حقب مسبقة الحساب.',
    });
  }

  // Reject inconsistent empty-frames + non-empty-epochs inputs
  if (safeFrames.length === 0) {
    if (hasEpochs) {
      return makeFailureResult({
        integrityValid: false,
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout || precomputedBinaryEpochs!.some(e => Boolean(e?.incompleteBrownout)),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'EMPTY',
        eofValidation,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: precomputedBinaryEpochs!.length,
        en: `Inconsistent recording: 0 frames supplied, but epoch metadata declares ${precomputedBinaryEpochs!.length} epoch(s).`,
        ar: `سجل غير متسق: تم تمرير 0 إطاراً بينما بيانات الحقب تصف ${precomputedBinaryEpochs!.length} حقبة/حقب.`,
      });
    }

    if (allowSimulatedPreset) {
      return {
        isValid: true,
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: true,
        completeness: 'EMPTY',
        brownoutDetected: false,
        eofVerified: false,
        eofCheckStatus: 'NOT_APPLICABLE',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationStatus: 'SIMULATED',
        verificationScope: 'SIMULATED_PRESET',
        limitations: ['Simulated preset has no frames and no binary EOF trailer; integrity is NOT_VERIFIED.'],
        tamperedFrameId: null,
        tamperedEpochIndex: null,
        incompleteBrownoutDetected: false,
        eofValidation: createSimulatedPresetEofValidation(),
        inspectedBlocksCount: 0,
        inspectedEpochsCount: 0,
        explanation: {
          en: 'No preset frames to verify (simulated mode; no binary EOF trailer; integrity NOT_VERIFIED).',
          ar: 'لا توجد إطارات محاكاة للتحقق (وضع محاكاة دون ذيل EOF ثنائي؛ النزاهة غير موثقة).',
        },
      };
    }

    // Empty binary recording (valid in v0.1 only with valid raw EOF trailer and zero epochs/frames in raw header).
    // Determine empty container scope upfront from readable 64B header so success & malformed-header failure stay consistent.
    const emptyRawLayoutResult = rawBuffer instanceof Uint8Array ? parseRawContainerLayout(rawBuffer) : null;
    let headerReadableWebArchive = false;
    let emptyHeaderFlags: number | undefined;
    if (rawBuffer instanceof Uint8Array && rawBuffer.length >= 64) {
      const hdrMagic = new TextDecoder().decode(rawBuffer.subarray(0, 12));
      const hdrDv = new DataView(rawBuffer.buffer, rawBuffer.byteOffset, rawBuffer.byteLength);
      if (hdrMagic === 'CRYSTALNODE\0' && hdrDv.getUint16(12, true) === 0x0001) {
        emptyHeaderFlags = hdrDv.getUint32(35, true);
        headerReadableWebArchive = (emptyHeaderFlags & 0x08) === 0;
      }
    }
    const emptyScope: TamperAuditResult['verificationScope'] =
      (emptyRawLayoutResult && emptyRawLayoutResult.ok && !emptyRawLayoutResult.layout.isPureBinary) ||
      headerReadableWebArchive
        ? 'WEB_ARCHIVE'
        : 'EMPTY';
    const emptyLimitations = [
      'Empty recording contains 0 frames and 0 epoch headers; only raw EOF trailer was verified (no frame/epoch integrity verified).',
      ...collectHeaderAmbiguityWarnings(rawBuffer, emptyHeaderFlags),
    ];

    const eofCheck = verifyAuthoritativeEof(
      eofValidation,
      rawBuffer,
      lastEpochIncompleteBrownout,
      [],
      0,
      0,
      emptyScope,
      false,
      emptyLimitations,
      expectedEofOffset,
      false
    );
    if (!eofCheck.ok) return eofCheck.result;

    if (eofCheck.rawLayout.totalEpochs !== 0 || eofCheck.rawLayout.totalFrames !== 0) {
      const nonEmptyScope: TamperAuditResult['verificationScope'] =
        eofCheck.rawLayout.isPureBinary ? 'PURE_BINARY' : 'WEB_ARCHIVE';
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected: eofCheck.brownoutDetected,
        eofVerified: true,
        eofCheckStatus: 'VERIFIED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: nonEmptyScope,
        eofValidation: eofCheck.eof,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: 0,
        limitations: collectHeaderAmbiguityWarnings(rawBuffer, eofCheck.rawLayout.headerFlags),
        en: `Inconsistent empty recording: raw header declares ${eofCheck.rawLayout.totalEpochs} epoch(s) and ${eofCheck.rawLayout.totalFrames} frame(s).`,
        ar: `سجل فارغ غير متسق: ترويسة الملف الخام تصرّح بـ ${eofCheck.rawLayout.totalEpochs} حقبة و${eofCheck.rawLayout.totalFrames} إطار.`,
      });
    }

    const isBrownout = eofCheck.brownoutDetected;
    return {
      isValid: true,
      integrityValid: false,
      integrityCheckStatus: 'NOT_VERIFIED',
      structureValid: true,
      completeness: isBrownout ? 'INCOMPLETE_BROWNOUT' : 'EMPTY',
      brownoutDetected: isBrownout,
      eofVerified: true,
      eofCheckStatus: 'VERIFIED',
      headerCrcVerified: false,
      epochDigestVerified: false,
      verificationStatus: 'PARTIAL',
      verificationScope: emptyScope,
      limitations: emptyLimitations,
      tamperedFrameId: null,
      tamperedEpochIndex: null,
      incompleteBrownoutDetected: isBrownout,
      eofValidation: eofCheck.eof,
      inspectedBlocksCount: 0,
      inspectedEpochsCount: 0,
      explanation: {
        en: isBrownout
          ? 'Empty recording (0 frames, 0 epochs) with raw-verified EOF trailer flagged INCOMPLETE_BROWNOUT_EOF (0 epoch headers or frames to verify integrity).'
          : 'Empty recording (0 frames, 0 epochs) with raw-verified canonical NORMAL_EOF trailer (0 epoch headers or frames to verify integrity).',
        ar: isBrownout
          ? 'سجل فارغ (0 إطار، 0 حقبة) مع ذيل EOF متحقق منه من البايتات الخام وموسوم بـ INCOMPLETE_BROWNOUT_EOF (لا توجد ترويسات حقب أو إطارات للتحقق من نزاهتها).'
          : 'سجل فارغ (0 إطار، 0 حقبة) مع ذيل EOF طبيعي متحقق منه من البايتات الخام (لا توجد ترويسات حقب أو إطارات للتحقق من نزاهتها).',
      },
    };
  }

  // B01C-02 / B01D-04: Parse raw container layout upfront so header validity & FLAG_PURE_BINARY (0x08) are strictly authoritative.
  const upfrontRawLayoutResult =
    rawBuffer instanceof Uint8Array && !allowSimulatedPreset ? parseRawContainerLayout(rawBuffer) : null;
  const hasAnyRawFrames = safeFrames.some(f => f.rawFrameBytes !== undefined);
  const hasAllRawFrames = safeFrames.length > 0 && safeFrames.every(f => f.rawFrameBytes !== undefined);

  if (rawBuffer instanceof Uint8Array && !allowSimulatedPreset && upfrontRawLayoutResult && !upfrontRawLayoutResult.ok) {
    const layoutScope: TamperAuditResult['verificationScope'] = hasAnyRawFrames ? 'PURE_BINARY' : 'WEB_ARCHIVE';
    const layoutFailure: EofValidationResult = {
      present: false,
      magicValid: false,
      statusCode: 0,
      statusValid: false,
      crcValid: false,
      trailingByteCount: Math.max(0, rawBuffer.length - 64),
      isValid: false,
      mode: 'BINARY',
      verificationSource: 'RAW_BYTES',
      errorCode: upfrontRawLayoutResult.errorCode || 'EOF_OFFSET_MISMATCH',
      reason: upfrontRawLayoutResult.reason,
    };
    return makeFailureResult({
      integrityValid: false,
      integrityCheckStatus: 'NOT_VERIFIED',
      structureValid: false,
      brownoutDetected: lastEpochIncompleteBrownout || Boolean(precomputedBinaryEpochs?.some(e => e?.incompleteBrownout)),
      eofVerified: false,
      eofCheckStatus: 'NOT_CHECKED',
      headerCrcVerified: false,
      epochDigestVerified: false,
      verificationScope: layoutScope,
      eofValidation: layoutFailure,
      inspectedBlocksCount: 0,
      inspectedEpochsCount: 0,
      en: upfrontRawLayoutResult.reason.en,
      ar: upfrontRawLayoutResult.reason.ar,
    });
  }

  const upfrontRawLayout =
    upfrontRawLayoutResult && upfrontRawLayoutResult.ok ? upfrontRawLayoutResult.layout : null;

  if (upfrontRawLayout) {
    if (upfrontRawLayout.isPureBinary && !hasAllRawFrames) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout || Boolean(precomputedBinaryEpochs?.some(e => e?.incompleteBrownout)),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'PURE_BINARY',
        eofValidation,
        tamperedFrameId: safeFrames.find(f => f.rawFrameBytes === undefined)?.frameId ?? null,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: 0,
        en: 'Container mode mismatch: rawBuffer header declares Pure Binary (FLAG_PURE_BINARY=1), but caller omitted rawFrameBytes for one or more frames. Downgrade to Web Archive rejected.',
        ar: 'تعارض وضع الحاوية: ترويسة الملف الخام تصرّح بوضع Pure Binary (FLAG_PURE_BINARY=1)، لكن تم حذف rawFrameBytes لإطار أو أكثر. يُرفض خفض الوضع إلى أرشيف الويب.',
      });
    }
    if (!upfrontRawLayout.isPureBinary && hasAnyRawFrames) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout || Boolean(precomputedBinaryEpochs?.some(e => e?.incompleteBrownout)),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'WEB_ARCHIVE',
        eofValidation,
        tamperedFrameId: safeFrames.find(f => f.rawFrameBytes !== undefined)?.frameId ?? null,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: 0,
        en: 'Container mode mismatch: rawBuffer header declares Web Archive (FLAG_PURE_BINARY=0), but caller supplied rawFrameBytes. Upgrade to Pure Binary rejected.',
        ar: 'تعارض وضع الحاوية: ترويسة الملف الخام تصرّح بوضع Web Archive (FLAG_PURE_BINARY=0)، لكن تم تمرير rawFrameBytes. يُرفض ترقية الوضع إلى Pure Binary.',
      });
    }
  } else if (hasAnyRawFrames && !hasAllRawFrames) {
    return makeFailureResult({
      integrityValid: false,
      integrityCheckStatus: 'NOT_VERIFIED',
      structureValid: false,
      brownoutDetected: lastEpochIncompleteBrownout || Boolean(precomputedBinaryEpochs?.some(e => e?.incompleteBrownout)),
      eofVerified: false,
      eofCheckStatus: 'NOT_CHECKED',
      headerCrcVerified: false,
      epochDigestVerified: false,
      verificationScope: 'PURE_BINARY',
      eofValidation,
      tamperedFrameId: safeFrames.find(f => f.rawFrameBytes === undefined)?.frameId ?? null,
      inspectedBlocksCount: 0,
      inspectedEpochsCount: 0,
      en: 'Mixed frame mode rejected: some frames include rawFrameBytes while others omit them.',
      ar: 'تم رفض وضع الإطارات المختلط: بعض الإطارات تتضمن rawFrameBytes بينما أخرى لا تتضمنها.',
    });
  }

  // Pure Binary C99 Verification Path (Castagnoli CRC32C over raw struct bytes + chained SHA-256 epochs)
  const isPureBinary = upfrontRawLayout ? upfrontRawLayout.isPureBinary : hasAnyRawFrames;
  if (isPureBinary) {
    if (allowSimulatedPreset) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout,
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'PURE_BINARY',
        tamperedFrameId: safeFrames[0]?.frameId ?? null,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: 0,
        en: 'Pure Binary frames cannot be audited in simulated preset mode.',
        ar: 'لا يمكن تدقيق الإطارات الثنائية الصرفة في وضع السيناريو المحاكى.',
      });
    }

    if (!(rawBuffer instanceof Uint8Array)) {
      const strictEof = validateEofObjectStrict(eofValidation);
      const isMissingOrMalformed =
        !strictEof.ok &&
        strictEof.failure &&
        (strictEof.failure.errorCode === 'EOF_MISSING_VALIDATION' ||
          strictEof.failure.errorCode === 'EOF_MALFORMED_VALIDATION');
      const missingRawEof: EofValidationResult = isMissingOrMalformed
        ? strictEof.failure!
        : {
            present: false,
            magicValid: false,
            statusCode: 0,
            statusValid: false,
            crcValid: false,
            trailingByteCount: 0,
            isValid: false,
            mode: 'BINARY',
            verificationSource: 'METADATA_ONLY',
            errorCode: 'EOF_RAW_BUFFER_REQUIRED',
            reason: {
              en: 'Original raw .crystal recording buffer (rawBuffer) is required for authoritative Pure Binary verification; caller-supplied rawFrameBytes and rawHeaderBytes cannot verify header CRC, epoch digests, or EOF independently.',
              ar: 'يلزم توفير مخزن تسجيل .crystal الخام الأصلي (rawBuffer) للتحقق الثنائي الموثوق؛ لا تكفي بيانات rawFrameBytes وrawHeaderBytes الممرّرة من المستدعي لإثبات CRC الترويسة أو سلسلة الحقب أو ذيل EOF.',
            },
          };
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected:
          lastEpochIncompleteBrownout ||
          Boolean(precomputedBinaryEpochs?.some(e => e?.incompleteBrownout)),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'PURE_BINARY',
        eofValidation: missingRawEof,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: 0,
        en: missingRawEof.reason!.en,
        ar: missingRawEof.reason!.ar,
      });
    }

    if (!precomputedBinaryEpochs || precomputedBinaryEpochs.length === 0) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout,
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'PURE_BINARY',
        eofValidation,
        tamperedFrameId: safeFrames[0]?.frameId ?? null,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: 0,
        en: 'Missing chained SHA-256 epoch metadata for Pure Binary audit; cannot verify continuity.',
        ar: 'بيانات سلسلة حقب SHA-256 مفقودة للتدقيق الثنائي الصرف؛ تعذّر التحقق من الاستمرارية.',
      });
    }

    const rawLayout = upfrontRawLayout;
    const epochGroups = precomputedBinaryEpochs;
    if (
      rawLayout &&
      (rawLayout.totalEpochs !== epochGroups.length || rawLayout.totalFrames !== safeFrames.length)
    ) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout || Boolean(epochGroups.some(e => e?.incompleteBrownout)),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'PURE_BINARY',
        eofValidation,
        inspectedBlocksCount: 0,
        inspectedEpochsCount: epochGroups.length,
        en: `Pure Binary header count mismatch: raw header declares ${rawLayout.totalEpochs} epoch(s) and ${rawLayout.totalFrames} frame(s), caller supplied ${epochGroups.length} epoch(s) and ${safeFrames.length} frame(s).`,
        ar: `تعارض عدادات ترويسة الملف الثنائي: الترويسة تصرّح بـ ${rawLayout.totalEpochs} حقبة و${rawLayout.totalFrames} إطار، والممرّر ${epochGroups.length} حقبة و${safeFrames.length} إطار.`,
      });
    }

    const seenEpochIndices = new Set<number>();
    const limitations: string[] = collectHeaderAmbiguityWarnings(rawBuffer, rawLayout?.headerFlags);
    let sawPbFrameUpperFlagBits = false;
    let sawPbEpochUpperFlagBits = false;
    let sawPbEpochReservedBytes = false;
    let expectedParentHash = GENESIS_PARENT_HASH;
    let inspected = 0;
    let totalMatchedFrames = 0;
    let previousFrameId = -1;
    let allHeaderCrcsRecomputed = true;
    let verifiedHeadersCount = 0;

    for (let eIdx = 0; eIdx < epochGroups.length; eIdx++) {
      const ep = epochGroups[eIdx];
      const hasBrownoutHere = lastEpochIncompleteBrownout || Boolean(ep?.incompleteBrownout);

      // Validate epoch object and sequential non-duplicate epochIndex
      if (!ep || !Number.isInteger(ep.epochIndex) || ep.epochIndex < 0) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Malformed epoch metadata at chain position ${eIdx}.`,
          ar: `بيانات حقبة غير صالحة عند الموضع ${eIdx} في السلسلة.`,
        });
      }

      if (seenEpochIndices.has(ep.epochIndex)) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Duplicate epoch index #${ep.epochIndex} detected in chain.`,
          ar: `تم رصد فهرس حقبة مكرر #${ep.epochIndex} داخل السلسلة.`,
        });
      }

      if (ep.epochIndex !== eIdx) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Epoch sequence gap or ordering error at position ${eIdx}: expected Epoch #${eIdx}, got Epoch #${ep.epochIndex}.`,
          ar: `فجوة أو خلل في ترتيب الحقب عند الموضع ${eIdx}: المتوقع الحقبة #${eIdx} والمقروء #${ep.epochIndex}.`,
        });
      }
      seenEpochIndices.add(ep.epochIndex);

      // Validate presence & hex format of epoch digest and parent link
      if (!isValidHex64(ep.merkleRoot)) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          actualHash: typeof ep.merkleRoot === 'string' ? ep.merkleRoot : '',
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Missing or malformed chained SHA-256 epoch digest at Epoch #${ep.epochIndex}.`,
          ar: `ملخص SHA-256 المتسلسل مفقود أو غير صالح عند الحقبة #${ep.epochIndex}.`,
        });
      }

      if (!isValidHex64(ep.parentEpochHash)) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          expectedHash: expectedParentHash,
          actualHash: typeof ep.parentEpochHash === 'string' ? ep.parentEpochHash : '',
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Missing or malformed parent epoch hash at Epoch #${ep.epochIndex}.`,
          ar: `هاش الحقبة الأم مفقود أو غير صالح عند الحقبة #${ep.epochIndex}.`,
        });
      }

      const normalizedParent = ep.parentEpochHash.toLowerCase();
      if (normalizedParent !== expectedParentHash) {
        return makeFailureResult({
          integrityValid: false,
          integrityCheckStatus: 'FAILED',
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          expectedHash: expectedParentHash,
          actualHash: normalizedParent,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en:
            eIdx === 0
              ? `Invalid genesis parent epoch hash at Epoch #0: expected 64 zero hex characters.`
              : `Broken epoch chain continuity at Epoch #${ep.epochIndex}: parentEpochHash does not match previous verified epoch digest.`,
          ar:
            eIdx === 0
              ? `هاش الأصل (Genesis Parent) غير صالح عند الحقبة #0: المتوقع 64 خانة صفرية.`
              : `انقطاع في استمرارية سلسلة الحقب عند الحقبة #${ep.epochIndex}: هاش الحقبة الأم لا يطابق ملخص الحقبة السابقة المُتحقَّق منها.`,
        });
      }

      // Epoch Header CRC32C & Metadata Consistency verification (Priority 4):
      // Never rely on caller-provided headerCrcValid booleans to replace raw verification.
      if (ep.headerCrcValid === false) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: ep.startFrameId,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Epoch #${ep.epochIndex} header CRC32C checksum failed.`,
          ar: `فشل فحص CRC32C لترويسة الحقبة #${ep.epochIndex}.`,
        });
      }

      const rawContainerHdr =
        rawBuffer instanceof Uint8Array && rawLayout && eIdx < rawLayout.epochHeaderOffsets.length
          ? rawBuffer.subarray(rawLayout.epochHeaderOffsets[eIdx], rawLayout.epochHeaderOffsets[eIdx] + 48)
          : undefined;

      if (rawContainerHdr) {
        if ((rawContainerHdr[5] & 0xfe) !== 0) sawPbEpochUpperFlagBits = true;
        if (rawContainerHdr[46] !== 0 || rawContainerHdr[47] !== 0) sawPbEpochReservedBytes = true;
      }

      if (ep.rawHeaderBytes !== undefined) {
        if (!(ep.rawHeaderBytes instanceof Uint8Array) || ep.rawHeaderBytes.length !== 48) {
          return makeFailureResult({
            integrityValid: false,
            integrityCheckStatus: 'NOT_VERIFIED',
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: ep.startFrameId ?? null,
            tamperedEpochIndex: ep.epochIndex,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            limitations: limitations.length > 0 ? limitations : undefined,
            en: `Epoch #${ep.epochIndex} supplied malformed rawHeaderBytes: expected exactly 48 bytes, got ${
              ep.rawHeaderBytes instanceof Uint8Array ? ep.rawHeaderBytes.length : 'non-Uint8Array'
            }.`,
            ar: `ترويسة الحقبة rawHeaderBytes الممرّرة عند الحقبة #${ep.epochIndex} غير صالحة: المتوقع 48 بايت بالضبط.`,
          });
        }
        const hdrCheck = verifyRawEpochHeaderBytes(ep.rawHeaderBytes, ep);
        if (!hdrCheck.ok) {
          return makeFailureResult({
            integrityValid: false,
            integrityCheckStatus: 'FAILED',
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: ep.startFrameId,
            tamperedEpochIndex: ep.epochIndex,
            expectedHash: hdrCheck.expectedHash,
            actualHash: hdrCheck.actualHash,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: hdrCheck.en,
            ar: hdrCheck.ar,
          });
        }
        if (rawContainerHdr && !uint8Equal(ep.rawHeaderBytes, rawContainerHdr)) {
          return makeFailureResult({
            integrityValid: false,
            integrityCheckStatus: 'FAILED',
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: ep.startFrameId,
            tamperedEpochIndex: ep.epochIndex,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: `Epoch #${ep.epochIndex} rawHeaderBytes do not match the authoritative 48-byte header in rawBuffer.`,
            ar: `بايتات ترويسة الحقبة #${ep.epochIndex} لا تطابق الترويسة الأصلية (48 بايت) في مخزن الملف الخام.`,
          });
        }
        verifiedHeadersCount++;
      } else {
        allHeaderCrcsRecomputed = false;
        if (rawContainerHdr) {
          // Verify directly against the authoritative rawBuffer header (never trusting ep.headerCrcValid)
          const rawCheck = verifyRawEpochHeaderBytes(rawContainerHdr, ep);
          if (!rawCheck.ok) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: 'FAILED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: ep.startFrameId,
              tamperedEpochIndex: ep.epochIndex,
              expectedHash: rawCheck.expectedHash,
              actualHash: rawCheck.actualHash,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: rawCheck.en,
              ar: rawCheck.ar,
            });
          }
          limitations.push(
            `Epoch #${ep.epochIndex} omitted EpochBlock.rawHeaderBytes; rawBuffer 48-byte header CRC32C and fields matched container bytes, but caller EpochBlock.rawHeaderBytes parity could not be checked (headerCrcVerified remains false / PARTIAL).`
          );
        } else {
          return makeFailureResult({
            integrityValid: false,
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: ep.startFrameId,
            tamperedEpochIndex: ep.epochIndex,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: `Epoch #${ep.epochIndex} header CRC32C cannot be verified: raw 48-byte header and authoritative rawBuffer are unavailable (caller headerCrcValid boolean is not trusted).`,
            ar: `تعذّر التحقق من CRC32C لترويسة الحقبة #${ep.epochIndex}: الترويسة الخام ومخزن الملف الأصلي غير متوفرين.`,
          });
        }
      }

      // Validate decoded frame collection & frameCount consistency strictly against `frames`
      const epFrames = safeFrames.filter(f => f.epochIndex === ep.epochIndex);
      if (
        !Number.isInteger(ep.frameCount) ||
        ep.frameCount < 1 ||
        ep.frameCount > 255 ||
        epFrames.length !== ep.frameCount ||
        (Array.isArray(ep.frames) && ep.frames.length > 0 && ep.frames.length !== ep.frameCount)
      ) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Epoch #${ep.epochIndex} frameCount mismatch: metadata declares ${ep.frameCount}, but decoded frame collection contains ${epFrames.length}.`,
          ar: `عدم تطابق عدد الإطارات في الحقبة #${ep.epochIndex}: البيانات الوصفية تشير إلى ${ep.frameCount} بينما الإطارات المفكوكة ${epFrames.length}.`,
        });
      }

      if (epFrames[0].frameId !== ep.startFrameId) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: epFrames[0].frameId,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Epoch #${ep.epochIndex} startFrameId mismatch: metadata declares #${ep.startFrameId}, first frame is #${epFrames[0].frameId}.`,
          ar: `عدم تطابق startFrameId في الحقبة #${ep.epochIndex}: البيانات الوصفية تشير إلى #${ep.startFrameId} وأول إطار هو #${epFrames[0].frameId}.`,
        });
      }

      const hasRawContainerEpoch =
        rawBuffer instanceof Uint8Array && rawLayout !== null && eIdx < rawLayout.epochHeaderOffsets.length;
      const rawBufDv = hasRawContainerEpoch
        ? new DataView(rawBuffer!.buffer, rawBuffer!.byteOffset, rawBuffer!.byteLength)
        : null;
      let rawFrameCursor = hasRawContainerEpoch ? rawLayout!.epochHeaderOffsets[eIdx] + 48 : -1;
      const expectedEpochEndOffset = hasRawContainerEpoch
        ? eIdx + 1 < rawLayout!.epochHeaderOffsets.length
          ? rawLayout!.epochHeaderOffsets[eIdx + 1]
          : rawLayout!.eofOffset
        : -1;

      const hasEpochFramesList = Array.isArray(ep.frames) && ep.frames.length > 0;
      for (let fIdx = 0; fIdx < epFrames.length; fIdx++) {
        const current = epFrames[fIdx];
        inspected++;
        totalMatchedFrames++;

        if (current.frameId <= previousFrameId) {
          return makeFailureResult({
            integrityValid: false,
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: current.frameId,
            tamperedEpochIndex: ep.epochIndex,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: `Non-monotonic or duplicate frameId #${current.frameId} inside Epoch #${ep.epochIndex}.`,
            ar: `معرّف إطار غير متصاعد أو مكرر #${current.frameId} داخل الحقبة #${ep.epochIndex}.`,
          });
        }
        previousFrameId = current.frameId;

        if (!current.rawFrameBytes || current.rawFrameBytes.length < 32) {
          return makeFailureResult({
            integrityValid: false,
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: current.frameId,
            tamperedEpochIndex: ep.epochIndex,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: `Missing raw binary bytes at Frame #${current.frameId} (Epoch #${ep.epochIndex}).`,
            ar: `البايتات الثنائية الخام مفقودة عند الإطار #${current.frameId} (الحقبة #${ep.epochIndex}).`,
          });
        }

        const frameDv = new DataView(
          current.rawFrameBytes.buffer,
          current.rawFrameBytes.byteOffset,
          current.rawFrameBytes.byteLength
        );
        const payloadLen = frameDv.getUint16(30, true);
        if (current.rawFrameBytes.length !== 32 + payloadLen) {
          return makeFailureResult({
            integrityValid: false,
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: current.frameId,
            tamperedEpochIndex: ep.epochIndex,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: `Frame #${current.frameId} raw buffer length mismatch: declared ${32 + payloadLen}B, got ${current.rawFrameBytes.length}B.`,
            ar: `عدم تطابق طول الإطار الخام #${current.frameId}: المصرّح به ${32 + payloadLen} بايت والموجود ${current.rawFrameBytes.length} بايت.`,
          });
        }

        let authoritativeRawFrame: Uint8Array = current.rawFrameBytes;
        // F01E-01: Bind every Pure Binary frame byte-for-byte against the authoritative slice in rawBuffer
        if (hasRawContainerEpoch && rawBufDv) {
          if (rawFrameCursor + 32 > rawBuffer!.length) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: 'NOT_VERIFIED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: current.frameId,
              tamperedEpochIndex: ep.epochIndex,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: `Pure Binary rawBuffer boundary error: truncated frame header at offset ${rawFrameCursor} (Epoch #${ep.epochIndex}, Frame #${current.frameId}).`,
              ar: `خطأ حدود الملف الخام: ترويسة الإطار مبتورة عند الإزاحة ${rawFrameCursor}.`,
            });
          }
          const rawContainerPayloadLen = rawBufDv.getUint16(rawFrameCursor + 30, true);
          const rawContainerFrameLen = 32 + rawContainerPayloadLen;
          if (rawFrameCursor + rawContainerFrameLen > expectedEpochEndOffset) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: 'NOT_VERIFIED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: current.frameId,
              tamperedEpochIndex: ep.epochIndex,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: `Pure Binary rawBuffer boundary mismatch at offset ${rawFrameCursor}: frame exceeds Epoch #${ep.epochIndex} boundary (${expectedEpochEndOffset}).`,
              ar: `تعارض حدود الإطار في الملف الخام عند الإزاحة ${rawFrameCursor}.`,
            });
          }
          const rawContainerFrame = rawBuffer!.subarray(rawFrameCursor, rawFrameCursor + rawContainerFrameLen);
          if ((rawContainerFrame[25] & 0xc0) !== 0) sawPbFrameUpperFlagBits = true;
          if (!uint8Equal(current.rawFrameBytes, rawContainerFrame)) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: 'FAILED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: current.frameId,
              tamperedEpochIndex: ep.epochIndex,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: `Pure Binary rawBuffer binding failed: Frame #${current.frameId} (Epoch #${ep.epochIndex}) rawFrameBytes do not match container bytes at offset ${rawFrameCursor}.`,
              ar: `فشل ربط بايتات الإطار #${current.frameId} (الحقبة #${ep.epochIndex}) بالملف الخام عند الإزاحة ${rawFrameCursor}.`,
            });
          }
          authoritativeRawFrame = rawContainerFrame;
          rawFrameCursor += rawContainerFrameLen;
        }

        // Level-1 Pure Binary CRC32C check directly against rawFrameBytes[26..29] (Section C)
        const storedRawCrc = readUint32LeHex(authoritativeRawFrame, 26);
        const recomputedCrc = computePureBinaryFrameCrc32c(authoritativeRawFrame);
        const jsCrcMismatch =
          typeof current.crc32c === 'string' &&
          /^[0-9a-fA-F]{8}$/.test(current.crc32c) &&
          current.crc32c.toLowerCase() !== recomputedCrc;

        if (storedRawCrc !== recomputedCrc || jsCrcMismatch || current.isTampered) {
          return makeFailureResult({
            integrityValid: false,
            integrityCheckStatus: 'FAILED',
            structureValid: true,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: current.frameId,
            tamperedEpochIndex: ep.epochIndex,
            expectedHash: recomputedCrc,
            actualHash: storedRawCrc !== recomputedCrc ? storedRawCrc : current.crc32c || storedRawCrc,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: `Level-1 Pure Binary CRC32C mismatch at Frame #${current.frameId} (Epoch #${ep.epochIndex}). C99 binary struct CRC field [26..29] or payload altered!`,
            ar: `فشل فحص CRC32C الثنائي عند الإطار #${current.frameId} (الحقبة #${ep.epochIndex}). تم تعديل حقل CRC32C أو بايتات سجل C99!`,
          });
        }

        // R01F-01: Strictly bind every decoded wire-defined FlightFrame field to the verified raw wire bytes
        const fieldCheck = pureBinaryFrameMatchesRawHeader(
          current,
          authoritativeRawFrame,
          ep.epochIndex,
          `Frame #${current.frameId} (Epoch #${ep.epochIndex})`
        );
        if (!fieldCheck.ok) {
          return makeFailureResult({
            integrityValid: false,
            integrityCheckStatus: fieldCheck.failureKind === 'INTEGRITY_MISMATCH' ? 'FAILED' : 'NOT_VERIFIED',
            structureValid: false,
            brownoutDetected: hasBrownoutHere,
            eofVerified: false,
            eofCheckStatus: 'NOT_CHECKED',
            headerCrcVerified: false,
            epochDigestVerified: false,
            verificationScope: 'PURE_BINARY',
            eofValidation,
            tamperedFrameId: current.frameId,
            tamperedEpochIndex: ep.epochIndex,
            expectedHash: fieldCheck.expectedValue,
            actualHash: fieldCheck.actualValue,
            inspectedBlocksCount: inspected,
            inspectedEpochsCount: epochGroups.length,
            en: fieldCheck.reasonEn,
            ar: fieldCheck.reasonAr,
          });
        }

        // R01F-02: Bind populated EpochBlock.frames[fIdx] directly to the authoritative verified frame and raw bytes
        if (hasEpochFramesList) {
          const epFrame = ep.frames[fIdx];
          if (!epFrame || !(epFrame.rawFrameBytes instanceof Uint8Array) || epFrame.rawFrameBytes.length < 32) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: 'NOT_VERIFIED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: epFrame?.frameId ?? current.frameId,
              tamperedEpochIndex: ep.epochIndex,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: `EpochBlock #${ep.epochIndex} frames[${fIdx}] is missing valid rawFrameBytes for authoritative binding.`,
              ar: `الإطار frames[${fIdx}] داخل الحقبة #${ep.epochIndex} يفتقد بايتات rawFrameBytes الصالحة.`,
            });
          }
          if (!uint8Equal(epFrame.rawFrameBytes, authoritativeRawFrame)) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: 'FAILED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: epFrame.frameId ?? current.frameId,
              tamperedEpochIndex: ep.epochIndex,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: `EpochBlock #${ep.epochIndex} frames[${fIdx}] rawFrameBytes do not match authoritative raw frame bytes for Frame #${current.frameId}.`,
              ar: `بايتات الإطار frames[${fIdx}] داخل الحقبة #${ep.epochIndex} لا تطابق البايتات الخام الموثوقة.`,
            });
          }
          if (epFrame.isTampered !== current.isTampered || epFrame.isTampered) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: 'FAILED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: epFrame.frameId ?? current.frameId,
              tamperedEpochIndex: ep.epochIndex,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: `EpochBlock #${ep.epochIndex} frames[${fIdx}] isTampered flag contradicts verified Frame #${current.frameId}.`,
              ar: `علم isTampered في frames[${fIdx}] داخل الحقبة #${ep.epochIndex} يتعارض مع الإطار الموثق.`,
            });
          }
          const epFieldCheck = pureBinaryFrameMatchesRawHeader(
            epFrame,
            authoritativeRawFrame,
            ep.epochIndex,
            `EpochBlock #${ep.epochIndex} frames[${fIdx}]`
          );
          if (!epFieldCheck.ok) {
            return makeFailureResult({
              integrityValid: false,
              integrityCheckStatus: epFieldCheck.failureKind === 'INTEGRITY_MISMATCH' ? 'FAILED' : 'NOT_VERIFIED',
              structureValid: false,
              brownoutDetected: hasBrownoutHere,
              eofVerified: false,
              eofCheckStatus: 'NOT_CHECKED',
              headerCrcVerified: false,
              epochDigestVerified: false,
              verificationScope: 'PURE_BINARY',
              eofValidation,
              tamperedFrameId: epFrame.frameId ?? current.frameId,
              tamperedEpochIndex: ep.epochIndex,
              expectedHash: epFieldCheck.expectedValue,
              actualHash: epFieldCheck.actualValue,
              inspectedBlocksCount: inspected,
              inspectedEpochsCount: epochGroups.length,
              en: epFieldCheck.reasonEn,
              ar: epFieldCheck.reasonAr,
            });
          }
        }
      }

      if (hasRawContainerEpoch && rawFrameCursor !== expectedEpochEndOffset) {
        return makeFailureResult({
          integrityValid: false,
          integrityCheckStatus: 'NOT_VERIFIED',
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: epFrames[epFrames.length - 1]?.frameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Pure Binary rawBuffer epoch boundary mismatch at Epoch #${ep.epochIndex}: walked frame end (${rawFrameCursor}) does not match container boundary (${expectedEpochEndOffset}).`,
          ar: `عدم تطابق حدود الحقبة #${ep.epochIndex} داخل الملف الخام.`,
        });
      }

      // Recompute C99 chained SHA-256 epoch digest:
      // SHA256(expectedParentHash[32] || epoch_index_le[4] || frame_count[1] || raw_frames...)
      let totalRawLen = 32 + 4 + 1;
      for (const f of epFrames) {
        totalRawLen += f.rawFrameBytes!.length;
      }
      const chainInput = new Uint8Array(totalRawLen);
      for (let b = 0; b < 32; b++) {
        chainInput[b] = parseInt(expectedParentHash.slice(b * 2, b * 2 + 2), 16);
      }
      const dv = new DataView(chainInput.buffer);
      dv.setUint32(32, ep.epochIndex, true);
      chainInput[36] = epFrames.length & 0xff;
      let cursor = 37;
      for (const f of epFrames) {
        chainInput.set(f.rawFrameBytes!, cursor);
        cursor += f.rawFrameBytes!.length;
      }
      const recomputedEpochHash = sha256Bytes(chainInput);
      const declaredEpochHash = ep.merkleRoot.toLowerCase();
      if (recomputedEpochHash !== declaredEpochHash) {
        return makeFailureResult({
          integrityValid: false,
          integrityCheckStatus: 'FAILED',
          structureValid: true,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: 'PURE_BINARY',
          eofValidation,
          tamperedFrameId: epFrames[0].frameId,
          tamperedEpochIndex: ep.epochIndex,
          expectedHash: recomputedEpochHash,
          actualHash: declaredEpochHash,
          inspectedBlocksCount: inspected,
          inspectedEpochsCount: epochGroups.length,
          en: `Level-2 Pure Binary chained SHA-256 mismatch in Epoch #${ep.epochIndex}!`,
          ar: `فشل تحقق سلسلة SHA-256 الثنائية في الحقبة #${ep.epochIndex}!`,
        });
      }

      expectedParentHash = recomputedEpochHash;
    }

    if (totalMatchedFrames !== safeFrames.length) {
      return makeFailureResult({
        integrityValid: false,
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout || epochGroups.some(e => e.incompleteBrownout),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'PURE_BINARY',
        eofValidation,
        inspectedBlocksCount: inspected,
        inspectedEpochsCount: epochGroups.length,
        en: `Decoded frame count mismatch: ${safeFrames.length} total frame(s) supplied, but epochs cover ${totalMatchedFrames}.`,
        ar: `عدم تطابق إجمالي الإطارات: تم تمرير ${safeFrames.length} إطاراً بينما الحقب تغطي ${totalMatchedFrames} فقط.`,
      });
    }

    if (sawPbFrameUpperFlagBits) {
      limitations.push(
        'Frame header upper flag bits (6–7) are non-zero; v0.1 policy for reserved/unknown frame flag bits is unspecified (not rejected).'
      );
    }
    if (sawPbEpochUpperFlagBits) {
      limitations.push(
        'Epoch header upper flag bits (1–7) are non-zero; v0.1 policy for reserved/unknown epoch flag bits is unspecified (not rejected).'
      );
    }
    if (sawPbEpochReservedBytes) {
      limitations.push(
        'Epoch header reserved bytes [46..47] are non-zero; v0.1 policy for reserved epoch header bytes is unspecified (not rejected).'
      );
    }
    limitations.push(
      'Wire-bound Pure Binary fields verified against rawBuffer: frameId, timestampUs, eventType, pc, sp, r0, r1, status flags (bits 0–4), invariantCheck.passed (bit 5 & eventType rule), crc32c (if non-empty), rawPayloadHex (if present), and payloadLen. Derived/non-wire fields (eventDescription, functionCall, eventTraces, lr, r2–r5, peripherals, memoryDeltas, invariant rule text, scenario metadata) are NOT stored in v0.1 wire frames and are unverified.'
    );

    const allHeadersVerified = allHeaderCrcsRecomputed && verifiedHeadersCount === epochGroups.length;

    // Fail-closed Terminal EOF Trailer, Raw-Buffer Offset, Trailing-Byte & Brownout Consistency Check
    const eofCheck = verifyAuthoritativeEof(
      eofValidation,
      rawBuffer,
      lastEpochIncompleteBrownout,
      epochGroups,
      safeFrames.length,
      epochGroups.length,
      'PURE_BINARY',
      allHeadersVerified,
      limitations.length > 0 ? limitations : undefined,
      expectedEofOffset,
      true
    );
    if (!eofCheck.ok) return eofCheck.result;

    const hasBrownout = eofCheck.brownoutDetected;
    const hdrNoteEn = allHeadersVerified
      ? 'raw epoch header CRC32C & metadata recomputed'
      : 'raw epoch header CRC32C checked from container only (EpochBlock.rawHeaderBytes omitted)';
    const hdrNoteAr = allHeadersVerified
      ? 'تمت إعادة حساب CRC32C ومطابقة حقول ترويسة الحقب الخام'
      : 'تم فحص ترويسة الحقب من المخزن الخام فقط (حقل rawHeaderBytes مفقود في الكائن)';

    return {
      isValid: true,
      integrityValid: true,
      integrityCheckStatus: 'VERIFIED',
      structureValid: true,
      completeness: hasBrownout ? 'INCOMPLETE_BROWNOUT' : 'COMPLETE',
      brownoutDetected: hasBrownout,
      eofVerified: true,
      eofCheckStatus: 'VERIFIED',
      headerCrcVerified: allHeadersVerified,
      epochDigestVerified: true,
      verificationStatus: allHeadersVerified ? 'VERIFIED' : 'PARTIAL',
      verificationScope: 'PURE_BINARY',
      limitations: limitations.length > 0 ? limitations : undefined,
      tamperedFrameId: null,
      tamperedEpochIndex: null,
      incompleteBrownoutDetected: hasBrownout,
      eofValidation: eofCheck.eof,
      inspectedBlocksCount: safeFrames.length,
      inspectedEpochsCount: epochGroups.length,
      explanation: hasBrownout
        ? {
            en: `${safeFrames.length} C99 Pure Binary frames verified for internal integrity across ${epochGroups.length} chained SHA-256 epochs (CRC32C + chained SHA-256 + raw EOF; ${hdrNoteEn}; no origin authentication). RECORDING IS INCOMPLETE (INCOMPLETE_BROWNOUT_EOF).`,
            ar: `تم التحقق من النزاهة الداخلية لـ ${safeFrames.length} إطار C99 ثنائي عبر ${epochGroups.length} حقب SHA-256 متسلسلة (CRC32C + سلسلة SHA-256 + EOF خام؛ ${hdrNoteAr}؛ دون مصادقة مصدر). السجل غير مكتمل (INCOMPLETE_BROWNOUT_EOF).`,
          }
        : {
            en: `All ${safeFrames.length} C99 Pure Binary frames across ${epochGroups.length} chained SHA-256 epochs validated (CRC32C + chained SHA-256 + raw EOF; ${hdrNoteEn}; integrity only, no origin authentication).`,
            ar: `تم التحقق من جميع إطارات C99 الثنائية (${safeFrames.length}) عبر ${epochGroups.length} حقب SHA-256 متسلسلة (CRC32C + سلسلة SHA-256 + EOF خام؛ ${hdrNoteAr}؛ نزاهة داخلية فقط دون مصادقة مصدر).`,
          },
    };
  }

  // ================= Non-Pure-Binary Path (Web Archive / Simulated Preset) =================
  // Priority 2: Never fall through to SIMULATED_PRESET unless allowSimulatedPreset is explicitly true.
  const scope: TamperAuditResult['verificationScope'] = allowSimulatedPreset ? 'SIMULATED_PRESET' : 'WEB_ARCHIVE';
  const limitations: string[] = allowSimulatedPreset
    ? [
        'Simulated preset scenario has no binary .crystal container or CRYS_EOF trailer.',
        'Internal JavaScript consistency checks ran in-memory only; cryptographic binary integrity is NOT_VERIFIED.',
      ]
    : [
        'Web Archive uses non-normative JS string checksums rather than Pure Binary v0.1 wire bytes (unresolved F13).',
        'Verification layers: (1) Raw byte binding checked for 48B epoch headers, 32B frame headers, and UTF-8 JSON payloads; (2) Internal JS chain consistency checked; (3) Normative Pure Binary v0.1 compliance, raw epoch header CRC32C, and wire-byte epoch digest are UNVERIFIED.',
        'Unbound metadata (NOT cryptographically bound to rawBuffer): scenario metadata block (id, title, facility, severity, summary, rootCause, classification, cPatchSnippet) and non-wire metadata fields (rawPayloadHex, binaryCrcValid, trustedTimestampUs, merkleValid, headerCrcValid, rawHeaderBytes). Register fields lr, r2–r5 are not stored in the 32B wire frame header and are compared strictly as opaque UTF-8 strings (no v0.1 hex-format rule assumed).',
        ...collectHeaderAmbiguityWarnings(rawBuffer, upfrontRawLayout?.headerFlags),
      ];

  if (!allowSimulatedPreset && (!precomputedBinaryEpochs || precomputedBinaryEpochs.length === 0)) {
    // Reject callers using auditCryptographicChain without epoch metadata — NEVER synthesize epochs or fall through.
    const eofCheck = verifyAuthoritativeEof(
      eofValidation,
      rawBuffer,
      lastEpochIncompleteBrownout,
      [],
      0,
      0,
      'WEB_ARCHIVE',
      false,
      limitations,
      expectedEofOffset,
      false
    );
    if (!eofCheck.ok) return eofCheck.result;

    // R01F-07: Preserve actual raw EOF verification result even when epoch metadata is missing
    return makeFailureResult({
      integrityValid: false,
      integrityCheckStatus: 'NOT_VERIFIED',
      structureValid: false,
      brownoutDetected: eofCheck.brownoutDetected,
      eofVerified: true,
      eofCheckStatus: 'VERIFIED',
      headerCrcVerified: false,
      epochDigestVerified: false,
      verificationScope: 'WEB_ARCHIVE',
      eofValidation: eofCheck.eof,
      inspectedBlocksCount: 0,
      inspectedEpochsCount: 0,
      limitations,
      en: 'Missing authoritative epoch metadata for non-preset audit (raw EOF trailer verified, epoch integrity NOT_VERIFIED). Call auditSimulatedPreset() explicitly for simulated in-memory scenarios.',
      ar: 'بيانات الحقب الموثوقة مفقودة لتدقيق غير المحاكاة (تم التحقق من ذيل EOF الخام، بينما نزاهة الحقب غير موثقة). استخدم auditSimulatedPreset() صراحةً لسيناريوهات المحاكاة.',
    });
  }

  // 1. Frame-level chain, genesis prevBlockHash, monotonic frameId, non-empty CRC32C, and SHA-256 checks
  let previousFrameId = -1;
  for (let i = 0; i < safeFrames.length; i++) {
    const current = safeFrames[i];

    if (current.frameId <= previousFrameId) {
      return makeFailureResult({
        integrityValid: false,
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout,
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: scope,
        eofValidation,
        tamperedFrameId: current.frameId,
        tamperedEpochIndex: current.epochIndex ?? Math.floor(i / Math.max(epochSize, 1)),
        inspectedBlocksCount: i + 1,
        inspectedEpochsCount: precomputedBinaryEpochs?.length ?? 0,
        limitations,
        en: `Non-monotonic or duplicate frameId #${current.frameId} detected.`,
        ar: `معرّف إطار غير متصاعد أو مكرر #${current.frameId}.`,
      });
    }
    previousFrameId = current.frameId;

    // Genesis frame prevBlockHash validation (i === 0)
    if (i === 0) {
      if (!isValidHex64(current.prevBlockHash) || current.prevBlockHash.toLowerCase() !== GENESIS_PARENT_HASH) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: lastEpochIncompleteBrownout,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: current.frameId,
          tamperedEpochIndex: current.epochIndex ?? 0,
          expectedHash: GENESIS_PARENT_HASH,
          actualHash: current.prevBlockHash,
          inspectedBlocksCount: 1,
          inspectedEpochsCount: precomputedBinaryEpochs?.length ?? 0,
          limitations,
          en: `Invalid genesis prevBlockHash at Frame #${current.frameId}: expected 64 zero hex characters.`,
          ar: `هاش الأصل (prevBlockHash) غير صالح عند الإطار الأول #${current.frameId}: المتوقع 64 خانة صفرية.`,
        });
      }
    } else {
      const previous = safeFrames[i - 1];
      if (current.prevBlockHash !== previous.blockHash) {
        return makeFailureResult({
          integrityValid: false,
          integrityCheckStatus: 'FAILED',
          structureValid: true,
          brownoutDetected: lastEpochIncompleteBrownout,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: current.frameId,
          tamperedEpochIndex: current.epochIndex ?? Math.floor(i / Math.max(epochSize, 1)),
          expectedHash: previous.blockHash,
          actualHash: current.prevBlockHash,
          inspectedBlocksCount: i + 1,
          inspectedEpochsCount: precomputedBinaryEpochs?.length ?? 0,
          limitations,
          en: `Broken chain link at Frame #${current.frameId}. Previous block hash mismatch.`,
          ar: `انقطاع في سلسلة الكتل عند الإطار #${current.frameId}. عدم تطابق في هاش الكتلة السابقة.`,
        });
      }
    }

    // Level-1 CRC32C check (never allow empty/missing crc32c to skip verification)
    const recomputedCrc = computeFrameCrc32c(current);
    if (!current.crc32c || !isValidHex8(current.crc32c) || current.crc32c.toLowerCase() !== recomputedCrc) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: current.crc32c && isValidHex8(current.crc32c) ? 'FAILED' : 'NOT_VERIFIED',
        structureValid: true,
        brownoutDetected: lastEpochIncompleteBrownout,
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: scope,
        eofValidation,
        tamperedFrameId: current.frameId,
        tamperedEpochIndex: current.epochIndex ?? Math.floor(i / Math.max(epochSize, 1)),
        expectedHash: recomputedCrc,
        actualHash: current.crc32c || '(missing)',
        inspectedBlocksCount: i + 1,
        inspectedEpochsCount: precomputedBinaryEpochs?.length ?? 0,
        limitations,
        en: !current.crc32c
          ? `Missing Level-1 CRC32C checksum at Frame #${current.frameId}.`
          : `Level-1 CRC32C mismatch at Frame #${current.frameId}. Payload modified!`,
        ar: !current.crc32c
          ? `قيمة CRC32C مفقودة عند الإطار #${current.frameId}.`
          : `فشل فحص CRC32C السريع عند الإطار #${current.frameId}. تم تعديل الحمولة!`,
      });
    }

    // Level-2 SHA-256 self-integrity
    const recomputedHash = computeFramePayloadHash(current);
    if (recomputedHash !== current.blockHash || current.isTampered) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: 'FAILED',
        structureValid: true,
        brownoutDetected: lastEpochIncompleteBrownout,
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: scope,
        eofValidation,
        tamperedFrameId: current.frameId,
        tamperedEpochIndex: current.epochIndex ?? Math.floor(i / Math.max(epochSize, 1)),
        expectedHash: recomputedHash,
        actualHash: current.blockHash,
        inspectedBlocksCount: i + 1,
        inspectedEpochsCount: precomputedBinaryEpochs?.length ?? 0,
        limitations,
        en: `Tampering detected at Frame #${current.frameId}! State data altered after cryptographic seal.`,
        ar: `تم اكتشاف تلاعب في الإطار #${current.frameId}! تم تعديل بيانات الحالة بعد ختمها تشفيرياً.`,
      });
    }
  }

  // 2. Validate supplied `precomputedBinaryEpochs` against existing Web Archive JS rules (Priority 3)
  let verifiedEpochs: EpochBlock[];
  if (!allowSimulatedPreset) {
    verifiedEpochs = precomputedBinaryEpochs!;
    const seenEpochIndices = new Set<number>();
    let expectedParentHash = GENESIS_PARENT_HASH;
    let totalMatchedFrames = 0;

    for (let eIdx = 0; eIdx < verifiedEpochs.length; eIdx++) {
      const ep = verifiedEpochs[eIdx];
      const hasBrownoutHere = lastEpochIncompleteBrownout || Boolean(ep?.incompleteBrownout);

      if (!ep || !Number.isInteger(ep.epochIndex) || ep.epochIndex < 0) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Malformed Web Archive epoch metadata at chain position ${eIdx}.`,
          ar: `بيانات حقبة أرشيف ويب غير صالحة عند الموضع ${eIdx}.`,
        });
      }

      if (seenEpochIndices.has(ep.epochIndex) || ep.epochIndex !== eIdx) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Epoch ordering error or duplicate index at position ${eIdx}: expected Epoch #${eIdx}, got Epoch #${ep.epochIndex}.`,
          ar: `خلل في ترتيب الحقب أو تكرار الفهرس عند الموضع ${eIdx}: المتوقع #${eIdx} والمقروء #${ep.epochIndex}.`,
        });
      }
      seenEpochIndices.add(ep.epochIndex);

      if (!isValidHex64(ep.merkleRoot)) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          actualHash: typeof ep.merkleRoot === 'string' ? ep.merkleRoot : '',
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Missing or malformed epoch digest at Web Archive Epoch #${ep.epochIndex}.`,
          ar: `ملخص الحقبة مفقود أو غير صالح عند حقبة أرشيف الويب #${ep.epochIndex}.`,
        });
      }

      if (!isValidHex64(ep.parentEpochHash) || ep.parentEpochHash.toLowerCase() !== expectedParentHash) {
        return makeFailureResult({
          integrityValid: false,
          integrityCheckStatus: isValidHex64(ep.parentEpochHash) ? 'FAILED' : 'NOT_VERIFIED',
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          expectedHash: expectedParentHash,
          actualHash: typeof ep.parentEpochHash === 'string' ? ep.parentEpochHash : '',
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en:
            eIdx === 0
              ? `Invalid genesis parent epoch hash at Web Archive Epoch #0.`
              : `Broken parentEpochHash continuity at Web Archive Epoch #${ep.epochIndex}.`,
          ar:
            eIdx === 0
              ? `هاش الأصل غير صالح عند حقبة أرشيف الويب #0.`
              : `انقطاع استمرارية parentEpochHash عند حقبة أرشيف الويب #${ep.epochIndex}.`,
        });
      }

      if (ep.headerCrcValid === false) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Web Archive Epoch #${ep.epochIndex} header CRC32C flag failed.`,
          ar: `فشل علم CRC32C لترويسة حقبة أرشيف الويب #${ep.epochIndex}.`,
        });
      }

      const epFrames = safeFrames.filter(f => f.epochIndex === ep.epochIndex);
      if (
        !Number.isInteger(ep.frameCount) ||
        ep.frameCount < 1 ||
        ep.frameCount > 255 ||
        epFrames.length !== ep.frameCount ||
        (Array.isArray(ep.frames) && ep.frames.length > 0 && ep.frames.length !== ep.frameCount)
      ) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: ep.startFrameId ?? null,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Web Archive Epoch #${ep.epochIndex} frameCount mismatch: metadata declares ${ep.frameCount}, got ${epFrames.length}.`,
          ar: `عدم تطابق عدد الإطارات في حقبة أرشيف الويب #${ep.epochIndex}: المصرّح ${ep.frameCount} والموجود ${epFrames.length}.`,
        });
      }

      if (epFrames[0].frameId !== ep.startFrameId) {
        return makeFailureResult({
          integrityValid: false,
          structureValid: false,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: epFrames[0].frameId,
          tamperedEpochIndex: ep.epochIndex,
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Web Archive Epoch #${ep.epochIndex} startFrameId mismatch: metadata declares #${ep.startFrameId}, got #${epFrames[0].frameId}.`,
          ar: `عدم تطابق startFrameId في حقبة أرشيف الويب #${ep.epochIndex}.`,
        });
      }

      // Recompute using the EXISTING Web Archive JS formula from buildEpochChain() (no new wire rule invented)
      // so arbitrary forged 64-hex merkleRoot values can never pass silently.
      const leaves = epFrames.map(f => `${f.frameId}:${f.crc32c || computeFrameCrc32c(f)}:${f.blockHash}`);
      const expectedArchiveEpochHash = sha256(`${ep.epochIndex}|${expectedParentHash}|${leaves.join('|')}`);
      if (ep.merkleRoot.toLowerCase() !== expectedArchiveEpochHash) {
        return makeFailureResult({
          integrityValid: false,
          integrityCheckStatus: 'FAILED',
          structureValid: true,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: epFrames[0].frameId,
          tamperedEpochIndex: ep.epochIndex,
          expectedHash: expectedArchiveEpochHash,
          actualHash: ep.merkleRoot.toLowerCase(),
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Web Archive Epoch #${ep.epochIndex} chained epoch hash mismatch against existing archive digest formula (forged or altered epoch root).`,
          ar: `فشل تطابق ملخص الحقبة #${ep.epochIndex} في أرشيف الويب مع معادلة الأرشيف المعتمدة.`,
        });
      }

      const expectedArchiveHdrCrc = crc32c(
        `${ep.epochIndex}:${epFrames[0].frameId}:${epFrames.length}:${expectedArchiveEpochHash}:${expectedParentHash}`
      );
      if (!ep.headerCrc32c || !isValidHex8(ep.headerCrc32c) || ep.headerCrc32c.toLowerCase() !== expectedArchiveHdrCrc) {
        return makeFailureResult({
          integrityValid: false,
          integrityCheckStatus: ep.headerCrc32c && isValidHex8(ep.headerCrc32c) ? 'FAILED' : 'NOT_VERIFIED',
          structureValid: true,
          brownoutDetected: hasBrownoutHere,
          eofVerified: false,
          eofCheckStatus: 'NOT_CHECKED',
          headerCrcVerified: false,
          epochDigestVerified: false,
          verificationScope: scope,
          eofValidation,
          tamperedFrameId: epFrames[0].frameId,
          tamperedEpochIndex: ep.epochIndex,
          expectedHash: expectedArchiveHdrCrc,
          actualHash: ep.headerCrc32c || '(missing)',
          inspectedBlocksCount: safeFrames.length,
          inspectedEpochsCount: verifiedEpochs.length,
          limitations,
          en: `Web Archive Epoch #${ep.epochIndex} archive header CRC32C mismatch against existing archive formula.`,
          ar: `فشل تطابق CRC32C لترويسة حقبة أرشيف الويب #${ep.epochIndex}.`,
        });
      }

      totalMatchedFrames += epFrames.length;
      expectedParentHash = expectedArchiveEpochHash;
    }

    if (totalMatchedFrames !== safeFrames.length) {
      return makeFailureResult({
        integrityValid: false,
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout || verifiedEpochs.some(e => e.incompleteBrownout),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: scope,
        eofValidation,
        inspectedBlocksCount: safeFrames.length,
        inspectedEpochsCount: verifiedEpochs.length,
        limitations,
        en: `Web Archive frame count mismatch: ${safeFrames.length} frames supplied, epochs cover ${totalMatchedFrames}.`,
        ar: `عدم تطابق إجمالي إطارات أرشيف الويب: ${safeFrames.length} إطاراً مقابل ${totalMatchedFrames} داخل الحقب.`,
      });
    }
  } else {
    verifiedEpochs = buildEpochChain(safeFrames, epochSize, lastEpochIncompleteBrownout);
  }

  // 3. Simulated preset return (never claims binary EOF verification)
  if (allowSimulatedPreset) {
    const hasBrownout = lastEpochIncompleteBrownout;
    return {
      isValid: true,
      integrityValid: false,
      integrityCheckStatus: 'NOT_VERIFIED',
      structureValid: true,
      completeness: hasBrownout ? 'INCOMPLETE_BROWNOUT' : 'COMPLETE',
      brownoutDetected: hasBrownout,
      eofVerified: false,
      eofCheckStatus: 'NOT_APPLICABLE',
      headerCrcVerified: false,
      epochDigestVerified: false,
      verificationStatus: 'SIMULATED',
      verificationScope: 'SIMULATED_PRESET',
      limitations,
      tamperedFrameId: null,
      tamperedEpochIndex: null,
      incompleteBrownoutDetected: hasBrownout,
      eofValidation: createSimulatedPresetEofValidation(),
      inspectedBlocksCount: safeFrames.length,
      inspectedEpochsCount: verifiedEpochs.length,
      explanation: hasBrownout
        ? {
            en: `Simulated preset: ${safeFrames.length} frames valid in-memory across ${verifiedEpochs.length} synthesized epochs (NO binary EOF trailer verified). Simulated INCOMPLETE_EPOCH (Brownout) active.`,
            ar: `سيناريو محاكاة: ${safeFrames.length} إطاراً سليماً في الذاكرة عبر ${verifiedEpochs.length} حقب مولّدة (لا يوجد ذيل EOF ثنائي للتحقق). محاكاة INCOMPLETE_EPOCH (انقطاع طاقة) مفعّلة.`,
          }
        : {
            en: `Simulated preset: ${safeFrames.length} frames valid in-memory across ${verifiedEpochs.length} synthesized epochs (NOT a verified .crystal binary file; no binary EOF trailer).`,
            ar: `سيناريو محاكاة: ${safeFrames.length} إطاراً سليماً في الذاكرة عبر ${verifiedEpochs.length} حقب مولّدة (ليس ملف .crystal ثنائياً موثقاً؛ لا يوجد ذيل EOF).`,
          },
    };
  }

  // 4. B01C-03: Bind caller-supplied Web Archive epochs & frames strictly to rawBuffer bytes
  if (rawBuffer instanceof Uint8Array && upfrontRawLayout && !upfrontRawLayout.isPureBinary) {
    const binding = verifyWebArchiveRawBinding(rawBuffer, upfrontRawLayout, safeFrames, verifiedEpochs);
    if (!binding.ok) {
      return makeFailureResult({
        integrityValid: false,
        integrityCheckStatus: binding.failureKind === 'INTEGRITY_MISMATCH' ? 'FAILED' : 'NOT_VERIFIED',
        structureValid: false,
        brownoutDetected: lastEpochIncompleteBrownout || verifiedEpochs.some(e => Boolean(e.incompleteBrownout)),
        eofVerified: false,
        eofCheckStatus: 'NOT_CHECKED',
        headerCrcVerified: false,
        epochDigestVerified: false,
        verificationScope: 'WEB_ARCHIVE',
        eofValidation,
        tamperedFrameId: binding.tamperedFrameId,
        tamperedEpochIndex: binding.tamperedEpochIndex,
        inspectedBlocksCount: safeFrames.length,
        inspectedEpochsCount: verifiedEpochs.length,
        limitations,
        en: binding.en,
        ar: binding.ar,
      });
    }
    if (binding.extraWarnings.length > 0) {
      limitations.push(...binding.extraWarnings);
    }
  }

  // 5. Fail-closed raw EOF validation + brownout flag consistency check for Web Archive
  const eofCheck = verifyAuthoritativeEof(
    eofValidation,
    rawBuffer,
    lastEpochIncompleteBrownout,
    verifiedEpochs,
    safeFrames.length,
    verifiedEpochs.length,
    'WEB_ARCHIVE',
    false,
    limitations,
    expectedEofOffset,
    false
  );
  if (!eofCheck.ok) return eofCheck.result;

  const hasBrownout = eofCheck.brownoutDetected;
  return {
    isValid: true,
    integrityValid: false,
    integrityCheckStatus: 'NOT_VERIFIED',
    structureValid: true,
    completeness: hasBrownout ? 'INCOMPLETE_BROWNOUT' : 'COMPLETE',
    brownoutDetected: hasBrownout,
    eofVerified: true,
    eofCheckStatus: 'VERIFIED',
    headerCrcVerified: false,
    epochDigestVerified: false,
    verificationStatus: 'PARTIAL',
    verificationScope: 'WEB_ARCHIVE',
    limitations,
    tamperedFrameId: null,
    tamperedEpochIndex: null,
    incompleteBrownoutDetected: hasBrownout,
    eofValidation: eofCheck.eof,
    inspectedBlocksCount: safeFrames.length,
    inspectedEpochsCount: verifiedEpochs.length,
    explanation: hasBrownout
      ? {
          en: `PARTIAL verification (Web Archive): ${safeFrames.length} frames & ${verifiedEpochs.length} epochs match existing JS archive rules, bind to rawBuffer, and raw EOF is valid, but raw binary epoch header CRC32C and normative v0.1 wire-byte digest remain UNVERIFIED (F13; no origin authentication). RECORDING IS INCOMPLETE (INCOMPLETE_BROWNOUT_EOF).`,
          ar: `تحقق جزئي (أرشيف ويب): ${safeFrames.length} إطاراً و${verifiedEpochs.length} حقب تطابق قواعد الأرشيف الحالية ومربوطة بـ rawBuffer وذيل EOF الخام صالح، لكن CRC32C لترويسة الحقبة الخام والملخص الثنائي القياسي غير متحقق منهما (F13؛ دون مصادقة مصدر). السجل غير مكتمل (INCOMPLETE_BROWNOUT_EOF).`,
        }
      : {
          en: `PARTIAL verification (Web Archive): ${safeFrames.length} frames & ${verifiedEpochs.length} epochs match existing JS archive rules, bind to rawBuffer, and raw EOF is valid, but raw binary epoch header CRC32C and normative v0.1 wire-byte digest remain UNVERIFIED (F13; integrity only, no origin authentication).`,
          ar: `تحقق جزئي (أرشيف ويب): ${safeFrames.length} إطاراً و${verifiedEpochs.length} حقب تطابق قواعد الأرشيف الحالية ومربوطة بـ rawBuffer وذيل EOF الخام صالح، لكن CRC32C لترويسة الحقبة الخام والملخص الثنائي القياسي غير متحقق منهما (F13؛ نزاهة داخلية فقط دون مصادقة مصدر).`,
        },
  };
}

/**
 * Injects simulated tampering into a specific frame to demonstrate tamper detection.
 */
export function injectTampering(frames: FlightFrame[], targetFrameId: number): FlightFrame[] {
  return frames.map(frame => {
    if (frame.frameId === targetFrameId) {
      const tamperedSensors = { ...frame.peripherals.sensors };
      const firstSensorKey = Object.keys(tamperedSensors)[0];
      if (firstSensorKey) {
        tamperedSensors[firstSensorKey] = {
          ...tamperedSensors[firstSensorKey],
          value: Number((tamperedSensors[firstSensorKey].value * 0.5).toFixed(2)),
        };
      }

      let alteredRaw: Uint8Array | undefined = frame.rawFrameBytes;
      if (frame.rawFrameBytes && frame.rawFrameBytes.length >= 20) {
        alteredRaw = new Uint8Array(frame.rawFrameBytes);
        // Zero out r0 bytes (+17..20) in raw binary without updating CRC32C
        alteredRaw[17] = 0;
        alteredRaw[18] = 0;
        alteredRaw[19] = 0;
        alteredRaw[20] = 0;
      }

      return {
        ...frame,
        rawFrameBytes: alteredRaw,
        registers: {
          ...frame.registers,
          r0: '0x00000000', // falsify register
        },
        peripherals: {
          ...frame.peripherals,
          sensors: tamperedSensors,
        },
        isTampered: true,
      };
    }
    return frame;
  });
}
