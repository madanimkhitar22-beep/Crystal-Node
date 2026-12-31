import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import nodeCrypto from 'node:crypto';
import {
  sha256,
  sha256Bytes,
  crc32c,
  buildEpochChain,
  computeEpochBatchingMetrics,
  computeFrameCrc32c,
  computeFramePayloadHash,
  computePureBinaryFrameCrc32c,
  auditCryptographicChain,
  auditSimulatedPreset,
  injectTampering,
} from './crypto';
import {
  encodeCrystalBinary,
  decodeCrystalBinary,
  CRYSTAL_FILE_HEADER_SIZE,
  CRYSTAL_EPOCH_HEADER_SIZE,
  CRYSTAL_EOF_TRAILER_SIZE,
  CRYSTAL_EOF_STATUS_NORMAL,
  CRYSTAL_EOF_STATUS_BROWNOUT,
  FLAG_INCOMPLETE_EPOCH,
} from './crystalBinary';
import { calculateCompressionMetrics } from './compressor';
import { SCENARIOS } from './scenarios';
import {
  getAuditBannerPresentation,
  getHeaderCrcBadge,
  getEpochFrameStatusDisplay,
} from '../components/TamperAuditPanel';
import { getSpecImportAlert } from '../components/CrystalSpecPanel';

function computeEpochChainDigest(
  parentHex: string,
  epochIndex: number,
  frames: { rawFrameBytes?: Uint8Array }[]
): string {
  let len = 32 + 4 + 1;
  for (const f of frames) {
    len += f.rawFrameBytes ? f.rawFrameBytes.length : 0;
  }
  const input = new Uint8Array(len);
  for (let b = 0; b < 32; b++) {
    input[b] = parseInt(parentHex.slice(b * 2, b * 2 + 2), 16);
  }
  new DataView(input.buffer).setUint32(32, epochIndex, true);
  input[36] = frames.length & 0xff;
  let cursor = 37;
  for (const f of frames) {
    if (f.rawFrameBytes) {
      input.set(f.rawFrameBytes, cursor);
      cursor += f.rawFrameBytes.length;
    }
  }
  return sha256Bytes(input);
}

function loadSampleCapture(relPath: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.resolve(process.cwd(), relPath)));
}

test('sha256 generates valid 64-character hex digest', () => {
  const hash1 = sha256('Crystal Node Flight Recorder');
  assert.equal(typeof hash1, 'string');
  assert.equal(hash1.length, 64);
  const hash2 = sha256('Crystal Node Flight Recorder');
  assert.equal(hash1, hash2);
  const emptyHash = sha256('');
  assert.equal(emptyHash, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('crc32c generates deterministic 8-character Castagnoli checksum', () => {
  const c1 = crc32c('123456789');
  assert.equal(c1, 'e3069283'); // Standard Castagnoli test vector!
  assert.notEqual(crc32c('123456780'), c1);
});

test('pre-sealed scenario incident chains are valid in simulated preset mode (never claiming EOF verification)', () => {
  for (const scenario of SCENARIOS) {
    const audit = auditSimulatedPreset(scenario.frames);
    assert.equal(audit.isValid, true, `Scenario ${scenario.id} chain should be valid`);
    assert.equal(audit.integrityValid, false);
    assert.equal(audit.integrityCheckStatus, 'NOT_VERIFIED');
    assert.equal(audit.structureValid, true);
    assert.equal(audit.completeness, 'COMPLETE');
    assert.equal(audit.eofVerified, false);
    assert.equal(audit.verificationScope, 'SIMULATED_PRESET');
    assert.equal(audit.eofValidation?.mode, 'SIMULATED_PRESET');
    assert.equal(audit.tamperedFrameId, null);
    assert.equal(audit.inspectedBlocksCount, scenario.frames.length);
    assert.ok((audit.inspectedEpochsCount ?? 0) >= 1);
  }
});

test('Epoch Batching achieves >= 98% CPU cycle reduction vs per-frame SHA-256', () => {
  const metrics = computeEpochBatchingMetrics(168);
  assert.ok(metrics.cycleSavingsPercent >= 98, `Expected >= 98% savings, got ${metrics.cycleSavingsPercent}%`);
  assert.ok(metrics.epochBatchedUs < metrics.perFrameSha256Us);
});

test('brownout simulation flags INCOMPLETE_EPOCH cleanly without breaking prior verified frames', () => {
  const frames = SCENARIOS[0].frames;
  const epochs = buildEpochChain(frames, 3, true);
  assert.equal(epochs[epochs.length - 1].incompleteBrownout, true);

  const audit = auditSimulatedPreset(frames, 3, true);
  assert.equal(audit.isValid, true);
  assert.equal(audit.integrityValid, false);
  assert.equal(audit.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(audit.completeness, 'INCOMPLETE_BROWNOUT');
  assert.equal(audit.brownoutDetected, true);
  assert.equal(audit.incompleteBrownoutDetected, true);
  assert.equal(audit.eofVerified, false);
});

test('injectTampering triggers Level-1 CRC32C / Merkle audit failure at exact frame', () => {
  const originalFrames = SCENARIOS[0].frames;
  const tamperedFrames = injectTampering(originalFrames, 2);

  const audit = auditSimulatedPreset(tamperedFrames);
  assert.equal(audit.isValid, false, 'Tampered frames must fail cryptographic audit');
  assert.equal(audit.integrityValid, false);
  assert.equal(audit.tamperedFrameId, 2, 'Audit must pinpoint exact tampered frame');
});

test('.crystal Binary v0.1 round-trip encode and decode preserves headers, registers, and brownout flags', () => {
  const scenario = SCENARIOS[3]; // Grid-Tie Inverter Non-Negligence scenario
  const { buffer, inspection } = encodeCrystalBinary(scenario, undefined, {
    epochSize: 3,
    simulateBrownout: true,
  });

  assert.ok(buffer.length > CRYSTAL_FILE_HEADER_SIZE);
  assert.equal(inspection.magic, 'CRYSTALNODE\\0');
  assert.equal(inspection.flags.incompleteEpoch, true);
  assert.equal(inspection.eofStatus, 'INCOMPLETE_BROWNOUT_EOF');
  assert.equal(inspection.eofValidation.isValid, true);
  assert.equal(inspection.trailingByteCount, 0);

  const decoded = decodeCrystalBinary(buffer);
  assert.equal(decoded.scenario.id, scenario.id);
  assert.equal(decoded.scenario.targetMCU, scenario.targetMCU);
  assert.equal(decoded.scenario.classification.primary, 'EXTERNAL_INTERFERENCE');
  assert.equal(decoded.scenario.frames.length, scenario.frames.length);
  assert.equal(decoded.scenario.frames[1].registers.pc, scenario.frames[1].registers.pc);
  assert.equal(decoded.epochs[0].incompleteBrownout, true);
  assert.equal(decoded.inspection.eofValidation.isValid, true);
  assert.equal(decoded.inspection.epochs[0].headerCrcValid, undefined);

  const audit = auditCryptographicChain(
    decoded.scenario.frames,
    3,
    decoded.inspection.flags.incompleteEpoch,
    decoded.epochs,
    decoded.inspection.eofValidation,
    buffer
  );
  assert.equal(audit.isValid, true);
  assert.equal(audit.integrityValid, false);
  assert.equal(audit.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(audit.structureValid, true);
  assert.equal(audit.completeness, 'INCOMPLETE_BROWNOUT');
  assert.equal(audit.brownoutDetected, true);
  assert.equal(audit.incompleteBrownoutDetected, true);
  assert.equal(audit.eofVerified, true);
  assert.equal(audit.headerCrcVerified, false);
  assert.equal(audit.verificationScope, 'WEB_ARCHIVE');
});

test('End-to-End: C99-compiled turbine_valve_capture.crystal samples decode cleanly and pass strict v0.1 audit', () => {
  for (const relPath of [
    'crystal_node/examples/turbine_valve/turbine_valve_capture.crystal',
    'public/samples/turbine_valve_capture.crystal',
  ]) {
    const rawBytes = loadSampleCapture(relPath);
    const decoded = decodeCrystalBinary(rawBytes);

    assert.equal(decoded.inspection.isPureBinary, true);
    assert.equal(decoded.inspection.flags.pureBinary, true);
    assert.equal(decoded.inspection.arch, 'ESP32_XTENSA');
    assert.equal(decoded.inspection.clockMHz, 168);
    assert.equal(decoded.inspection.totalEpochs, 2);
    assert.equal(decoded.inspection.totalFrames, 9);
    assert.equal(decoded.inspection.eofCrcValid, true);
    assert.equal(decoded.inspection.trailingByteCount, 0);
    assert.equal(decoded.inspection.eofValidation.isValid, true);
    assert.equal(decoded.inspection.eofStatus, 'NORMAL_EOF');

    for (const ep of decoded.inspection.epochs) {
      assert.equal(ep.headerCrcValid, true, `${relPath} Epoch #${ep.epochIndex} header CRC32C must match C99`);
      assert.equal(ep.merkleValid, true, `${relPath} Epoch #${ep.epochIndex} chained SHA-256 must match C99`);
    }

    const frames = decoded.scenario.frames;
    assert.equal(frames[0].eventType, 'BOOT_INIT');
    assert.equal(frames[0].peripherals.sensors['adc_ch0']?.value, 720);
    assert.equal(frames[6].peripherals.sensors['adc_ch0']?.value, 810);
    assert.equal(frames[7].eventType, 'INVARIANT_BREACH');
    assert.equal(frames[7].peripherals.sensors['adc_ch0']?.value, 870);
    assert.equal(frames[7].invariantCheck.passed, false);
    assert.equal(frames[7].registers.pc, '0x080018BC');
    assert.equal(frames[7].registers.sp, '0x2001FFB4');
    assert.equal(frames[8].eventType, 'ACTUATOR_PWM');

    const audit = auditCryptographicChain(
      frames,
      64,
      false,
      decoded.epochs,
      decoded.inspection.eofValidation,
      rawBytes,
      decoded.inspection.parsedEofOffset
    );
    assert.equal(audit.isValid, true);
    assert.deepEqual(audit.eofValidation, decoded.inspection.eofValidation);

    const tampered = injectTampering(frames, 2);
    const tamperedAudit = auditCryptographicChain(
      tampered,
      64,
      false,
      decoded.epochs,
      decoded.inspection.eofValidation,
      rawBytes
    );
    assert.equal(tamperedAudit.isValid, false);
    assert.equal(tamperedAudit.tamperedFrameId, 2);
    assert.equal(tamperedAudit.eofCheckStatus, 'NOT_CHECKED');
  }
});

test('decodeCrystalBinary rejects corrupted magic header', () => {
  const bad = new Uint8Array(128);
  assert.throws(() => decodeCrystalBinary(bad), /Invalid .crystal magic header/);
});

test('differential compressor achieves >= 70% storage reduction for embedded flash partition', () => {
  const frames = SCENARIOS[0].frames;
  const metrics = calculateCompressionMetrics(frames, 512 * 1024);

  assert.ok(metrics.rawBytesTotal > metrics.compressedBytesTotal);
  assert.ok(metrics.compressionRatioPercent >= 70, `Expected >= 70% compression, got ${metrics.compressionRatioPercent}%`);
  assert.ok(metrics.flashRingBufferCapacityFrames > 1000);
});

// ======================== F06 REGRESSION TESTS ========================

test('F06: valid genesis and multi-epoch chained SHA-256 passes strict audit', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);
  const audit = auditCryptographicChain(
    decoded.scenario.frames,
    64,
    false,
    decoded.epochs,
    decoded.inspection.eofValidation,
    raw
  );
  assert.equal(audit.isValid, true);
  assert.equal(audit.integrityValid, true);
  assert.equal(audit.structureValid, true);
  assert.equal(audit.completeness, 'COMPLETE');
  assert.equal(audit.eofVerified, true);
  assert.equal(audit.headerCrcVerified, true);
  assert.equal(audit.verificationScope, 'PURE_BINARY');
  assert.equal(audit.inspectedEpochsCount, 2);
  assert.equal(audit.inspectedBlocksCount, 9);
});

test('F06: rejects invalid genesis parent hash (raw and rehashed)', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);
  const eof = decoded.inspection.eofValidation;
  const forgedGenesis = 'a'.repeat(64);
  const ep0Frames = decoded.scenario.frames.filter(f => f.epochIndex === 0);

  // Raw forged genesis
  const rawBad = [{ ...decoded.epochs[0], parentEpochHash: forgedGenesis }, decoded.epochs[1]];
  const rawAudit = auditCryptographicChain(decoded.scenario.frames, 64, false, rawBad, eof, raw);
  assert.equal(rawAudit.isValid, false);
  assert.match(rawAudit.explanation.en, /genesis/i);

  // Rehashed epoch #0 digest over forged genesis
  const rehashedEp0 = computeEpochChainDigest(forgedGenesis, 0, ep0Frames);
  const rehashedBad = [
    { ...decoded.epochs[0], parentEpochHash: forgedGenesis, merkleRoot: rehashedEp0 },
    decoded.epochs[1],
  ];
  const rehashedAudit = auditCryptographicChain(decoded.scenario.frames, 64, false, rehashedBad, eof, raw);
  assert.equal(rehashedAudit.isValid, false);
  assert.match(rehashedAudit.explanation.en, /genesis/i);
});

test('F06: rejects broken epoch parent continuity and parent modification with recomputed root', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);
  const eof = decoded.inspection.eofValidation;
  const forgedParent = 'f'.repeat(64);
  const ep1Frames = decoded.scenario.frames.filter(f => f.epochIndex === 1);

  // Raw broken parent link
  const brokenParent = [
    decoded.epochs[0],
    { ...decoded.epochs[1], parentEpochHash: forgedParent },
  ];
  const brokenAudit = auditCryptographicChain(decoded.scenario.frames, 64, false, brokenParent, eof, raw);
  assert.equal(brokenAudit.isValid, false);
  assert.equal(brokenAudit.tamperedEpochIndex, 1);

  // Splice attack: forge parentEpochHash AND recompute epoch #1 SHA-256 digest
  const forgedRoot = computeEpochChainDigest(forgedParent, 1, ep1Frames);
  const splicedEpochs = [
    decoded.epochs[0],
    { ...decoded.epochs[1], parentEpochHash: forgedParent, merkleRoot: forgedRoot },
  ];
  const spliceAudit = auditCryptographicChain(decoded.scenario.frames, 64, false, splicedEpochs, eof, raw);
  assert.equal(spliceAudit.isValid, false);
  assert.equal(spliceAudit.tamperedEpochIndex, 1);
  assert.match(spliceAudit.explanation.en, /continuity/i);
});

test('F06: rejects missing, empty, or malformed epoch digest and missing epoch metadata', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);
  const eof = decoded.inspection.eofValidation;

  // Empty digest
  const emptyRoot = [{ ...decoded.epochs[0], merkleRoot: '' }, decoded.epochs[1]];
  const emptyAudit = auditCryptographicChain(decoded.scenario.frames, 64, false, emptyRoot, eof, raw);
  assert.equal(emptyAudit.isValid, false);
  assert.match(emptyAudit.explanation.en, /digest/i);

  // Short/malformed digest
  const shortRoot = [{ ...decoded.epochs[0], merkleRoot: 'abcd1234' }, decoded.epochs[1]];
  assert.equal(auditCryptographicChain(decoded.scenario.frames, 64, false, shortRoot, eof, raw).isValid, false);

  // Missing precomputed epoch metadata for pure binary frames
  assert.equal(auditCryptographicChain(decoded.scenario.frames, 64, false, undefined, eof, raw).isValid, false);
});

test('F06: rejects incorrect frameCount, duplicate epoch index, skipped index, and out-of-order epochs', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);
  const eof = decoded.inspection.eofValidation;

  const badCount = [{ ...decoded.epochs[0], frameCount: 99 }, decoded.epochs[1]];
  const badCountAudit = auditCryptographicChain(decoded.scenario.frames, 64, false, badCount, eof, raw);
  assert.equal(badCountAudit.isValid, false);
  assert.match(badCountAudit.explanation.en, /frameCount/i);

  const dupIdx = [decoded.epochs[0], { ...decoded.epochs[1], epochIndex: 0 }];
  assert.equal(auditCryptographicChain(decoded.scenario.frames, 64, false, dupIdx, eof, raw).isValid, false);

  const skippedIdx = [decoded.epochs[0], { ...decoded.epochs[1], epochIndex: 2 }];
  assert.equal(auditCryptographicChain(decoded.scenario.frames, 64, false, skippedIdx, eof, raw).isValid, false);

  const swapped = [decoded.epochs[1], decoded.epochs[0]];
  assert.equal(auditCryptographicChain(decoded.scenario.frames, 64, false, swapped, eof, raw).isValid, false);

  const orphanFrame = { ...decoded.scenario.frames[8], frameId: 10, epochIndex: 99 };
  assert.equal(
    auditCryptographicChain([...decoded.scenario.frames, orphanFrame], 64, false, decoded.epochs, eof, raw).isValid,
    false
  );
});

// ======================== F07 REGRESSION TESTS ========================

test('F07: rejects modified EOF CRC, modified EOF magic, invalid EOF status, and missing EOF in pure binary mode', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const eofOffset = raw.length - CRYSTAL_EOF_TRAILER_SIZE;

  const badCrc = new Uint8Array(raw);
  badCrc[badCrc.length - 1] ^= 0xff;
  const decBadCrc = decodeCrystalBinary(badCrc);
  assert.equal(decBadCrc.inspection.eofValidation.isValid, false);
  assert.equal(decBadCrc.inspection.eofValidation.errorCode, 'EOF_CRC_MISMATCH');
  assert.equal(decBadCrc.inspection.eofStatus, 'INVALID_EOF');
  const auditBadCrc = auditCryptographicChain(
    decBadCrc.scenario.frames,
    64,
    decBadCrc.inspection.flags.incompleteEpoch,
    decBadCrc.epochs,
    decBadCrc.inspection.eofValidation,
    badCrc
  );
  assert.equal(auditBadCrc.isValid, false);
  assert.equal(auditBadCrc.integrityValid, false);
  assert.equal(auditBadCrc.eofVerified, false);
  assert.equal(auditBadCrc.eofCheckStatus, 'FAILED');
  assert.deepEqual(auditBadCrc.eofValidation, decBadCrc.inspection.eofValidation);

  const badMagic = new Uint8Array(raw);
  badMagic[eofOffset] = 0x58;
  const decBadMagic = decodeCrystalBinary(badMagic);
  assert.equal(decBadMagic.inspection.eofValidation.isValid, false);
  assert.equal(decBadMagic.inspection.eofValidation.errorCode, 'EOF_MAGIC_INVALID');
  const auditBadMagic = auditCryptographicChain(
    decBadMagic.scenario.frames,
    64,
    false,
    decBadMagic.epochs,
    decBadMagic.inspection.eofValidation,
    badMagic
  );
  assert.equal(auditBadMagic.isValid, false);
  assert.equal(auditBadMagic.eofCheckStatus, 'FAILED');
  assert.deepEqual(auditBadMagic.eofValidation, decBadMagic.inspection.eofValidation);

  const badStatus = new Uint8Array(raw);
  const dv = new DataView(badStatus.buffer);
  dv.setUint32(eofOffset + 8, 0x12345678, true);
  const newCrc = parseInt(crc32c(badStatus.subarray(0, eofOffset + 12)), 16) >>> 0;
  dv.setUint32(eofOffset + 12, newCrc, true);
  const decBadStatus = decodeCrystalBinary(badStatus);
  assert.equal(decBadStatus.inspection.eofCrcValid, true);
  assert.equal(decBadStatus.inspection.eofValidation.statusValid, false);
  assert.equal(decBadStatus.inspection.eofValidation.isValid, false);
  assert.equal(decBadStatus.inspection.eofValidation.errorCode, 'EOF_STATUS_INVALID');
  assert.equal(decBadStatus.inspection.eofStatus, 'INVALID_EOF');
  const auditBadStatus = auditCryptographicChain(
    decBadStatus.scenario.frames,
    64,
    false,
    decBadStatus.epochs,
    decBadStatus.inspection.eofValidation,
    badStatus
  );
  assert.equal(auditBadStatus.isValid, false);
  assert.equal(auditBadStatus.eofCheckStatus, 'FAILED');

  const truncated = raw.subarray(0, raw.length - 4);
  const decTrunc = decodeCrystalBinary(truncated);
  assert.equal(decTrunc.inspection.eofValidation.present, false);
  assert.equal(decTrunc.inspection.eofValidation.isValid, false);
  assert.equal(decTrunc.inspection.eofValidation.errorCode, 'EOF_MISSING');
  assert.equal(
    auditCryptographicChain(
      decTrunc.scenario.frames,
      64,
      false,
      decTrunc.epochs,
      decTrunc.inspection.eofValidation,
      truncated
    ).isValid,
    false
  );
});

test('F07: rejects EOF corruption in Web Archive mode using shared eofValidation result', () => {
  const { buffer } = encodeCrystalBinary(SCENARIOS[0]);
  const bad = new Uint8Array(buffer);
  bad[bad.length - 1] ^= 0xaa;
  const decoded = decodeCrystalBinary(bad);

  assert.equal(decoded.inspection.isPureBinary, false);
  assert.equal(decoded.inspection.eofCrcValid, false);
  assert.equal(decoded.inspection.eofValidation.errorCode, 'EOF_CRC_MISMATCH');
  assert.equal(decoded.inspection.eofValidation.isValid, false);

  const audit = auditCryptographicChain(
    decoded.scenario.frames,
    3,
    decoded.inspection.flags.incompleteEpoch,
    decoded.epochs,
    decoded.inspection.eofValidation,
    bad
  );
  assert.equal(audit.isValid, false);
  assert.equal(audit.integrityValid, false);
  assert.equal(audit.eofVerified, false);
  assert.equal(audit.eofCheckStatus, 'FAILED');
  assert.deepEqual(audit.eofValidation, decoded.inspection.eofValidation);
});

// ======================== F12 REGRESSION TESTS ========================

test('F12: accepts exact-length canonical file and rejects 1, multiple, and arbitrary trailing bytes', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');

  const clean = decodeCrystalBinary(raw);
  assert.equal(clean.inspection.trailingByteCount, 0);
  assert.equal(clean.inspection.eofValidation.isValid, true);
  assert.equal(
    auditCryptographicChain(clean.scenario.frames, 64, false, clean.epochs, clean.inspection.eofValidation, raw).isValid,
    true
  );

  const plusOne = new Uint8Array(raw.length + 1);
  plusOne.set(raw, 0);
  plusOne[raw.length] = 0x00;
  const dec1 = decodeCrystalBinary(plusOne);
  assert.equal(dec1.inspection.eofCrcValid, true);
  assert.equal(dec1.inspection.trailingByteCount, 1);
  assert.equal(dec1.inspection.eofValidation.isValid, false);
  assert.equal(dec1.inspection.eofValidation.errorCode, 'EOF_TRAILING_BYTES');
  assert.equal(dec1.inspection.eofStatus, 'INVALID_EOF');
  assert.equal(
    auditCryptographicChain(dec1.scenario.frames, 64, false, dec1.epochs, dec1.inspection.eofValidation, plusOne).isValid,
    false
  );

  const plusFour = new Uint8Array(raw.length + 4);
  plusFour.set(raw, 0);
  plusFour.fill(0xff, raw.length);
  const dec4 = decodeCrystalBinary(plusFour);
  assert.equal(dec4.inspection.trailingByteCount, 4);
  assert.equal(dec4.inspection.eofValidation.isValid, false);
  assert.equal(
    auditCryptographicChain(dec4.scenario.frames, 64, false, dec4.epochs, dec4.inspection.eofValidation, plusFour).isValid,
    false
  );

  const decoy = new TextEncoder().encode('CRYS_EOF\x00\x00\x00\x00\xDE\xAD\xBE\xEF');
  const plusDecoy = new Uint8Array(raw.length + decoy.length);
  plusDecoy.set(raw, 0);
  plusDecoy.set(decoy, raw.length);
  const decDecoy = decodeCrystalBinary(plusDecoy);
  assert.equal(decDecoy.inspection.trailingByteCount, decoy.length);
  assert.equal(decDecoy.inspection.eofValidation.isValid, false);
  assert.equal(decDecoy.inspection.eofValidation.errorCode, 'EOF_TRAILING_BYTES');
  assert.equal(
    auditCryptographicChain(decDecoy.scenario.frames, 64, false, decDecoy.epochs, decDecoy.inspection.eofValidation, plusDecoy).isValid,
    false
  );
});

// ======================== BATCH 01B REGRESSION TESTS ========================

function resignEofCrc(buf: Uint8Array): Uint8Array {
  const copy = new Uint8Array(buf);
  const eofOff = copy.length - CRYSTAL_EOF_TRAILER_SIZE;
  const newCrc = parseInt(crc32c(copy.subarray(0, eofOff + 12)), 16) >>> 0;
  new DataView(copy.buffer).setUint32(eofOff + 12, newCrc, true);
  return copy;
}

function buildValidPureBinaryBrownout(sourceRaw: Uint8Array): Uint8Array {
  const copy = new Uint8Array(sourceRaw);
  const dv = new DataView(copy.buffer);
  const origFlags = dv.getUint32(35, true);
  dv.setUint32(35, origFlags | FLAG_INCOMPLETE_EPOCH, true);

  // Re-encode Epoch #1 (last epoch) with flags=0x01 and recompute its header CRC32C
  const decOrig = decodeCrystalBinary(sourceRaw);
  const ep1Offset = decOrig.inspection.epochs[1].byteOffset;
  copy[ep1Offset + 5] = 0x01;
  const ep1HdrCrc = parseInt(crc32c(copy.subarray(ep1Offset, ep1Offset + 42)), 16) >>> 0;
  dv.setUint32(ep1Offset + 42, ep1HdrCrc, true);

  const eofOff = copy.length - CRYSTAL_EOF_TRAILER_SIZE;
  dv.setUint32(eofOff + 8, CRYSTAL_EOF_STATUS_BROWNOUT, true);
  return resignEofCrc(copy);
}

test('01B-A: auditCryptographicChain fails closed on missing, undefined, minimal, and contradictory EOF objects', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(raw);
  const arcEnc = encodeCrystalBinary(SCENARIOS[0]);
  const arcDec = decodeCrystalBinary(arcEnc.buffer);

  // 1. Undefined EOF on Pure Binary, Web Archive, Preset, and Empty
  const pbUndef = auditCryptographicChain(pbDec.scenario.frames, 64, false, pbDec.epochs, undefined);
  assert.equal(pbUndef.isValid, false);
  assert.equal(pbUndef.eofVerified, false);
  assert.equal(pbUndef.eofValidation?.errorCode, 'EOF_MISSING_VALIDATION');

  const arcUndef = auditCryptographicChain(arcDec.scenario.frames, 3, false, arcDec.epochs, undefined);
  assert.equal(arcUndef.isValid, false);
  assert.equal(arcUndef.eofValidation?.errorCode, 'EOF_MISSING_VALIDATION');

  const presetUndef = auditCryptographicChain(SCENARIOS[0].frames);
  assert.equal(presetUndef.isValid, false);
  assert.equal(presetUndef.eofValidation?.errorCode, 'EOF_MISSING_VALIDATION');

  const emptyUndef = auditCryptographicChain([], 64, false, undefined, undefined);
  assert.equal(emptyUndef.isValid, false);
  assert.equal(emptyUndef.eofValidation?.errorCode, 'EOF_MISSING_VALIDATION');

  // 2. Minimal { isValid: true } object
  const minimalForged = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { isValid: true } as any
  );
  assert.equal(minimalForged.isValid, false);
  assert.equal(minimalForged.eofValidation?.errorCode, 'EOF_MALFORMED_VALIDATION');

  // 3. Contradictory fields with isValid=true
  const contradictory = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    {
      isValid: true,
      present: false,
      magicValid: false,
      statusCode: 0x12345678,
      statusValid: false,
      crcValid: false,
      trailingByteCount: 10,
    } as any
  );
  assert.equal(contradictory.isValid, false);
  assert.equal(contradictory.eofValidation?.errorCode, 'EOF_MALFORMED_VALIDATION');

  // 4. Forged valid-looking object with mismatched expected/actual CRC strings
  const crcMismatchObj = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    {
      isValid: true,
      present: true,
      magicValid: true,
      statusCode: CRYSTAL_EOF_STATUS_NORMAL,
      statusValid: true,
      crcValid: true,
      trailingByteCount: 0,
      expectedCrc32c: 'deadbeef',
      actualCrc32c: 'cafebabe',
    }
  );
  assert.equal(crcMismatchObj.isValid, false);
  assert.equal(crcMismatchObj.eofValidation?.errorCode, 'EOF_MALFORMED_VALIDATION');

  // 5. Valid eofValidation object paired with a corrupted rawBuffer (authoritative raw check catches it)
  const mutatedRaw = new Uint8Array(raw);
  mutatedRaw[mutatedRaw.length - 1] ^= 0xff;
  const rawMismatch = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    mutatedRaw
  );
  assert.equal(rawMismatch.isValid, false);
  assert.equal(rawMismatch.eofValidation?.errorCode, 'EOF_CRC_MISMATCH');
});

test('01B-B: brownout semantics, valid Pure Binary brownout control, flag/EOF contradictions, and UI banner guard', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbBrownoutBuf = buildValidPureBinaryBrownout(raw);
  const pbBrownoutDec = decodeCrystalBinary(pbBrownoutBuf);
  assert.equal(pbBrownoutDec.inspection.eofValidation.isValid, true);
  assert.equal(pbBrownoutDec.inspection.eofStatus, 'INCOMPLETE_BROWNOUT_EOF');
  assert.equal(pbBrownoutDec.inspection.flags.incompleteEpoch, true);

  const pbBrownoutAudit = auditCryptographicChain(
    pbBrownoutDec.scenario.frames,
    64,
    pbBrownoutDec.inspection.flags.incompleteEpoch,
    pbBrownoutDec.epochs,
    pbBrownoutDec.inspection.eofValidation,
    pbBrownoutBuf
  );
  assert.equal(pbBrownoutAudit.isValid, true);
  assert.equal(pbBrownoutAudit.integrityValid, true);
  assert.equal(pbBrownoutAudit.structureValid, true);
  assert.equal(pbBrownoutAudit.completeness, 'INCOMPLETE_BROWNOUT');
  assert.equal(pbBrownoutAudit.brownoutDetected, true);
  assert.equal(pbBrownoutAudit.headerCrcVerified, true);
  assert.equal(pbBrownoutAudit.eofVerified, true);

  // Contradiction 1: header flag=1, EOF=NORMAL_EOF
  const c1 = new Uint8Array(raw);
  const dv1 = new DataView(c1.buffer);
  dv1.setUint32(35, dv1.getUint32(35, true) | FLAG_INCOMPLETE_EPOCH, true);
  const dec1 = decodeCrystalBinary(resignEofCrc(c1));
  assert.equal(dec1.inspection.eofValidation.isValid, false);
  assert.equal(dec1.inspection.eofValidation.errorCode, 'EOF_BROWNOUT_MISMATCH');
  assert.equal(dec1.inspection.eofStatus, 'INVALID_EOF');

  // Contradiction 2: epoch flag=1, header flag=0, EOF=BROWNOUT_EOF
  const c2 = new Uint8Array(pbBrownoutBuf);
  const dv2 = new DataView(c2.buffer);
  dv2.setUint32(35, dv2.getUint32(35, true) & ~FLAG_INCOMPLETE_EPOCH, true);
  const dec2 = decodeCrystalBinary(resignEofCrc(c2));
  assert.equal(dec2.inspection.eofValidation.isValid, false);
  assert.equal(dec2.inspection.eofValidation.errorCode, 'EOF_BROWNOUT_MISMATCH');

  // Contradiction 3: header flag=1, EOF=BROWNOUT_EOF, final epoch flag=0
  const c3 = new Uint8Array(pbBrownoutBuf);
  const ep1Offset = pbBrownoutDec.inspection.epochs[1].byteOffset;
  c3[ep1Offset + 5] = 0x00;
  new DataView(c3.buffer).setUint32(
    ep1Offset + 42,
    parseInt(crc32c(c3.subarray(ep1Offset, ep1Offset + 42)), 16) >>> 0,
    true
  );
  const dec3 = decodeCrystalBinary(resignEofCrc(c3));
  assert.equal(dec3.inspection.eofValidation.isValid, false);
  assert.equal(dec3.inspection.eofValidation.errorCode, 'EOF_BROWNOUT_MISMATCH');

  // Preserved v0.1 C99 edge case: header flag=0, all epochs=0, EOF=BROWNOUT_EOF (frames_in_epoch == 0 at ISR flush)
  const c4 = new Uint8Array(raw);
  const eofOff4 = c4.length - CRYSTAL_EOF_TRAILER_SIZE;
  new DataView(c4.buffer).setUint32(eofOff4 + 8, CRYSTAL_EOF_STATUS_BROWNOUT, true);
  const dec4 = decodeCrystalBinary(resignEofCrc(c4));
  assert.equal(dec4.inspection.eofValidation.isValid, true);
  assert.equal(dec4.inspection.eofStatus, 'INCOMPLETE_BROWNOUT_EOF');
  assert.equal(dec4.inspection.flags.incompleteEpoch, true);

  // Static UI guard: CrystalSpecPanel must not render green success banner for brownout
  const specSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/components/CrystalSpecPanel.tsx'), 'utf8');
  assert.match(specSrc, /audit\.brownoutDetected \|\| audit\.completeness === 'INCOMPLETE_BROWNOUT'/);
  assert.match(specSrc, /tone:\s*'warning'/);
  assert.match(specSrc, /INCOMPLETE_BROWNOUT_EOF/);
  const auditPanelSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/components/TamperAuditPanel.tsx'), 'utf8');
  assert.match(auditPanelSrc, /epoch\.incompleteBrownout/);
  assert.match(auditPanelSrc, /auditSimulatedPreset/);
});

test('01B-C: rejects rawFrameBytes[26..29] CRC32C mutation on every byte with both empty and populated current.crc32c', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);

  for (const byteOffset of [26, 27, 28, 29]) {
    for (const clearJsCrc of [false, true]) {
      const frames = decoded.scenario.frames.map(f => ({
        ...f,
        rawFrameBytes: f.rawFrameBytes ? new Uint8Array(f.rawFrameBytes) : undefined,
      }));
      frames[0].rawFrameBytes![byteOffset] ^= 0xff;
      if (clearJsCrc) frames[0].crc32c = '';

      // Recompute chained SHA-256 across both epochs so only the raw CRC field [26..29] is wrong
      let parentHex = '00'.repeat(32);
      const epochs = decoded.epochs.map(ep => {
        const epFrames = frames.filter(f => f.epochIndex === ep.epochIndex);
        const newRoot = computeEpochChainDigest(parentHex, ep.epochIndex, epFrames);
        const nextEp = { ...ep, parentEpochHash: parentHex, merkleRoot: newRoot };
        parentHex = newRoot;
        return nextEp;
      });

      const audit = auditCryptographicChain(frames, 64, false, epochs, decoded.inspection.eofValidation, raw);
      assert.equal(
        audit.isValid,
        false,
        `Mutation at rawFrameBytes[${byteOffset}] (clearJsCrc=${clearJsCrc}) MUST fail audit`
      );
      assert.equal(audit.integrityValid, false);
      assert.equal(audit.tamperedFrameId, frames[0].frameId);
    }
  }

  // Verify valid frame with cleared JS cache string still passes only when rawFrameBytes[26..29] matches
  const validRawFrames = decoded.scenario.frames.map(f => ({
    ...f,
    crc32c: '',
    rawFrameBytes: f.rawFrameBytes ? new Uint8Array(f.rawFrameBytes) : undefined,
  }));
  assert.equal(
    computePureBinaryFrameCrc32c(validRawFrames[0].rawFrameBytes!).length,
    8
  );
  const validControl = auditCryptographicChain(
    validRawFrames,
    64,
    false,
    decoded.epochs,
    decoded.inspection.eofValidation,
    raw
  );
  assert.equal(validControl.isValid, true);
});

test('01B-D: rejects undefined headerCrcValid, corrupted rawHeaderBytes, and marks missing raw headers unverified', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);

  // Undefined headerCrcValid without rawHeaderBytes -> FAIL CLOSED
  const undefHdr = decoded.epochs.map(e => ({
    ...e,
    headerCrcValid: undefined,
    rawHeaderBytes: undefined,
  }));
  const undefAudit = auditCryptographicChain(
    decoded.scenario.frames,
    64,
    false,
    undefHdr,
    decoded.inspection.eofValidation
  );
  assert.equal(undefAudit.isValid, false);
  assert.equal(undefAudit.headerCrcVerified, false);

  // Corrupted rawHeaderBytes[42] even if headerCrcValid boolean claims true -> RECOMPUTATION CATCHES IT
  const badRawHdr = decoded.epochs.map((e, idx) => {
    const hdr = new Uint8Array(e.rawHeaderBytes!);
    if (idx === 0) hdr[42] ^= 0xff;
    return { ...e, headerCrcValid: true, rawHeaderBytes: hdr };
  });
  assert.equal(badRawHdr[0].rawHeaderBytes!.length, CRYSTAL_EPOCH_HEADER_SIZE);
  const badHdrAudit = auditCryptographicChain(
    decoded.scenario.frames,
    64,
    false,
    badRawHdr,
    decoded.inspection.eofValidation
  );
  assert.equal(badHdrAudit.isValid, false);
  assert.equal(badHdrAudit.headerCrcVerified, false);

  // headerCrcValid=true without rawHeaderBytes -> checked against rawBuffer, does NOT report full EpochBlock headerCrcVerified
  const noRawHdr = decoded.epochs.map(e => ({
    ...e,
    headerCrcValid: true,
    rawHeaderBytes: undefined,
  }));
  const noRawAudit = auditCryptographicChain(
    decoded.scenario.frames,
    64,
    false,
    noRawHdr,
    decoded.inspection.eofValidation,
    raw
  );
  assert.equal(noRawAudit.isValid, true);
  assert.equal(noRawAudit.headerCrcVerified, false);
  assert.equal(noRawAudit.verificationStatus, 'PARTIAL');
  assert.ok((noRawAudit.limitations?.length ?? 0) > 0);
});

test('01B-E: rejects empty frames with non-empty epochs and accepts valid empty binary recording', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);

  const emptyWithEpochs = auditCryptographicChain(
    [],
    64,
    false,
    decoded.epochs,
    decoded.inspection.eofValidation
  );
  assert.equal(emptyWithEpochs.isValid, false);
  assert.equal(emptyWithEpochs.structureValid, false);

  // Construct a canonical 0-epoch, 0-frame Pure Binary file (64B header + 16B EOF)
  const emptyBuf = new Uint8Array(CRYSTAL_FILE_HEADER_SIZE + CRYSTAL_EOF_TRAILER_SIZE);
  const enc = new TextEncoder();
  emptyBuf.set(enc.encode('CRYSTALNODE\0'), 0);
  const dv = new DataView(emptyBuf.buffer);
  dv.setUint16(12, 0x0001, true);
  dv.setUint8(14, 1);
  dv.setUint32(15, 168, true);
  dv.setUint32(35, 0x08, true); // PURE_BINARY
  emptyBuf.set(enc.encode('CRYS_EOF'), CRYSTAL_FILE_HEADER_SIZE);
  dv.setUint32(CRYSTAL_FILE_HEADER_SIZE + 8, CRYSTAL_EOF_STATUS_NORMAL, true);
  const signedEmpty = resignEofCrc(emptyBuf);
  const decEmpty = decodeCrystalBinary(signedEmpty);
  assert.equal(decEmpty.inspection.eofValidation.isValid, true);

  const validEmptyAudit = auditCryptographicChain(
    [],
    64,
    false,
    [],
    decEmpty.inspection.eofValidation,
    signedEmpty
  );
  assert.equal(validEmptyAudit.isValid, true);
  assert.equal(validEmptyAudit.completeness, 'EMPTY');
  assert.equal(validEmptyAudit.eofVerified, true);
});

test('01B-F: Web Archive rejects forged epochs, forged genesis parent, non-monotonic frameIds, and empty frame CRC', () => {
  const enc = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, {
    epochSize: 3,
    simulateBrownout: false,
  });
  const dec = decodeCrystalBinary(enc.buffer);

  // Valid control passes and reports F13 limitation honestly
  const validCtrl = auditCryptographicChain(
    dec.scenario.frames,
    3,
    false,
    dec.epochs,
    dec.inspection.eofValidation,
    enc.buffer
  );
  assert.equal(validCtrl.isValid, true);
  assert.equal(validCtrl.verificationScope, 'WEB_ARCHIVE');
  assert.equal(validCtrl.headerCrcVerified, false);
  assert.ok((validCtrl.limitations?.length ?? 0) > 0);

  // Forged epoch metadata (index 99, empty digest, frameCount 0)
  const forgedEpochs = dec.epochs.map(e => ({
    ...e,
    epochIndex: 99,
    parentEpochHash: 'f'.repeat(64),
    merkleRoot: '',
    frameCount: 0,
  }));
  assert.equal(
    auditCryptographicChain(dec.scenario.frames, 3, false, forgedEpochs, dec.inspection.eofValidation, enc.buffer).isValid,
    false
  );

  // Forged epoch #0 genesis parent
  const forgedEp0Parent = [
    { ...dec.epochs[0], parentEpochHash: 'a'.repeat(64) },
    ...dec.epochs.slice(1),
  ];
  assert.equal(
    auditCryptographicChain(dec.scenario.frames, 3, false, forgedEp0Parent, dec.inspection.eofValidation, enc.buffer).isValid,
    false
  );

  // Forged frame #0 genesis prevBlockHash with rehashed block hashes
  const forgedGenesisFrames = dec.scenario.frames.map(f => ({ ...f }));
  forgedGenesisFrames[0].prevBlockHash = 'f'.repeat(64);
  forgedGenesisFrames[0].crc32c = computeFrameCrc32c(forgedGenesisFrames[0]);
  forgedGenesisFrames[0].blockHash = computeFramePayloadHash(forgedGenesisFrames[0]);
  for (let i = 1; i < forgedGenesisFrames.length; i++) {
    forgedGenesisFrames[i].prevBlockHash = forgedGenesisFrames[i - 1].blockHash;
    forgedGenesisFrames[i].crc32c = computeFrameCrc32c(forgedGenesisFrames[i]);
    forgedGenesisFrames[i].blockHash = computeFramePayloadHash(forgedGenesisFrames[i]);
  }
  assert.equal(
    auditCryptographicChain(forgedGenesisFrames, 3, false, dec.epochs, dec.inspection.eofValidation, enc.buffer).isValid,
    false
  );
  assert.equal(auditSimulatedPreset(forgedGenesisFrames, 3, false).isValid, false);

  // Non-monotonic frameIds
  const badOrder = dec.scenario.frames.map(f => ({ ...f }));
  badOrder[0].frameId = 50;
  badOrder[0].crc32c = computeFrameCrc32c(badOrder[0]);
  badOrder[0].blockHash = computeFramePayloadHash(badOrder[0]);
  badOrder[1].frameId = 10;
  badOrder[1].prevBlockHash = badOrder[0].blockHash;
  badOrder[1].crc32c = computeFrameCrc32c(badOrder[1]);
  badOrder[1].blockHash = computeFramePayloadHash(badOrder[1]);
  assert.equal(
    auditCryptographicChain(badOrder, 3, false, dec.epochs, dec.inspection.eofValidation, enc.buffer).isValid,
    false
  );
  assert.equal(auditSimulatedPreset(badOrder, 3, false).isValid, false);

  // Empty Web Archive frame CRC32C
  const emptyCrcFrames = dec.scenario.frames.map(f => ({ ...f }));
  emptyCrcFrames[0].crc32c = '';
  assert.equal(
    auditCryptographicChain(emptyCrcFrames, 3, false, dec.epochs, dec.inspection.eofValidation, enc.buffer).isValid,
    false
  );
  assert.equal(auditSimulatedPreset(emptyCrcFrames, 3, false).isValid, false);
});

// ======================== BATCH 01C REGRESSION TESTS ========================

function resignEpochHeaderCrc(hdrBytes: Uint8Array): Uint8Array {
  const copy = new Uint8Array(hdrBytes);
  const crc = parseInt(crc32c(copy.subarray(0, 42)), 16) >>> 0;
  new DataView(copy.buffer).setUint32(42, crc, true);
  return copy;
}

test('01C-1: rejects forged self-consistent EOF metadata without rawBuffer', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);
  const forgedEof = {
    present: true,
    magicValid: true,
    statusCode: CRYSTAL_EOF_STATUS_NORMAL,
    statusValid: true,
    crcValid: true,
    trailingByteCount: 0,
    isValid: true,
    mode: 'BINARY' as const,
    expectedCrc32c: 'deadbeef',
    actualCrc32c: 'deadbeef',
  };

  const res = auditCryptographicChain(
    decoded.scenario.frames,
    64,
    false,
    decoded.epochs,
    forgedEof
  );
  assert.equal(res.isValid, false);
  assert.equal(res.eofVerified, false);
  assert.equal(res.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(res.eofValidation?.errorCode, 'EOF_RAW_BUFFER_REQUIRED');
  assert.equal(res.eofValidation?.verificationSource, 'METADATA_ONLY');
  assert.equal(res.integrityValid, false);
  assert.equal(res.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(res.structureValid, false);
  assert.equal(res.verificationScope, 'PURE_BINARY');
});

test('01C-2: rejects correct rawBuffer when supplied expectedEofOffset or metadata eofOffset is wrong', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);
  const realOff = decoded.inspection.parsedEofOffset!;

  const wrongArg = auditCryptographicChain(
    decoded.scenario.frames,
    64,
    false,
    decoded.epochs,
    decoded.inspection.eofValidation,
    raw,
    realOff - 4
  );
  assert.equal(wrongArg.isValid, false);
  assert.equal(wrongArg.eofVerified, false);
  assert.equal(wrongArg.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(wrongArg.eofValidation?.errorCode, 'EOF_OFFSET_MISMATCH');
  assert.equal(wrongArg.integrityValid, false);
  assert.equal(wrongArg.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(wrongArg.structureValid, false);

  const wrongMeta = auditCryptographicChain(
    decoded.scenario.frames,
    64,
    false,
    decoded.epochs,
    { ...decoded.inspection.eofValidation, eofOffset: realOff - 1 },
    raw
  );
  assert.equal(wrongMeta.isValid, false);
  assert.equal(wrongMeta.eofVerified, false);
  assert.equal(wrongMeta.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(wrongMeta.eofValidation?.errorCode, 'EOF_OFFSET_MISMATCH');
  assert.equal(wrongMeta.integrityValid, false);
  assert.equal(wrongMeta.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(wrongMeta.structureValid, false);
});

test('01C-3: rejects decoy terminal CRYS_EOF trailer with junk bytes inserted before it', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const eofOff = raw.length - CRYSTAL_EOF_TRAILER_SIZE;
  const junk = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
  const withDecoy = new Uint8Array(raw.length + junk.length);
  withDecoy.set(raw.subarray(0, eofOff), 0);
  withDecoy.set(junk, eofOff);
  withDecoy.set(raw.subarray(eofOff), eofOff + junk.length);
  const signedDecoy = resignEofCrc(withDecoy);

  const decDecoy = decodeCrystalBinary(signedDecoy);
  assert.equal(decDecoy.inspection.eofValidation.isValid, false);

  // Even if caller supplies a forged "valid" EOF object referencing the decoy terminal trailer
  const terminalEofOff = signedDecoy.length - CRYSTAL_EOF_TRAILER_SIZE;
  const terminalCrc = new DataView(signedDecoy.buffer).getUint32(terminalEofOff + 12, true).toString(16).padStart(8, '0');
  const forgedTerminalEof = {
    present: true,
    magicValid: true,
    statusCode: CRYSTAL_EOF_STATUS_NORMAL,
    statusValid: true,
    crcValid: true,
    trailingByteCount: 0,
    isValid: true,
    mode: 'BINARY' as const,
    eofOffset: terminalEofOff,
    expectedCrc32c: terminalCrc,
    actualCrc32c: terminalCrc,
  };

  const audit = auditCryptographicChain(
    decDecoy.scenario.frames,
    64,
    false,
    decDecoy.epochs,
    forgedTerminalEof,
    signedDecoy
  );
  assert.equal(audit.isValid, false);
  assert.equal(audit.eofVerified, false);
  assert.equal(audit.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(audit.eofValidation?.errorCode, 'EOF_OFFSET_MISMATCH');
});

test('01C-4: non-preset audit with undefined precomputedBinaryEpochs never falls through to SIMULATED_PRESET', () => {
  const enc = encodeCrystalBinary(SCENARIOS[0]);
  const dec = decodeCrystalBinary(enc.buffer);
  const res = auditCryptographicChain(
    dec.scenario.frames,
    3,
    false,
    undefined,
    dec.inspection.eofValidation,
    enc.buffer
  );
  assert.equal(res.isValid, false);
  assert.notEqual(res.verificationScope, 'SIMULATED_PRESET');
  assert.equal(res.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(res.eofVerified, true);
  assert.equal(res.eofCheckStatus, 'VERIFIED');
  assert.equal(res.verificationStatus, 'FAILED');
});

test('01C-5: non-preset audit with empty [] precomputedBinaryEpochs never falls through to SIMULATED_PRESET', () => {
  const enc = encodeCrystalBinary(SCENARIOS[0]);
  const dec = decodeCrystalBinary(enc.buffer);
  const res = auditCryptographicChain(
    dec.scenario.frames,
    3,
    false,
    [],
    dec.inspection.eofValidation,
    enc.buffer
  );
  assert.equal(res.isValid, false);
  assert.notEqual(res.verificationScope, 'SIMULATED_PRESET');
  assert.equal(res.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(res.eofVerified, true);
  assert.equal(res.eofCheckStatus, 'VERIFIED');
  assert.equal(res.verificationStatus, 'FAILED');
});

test('01C-6: rejects forged Web Archive merkleRoot even with updated downstream parent links and headerCrc32c', () => {
  const enc = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const dec = decodeCrystalBinary(enc.buffer);
  assert.ok(dec.epochs.length >= 2);

  const forgedRoot0 = 'b'.repeat(64);
  const forgedEpochs = dec.epochs.map(e => ({ ...e }));
  forgedEpochs[0].merkleRoot = forgedRoot0;
  forgedEpochs[0].headerCrc32c = crc32c(
    `${forgedEpochs[0].epochIndex}:${forgedEpochs[0].startFrameId}:${forgedEpochs[0].frameCount}:${forgedRoot0}:${forgedEpochs[0].parentEpochHash}`
  );
  // Propagate parent link and recompute Epoch #1 digest over forged parent so only Epoch #0 root is forged
  forgedEpochs[1].parentEpochHash = forgedRoot0;
  const ep1Frames = dec.scenario.frames.filter(f => f.epochIndex === 1);
  const ep1Leaves = ep1Frames.map(f => `${f.frameId}:${f.crc32c}:${f.blockHash}`);
  const ep1Root = sha256(`${forgedEpochs[1].epochIndex}|${forgedRoot0}|${ep1Leaves.join('|')}`);
  forgedEpochs[1].merkleRoot = ep1Root;
  forgedEpochs[1].headerCrc32c = crc32c(
    `${forgedEpochs[1].epochIndex}:${forgedEpochs[1].startFrameId}:${forgedEpochs[1].frameCount}:${ep1Root}:${forgedRoot0}`
  );

  const res = auditCryptographicChain(
    dec.scenario.frames,
    3,
    false,
    forgedEpochs,
    dec.inspection.eofValidation,
    enc.buffer
  );
  assert.equal(res.isValid, false);
  assert.equal(res.integrityValid, false);
  assert.equal(res.tamperedEpochIndex, 0);
  assert.equal(res.verificationScope, 'WEB_ARCHIVE');
});

test('01C-7: rejects Pure Binary raw-header metadata mismatch even when header CRC32C is validly recomputed', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);

  const mutations: { label: string; mutate: (dv: DataView) => void }[] = [
    { label: 'epochIndex', mutate: dv => dv.setUint32(0, 9, true) },
    { label: 'frameCount', mutate: dv => dv.setUint8(4, 2) },
    { label: 'incompleteFlag', mutate: dv => dv.setUint8(5, 0x01) },
    { label: 'startFrameId', mutate: dv => dv.setUint32(6, 777, true) },
    { label: 'merkleRoot', mutate: dv => dv.setUint8(10, dv.getUint8(10) ^ 0xff) },
  ];

  for (const m of mutations) {
    const forgedHdr = new Uint8Array(decoded.epochs[0].rawHeaderBytes!);
    m.mutate(new DataView(forgedHdr.buffer));
    const resignedHdr = resignEpochHeaderCrc(forgedHdr);

    const badEpochs = [
      { ...decoded.epochs[0], rawHeaderBytes: resignedHdr },
      decoded.epochs[1],
    ];
    const res = auditCryptographicChain(
      decoded.scenario.frames,
      64,
      false,
      badEpochs,
      decoded.inspection.eofValidation,
      raw
    );
    assert.equal(res.isValid, false, `Expected failure for mutated raw header field: ${m.label}`);
    assert.equal(res.headerCrcVerified, false);
    assert.equal(res.epochDigestVerified, false);
    assert.equal(res.eofCheckStatus, 'NOT_CHECKED');
  }
});

test('01C-8: empty Pure Binary recording reports headerCrcVerified=false and epochDigestVerified=false', () => {
  const emptyBuf = new Uint8Array(CRYSTAL_FILE_HEADER_SIZE + CRYSTAL_EOF_TRAILER_SIZE);
  const enc = new TextEncoder();
  emptyBuf.set(enc.encode('CRYSTALNODE\0'), 0);
  const dv = new DataView(emptyBuf.buffer);
  dv.setUint16(12, 0x0001, true);
  dv.setUint8(14, 1);
  dv.setUint32(15, 168, true);
  dv.setUint32(35, 0x08, true);
  emptyBuf.set(enc.encode('CRYS_EOF'), CRYSTAL_FILE_HEADER_SIZE);
  dv.setUint32(CRYSTAL_FILE_HEADER_SIZE + 8, CRYSTAL_EOF_STATUS_NORMAL, true);
  const signedEmpty = resignEofCrc(emptyBuf);
  const decEmpty = decodeCrystalBinary(signedEmpty);

  const res = auditCryptographicChain([], 64, false, [], decEmpty.inspection.eofValidation, signedEmpty);
  assert.equal(res.isValid, true);
  assert.equal(res.integrityValid, false);
  assert.equal(res.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(res.structureValid, true);
  assert.equal(res.completeness, 'EMPTY');
  assert.equal(res.eofVerified, true);
  assert.equal(res.eofCheckStatus, 'VERIFIED');
  assert.equal(res.headerCrcVerified, false);
  assert.equal(res.epochDigestVerified, false);
  assert.equal(res.verificationStatus, 'PARTIAL');
  assert.equal(res.verificationScope, 'EMPTY');
});

test('01C-9: early-exit Pure Binary failure sets headerCrcVerified=false, epochDigestVerified=false, eofCheckStatus=NOT_CHECKED', () => {
  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const decoded = decodeCrystalBinary(raw);

  const tampered = injectTampering(decoded.scenario.frames, 2);
  const res = auditCryptographicChain(
    tampered,
    64,
    false,
    decoded.epochs,
    decoded.inspection.eofValidation,
    raw
  );
  assert.equal(res.isValid, false);
  assert.equal(res.headerCrcVerified, false);
  assert.equal(res.epochDigestVerified, false);
  assert.equal(res.eofVerified, false);
  assert.equal(res.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(res.verificationStatus, 'FAILED');
});

test('01C-10: UI static guards verify honest Web Archive badges, EOF status labels, disabled toggle, and Chained Epoch Hash naming', () => {
  const specSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/components/CrystalSpecPanel.tsx'), 'utf8');
  const auditSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/components/TamperAuditPanel.tsx'), 'utf8');

  // CrystalSpecPanel must not render red border on undefined headerCrcValid / merkleValid
  assert.match(specSrc, /ep\.merkleValid === false \|\| ep\.headerCrcValid === false/);
  // Must show PARTIAL warning for Web Archive instead of green full verification
  assert.match(specSrc, /verificationStatus === 'PARTIAL'/);
  assert.match(specSrc, /ARCHIVE \(UNVERIFIED\)/);
  assert.doesNotMatch(specSrc, /تم التحقق الكامل.*Web Archive/);
  assert.doesNotMatch(specSrc, /Merkle_Root|Merkle Root/);

  // TamperAuditPanel must distinguish NOT CHECKED from FAILED, warn on PARTIAL, avoid Sealed on archive, and disable Brownout for loaded binaries
  assert.match(auditSrc, /NOT CHECKED/);
  assert.match(auditSrc, /Unverified \(Archive\)/);
  assert.match(auditSrc, /غير موثق بالكامل \(أرشيف\)/);
  assert.match(auditSrc, /disabled=\{isLoadedBinary\}/);
  assert.match(auditSrc, /verificationStatus === 'PARTIAL'/);
  assert.doesNotMatch(auditSrc, /Merkle_Root|Merkle Root/);
});

test('01C-11: valid Pure Binary returns VERIFIED while valid Web Archive returns PARTIAL with explicit F13 limitations', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const pbAudit = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(pbAudit.isValid, true);
  assert.equal(pbAudit.verificationStatus, 'VERIFIED');
  assert.equal(pbAudit.verificationScope, 'PURE_BINARY');
  assert.equal(pbAudit.headerCrcVerified, true);
  assert.equal(pbAudit.epochDigestVerified, true);
  assert.equal(pbAudit.eofVerified, true);
  assert.equal(pbAudit.eofCheckStatus, 'VERIFIED');
  assert.equal(pbAudit.eofValidation?.verificationSource, 'RAW_BYTES');

  const arcEnc = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const arcDec = decodeCrystalBinary(arcEnc.buffer);
  const arcAudit = auditCryptographicChain(
    arcDec.scenario.frames,
    3,
    false,
    arcDec.epochs,
    arcDec.inspection.eofValidation,
    arcEnc.buffer,
    arcDec.inspection.parsedEofOffset
  );
  assert.equal(arcAudit.isValid, true);
  assert.equal(arcAudit.verificationStatus, 'PARTIAL');
  assert.equal(arcAudit.verificationScope, 'WEB_ARCHIVE');
  assert.equal(arcAudit.headerCrcVerified, false);
  assert.equal(arcAudit.epochDigestVerified, false);
  assert.equal(arcAudit.eofVerified, true);
  assert.equal(arcAudit.eofCheckStatus, 'VERIFIED');
  assert.ok(arcAudit.limitations?.some(l => /F13/.test(l)));
});

test('01C-12: simulated presets remain SIMULATED with NOT_APPLICABLE EOF and EOF error integrity semantics are precise', () => {
  const sim = auditSimulatedPreset(SCENARIOS[0].frames, 3, false);
  assert.equal(sim.isValid, true);
  assert.equal(sim.verificationScope, 'SIMULATED_PRESET');
  assert.equal(sim.verificationStatus, 'SIMULATED');
  assert.equal(sim.eofVerified, false);
  assert.equal(sim.eofCheckStatus, 'NOT_APPLICABLE');
  assert.equal(sim.headerCrcVerified, false);
  assert.equal(sim.epochDigestVerified, false);
  assert.equal(sim.eofValidation?.verificationSource, 'SIMULATED_PRESET');

  const raw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const dec = decodeCrystalBinary(raw);

  // EOF_CRC_MISMATCH -> integrityValid: false
  const badCrcBuf = new Uint8Array(raw);
  badCrcBuf[badCrcBuf.length - 1] ^= 0x0f;
  const badCrcDec = decodeCrystalBinary(badCrcBuf);
  const badCrcAudit = auditCryptographicChain(
    badCrcDec.scenario.frames,
    64,
    false,
    badCrcDec.epochs,
    badCrcDec.inspection.eofValidation,
    badCrcBuf
  );
  assert.equal(badCrcAudit.integrityValid, false);
  assert.equal(badCrcAudit.structureValid, false);

  // EOF_TRAILING_BYTES -> integrityValid: true, structureValid: false
  const plusOne = new Uint8Array(raw.length + 1);
  plusOne.set(raw, 0);
  const decPlusOne = decodeCrystalBinary(plusOne);
  const trailingAudit = auditCryptographicChain(
    decPlusOne.scenario.frames,
    64,
    false,
    decPlusOne.epochs,
    decPlusOne.inspection.eofValidation,
    plusOne
  );
  assert.equal(trailingAudit.integrityValid, true);
  assert.equal(trailingAudit.structureValid, false);

  // EOF_BROWNOUT_MISMATCH -> integrityValid: true, structureValid: false
  const mismatchAudit = auditCryptographicChain(
    dec.scenario.frames,
    64,
    true, // header flag claims brownout, raw EOF is NORMAL_EOF
    dec.epochs,
    dec.inspection.eofValidation,
    raw
  );
  assert.equal(mismatchAudit.isValid, false);
  assert.equal(mismatchAudit.eofValidation?.errorCode, 'EOF_BROWNOUT_MISMATCH');
  assert.equal(mismatchAudit.integrityValid, true);
  assert.equal(mismatchAudit.integrityCheckStatus, 'VERIFIED');
  assert.equal(mismatchAudit.structureValid, false);
});

// ======================== BATCH 01D ADVERSARIAL REGRESSION TESTS ========================

test('01D-1 (B01C-01): missing rawBuffer + missing EOF evidence never asserts integrityValid=true or eofCheckStatus=FAILED', () => {
  const arc = encodeCrystalBinary(SCENARIOS[0]);
  const arcDec = decodeCrystalBinary(arc.buffer);

  const missingAll = auditCryptographicChain(arcDec.scenario.frames, 3, false, arcDec.epochs, undefined, undefined);
  assert.equal(missingAll.isValid, false);
  assert.equal(missingAll.integrityValid, false);
  assert.equal(missingAll.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(missingAll.structureValid, false);
  assert.equal(missingAll.eofVerified, false);
  assert.equal(missingAll.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(missingAll.eofValidation?.errorCode, 'EOF_MISSING_VALIDATION');
  assert.equal(missingAll.verificationStatus, 'FAILED');
  assert.equal(missingAll.verificationScope, 'WEB_ARCHIVE');

  const emptyMissing = auditCryptographicChain([], 64, false, [], undefined, undefined);
  assert.equal(emptyMissing.isValid, false);
  assert.equal(emptyMissing.integrityValid, false);
  assert.equal(emptyMissing.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(emptyMissing.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(emptyMissing.eofValidation?.errorCode, 'EOF_MISSING_VALIDATION');
  assert.equal(emptyMissing.verificationScope, 'EMPTY');
});

test('01D-2 (B01C-01): metadata-only forged EOF objects fail with NOT_VERIFIED and NOT_CHECKED', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);

  const forgedSelfConsistent = {
    present: true,
    magicValid: true,
    statusCode: CRYSTAL_EOF_STATUS_NORMAL,
    statusValid: true,
    crcValid: true,
    trailingByteCount: 0,
    isValid: true,
    mode: 'BINARY' as const,
    expectedCrc32c: '12345678',
    actualCrc32c: '12345678',
  };
  const res = auditCryptographicChain(pbDec.scenario.frames, 64, false, pbDec.epochs, forgedSelfConsistent, undefined);
  assert.equal(res.isValid, false);
  assert.equal(res.integrityValid, false);
  assert.equal(res.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(res.structureValid, false);
  assert.equal(res.eofVerified, false);
  assert.equal(res.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(res.eofValidation?.errorCode, 'EOF_RAW_BUFFER_REQUIRED');
  assert.equal(res.eofValidation?.verificationSource, 'METADATA_ONLY');
});

test('01D-3 (B01C-01): EOF_MISSING_VALIDATION and EOF_MALFORMED_VALIDATION fail with NOT_VERIFIED and NOT_CHECKED', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);

  const missing = auditCryptographicChain(pbDec.scenario.frames, 64, false, pbDec.epochs, undefined, pbRaw);
  assert.equal(missing.isValid, false);
  assert.equal(missing.integrityValid, false);
  assert.equal(missing.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(missing.structureValid, false);
  assert.equal(missing.eofVerified, false);
  assert.equal(missing.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(missing.eofValidation?.errorCode, 'EOF_MISSING_VALIDATION');

  const malformed = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { isValid: true } as any,
    pbRaw
  );
  assert.equal(malformed.isValid, false);
  assert.equal(malformed.integrityValid, false);
  assert.equal(malformed.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(malformed.structureValid, false);
  assert.equal(malformed.eofVerified, false);
  assert.equal(malformed.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(malformed.eofValidation?.errorCode, 'EOF_MALFORMED_VALIDATION');
});

test('01D-4 (B01C-01 / B01D-02): behavioral UI presentation displays NOT VERIFIED instead of PASS/Integrity Valid when unverified', () => {
  const arc = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const arcDec = decodeCrystalBinary(arc.buffer);
  const arcAudit = auditCryptographicChain(
    arcDec.scenario.frames,
    3,
    false,
    arcDec.epochs,
    arcDec.inspection.eofValidation,
    arc.buffer,
    arcDec.inspection.parsedEofOffset
  );
  const arcBanner = getAuditBannerPresentation(arcAudit, 'en');
  assert.equal(arcBanner.tone, 'warning');
  assert.match(arcBanner.heading, /NOT VERIFIED/i);
  assert.doesNotMatch(arcBanner.heading, /Integrity Valid/i);
  assert.deepEqual(getHeaderCrcBadge(arcAudit), { label: 'UNVERIFIED', tone: 'warning' });

  const simAudit = auditSimulatedPreset(SCENARIOS[0].frames, 3, false);
  const simBanner = getAuditBannerPresentation(simAudit, 'en');
  assert.equal(simBanner.tone, 'info');
  assert.match(simBanner.heading, /NOT VERIFIED/i);
  assert.doesNotMatch(simBanner.heading, /Integrity Valid/i);
});

test('01D-5 (B01C-02): Pure Binary rawBuffer with stripped or partially omitted rawFrameBytes cannot downgrade to WEB_ARCHIVE', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);

  const strippedFrames = pbDec.scenario.frames.map(f => ({ ...f, rawFrameBytes: undefined }));
  const strippedRes = auditCryptographicChain(
    strippedFrames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    pbRaw
  );
  assert.equal(strippedRes.isValid, false);
  assert.equal(strippedRes.integrityValid, false);
  assert.equal(strippedRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(strippedRes.structureValid, false);
  assert.equal(strippedRes.eofVerified, false);
  assert.equal(strippedRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(strippedRes.headerCrcVerified, false);
  assert.equal(strippedRes.epochDigestVerified, false);
  assert.equal(strippedRes.verificationScope, 'PURE_BINARY');
  assert.equal(strippedRes.verificationStatus, 'FAILED');
  assert.match(strippedRes.explanation.en, /mode mismatch/i);

  const partialStripped = pbDec.scenario.frames.map((f, idx) =>
    idx === 3 ? { ...f, rawFrameBytes: undefined } : f
  );
  const partialRes = auditCryptographicChain(
    partialStripped,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    pbRaw
  );
  assert.equal(partialRes.isValid, false);
  assert.equal(partialRes.integrityValid, false);
  assert.equal(partialRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(partialRes.verificationScope, 'PURE_BINARY');
  assert.equal(partialRes.eofCheckStatus, 'NOT_CHECKED');
});

test('01D-6 (B01C-02): Web Archive rawBuffer with fabricated rawFrameBytes (including full spoof) cannot upgrade to PURE_BINARY', () => {
  const arcEnc = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const arcDec = decodeCrystalBinary(arcEnc.buffer);
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);

  // Case A: Attach fabricated rawFrameBytes to Web Archive frames/epochs
  const fabricated = arcDec.scenario.frames.map(f => ({
    ...f,
    rawFrameBytes: new Uint8Array(pbDec.scenario.frames[0].rawFrameBytes!),
  }));
  const fabRes = auditCryptographicChain(
    fabricated,
    3,
    false,
    arcDec.epochs,
    arcDec.inspection.eofValidation,
    arcEnc.buffer
  );
  assert.equal(fabRes.isValid, false);
  assert.equal(fabRes.integrityValid, false);
  assert.equal(fabRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(fabRes.structureValid, false);
  assert.equal(fabRes.eofVerified, false);
  assert.equal(fabRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(fabRes.headerCrcVerified, false);
  assert.equal(fabRes.epochDigestVerified, false);
  assert.equal(fabRes.verificationScope, 'WEB_ARCHIVE');
  assert.equal(fabRes.verificationStatus, 'FAILED');

  // Case B: Full spoof — valid Pure Binary frames/epochs paired with Web Archive rawBuffer (FLAG_PURE_BINARY=0)
  // Build a Web Archive rawBuffer with valid EOF trailer and spoofed Pure Binary frames/epochs
  const spoofRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    arcDec.inspection.eofValidation,
    arcEnc.buffer
  );
  assert.equal(spoofRes.isValid, false);
  assert.equal(spoofRes.integrityValid, false);
  assert.equal(spoofRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(spoofRes.structureValid, false);
  assert.equal(spoofRes.eofVerified, false);
  assert.equal(spoofRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(spoofRes.headerCrcVerified, false);
  assert.equal(spoofRes.epochDigestVerified, false);
  assert.equal(spoofRes.verificationScope, 'WEB_ARCHIVE');
  assert.equal(spoofRes.verificationStatus, 'FAILED');
});

test('01D-7 (B01C-03): Scenario A rawBuffer paired with Scenario B frames & epochs is rejected', () => {
  const encA = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const decA = decodeCrystalBinary(encA.buffer);
  const encB = encodeCrystalBinary(SCENARIOS[1], SCENARIOS[1].frames, { epochSize: 3, simulateBrownout: false });
  const decB = decodeCrystalBinary(encB.buffer);

  const swapRes = auditCryptographicChain(
    decB.scenario.frames,
    3,
    false,
    decB.epochs,
    decA.inspection.eofValidation,
    encA.buffer
  );
  assert.equal(swapRes.isValid, false);
  assert.equal(swapRes.integrityValid, false);
  assert.equal(swapRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(swapRes.structureValid, false);
  assert.equal(swapRes.eofVerified, false);
  assert.equal(swapRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(swapRes.headerCrcVerified, false);
  assert.equal(swapRes.epochDigestVerified, false);
  assert.equal(swapRes.verificationScope, 'WEB_ARCHIVE');
  assert.equal(swapRes.verificationStatus, 'FAILED');
  assert.match(swapRes.explanation.en, /rawBuffer binding failed/i);
});

test('01D-8 (B01C-03): Scenario A rawBuffer paired with Scenario B epochs fails JS archive epoch digest check before raw binding', () => {
  const encA = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const decA = decodeCrystalBinary(encA.buffer);
  const encB = encodeCrystalBinary(SCENARIOS[1], SCENARIOS[1].frames, { epochSize: 3, simulateBrownout: false });
  const decB = decodeCrystalBinary(encB.buffer);

  const swapEpRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decB.epochs,
    decA.inspection.eofValidation,
    encA.buffer
  );
  assert.equal(swapEpRes.isValid, false);
  assert.equal(swapEpRes.integrityValid, false);
  assert.equal(swapEpRes.integrityCheckStatus, 'FAILED');
  assert.equal(swapEpRes.structureValid, true);
  assert.equal(swapEpRes.tamperedEpochIndex, 0);
  assert.equal(swapEpRes.eofVerified, false);
  assert.equal(swapEpRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(swapEpRes.verificationScope, 'WEB_ARCHIVE');
  assert.equal(swapEpRes.verificationStatus, 'FAILED');
  assert.match(swapEpRes.explanation.en, /archive digest formula/i);
});

test('01D-9 (B01C-03 / B01D-01): valid Web Archive bound to its own rawBuffer returns PARTIAL with integrityValid=false and NOT_VERIFIED badge', () => {
  const enc = encodeCrystalBinary(SCENARIOS[2], SCENARIOS[2].frames, { epochSize: 3, simulateBrownout: false });
  const dec = decodeCrystalBinary(enc.buffer);

  const okRes = auditCryptographicChain(
    dec.scenario.frames,
    3,
    false,
    dec.epochs,
    dec.inspection.eofValidation,
    enc.buffer,
    dec.inspection.parsedEofOffset
  );
  assert.equal(okRes.isValid, true);
  assert.equal(okRes.integrityValid, false);
  assert.equal(okRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(okRes.structureValid, true);
  assert.equal(okRes.eofVerified, true);
  assert.equal(okRes.eofCheckStatus, 'VERIFIED');
  assert.equal(okRes.headerCrcVerified, false);
  assert.equal(okRes.epochDigestVerified, false);
  assert.equal(okRes.verificationStatus, 'PARTIAL');
  assert.equal(okRes.verificationScope, 'WEB_ARCHIVE');
  assert.ok(okRes.limitations?.some(l => /F13/.test(l)));
});

test('01D-10: valid Pure Binary recording remains VERIFIED with integrityCheckStatus=VERIFIED', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);

  const pbRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(pbRes.isValid, true);
  assert.equal(pbRes.integrityValid, true);
  assert.equal(pbRes.integrityCheckStatus, 'VERIFIED');
  assert.equal(pbRes.structureValid, true);
  assert.equal(pbRes.completeness, 'COMPLETE');
  assert.equal(pbRes.eofVerified, true);
  assert.equal(pbRes.eofCheckStatus, 'VERIFIED');
  assert.equal(pbRes.headerCrcVerified, true);
  assert.equal(pbRes.epochDigestVerified, true);
  assert.equal(pbRes.verificationStatus, 'VERIFIED');
  assert.equal(pbRes.verificationScope, 'PURE_BINARY');
});

// ======================== BATCH 01E ADVERSARIAL REGRESSION TESTS ========================

function resignRawEofFor01E(buf: Uint8Array, eofOffset: number): { buf: Uint8Array; crcHex: string } {
  const out = new Uint8Array(buf);
  const crcHex = crc32c(out.subarray(0, eofOffset + 12));
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  dv.setUint32(eofOffset + 12, parseInt(crcHex, 16) >>> 0, true);
  return { buf: out, crcHex };
}

function replaceWebArchiveFrame0Payload(buf: Uint8Array, eofOff: number, newBytes: Uint8Array) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const metaLen = dv.getUint32(64, true);
  const fOff = 64 + 4 + metaLen + 48;
  const oldLen = dv.getUint16(fOff + 30, true);
  const prefix = buf.subarray(0, fOff + 32);
  const suffix = buf.subarray(fOff + 32 + oldLen);
  const out = new Uint8Array(prefix.length + newBytes.length + suffix.length);
  out.set(prefix, 0);
  out.set(newBytes, prefix.length);
  out.set(suffix, prefix.length + newBytes.length);
  new DataView(out.buffer).setUint16(fOff + 30, newBytes.length, true);
  const newEofOff = eofOff + (newBytes.length - oldLen);
  return { ...resignRawEofFor01E(out, newEofOff), newEofOff };
}

test('01E-1 (B01D-01): integrityCheckStatus=NOT_VERIFIED never coexists with integrityValid=true on Web Archive or Simulated Preset', () => {
  const enc = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const dec = decodeCrystalBinary(enc.buffer);
  const arcRes = auditCryptographicChain(
    dec.scenario.frames,
    3,
    false,
    dec.epochs,
    dec.inspection.eofValidation,
    enc.buffer,
    dec.inspection.parsedEofOffset
  );
  assert.equal(arcRes.isValid, true);
  assert.equal(arcRes.integrityValid, false);
  assert.equal(arcRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(arcRes.verificationStatus, 'PARTIAL');
  assert.equal(arcRes.verificationScope, 'WEB_ARCHIVE');

  const simNonEmpty = auditSimulatedPreset(SCENARIOS[0].frames, 3, false);
  assert.equal(simNonEmpty.isValid, true);
  assert.equal(simNonEmpty.integrityValid, false);
  assert.equal(simNonEmpty.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(simNonEmpty.verificationStatus, 'SIMULATED');
  assert.equal(simNonEmpty.verificationScope, 'SIMULATED_PRESET');

  const simEmpty = auditSimulatedPreset([], 3, false);
  assert.equal(simEmpty.isValid, true);
  assert.equal(simEmpty.integrityValid, false);
  assert.equal(simEmpty.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(simEmpty.completeness, 'EMPTY');
  assert.equal(simEmpty.verificationStatus, 'SIMULATED');
});

test('01E-2 (B01D-02 / B01D-07): brownout UI headings never mask PARTIAL/SIMULATED/NOT_VERIFIED and HdrCRC badge distinguishes CONTAINER ONLY', () => {
  const arcBo = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: true });
  const arcBoDec = decodeCrystalBinary(arcBo.buffer);
  const arcBoAudit = auditCryptographicChain(
    arcBoDec.scenario.frames,
    3,
    true,
    arcBoDec.epochs,
    arcBoDec.inspection.eofValidation,
    arcBo.buffer,
    arcBoDec.inspection.parsedEofOffset
  );
  assert.equal(arcBoAudit.isValid, true);
  assert.equal(arcBoAudit.integrityValid, false);
  assert.equal(arcBoAudit.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(arcBoAudit.completeness, 'INCOMPLETE_BROWNOUT');

  const arcBoBanner = getAuditBannerPresentation(arcBoAudit, 'en');
  assert.equal(arcBoBanner.tone, 'orange');
  assert.match(arcBoBanner.heading, /PARTIAL/i);
  assert.match(arcBoBanner.heading, /NOT VERIFIED/i);
  assert.match(arcBoBanner.heading, /INCOMPLETE_BROWNOUT_EOF/);
  assert.doesNotMatch(arcBoBanner.heading, /Integrity Valid/i);

  const arcBoAlert = getSpecImportAlert(
    arcBoAudit,
    { modeBadge: 'Web Archive', sourceName: 'bo.crystal', byteLength: arcBo.buffer.length, frameCount: arcBoDec.scenario.frames.length, epochCount: arcBoDec.epochs.length },
    'en'
  );
  assert.equal(arcBoAlert.tone, 'warning');
  assert.match(arcBoAlert.text, /PARTIAL/);
  assert.match(arcBoAlert.text, /NOT VERIFIED/);
  assert.match(arcBoAlert.text, /F13/);
  assert.match(arcBoAlert.text, /INCOMPLETE_BROWNOUT_EOF/);
  assert.doesNotMatch(arcBoAlert.text, /Integrity valid/i);

  const simBoAudit = auditSimulatedPreset(SCENARIOS[0].frames, 3, true);
  const simBoBanner = getAuditBannerPresentation(simBoAudit, 'en');
  assert.equal(simBoBanner.tone, 'orange');
  assert.match(simBoBanner.heading, /Simulated Preset/i);
  assert.match(simBoBanner.heading, /NOT VERIFIED/i);
  assert.match(simBoBanner.heading, /INCOMPLETE_BROWNOUT/);
  assert.doesNotMatch(simBoBanner.heading, /Integrity Valid/i);

  // Pure Binary with omitted EpochBlock.rawHeaderBytes -> CONTAINER ONLY badge, never green RECOMPUTED
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const strippedHdrEpochs = pbDec.epochs.map(e => ({ ...e, rawHeaderBytes: undefined }));
  const pbFallback = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    strippedHdrEpochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(pbFallback.isValid, true);
  assert.equal(pbFallback.integrityValid, true);
  assert.equal(pbFallback.integrityCheckStatus, 'VERIFIED');
  assert.equal(pbFallback.headerCrcVerified, false);
  assert.equal(pbFallback.epochDigestVerified, true);
  assert.equal(pbFallback.verificationStatus, 'PARTIAL');
  assert.deepEqual(getHeaderCrcBadge(pbFallback), { label: 'CONTAINER ONLY', tone: 'warning' });
  const pbFallbackBanner = getAuditBannerPresentation(pbFallback, 'en');
  assert.equal(pbFallbackBanner.tone, 'warning');
  assert.match(pbFallbackBanner.heading, /Container Header Only/i);
  const pbFallbackAlert = getSpecImportAlert(
    pbFallback,
    { modeBadge: 'Pure Binary C99', sourceName: 'pb.crystal', byteLength: pbRaw.length, frameCount: pbDec.scenario.frames.length, epochCount: pbDec.epochs.length },
    'en'
  );
  assert.equal(pbFallbackAlert.tone, 'warning');
  assert.match(pbFallbackAlert.text, /Container Header Only/i);
});

test('01E-3 (B01D-03): structural/input rejections before integrity verification report integrityCheckStatus=NOT_VERIFIED', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);

  const emptyWithEpochs = auditCryptographicChain([], 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw);
  assert.equal(emptyWithEpochs.isValid, false);
  assert.equal(emptyWithEpochs.integrityValid, false);
  assert.equal(emptyWithEpochs.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(emptyWithEpochs.structureValid, false);
  assert.equal(emptyWithEpochs.eofCheckStatus, 'NOT_CHECKED');

  const dupFrames = [...pbDec.scenario.frames];
  dupFrames[1] = { ...dupFrames[1], frameId: dupFrames[0].frameId };
  const dupRes = auditCryptographicChain(dupFrames, 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw);
  assert.equal(dupRes.isValid, false);
  assert.equal(dupRes.integrityValid, false);
  assert.equal(dupRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(dupRes.structureValid, false);
  assert.equal(dupRes.eofCheckStatus, 'NOT_CHECKED');
});

test('01E-4 (B01D-04): malformed rawBuffer header rejects upfront (headerCrcVerified=false, eofCheckStatus=NOT_CHECKED), EOF_METADATA_MISMATCH reports FAILED, and empty Web Archive scope is consistent', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);

  const badMagic = new Uint8Array(pbRaw);
  badMagic[0] = 0x58; // 'X'
  const badMagicRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    badMagic
  );
  assert.equal(badMagicRes.isValid, false);
  assert.equal(badMagicRes.integrityValid, false);
  assert.equal(badMagicRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(badMagicRes.headerCrcVerified, false);
  assert.equal(badMagicRes.epochDigestVerified, false);
  assert.equal(badMagicRes.eofVerified, false);
  assert.equal(badMagicRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(badMagicRes.verificationScope, 'PURE_BINARY');
  assert.match(badMagicRes.explanation.en, /invalid file header magic/i);

  // Raw EOF inspected & valid, but caller metadata contradicts statusCode / actualCrc32c
  const wrongStatusMeta = { ...pbDec.inspection.eofValidation, statusCode: 0xdead0001 };
  const metaMismatch = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    wrongStatusMeta,
    pbRaw,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(metaMismatch.isValid, false);
  assert.equal(metaMismatch.integrityValid, false);
  assert.equal(metaMismatch.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(metaMismatch.eofVerified, false);
  assert.equal(metaMismatch.eofCheckStatus, 'FAILED');
  assert.equal(metaMismatch.eofValidation?.errorCode, 'EOF_METADATA_MISMATCH');
  assert.equal(metaMismatch.eofValidation?.verificationSource, 'RAW_BYTES');

  // Empty Web Archive scope consistent across success and failure
  const emptyArc = encodeCrystalBinary(SCENARIOS[0], [], { epochSize: 3, simulateBrownout: false });
  const emptyDec = decodeCrystalBinary(emptyArc.buffer);
  const okEmpty = auditCryptographicChain([], 3, false, [], emptyDec.inspection.eofValidation, emptyArc.buffer, emptyDec.inspection.parsedEofOffset);
  const failEmpty = auditCryptographicChain([], 3, false, [], undefined, emptyArc.buffer, emptyDec.inspection.parsedEofOffset);
  assert.equal(okEmpty.verificationScope, 'WEB_ARCHIVE');
  assert.equal(failEmpty.verificationScope, 'WEB_ARCHIVE');
  assert.equal(failEmpty.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(failEmpty.eofCheckStatus, 'NOT_CHECKED');
});

test('01E-5 (B01D-05): raw container header totalFrames mismatch is rejected on both Pure Binary and Web Archive', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const badTotalPb = new Uint8Array(pbRaw);
  new DataView(badTotalPb.buffer).setUint32(31, 999, true);
  const resignedPb = resignRawEofFor01E(badTotalPb, pbDec.inspection.parsedEofOffset!);
  const pbRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, expectedCrc32c: resignedPb.crcHex, actualCrc32c: resignedPb.crcHex },
    resignedPb.buf,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(pbRes.isValid, false);
  assert.equal(pbRes.integrityValid, false);
  assert.equal(pbRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(pbRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(pbRes.headerCrcVerified, false);
  assert.match(pbRes.explanation.en, /totalFrames/i);

  // Unknown flag bits / reserved header bytes emit explicit ambiguity limitation (not silently ignored)
  const ambigPb = new Uint8Array(pbRaw);
  new DataView(ambigPb.buffer).setUint32(35, new DataView(ambigPb.buffer).getUint32(35, true) | 0x80000000, true);
  ambigPb[50] = 0xde;
  const rsAmbig = resignRawEofFor01E(ambigPb, pbDec.inspection.parsedEofOffset!);
  const ambigRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, expectedCrc32c: rsAmbig.crcHex, actualCrc32c: rsAmbig.crcHex },
    rsAmbig.buf,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(ambigRes.isValid, true);
  assert.ok(ambigRes.limitations?.some(l => /unknown headerFlags/i.test(l)));
  assert.ok(ambigRes.limitations?.some(l => /reserved bytes \[39\.\.63\]/i.test(l)));
});

test('01E-6 (B01D-06): verifyWebArchiveRawBinding rejects invalid UTF-8, duplicate JSON keys, loose coercions, uint32 timestamp wrap, non-canonical hex, and mismatched ep.frames', () => {
  const encA = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const decA = decodeCrystalBinary(encA.buffer);
  const dvA = new DataView(encA.buffer.buffer, encA.buffer.byteOffset, encA.buffer.byteLength);
  const f0Off = 64 + 4 + dvA.getUint32(64, true) + 48;
  const origLen = dvA.getUint16(f0Off + 30, true);
  const origJsonStr = new TextDecoder().decode(encA.buffer.subarray(f0Off + 32, f0Off + 32 + origLen));

  // 1. Duplicate JSON key
  const dupBytes = new TextEncoder().encode('{"tampered":true,' + origJsonStr.slice(1));
  const dupRs = replaceWebArchiveFrame0Payload(encA.buffer, decA.inspection.parsedEofOffset!, dupBytes);
  const dupRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, eofOffset: dupRs.newEofOff, expectedCrc32c: dupRs.crcHex, actualCrc32c: dupRs.crcHex },
    dupRs.buf,
    dupRs.newEofOff
  );
  assert.equal(dupRes.isValid, false);
  assert.equal(dupRes.integrityValid, false);
  assert.equal(dupRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(dupRes.structureValid, false);
  assert.equal(dupRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(dupRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(dupRes.explanation.en, /duplicate JSON object key/i);

  // 2. Invalid UTF-8 byte (0xFF)
  const rawUtf8 = new TextEncoder().encode(origJsonStr);
  const enIdx = origJsonStr.indexOf(decA.scenario.frames[0].eventDescription.en);
  assert.ok(enIdx >= 0);
  rawUtf8[enIdx + 1] = 0xff;
  const utf8Rs = replaceWebArchiveFrame0Payload(encA.buffer, decA.inspection.parsedEofOffset!, rawUtf8);
  const utf8Res = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, eofOffset: utf8Rs.newEofOff, expectedCrc32c: utf8Rs.crcHex, actualCrc32c: utf8Rs.crcHex },
    utf8Rs.buf,
    utf8Rs.newEofOff
  );
  assert.equal(utf8Res.isValid, false);
  assert.equal(utf8Res.integrityValid, false);
  assert.equal(utf8Res.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(utf8Res.structureValid, false);
  assert.equal(utf8Res.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(utf8Res.verificationScope, 'WEB_ARCHIVE');
  assert.match(utf8Res.explanation.en, /invalid UTF-8/i);

  // 3. Non-boolean tampered coercion (0 vs false)
  const objZero = JSON.parse(origJsonStr);
  objZero.tampered = 0;
  const zeroRs = replaceWebArchiveFrame0Payload(encA.buffer, decA.inspection.parsedEofOffset!, new TextEncoder().encode(JSON.stringify(objZero)));
  const zeroRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, eofOffset: zeroRs.newEofOff, expectedCrc32c: zeroRs.crcHex, actualCrc32c: zeroRs.crcHex },
    zeroRs.buf,
    zeroRs.newEofOff
  );
  assert.equal(zeroRes.isValid, false);
  assert.equal(zeroRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(zeroRes.structureValid, false);
  assert.equal(zeroRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(zeroRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(zeroRes.explanation.en, /"tampered" must be a boolean/i);

  // 4. Deleted fn + null traces
  const baseFrames = SCENARIOS[0].frames.map((f, i) => (i === 0 ? { ...f, functionCall: undefined, eventTraces: undefined } : f));
  for (let i = 0; i < baseFrames.length; i++) {
    if (i > 0) baseFrames[i] = { ...baseFrames[i], prevBlockHash: baseFrames[i - 1].blockHash };
    baseFrames[i] = { ...baseFrames[i], crc32c: computeFrameCrc32c(baseFrames[i]), blockHash: computeFramePayloadHash(baseFrames[i]) };
  }
  const encFn = encodeCrystalBinary(SCENARIOS[0], baseFrames, { epochSize: 3, simulateBrownout: false });
  const decFn = decodeCrystalBinary(encFn.buffer);
  const dvFn = new DataView(encFn.buffer.buffer, encFn.buffer.byteOffset, encFn.buffer.byteLength);
  const f0OffFn = 64 + 4 + dvFn.getUint32(64, true) + 48;
  const objFn = JSON.parse(new TextDecoder().decode(encFn.buffer.subarray(f0OffFn + 32, f0OffFn + 32 + dvFn.getUint16(f0OffFn + 30, true))));
  delete objFn.fn;
  objFn.traces = null;
  const fnRs = replaceWebArchiveFrame0Payload(encFn.buffer, decFn.inspection.parsedEofOffset!, new TextEncoder().encode(JSON.stringify(objFn)));
  const fnRes = auditCryptographicChain(
    decFn.scenario.frames,
    3,
    false,
    decFn.epochs,
    { ...decFn.inspection.eofValidation, eofOffset: fnRs.newEofOff, expectedCrc32c: fnRs.crcHex, actualCrc32c: fnRs.crcHex },
    fnRs.buf,
    fnRs.newEofOff
  );
  assert.equal(fnRes.isValid, false);
  assert.equal(fnRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(fnRes.structureValid, false);
  assert.equal(fnRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(fnRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(fnRes.explanation.en, /"fn" must be a string/i);

  // 5. uint32 timestampUs wrap
  const fWrap = { ...decA.scenario.frames[0], timestampUs: decA.scenario.frames[0].timestampUs + 2 ** 32 };
  const wf = decA.scenario.frames.map((f, i) => (i === 0 ? fWrap : f));
  for (let i = 0; i < wf.length; i++) {
    if (i > 0) wf[i] = { ...wf[i], prevBlockHash: wf[i - 1].blockHash };
    wf[i] = { ...wf[i], crc32c: computeFrameCrc32c(wf[i]), blockHash: computeFramePayloadHash(wf[i]) };
  }
  const wEps = buildEpochChain(wf, 3, false);
  const wEnc = encodeCrystalBinary(SCENARIOS[0], wf, { epochSize: 3, simulateBrownout: false });
  const wDec = decodeCrystalBinary(wEnc.buffer);
  const wrapRes = auditCryptographicChain(wf, 3, false, wEps, wDec.inspection.eofValidation, wEnc.buffer, wDec.inspection.parsedEofOffset);
  assert.equal(wrapRes.isValid, false);
  assert.equal(wrapRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(wrapRes.structureValid, false);
  assert.equal(wrapRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(wrapRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(wrapRes.explanation.en, /timestampUs is out of uint32 range/i);

  // 6. Non-canonical hex PC
  const nonCanonPc = decA.scenario.frames[0].registers.pc.replace(/^0x0*/i, '').toLowerCase();
  const fPc = decA.scenario.frames.map((f, i) => (i === 0 ? { ...f, registers: { ...f.registers, pc: nonCanonPc } } : f));
  for (let i = 0; i < fPc.length; i++) {
    if (i > 0) fPc[i] = { ...fPc[i], prevBlockHash: fPc[i - 1].blockHash };
    fPc[i] = { ...fPc[i], crc32c: computeFrameCrc32c(fPc[i]), blockHash: computeFramePayloadHash(fPc[i]) };
  }
  const pcEps = buildEpochChain(fPc, 3, false);
  const pcEnc = encodeCrystalBinary(SCENARIOS[0], fPc, { epochSize: 3, simulateBrownout: false });
  const pcDec = decodeCrystalBinary(pcEnc.buffer);
  const pcRes = auditCryptographicChain(fPc, 3, false, pcEps, pcDec.inspection.eofValidation, pcEnc.buffer, pcDec.inspection.parsedEofOffset);
  assert.equal(pcRes.isValid, false);
  assert.equal(pcRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(pcRes.structureValid, false);
  assert.equal(pcRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(pcRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(pcRes.explanation.en, /binary header does not strictly match/i);

  // 7. Mismatched ep.frames
  const badEpFrames = decA.epochs.map((ep, idx) => (idx === 0 ? { ...ep, frames: decA.epochs[1].frames } : ep));
  const epFramesRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    badEpFrames,
    decA.inspection.eofValidation,
    encA.buffer,
    decA.inspection.parsedEofOffset
  );
  assert.equal(epFramesRes.isValid, false);
  assert.equal(epFramesRes.integrityValid, false);
  assert.equal(epFramesRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(epFramesRes.structureValid, false);
  assert.equal(epFramesRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(epFramesRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(epFramesRes.explanation.en, /Epoch #0\.frames\[0\] does not match rawBuffer/i);

  // 8. Additional extra JSON key retained for compatibility WITH explicit unbound limitation warning
  const extraBytes = new TextEncoder().encode(origJsonStr.slice(0, -1) + ',"compatExt":123}');
  const extraRs = replaceWebArchiveFrame0Payload(encA.buffer, decA.inspection.parsedEofOffset!, extraBytes);
  const extraRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, eofOffset: extraRs.newEofOff, expectedCrc32c: extraRs.crcHex, actualCrc32c: extraRs.crcHex },
    extraRs.buf,
    extraRs.newEofOff
  );
  assert.equal(extraRes.isValid, true);
  assert.equal(extraRes.integrityValid, false);
  assert.equal(extraRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(extraRes.verificationStatus, 'PARTIAL');
  assert.ok(extraRes.limitations?.some(l => /compatExt/.test(l)));
  assert.ok(extraRes.limitations?.some(l => /Unbound metadata/i.test(l)));
  assert.ok(extraRes.limitations?.some(l => /Verification layers:/i.test(l)));
});

// ======================== BATCH 01F ADVERSARIAL REGRESSION TESTS ========================

test('01F-1 (F01E-01): Pure Binary binds every rawFrameBytes byte-for-byte to rawBuffer (P1 register, payload, CRC, reorder, boundary)', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;
  const f0Off = 64 + 48; // Epoch #0 header at 64 (48B), Frame #1 starts at 112

  // 1. Exact P1: mutate Frame #1 register byte (r0 LSB at +17) inside rawBuffer, resign EOF, keep caller frames unchanged
  const regMut = new Uint8Array(pbRaw);
  regMut[f0Off + 17] ^= 0xff;
  const rsReg = resignRawEofFor01E(regMut, eofOff);
  const regRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, expectedCrc32c: rsReg.crcHex, actualCrc32c: rsReg.crcHex },
    rsReg.buf,
    eofOff
  );
  assert.equal(regRes.isValid, false);
  assert.equal(regRes.integrityValid, false);
  assert.equal(regRes.integrityCheckStatus, 'FAILED');
  assert.equal(regRes.structureValid, false);
  assert.equal(regRes.eofVerified, false);
  assert.equal(regRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(regRes.verificationStatus, 'FAILED');
  assert.equal(regRes.verificationScope, 'PURE_BINARY');
  assert.match(regRes.explanation.en, /rawBuffer binding failed/i);

  // 2. Frame payload mutation inside rawBuffer (if frame #1 has payload bytes, or alter byte in frame #1 timestamp)
  const payloadMut = new Uint8Array(pbRaw);
  const f0PayloadLen = new DataView(payloadMut.buffer).getUint16(f0Off + 30, true);
  const targetOffset = f0PayloadLen > 0 ? f0Off + 32 : f0Off + 4;
  payloadMut[targetOffset] ^= 0x01;
  const rsPayload = resignRawEofFor01E(payloadMut, eofOff);
  const payloadRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, expectedCrc32c: rsPayload.crcHex, actualCrc32c: rsPayload.crcHex },
    rsPayload.buf,
    eofOff
  );
  assert.equal(payloadRes.isValid, false);
  assert.equal(payloadRes.integrityCheckStatus, 'FAILED');
  assert.equal(payloadRes.verificationScope, 'PURE_BINARY');
  assert.equal(payloadRes.eofCheckStatus, 'NOT_CHECKED');

  // 3. Frame CRC32C field mutation inside rawBuffer (+26..29), EOF resigned
  const crcMut = new Uint8Array(pbRaw);
  crcMut[f0Off + 26] ^= 0x55;
  const rsCrc = resignRawEofFor01E(crcMut, eofOff);
  const crcRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, expectedCrc32c: rsCrc.crcHex, actualCrc32c: rsCrc.crcHex },
    rsCrc.buf,
    eofOff
  );
  assert.equal(crcRes.isValid, false);
  assert.equal(crcRes.integrityCheckStatus, 'FAILED');
  assert.equal(crcRes.verificationScope, 'PURE_BINARY');

  // 4. Frame reordering inside rawBuffer (swap Frame #1 and Frame #2 bytes), EOF resigned
  const dv = new DataView(pbRaw.buffer, pbRaw.byteOffset, pbRaw.byteLength);
  const f1Len = 32 + dv.getUint16(f0Off + 30, true);
  const f2Off = f0Off + f1Len;
  const f2Len = 32 + dv.getUint16(f2Off + 30, true);
  const reordered = new Uint8Array(pbRaw);
  reordered.set(pbRaw.subarray(f2Off, f2Off + f2Len), f0Off);
  reordered.set(pbRaw.subarray(f0Off, f0Off + f1Len), f0Off + f2Len);
  const rsReorder = resignRawEofFor01E(reordered, eofOff);
  const reorderRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, expectedCrc32c: rsReorder.crcHex, actualCrc32c: rsReorder.crcHex },
    rsReorder.buf,
    eofOff
  );
  assert.equal(reorderRes.isValid, false);
  assert.equal(reorderRes.integrityCheckStatus, 'FAILED');
  assert.equal(reorderRes.verificationScope, 'PURE_BINARY');

  // 5. Frame boundary mismatch (alter payloadLen of Frame #1 inside rawBuffer)
  const bndMut = new Uint8Array(pbRaw);
  new DataView(bndMut.buffer).setUint16(f0Off + 30, f0PayloadLen + 1, true);
  const rsBnd = resignRawEofFor01E(bndMut, eofOff);
  const bndRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, expectedCrc32c: rsBnd.crcHex, actualCrc32c: rsBnd.crcHex },
    rsBnd.buf,
    eofOff
  );
  assert.equal(bndRes.isValid, false);
  assert.equal(bndRes.integrityValid, false);
  assert.equal(bndRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(bndRes.structureValid, false);
  assert.equal(bndRes.eofCheckStatus, 'NOT_CHECKED');
});

test('01F-2 (F01E-02 & F01E-06): EpochBlock.rawHeaderBytes strictly distinguishes undefined vs 48B vs malformed lengths and aligns container mismatch status', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;

  // 1. undefined -> container-only PARTIAL (headerCrcVerified=false, integrityCheckStatus=VERIFIED)
  const omitted = pbDec.epochs.map((ep, i) => (i === 0 ? { ...ep, rawHeaderBytes: undefined } : ep));
  const omittedRes = auditCryptographicChain(pbDec.scenario.frames, 64, false, omitted, pbDec.inspection.eofValidation, pbRaw, eofOff);
  assert.equal(omittedRes.isValid, true);
  assert.equal(omittedRes.integrityValid, true);
  assert.equal(omittedRes.integrityCheckStatus, 'VERIFIED');
  assert.equal(omittedRes.headerCrcVerified, false);
  assert.equal(omittedRes.verificationStatus, 'PARTIAL');

  // 2. 48 bytes -> full VERIFIED
  const exactRes = auditCryptographicChain(pbDec.scenario.frames, 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw, eofOff);
  assert.equal(exactRes.isValid, true);
  assert.equal(exactRes.integrityCheckStatus, 'VERIFIED');
  assert.equal(exactRes.headerCrcVerified, true);
  assert.equal(exactRes.verificationStatus, 'VERIFIED');

  // 3. 47 bytes, 49 bytes, 0 bytes -> all rejected as malformed (NOT_VERIFIED, never silent PARTIAL)
  for (const badLen of [47, 49, 0]) {
    const badHdr = new Uint8Array(badLen);
    if (badLen > 0) badHdr.set(pbDec.epochs[0].rawHeaderBytes!.subarray(0, Math.min(48, badLen)));
    const badEpochs = pbDec.epochs.map((ep, i) => (i === 0 ? { ...ep, rawHeaderBytes: badHdr } : ep));
    const res = auditCryptographicChain(pbDec.scenario.frames, 64, false, badEpochs, pbDec.inspection.eofValidation, pbRaw, eofOff);
    assert.equal(res.isValid, false, `Expected length ${badLen} to be rejected`);
    assert.equal(res.integrityValid, false);
    assert.equal(res.integrityCheckStatus, 'NOT_VERIFIED');
    assert.equal(res.structureValid, false);
    assert.equal(res.headerCrcVerified, false);
    assert.equal(res.eofCheckStatus, 'NOT_CHECKED');
    assert.match(res.explanation.en, /expected exactly 48 bytes/i);
  }

  // 4. F01E-06: Valid-CRC 48B rawHeaderBytes differing from rawContainerHdr -> FAILED
  const altHdr = new Uint8Array(pbDec.epochs[0].rawHeaderBytes!);
  altHdr[46] = 0xaa;
  const altCrc = crc32c(altHdr.subarray(0, 42));
  new DataView(altHdr.buffer).setUint32(42, parseInt(altCrc, 16) >>> 0, true);
  const altEpochs = pbDec.epochs.map((ep, i) => (i === 0 ? { ...ep, rawHeaderBytes: altHdr, headerCrc32c: altCrc } : ep));
  const altRes = auditCryptographicChain(pbDec.scenario.frames, 64, false, altEpochs, pbDec.inspection.eofValidation, pbRaw, eofOff);
  assert.equal(altRes.isValid, false);
  assert.equal(altRes.integrityValid, false);
  assert.equal(altRes.integrityCheckStatus, 'FAILED');
  assert.equal(altRes.structureValid, false);
  assert.equal(altRes.eofCheckStatus, 'NOT_CHECKED');
});

test('01F-3 (F01E-03 & F01E-09 & F01E-10): Web Archive separates structural errors (NOT_VERIFIED) from integrity mismatches (FAILED), tests totalFrames/traces:null/missing lr/opaque lr', () => {
  const encA = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const decA = decodeCrystalBinary(encA.buffer);
  const dvA = new DataView(encA.buffer.buffer, encA.buffer.byteOffset, encA.buffer.byteLength);
  const f0Off = 64 + 4 + dvA.getUint32(64, true) + 48;
  const origLen = dvA.getUint16(f0Off + 30, true);
  const origJsonStr = new TextDecoder().decode(encA.buffer.subarray(f0Off + 32, f0Off + 32 + origLen));

  // 1. Missing Web Archive totalFrames=999 test (gap in 01E-5)
  const badTotWa = new Uint8Array(encA.buffer);
  new DataView(badTotWa.buffer).setUint32(31, 999, true);
  const rsTotWa = resignRawEofFor01E(badTotWa, decA.inspection.parsedEofOffset!);
  const totWaRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, expectedCrc32c: rsTotWa.crcHex, actualCrc32c: rsTotWa.crcHex },
    rsTotWa.buf,
    decA.inspection.parsedEofOffset
  );
  assert.equal(totWaRes.isValid, false);
  assert.equal(totWaRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(totWaRes.structureValid, false);
  assert.equal(totWaRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(totWaRes.verificationScope, 'WEB_ARCHIVE');

  // 2. Standalone traces: null (with valid string fn) -> STRUCTURAL -> NOT_VERIFIED
  const objTr = JSON.parse(origJsonStr);
  objTr.fn = decA.scenario.frames[0].functionCall ?? '';
  objTr.traces = null;
  const trRs = replaceWebArchiveFrame0Payload(encA.buffer, decA.inspection.parsedEofOffset!, new TextEncoder().encode(JSON.stringify(objTr)));
  const trRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, eofOffset: trRs.newEofOff, expectedCrc32c: trRs.crcHex, actualCrc32c: trRs.crcHex },
    trRs.buf,
    trRs.newEofOff
  );
  assert.equal(trRes.isValid, false);
  assert.equal(trRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(trRes.structureValid, false);
  assert.equal(trRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(trRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(trRes.explanation.en, /"traces" must be an array/i);

  // 3. Missing required payload key 'lr' -> STRUCTURAL -> NOT_VERIFIED
  const objNoLr = JSON.parse(origJsonStr);
  delete objNoLr.lr;
  const noLrRs = replaceWebArchiveFrame0Payload(encA.buffer, decA.inspection.parsedEofOffset!, new TextEncoder().encode(JSON.stringify(objNoLr)));
  const noLrRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, eofOffset: noLrRs.newEofOff, expectedCrc32c: noLrRs.crcHex, actualCrc32c: noLrRs.crcHex },
    noLrRs.buf,
    noLrRs.newEofOff
  );
  assert.equal(noLrRes.isValid, false);
  assert.equal(noLrRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(noLrRes.structureValid, false);
  assert.equal(noLrRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(noLrRes.verificationScope, 'WEB_ARCHIVE');
  assert.match(noLrRes.explanation.en, /missing required field "lr"/i);

  // 4. Actual cryptographic raw-header mismatch (raw PC mutated inside rawBuffer, EOF resigned) -> FAILED
  const pcMut = new Uint8Array(encA.buffer);
  pcMut[f0Off + 9] ^= 0x01;
  const rsPc = resignRawEofFor01E(pcMut, decA.inspection.parsedEofOffset!);
  const pcMismatchRes = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    { ...decA.inspection.eofValidation, expectedCrc32c: rsPc.crcHex, actualCrc32c: rsPc.crcHex },
    rsPc.buf,
    decA.inspection.parsedEofOffset
  );
  assert.equal(pcMismatchRes.isValid, false);
  assert.equal(pcMismatchRes.integrityValid, false);
  assert.equal(pcMismatchRes.integrityCheckStatus, 'FAILED');
  assert.equal(pcMismatchRes.structureValid, false);
  assert.equal(pcMismatchRes.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(pcMismatchRes.verificationScope, 'WEB_ARCHIVE');

  // 5. F01E-09: lr-r5 documented explicitly as opaque UTF-8 strings (no invented hex rule)
  const okWa = auditCryptographicChain(
    decA.scenario.frames,
    3,
    false,
    decA.epochs,
    decA.inspection.eofValidation,
    encA.buffer,
    decA.inspection.parsedEofOffset
  );
  assert.ok(okWa.limitations?.some(l => /lr, r2–r5.*opaque UTF-8 strings/i.test(l)));
});

test('01F-4 (F01E-04 & F01E-07): UI helpers prevent emerald Sealed on failed audits, separate Pure Binary vs Archive, and distinguish brownout icons', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const failedPb = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    true, // brownout mismatch against NORMAL_EOF -> fails
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(failedPb.isValid, false);

  // Even for an unaffected frame with storedMerkleValid=true and storedHeaderCrcValid=true, failed audit MUST NOT show Sealed or emerald
  const failedCard = getEpochFrameStatusDisplay({
    auditResult: failedPb,
    isLoadedBinary: true,
    isPureBinaryHint: true,
    frameTampered: false,
    epochIncompleteBrownout: false,
    storedMerkleValid: true,
    storedHeaderCrcValid: true,
    lang: 'en',
  });
  assert.equal(failedCard.epochHashTone, 'red');
  assert.equal(failedCard.labelTone, 'red');
  assert.equal(failedCard.label, 'Audit Failed (Pure Binary)');
  assert.doesNotMatch(failedCard.label, /Sealed|Archive/i);

  // Pure Binary epoch with omitted header (PARTIAL) must NOT say "Unverified (Archive)"
  const partialCard = getEpochFrameStatusDisplay({
    auditResult: null,
    isLoadedBinary: true,
    isPureBinaryHint: true,
    frameTampered: false,
    epochIncompleteBrownout: false,
    storedMerkleValid: true,
    storedHeaderCrcValid: false,
    lang: 'en',
  });
  assert.equal(partialCard.label, 'Unverified (Pure Binary)');
  assert.doesNotMatch(partialCard.label, /Archive/i);

  // Before audit runs on loaded Pure Binary with stored true flags -> Stored (Not Audited), not emerald Sealed
  const storedCard = getEpochFrameStatusDisplay({
    auditResult: null,
    isLoadedBinary: true,
    isPureBinaryHint: true,
    frameTampered: false,
    epochIncompleteBrownout: false,
    storedMerkleValid: true,
    storedHeaderCrcValid: true,
    lang: 'en',
  });
  assert.equal(storedCard.epochHashTone, 'slate');
  assert.equal(storedCard.label, 'Stored (Not Audited)');

  // Web Archive non-brownout alert sets isBrownout: false (so UI uses AlertTriangle, not PowerOff)
  const encA = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const decA = decodeCrystalBinary(encA.buffer);
  const waOk = auditCryptographicChain(decA.scenario.frames, 3, false, decA.epochs, decA.inspection.eofValidation, encA.buffer, decA.inspection.parsedEofOffset);
  const waAlert = getSpecImportAlert(
    waOk,
    { modeBadge: 'Web Archive', sourceName: 'a.crystal', byteLength: encA.buffer.length, frameCount: decA.scenario.frames.length, epochCount: decA.epochs.length },
    'en'
  );
  assert.equal(waAlert.tone, 'warning');
  assert.equal(waAlert.isBrownout, false);
});

test('01F-5 (F01E-05 & F01E-08): early-return EOF status is NOT_CHECKED (P6, P12), empty scope preserves WEB_ARCHIVE/PURE_BINARY (P8, P9), and empty/PB ambiguity warnings surface consistently', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;

  // P6: wrong expectedEofOffset returns before verifyRawEofTrailer -> NOT_CHECKED
  const p6 = auditCryptographicChain(pbDec.scenario.frames, 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw, eofOff - 1);
  assert.equal(p6.isValid, false);
  assert.equal(p6.eofVerified, false);
  assert.equal(p6.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(p6.eofValidation?.errorCode, 'EOF_OFFSET_MISMATCH');

  // P12: decoy terminal trailer with junk before it -> NOT_CHECKED (returned before verifyRawEofTrailer)
  const decoy = new Uint8Array(eofOff + 8 + 16);
  decoy.set(pbRaw.subarray(0, eofOff), 0);
  decoy.set([1, 2, 3, 4, 5, 6, 7, 8], eofOff);
  decoy.set(new TextEncoder().encode('CRYS_EOF'), eofOff + 8);
  new DataView(decoy.buffer).setUint32(eofOff + 16, 0, true);
  const rsDecoy = resignRawEofFor01E(decoy, eofOff + 8);
  const p12 = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    { ...pbDec.inspection.eofValidation, eofOffset: eofOff + 8, expectedCrc32c: rsDecoy.crcHex, actualCrc32c: rsDecoy.crcHex },
    rsDecoy.buf,
    eofOff + 8
  );
  assert.equal(p12.isValid, false);
  assert.equal(p12.eofVerified, false);
  assert.equal(p12.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(p12.eofValidation?.errorCode, 'EOF_OFFSET_MISMATCH');

  // P8: malformed empty Web Archive header (totalEpochs=0, totalFrames=5) preserves verificationScope='WEB_ARCHIVE'
  const emptyArc = encodeCrystalBinary(SCENARIOS[0], [], { epochSize: 3, simulateBrownout: false });
  const badEmptyWa = new Uint8Array(emptyArc.buffer);
  new DataView(badEmptyWa.buffer).setUint32(31, 5, true);
  const rsBadEmptyWa = resignRawEofFor01E(badEmptyWa, emptyArc.inspection.parsedEofOffset!);
  const p8 = auditCryptographicChain(
    [],
    3,
    false,
    [],
    { ...emptyArc.inspection.eofValidation, expectedCrc32c: rsBadEmptyWa.crcHex, actualCrc32c: rsBadEmptyWa.crcHex },
    rsBadEmptyWa.buf,
    emptyArc.inspection.parsedEofOffset
  );
  assert.equal(p8.isValid, false);
  assert.equal(p8.verificationScope, 'WEB_ARCHIVE');
  assert.equal(p8.eofCheckStatus, 'NOT_CHECKED');

  // P9: empty frames=[] against valid non-empty Pure Binary preserves PURE_BINARY scope and VERIFIED EOF
  const p9 = auditCryptographicChain([], 64, false, [], pbDec.inspection.eofValidation, pbRaw, eofOff);
  assert.equal(p9.isValid, false);
  assert.equal(p9.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(p9.structureValid, false);
  assert.equal(p9.verificationScope, 'PURE_BINARY');
  assert.equal(p9.eofVerified, true);
  assert.equal(p9.eofCheckStatus, 'VERIFIED');

  // F01E-08: empty Web Archive emits unknown headerFlags & reserved byte warnings
  const ambigEmpty = new Uint8Array(emptyArc.buffer);
  new DataView(ambigEmpty.buffer).setUint32(35, new DataView(ambigEmpty.buffer).getUint32(35, true) | 0x80000000, true);
  ambigEmpty[50] = 0xde;
  const rsAmbigEmpty = resignRawEofFor01E(ambigEmpty, emptyArc.inspection.parsedEofOffset!);
  const w9 = auditCryptographicChain(
    [],
    3,
    false,
    [],
    { ...emptyArc.inspection.eofValidation, expectedCrc32c: rsAmbigEmpty.crcHex, actualCrc32c: rsAmbigEmpty.crcHex },
    rsAmbigEmpty.buf,
    emptyArc.inspection.parsedEofOffset
  );
  assert.equal(w9.isValid, true);
  assert.ok(w9.limitations?.some(l => /unknown headerFlags/i.test(l)));
  assert.ok(w9.limitations?.some(l => /reserved bytes \[39\.\.63\]/i.test(l)));
});

// ======================== BATCH 01G INDEPENDENT ADVERSARIAL REGRESSION TESTS ========================

function indepCrc32cNum(bytes: Uint8Array): number {
  // Independent Castagnoli CRC32C (reflected polynomial 0x82F63B78) — does NOT call production crc32c()
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i];
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc & 1) !== 0 ? (crc >>> 1) ^ 0x82f63b78 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function indepCrc32cHex(bytes: Uint8Array): string {
  return indepCrc32cNum(bytes).toString(16).padStart(8, '0');
}

function indepFrameCrc32cNum(frameBytes: Uint8Array): number {
  // Spec v0.1 Pure Binary frame CRC32C covers all bytes excluding [26..29]
  const stripped = new Uint8Array(frameBytes.length - 4);
  stripped.set(frameBytes.subarray(0, 26), 0);
  stripped.set(frameBytes.subarray(30), 26);
  return indepCrc32cNum(stripped);
}

function indepSha256(bytes: Uint8Array): string {
  return nodeCrypto.createHash('sha256').update(bytes).digest('hex');
}

function indepResignEof(buf: Uint8Array, eofOffset: number): { buf: Uint8Array; crcHex: string } {
  const out = new Uint8Array(buf);
  const crc = indepCrc32cNum(out.subarray(0, eofOffset + 12));
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(eofOffset + 12, crc, true);
  return { buf: out, crcHex: crc.toString(16).padStart(8, '0') };
}

test('01G-1 (R01F-01): Pure Binary binds every decoded wire-defined FlightFrame field to verified raw bytes', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;
  const orig = pbDec.scenario.frames[0];

  const cases: Array<{
    name: string;
    mutate: (f: typeof orig) => typeof orig;
    expectedStatus: 'FAILED' | 'NOT_VERIFIED';
  }> = [
    { name: 'spoofed timestampUs', mutate: f => ({ ...f, timestampUs: f.timestampUs + 500 }), expectedStatus: 'FAILED' },
    { name: 'spoofed pc', mutate: f => ({ ...f, registers: { ...f.registers, pc: '0xDEADBEEF' } }), expectedStatus: 'FAILED' },
    { name: 'spoofed sp', mutate: f => ({ ...f, registers: { ...f.registers, sp: '0x2000FFFF' } }), expectedStatus: 'FAILED' },
    { name: 'spoofed r0 (A14)', mutate: f => ({ ...f, registers: { ...f.registers, r0: '0xCAFEBABE' } }), expectedStatus: 'FAILED' },
    { name: 'spoofed r1', mutate: f => ({ ...f, registers: { ...f.registers, r1: '0x12345678' } }), expectedStatus: 'FAILED' },
    { name: 'spoofed eventType', mutate: f => ({ ...f, eventType: 'SENSOR_ADC' }), expectedStatus: 'FAILED' },
    { name: 'spoofed frameId (A15)', mutate: f => ({ ...f, frameId: f.frameId + 99 }), expectedStatus: 'NOT_VERIFIED' },
    {
      name: 'spoofed flags.zero',
      mutate: f => ({ ...f, registers: { ...f.registers, flags: { ...f.registers.flags, zero: !f.registers.flags.zero } } }),
      expectedStatus: 'FAILED',
    },
    {
      name: 'spoofed invariantCheck.passed',
      mutate: f => ({ ...f, invariantCheck: { ...f.invariantCheck, passed: !f.invariantCheck.passed } }),
      expectedStatus: 'FAILED',
    },
    { name: 'spoofed crc32c hex', mutate: f => ({ ...f, crc32c: 'deadbeef' }), expectedStatus: 'FAILED' },
    { name: 'malformed crc32c string', mutate: f => ({ ...f, crc32c: 'not-hex' }), expectedStatus: 'NOT_VERIFIED' },
    { name: 'spoofed rawPayloadHex', mutate: f => ({ ...f, rawPayloadHex: '0xFFFF' }), expectedStatus: 'FAILED' },
    {
      name: 'combined spoofed fields',
      mutate: f => ({
        ...f,
        timestampUs: f.timestampUs + 1,
        eventType: 'SYSTEM_PANIC',
        registers: { ...f.registers, r0: '0x00000001' },
      }),
      expectedStatus: 'FAILED',
    },
    { name: 'malformed register hex', mutate: f => ({ ...f, registers: { ...f.registers, pc: 'bad' } }), expectedStatus: 'NOT_VERIFIED' },
    {
      name: 'rawFrameBytes omitted on frame 0',
      mutate: f => ({ ...f, rawFrameBytes: undefined }),
      expectedStatus: 'NOT_VERIFIED',
    },
    {
      name: 'rawFrameBytes truncated to 31B',
      mutate: f => ({ ...f, rawFrameBytes: f.rawFrameBytes!.subarray(0, 31) }),
      expectedStatus: 'NOT_VERIFIED',
    },
    {
      name: 'rawFrameBytes extended by +1B',
      mutate: f => {
        const ext = new Uint8Array(f.rawFrameBytes!.length + 1);
        ext.set(f.rawFrameBytes!, 0);
        return { ...f, rawFrameBytes: ext };
      },
      expectedStatus: 'NOT_VERIFIED',
    },
  ];

  for (const tc of cases) {
    const frames = pbDec.scenario.frames.map((f, idx) => (idx === 0 ? tc.mutate(f) : f));
    const res = auditCryptographicChain(frames, 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw, eofOff);
    assert.equal(res.isValid, false, `${tc.name} MUST fail`);
    assert.equal(res.integrityValid, false, `${tc.name} integrityValid MUST be false`);
    assert.equal(res.integrityCheckStatus, tc.expectedStatus, `${tc.name} integrityCheckStatus mismatch`);
    assert.equal(res.verificationScope, 'PURE_BINARY', `${tc.name} scope MUST be PURE_BINARY`);
  }

  // Also test spoofed frameId on a non-first frame (frame 1), which reaches pureBinaryFrameMatchesRawHeader -> FAILED
  const f1Spoof = pbDec.scenario.frames.map((f, idx) =>
    idx === 1 ? { ...f, frameId: f.frameId + 99 } : f
  );
  const f1SpoofRes = auditCryptographicChain(f1Spoof, 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw, eofOff);
  assert.equal(f1SpoofRes.isValid, false);
  assert.equal(f1SpoofRes.integrityCheckStatus, 'FAILED');
  assert.equal(f1SpoofRes.structureValid, false);

  // Duplicated rawFrameBytes (frame 1 copies frame 0 wire bytes while keeping frame 1 metadata)
  const dupFrames = pbDec.scenario.frames.map((f, idx) =>
    idx === 1 ? { ...f, rawFrameBytes: new Uint8Array(orig.rawFrameBytes!) } : f
  );
  const dupRes = auditCryptographicChain(dupFrames, 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw, eofOff);
  assert.equal(dupRes.isValid, false);
  assert.equal(dupRes.integrityCheckStatus, 'FAILED');
  assert.equal(dupRes.structureValid, false);

  // Clean Pure Binary audit includes wire-bound vs derived/non-wire limitations note
  const cleanRes = auditCryptographicChain(pbDec.scenario.frames, 64, false, pbDec.epochs, pbDec.inspection.eofValidation, pbRaw, eofOff);
  assert.equal(cleanRes.isValid, true);
  assert.ok(cleanRes.limitations?.some(l => /Wire-bound Pure Binary fields/i.test(l) && /Derived\/non-wire fields/i.test(l)));
});

test('01G-2 (R01F-02): Pure Binary binds populated EpochBlock.frames entries to authoritative verified frames (A13)', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;

  // A13: Clean rawBuffer & safeFrames, tampered EpochBlock.frames[0] register & isTampered
  const tamperedEpochsField = pbDec.epochs.map((ep, ei) =>
    ei === 0
      ? {
          ...ep,
          frames: ep.frames.map((f, fi) =>
            fi === 0 ? { ...f, registers: { ...f.registers, r0: '0xDEADBEEF' } } : f
          ),
        }
      : ep
  );
  const resField = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    tamperedEpochsField,
    pbDec.inspection.eofValidation,
    pbRaw,
    eofOff
  );
  assert.equal(resField.isValid, false);
  assert.equal(resField.integrityValid, false);
  assert.equal(resField.integrityCheckStatus, 'FAILED');
  assert.equal(resField.structureValid, false);
  assert.match(resField.explanation.en, /EpochBlock #0 frames\[0\]/i);

  // isTampered flag mismatch on EpochBlock.frames[0]
  const tamperedEpochsFlag = pbDec.epochs.map((ep, ei) =>
    ei === 0
      ? { ...ep, frames: ep.frames.map((f, fi) => (fi === 0 ? { ...f, isTampered: true } : f)) }
      : ep
  );
  const resFlag = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    tamperedEpochsFlag,
    pbDec.inspection.eofValidation,
    pbRaw,
    eofOff
  );
  assert.equal(resFlag.isValid, false);
  assert.equal(resFlag.integrityCheckStatus, 'FAILED');

  // Swapped order inside EpochBlock.frames (when epoch has >= 2 frames)
  const swappedEpochs = pbDec.epochs.map((ep, ei) =>
    ei === 0 && ep.frames.length >= 2
      ? { ...ep, frames: [ep.frames[1], ep.frames[0], ...ep.frames.slice(2)] }
      : ep
  );
  const resSwap = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    swappedEpochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    eofOff
  );
  assert.equal(resSwap.isValid, false);
  assert.equal(resSwap.integrityCheckStatus, 'FAILED');

  // Mutated rawFrameBytes inside EpochBlock.frames[0]
  const badRawEpochs = pbDec.epochs.map((ep, ei) =>
    ei === 0
      ? {
          ...ep,
          frames: ep.frames.map((f, fi) => {
            if (fi !== 0) return f;
            const copy = new Uint8Array(f.rawFrameBytes!);
            copy[17] ^= 0xff;
            return { ...f, rawFrameBytes: copy };
          }),
        }
      : ep
  );
  const resBadRaw = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    badRawEpochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    eofOff
  );
  assert.equal(resBadRaw.isValid, false);
  assert.equal(resBadRaw.integrityCheckStatus, 'FAILED');
});

test('01G-3 (R01F-03): caller-supplied EOF failure cannot forge FAILED status without raw inspection (A18)', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;
  const forgedEofFail = {
    ...pbDec.inspection.eofValidation,
    isValid: false,
    crcValid: false,
    errorCode: 'EOF_CRC_MISMATCH' as const,
  };

  // A18a: missing rawBuffer -> NOT_VERIFIED, NOT_CHECKED (never FAILED)
  const missingRawRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    forgedEofFail,
    undefined,
    eofOff
  );
  assert.equal(missingRawRes.isValid, false);
  assert.equal(missingRawRes.integrityValid, false);
  assert.equal(missingRawRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(missingRawRes.eofVerified, false);
  assert.equal(missingRawRes.eofCheckStatus, 'NOT_CHECKED');

  // A18b: valid rawBuffer + forged EOF_CRC_MISMATCH metadata -> NOT_VERIFIED, NOT_CHECKED (metadata contradiction)
  const validRawRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    forgedEofFail,
    pbRaw,
    eofOff
  );
  assert.equal(validRawRes.isValid, false);
  assert.equal(validRawRes.integrityValid, false);
  assert.equal(validRawRes.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(validRawRes.eofVerified, false);
  assert.equal(validRawRes.eofCheckStatus, 'NOT_CHECKED');
  assert.match(validRawRes.explanation.en, /metadata contradiction/i);

  // Control: genuinely corrupted rawBuffer EOF CRC -> raw trailer inspected -> FAILED, FAILED
  const badCrcRaw = new Uint8Array(pbRaw);
  badCrcRaw[badCrcRaw.length - 1] ^= 0xff;
  const realFailRes = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    forgedEofFail,
    badCrcRaw,
    eofOff
  );
  assert.equal(realFailRes.isValid, false);
  assert.equal(realFailRes.integrityCheckStatus, 'FAILED');
  assert.equal(realFailRes.eofCheckStatus, 'FAILED');
  assert.equal(realFailRes.eofValidation?.verificationSource, 'RAW_BYTES');
});

test('01G-4 (R01F-04, R01F-05, R01F-06): UI truthfulness guards for pre-audit brownout, invalid EOF spec card, and simulated tamper', () => {
  // R01F-04: Pre-audit brownout epoch with stored true flags MUST NOT show emerald
  const preBrownout = getEpochFrameStatusDisplay({
    auditResult: null,
    isLoadedBinary: true,
    isPureBinaryHint: true,
    frameTampered: false,
    epochIncompleteBrownout: true,
    storedMerkleValid: true,
    storedHeaderCrcValid: true,
    lang: 'en',
  });
  assert.notEqual(preBrownout.epochHashTone, 'emerald');
  assert.equal(preBrownout.epochHashTone, 'slate');
  assert.match(preBrownout.label, /Stored \(Not Audited/i);

  // Post-audit verified brownout epoch may show emerald hash tone + orange Incomplete label
  const baseRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const baseDec = decodeCrystalBinary(baseRaw);
  const brownoutRaw = new Uint8Array(baseRaw);
  const bDv = new DataView(brownoutRaw.buffer);
  const bEofOff = baseDec.inspection.parsedEofOffset!;
  // Set header FLAG_INCOMPLETE_EPOCH, last epoch incomplete flag (bit 0) + recompute header CRC32C, and EOF 0xDEAD0001
  bDv.setUint32(35, bDv.getUint32(35, true) | FLAG_INCOMPLETE_EPOCH, true);
  const lastEpOff = baseDec.inspection.epochs[baseDec.inspection.epochs.length - 1].byteOffset;
  brownoutRaw[lastEpOff + 5] |= 0x01;
  bDv.setUint32(lastEpOff + 42, indepCrc32cNum(brownoutRaw.subarray(lastEpOff, lastEpOff + 42)), true);
  bDv.setUint32(bEofOff + 8, CRYSTAL_EOF_STATUS_BROWNOUT, true);
  const rsBrownout = indepResignEof(brownoutRaw, bEofOff);
  const pbRaw = rsBrownout.buf;
  const pbDec = decodeCrystalBinary(pbRaw);
  const pbOk = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    pbDec.inspection.flags.incompleteEpoch,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    pbDec.inspection.parsedEofOffset
  );
  assert.equal(pbOk.isValid, true);
  const postBrownout = getEpochFrameStatusDisplay({
    auditResult: pbOk,
    isLoadedBinary: true,
    isPureBinaryHint: true,
    frameTampered: false,
    epochIncompleteBrownout: true,
    storedMerkleValid: true,
    storedHeaderCrcValid: true,
    lang: 'en',
  });
  assert.equal(postBrownout.epochHashTone, 'emerald');
  assert.equal(postBrownout.label, 'Partial (Incomplete Epoch)');
  assert.equal(postBrownout.labelTone, 'orange');

  // R01F-06: Simulated Preset tampered unaffected frame MUST say "Audit Failed (Simulated)", never "Archive"
  const tamperedSim = injectTampering(SCENARIOS[0].frames, SCENARIOS[0].frames[0].frameId);
  const simFail = auditSimulatedPreset(tamperedSim, 3, false);
  assert.equal(simFail.isValid, false);
  const simCard = getEpochFrameStatusDisplay({
    auditResult: simFail,
    isLoadedBinary: false,
    isPureBinaryHint: false,
    frameTampered: false,
    epochIncompleteBrownout: false,
    lang: 'en',
  });
  assert.equal(simCard.epochHashTone, 'red');
  assert.equal(simCard.label, 'Audit Failed (Simulated)');
  assert.doesNotMatch(simCard.label, /Archive/i);

  // R01F-05: CrystalSpecPanel source guards against emerald SEALED when EOF is invalid
  const specSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/components/CrystalSpecPanel.tsx'), 'utf-8');
  assert.match(specSrc, /const fileEofInvalid =/);
  assert.match(specSrc, /EPOCH OK · EOF INVALID/);
  assert.match(specSrc, /ARCHIVE \(UNVERIFIED\) · EOF INVALID/);
});

test('01G-5 (R01F-07, R01F-08, A12b): Web Archive missing epochs preserves verified EOF, headerFlags prints unknown mask, and independent rewrite documents unkeyed v0.1 limit', () => {
  // R01F-07 (A21): Web Archive with missing precomputedBinaryEpochs preserves verified EOF while staying isValid=false / NOT_VERIFIED
  const waEnc = encodeCrystalBinary(SCENARIOS[0], SCENARIOS[0].frames, { epochSize: 3, simulateBrownout: false });
  const waDec = decodeCrystalBinary(waEnc.buffer);
  const a21 = auditCryptographicChain(
    waDec.scenario.frames,
    3,
    false,
    undefined,
    waDec.inspection.eofValidation,
    waEnc.buffer,
    waDec.inspection.parsedEofOffset
  );
  assert.equal(a21.isValid, false);
  assert.equal(a21.integrityValid, false);
  assert.equal(a21.integrityCheckStatus, 'NOT_VERIFIED');
  assert.equal(a21.verificationScope, 'WEB_ARCHIVE');
  assert.equal(a21.eofVerified, true);
  assert.equal(a21.eofCheckStatus, 'VERIFIED');
  assert.equal(a21.eofValidation?.verificationSource, 'RAW_BYTES');

  // R01F-08: unknown headerFlags warning includes both masked unknown bits and full headerFlags
  const ambig = new Uint8Array(waEnc.buffer);
  const origFlags = new DataView(ambig.buffer).getUint32(35, true);
  const setFlags = (origFlags | 0x80000000) >>> 0;
  new DataView(ambig.buffer).setUint32(35, setFlags, true);
  const rsAmbig = indepResignEof(ambig, waDec.inspection.parsedEofOffset!);
  const ambigRes = auditCryptographicChain(
    waDec.scenario.frames,
    3,
    false,
    waDec.epochs,
    { ...waDec.inspection.eofValidation, expectedCrc32c: rsAmbig.crcHex, actualCrc32c: rsAmbig.crcHex },
    rsAmbig.buf,
    waDec.inspection.parsedEofOffset
  );
  assert.ok(ambigRes.limitations?.some(l => /unknown=0x80000000/i.test(l) && new RegExp(`full=0x${setFlags.toString(16)}`, 'i').test(l)));

  // A12b: Independent full rewrite using Node SHA-256 + Castagnoli CRC32C excluding [26..29] passes unkeyed v0.1
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;
  const rewritten = new Uint8Array(pbRaw);
  const dv = new DataView(rewritten.buffer);

  // Rewrite Frame #0 r0 = 0xCAFEBABE, recompute frame CRC32C excluding [26..29]
  const f0Off = 64 + 48;
  dv.setUint32(f0Off + 17, 0xcafebabe, true);
  const f0Len = 32 + dv.getUint16(f0Off + 30, true);
  const f0Slice = rewritten.subarray(f0Off, f0Off + f0Len);
  const newF0Crc = indepFrameCrc32cNum(f0Slice);
  dv.setUint32(f0Off + 26, newF0Crc, true);

  // Recompute chained SHA-256 epoch roots and header CRC32Cs across all epochs
  let epCursor = 64;
  let parentBytes: Uint8Array = new Uint8Array(32);
  while (epCursor < eofOff) {
    const epIdx = dv.getUint32(epCursor, true);
    const fCount = dv.getUint8(epCursor + 4);
    let walk = epCursor + 48;
    for (let i = 0; i < fCount; i++) {
      walk += 32 + dv.getUint16(walk + 30, true);
    }
    const epFramesBytes = rewritten.subarray(epCursor + 48, walk);
    const chainIn = new Uint8Array(32 + 4 + 1 + epFramesBytes.length);
    chainIn.set(parentBytes, 0);
    new DataView(chainIn.buffer).setUint32(32, epIdx, true);
    chainIn[36] = fCount;
    chainIn.set(epFramesBytes, 37);
    const digestHex = indepSha256(chainIn);
    for (let b = 0; b < 32; b++) {
      rewritten[epCursor + 10 + b] = parseInt(digestHex.slice(b * 2, b * 2 + 2), 16);
    }
    const hdrCrc = indepCrc32cNum(rewritten.subarray(epCursor, epCursor + 42));
    dv.setUint32(epCursor + 42, hdrCrc, true);
    parentBytes = rewritten.subarray(epCursor + 10, epCursor + 42);
    epCursor = walk;
  }

  const rsRewrite = indepResignEof(rewritten, eofOff);
  const rwDec = decodeCrystalBinary(rsRewrite.buf);
  assert.equal(rwDec.scenario.frames[0].registers.r0, '0xCAFEBABE');
  const rwRes = auditCryptographicChain(
    rwDec.scenario.frames,
    64,
    false,
    rwDec.epochs,
    rwDec.inspection.eofValidation,
    rsRewrite.buf,
    eofOff
  );
  // Expected inherent v0.1 unkeyed design limitation (no origin authentication / signature)
  assert.equal(rwRes.isValid, true);
  assert.equal(rwRes.integrityCheckStatus, 'VERIFIED');
  assert.equal(indepCrc32cHex(rsRewrite.buf.subarray(0, eofOff + 12)), rwDec.inspection.eofValidation.actualCrc32c);
  assert.match(rwRes.explanation.en, /no origin authentication/i);
});

test('01G-6 (narrow repair): missing rawBuffer blocks Pure Binary verification before inspecting caller bytes (no self-attested headerCrcVerified or epochDigestVerified)', () => {
  const pbRaw = loadSampleCapture('public/samples/turbine_valve_capture.crystal');
  const pbDec = decodeCrystalBinary(pbRaw);
  const eofOff = pbDec.inspection.parsedEofOffset!;

  const assertMissingRawTuple = (res: ReturnType<typeof auditCryptographicChain>, label: string) => {
    assert.equal(res.isValid, false, `${label}: isValid`);
    assert.equal(res.integrityValid, false, `${label}: integrityValid`);
    assert.equal(res.integrityCheckStatus, 'NOT_VERIFIED', `${label}: integrityCheckStatus`);
    assert.equal(res.structureValid, false, `${label}: structureValid`);
    assert.equal(res.eofVerified, false, `${label}: eofVerified`);
    assert.equal(res.eofCheckStatus, 'NOT_CHECKED', `${label}: eofCheckStatus`);
    assert.equal(res.headerCrcVerified, false, `${label}: headerCrcVerified`);
    assert.equal(res.epochDigestVerified, false, `${label}: epochDigestVerified`);
    assert.equal(res.verificationScope, 'PURE_BINARY', `${label}: verificationScope`);
    assert.equal(res.eofValidation?.errorCode, 'EOF_RAW_BUFFER_REQUIRED', `${label}: errorCode`);
    assert.equal(res.eofValidation?.verificationSource, 'METADATA_ONLY', `${label}: verificationSource`);
    assert.equal(res.inspectedBlocksCount, 0, `${label}: inspectedBlocksCount`);
    assert.equal(res.inspectedEpochsCount, 0, `${label}: inspectedEpochsCount`);
    assert.match(res.explanation.en, /Original raw \.crystal recording buffer/i, `${label}: explanation`);
    assert.doesNotMatch(res.explanation.en, /CRC32C mismatch|SHA-256 mismatch/i, `${label}: must not misclassify as checksum mismatch`);
  };

  // 1. Missing rawBuffer with original valid-looking caller-supplied decoded frames/epochs
  const resValidCallerOnly = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    undefined,
    eofOff
  );
  assertMissingRawTuple(resValidCallerOnly, 'valid caller-only without rawBuffer');

  // 2 & 3. Missing rawBuffer with consistently replaced rawFrameBytes, decoded fields, ep.rawHeaderBytes, and epoch digests
  const forgedFrames = pbDec.scenario.frames.map((f, idx) => {
    const raw = new Uint8Array(f.rawFrameBytes!);
    if (idx === 0) {
      new DataView(raw.buffer).setUint32(17, 0xcafebabe, true);
      const newCrc = indepFrameCrc32cNum(raw);
      new DataView(raw.buffer).setUint32(26, newCrc, true);
      return {
        ...f,
        rawFrameBytes: raw,
        crc32c: newCrc.toString(16).padStart(8, '0'),
        registers: { ...f.registers, r0: '0xCAFEBABE' },
      };
    }
    return { ...f, rawFrameBytes: raw };
  });
  let parentHex = '00'.repeat(32);
  const forgedEpochs = pbDec.epochs.map(ep => {
    const epFrames = forgedFrames.filter(f => f.epochIndex === ep.epochIndex);
    const totalLen = 32 + 4 + 1 + epFrames.reduce((acc, f) => acc + f.rawFrameBytes!.length, 0);
    const chainIn = new Uint8Array(totalLen);
    for (let b = 0; b < 32; b++) chainIn[b] = parseInt(parentHex.slice(b * 2, b * 2 + 2), 16);
    new DataView(chainIn.buffer).setUint32(32, ep.epochIndex, true);
    chainIn[36] = epFrames.length & 0xff;
    let cursor = 37;
    for (const f of epFrames) {
      chainIn.set(f.rawFrameBytes!, cursor);
      cursor += f.rawFrameBytes!.length;
    }
    const rootHex = indepSha256(chainIn);
    const hdr = new Uint8Array(ep.rawHeaderBytes!);
    for (let b = 0; b < 32; b++) hdr[10 + b] = parseInt(rootHex.slice(b * 2, b * 2 + 2), 16);
    const hdrCrc = indepCrc32cNum(hdr.subarray(0, 42));
    new DataView(hdr.buffer).setUint32(42, hdrCrc, true);
    const nextEp = {
      ...ep,
      parentEpochHash: parentHex,
      merkleRoot: rootHex,
      headerCrc32c: hdrCrc.toString(16).padStart(8, '0'),
      rawHeaderBytes: hdr,
      frames: epFrames,
    };
    parentHex = rootHex;
    return nextEp;
  });

  const resForgedCallerOnly = auditCryptographicChain(
    forgedFrames,
    64,
    false,
    forgedEpochs,
    pbDec.inspection.eofValidation,
    undefined,
    eofOff
  );
  assertMissingRawTuple(resForgedCallerOnly, 'forged rawFrameBytes + decoded fields + rawHeaderBytes without rawBuffer');

  // 3b. Missing rawBuffer with replaced ep.rawHeaderBytes only (even when corrupted)
  const replacedHdrOnlyEpochs = pbDec.epochs.map((ep, idx) => {
    if (idx !== 0) return ep;
    const hdr = new Uint8Array(ep.rawHeaderBytes!);
    hdr[46] ^= 0xff;
    const hdrCrc = indepCrc32cNum(hdr.subarray(0, 42));
    new DataView(hdr.buffer).setUint32(42, hdrCrc, true);
    return { ...ep, rawHeaderBytes: hdr, headerCrc32c: hdrCrc.toString(16).padStart(8, '0') };
  });
  const resReplacedHdrOnly = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    replacedHdrOnlyEpochs,
    pbDec.inspection.eofValidation,
    undefined,
    eofOff
  );
  assertMissingRawTuple(resReplacedHdrOnly, 'replaced ep.rawHeaderBytes without rawBuffer');

  // 4. Original valid rawBuffer still passes full Pure Binary verification
  const resValid = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    pbRaw,
    eofOff
  );
  assert.equal(resValid.isValid, true);
  assert.equal(resValid.integrityValid, true);
  assert.equal(resValid.integrityCheckStatus, 'VERIFIED');
  assert.equal(resValid.structureValid, true);
  assert.equal(resValid.eofVerified, true);
  assert.equal(resValid.eofCheckStatus, 'VERIFIED');
  assert.equal(resValid.headerCrcVerified, true);
  assert.equal(resValid.epochDigestVerified, true);
  assert.equal(resValid.verificationStatus, 'VERIFIED');
  assert.equal(resValid.verificationScope, 'PURE_BINARY');

  // 5. Genuinely corrupted original rawBuffer remains classified as FAILED (integrity failure)
  const corruptedRaw = new Uint8Array(pbRaw);
  corruptedRaw[64 + 48 + 17] ^= 0xff; // Flip Frame #1 r0 byte inside rawBuffer
  const resCorrupted = auditCryptographicChain(
    pbDec.scenario.frames,
    64,
    false,
    pbDec.epochs,
    pbDec.inspection.eofValidation,
    corruptedRaw,
    eofOff
  );
  assert.equal(resCorrupted.isValid, false);
  assert.equal(resCorrupted.integrityValid, false);
  assert.equal(resCorrupted.integrityCheckStatus, 'FAILED');
  assert.equal(resCorrupted.structureValid, false);
  assert.equal(resCorrupted.eofVerified, false);
  assert.equal(resCorrupted.eofCheckStatus, 'NOT_CHECKED');
  assert.equal(resCorrupted.headerCrcVerified, false);
  assert.equal(resCorrupted.epochDigestVerified, false);
  assert.equal(resCorrupted.verificationScope, 'PURE_BINARY');
});
