// SPDX-License-Identifier: Apache-2.0
/**
 * Crystal Node - Embedded Differential Compressor Simulator
 * Calculates byte footprints, bit-packing, and Flash ring buffer utilization.
 */

import { FlightFrame } from '../types/flightRecord';

export interface CompressionMetrics {
  rawBytesTotal: number;
  compressedBytesTotal: number;
  compressionRatioPercent: number; // e.g. 88% saved
  averageFrameBytes: number;
  flashRingBufferCapacityFrames: number; // in 512KB flash partition
  estimatedDaysRetentionAt10Hz: number;
}

/**
 * Evaluates the storage footprint of raw snapshots vs Crystal Node differential packing.
 */
export function calculateCompressionMetrics(
  frames: FlightFrame[],
  flashPartitionSizeBytes = 512 * 1024 // 512 KB standard embedded partition
): CompressionMetrics {
  if (!frames || frames.length === 0) {
    return {
      rawBytesTotal: 0,
      compressedBytesTotal: 0,
      compressionRatioPercent: 0,
      averageFrameBytes: 0,
      flashRingBufferCapacityFrames: 0,
      estimatedDaysRetentionAt10Hz: 0,
    };
  }

  let rawBytes = 0;
  let compressedBytes = 0;

  frames.forEach((frame, idx) => {
    // Raw footprint:
    // Header (16B) + Registers (40B) + Peripherals (64B) + Memory state (64B) + Hash (32B) = ~216 bytes
    const rawFrameSize = 216;
    rawBytes += rawFrameSize;

    // Crystal Node Differential Packing:
    // Keyframe (every 16 frames): baseline snapshot = 48 bytes
    // Delta frames:
    // 2-byte bitmask for changed registers + 4 bytes per changed register
    // 2-byte GPIO bitmask
    // 2-byte sensor delta (int16 fixed-point)
    // 6-byte per memory delta
    // 8-byte truncated Merkle link
    const isKeyframe = idx % 16 === 0;
    if (isKeyframe) {
      compressedBytes += 48;
    } else {
      const deltaBytes =
        2 + // register change bitmask
        (frame.registers.r0 !== '0x00000000' ? 4 : 0) +
        (frame.registers.r1 !== '0x00000000' ? 4 : 0) +
        2 + // GPIO bitmask
        4 + // sensor deltas
        frame.memoryDeltas.length * 6 + // memory deltas
        8; // 64-bit cryptographic chained digest
      compressedBytes += Math.max(16, deltaBytes);
    }
  });

  const ratio = Math.round(((rawBytes - compressedBytes) / rawBytes) * 100);
  const avgFrame = Math.round(compressedBytes / frames.length);
  const capacityFrames = Math.floor(flashPartitionSizeBytes / Math.max(avgFrame, 1));
  // At 10 critical events/sec:
  const secondsRetention = capacityFrames / 10;
  const daysRetention = Number((secondsRetention / 86400).toFixed(2));

  return {
    rawBytesTotal: rawBytes,
    compressedBytesTotal: compressedBytes,
    compressionRatioPercent: ratio,
    averageFrameBytes: avgFrame,
    flashRingBufferCapacityFrames: capacityFrames,
    estimatedDaysRetentionAt10Hz: daysRetention,
  };
}
