/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - Deterministic Flight Recorder Core State Machine
 * Hybrid Event Sourcing + Ring Buffer + 3-Tier Epoch Merkle Batching
 */
#include "crystal_node.h"
#include <string.h>

typedef struct {
    bool                 initialized;
    bool                 sealed;
    bool                 brownout_flagged;
    crystal_target_arch_t arch;
    uint32_t             clock_mhz;
    uint64_t             start_timestamp_us;
    uint32_t             total_frames;
    uint32_t             total_epochs;
    uint32_t             epoch_start_idx;
    uint32_t             frames_in_epoch;
    uint32_t             flash_write_cursor;
    uint8_t              parent_merkle[32];
    crystal_frame_record_t ring[CRYSTAL_RING_BUFFER_FRAMES];
} crystal_recorder_state_t;

static crystal_recorder_state_t g_rec;

static void write_u32_le_local(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void flush_file_header(void) {
    uint8_t hdr[CRYSTAL_FILE_HEADER_SIZE];
    uint32_t flags = CRYSTAL_FLAG_EPOCH_SHA256 | CRYSTAL_FLAG_EVENT_SOURCING | CRYSTAL_FLAG_PURE_BINARY;
    if (g_rec.brownout_flagged) {
        flags |= CRYSTAL_FLAG_INCOMPLETE_EPOCH;
    }
    crystal_encode_file_header(
        hdr,
        g_rec.arch,
        g_rec.clock_mhz,
        g_rec.start_timestamp_us,
        g_rec.total_epochs,
        g_rec.total_frames,
        flags
    );
    crystal_flash_write(0u, hdr, CRYSTAL_FILE_HEADER_SIZE);
}

static int flush_current_epoch_locked(bool is_brownout) {
    crystal_epoch_info_t epoch;
    crystal_sha256_ctx_t sha;
    uint8_t epoch_hdr[CRYSTAL_EPOCH_HEADER_SIZE];
    uint8_t frame_scratch[CRYSTAL_FRAME_HEADER_SIZE + CRYSTAL_MAX_PAYLOAD_BYTES];
    uint8_t epoch_idx_le[4];
    uint8_t frame_cnt_byte;
    uint32_t epoch_hdr_offset;
    uint32_t i;

    if (g_rec.frames_in_epoch == 0u) {
        return 0;
    }

    memset(&epoch, 0, sizeof(epoch));
    epoch.epoch_index = g_rec.total_epochs;
    epoch.frame_count = (uint8_t)g_rec.frames_in_epoch;
    epoch.flags = is_brownout ? 0x01u : 0x00u;
    epoch.start_frame_id = g_rec.ring[g_rec.epoch_start_idx % CRYSTAL_RING_BUFFER_FRAMES].frame_id;

    if (is_brownout) {
        g_rec.brownout_flagged = true;
    }

    /* Compute Level-2 Merkle Root = SHA256(parent_merkle || epoch_index_le || frame_count || serialized_frames...) */
    crystal_sha256_init(&sha);
    crystal_sha256_update(&sha, g_rec.parent_merkle, 32u);
    write_u32_le_local(epoch_idx_le, epoch.epoch_index);
    crystal_sha256_update(&sha, epoch_idx_le, 4u);
    frame_cnt_byte = epoch.frame_count;
    crystal_sha256_update(&sha, &frame_cnt_byte, 1u);

    epoch_hdr_offset = g_rec.flash_write_cursor;
    g_rec.flash_write_cursor += CRYSTAL_EPOCH_HEADER_SIZE;

    for (i = 0u; i < g_rec.frames_in_epoch; ++i) {
        uint32_t ring_idx = (g_rec.epoch_start_idx + i) % CRYSTAL_RING_BUFFER_FRAMES;
        size_t written = crystal_encode_frame_bytes(frame_scratch, sizeof(frame_scratch), &g_rec.ring[ring_idx]);
        if (written == 0u) {
            return -1;
        }
        crystal_sha256_update(&sha, frame_scratch, written);
        if (crystal_flash_write(g_rec.flash_write_cursor, frame_scratch, written) != 0) {
            return -1;
        }
        g_rec.flash_write_cursor += (uint32_t)written;
    }

    crystal_sha256_final(&sha, epoch.merkle_root);
    memcpy(g_rec.parent_merkle, epoch.merkle_root, 32u);

    crystal_encode_epoch_header(epoch_hdr, &epoch);
    if (crystal_flash_write(epoch_hdr_offset, epoch_hdr, CRYSTAL_EPOCH_HEADER_SIZE) != 0) {
        return -1;
    }

    g_rec.total_epochs++;
    g_rec.epoch_start_idx = (g_rec.epoch_start_idx + g_rec.frames_in_epoch) % CRYSTAL_RING_BUFFER_FRAMES;
    g_rec.frames_in_epoch = 0u;

    flush_file_header();
    return 0;
}

int crystal_init(crystal_target_arch_t arch, uint32_t clock_hz) {
    memset(&g_rec, 0, sizeof(g_rec));
    crystal_port_set_clock_hz(clock_hz);
    crystal_flash_init(0u);

    g_rec.initialized = true;
    g_rec.sealed = false;
    g_rec.brownout_flagged = false;
    g_rec.arch = arch;
    g_rec.clock_mhz = (clock_hz >= 1000000u) ? (clock_hz / 1000000u) : 168u;
    g_rec.start_timestamp_us = crystal_port_timestamp_us();
    g_rec.flash_write_cursor = CRYSTAL_FILE_HEADER_SIZE;
    memset(g_rec.parent_merkle, 0, 32u); /* Genesis parent epoch hash = 0x00..00 */

    flush_file_header();
    return 0;
}

int crystal_record_frame_ex(
    crystal_event_type_t event_type,
    uint32_t pc,
    uint32_t sp,
    uint32_t r0,
    uint32_t r1,
    uint8_t flags_bitmask,
    const void *payload,
    uint16_t payload_len
) {
    crystal_frame_record_t *slot;
    uint32_t idx;
    uint8_t tmp[CRYSTAL_FRAME_HEADER_SIZE + CRYSTAL_MAX_PAYLOAD_BYTES];
    int rc = 0;

    if (!g_rec.initialized || g_rec.sealed) {
        return -1;
    }

    crystal_port_enter_critical();

    idx = g_rec.total_frames % CRYSTAL_RING_BUFFER_FRAMES;
    slot = &g_rec.ring[idx];
    memset(slot, 0, sizeof(*slot));

    slot->frame_id = g_rec.total_frames + 1u;
    slot->timestamp_us = (uint32_t)crystal_port_timestamp_us();
    slot->event_type = (uint8_t)event_type;
    slot->pc = pc;
    slot->sp = sp;
    slot->r0 = r0;
    slot->r1 = r1;
    slot->flags_bitmask = flags_bitmask;

    if (payload && payload_len > 0u) {
        uint16_t copy_len = (payload_len > CRYSTAL_MAX_PAYLOAD_BYTES) ? CRYSTAL_MAX_PAYLOAD_BYTES : payload_len;
        slot->payload_len = copy_len;
        memcpy(slot->payload, payload, copy_len);
    } else {
        slot->payload_len = 0u;
    }

    /* Compute Level-1 CRC32C immediately (~10 cycles equivalent) */
    crystal_encode_frame_bytes(tmp, sizeof(tmp), slot);

    g_rec.total_frames++;
    g_rec.frames_in_epoch++;

    if (g_rec.frames_in_epoch >= CRYSTAL_EPOCH_BATCH_SIZE) {
        rc = flush_current_epoch_locked(false);
    }

    crystal_port_exit_critical();
    return rc;
}

int crystal_record_frame(
    crystal_event_type_t event_type,
    uint32_t pc,
    uint32_t sp,
    const void *payload,
    uint16_t payload_len
) {
    uint32_t r0_preview = 0u;
    uint8_t default_flags = CRYSTAL_CPU_IRQ_ENABLED;

    if (event_type != CRYSTAL_EVENT_INVARIANT_BREACH && event_type != CRYSTAL_EVENT_SYSTEM_PANIC) {
        default_flags |= CRYSTAL_INVARIANT_PASSED;
    }
    if (payload && payload_len >= 2u) {
        const uint8_t *p = (const uint8_t *)payload;
        r0_preview = (uint32_t)p[0] | ((uint32_t)p[1] << 8u);
        if (payload_len >= 4u) {
            r0_preview |= ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
        }
    }

    return crystal_record_frame_ex(
        event_type,
        pc,
        sp,
        r0_preview,
        0u,
        default_flags,
        payload,
        payload_len
    );
}

bool crystal_check_invariant(
    bool condition,
    uint32_t pc,
    uint32_t sp,
    const void *snapshot_data,
    uint16_t snapshot_len
) {
    if (!condition) {
        crystal_record_frame(
            CRYSTAL_EVENT_INVARIANT_BREACH,
            pc,
            sp,
            snapshot_data,
            snapshot_len
        );
        crystal_port_enter_critical();
        flush_current_epoch_locked(false);
        crystal_port_exit_critical();
        return false;
    }
    return true;
}

static int finalize_with_eof(bool is_brownout) {
    uint8_t eof_buf[CRYSTAL_EOF_TRAILER_SIZE];
    size_t used = 0u;
    const uint8_t *img;
    int rc;

    if (!g_rec.initialized) {
        return -1;
    }

    crystal_port_enter_critical();

    if (g_rec.sealed) {
        crystal_port_exit_critical();
        return 0;
    }

    rc = flush_current_epoch_locked(is_brownout);
    if (rc == 0) {
        flush_file_header();
        img = crystal_flash_image_ptr(&used);
        crystal_encode_eof_trailer(
            eof_buf,
            img,
            g_rec.flash_write_cursor,
            is_brownout ? CRYSTAL_EOF_STATUS_BROWNOUT : CRYSTAL_EOF_STATUS_NORMAL
        );
        rc = crystal_flash_write(g_rec.flash_write_cursor, eof_buf, CRYSTAL_EOF_TRAILER_SIZE);
        if (rc == 0) {
            g_rec.flash_write_cursor += CRYSTAL_EOF_TRAILER_SIZE;
            g_rec.sealed = true;
        }
    }

    crystal_port_exit_critical();
    return rc;
}

int crystal_seal_and_close(void) {
    return finalize_with_eof(false);
}

int crystal_brownout_isr_flush(void) {
    return finalize_with_eof(true);
}

size_t crystal_dump_binary(FILE *out_stream, size_t chunk_size) {
    size_t total = 0u;
    const uint8_t *img = crystal_flash_image_ptr(&total);
    size_t offset = 0u;

    if (!out_stream || total == 0u) {
        return 0u;
    }
    if (chunk_size == 0u) {
        chunk_size = 512u;
    }

    while (offset < total) {
        size_t n = total - offset;
        if (n > chunk_size) {
            n = chunk_size;
        }
        fwrite(&img[offset], 1u, n, out_stream);
        offset += n;
    }
    fflush(out_stream);
    return total;
}

int crystal_write_to_file(const char *path) {
    FILE *fp;
    size_t total = 0u;
    size_t written;

    if (!path) {
        return -1;
    }
    fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }
    written = crystal_dump_binary(fp, 512u);
    fclose(fp);
    total = crystal_flash_used_bytes();
    return (written == total && total > 0u) ? 0 : -1;
}

const uint8_t *crystal_get_flash_image(size_t *out_size) {
    return crystal_flash_image_ptr(out_size);
}

crystal_stats_t crystal_get_stats(void) {
    crystal_stats_t s;
    s.total_frames = g_rec.total_frames;
    s.total_epochs = g_rec.total_epochs;
    s.bytes_written = g_rec.flash_write_cursor;
    s.sealed = g_rec.sealed;
    s.brownout_flagged = g_rec.brownout_flagged;
    return s;
}
