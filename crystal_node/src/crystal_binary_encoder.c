/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - Little-Endian Pure Binary Encoder
 * Zero-padding, strict alignment-independent serialization matching .crystal v0.1 spec.
 */
#include "crystal_node.h"
#include <string.h>

static void put_u16_le(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static void put_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void put_u64_le(uint8_t *dst, uint64_t v) {
    size_t i;
    for (i = 0u; i < 8u; ++i) {
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

void crystal_encode_file_header(
    uint8_t out_buf[CRYSTAL_FILE_HEADER_SIZE],
    crystal_target_arch_t arch,
    uint32_t clock_mhz,
    uint64_t start_timestamp_us,
    uint32_t total_epochs,
    uint32_t total_frames,
    uint32_t flags
) {
    memset(out_buf, 0, CRYSTAL_FILE_HEADER_SIZE);
    memcpy(out_buf, CRYSTAL_MAGIC_HEADER, CRYSTAL_MAGIC_LEN);           /* 0..11  (12B) */
    put_u16_le(&out_buf[12], CRYSTAL_SPEC_VERSION);                     /* 12..13 (2B)  */
    out_buf[14] = (uint8_t)arch;                                        /* 14     (1B)  */
    put_u32_le(&out_buf[15], clock_mhz);                                /* 15..18 (4B)  */
    put_u64_le(&out_buf[19], start_timestamp_us);                       /* 19..26 (8B)  */
    put_u32_le(&out_buf[27], total_epochs);                             /* 27..30 (4B)  */
    put_u32_le(&out_buf[31], total_frames);                             /* 31..34 (4B)  */
    put_u32_le(&out_buf[35], flags);                                    /* 35..38 (4B)  */
}

void crystal_encode_epoch_header(
    uint8_t out_buf[CRYSTAL_EPOCH_HEADER_SIZE],
    const crystal_epoch_info_t *epoch
) {
    uint32_t hdr_crc;
    memset(out_buf, 0, CRYSTAL_EPOCH_HEADER_SIZE);
    put_u32_le(&out_buf[0], epoch->epoch_index);                        /* +0..3  (4B)  */
    out_buf[4] = epoch->frame_count;                                    /* +4     (1B)  */
    out_buf[5] = epoch->flags;                                          /* +5     (1B)  */
    put_u32_le(&out_buf[6], epoch->start_frame_id);                     /* +6..9  (4B)  */
    memcpy(&out_buf[10], epoch->merkle_root, 32u);                      /* +10..41(32B) */
    hdr_crc = crystal_crc32c(out_buf, 42u);
    put_u32_le(&out_buf[42], hdr_crc);                                  /* +42..45(4B)  */
}

size_t crystal_encode_frame_bytes(
    uint8_t *out_buf,
    size_t out_cap,
    crystal_frame_record_t *frame
) {
    size_t needed;
    uint32_t crc;

    if (!out_buf || !frame) {
        return 0u;
    }
    if (frame->payload_len > CRYSTAL_MAX_PAYLOAD_BYTES) {
        frame->payload_len = CRYSTAL_MAX_PAYLOAD_BYTES;
    }

    needed = CRYSTAL_FRAME_HEADER_SIZE + (size_t)frame->payload_len;
    if (out_cap < needed) {
        return 0u;
    }

    put_u32_le(&out_buf[0], frame->frame_id);                           /* +0..3  (4B) */
    put_u32_le(&out_buf[4], frame->timestamp_us);                       /* +4..7  (4B) */
    out_buf[8] = frame->event_type;                                     /* +8     (1B) */
    put_u32_le(&out_buf[9], frame->pc);                                 /* +9..12 (4B) */
    put_u32_le(&out_buf[13], frame->sp);                                /* +13..16(4B) */
    put_u32_le(&out_buf[17], frame->r0);                                /* +17..20(4B) */
    put_u32_le(&out_buf[21], frame->r1);                                /* +21..24(4B) */
    out_buf[25] = frame->flags_bitmask;                                 /* +25    (1B) */
    put_u32_le(&out_buf[26], 0u);                                       /* +26..29 placeholder */
    put_u16_le(&out_buf[30], frame->payload_len);                       /* +30..31(2B) */

    if (frame->payload_len > 0u) {
        memcpy(&out_buf[32], frame->payload, frame->payload_len);
    }

    crc = crystal_crc32c_update(0u, &out_buf[0], 26u);
    crc = crystal_crc32c_update(crc, &out_buf[30], 2u + (size_t)frame->payload_len);
    frame->crc32c = crc;
    put_u32_le(&out_buf[26], crc);

    return needed;
}

void crystal_encode_eof_trailer(
    uint8_t out_buf[CRYSTAL_EOF_TRAILER_SIZE],
    const uint8_t *entire_image_prefix,
    size_t prefix_len,
    uint32_t eof_status
) {
    uint32_t file_crc = 0u;
    memcpy(&out_buf[0], CRYSTAL_EOF_MARKER, CRYSTAL_EOF_LEN);           /* +0..7  (8B) */
    put_u32_le(&out_buf[8], eof_status);                                /* +8..11 (4B) */

    if (entire_image_prefix && prefix_len > 0u) {
        file_crc = crystal_crc32c_update(0u, entire_image_prefix, prefix_len);
    }
    file_crc = crystal_crc32c_update(file_crc, out_buf, 12u);
    put_u32_le(&out_buf[12], file_crc);                                 /* +12..15(4B) */
}
