/**
 * Crystal Node v0.1 - Host Verification Test Suite (GCC / POSIX)
 */
#include "crystal_node.h"
#include <stdio.h>
#include <string.h>

extern int crystal_run_test_vectors(void);

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) |
           ((uint32_t)p[3] << 24u);
}

int main(void) {
    crystal_stats_t stats;
    const uint8_t *img;
    size_t img_len = 0u;
    uint32_t flags, epochs, frames, eof_status;

    if (crystal_run_test_vectors() != 0) {
        return 1;
    }

    /* Test 1: Normal recording + seal */
    crystal_init(CRYSTAL_TARGET_ESP32, 168000000u);
    for (uint16_t p = 720u; p <= 810u; p += 15u) {
        uint8_t le_p[2] = { (uint8_t)(p & 0xFFu), (uint8_t)((p >> 8u) & 0xFFu) };
        if (crystal_record_frame(CRYSTAL_EVENT_SENSOR_ADC, 0x080018BCu, 0x2001FFB4u, le_p, 2u) != 0) {
            fprintf(stderr, "[FAIL] crystal_record_frame returned error\n");
            return 1;
        }
    }
    crystal_seal_and_close();

    stats = crystal_get_stats();
    img = crystal_get_flash_image(&img_len);
    if (!img || img_len < CRYSTAL_FILE_HEADER_SIZE + CRYSTAL_EOF_TRAILER_SIZE) {
        fprintf(stderr, "[FAIL] Flash image too small: %zu\n", img_len);
        return 1;
    }
    if (memcmp(img, "CRYSTALNODE\0", 12u) != 0) {
        fprintf(stderr, "[FAIL] File header magic mismatch\n");
        return 1;
    }

    epochs = read_u32_le(&img[27]);
    frames = read_u32_le(&img[31]);
    flags  = read_u32_le(&img[35]);
    eof_status = read_u32_le(&img[img_len - 8u]);

    if (frames != 7u || epochs != 1u || (flags & CRYSTAL_FLAG_PURE_BINARY) == 0u || eof_status != CRYSTAL_EOF_STATUS_NORMAL) {
        fprintf(stderr, "[FAIL] Unexpected header metadata: epochs=%u frames=%u flags=0x%X eof=0x%X\n",
                epochs, frames, flags, eof_status);
        return 1;
    }
    printf("[PASS] Normal sealing verified (%u frames, %u epoch, %zu bytes, stats=%u)\n",
           frames, epochs, img_len, stats.bytes_written);

    /* Test 2: Brownout ISR Flush sets INCOMPLETE_EPOCH */
    crystal_init(CRYSTAL_TARGET_STM32, 168000000u);
    {
        uint16_t val = 870u;
        uint8_t le_v[2] = { (uint8_t)(val & 0xFFu), (uint8_t)((val >> 8u) & 0xFFu) };
        crystal_record_frame(CRYSTAL_EVENT_INVARIANT_BREACH, 0x08001A20u, 0x2001FFA0u, le_v, 2u);
        crystal_brownout_isr_flush();
    }

    img = crystal_get_flash_image(&img_len);
    flags = read_u32_le(&img[35]);
    eof_status = read_u32_le(&img[img_len - 8u]);
    if ((flags & CRYSTAL_FLAG_INCOMPLETE_EPOCH) == 0u || eof_status != CRYSTAL_EOF_STATUS_BROWNOUT) {
        fprintf(stderr, "[FAIL] Brownout INCOMPLETE_EPOCH flag missing\n");
        return 1;
    }
    printf("[PASS] Brownout INCOMPLETE_EPOCH flush verified (EOF=0x%08X)\n", eof_status);
    return 0;
}
