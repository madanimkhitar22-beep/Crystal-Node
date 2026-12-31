/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - Flash / Non-Volatile Partition Writer
 * Maintains deterministic offset accounting and delegates physical programming
 * to crystal_port_flash_* HAL primitives.
 */
#include "crystal_node.h"
#include <string.h>

static uint8_t  g_flash_image[CRYSTAL_FLASH_BUFFER_BYTES];
static uint32_t g_flash_base_offset = 0u;
static size_t   g_flash_used = 0u;

int crystal_flash_init(uint32_t base_offset) {
    g_flash_base_offset = base_offset;
    g_flash_used = 0u;
    memset(g_flash_image, 0xFF, sizeof(g_flash_image));
    return crystal_port_flash_erase_region(base_offset, CRYSTAL_FLASH_BUFFER_BYTES);
}

int crystal_flash_write(uint32_t offset, const uint8_t *data, size_t len) {
    size_t end_pos;
    int rc;

    if (!data || len == 0u) {
        return 0;
    }
    end_pos = (size_t)offset + len;
    if (end_pos > CRYSTAL_FLASH_BUFFER_BYTES) {
        return -1;
    }

    memcpy(&g_flash_image[offset], data, len);
    if (end_pos > g_flash_used) {
        g_flash_used = end_pos;
    }

    rc = crystal_port_flash_program(g_flash_base_offset + offset, data, len);
    return rc;
}

int crystal_flash_read(uint32_t offset, uint8_t *out_data, size_t len) {
    if (!out_data || ((size_t)offset + len) > CRYSTAL_FLASH_BUFFER_BYTES) {
        return -1;
    }
    memcpy(out_data, &g_flash_image[offset], len);
    return 0;
}

const uint8_t *crystal_flash_image_ptr(size_t *out_used_bytes) {
    if (out_used_bytes) {
        *out_used_bytes = g_flash_used;
    }
    return g_flash_image;
}

size_t crystal_flash_used_bytes(void) {
    return g_flash_used;
}
