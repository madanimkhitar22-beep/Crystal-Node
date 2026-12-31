/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - POSIX Host Port (Linux / macOS GCC / Clang)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "crystal_node.h"
#include <string.h>
#include <time.h>

static uint8_t g_host_flash_backing[CRYSTAL_FLASH_BUFFER_BYTES];
static uint64_t g_start_ns = 0u;
static bool g_clock_initialized = false;
static volatile int g_critical_depth = 0;

uint64_t crystal_port_timestamp_us(void) {
    struct timespec ts;
    uint64_t now_ns;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    now_ns = ((uint64_t)ts.tv_sec * 1000000000ull) + (uint64_t)ts.tv_nsec;
    if (!g_clock_initialized) {
        g_start_ns = now_ns;
        g_clock_initialized = true;
    }
    return (now_ns - g_start_ns) / 1000ull;
}

void crystal_port_enter_critical(void) {
    g_critical_depth++;
}

void crystal_port_exit_critical(void) {
    if (g_critical_depth > 0) {
        g_critical_depth--;
    }
}

int crystal_port_flash_erase_region(uint32_t offset, size_t len) {
    (void)offset;
    if (len > sizeof(g_host_flash_backing)) {
        len = sizeof(g_host_flash_backing);
    }
    memset(g_host_flash_backing, 0xFF, len);
    g_clock_initialized = false;
    return 0;
}

int crystal_port_flash_program(uint32_t offset, const uint8_t *data, size_t len) {
    if ((size_t)offset + len > sizeof(g_host_flash_backing)) {
        return -1;
    }
    memcpy(&g_host_flash_backing[offset], data, len);
    return 0;
}

int crystal_port_flash_read(uint32_t offset, uint8_t *out_data, size_t len) {
    if ((size_t)offset + len > sizeof(g_host_flash_backing)) {
        return -1;
    }
    memcpy(out_data, &g_host_flash_backing[offset], len);
    return 0;
}
