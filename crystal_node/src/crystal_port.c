/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - Platform Portability Dispatch
 */
#if !defined(ESP_PLATFORM) && !defined(USE_HAL_DRIVER)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "crystal_node.h"

static uint32_t g_port_clock_hz = 168000000u;

void crystal_port_set_clock_hz(uint32_t clock_hz) {
    g_port_clock_hz = (clock_hz > 0u) ? clock_hz : 168000000u;
}

uint32_t crystal_port_get_clock_hz(void) {
    return g_port_clock_hz;
}

#if defined(ESP_PLATFORM)
#include "../port/esp32_port.c"
#elif defined(USE_HAL_DRIVER)
#include "../port/stm32_port.c"
#else
#include "../port/posix_port.c"
#endif
