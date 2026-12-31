/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - STM32 HAL (ARM Cortex-M4 / Cortex-M7) Hardware Port
 */
#include "crystal_node.h"
#include <string.h>

#ifdef USE_HAL_DRIVER
#include "main.h"

extern uint32_t crystal_port_get_clock_hz(void);
static uint32_t g_primask_saved = 0u;

uint64_t crystal_port_timestamp_us(void) {
    uint32_t cycles_per_us = crystal_port_get_clock_hz() / 1000000u;
    if (cycles_per_us == 0u) {
        cycles_per_us = 1u;
    }
    return (uint64_t)(DWT->CYCCNT / cycles_per_us);
}

void crystal_port_enter_critical(void) {
    g_primask_saved = __get_PRIMASK();
    __disable_irq();
}

void crystal_port_exit_critical(void) {
    __set_PRIMASK(g_primask_saved);
}

int crystal_port_flash_erase_region(uint32_t offset, size_t len) {
    (void)offset;
    (void)len;
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0u;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    return 0;
}

int crystal_port_flash_program(uint32_t offset, const uint8_t *data, size_t len) {
    HAL_FLASH_Unlock();
    for (size_t i = 0u; i + 4u <= len; i += 4u) {
        uint32_t word = (uint32_t)data[i] |
                        ((uint32_t)data[i + 1u] << 8u) |
                        ((uint32_t)data[i + 2u] << 16u) |
                        ((uint32_t)data[i + 3u] << 24u);
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, offset + (uint32_t)i, word) != HAL_OK) {
            HAL_FLASH_Lock();
            return -1;
        }
    }
    HAL_FLASH_Lock();
    return 0;
}

int crystal_port_flash_read(uint32_t offset, uint8_t *out_data, size_t len) {
    memcpy(out_data, (const void *)(uintptr_t)offset, len);
    return 0;
}
#endif /* USE_HAL_DRIVER */
