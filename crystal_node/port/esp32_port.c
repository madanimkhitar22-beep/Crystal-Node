/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - ESP32 / ESP-IDF (FreeRTOS) Hardware Port
 */
#include "crystal_node.h"

#ifdef ESP_PLATFORM
#include "esp_timer.h"
#include "esp_partition.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static portMUX_TYPE g_crystal_spinlock = portMUX_INITIALIZER_UNLOCKED;
static const esp_partition_t *g_crystal_part = NULL;

uint64_t crystal_port_timestamp_us(void) {
    return (uint64_t)esp_timer_get_time();
}

void crystal_port_enter_critical(void) {
    portENTER_CRITICAL(&g_crystal_spinlock);
}

void crystal_port_exit_critical(void) {
    portEXIT_CRITICAL(&g_crystal_spinlock);
}

int crystal_port_flash_erase_region(uint32_t offset, size_t len) {
    (void)offset;
    g_crystal_part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "crystal_log"
    );
    if (!g_crystal_part) {
        return -1;
    }
    size_t erase_sz = (len + 4095u) & ~((size_t)4095u);
    return (esp_partition_erase_range(g_crystal_part, 0, erase_sz) == ESP_OK) ? 0 : -1;
}

int crystal_port_flash_program(uint32_t offset, const uint8_t *data, size_t len) {
    if (!g_crystal_part) {
        return 0;
    }
    return (esp_partition_write(g_crystal_part, offset, data, len) == ESP_OK) ? 0 : -1;
}

int crystal_port_flash_read(uint32_t offset, uint8_t *out_data, size_t len) {
    if (!g_crystal_part) {
        return -1;
    }
    return (esp_partition_read(g_crystal_part, offset, out_data, len) == ESP_OK) ? 0 : -1;
}
#endif /* ESP_PLATFORM */
