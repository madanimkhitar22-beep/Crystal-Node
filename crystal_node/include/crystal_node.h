/* SPDX-License-Identifier: Apache-2.0 */
/**
 * ============================================================================
 * Crystal Node (العقد البلوري) - Binary Specification v0.1 C99 SDK
 * Deterministic Embedded Flight Recorder & Tamper-Evident Merkle Ledger
 *
 * Compatible targets:
 *   - ESP32 / ESP-IDF (define ESP_PLATFORM)
 *   - STM32 HAL Cortex-M4/M7 (define USE_HAL_DRIVER)
 *   - POSIX Host (Linux / macOS GCC/Clang for deterministic verification)
 * ============================================================================
 */
#ifndef CRYSTAL_NODE_H
#define CRYSTAL_NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CRYSTAL_MAGIC_HEADER          "CRYSTALNODE\0"
#define CRYSTAL_MAGIC_LEN             12u
#define CRYSTAL_EOF_MARKER            "CRYS_EOF"
#define CRYSTAL_EOF_LEN               8u
#define CRYSTAL_SPEC_VERSION          0x0001u

#define CRYSTAL_FILE_HEADER_SIZE      64u
#define CRYSTAL_EPOCH_HEADER_SIZE     48u
#define CRYSTAL_FRAME_HEADER_SIZE     32u
#define CRYSTAL_EOF_TRAILER_SIZE      16u

/* File Header Flags (uint32_t LE @ offset 35) */
#define CRYSTAL_FLAG_INCOMPLETE_EPOCH 0x00000001u
#define CRYSTAL_FLAG_EPOCH_SHA256     0x00000002u
#define CRYSTAL_FLAG_EVENT_SOURCING   0x00000004u
#define CRYSTAL_FLAG_PURE_BINARY      0x00000008u

#define CRYSTAL_EOF_STATUS_NORMAL     0x00000000u
#define CRYSTAL_EOF_STATUS_BROWNOUT   0xDEAD0001u

#ifndef CRYSTAL_RING_BUFFER_FRAMES
#define CRYSTAL_RING_BUFFER_FRAMES    256u
#endif

#ifndef CRYSTAL_EPOCH_BATCH_SIZE
#define CRYSTAL_EPOCH_BATCH_SIZE      64u
#endif

#ifndef CRYSTAL_MAX_PAYLOAD_BYTES
#define CRYSTAL_MAX_PAYLOAD_BYTES     32u
#endif

#ifndef CRYSTAL_FLASH_BUFFER_BYTES
#define CRYSTAL_FLASH_BUFFER_BYTES    (64u * 1024u)
#endif

typedef enum {
    CRYSTAL_TARGET_ARM_CORTEX_M4 = 1,
    CRYSTAL_TARGET_STM32         = 1,
    CRYSTAL_TARGET_ESP32         = 2,
    CRYSTAL_TARGET_RISC_V        = 3,
    CRYSTAL_TARGET_PLC           = 4
} crystal_target_arch_t;

typedef enum {
    CRYSTAL_EVENT_BOOT_INIT        = 1,
    CRYSTAL_EVENT_INTERRUPT_ISR    = 2,
    CRYSTAL_EVENT_SENSOR_ADC       = 3,
    CRYSTAL_EVENT_ACTUATOR_PWM     = 4,
    CRYSTAL_EVENT_COMM_BUS_RX      = 5,
    CRYSTAL_EVENT_COMM_BUS_TX      = 6,
    CRYSTAL_EVENT_STATE_MUTATION   = 7,
    CRYSTAL_EVENT_WATCHDOG_KICK    = 8,
    CRYSTAL_EVENT_INVARIANT_BREACH = 9,
    CRYSTAL_EVENT_SYSTEM_PANIC     = 10
} crystal_event_type_t;

/* ALU / CPU Flag Bits inside Frame Byte +25 */
#define CRYSTAL_CPU_ZERO              (1u << 0)
#define CRYSTAL_CPU_CARRY             (1u << 1)
#define CRYSTAL_CPU_NEGATIVE          (1u << 2)
#define CRYSTAL_CPU_OVERFLOW          (1u << 3)
#define CRYSTAL_CPU_IRQ_ENABLED       (1u << 4)
#define CRYSTAL_INVARIANT_PASSED      (1u << 5)

typedef struct {
    uint32_t frame_id;
    uint32_t timestamp_us;
    uint8_t  event_type;
    uint32_t pc;
    uint32_t sp;
    uint32_t r0;
    uint32_t r1;
    uint8_t  flags_bitmask;
    uint32_t crc32c;
    uint16_t payload_len;
    uint8_t  payload[CRYSTAL_MAX_PAYLOAD_BYTES];
} crystal_frame_record_t;

typedef struct {
    uint32_t epoch_index;
    uint8_t  frame_count;
    uint8_t  flags; /* Bit 0: INCOMPLETE_EPOCH */
    uint32_t start_frame_id;
    uint8_t  merkle_root[32];
    uint32_t header_crc32c;
} crystal_epoch_info_t;

typedef struct {
    uint32_t total_frames;
    uint32_t total_epochs;
    uint32_t bytes_written;
    bool     sealed;
    bool     brownout_flagged;
} crystal_stats_t;

/* ---------------- Core Recorder API ---------------- */

int crystal_init(crystal_target_arch_t arch, uint32_t clock_hz);

int crystal_record_frame(
    crystal_event_type_t event_type,
    uint32_t pc,
    uint32_t sp,
    const void *payload,
    uint16_t payload_len
);

int crystal_record_frame_ex(
    crystal_event_type_t event_type,
    uint32_t pc,
    uint32_t sp,
    uint32_t r0,
    uint32_t r1,
    uint8_t flags_bitmask,
    const void *payload,
    uint16_t payload_len
);

bool crystal_check_invariant(
    bool condition,
    uint32_t pc,
    uint32_t sp,
    const void *snapshot_data,
    uint16_t snapshot_len
);

int crystal_seal_and_close(void);
int crystal_brownout_isr_flush(void);

size_t crystal_dump_binary(FILE *out_stream, size_t chunk_size);
int crystal_write_to_file(const char *path);
const uint8_t *crystal_get_flash_image(size_t *out_size);
crystal_stats_t crystal_get_stats(void);

/* ---------------- Cryptographic Primitives ---------------- */

uint32_t crystal_crc32c(const uint8_t *data, size_t len);
uint32_t crystal_crc32c_update(uint32_t initial_crc, const uint8_t *data, size_t len);

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} crystal_sha256_ctx_t;

void crystal_sha256_init(crystal_sha256_ctx_t *ctx);
void crystal_sha256_update(crystal_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void crystal_sha256_final(crystal_sha256_ctx_t *ctx, uint8_t hash[32]);
void crystal_sha256(const uint8_t *data, size_t len, uint8_t hash[32]);

/* ---------------- Binary Encoder & Flash Writer ---------------- */

void crystal_encode_file_header(
    uint8_t out_buf[CRYSTAL_FILE_HEADER_SIZE],
    crystal_target_arch_t arch,
    uint32_t clock_mhz,
    uint64_t start_timestamp_us,
    uint32_t total_epochs,
    uint32_t total_frames,
    uint32_t flags
);

void crystal_encode_epoch_header(
    uint8_t out_buf[CRYSTAL_EPOCH_HEADER_SIZE],
    const crystal_epoch_info_t *epoch
);

size_t crystal_encode_frame_bytes(
    uint8_t *out_buf,
    size_t out_cap,
    crystal_frame_record_t *frame
);

void crystal_encode_eof_trailer(
    uint8_t out_buf[CRYSTAL_EOF_TRAILER_SIZE],
    const uint8_t *entire_image_prefix,
    size_t prefix_len,
    uint32_t eof_status
);

int crystal_flash_init(uint32_t base_offset);
int crystal_flash_write(uint32_t offset, const uint8_t *data, size_t len);
int crystal_flash_read(uint32_t offset, uint8_t *out_data, size_t len);
const uint8_t *crystal_flash_image_ptr(size_t *out_used_bytes);
size_t crystal_flash_used_bytes(void);

/* ---------------- Platform Portability Layer ---------------- */

uint64_t crystal_port_timestamp_us(void);
void crystal_port_enter_critical(void);
void crystal_port_exit_critical(void);
int crystal_port_flash_erase_region(uint32_t offset, size_t len);
int crystal_port_flash_program(uint32_t offset, const uint8_t *data, size_t len);
int crystal_port_flash_read(uint32_t offset, uint8_t *out_data, size_t len);
void crystal_port_set_clock_hz(uint32_t clock_hz);

#ifdef __cplusplus
}
#endif

#endif /* CRYSTAL_NODE_H */
