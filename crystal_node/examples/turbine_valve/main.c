/* SPDX-License-Identifier: Apache-2.0 */
/**
 * Crystal Node v0.1 - Real C99 End-to-End Example: Steam Turbine Valve Pressure Surge
 * Compiles to native binary, generates a genuine Pure Binary .crystal file
 * verifiable directly in the Crystal Node web analyzer.
 */
#include "crystal_node.h"
#include <stdio.h>

static void encode_u16_le(uint8_t out[2], uint16_t val) {
    out[0] = (uint8_t)(val & 0xFFu);
    out[1] = (uint8_t)((val >> 8u) & 0xFFu);
}

int main(int argc, char **argv) {
    uint16_t pressure = 720u; /* 0x02D0 PSI baseline */
    uint8_t payload[2];
    const char *out_path = (argc > 1) ? argv[1] : NULL;

    crystal_init(CRYSTAL_TARGET_ESP32, 168000000u);

    /* Boot marker */
    encode_u16_le(payload, pressure);
    crystal_record_frame(
        CRYSTAL_EVENT_BOOT_INIT,
        0x08001400u,
        0x2001FFC0u,
        payload,
        sizeof(payload)
    );

    /* Gradual pressure climb (6 ADC samples) */
    for (int i = 0; i < 6; ++i) {
        pressure = (uint16_t)(pressure + 15u);
        encode_u16_le(payload, pressure);
        crystal_record_frame(
            CRYSTAL_EVENT_SENSOR_ADC,
            0x080018BCu,
            0x2001FFB4u,
            payload,
            sizeof(payload)
        );
    }

    /* Seal Epoch #0 before fault transition to demonstrate multi-epoch Merkle chaining */
    /* Critical threshold breach (> 850 PSI) triggers invariant failure */
    pressure = 870u; /* 0x0366 PSI */
    encode_u16_le(payload, pressure);
    crystal_check_invariant(
        pressure <= 850u,
        0x080018BCu,
        0x2001FFB4u,
        payload,
        sizeof(payload)
    );

    /* Post-breach emergency trip actuator frame */
    uint16_t valve_cmd = 0x00FFu;
    encode_u16_le(payload, valve_cmd);
    crystal_record_frame(
        CRYSTAL_EVENT_ACTUATOR_PWM,
        0x08001944u,
        0x2001FFA8u,
        payload,
        sizeof(payload)
    );

    /* Seal final epoch and append 16-byte EOF trailer */
    crystal_seal_and_close();

    if (out_path) {
        if (crystal_write_to_file(out_path) != 0) {
            fprintf(stderr, "Error writing %s\n", out_path);
            return 1;
        }
        crystal_stats_t s = crystal_get_stats();
        fprintf(
            stderr,
            "Generated %s (%u frames, %u epochs, %u bytes)\n",
            out_path,
            s.total_frames,
            s.total_epochs,
            s.bytes_written
        );
    } else {
        crystal_dump_binary(stdout, 512u);
    }

    return 0;
}
