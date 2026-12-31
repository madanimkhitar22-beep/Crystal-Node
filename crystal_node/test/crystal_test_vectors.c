/**
 * Crystal Node v0.1 - Known Cryptographic & Binary Test Vectors
 */
#include "crystal_node.h"
#include <stdio.h>
#include <string.h>

int crystal_run_test_vectors(void) {
    /* 1. Castagnoli CRC32C Standard Test Vector: "123456789" -> 0xE3069283 */
    const uint8_t vec_crc[] = "123456789";
    uint32_t crc = crystal_crc32c(vec_crc, 9u);
    if (crc != 0xE3069283u) {
        fprintf(stderr, "[FAIL] CRC32C('123456789') expected 0xE3069283, got 0x%08X\n", crc);
        return -1;
    }

    /* 2. FIPS 180-4 SHA-256 Empty Input Vector */
    static const uint8_t expected_empty[32] = {
        0xe3u, 0xb0u, 0xc4u, 0x42u, 0x98u, 0xfcu, 0x1cu, 0x14u,
        0x9au, 0xfbu, 0xf4u, 0xc8u, 0x99u, 0x6fu, 0xb9u, 0x24u,
        0x27u, 0xaeu, 0x41u, 0xe4u, 0x64u, 0x9bu, 0x93u, 0x4cu,
        0xa4u, 0x95u, 0x99u, 0x1bu, 0x78u, 0x52u, 0xb8u, 0x55u
    };
    uint8_t digest[32];
    crystal_sha256((const uint8_t *)"", 0u, digest);
    if (memcmp(digest, expected_empty, 32u) != 0) {
        fprintf(stderr, "[FAIL] SHA-256('') mismatch\n");
        return -1;
    }

    /* 3. FIPS 180-4 SHA-256("abc") Vector */
    static const uint8_t expected_abc[32] = {
        0xbau, 0x78u, 0x16u, 0xbfu, 0x8fu, 0x01u, 0xcfu, 0xeau,
        0x41u, 0x41u, 0x40u, 0xdeu, 0x5du, 0xaeu, 0x22u, 0x23u,
        0xb0u, 0x03u, 0x61u, 0xa3u, 0x96u, 0x17u, 0x7au, 0x9cu,
        0xb4u, 0x10u, 0xffu, 0x61u, 0xf2u, 0x00u, 0x15u, 0xadu
    };
    crystal_sha256((const uint8_t *)"abc", 3u, digest);
    if (memcmp(digest, expected_abc, 32u) != 0) {
        fprintf(stderr, "[FAIL] SHA-256('abc') mismatch\n");
        return -1;
    }

    printf("[PASS] Crystal Node cryptographic test vectors (CRC32C + SHA-256)\n");
    return 0;
}
