#ifndef LM_CRC_H
#define LM_CRC_H

#include <stddef.h>
#include <stdint.h>

/* CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320, init/xorout
 * 0xFFFFFFFF) -- the protocol frame trailer (protocol/README.md).
 * Pure logic, host-testable; byte equality with the JS codec is pinned
 * by firmware/host-tests/vectors/. CRC detects corruption only: it is
 * not a MAC and gives no authenticity. */

uint32_t lm_crc32(const uint8_t *data, size_t len);

/* Incremental update: start with LM_CRC32_INIT, feed chunks, finish with
 * lm_crc32_final. */
#define LM_CRC32_INIT 0xFFFFFFFFu
uint32_t lm_crc32_update(uint32_t crc, const uint8_t *data, size_t len);
uint32_t lm_crc32_final(uint32_t crc);

#endif /* LM_CRC_H */
