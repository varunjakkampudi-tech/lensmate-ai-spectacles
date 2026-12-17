#ifndef LM_CHUNK_H
#define LM_CHUNK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Chunk planner for bounded media/voice transfer: pure logic.
 * Splits total_bytes into chunk_size pieces (last may be short) so the
 * sender, receiver, retry logic, and host tests agree on offsets.
 * TODO: reconcile chunk size / indexing / resume semantics with protocol/. */

typedef struct {
    size_t total_bytes;
    size_t chunk_size;
    size_t chunk_count;
} lm_chunk_plan_t;

/* False on zero chunk size. Zero total bytes is a valid empty plan. */
bool lm_chunk_plan_init(lm_chunk_plan_t *plan, size_t total_bytes,
                        size_t chunk_size);

/* Offset/length of chunk index. False if index is out of range. */
bool lm_chunk_plan_get(const lm_chunk_plan_t *plan, size_t index,
                       size_t *offset_out, size_t *len_out);

#endif /* LM_CHUNK_H */
