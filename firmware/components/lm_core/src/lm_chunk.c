#include "lm_chunk.h"

bool lm_chunk_plan_init(lm_chunk_plan_t *plan, size_t total_bytes,
                        size_t chunk_size)
{
    if (plan == NULL || chunk_size == 0) {
        return false;
    }
    plan->total_bytes = total_bytes;
    plan->chunk_size = chunk_size;
    plan->chunk_count =
        total_bytes == 0 ? 0 : (total_bytes + chunk_size - 1) / chunk_size;
    return true;
}

bool lm_chunk_plan_get(const lm_chunk_plan_t *plan, size_t index,
                       size_t *offset_out, size_t *len_out)
{
    if (plan == NULL || index >= plan->chunk_count) {
        return false;
    }
    size_t offset = index * plan->chunk_size;
    size_t remaining = plan->total_bytes - offset;
    if (offset_out != NULL) {
        *offset_out = offset;
    }
    if (len_out != NULL) {
        *len_out = remaining < plan->chunk_size ? remaining : plan->chunk_size;
    }
    return true;
}
