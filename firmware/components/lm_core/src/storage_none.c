#include "storage_none.h"

#include "board_config.h"

bool lm_storage_media_persistence_enabled(void)
{
    return LM_LOCAL_MEDIA_STORAGE_ENABLED != 0;
}

lm_err_t lm_storage_save_media(const uint8_t *data, size_t len)
{
    (void)data;
    (void)len;
    /* No local save path exists in Version 1, by design. */
    return LM_ERR_NOT_SUPPORTED;
}
