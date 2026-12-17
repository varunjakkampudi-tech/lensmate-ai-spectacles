#ifndef LM_STORAGE_NONE_H
#define LM_STORAGE_NONE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lm_err.h"

/*
 * Deliberate absence of local media storage. Unsaved media lives only in
 * RAM until the phone acknowledges it; saved media belongs in encrypted
 * phone storage. The microSD slot is unused in Version 1 because an
 * unencrypted card in the glasses would weaken the privacy design
 * (hardware/bom.md). If a measured video-buffer need ever justifies local
 * storage, it needs encryption + retention rules designed first.
 */

bool lm_storage_media_persistence_enabled(void); /* always false in v1 */

/* Always LM_ERR_NOT_SUPPORTED: there is no local save path to call. */
lm_err_t lm_storage_save_media(const uint8_t *data, size_t len);

#endif /* LM_STORAGE_NONE_H */
