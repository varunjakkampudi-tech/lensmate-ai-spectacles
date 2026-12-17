#ifndef LM_ERR_H
#define LM_ERR_H

/* Shared error codes for LensMate firmware modules. Fail-closed: any
 * non-LM_OK result means the requested capture/record/playback did not start. */
typedef enum {
    LM_OK = 0,
    LM_ERR_INVALID = -1,       /* bad argument / bad state for the request */
    LM_ERR_MUTED = -2,         /* physical mic mute is on; refuse to record */
    LM_ERR_LOW_BATTERY = -3,   /* battery level forbids this operation */
    LM_ERR_DISCONNECTED = -4,  /* no authenticated phone link */
    LM_ERR_OVERHEATED = -5,    /* thermal placeholder input is asserted */
    LM_ERR_NOT_SUPPORTED = -6, /* not implemented / no hardware path yet */
    LM_ERR_HW = -7,            /* underlying driver reported a failure */
    LM_ERR_AUTH_FAILED = -8,   /* tag/signature verification failed */
    LM_ERR_NOT_FOUND = -9,     /* stored record/key absent (not an error
                                  for first-boot identity load) */
    LM_ERR_CORRUPT = -10       /* stored record failed integrity/shape
                                  checks; fail closed, never repair */
} lm_err_t;

#endif /* LM_ERR_H */
