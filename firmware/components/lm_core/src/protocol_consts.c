#include "protocol_consts.h"

#include <stddef.h>

/* Keep in sync with protocol_consts.h, which must be generated from or
 * checked against protocol/constants.json (see header). */
static const uint16_t k_known_types[] = {
    LM_MSG_HELLO_REQUEST,   LM_MSG_HELLO_RESPONSE, LM_MSG_PAIRING_REQUEST,
    LM_MSG_PAIRING_RESPONSE, LM_MSG_AUTH_CHALLENGE, LM_MSG_AUTH_RESPONSE,
    LM_MSG_SESSION_READY,   LM_MSG_HEARTBEAT,      LM_MSG_DEVICE_STATUS,
    LM_MSG_CONTROL_EVENT,   LM_MSG_CAPTURE_STATE,  LM_MSG_MEDIA_METADATA,
    LM_MSG_MEDIA_CHUNK,     LM_MSG_ACK,            LM_MSG_NACK,
    LM_MSG_CANCEL,          LM_MSG_ERROR,          LM_MSG_DISCONNECT,
    LM_MSG_SEALED_FRAME,    LM_MSG_PAIRING_CONFIRMATION,
    LM_MSG_PAIRING_REPEAT_REQUEST,
};

bool lm_protocol_is_known_type(uint16_t msg_type)
{
    for (size_t i = 0; i < sizeof(k_known_types) / sizeof(k_known_types[0]);
         i++) {
        if (k_known_types[i] == msg_type) {
            return true;
        }
    }
    return false;
}
