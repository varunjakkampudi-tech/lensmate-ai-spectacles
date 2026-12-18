#ifndef LM_PROTOCOL_CONSTS_H
#define LM_PROTOCOL_CONSTS_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Glasses-to-phone protocol constants (C side).
 *
 * SOURCE OF TRUTH: protocol/constants.json. The generated section below is
 * produced by scripts/generate-firmware-protocol.mjs and CI fails if it
 * drifts. Message groups map onto these types as: pairing/session/replay/
 * disconnect = hello/pairing/auth/session_ready/heartbeat/disconnect;
 * control/state = control_event/capture_state/device_status/error;
 * voice + media = media_metadata/media_chunk with media kind
 * audio/photo/video; reliability = ack/nack/cancel.
 */

/* BEGIN GENERATED PROTOCOL CONSTANTS */
/* GENERATED from protocol/constants.json by
 * scripts/generate-firmware-protocol.mjs. Do not edit by hand.
 * If this file and protocol/constants.json disagree, the JSON wins and
 * CI fails until this header is regenerated. Type codes and field
 * meanings are never reused; incompatible changes get a new version. */

#define LM_PROTOCOL_VERSION 2u
#define LM_PROTOCOL_BOOTSTRAP_VERSION 1u
#define LM_PROTOCOL_SUPPORTED_VERSION_MIN 1u
#define LM_PROTOCOL_SUPPORTED_VERSION_MAX 2u
#define LM_PROTOCOL_MAGIC 0x4C4Du /* "LM" */
#define LM_PROTOCOL_HEADER_BYTES 18u
#define LM_PROTOCOL_CRC_BYTES 4u
#define LM_PROTOCOL_FRAME_OVERHEAD_BYTES 22u

typedef enum {
    LM_MSG_HELLO_REQUEST = 1,
    LM_MSG_HELLO_RESPONSE = 2,
    LM_MSG_PAIRING_REQUEST = 3,
    LM_MSG_PAIRING_RESPONSE = 4,
    LM_MSG_AUTH_CHALLENGE = 5,
    LM_MSG_AUTH_RESPONSE = 6,
    LM_MSG_SESSION_READY = 7,
    LM_MSG_HEARTBEAT = 8,
    LM_MSG_DEVICE_STATUS = 9,
    LM_MSG_CONTROL_EVENT = 10,
    LM_MSG_CAPTURE_STATE = 11,
    LM_MSG_MEDIA_METADATA = 12,
    LM_MSG_MEDIA_CHUNK = 13,
    LM_MSG_ACK = 14,
    LM_MSG_NACK = 15,
    LM_MSG_CANCEL = 16,
    LM_MSG_ERROR = 17,
    LM_MSG_DISCONNECT = 18,
    LM_MSG_SEALED_FRAME = 19,
    LM_MSG_PAIRING_CONFIRMATION = 20,
    LM_MSG_PAIRING_REPEAT_REQUEST = 21
} lm_msg_type_t;

enum {
    LM_PROTOCOL_FLAG_ACK_REQUESTED = 1,
    LM_PROTOCOL_FLAG_RETRANSMIT = 2
};

#define LM_PROTOCOL_MAX_CHUNK_DATA_BYTES 8192u
#define LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER 8192u
#define LM_PROTOCOL_MAX_CONTROL_PAYLOAD_BYTES 4096u
#define LM_PROTOCOL_MAX_DURATION_MS 600000u
#define LM_PROTOCOL_MAX_FRAME_BYTES 16384u
#define LM_PROTOCOL_MAX_MEDIA_BYTES 67108864u
#define LM_PROTOCOL_MAX_AUDIO_BYTES 16777216u
#define LM_PROTOCOL_MAX_PHOTO_BYTES 33554432u
#define LM_PROTOCOL_MAX_VIDEO_BYTES 67108864u
#define LM_PROTOCOL_MAX_RESUME_BITMAP_BYTES 1024u
#define LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES 16346u
#define LM_PROTOCOL_MIN_SEALED_PLAINTEXT_BYTES 23u
#define LM_PROTOCOL_SEALED_FRAME_OVERHEAD_BYTES 38u

/* Session crypto sizes (protocol v2 sealed_frame envelope). Algorithms:
 * identity ed25519, ephemeral x25519,
 * AEAD aes-256-gcm. */
#define LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES 32u
#define LM_PROTOCOL_SIGNATURE_BYTES 64u
#define LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES 32u
#define LM_PROTOCOL_AUTH_NONCE_BYTES 32u
#define LM_PROTOCOL_FINGERPRINT_BYTES 32u
#define LM_PROTOCOL_SESSION_KEY_BYTES 32u
#define LM_PROTOCOL_GCM_NONCE_BYTES 12u
#define LM_PROTOCOL_GCM_TAG_BYTES 16u
#define LM_PROTOCOL_MAX_SESSION_FRAMES_PER_DIRECTION 1048576u

/* Pairing-confirmation attempt binding: attemptDigestHex is SHA-256
 * over the domain-separated input defined in protocol/schema.json;
 * the 8-digit code itself is never sent. */
#define LM_PROTOCOL_PAIRING_CONFIRMATION_DOMAIN "lensmate-pairing-confirmation-v1"
#define LM_PROTOCOL_PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES 32u
#define LM_PROTOCOL_PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS 1000u
#define LM_PROTOCOL_PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS 60000u

/* D3 repeat-code request: requestDigestHex is SHA-256 over the
 * domain-separated input defined in protocol/schema.json; the
 * glasses replay the digits only on the private glasses speaker.
 * At most maxRequestsPerAttempt repeats, rate-bounded, inside the
 * live pairing window; the code itself is never sent. */
#define LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN "lensmate-pairing-repeat-request-v1"
#define LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DIGEST_BYTES 32u
#define LM_PROTOCOL_PAIRING_REPEAT_MIN_EXPIRES_IN_MS 1000u
#define LM_PROTOCOL_PAIRING_REPEAT_MAX_EXPIRES_IN_MS 60000u
#define LM_PROTOCOL_PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT 2u
#define LM_PROTOCOL_PAIRING_REPEAT_MIN_INTERVAL_MS 1000u

/* Media caps carried on the wire in hello/pairing (mediaCaps).
 * Bounds/floors live in lm_media_negotiation; these are the wire
 * shape constants shared with protocol/schema.json. */
#define LM_PROTOCOL_MEDIA_CAPS_VERSION 1u
#define LM_PROTOCOL_MEDIA_CAPS_MAX_OFFERS_PER_KIND 4u
#define LM_PROTOCOL_MEDIA_CAPS_AUDIO_SAMPLE_RATE_HZ 16000u
#define LM_PROTOCOL_MEDIA_CAPS_AUDIO_CHANNELS 1u
#define LM_PROTOCOL_MEDIA_CAPS_PCM_BITS_PER_SAMPLE 16u

#define LM_PROTOCOL_BOOTSTRAP_COUNT 6u
static const lm_msg_type_t LM_PROTOCOL_BOOTSTRAP_TYPES[6] = {
    LM_MSG_HELLO_REQUEST, LM_MSG_HELLO_RESPONSE, LM_MSG_PAIRING_REQUEST, LM_MSG_PAIRING_RESPONSE, LM_MSG_PAIRING_CONFIRMATION, LM_MSG_PAIRING_REPEAT_REQUEST
};

#define LM_PROTOCOL_AUTH_COUNT 2u
static const lm_msg_type_t LM_PROTOCOL_AUTH_TYPES[2] = {
    LM_MSG_AUTH_CHALLENGE, LM_MSG_AUTH_RESPONSE
};

#define LM_PROTOCOL_PRE_SESSION_COUNT 8u
static const lm_msg_type_t LM_PROTOCOL_PRE_SESSION_TYPES[8] = {
    LM_MSG_HELLO_REQUEST, LM_MSG_HELLO_RESPONSE, LM_MSG_PAIRING_REQUEST, LM_MSG_PAIRING_RESPONSE, LM_MSG_PAIRING_CONFIRMATION, LM_MSG_PAIRING_REPEAT_REQUEST, LM_MSG_ERROR, LM_MSG_DISCONNECT
};

#define LM_PROTOCOL_BINARY_PAYLOAD_COUNT 2u
static const lm_msg_type_t LM_PROTOCOL_BINARY_PAYLOAD_TYPES[2] = {
    LM_MSG_MEDIA_CHUNK, LM_MSG_SEALED_FRAME
};

#define LM_PROTOCOL_SEALED_INNER_COUNT 12u
static const lm_msg_type_t LM_PROTOCOL_SEALED_INNER_TYPES[12] = {
    LM_MSG_SESSION_READY, LM_MSG_HEARTBEAT, LM_MSG_DEVICE_STATUS, LM_MSG_CONTROL_EVENT, LM_MSG_CAPTURE_STATE, LM_MSG_MEDIA_METADATA, LM_MSG_MEDIA_CHUNK, LM_MSG_ACK, LM_MSG_NACK, LM_MSG_CANCEL, LM_MSG_ERROR, LM_MSG_DISCONNECT
};
/* END GENERATED PROTOCOL CONSTANTS */

/* Firmware-local policy limits (not wire constants): bounded recording
 * and playback regardless of what a peer asks for.
 * TODO(bench): tune with measured quality/latency/heat. */
#define LM_LOCAL_MAX_QUESTION_SECONDS 30u
#define LM_LOCAL_MAX_ANSWER_SECONDS 60u
#define LM_LOCAL_MAX_VIDEO_SECONDS 60u
#define LM_LOCAL_MAX_RETRIES 3u

/* True if the value is one of the message types above. */
bool lm_protocol_is_known_type(uint16_t msg_type);

#endif /* LM_PROTOCOL_CONSTS_H */
