/*
 * Host tests for the per-type JSON field-validation layer
 * (lm_json_validate.c), which mirrors the VALIDATORS in
 * protocol/src/codec.mjs and the payload $defs in protocol/schema.json.
 *
 * Covers: one or more valid payloads per JSON control type (plus every
 * JS-generated frame vector payload), unknown/missing fields, wrong
 * JSON types, numeric/string/enum/array bounds, constant fields,
 * cross-field rules, structural failures (malformed JSON, duplicate
 * and escaped-duplicate keys, invalid UTF-8, oversize, non-object top
 * level, binary types), exact-decimal number spellings, and a
 * deterministic mutation fuzz over the valid seeds (fixed PRNG seed:
 * failures reproduce byte-for-byte).
 */
#include <stdio.h>
#include <string.h>

#include "lm_json_validate.h"
#include "test_json_validate.h"
#include "vectors/protocol_vectors.h"

static int g_checks = 0;
static int g_failures = 0;
static long g_fuzz_iterations = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            g_failures++;                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        }                                                                  \
    } while (0)

/* Lowercase hex runs of exact length, and a lone backslash for
 * building JSON escape spellings inside C string literals. */
#define H16 "0123456789abcdef"
#define H64 H16 H16 H16 H16
#define H128 H64 H64
#define H64_11 "1111111111111111" "1111111111111111" "1111111111111111" "1111111111111111"
#define H64_22 "2222222222222222" "2222222222222222" "2222222222222222" "2222222222222222"
#define H64_33 "3333333333333333" "3333333333333333" "3333333333333333" "3333333333333333"
#define H64_44 "4444444444444444" "4444444444444444" "4444444444444444" "4444444444444444"
#define H64_55 "5555555555555555" "5555555555555555" "5555555555555555" "5555555555555555"
#define BS "\\"
/* Valid wire mediaCaps suffix for hello/pairing payloads. */
#define CAPS                                                              \
    ",\"mediaCaps\":{\"version\":1,\"photo\":[{\"codec\":\"jpeg\"," \
    "\"maxWidth\":1920,\"maxHeight\":1440,\"maxBytes\":2097152}],"    \
    "\"audio\":[{\"codec\":\"opus\",\"sampleRateHz\":16000,"          \
    "\"channels\":1,\"bitrateBps\":24000}]}"

typedef struct {
    lm_msg_type_t type;
    const char *json;
} valid_case_t;

typedef struct {
    lm_msg_type_t type;
    const char *json;
    lm_codec_err_t err;
    const char *field; /* NULL: field_out must stay NULL */
} invalid_case_t;

static void check_valid(lm_msg_type_t type, const char *json)
{
    const char *field = "sentinel";
    lm_codec_err_t err = lm_json_validate_payload(
        type, (const uint8_t *)json, strlen(json), &field);
    g_checks++;
    if (err != LM_CODEC_OK || field != NULL) {
        g_failures++;
        printf("FAIL valid type=%d err=%s field=%s json=%s\n", (int)type,
               lm_codec_err_name(err), field != NULL ? field : "-",
               json);
    }
}

static void check_invalid(const invalid_case_t *c)
{
    const char *field = "sentinel";
    lm_codec_err_t err = lm_json_validate_payload(
        c->type, (const uint8_t *)c->json, strlen(c->json), &field);
    g_checks++;
    bool field_ok = c->field == NULL
                        ? field == NULL
                        : field != NULL && strcmp(field, c->field) == 0;
    if (err != c->err || !field_ok) {
        g_failures++;
        printf("FAIL invalid type=%d err=%s (want %s) field=%s "
               "(want %s) json=%s\n",
               (int)c->type, lm_codec_err_name(err),
               lm_codec_err_name(c->err), field != NULL ? field : "-",
               c->field != NULL ? c->field : "-", c->json);
    }
}

/* Valid payloads: every JSON control type, conditional variants, and
 * boundary values. Also the mutation-fuzz seeds. */
static const valid_case_t VALID_CASES[] = {
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[\"photo\",\"audio_request\"],"
     "\"firmwareVersion\":\"0.1.0\",\"hardwareRevision\":\"bench-1\"" CAPS "}"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"A._-bcdef\",\"supportedVersions\":[2],"
     "\"capabilities\":[],\"firmwareVersion\":\"10.20.30+build-1\","
     "\"hardwareRevision\":\"r\"" CAPS "}"},
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[\"photo\"],\"pairingRequired\":true,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192" CAPS "}"},
    {LM_MSG_HELLO_RESPONSE, /* chunk exactly fits the sealed frame */
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":1024,\"maxChunkBytes\":956" CAPS "}"},
    {LM_MSG_PAIRING_REQUEST,
     "{\"deviceId\":\"device-0001\",\"publicKeyHex\":\"" H64 "\","
     "\"fingerprintHex\":\"" H64 "\",\"keyAlgorithm\":\"ed25519\","
     "\"pairingMethod\":\"numeric_comparison\","
     "\"requestedCapabilities\":[\"photo\"]" CAPS "}"},
    {LM_MSG_PAIRING_REQUEST,
     "{\"deviceId\":\"device-0001\",\"publicKeyHex\":\"" H128 H128 "\","
     "\"fingerprintHex\":\"" H64
     "\",\"keyAlgorithm\":\"ecdsa_p256_sha256\","
     "\"pairingMethod\":\"qr_code\",\"requestedCapabilities\":[]" CAPS "}"},
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":true,\"sessionId\":4294967295,"
     "\"phonePublicKeyHex\":\"" H64 "\",\"phoneFingerprintHex\":\"" H64
     "\",\"keyAlgorithm\":\"ed25519\"" CAPS "}"},
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":false,\"sessionId\":0,\"reason\":\"user_rejected\"}"},
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":true,\"sessionId\":424242,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"attemptDigestHex\":\"" H64_55 "\"}"},
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":false,\"sessionId\":1,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":1000,\"attemptDigestHex\":\"" H64_55 "\"}"},
    {LM_MSG_PAIRING_REPEAT_REQUEST,
     "{\"sessionId\":424242,\"requestId\":1,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"requestDigestHex\":\"" H64_55 "\"}"},
    {LM_MSG_AUTH_CHALLENGE,
     "{\"challengeId\":1,\"nonceHex\":\"" H64
     "\",\"expiresInMs\":1000,\"keyAlgorithm\":\"ed25519\","
     "\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"x25519\"}"},
    {LM_MSG_AUTH_RESPONSE,
     "{\"challengeId\":4294967295,\"signatureHex\":\"" H128
     "\",\"keyAlgorithm\":\"ed25519\",\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"x25519\"}"},
    {LM_MSG_SESSION_READY,
     "{\"heartbeatIntervalMs\":60000,\"maxFrameBytes\":16384,"
     "\"maxChunkBytes\":8192,"
     "\"authMethod\":\"signed_ephemeral_x25519\"}"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":0}"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":315576000000}"},
    {LM_MSG_HEARTBEAT, " { \"uptimeMs\" : 1.0 } "},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1e2}"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":-0}"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":0,\"charging\":false,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":1099511627776}"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":100,\"charging\":true,"
     "\"muteState\":\"unmuted\",\"captureState\":\"recording_video\","
     "\"storageFreeBytes\":0,\"temperatureCelsius\":-20,"
     "\"lastErrorCode\":\"busy\"}"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"error\",\"storageFreeBytes\":1,"
     "\"temperatureCelsius\":79.999}"},
    {LM_MSG_CONTROL_EVENT,
     "{\"event\":\"ask\",\"requestId\":1,\"uptimeMs\":42}"},
    {LM_MSG_CONTROL_EVENT,
     "{\"event\":\"stop_speech\",\"requestId\":4294967295,"
     "\"uptimeMs\":0}"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"idle\",\"requestId\":0,\"muteState\":\"muted\"}"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"capturing_photo\",\"requestId\":7,"
     "\"muteState\":\"unmuted\",\"mediaKind\":\"photo\","
     "\"startedAtUptimeMs\":100}"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"error\",\"requestId\":0,\"muteState\":\"muted\"}"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"playing_answer\",\"requestId\":7,"
     "\"muteState\":\"muted\"}"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"photo\","
     "\"mimeType\":\"image/jpeg\",\"totalBytes\":33554432,"
     "\"chunkSize\":8192,\"chunkCount\":4096,\"sha256Hex\":\"" H64
     "\",\"width\":10000,\"height\":10000,"
     "\"capturedAtEpochMs\":4102444800000}"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"video\","
     "\"mimeType\":\"video/mp4\",\"totalBytes\":67108864,"
     "\"chunkSize\":8192,\"chunkCount\":8192,\"sha256Hex\":\"" H64
     "\",\"width\":16,\"height\":16,\"durationMs\":600000}"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"audio\","
     "\"mimeType\":\"audio/opus\",\"totalBytes\":16777216,"
     "\"chunkSize\":8192,\"chunkCount\":2048,\"sha256Hex\":\"" H64
     "\",\"durationMs\":1}"},
    {LM_MSG_MEDIA_METADATA, /* last chunk is a 1-byte remainder */
     "{\"transferId\":9,\"requestId\":9,\"kind\":\"audio\","
     "\"mimeType\":\"audio/wav\",\"totalBytes\":8193,\"chunkSize\":8192,"
     "\"chunkCount\":2,\"sha256Hex\":\"" H64 "\",\"durationMs\":1000}"},
    {LM_MSG_ACK, "{\"ackedSequence\":1,\"status\":\"ok\"}"},
    {LM_MSG_ACK,
     "{\"ackedSequence\":1,\"status\":\"complete\",\"transferId\":3,"
     "\"nextExpectedChunk\":8192,\"receivedBitmapHex\":\"0b02\"}"},
    {LM_MSG_NACK, "{\"nackedSequence\":1,\"reason\":\"busy\"}"},
    {LM_MSG_NACK,
     "{\"nackedSequence\":1,\"reason\":\"missing_chunk\","
     "\"transferId\":3,\"nextExpectedChunk\":0,"
     "\"missingChunks\":[0,2,8191],\"retryAfterMs\":60000}"},
    {LM_MSG_CANCEL,
     "{\"target\":\"transfer\",\"reason\":\"user_cancelled\","
     "\"transferId\":3}"},
    {LM_MSG_CANCEL,
     "{\"target\":\"capture\",\"reason\":\"muted\",\"requestId\":3}"},
    {LM_MSG_CANCEL, "{\"target\":\"session\",\"reason\":\"disconnect\"}"},
    {LM_MSG_ERROR,
     "{\"code\":\"unsupported_version\",\"message\":\"no v2\","
     "\"retryable\":false,\"relatedSequence\":1}"},
    {LM_MSG_ERROR,
     "{\"code\":\"busy\",\"message\":\"try again\",\"retryable\":true}"},
    /* Escaped enum spelling and escaped key decode to the same value. */
    {LM_MSG_ERROR,
     "{\"code\":\"bus" BS "u0079\",\"message\":\"x\","
     "\"retryable\":true}"},
    {LM_MSG_HEARTBEAT, "{\"" BS "u0075ptimeMs\":5}"},
    {LM_MSG_DISCONNECT,
     "{\"reason\":\"user_requested\",\"willReconnect\":false}"},
    {LM_MSG_DISCONNECT,
     "{\"reason\":\"transport_lost\",\"willReconnect\":true,"
     "\"retryAfterMs\":3600000}"},
};

#define V LM_CODEC_ERR_VALIDATION
#define IJ LM_CODEC_ERR_INVALID_JSON

static const invalid_case_t INVALID_CASES[] = {
    /* Unknown / missing / duplicate / structural. */
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1,\"extra\":2}", V, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1,\"captureLight\":true}", V, NULL},
    {LM_MSG_HEARTBEAT, "{}", V, "uptimeMs"},
    {LM_MSG_HELLO_REQUEST, "{\"deviceId\":\"device-0001\"}", V,
     "supportedVersions"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1,\"uptimeMs\":2}", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1,\"" BS "u0075ptimeMs\":2}", IJ,
     NULL},
    {LM_MSG_HEARTBEAT, "", IJ, NULL},
    {LM_MSG_HEARTBEAT, "   ", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1} garbage", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1,}", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":01}", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":+1}", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":.5}", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1.}", IJ, NULL},
    {LM_MSG_HEARTBEAT, "{'uptimeMs':1}", IJ, NULL},
    {LM_MSG_HEARTBEAT, "[]", V, NULL},
    {LM_MSG_HEARTBEAT, "\"heartbeat\"", V, NULL},
    {LM_MSG_HEARTBEAT, "123", V, NULL},
    {LM_MSG_HEARTBEAT, "null", V, NULL},
    {LM_MSG_HEARTBEAT, "true", V, NULL},
    /* Wrong JSON types for scalar fields. */
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":\"1\"}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":true}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":null}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":[1]}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":{\"ms\":1}}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1.5}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":-1}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":315576000001}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1e400}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":1e-999}", V, "uptimeMs"},
    {LM_MSG_HEARTBEAT, "{\"uptimeMs\":100000000000000000000}", V,
     "uptimeMs"},
    /* hello_request fields and arrays. */
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"short\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "deviceId"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"-device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "deviceId"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device 0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "deviceId"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "supportedVersions"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[2,1],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "supportedVersions"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[2,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "supportedVersions"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[0,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "supportedVersions"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[256],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "supportedVersions"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1.5,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "supportedVersions"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":\"1,2\","
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "supportedVersions"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[\"photo\",\"photo\"],"
     "\"firmwareVersion\":\"0.1.0\",\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "capabilities"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[\"Photo\"],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "capabilities"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[1],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "capabilities"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "firmwareVersion"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0-\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "firmwareVersion"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"v0.1.0\","
     "\"hardwareRevision\":\"bench-1\"" CAPS "}",
     V, "firmwareVersion"},
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"\"" CAPS "}",
     V, "hardwareRevision"},
    /* hello_response: no version 1 session fallback, negotiated fit. */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":1,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192" CAPS "}",
     V, "selectedVersion"},
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":\"2\",\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192" CAPS "}",
     V, "selectedVersion"},
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":\"no\","
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192" CAPS "}",
     V, "pairingRequired"},
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":1023,\"maxChunkBytes\":256" CAPS "}",
     V, "maxFrameBytes"},
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16385,\"maxChunkBytes\":8192" CAPS "}",
     V, "maxFrameBytes"},
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":1024,\"maxChunkBytes\":957" CAPS "}",
     V, "maxChunkBytes"}, /* 957 + 68 > 1024: chunk does not fit */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":255" CAPS "}",
     V, "maxChunkBytes"},
    /* pairing: hex shape, enums, accepted/rejected shape. */
    {LM_MSG_PAIRING_REQUEST,
     "{\"deviceId\":\"device-0001\",\"publicKeyHex\":\"" H64 "AB\","
     "\"fingerprintHex\":\"" H64 "\",\"keyAlgorithm\":\"ed25519\","
     "\"pairingMethod\":\"ble_oob\",\"requestedCapabilities\":[]" CAPS "}",
     V, "publicKeyHex"}, /* uppercase hex rejected */
    {LM_MSG_PAIRING_REQUEST,
     "{\"deviceId\":\"device-0001\",\"publicKeyHex\":\"" H64 "a\","
     "\"fingerprintHex\":\"" H64 "\",\"keyAlgorithm\":\"ed25519\","
     "\"pairingMethod\":\"ble_oob\",\"requestedCapabilities\":[]" CAPS "}",
     V, "publicKeyHex"}, /* odd length */
    {LM_MSG_PAIRING_REQUEST,
     "{\"deviceId\":\"device-0001\",\"publicKeyHex\":\"abcd\","
     "\"fingerprintHex\":\"" H64 "\",\"keyAlgorithm\":\"ed25519\","
     "\"pairingMethod\":\"ble_oob\",\"requestedCapabilities\":[]" CAPS "}",
     V, "publicKeyHex"},
    {LM_MSG_PAIRING_REQUEST,
     "{\"deviceId\":\"device-0001\",\"publicKeyHex\":\"" H64 "\","
     "\"fingerprintHex\":\"" H64 "\",\"keyAlgorithm\":\"rsa\","
     "\"pairingMethod\":\"ble_oob\",\"requestedCapabilities\":[]" CAPS "}",
     V, "keyAlgorithm"},
    {LM_MSG_PAIRING_REQUEST,
     "{\"deviceId\":\"device-0001\",\"publicKeyHex\":\"" H64 "\","
     "\"fingerprintHex\":\"" H64 "\",\"keyAlgorithm\":\"ed25519\","
     "\"pairingMethod\":\"password\",\"requestedCapabilities\":[]" CAPS "}",
     V, "pairingMethod"},
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":true,\"sessionId\":0,\"phonePublicKeyHex\":\"" H64
     "\",\"phoneFingerprintHex\":\"" H64
     "\",\"keyAlgorithm\":\"ed25519\"" CAPS "}",
     V, "sessionId"},
    {LM_MSG_PAIRING_RESPONSE, "{\"accepted\":true,\"sessionId\":5}", V,
     "phonePublicKeyHex"},
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":true,\"sessionId\":5,\"phonePublicKeyHex\":\"" H64
     "\",\"phoneFingerprintHex\":\"" H64
     "\",\"keyAlgorithm\":\"ed25519\"" CAPS ",\"reason\":\"timeout\"}",
     V, "reason"},
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":false,\"sessionId\":5,\"reason\":\"timeout\"}", V,
     "sessionId"},
    {LM_MSG_PAIRING_RESPONSE, "{\"accepted\":false,\"sessionId\":0}", V,
     "reason"},
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":false,\"sessionId\":0,\"reason\":\"timeout\","
     "\"keyAlgorithm\":\"ed25519\"" CAPS "}",
     V, "keyAlgorithm"},
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":\"yes\",\"sessionId\":0,\"reason\":\"timeout\"}", V,
     "accepted"},
    /* pairing_confirmation: bound attempt, expiry, no code, no
     * reflected fingerprints/ephemerals. */
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":true,\"sessionId\":0,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"attemptDigestHex\":\"" H64_55 "\"}",
     V, "sessionId"},
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":\"yes\",\"sessionId\":5,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"attemptDigestHex\":\"" H64_55 "\"}",
     V, "confirmed"},
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":true,\"sessionId\":5,\"code\":\"12345678\","
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"attemptDigestHex\":\"" H64_55 "\"}",
     V, NULL}, /* unknown field: the code itself is never sent */
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":true,\"sessionId\":5,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_11 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"attemptDigestHex\":\"" H64_55 "\"}",
     V, "phoneFingerprintHex"},
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":true,\"sessionId\":5,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"expiresInMs\":30000,\"attemptDigestHex\":\"" H64_55 "\"}",
     V, "phoneEphemeralPublicKeyHex"},
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":true,\"sessionId\":5,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":60001,\"attemptDigestHex\":\"" H64_55 "\"}",
     V, "expiresInMs"},
    {LM_MSG_PAIRING_CONFIRMATION,
     "{\"confirmed\":true,\"sessionId\":5,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"attemptDigestHex\":\"abcd\"}",
     V, "attemptDigestHex"},
    /* mediaCaps: absent/unknown/duplicate/irrelevant/OOB/version
     * fail closed; rejected pairing must not carry caps. */
    {LM_MSG_HELLO_REQUEST,
     "{\"deviceId\":\"device-0001\",\"supportedVersions\":[1,2],"
     "\"capabilities\":[],\"firmwareVersion\":\"0.1.0\","
     "\"hardwareRevision\":\"bench-1\"}",
     V, "mediaCaps"}, /* absent caps never default */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":2,\"photo\":[{\"codec\":\"jpeg\","
     "\"maxWidth\":1920,\"maxHeight\":1440,\"maxBytes\":2097152}]}}",
     V, "mediaCaps"}, /* unknown caps version */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":1,\"lidar\":[]}}",
     V, "mediaCaps"}, /* unknown kind */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":1,\"photo\":[]}}",
     V, "mediaCaps"}, /* empty offer list */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":1,\"photo\":[{\"codec\":\"jpeg\","
     "\"maxWidth\":1920,\"maxHeight\":1440,\"maxBytes\":2097152},"
     "{\"codec\":\"jpeg\",\"maxWidth\":1280,\"maxHeight\":960,"
     "\"maxBytes\":1048576}]}}",
     V, "mediaCaps"}, /* duplicate codec offer */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":1,\"photo\":[{\"codec\":\"jpeg\","
     "\"maxWidth\":1920,\"maxHeight\":1440,\"maxBytes\":2097152,"
     "\"maxFps\":30}]}}",
     V, "mediaCaps"}, /* irrelevant cap field */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":1,\"photo\":[{\"codec\":\"webp\","
     "\"maxWidth\":1920,\"maxHeight\":1440,\"maxBytes\":2097152}]}}",
     V, "mediaCaps"}, /* unknown codec */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":1,\"photo\":[{\"codec\":\"jpeg\","
     "\"maxWidth\":99999,\"maxHeight\":1440,\"maxBytes\":2097152}]}}",
     V, "mediaCaps"}, /* out of bounds */
    {LM_MSG_HELLO_RESPONSE,
     "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
     "\"capabilities\":[],\"pairingRequired\":false,"
     "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192,"
     "\"mediaCaps\":{\"version\":1,\"photo\":[{\"codec\":\"jpeg\","
     "\"maxWidth\":1920,\"maxWidth\":640,\"maxHeight\":1440,"
     "\"maxBytes\":2097152}]}}",
     IJ, NULL}, /* duplicate nested key */
    {LM_MSG_PAIRING_RESPONSE,
     "{\"accepted\":false,\"sessionId\":0,\"reason\":\"timeout\""
     CAPS "}",
     V, "mediaCaps"}, /* rejected must not carry caps */
    /* pairing_repeat_request: ordinal cap, expiry, no code. */
    {LM_MSG_PAIRING_REPEAT_REQUEST,
     "{\"sessionId\":5,\"requestId\":3,"
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"requestDigestHex\":\"" H64_55 "\"}",
     V, "requestId"},
    {LM_MSG_PAIRING_REPEAT_REQUEST,
     "{\"sessionId\":5,\"requestId\":1,\"code\":\"12345678\","
     "\"glassesFingerprintHex\":\"" H64_11 "\","
     "\"phoneFingerprintHex\":\"" H64_22 "\","
     "\"glassesEphemeralPublicKeyHex\":\"" H64_33 "\","
     "\"phoneEphemeralPublicKeyHex\":\"" H64_44 "\","
     "\"expiresInMs\":30000,\"requestDigestHex\":\"" H64_55 "\"}",
     V, NULL},
    /* auth: constant algorithms and exact hex lengths. */
    {LM_MSG_AUTH_CHALLENGE,
     "{\"challengeId\":0,\"nonceHex\":\"" H64
     "\",\"expiresInMs\":30000,\"keyAlgorithm\":\"ed25519\","
     "\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"x25519\"}",
     V, "challengeId"},
    {LM_MSG_AUTH_CHALLENGE,
     "{\"challengeId\":1,\"nonceHex\":\"" H64
     "\",\"expiresInMs\":999,\"keyAlgorithm\":\"ed25519\","
     "\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"x25519\"}",
     V, "expiresInMs"},
    {LM_MSG_AUTH_CHALLENGE,
     "{\"challengeId\":1,\"nonceHex\":\"" H64
     "\",\"expiresInMs\":60001,\"keyAlgorithm\":\"ed25519\","
     "\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"x25519\"}",
     V, "expiresInMs"},
    {LM_MSG_AUTH_CHALLENGE,
     "{\"challengeId\":1,\"nonceHex\":\"" H64
     "\",\"expiresInMs\":30000,"
     "\"keyAlgorithm\":\"ecdsa_p256_sha256\","
     "\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"x25519\"}",
     V, "keyAlgorithm"},
    {LM_MSG_AUTH_CHALLENGE,
     "{\"challengeId\":1,\"nonceHex\":\"" H64
     "\",\"expiresInMs\":30000,\"keyAlgorithm\":\"ed25519\","
     "\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"ecdh_p256\"}",
     V, "ephemeralKeyAlgorithm"},
    {LM_MSG_AUTH_RESPONSE,
     "{\"challengeId\":1,\"signatureHex\":\"" H64
     "\",\"keyAlgorithm\":\"ed25519\",\"ephemeralPublicKeyHex\":\"" H64
     "\",\"ephemeralKeyAlgorithm\":\"x25519\"}",
     V, "signatureHex"},
    /* session_ready: retired auth methods stay rejected. */
    {LM_MSG_SESSION_READY,
     "{\"heartbeatIntervalMs\":5000,\"maxFrameBytes\":16384,"
     "\"maxChunkBytes\":8192,\"authMethod\":\"paired_key_signature\"}",
     V, "authMethod"},
    {LM_MSG_SESSION_READY,
     "{\"heartbeatIntervalMs\":999,\"maxFrameBytes\":16384,"
     "\"maxChunkBytes\":8192,"
     "\"authMethod\":\"signed_ephemeral_x25519\"}",
     V, "heartbeatIntervalMs"},
    /* device_status bounds and temperature. */
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":101,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":0}",
     V, "batteryPercent"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":1,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":0}",
     V, "charging"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"off\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":0}",
     V, "muteState"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"recording\",\"storageFreeBytes\":0}",
     V, "captureState"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":1099511627777}",
     V, "storageFreeBytes"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":0,"
     "\"temperatureCelsius\":80.001}",
     V, "temperatureCelsius"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":0,"
     "\"temperatureCelsius\":-20.001}",
     V, "temperatureCelsius"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":0,"
     "\"temperatureCelsius\":\"warm\"}",
     V, "temperatureCelsius"},
    {LM_MSG_DEVICE_STATUS,
     "{\"batteryPercent\":50,\"charging\":true,\"muteState\":\"muted\","
     "\"captureState\":\"idle\",\"storageFreeBytes\":0,"
     "\"lastErrorCode\":\"exploded\"}",
     V, "lastErrorCode"},
    /* control_event / capture_state cross-field. */
    {LM_MSG_CONTROL_EVENT,
     "{\"event\":\"listen_always\",\"requestId\":1,\"uptimeMs\":0}", V,
     "event"},
    {LM_MSG_CONTROL_EVENT,
     "{\"event\":\"ask\",\"requestId\":0,\"uptimeMs\":0}", V, "requestId"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"capturing_photo\",\"requestId\":7,"
     "\"muteState\":\"muted\"}",
     V, "mediaKind"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"recording_video\",\"requestId\":7,"
     "\"muteState\":\"muted\",\"mediaKind\":\"audio\"}",
     V, "mediaKind"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"idle\",\"requestId\":7,\"muteState\":\"muted\"}", V,
     "requestId"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"listening\",\"requestId\":0,\"muteState\":\"muted\"}",
     V, "requestId"},
    {LM_MSG_CAPTURE_STATE,
     "{\"state\":\"idle\",\"requestId\":0,\"muteState\":\"muted\","
     "\"startedAtUptimeMs\":-1}",
     V, "startedAtUptimeMs"},
    /* media_metadata cross-field. */
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"photo\","
     "\"mimeType\":\"video/mp4\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"width\":640,\"height\":480}",
     V, "mimeType"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"photo\","
     "\"mimeType\":\"image/png\",\"totalBytes\":33554433,"
     "\"chunkSize\":8192,\"chunkCount\":4097,\"sha256Hex\":\"" H64
     "\",\"width\":640,\"height\":480}",
     V, "totalBytes"}, /* per-kind cap, not just the global cap */
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"audio\","
     "\"mimeType\":\"audio/wav\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":2,\"sha256Hex\":\"" H64 "\",\"durationMs\":1000}",
     V, "chunkCount"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"audio\","
     "\"mimeType\":\"audio/wav\",\"totalBytes\":100,\"chunkSize\":0,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64 "\",\"durationMs\":1000}",
     V, "chunkSize"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"photo\","
     "\"mimeType\":\"image/jpeg\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64 "\"}",
     V, "width"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"photo\","
     "\"mimeType\":\"image/jpeg\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"width\":16384,\"height\":16384}",
     V, "width"}, /* pixel cap */
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"photo\","
     "\"mimeType\":\"image/jpeg\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"width\":15,\"height\":480}",
     V, "width"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"photo\","
     "\"mimeType\":\"image/jpeg\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"width\":640,\"height\":480,\"durationMs\":1000}",
     V, "durationMs"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"audio\","
     "\"mimeType\":\"audio/wav\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"width\":640,\"durationMs\":1000}",
     V, "width"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"video\","
     "\"mimeType\":\"video/mp4\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"width\":640,\"height\":480}",
     V, "durationMs"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"video\","
     "\"mimeType\":\"video/mp4\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"width\":640,\"height\":480,\"durationMs\":600001}",
     V, "durationMs"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"audio\","
     "\"mimeType\":\"audio/wav\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"zz\",\"durationMs\":1000}",
     V, "sha256Hex"},
    {LM_MSG_MEDIA_METADATA,
     "{\"transferId\":1,\"requestId\":2,\"kind\":\"audio\","
     "\"mimeType\":\"audio/wav\",\"totalBytes\":100,\"chunkSize\":100,"
     "\"chunkCount\":1,\"sha256Hex\":\"" H64
     "\",\"durationMs\":1000,\"capturedAtEpochMs\":4102444800001}",
     V, "capturedAtEpochMs"},
    /* ack/nack resume pairing and missingChunks. */
    {LM_MSG_ACK, "{\"ackedSequence\":0,\"status\":\"ok\"}", V,
     "ackedSequence"},
    {LM_MSG_ACK, "{\"ackedSequence\":1,\"status\":\"done\"}", V, "status"},
    {LM_MSG_ACK,
     "{\"ackedSequence\":1,\"status\":\"ok\",\"transferId\":3}", V,
     "nextExpectedChunk"},
    {LM_MSG_ACK,
     "{\"ackedSequence\":1,\"status\":\"ok\",\"nextExpectedChunk\":0}",
     V, "transferId"},
    {LM_MSG_ACK,
     "{\"ackedSequence\":1,\"status\":\"ok\",\"transferId\":3,"
     "\"receivedBitmapHex\":\"0B\"}",
     V, "receivedBitmapHex"},
    {LM_MSG_ACK,
     "{\"ackedSequence\":1,\"status\":\"ok\",\"transferId\":3,"
     "\"nextExpectedChunk\":8193}",
     V, "nextExpectedChunk"},
    {LM_MSG_NACK, "{\"nackedSequence\":1,\"reason\":\"nope\"}", V,
     "reason"},
    {LM_MSG_NACK,
     "{\"nackedSequence\":1,\"reason\":\"missing_chunk\","
     "\"missingChunks\":[0]}",
     V, "transferId"},
    {LM_MSG_NACK,
     "{\"nackedSequence\":1,\"reason\":\"missing_chunk\","
     "\"transferId\":3,\"nextExpectedChunk\":0,"
     "\"missingChunks\":[2,2]}",
     V, "missingChunks"},
    {LM_MSG_NACK,
     "{\"nackedSequence\":1,\"reason\":\"missing_chunk\","
     "\"transferId\":3,\"nextExpectedChunk\":0,"
     "\"missingChunks\":[8192]}",
     V, "missingChunks"},
    {LM_MSG_NACK,
     "{\"nackedSequence\":1,\"reason\":\"busy\",\"retryAfterMs\":60001}",
     V, "retryAfterMs"},
    /* cancel target vs ids. */
    {LM_MSG_CANCEL, "{\"target\":\"transfer\",\"reason\":\"timeout\"}",
     V, "transferId"},
    {LM_MSG_CANCEL,
     "{\"target\":\"transfer\",\"reason\":\"timeout\","
     "\"transferId\":3,\"requestId\":4}",
     V, "requestId"},
    {LM_MSG_CANCEL,
     "{\"target\":\"session\",\"reason\":\"timeout\",\"requestId\":4}",
     V, "target"},
    {LM_MSG_CANCEL, "{\"target\":\"playback\",\"reason\":\"timeout\"}",
     V, "requestId"},
    {LM_MSG_CANCEL,
     "{\"target\":\"request\",\"reason\":\"timeout\","
     "\"requestId\":4,\"transferId\":3}",
     V, "transferId"},
    {LM_MSG_CANCEL,
     "{\"target\":\"everything\",\"reason\":\"timeout\"}", V, "target"},
    /* error message rules. */
    {LM_MSG_ERROR,
     "{\"code\":\"busy\",\"message\":\"\",\"retryable\":true}", V,
     "message"},
    {LM_MSG_ERROR,
     "{\"code\":\"busy\",\"message\":\"a" BS "nb\","
     "\"retryable\":true}",
     V, "message"}, /* escaped control character */
    {LM_MSG_ERROR,
     "{\"code\":\"busy\",\"message\":\"a" BS "u007fb\","
     "\"retryable\":true}",
     V, "message"}, /* DEL */
    {LM_MSG_ERROR,
     "{\"code\":\"nope\",\"message\":\"x\",\"retryable\":true}", V,
     "code"},
    {LM_MSG_ERROR,
     "{\"code\":\"busy\",\"message\":\"x\",\"retryable\":\"yes\"}", V,
     "retryable"},
    {LM_MSG_ERROR,
     "{\"code\":\"busy\",\"message\":\"x\",\"retryable\":true,"
     "\"relatedSequence\":0}",
     V, "relatedSequence"},
    /* disconnect retry hint. */
    {LM_MSG_DISCONNECT,
     "{\"reason\":\"shutdown\",\"willReconnect\":false,"
     "\"retryAfterMs\":1000}",
     V, "retryAfterMs"},
    {LM_MSG_DISCONNECT,
     "{\"reason\":\"shutdown\",\"willReconnect\":true,"
     "\"retryAfterMs\":3600001}",
     V, "retryAfterMs"},
    {LM_MSG_DISCONNECT,
     "{\"reason\":\"gone\",\"willReconnect\":false}", V, "reason"},
    /* Binary types are not JSON; unknown types are unknown. */
    {LM_MSG_MEDIA_CHUNK, "{}", V, NULL},
    {LM_MSG_SEALED_FRAME, "{}", V, NULL},
    {(lm_msg_type_t)99, "{}", LM_CODEC_ERR_UNKNOWN_TYPE, NULL},
    {(lm_msg_type_t)0, "{}", LM_CODEC_ERR_UNKNOWN_TYPE, NULL},
};

/* Cases too long for the table: generated payloads with exact lengths. */
static void test_generated_bounds(void)
{
    static char buf[8192];
    const char *field = NULL;
    lm_codec_err_t err;

    CHECK(strlen(H64) == 64);
    CHECK(strlen(H128) == 128);

    /* Error message: 256 chars ok, 257 rejected; an astral character
     * counts as 2 UTF-16 units like the JS codec. */
    int n = snprintf(buf, sizeof(buf),
                     "{\"code\":\"busy\",\"message\":\"");
    memset(buf + n, 'x', 256);
    strcpy(buf + n + 256, "\",\"retryable\":true}");
    err = lm_json_validate_payload(LM_MSG_ERROR, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == LM_CODEC_OK);
    memset(buf + n, 'x', 257);
    strcpy(buf + n + 257, "\",\"retryable\":true}");
    err = lm_json_validate_payload(LM_MSG_ERROR, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == V && field != NULL && strcmp(field, "message") == 0);
    /* 128 astral chars = 256 units ok; 129 = 258 units rejected. */
    n = snprintf(buf, sizeof(buf), "{\"code\":\"busy\",\"message\":\"");
    for (int i = 0; i < 128; i++) {
        memcpy(buf + n, "\xF0\x9F\x98\x80", 4);
        n += 4;
    }
    strcpy(buf + n, "\",\"retryable\":true}");
    err = lm_json_validate_payload(LM_MSG_ERROR, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == LM_CODEC_OK);
    memcpy(buf + n, "\xF0\x9F\x98\x80", 4);
    strcpy(buf + n + 4, "\",\"retryable\":true}");
    err = lm_json_validate_payload(LM_MSG_ERROR, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == V && field != NULL && strcmp(field, "message") == 0);

    /* Resume bitmap hex: 2048 chars ok, 2050 rejected. */
    n = snprintf(buf, sizeof(buf),
                 "{\"ackedSequence\":1,\"status\":\"ok\",\"transferId\":3,"
                 "\"receivedBitmapHex\":\"");
    memset(buf + n, 'a', 2048);
    strcpy(buf + n + 2048, "\"}");
    err = lm_json_validate_payload(LM_MSG_ACK, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == LM_CODEC_OK);
    memset(buf + n, 'a', 2050);
    strcpy(buf + n + 2050, "\"}");
    err = lm_json_validate_payload(LM_MSG_ACK, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == V && field != NULL &&
          strcmp(field, "receivedBitmapHex") == 0);

    /* Capabilities: 16 unique ok, 17 rejected. */
    n = snprintf(buf, sizeof(buf),
                 "{\"deviceId\":\"device-0001\","
                 "\"supportedVersions\":[1,2],\"capabilities\":[");
    for (int i = 0; i < 17; i++) {
        n += snprintf(buf + n, sizeof(buf) - (size_t)n, "%s\"c%d\"",
                      i == 0 ? "" : ",", i);
        if (i == 15) {
            char tail[512];
            snprintf(tail, sizeof(tail),
                     "],\"firmwareVersion\":\"0.1.0\","
                     "\"hardwareRevision\":\"bench-1\"" CAPS "}");
            size_t saved = strlen(buf);
            strcpy(buf + saved, tail);
            err = lm_json_validate_payload(
                LM_MSG_HELLO_REQUEST, (const uint8_t *)buf, strlen(buf),
                &field);
            CHECK(err == LM_CODEC_OK);
            buf[saved] = '\0';
            n = (int)saved;
        }
    }
    strcpy(buf + n,
           "],\"firmwareVersion\":\"0.1.0\","
           "\"hardwareRevision\":\"bench-1\"" CAPS "}");
    err = lm_json_validate_payload(LM_MSG_HELLO_REQUEST,
                                   (const uint8_t *)buf, strlen(buf),
                                   &field);
    CHECK(err == V && field != NULL && strcmp(field, "capabilities") == 0);

    /* missingChunks: 256 ascending ok, 257 rejected. */
    n = snprintf(buf, sizeof(buf),
                 "{\"nackedSequence\":1,\"reason\":\"missing_chunk\","
                 "\"transferId\":3,\"nextExpectedChunk\":0,"
                 "\"missingChunks\":[");
    for (int i = 0; i < 257; i++) {
        n += snprintf(buf + n, sizeof(buf) - (size_t)n, "%s%d",
                      i == 0 ? "" : ",", i);
        if (i == 255) {
            size_t saved = strlen(buf);
            strcpy(buf + saved, "]}");
            err = lm_json_validate_payload(LM_MSG_NACK,
                                           (const uint8_t *)buf,
                                           strlen(buf), &field);
            CHECK(err == LM_CODEC_OK);
            buf[saved] = '\0';
            n = (int)saved;
        }
    }
    strcpy(buf + n, "]}");
    err = lm_json_validate_payload(LM_MSG_NACK, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == V && field != NULL &&
          strcmp(field, "missingChunks") == 0);

    /* Oversize control payload, invalid UTF-8, deep nesting, and a
     * member flood are all bounded rejections, never crashes. */
    memset(buf, ' ', 4097);
    memcpy(buf, "{\"uptimeMs\":1}", 14);
    err = lm_json_validate_payload(LM_MSG_HEARTBEAT, (const uint8_t *)buf,
                                   4097, &field);
    CHECK(err == LM_CODEC_ERR_PAYLOAD_TOO_LARGE);
    const uint8_t bad_utf8[] = {'{', '"', 'u', 'p', 't', 'i', 'm', 'e',
                                'M', 's', '"', ':', '"', 0xC0, 0x80, '"',
                                '}'};
    err = lm_json_validate_payload(LM_MSG_HEARTBEAT, bad_utf8,
                                   sizeof(bad_utf8), &field);
    CHECK(err == LM_CODEC_ERR_INVALID_UTF8);
    n = snprintf(buf, sizeof(buf), "{\"uptimeMs\":");
    memset(buf + n, '[', 100);
    memset(buf + n + 100, ']', 100);
    strcpy(buf + n + 200, "}");
    err = lm_json_validate_payload(LM_MSG_HEARTBEAT, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == IJ);
    n = 0;
    buf[n++] = '{';
    for (int i = 0; i < 200; i++) {
        n += snprintf(buf + n, sizeof(buf) - (size_t)n, "%s\"k%d\":0",
                      i == 0 ? "" : ",", i);
    }
    buf[n++] = '}';
    buf[n] = '\0';
    err = lm_json_validate_payload(LM_MSG_HEARTBEAT, (const uint8_t *)buf,
                                   strlen(buf), &field);
    CHECK(err == V && field == NULL);

    /* NULL handling and the frame wrapper. */
    CHECK(lm_json_validate_payload(LM_MSG_HEARTBEAT, NULL, 0, &field) ==
          LM_CODEC_ERR_INVALID_ARGUMENT);
    CHECK(lm_json_validate_frame(NULL, &field) ==
          LM_CODEC_ERR_INVALID_ARGUMENT);
    const char *heartbeat = "{\"uptimeMs\":1}";
    lm_frame_t frame = {2, LM_MSG_HEARTBEAT, 0, 5, 1,
                        (const uint8_t *)heartbeat, strlen(heartbeat)};
    CHECK(lm_json_validate_frame(&frame, NULL) == LM_CODEC_OK);
    frame.type = LM_MSG_ACK; /* same payload, wrong type's rules */
    CHECK(lm_json_validate_frame(&frame, &field) == V);
}

/* Every JS-generated frame vector payload must pass field validation
 * for its type; binary vector payloads must be refused as non-JSON. */
static void test_js_vector_payloads(void)
{
    size_t json_vectors = 0;
    for (size_t i = 0; i < LM_FRAME_VECTOR_COUNT; i++) {
        const lm_frame_vector_t *v = &LM_FRAME_VECTORS[i];
        const char *field = NULL;
        lm_codec_err_t err = lm_json_validate_payload(
            (lm_msg_type_t)v->type_code, v->payload, v->payload_len,
            &field);
        g_checks++;
        if (lm_codec_is_binary_payload_type((lm_msg_type_t)v->type_code)) {
            if (err != V) {
                g_failures++;
                printf("FAIL vector %s: binary payload err=%s\n", v->name,
                       lm_codec_err_name(err));
            }
        } else {
            json_vectors++;
            if (err != LM_CODEC_OK) {
                g_failures++;
                printf("FAIL vector %s: err=%s field=%s\n", v->name,
                       lm_codec_err_name(err),
                       field != NULL ? field : "-");
            }
        }
    }
    CHECK(json_vectors == 14); /* 17 vectors minus chunk + 2 sealed */
}

/* ------------------------------------------------------ mutation fuzz */

/* Every field name the validator may report, for fuzz sanity checks. */
static const char *const KNOWN_FIELDS[] = {
    "deviceId", "supportedVersions", "capabilities", "firmwareVersion",
    "hardwareRevision", "selectedVersion", "appVersion",
    "pairingRequired", "maxFrameBytes", "maxChunkBytes", "publicKeyHex",
    "fingerprintHex", "keyAlgorithm", "pairingMethod",
    "requestedCapabilities", "accepted", "sessionId",
    "phonePublicKeyHex", "phoneFingerprintHex", "reason", "challengeId",
    "nonceHex", "expiresInMs", "ephemeralPublicKeyHex",
    "ephemeralKeyAlgorithm", "signatureHex", "heartbeatIntervalMs",
    "authMethod", "uptimeMs", "batteryPercent", "charging", "muteState",
    "captureState", "storageFreeBytes", "temperatureCelsius",
    "lastErrorCode", "event", "requestId", "state", "mediaKind",
    "startedAtUptimeMs", "transferId", "kind", "mimeType", "totalBytes",
    "chunkSize", "chunkCount", "sha256Hex", "width", "height",
    "durationMs", "capturedAtEpochMs", "ackedSequence", "status",
    "nextExpectedChunk", "receivedBitmapHex", "nackedSequence",
    "missingChunks", "retryAfterMs", "target", "code", "message",
    "retryable", "relatedSequence", "willReconnect",
    "confirmed", "glassesFingerprintHex", "phoneFingerprintHex",
    "glassesEphemeralPublicKeyHex", "phoneEphemeralPublicKeyHex",
    "attemptDigestHex", "mediaCaps", "requestDigestHex",
};

static uint32_t g_rng_state = 0x4C4D5632u; /* fixed seed: reproducible */

static uint32_t rng_next(void)
{
    uint32_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng_state = x;
    return x;
}

static bool fuzz_result_sane(lm_codec_err_t err, const char *field)
{
    if (err != LM_CODEC_OK && err != V && err != IJ &&
        err != LM_CODEC_ERR_INVALID_UTF8 &&
        err != LM_CODEC_ERR_PAYLOAD_TOO_LARGE) {
        return false;
    }
    if (err != V && field != NULL) {
        return false;
    }
    if (field == NULL) {
        return true;
    }
    for (size_t i = 0; i < sizeof(KNOWN_FIELDS) / sizeof(KNOWN_FIELDS[0]);
         i++) {
        if (strcmp(field, KNOWN_FIELDS[i]) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Mutate valid seeds (byte replace/insert/delete/truncate, biased to
 * structural characters) and random byte strings; the validator must
 * always answer with a bounded error code and a sane field pointer,
 * never crash or read out of bounds. Run under ASan/UBSan in CI-style
 * checks (CFLAGS override) for the memory-safety half of this claim.
 * An accepted mutant must re-validate cleanly and be an object.
 */
static void test_mutation_fuzz(void)
{
    static const char interesting[] =
        "{}[]\",:0123456789.eE+-truefalsn\\/ \t\x01\x7f\x80\xc3\xa9\xff";
    static uint8_t buf[1024];
    const long iterations = 30000;

    for (long iter = 0; iter < iterations; iter++) {
        const valid_case_t *seed =
            &VALID_CASES[rng_next() %
                         (sizeof(VALID_CASES) / sizeof(VALID_CASES[0]))];
        size_t len = strlen(seed->json);
        memcpy(buf, seed->json, len);
        unsigned mutations = 1 + rng_next() % 4;
        for (unsigned m = 0; m < mutations; m++) {
            unsigned op = rng_next() % 4;
            if (len == 0) {
                op = 1;
            }
            if (op == 0) { /* replace */
                buf[rng_next() % len] = (uint8_t)interesting
                    [rng_next() % (sizeof(interesting) - 1)];
            } else if (op == 1 && len + 1 < sizeof(buf)) { /* insert */
                size_t at = rng_next() % (len + 1);
                memmove(buf + at + 1, buf + at, len - at);
                buf[at] = (uint8_t)interesting
                    [rng_next() % (sizeof(interesting) - 1)];
                len++;
            } else if (op == 2) { /* delete */
                size_t at = rng_next() % len;
                memmove(buf + at, buf + at + 1, len - at - 1);
                len--;
            } else { /* truncate */
                len = rng_next() % (len + 1);
            }
        }
        /* Occasionally validate the mutant as a different type. */
        lm_msg_type_t type = seed->type;
        if (rng_next() % 8 == 0) {
            type = (lm_msg_type_t)(1 + rng_next() % 21);
        }
        const char *field = "sentinel";
        lm_codec_err_t err =
            lm_json_validate_payload(type, buf, len, &field);
        g_fuzz_iterations++;
        g_checks++;
        bool ok = fuzz_result_sane(err, field);
        if (ok && err == LM_CODEC_OK) {
            const char *field2 = NULL;
            ok = lm_json_validate_payload(type, buf, len, &field2) ==
                     LM_CODEC_OK &&
                 field2 == NULL;
            size_t i = 0;
            while (i < len && (buf[i] == ' ' || buf[i] == '\t' ||
                               buf[i] == '\n' || buf[i] == '\r')) {
                i++;
            }
            ok = ok && i < len && buf[i] == '{';
        }
        if (!ok) {
            g_failures++;
            printf("FAIL fuzz iter=%ld type=%d err=%s field=%s len=%zu\n",
                   iter, (int)type, lm_codec_err_name(err),
                   field != NULL ? field : "-", len);
            printf("  payload: %.*s\n", (int)(len < 300 ? len : 300),
                   (const char *)buf);
            return; /* one reproducible failure is enough */
        }
    }

    /* Pure random bytes, including NULs and invalid UTF-8. */
    for (long iter = 0; iter < 5000; iter++) {
        size_t len = rng_next() % 512;
        for (size_t i = 0; i < len; i++) {
            buf[i] = (uint8_t)rng_next();
        }
        lm_msg_type_t type = (lm_msg_type_t)(1 + rng_next() % 21);
        const char *field = "sentinel";
        lm_codec_err_t err =
            lm_json_validate_payload(type, buf, len, &field);
        g_fuzz_iterations++;
        g_checks++;
        if (!fuzz_result_sane(err, field)) {
            g_failures++;
            printf("FAIL random fuzz iter=%ld type=%d err=%s\n", iter,
                   (int)type, lm_codec_err_name(err));
            return;
        }
    }
}

static void test_extract_media_caps(void)
{
    const char *hello =
        "{\"selectedVersion\":2,\"appVersion\":\"1.2.3\","
        "\"capabilities\":[],\"pairingRequired\":true,"
        "\"maxFrameBytes\":16384,\"maxChunkBytes\":8192" CAPS "}";
    lm_media_caps_t caps;
    const char *field = NULL;
    CHECK(lm_json_extract_media_caps(LM_MSG_HELLO_RESPONSE,
                                     (const uint8_t *)hello,
                                     strlen(hello), &caps,
                                     &field) == LM_CODEC_OK);
    CHECK(caps.version == 1 && caps.photo_count == 1 &&
          caps.photo[0].codec == LM_MEDIA_CODEC_JPEG &&
          caps.photo[0].max_width == 1920 && caps.audio_count == 1 &&
          caps.audio[0].codec == LM_MEDIA_CODEC_OPUS &&
          caps.audio[0].bitrate_bps == 24000 && caps.video_count == 0);
    /* Wrong type / rejected pairing: no caps, zeroed output. */
    CHECK(lm_json_extract_media_caps(LM_MSG_HEARTBEAT,
                                     (const uint8_t *)hello,
                                     strlen(hello), &caps,
                                     &field) == V);
    CHECK(caps.version == 0 && caps.photo_count == 0);
    const char *rejected =
        "{\"accepted\":false,\"sessionId\":0,\"reason\":\"timeout\"}";
    CHECK(lm_json_extract_media_caps(LM_MSG_PAIRING_RESPONSE,
                                     (const uint8_t *)rejected,
                                     strlen(rejected), &caps,
                                     &field) == V);
    CHECK(field != NULL && strcmp(field, "mediaCaps") == 0);
}

int lm_test_json_validate(void)
{
    for (size_t i = 0; i < sizeof(VALID_CASES) / sizeof(VALID_CASES[0]);
         i++) {
        check_valid(VALID_CASES[i].type, VALID_CASES[i].json);
    }
    for (size_t i = 0;
         i < sizeof(INVALID_CASES) / sizeof(INVALID_CASES[0]); i++) {
        check_invalid(&INVALID_CASES[i]);
    }
    test_generated_bounds();
    test_extract_media_caps();
    test_js_vector_payloads();
    test_mutation_fuzz();
    printf("json-validate: %d checks, %d failures (fuzz iterations: "
           "%ld)\n",
           g_checks, g_failures, g_fuzz_iterations);
    return g_failures;
}
