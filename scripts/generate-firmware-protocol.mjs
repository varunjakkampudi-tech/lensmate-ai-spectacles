/* global console, process */
// Generates firmware protocol constants from protocol/constants.json, the
// single source of truth. Run after any protocol constant change; CI runs
// with --check and fails if the committed header has drifted.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const constants = JSON.parse(readFileSync(join(root, "protocol/constants.json"), "utf8"));
const headerPath = join(root, "firmware/components/lm_core/include/protocol_consts.h");

const screaming = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toUpperCase();

const messageTypes = Object.entries(constants.messageTypes).sort((a, b) => a[1] - b[1]);
const flags = Object.entries(constants.flags).sort((a, b) => a[1] - b[1]);
const limits = constants.limits;
const crypto = constants.crypto;
const pairingConfirmation = constants.pairingConfirmation;
const pairingRepeatRequest = constants.pairingRepeatRequest;
const mediaCaps = constants.mediaCaps;
const typeGroup = (name) =>
  constants[name].map((type) => `LM_MSG_${screaming(type)}`).join(", ");
const groupDecl = (label, name) => `
#define LM_PROTOCOL_${label}_COUNT ${constants[name].length}u
static const lm_msg_type_t LM_PROTOCOL_${label}_TYPES[${constants[name].length}] = {
    ${typeGroup(name)}
};`;

const generated = `/* GENERATED from protocol/constants.json by
 * scripts/generate-firmware-protocol.mjs. Do not edit by hand.
 * If this file and protocol/constants.json disagree, the JSON wins and
 * CI fails until this header is regenerated. Type codes and field
 * meanings are never reused; incompatible changes get a new version. */

#define LM_PROTOCOL_VERSION ${constants.protocolVersion}u
#define LM_PROTOCOL_BOOTSTRAP_VERSION ${constants.bootstrapProtocolVersion}u
#define LM_PROTOCOL_SUPPORTED_VERSION_MIN ${Math.min(...constants.supportedProtocolVersions)}u
#define LM_PROTOCOL_SUPPORTED_VERSION_MAX ${Math.max(...constants.supportedProtocolVersions)}u
#define LM_PROTOCOL_MAGIC ${constants.magic}u /* "LM" */
#define LM_PROTOCOL_HEADER_BYTES ${constants.headerBytes}u
#define LM_PROTOCOL_CRC_BYTES ${constants.crcBytes}u
#define LM_PROTOCOL_FRAME_OVERHEAD_BYTES ${constants.frameOverheadBytes}u

typedef enum {
${messageTypes.map(([name, code]) => `    LM_MSG_${screaming(name)} = ${code}`).join(",\n")}
} lm_msg_type_t;

enum {
${flags.map(([name, value]) => `    LM_PROTOCOL_FLAG_${screaming(name)} = ${value}`).join(",\n")}
};

#define LM_PROTOCOL_MAX_CHUNK_DATA_BYTES ${limits.maxChunkDataBytes}u
#define LM_PROTOCOL_MAX_CHUNKS_PER_TRANSFER ${limits.maxChunksPerTransfer}u
#define LM_PROTOCOL_MAX_CONTROL_PAYLOAD_BYTES ${limits.maxControlPayloadBytes}u
#define LM_PROTOCOL_MAX_DURATION_MS ${limits.maxDurationMs}u
#define LM_PROTOCOL_MAX_FRAME_BYTES ${limits.maxFrameBytes}u
#define LM_PROTOCOL_MAX_MEDIA_BYTES ${limits.maxMediaBytes}u
#define LM_PROTOCOL_MAX_AUDIO_BYTES ${limits.maxMediaBytesByKind.audio}u
#define LM_PROTOCOL_MAX_PHOTO_BYTES ${limits.maxMediaBytesByKind.photo}u
#define LM_PROTOCOL_MAX_VIDEO_BYTES ${limits.maxMediaBytesByKind.video}u
#define LM_PROTOCOL_MAX_RESUME_BITMAP_BYTES ${limits.maxResumeBitmapBytes}u
#define LM_PROTOCOL_MAX_SEALED_PLAINTEXT_BYTES ${limits.maxSealedPlaintextBytes}u
#define LM_PROTOCOL_MIN_SEALED_PLAINTEXT_BYTES ${limits.minSealedPlaintextBytes}u
#define LM_PROTOCOL_SEALED_FRAME_OVERHEAD_BYTES ${limits.sealedFrameOverheadBytes}u

/* Session crypto sizes (protocol v2 sealed_frame envelope). Algorithms:
 * identity ${crypto.identityKeyAlgorithm}, ephemeral ${crypto.ephemeralKeyAlgorithm},
 * AEAD ${crypto.aeadAlgorithm}. */
#define LM_PROTOCOL_IDENTITY_PUBLIC_KEY_BYTES ${crypto.identityPublicKeyBytes}u
#define LM_PROTOCOL_SIGNATURE_BYTES ${crypto.signatureBytes}u
#define LM_PROTOCOL_EPHEMERAL_PUBLIC_KEY_BYTES ${crypto.ephemeralPublicKeyBytes}u
#define LM_PROTOCOL_AUTH_NONCE_BYTES ${crypto.authNonceBytes}u
#define LM_PROTOCOL_FINGERPRINT_BYTES ${crypto.fingerprintBytes}u
#define LM_PROTOCOL_SESSION_KEY_BYTES ${crypto.sessionKeyBytes}u
#define LM_PROTOCOL_GCM_NONCE_BYTES ${crypto.gcmNonceBytes}u
#define LM_PROTOCOL_GCM_TAG_BYTES ${crypto.gcmTagBytes}u
#define LM_PROTOCOL_MAX_SESSION_FRAMES_PER_DIRECTION ${crypto.maxSessionFramesPerDirection}u

/* Pairing-confirmation attempt binding: attemptDigestHex is SHA-256
 * over the domain-separated input defined in protocol/schema.json;
 * the 8-digit code itself is never sent. */
#define LM_PROTOCOL_PAIRING_CONFIRMATION_DOMAIN "${pairingConfirmation.domain}"
#define LM_PROTOCOL_PAIRING_CONFIRMATION_ATTEMPT_DIGEST_BYTES ${pairingConfirmation.attemptDigestBytes}u
#define LM_PROTOCOL_PAIRING_CONFIRMATION_MIN_EXPIRES_IN_MS ${pairingConfirmation.minExpiresInMs}u
#define LM_PROTOCOL_PAIRING_CONFIRMATION_MAX_EXPIRES_IN_MS ${pairingConfirmation.maxExpiresInMs}u

/* D3 repeat-code request: requestDigestHex is SHA-256 over the
 * domain-separated input defined in protocol/schema.json; the
 * glasses replay the digits only on the private glasses speaker.
 * At most maxRequestsPerAttempt repeats, rate-bounded, inside the
 * live pairing window; the code itself is never sent. */
#define LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DOMAIN "${pairingRepeatRequest.domain}"
#define LM_PROTOCOL_PAIRING_REPEAT_REQUEST_DIGEST_BYTES ${pairingRepeatRequest.requestDigestBytes}u
#define LM_PROTOCOL_PAIRING_REPEAT_MIN_EXPIRES_IN_MS ${pairingRepeatRequest.minExpiresInMs}u
#define LM_PROTOCOL_PAIRING_REPEAT_MAX_EXPIRES_IN_MS ${pairingRepeatRequest.maxExpiresInMs}u
#define LM_PROTOCOL_PAIRING_REPEAT_MAX_REQUESTS_PER_ATTEMPT ${pairingRepeatRequest.maxRequestsPerAttempt}u
#define LM_PROTOCOL_PAIRING_REPEAT_MIN_INTERVAL_MS ${pairingRepeatRequest.minIntervalMs}u

/* Media caps carried on the wire in hello/pairing (mediaCaps).
 * Bounds/floors live in lm_media_negotiation; these are the wire
 * shape constants shared with protocol/schema.json. */
#define LM_PROTOCOL_MEDIA_CAPS_VERSION ${mediaCaps.version}u
#define LM_PROTOCOL_MEDIA_CAPS_MAX_OFFERS_PER_KIND ${mediaCaps.maxOffersPerKind}u
#define LM_PROTOCOL_MEDIA_CAPS_AUDIO_SAMPLE_RATE_HZ ${mediaCaps.audioSampleRateHz}u
#define LM_PROTOCOL_MEDIA_CAPS_AUDIO_CHANNELS ${mediaCaps.audioChannels}u
#define LM_PROTOCOL_MEDIA_CAPS_PCM_BITS_PER_SAMPLE ${mediaCaps.pcmBitsPerSample}u
${groupDecl("BOOTSTRAP", "bootstrapTypes")}
${groupDecl("AUTH", "authTypes")}
${groupDecl("PRE_SESSION", "preSessionTypes")}
${groupDecl("BINARY_PAYLOAD", "binaryPayloadTypes")}
${groupDecl("SEALED_INNER", "sealedInnerTypes")}
`;

const begin = "/* BEGIN GENERATED PROTOCOL CONSTANTS */";
const end = "/* END GENERATED PROTOCOL CONSTANTS */";
const current = readFileSync(headerPath, "utf8");
const beginIndex = current.indexOf(begin);
const endIndex = current.indexOf(end);
if (beginIndex === -1 || endIndex === -1 || endIndex < beginIndex) {
  console.error("protocol_consts.h is missing generated-section markers");
  process.exit(1);
}

const next =
  current.slice(0, beginIndex + begin.length) +
  "\n" +
  generated +
  current.slice(endIndex);

if (process.argv.includes("--check")) {
  if (next !== current) {
    console.error("firmware protocol header has drifted from protocol/constants.json");
    console.error("Run: node scripts/generate-firmware-protocol.mjs");
    process.exit(1);
  }
  console.log("LensMate protocol constants OK: firmware header matches constants.json");
} else {
  writeFileSync(headerPath, next);
  console.log("Regenerated firmware/components/lm_core/include/protocol_consts.h");
}
