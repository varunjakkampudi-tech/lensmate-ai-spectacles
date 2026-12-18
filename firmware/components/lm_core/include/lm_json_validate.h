#ifndef LM_JSON_VALIDATE_H
#define LM_JSON_VALIDATE_H

#include <stddef.h>
#include <stdint.h>

#include "lm_codec.h"
#include "lm_media_negotiation.h"

/*
 * Per-type JSON field validation for LensMate control payloads (C port).
 *
 * This is the field layer lm_codec.h deliberately does not do: framing
 * (lm_codec_decode) proves a payload is a bounded, strict-UTF-8, flat
 * JSON object with no duplicate keys; this layer proves the fields are
 * the ones the message type is allowed to carry. It mirrors the
 * VALIDATORS in protocol/src/codec.mjs and the payload $defs in
 * protocol/schema.json (constants/enums from protocol/constants.json):
 *
 * - required vs optional fields per type, unknown fields rejected
 *   (never ignored), duplicate keys rejected (including escaped
 *   spellings of a key, e.g. with a unicode escape for one letter);
 * - field types (integer / boolean / string / enum / array; null,
 *   nested objects other than mediaCaps, and arrays where a scalar
 *   belongs are rejected);
 * - mediaCaps in hello/pairing: strict nested caps (unknown
 *   kind/codec/field, duplicate offers, missing/irrelevant fields,
 *   empty/oversize offer lists, unknown version, out-of-bounds caps
 *   all fail closed; duplicate keys at any level are invalid JSON).
 *   Absent caps are never defaulted; a rejected pairing_response
 *   must not carry them. lm_json_extract_media_caps() parses the
 *   validated caps into lm_media_caps_t for negotiation;
 * - numeric bounds, string length/pattern rules, lowercase-hex shape
 *   with exact/even lengths, closed enums and constant fields
 *   (selectedVersion 2, Ed25519/X25519 auth, signed-ephemeral
 *   session_ready -- retired version 1 values stay rejected);
 * - array rules (supportedVersions and missingChunks unique ascending,
 *   capabilities unique, all count-bounded);
 * - cross-field rules: pairing accepted/rejected shape, negotiated
 *   chunk fitting inside the sealed frame, capture state vs media
 *   kind/requestId, media kind vs MIME/dimensions/duration, per-kind
 *   media size caps, chunkCount = ceil(totalBytes/chunkSize), pixel
 *   cap, ack/nack resume-field pairing, cancel target vs ids,
 *   disconnect retry hint only when reconnecting.
 *
 * Scope and deliberate strictness:
 * - Only the 19 JSON control types are validated here. The binary
 *   types (media_chunk, sealed_frame) return LM_CODEC_ERR_VALIDATION:
 *   validate those with lm_codec_parse_media_chunk_payload() and the
 *   sealed-frame length bounds in the codec/session layer, never as
 *   JSON. Unknown type codes return LM_CODEC_ERR_UNKNOWN_TYPE.
 * - Validation is shape only. It does not authenticate the sender,
 *   verify signatures, enforce mute/origin policy for control_event,
 *   or prove a session exists; callers must still apply the receiver
 *   policy in protocol/README.md before acting on a payload.
 * - Numbers are checked as exact decimals, with no floating-point
 *   rounding or coercion: 1, 1.0, 1e2 and -0 are the integer 1/100/0,
 *   but a spelling that is only in bounds after IEEE-754 rounding
 *   (e.g. 1.00000000000000001 or 1e-999 for an integer field, which
 *   the JS codec's JSON.parse would round to 1/0) is rejected here.
 *   Canonical encoders (JSON.stringify) never emit such spellings, so
 *   this only fails closed on hand-crafted payloads.
 * - String lengths count UTF-16 code units like the JS codec (an
 *   astral character counts 2), escapes are decoded before pattern,
 *   enum, uniqueness, and control-character checks, and a lone
 *   surrogate escape is treated as the JS codec treats it.
 * - Work and stack are bounded by the 4096-byte control-payload cap:
 *   at most 64 top-level members and 32 levels of (always-invalid)
 *   nesting are scanned before LM_CODEC_ERR_VALIDATION /
 *   LM_CODEC_ERR_INVALID_JSON. No allocation, no floating point.
 *
 * Error codes reuse lm_codec_err_t so callers handle one code space:
 * LM_CODEC_ERR_PAYLOAD_TOO_LARGE (>4096 bytes), LM_CODEC_ERR_INVALID_UTF8,
 * LM_CODEC_ERR_INVALID_JSON (malformed JSON, duplicate keys, trailing
 * bytes), LM_CODEC_ERR_VALIDATION (well-formed JSON that breaks a
 * field rule, including a non-object top level), and
 * LM_CODEC_ERR_INVALID_ARGUMENT (NULL payload/frame).
 */

/*
 * Validate one control payload for `type`. `payload` need not be
 * NUL-terminated and is not modified or retained.
 *
 * When `field_out` is non-NULL it is set to NULL on entry to the
 * result: on LM_CODEC_ERR_VALIDATION it points to the static name of
 * the offending known field (e.g. "totalBytes"), or stays NULL when
 * the failure is not attributable to one known field (unknown field,
 * binary type, non-object payload, too many members). It is NULL on
 * success and on structural (non-validation) errors.
 */
lm_codec_err_t lm_json_validate_payload(lm_msg_type_t type,
                                        const uint8_t *payload,
                                        size_t payload_len,
                                        const char **field_out);

/* Convenience wrapper for a decoded frame (lm_codec_decode output, or
 * an opened sealed inner frame). Same contract as above; the frame's
 * type selects the rules and its payload span is validated in place. */
lm_codec_err_t lm_json_validate_frame(const lm_frame_t *frame,
                                      const char **field_out);

/*
 * Validate `payload` for `type` (as lm_json_validate_payload) and, on
 * success, parse its mediaCaps into *caps_out for negotiation /
 * exact-consistency comparison. Only hello_request, hello_response,
 * pairing_request, and an accepted pairing_response carry caps; any
 * other type, or a payload without mediaCaps, fails closed with
 * LM_CODEC_ERR_VALIDATION and *caps_out zeroed. The caps are exactly
 * the wire values, offer order (preference order) preserved.
 */
lm_codec_err_t lm_json_extract_media_caps(lm_msg_type_t type,
                                          const uint8_t *payload,
                                          size_t payload_len,
                                          lm_media_caps_t *caps_out,
                                          const char **field_out);

#endif /* LM_JSON_VALIDATE_H */
