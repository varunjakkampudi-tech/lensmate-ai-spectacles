// Device-token authentication.
//
// Only SHA-256 digests of tokens are kept (see config.mjs). The presented
// token is hashed and compared against every active digest with
// timingSafeEqual, without early exit, so neither token length nor which
// token matched is leaked through timing. Revoked token ids never reach
// this module: config normalisation drops them from the active list.

import { timingSafeEqual } from "node:crypto";
import { hashToken } from "./config.mjs";

/**
 * Returns { tokenId } for a valid `Authorization: Bearer <token>` header,
 * or null. Never logs or returns the token itself.
 */
export function authenticate(req, config) {
  const header = req.headers?.authorization;
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return null;
  const presented = header.slice("Bearer ".length).trim();
  if (!presented || presented.length > 512) return null;

  const presentedDigest = Buffer.from(hashToken(presented), "hex");
  let matchedId = null;
  for (const token of config.tokens) {
    const storedDigest = Buffer.from(token.digestHex, "hex");
    if (storedDigest.length === presentedDigest.length && timingSafeEqual(storedDigest, presentedDigest)) {
      matchedId = token.id; // keep scanning: constant work regardless of match position
    }
  }
  return matchedId ? { tokenId: matchedId } : null;
}
