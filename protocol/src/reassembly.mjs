/**
 * Bounded media-chunk reassembly for one transfer.
 *
 * Node-side helper (uses node:crypto for SHA-256). The codec itself stays
 * portable; firmware performs the same checks with its own SHA-256 and the
 * same bounds from ../constants.json.
 *
 * Safety properties:
 * - Metadata is fully validated before anything is stored, and a transfer
 *   larger than the caller's byte budget is refused up front. Nothing is
 *   pre-allocated from an untrusted totalBytes claim; memory grows only as
 *   real chunks arrive and can never exceed totalBytes.
 * - Every chunk must have exactly the length the metadata implies for its
 *   index (chunkSize, except the final chunk). Short or long chunks are
 *   rejected, never padded or truncated.
 * - Duplicates are detected: an identical repeat is a harmless duplicate
 *   (resume after a lost ack); a repeat with different bytes is a conflict
 *   and fails loudly instead of silently overwriting.
 * - The assembled bytes are released only after SHA-256 matches the
 *   metadata. A hash mismatch fails the transfer and frees its memory; the
 *   sender must restart under a new transferId, because with every chunk
 *   present there is no way to know which one is wrong.
 * - Transfers expire and can be cancelled; both free all stored chunks.
 *   Unsaved media is not retained by default, so callers must also drop
 *   the assembled bytes promptly after use.
 */

import { createHash } from "node:crypto";
import {
  MAX_MEDIA_BYTES,
  ProtocolError,
  decodeResumeBitmap,
  encodeResumeBitmap,
  validatePayload,
} from "./codec.mjs";

function fail(code, message, field) {
  throw new ProtocolError(code, message, field === undefined ? {} : { field });
}

export class ChunkReassembler {
  #metadata;
  #chunks = new Map();
  #storedBytes = 0;
  #state = "receiving"; // receiving | complete | cancelled | expired | failed
  #expiresAtMs;
  #now;

  /**
   * @param {object} metadata A media_metadata payload (validated here).
   * @param {{ttlMs?: number, maxTotalBytes?: number, now?: () => number}} [options]
   *   ttlMs: lifetime before the transfer expires (default 5 minutes).
   *   maxTotalBytes: caller budget; metadata above it is refused before
   *     any chunk is accepted (default: the protocol maximum).
   *   now: clock injection for tests.
   */
  constructor(metadata, { ttlMs = 300000, maxTotalBytes = MAX_MEDIA_BYTES, now = Date.now } = {}) {
    validatePayload("media_metadata", metadata);
    if (!Number.isInteger(ttlMs) || ttlMs < 1000 || ttlMs > 3600000) {
      fail("ERR_VALIDATION", "ttlMs must be an integer in [1000, 3600000]", "ttlMs");
    }
    if (!Number.isInteger(maxTotalBytes) || maxTotalBytes < 1 || maxTotalBytes > MAX_MEDIA_BYTES) {
      fail("ERR_VALIDATION", `maxTotalBytes must be an integer in [1, ${MAX_MEDIA_BYTES}]`, "maxTotalBytes");
    }
    if (metadata.totalBytes > maxTotalBytes) {
      fail(
        "ERR_RESOURCE_LIMIT",
        `transfer of ${metadata.totalBytes} bytes exceeds budget of ${maxTotalBytes} bytes`,
        "media_metadata.totalBytes",
      );
    }
    this.#metadata = Object.freeze({ ...metadata });
    this.#now = now;
    this.#expiresAtMs = now() + ttlMs;
  }

  get metadata() {
    return this.#metadata;
  }

  /** "receiving" | "complete" | "cancelled" | "expired" | "failed" */
  get state() {
    this.#checkExpiry();
    return this.#state;
  }

  get receivedCount() {
    return this.#chunks.size;
  }

  get storedBytes() {
    return this.#storedBytes;
  }

  get isComplete() {
    return this.#chunks.size === this.#metadata.chunkCount;
  }

  #checkExpiry() {
    if (this.#state === "receiving" && this.#now() >= this.#expiresAtMs) {
      this.#state = "expired";
      this.#release();
    }
  }

  #release() {
    this.#chunks.clear();
    this.#storedBytes = 0;
  }

  #expectedChunkLength(chunkIndex) {
    const { totalBytes, chunkSize, chunkCount } = this.#metadata;
    return chunkIndex === chunkCount - 1
      ? totalBytes - chunkSize * (chunkCount - 1)
      : chunkSize;
  }

  /**
   * Accept one chunk (the decoded media_chunk payload).
   * @param {{transferId: number, chunkIndex: number, data: Uint8Array}} chunk
   * @returns {{status: "accepted"|"duplicate", receivedCount: number,
   *   missingCount: number, complete: boolean}}
   */
  addChunk(chunk) {
    this.#checkExpiry();
    if (this.#state === "expired") fail("ERR_TRANSFER_EXPIRED", "transfer has expired");
    if (this.#state === "cancelled") fail("ERR_TRANSFER_CANCELLED", "transfer was cancelled");
    if (this.#state === "failed") fail("ERR_TRANSFER_FAILED", "transfer failed integrity check");
    if (this.#state === "complete") fail("ERR_TRANSFER_COMPLETE", "transfer already assembled");
    validatePayload("media_chunk", chunk);
    if (chunk.transferId !== this.#metadata.transferId) {
      fail(
        "ERR_WRONG_TRANSFER",
        `chunk is for transfer ${chunk.transferId}, expected ${this.#metadata.transferId}`,
        "media_chunk.transferId",
      );
    }
    if (chunk.chunkIndex >= this.#metadata.chunkCount) {
      fail(
        "ERR_VALIDATION",
        `chunkIndex ${chunk.chunkIndex} out of range for ${this.#metadata.chunkCount} chunks`,
        "media_chunk.chunkIndex",
      );
    }
    const expectedLength = this.#expectedChunkLength(chunk.chunkIndex);
    if (chunk.data.length !== expectedLength) {
      fail(
        "ERR_CHUNK_LENGTH",
        `chunk ${chunk.chunkIndex} is ${chunk.data.length} bytes, expected exactly ${expectedLength}`,
        "media_chunk.data",
      );
    }
    const existing = this.#chunks.get(chunk.chunkIndex);
    if (existing !== undefined) {
      const identical =
        existing.length === chunk.data.length &&
        existing.every((byte, i) => byte === chunk.data[i]);
      if (!identical) {
        fail(
          "ERR_CONFLICTING_CHUNK",
          `chunk ${chunk.chunkIndex} was already received with different bytes`,
          "media_chunk.chunkIndex",
        );
      }
      return this.#progress("duplicate");
    }
    // Copy: the caller may reuse its receive buffer.
    this.#chunks.set(chunk.chunkIndex, chunk.data.slice());
    this.#storedBytes += chunk.data.length;
    return this.#progress("accepted");
  }

  #progress(status) {
    return {
      status,
      receivedCount: this.#chunks.size,
      missingCount: this.#metadata.chunkCount - this.#chunks.size,
      complete: this.isComplete,
    };
  }

  /** Chunk indexes still needed, ascending. Empty when complete. */
  missingChunks() {
    const missing = [];
    for (let i = 0; i < this.#metadata.chunkCount; i += 1) {
      if (!this.#chunks.has(i)) missing.push(i);
    }
    return missing;
  }

  /** First missing chunk index, or chunkCount when complete. For ack/nack. */
  nextExpectedChunk() {
    for (let i = 0; i < this.#metadata.chunkCount; i += 1) {
      if (!this.#chunks.has(i)) return i;
    }
    return this.#metadata.chunkCount;
  }

  /** Resume bitmap hex for ack/nack, in the codec's bitmap format. */
  receivedBitmapHex() {
    return encodeResumeBitmap(this.#chunks.keys(), this.#metadata.chunkCount);
  }

  /**
   * Cross-check a resume bitmap from the peer against local state. Useful
   * when the sender echoes what it believes was received.
   * @param {string} bitmapHex
   * @returns {boolean} True when the bitmap matches local state exactly.
   */
  matchesBitmap(bitmapHex) {
    const decoded = decodeResumeBitmap(bitmapHex, this.#metadata.chunkCount);
    return (
      decoded.receivedIndices.length === this.#chunks.size &&
      decoded.receivedIndices.every((i) => this.#chunks.has(i))
    );
  }

  /**
   * Assemble and verify the media. Only succeeds when every chunk is
   * present and SHA-256 matches the metadata.
   * @returns {Uint8Array} The verified media bytes. Caller owns retention:
   *   store encrypted if saving was explicitly requested, else drop.
   */
  assemble() {
    this.#checkExpiry();
    if (this.#state === "expired") fail("ERR_TRANSFER_EXPIRED", "transfer has expired");
    if (this.#state === "cancelled") fail("ERR_TRANSFER_CANCELLED", "transfer was cancelled");
    if (this.#state === "failed") fail("ERR_TRANSFER_FAILED", "transfer failed integrity check");
    if (this.#state === "complete") fail("ERR_TRANSFER_COMPLETE", "transfer already assembled");
    if (!this.isComplete) {
      const missing = this.missingChunks();
      fail(
        "ERR_TRANSFER_INCOMPLETE",
        `transfer incomplete: ${missing.length} of ${this.#metadata.chunkCount} chunks missing ` +
          `(next expected ${missing[0]})`,
      );
    }
    const assembled = new Uint8Array(this.#metadata.totalBytes);
    for (let i = 0; i < this.#metadata.chunkCount; i += 1) {
      assembled.set(this.#chunks.get(i), i * this.#metadata.chunkSize);
    }
    const digest = createHash("sha256").update(assembled).digest("hex");
    if (digest !== this.#metadata.sha256Hex) {
      this.#state = "failed";
      this.#release();
      fail("ERR_HASH_MISMATCH", "assembled media SHA-256 does not match media_metadata");
    }
    this.#state = "complete";
    this.#release();
    return assembled;
  }

  /** Cancel the transfer and free all stored chunks. Idempotent. */
  cancel() {
    if (this.#state === "receiving") {
      this.#state = "cancelled";
      this.#release();
    }
    return this.#state;
  }
}
