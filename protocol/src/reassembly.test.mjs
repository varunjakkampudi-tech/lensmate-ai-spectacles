import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { decodeResumeBitmap } from "./codec.mjs";
import { ChunkReassembler } from "./reassembly.mjs";

/** Deterministic pseudo-media: 2500 bytes in 1000-byte chunks (1000,1000,500). */
function makeTransfer({ transferId = 99, totalBytes = 2500, chunkSize = 1000 } = {}) {
  const data = new Uint8Array(totalBytes);
  for (let i = 0; i < totalBytes; i += 1) data[i] = (i * 31 + 7) % 256;
  const metadata = {
    transferId,
    requestId: 11,
    kind: "photo",
    mimeType: "image/jpeg",
    totalBytes,
    chunkSize,
    chunkCount: Math.ceil(totalBytes / chunkSize),
    sha256Hex: createHash("sha256").update(data).digest("hex"),
    width: 640,
    height: 480,
  };
  const chunks = [];
  for (let index = 0; index < metadata.chunkCount; index += 1) {
    chunks.push({
      transferId,
      chunkIndex: index,
      data: data.slice(index * chunkSize, (index + 1) * chunkSize),
    });
  }
  return { data, metadata, chunks };
}

function expectCode(fn, code) {
  assert.throws(fn, (error) => error.code === code);
}

test("in-order chunks assemble to the exact original bytes", () => {
  const { data, metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  for (const chunk of chunks) {
    assert.equal(reassembler.addChunk(chunk).status, "accepted");
  }
  assert.equal(reassembler.isComplete, true);
  assert.deepEqual(reassembler.assemble(), data);
  assert.equal(reassembler.state, "complete");
  assert.equal(reassembler.storedBytes, 0); // memory released after assembly
});

test("out-of-order chunks and identical duplicates are handled", () => {
  const { data, metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  assert.equal(reassembler.addChunk(chunks[2]).missingCount, 2);
  assert.equal(reassembler.addChunk(chunks[0]).status, "accepted");
  const duplicate = reassembler.addChunk(chunks[0]);
  assert.equal(duplicate.status, "duplicate");
  assert.equal(duplicate.receivedCount, 2); // not double-counted
  assert.equal(reassembler.storedBytes, 1500);
  reassembler.addChunk(chunks[1]);
  assert.deepEqual(reassembler.assemble(), data);
});

test("a duplicate chunk with different bytes is a conflict, not an overwrite", () => {
  const { metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  reassembler.addChunk(chunks[0]);
  const conflicting = { ...chunks[0], data: chunks[0].data.slice() };
  conflicting.data[0] ^= 0xff;
  expectCode(() => reassembler.addChunk(conflicting), "ERR_CONFLICTING_CHUNK");
});

test("wrong transfer, bad index, and wrong chunk lengths are rejected", () => {
  const { metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  expectCode(
    () => reassembler.addChunk({ ...chunks[0], transferId: 100 }),
    "ERR_WRONG_TRANSFER",
  );
  expectCode(
    () => reassembler.addChunk({ transferId: 99, chunkIndex: 3, data: new Uint8Array(500) }),
    "ERR_VALIDATION",
  );
  // Short non-final chunk and long final chunk: exact lengths only.
  expectCode(
    () => reassembler.addChunk({ transferId: 99, chunkIndex: 0, data: new Uint8Array(999) }),
    "ERR_CHUNK_LENGTH",
  );
  expectCode(
    () => reassembler.addChunk({ transferId: 99, chunkIndex: 2, data: new Uint8Array(1000) }),
    "ERR_CHUNK_LENGTH",
  );
  assert.equal(reassembler.receivedCount, 0);
});

test("incomplete assembly fails and resume state is exact", () => {
  const { metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  reassembler.addChunk(chunks[0]);
  reassembler.addChunk(chunks[2]);
  assert.deepEqual(reassembler.missingChunks(), [1]);
  assert.equal(reassembler.nextExpectedChunk(), 1);
  assert.equal(reassembler.receivedBitmapHex(), "05"); // bits 0 and 2
  assert.equal(reassembler.matchesBitmap("05"), true);
  assert.equal(reassembler.matchesBitmap("07"), false);
  expectCode(() => reassembler.assemble(), "ERR_TRANSFER_INCOMPLETE");
  // State survives the failed assemble, so resume can continue.
  reassembler.addChunk(chunks[1]);
  assert.equal(reassembler.nextExpectedChunk(), 3);
  assert.equal(reassembler.assemble().length, 2500);
});

test("resume flow: bitmap tells the sender exactly what to resend", () => {
  const { data, metadata, chunks } = makeTransfer({ totalBytes: 5500, chunkSize: 1000 });
  const reassembler = new ChunkReassembler(metadata);
  for (const index of [0, 2, 5]) reassembler.addChunk(chunks[index]);
  const bitmap = reassembler.receivedBitmapHex();
  const { missingIndices, nextExpectedChunk } = decodeResumeBitmap(bitmap, metadata.chunkCount);
  assert.deepEqual(missingIndices, [1, 3, 4]);
  assert.equal(nextExpectedChunk, 1);
  for (const index of missingIndices) reassembler.addChunk(chunks[index]);
  assert.deepEqual(reassembler.assemble(), data);
});

test("corrupt content fails SHA-256, frees memory, and blocks reuse", () => {
  const { metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  const corrupt = { ...chunks[1], data: chunks[1].data.slice() };
  corrupt.data[10] ^= 0x01; // same length, wrong bytes: only the hash catches it
  reassembler.addChunk(chunks[0]);
  reassembler.addChunk(corrupt);
  reassembler.addChunk(chunks[2]);
  expectCode(() => reassembler.assemble(), "ERR_HASH_MISMATCH");
  assert.equal(reassembler.state, "failed");
  assert.equal(reassembler.storedBytes, 0);
  expectCode(() => reassembler.addChunk(chunks[1]), "ERR_TRANSFER_FAILED");
  expectCode(() => reassembler.assemble(), "ERR_TRANSFER_FAILED");
});

test("cancel frees memory, is idempotent, and blocks further chunks", () => {
  const { metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  reassembler.addChunk(chunks[0]);
  assert.equal(reassembler.cancel(), "cancelled");
  assert.equal(reassembler.storedBytes, 0);
  assert.equal(reassembler.cancel(), "cancelled");
  expectCode(() => reassembler.addChunk(chunks[1]), "ERR_TRANSFER_CANCELLED");
  expectCode(() => reassembler.assemble(), "ERR_TRANSFER_CANCELLED");
});

test("transfers expire on the injected clock and free memory", () => {
  const { metadata, chunks } = makeTransfer();
  let now = 1000000;
  const reassembler = new ChunkReassembler(metadata, { ttlMs: 60000, now: () => now });
  reassembler.addChunk(chunks[0]);
  now += 59999;
  assert.equal(reassembler.state, "receiving");
  now += 1;
  assert.equal(reassembler.state, "expired");
  assert.equal(reassembler.storedBytes, 0);
  expectCode(() => reassembler.addChunk(chunks[1]), "ERR_TRANSFER_EXPIRED");
  expectCode(() => reassembler.assemble(), "ERR_TRANSFER_EXPIRED");
});

test("metadata over the caller's byte budget is refused before storing", () => {
  const { metadata } = makeTransfer();
  expectCode(
    () => new ChunkReassembler(metadata, { maxTotalBytes: 2000 }),
    "ERR_RESOURCE_LIMIT",
  );
  const ok = new ChunkReassembler(metadata, { maxTotalBytes: 2500 });
  assert.equal(ok.state, "receiving");
});

test("invalid metadata and options are rejected", () => {
  const { metadata } = makeTransfer();
  expectCode(
    () => new ChunkReassembler({ ...metadata, chunkCount: 2 }),
    "ERR_VALIDATION",
  );
  expectCode(() => new ChunkReassembler(metadata, { ttlMs: 10 }), "ERR_VALIDATION");
  expectCode(() => new ChunkReassembler(metadata, { maxTotalBytes: 0 }), "ERR_VALIDATION");
});

test("assembled transfer cannot be assembled or extended twice", () => {
  const { metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  for (const chunk of chunks) reassembler.addChunk(chunk);
  reassembler.assemble();
  expectCode(() => reassembler.assemble(), "ERR_TRANSFER_COMPLETE");
  expectCode(() => reassembler.addChunk(chunks[0]), "ERR_TRANSFER_COMPLETE");
});

test("metadata is copied, so later caller mutation cannot change the transfer", () => {
  const { metadata, chunks } = makeTransfer();
  const reassembler = new ChunkReassembler(metadata);
  metadata.chunkCount = 1;
  metadata.totalBytes = 1000;
  assert.equal(reassembler.metadata.chunkCount, 3);
  for (const chunk of chunks) reassembler.addChunk(chunk);
  assert.equal(reassembler.assemble().length, 2500);
});

test("single-chunk and exact-multiple transfers work", () => {
  const single = makeTransfer({ totalBytes: 10, chunkSize: 8192 });
  const a = new ChunkReassembler(single.metadata);
  a.addChunk(single.chunks[0]);
  assert.deepEqual(a.assemble(), single.data);

  const exact = makeTransfer({ totalBytes: 2000, chunkSize: 1000 });
  const b = new ChunkReassembler(exact.metadata);
  b.addChunk(exact.chunks[1]); // final chunk is a full 1000 bytes here
  b.addChunk(exact.chunks[0]);
  assert.deepEqual(b.assemble(), exact.data);
});
