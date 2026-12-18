import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  buildPairingConfirmationDigestInput,
  buildPairingRepeatRequestDigestInput,
  decodeFrame,
} from "./codec.mjs";
import { PhonePairingSender } from "./pairing-sender.mjs";

const ATTEMPT = {
  sessionId: 0x01020304,
  glassesFingerprintHex: "11".repeat(32),
  phoneFingerprintHex: "22".repeat(32),
  glassesEphemeralPublicKeyHex: "33".repeat(32),
  phoneEphemeralPublicKeyHex: "44".repeat(32),
};

function makeSender(overrides = {}) {
  const sent = [];
  let now = 1_000_000;
  let sequence = 10;
  const sender = new PhonePairingSender({
    attempt: ATTEMPT,
    deadlineMs: now + 60_000,
    nowMs: () => now,
    nextSequence: () => sequence++,
    sendFrame: async (frame, meta) => {
      sent.push({ frame: Uint8Array.from(frame), ...meta });
    },
    ...overrides,
  });
  return {
    sender,
    sent,
    advance: (ms) => {
      now += ms;
    },
  };
}

test("construction sends nothing; only an explicit owner decision sends", async () => {
  const { sender, sent } = makeSender();
  assert.equal(sent.length, 0);
  assert.equal(sender.state, "awaiting_owner_decision");
  await assert.rejects(() => sender.ownerDecision("auto"), /decision must be one of/);
  await assert.rejects(() => sender.ownerDecision(true), /decision must be one of/);
  assert.equal(sent.length, 0);

  const { payload } = await sender.ownerDecision("codes_match");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].type, "pairing_confirmation");
  const decoded = decodeFrame(sent[0].frame);
  assert.equal(decoded.version, 1);
  assert.equal(decoded.sessionId, 0);
  assert.equal(decoded.sequence, 10);
  assert.equal(decoded.payload.confirmed, true);
  assert.equal(decoded.payload.sessionId, ATTEMPT.sessionId);
  const { attemptDigestHex, ...digestParams } = payload;
  const expectedDigest = createHash("sha256")
    .update(buildPairingConfirmationDigestInput(digestParams))
    .digest("hex");
  assert.equal(payload.attemptDigestHex, expectedDigest);
  assert.equal("code" in payload, false);
  assert.equal(sender.state, "decision_sent");
  await assert.rejects(
    () => sender.ownerDecision("codes_match"),
    (error) => error.code === "ERR_PAIRING_DECISION_ALREADY_SENT",
  );
  await assert.rejects(
    () => sender.ownerDecision("repeat_code"),
    (error) => error.code === "ERR_PAIRING_DECISION_ALREADY_SENT",
  );
  assert.equal(sent.length, 1);
});

test("codes_mismatch sends confirmed=false exactly once", async () => {
  const { sender, sent } = makeSender();
  const { payload } = await sender.ownerDecision("codes_mismatch");
  assert.equal(payload.confirmed, false);
  assert.equal(decodeFrame(sent[0].frame).payload.confirmed, false);
  assert.equal(sent.length, 1);
});

test("repeat requests are ordinal, rate-bounded and capped at two", async () => {
  const { sender, sent, advance } = makeSender();
  // Too soon after the initial private play.
  await assert.rejects(
    () => sender.ownerDecision("repeat_code"),
    (error) => error.code === "ERR_PAIRING_REPEAT_RATE_LIMITED",
  );
  assert.equal(sent.length, 0);
  advance(1000);
  const { payload: first } = await sender.ownerDecision("repeat_code");
  assert.equal(first.requestId, 1);
  const decoded = decodeFrame(sent[0].frame);
  assert.equal(decoded.type, "pairing_repeat_request");
  assert.equal(decoded.version, 1);
  assert.equal(decoded.sessionId, 0);
  const { requestDigestHex, ...repeatParams } = first;
  assert.equal(
    requestDigestHex,
    createHash("sha256")
      .update(buildPairingRepeatRequestDigestInput(repeatParams))
      .digest("hex"),
  );
  assert.equal("code" in first, false);
  advance(999);
  await assert.rejects(
    () => sender.ownerDecision("repeat_code"),
    (error) => error.code === "ERR_PAIRING_REPEAT_RATE_LIMITED",
  );
  advance(1);
  const { payload: second } = await sender.ownerDecision("repeat_code");
  assert.equal(second.requestId, 2);
  assert.equal(sender.repeatsRemaining, 0);
  advance(5000);
  await assert.rejects(
    () => sender.ownerDecision("repeat_code"),
    (error) => error.code === "ERR_PAIRING_REPEAT_LIMIT",
  );
  assert.equal(sent.length, 2);
  // Owner can still decide after repeats.
  await sender.ownerDecision("codes_match");
  assert.equal(sent.length, 3);
});

test("expired deadline sends nothing", async () => {
  const { sender, sent, advance } = makeSender();
  advance(60_000);
  await assert.rejects(
    () => sender.ownerDecision("codes_match"),
    (error) => error.code === "ERR_PAIRING_EXPIRED",
  );
  await assert.rejects(
    () => sender.ownerDecision("repeat_code"),
    (error) => error.code === "ERR_PAIRING_EXPIRED",
  );
  assert.equal(sent.length, 0);
});

test("wire expiry is clamped to the remaining pairing window", async () => {
  const { sender, advance } = makeSender({ expiresInMs: 60_000 });
  advance(45_000);
  const { payload } = await sender.ownerDecision("codes_match");
  assert.equal(payload.expiresInMs, 15_000);
});

test("transport failure consumes the decision and repeat (no duplicate send)", async () => {
  let calls = 0;
  const failing = makeSender({
    sendFrame: async () => {
      calls += 1;
      throw new Error("link down");
    },
  });
  await assert.rejects(() => failing.sender.ownerDecision("codes_match"), /link down/);
  await assert.rejects(
    () => failing.sender.ownerDecision("codes_match"),
    (error) => error.code === "ERR_PAIRING_DECISION_ALREADY_SENT",
  );
  assert.equal(calls, 1);

  const failingRepeat = makeSender({
    sendFrame: async () => {
      calls += 1;
      throw new Error("link down");
    },
  });
  failingRepeat.advance(1000);
  await assert.rejects(
    () => failingRepeat.sender.ownerDecision("repeat_code"),
    /link down/,
  );
  assert.equal(failingRepeat.sender.repeatsSent, 1);
});

test("close() before a decision prevents any send", async () => {
  const { sender, sent } = makeSender();
  sender.close();
  await assert.rejects(
    () => sender.ownerDecision("codes_match"),
    (error) => error.code === "ERR_PAIRING_DECISION_ALREADY_SENT",
  );
  assert.equal(sent.length, 0);
});
