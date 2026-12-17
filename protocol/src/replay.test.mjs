import assert from "node:assert/strict";
import test from "node:test";
import { SequenceWindow } from "./replay.mjs";

test("accepts a clean monotonic sequence starting at 1", () => {
  const window = new SequenceWindow({ sessionId: 42 });
  for (const seq of [1, 2, 3, 4, 5]) {
    assert.deepEqual(window.check(seq), { accepted: true, status: "accepted", highestAccepted: seq });
  }
});

test("first frame must be sequence 1 by default", () => {
  const window = new SequenceWindow({ sessionId: 42 });
  assert.equal(window.check(2).status, "bad_start");
  assert.equal(window.highestAccepted, 0); // rejection did not mutate state
  assert.equal(window.check(1).accepted, true);
  const relaxed = new SequenceWindow({ sessionId: 42, requireStartAtOne: false });
  assert.equal(relaxed.check(500).accepted, true);
});

test("exact replays are rejected, including the latest frame", () => {
  const window = new SequenceWindow({ sessionId: 42 });
  window.check(1);
  window.check(2);
  window.check(3);
  assert.equal(window.check(3).status, "replay");
  assert.equal(window.check(1).status, "replay");
  assert.equal(window.check(2).accepted, false);
});

test("out-of-order frames inside the window fill gaps once", () => {
  const window = new SequenceWindow({ sessionId: 42 });
  window.check(1);
  window.check(4); // 2 and 3 lost or delayed
  assert.equal(window.check(2).accepted, true);
  assert.equal(window.check(3).accepted, true);
  assert.equal(window.check(2).status, "replay");
  assert.equal(window.check(5).accepted, true);
});

test("sequences older than the window are too_old, boundary included", () => {
  const window = new SequenceWindow({ sessionId: 42, windowSize: 4 });
  for (const seq of [1, 2, 3, 4, 5, 6]) window.check(seq);
  // Window remembers 3..6; 2 and below are indistinguishable from replays.
  assert.equal(window.check(3).status, "replay");
  assert.equal(window.check(2).status, "too_old");
  assert.equal(window.check(1).status, "too_old");
});

test("a gap larger than the window slides it fully", () => {
  const window = new SequenceWindow({ sessionId: 42, windowSize: 4 });
  window.check(1);
  assert.equal(window.check(100).accepted, true);
  assert.equal(window.check(99).accepted, true); // inside new window, unseen
  assert.equal(window.check(96).status, "too_old"); // age 4 == windowSize
  assert.equal(window.check(1).status, "too_old");
});

test("implausible forward jumps are rejected without mutating state", () => {
  const window = new SequenceWindow({ sessionId: 42, maxForwardJump: 10 });
  window.check(1);
  assert.equal(window.check(100).status, "jump_too_large");
  assert.equal(window.highestAccepted, 1);
  assert.equal(window.check(2).accepted, true);
});

test("invalid sequences are rejected", () => {
  const window = new SequenceWindow({ sessionId: 42 });
  for (const seq of [0, -1, 1.5, Number.NaN, 2 ** 32, "1", null]) {
    assert.equal(window.check(seq).status, "invalid", String(seq));
  }
  assert.equal(window.check(1).accepted, true);
});

test("peek classifies without mutating", () => {
  const window = new SequenceWindow({ sessionId: 42 });
  assert.equal(window.peek(1), "accepted");
  assert.equal(window.peek(1), "accepted");
  window.check(1);
  assert.equal(window.peek(1), "replay");
  assert.equal(window.peek(2), "accepted");
  assert.equal(window.highestAccepted, 1);
});

test("frames for another session are rejected", () => {
  const window = new SequenceWindow({ sessionId: 42 });
  assert.equal(window.checkFrame({ sessionId: 43, sequence: 1 }).status, "wrong_session");
  assert.equal(window.checkFrame({ sessionId: 42, sequence: 1 }).accepted, true);
  // A new session gets a fresh window; sequence restart is only safe there.
  const nextSession = new SequenceWindow({ sessionId: 43 });
  assert.equal(nextSession.checkFrame({ sessionId: 43, sequence: 1 }).accepted, true);
});

test("constructor arguments are validated", () => {
  assert.throws(() => new SequenceWindow({ sessionId: -1 }), /sessionId/);
  assert.throws(() => new SequenceWindow({ sessionId: 1, windowSize: 0 }), /windowSize/);
  assert.throws(() => new SequenceWindow({ sessionId: 1, windowSize: 2048 }), /windowSize/);
});
