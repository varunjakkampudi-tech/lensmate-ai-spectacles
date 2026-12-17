import test from "node:test";
import assert from "node:assert/strict";
import { askLensMate, createInitialState, disconnectPrivateAudio } from "./state.mjs";

test("phone prototype asks with no capture light and simulated private audio", () => {
  const result = askLensMate(createInitialState(), {
    hasPhoto: true,
    question: "What does that sign say?",
  });
  assert.equal(result.delivery, "private-audio-simulated");
  assert.match(result.events.join(" "), /no capture light/);
});

test("phone prototype refuses muted questions before capture", () => {
  const result = askLensMate(
    { ...createInitialState(), microphoneMuted: true },
    { hasPhoto: true, question: "What is this?" },
  );
  assert.equal(result.delivery, "none");
  assert.match(result.status, /muted/);
});

test("private audio disconnect fails closed to text", () => {
  const asked = askLensMate(createInitialState(), {
    hasPhoto: true,
    question: "Explain this page",
  });
  const disconnected = disconnectPrivateAudio(asked);
  assert.equal(disconnected.delivery, "text-only");
  assert.match(disconnected.events.join(" "), /no phone-speaker fallback/);
});

test("bus check refuses confirmation without reliable data", () => {
  const result = askLensMate(createInitialState(), {
    hasPhoto: true,
    question: "Is that my bus?",
  });
  assert.match(result.answer, /cannot confirm/);
});
