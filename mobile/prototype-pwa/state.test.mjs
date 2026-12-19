import test from "node:test";
import assert from "node:assert/strict";
import {
  advancePlayback,
  applyDeviceEvent,
  askLensMate,
  beginAsk,
  completeAsk,
  createInitialState,
  disconnectPrivateAudio,
  failAsk,
  estimateSpeechSeconds,
  pausePlayback,
  planCloudImageSize,
  resumePlayback,
  stopPlayback,
} from "./state.mjs";

function pairedState() {
  let state = createInitialState();
  state = applyDeviceEvent(state, { type: "START_PAIRING" });
  state = applyDeviceEvent(state, { type: "PAIR_SUCCESS" });
  return state;
}

test("unpaired ask is refused before anything else", () => {
  const result = askLensMate(createInitialState(), { hasPhoto: true, question: "What does that sign say?" });
  assert.equal(result.delivery, "none");
  assert.match(result.status, /not paired/);
});

test("paired ask uses simulated private audio, no capture light", () => {
  const result = askLensMate(pairedState(), { hasPhoto: true, question: "What does that sign say?" });
  assert.equal(result.delivery, "private-audio-simulated");
  assert.equal(result.playback.state, "playing");
  assert.match(result.events.join(" "), /no capture light/);
});

test("muted question is refused before capture", () => {
  const muted = applyDeviceEvent(pairedState(), { type: "SET_MUTED", muted: true });
  const result = askLensMate(muted, { hasPhoto: true, question: "What is this?" });
  assert.equal(result.delivery, "none");
  assert.match(result.status, /muted/);
});

test("private audio disconnect mid-playback fails closed to text", () => {
  const asked = askLensMate(pairedState(), { hasPhoto: true, question: "Explain this page" });
  assert.equal(asked.playback.state, "playing");
  const disconnected = disconnectPrivateAudio(asked);
  assert.equal(disconnected.delivery, "text-only");
  assert.equal(disconnected.playback.state, "stopped");
  assert.match(disconnected.events.join(" "), /no phone-speaker fallback/);
});

test("device disconnect during an in-flight ask cancels presentation to text", () => {
  let state = beginAsk(pairedState());
  assert.equal(state.askInFlight, true);
  state = applyDeviceEvent(state, { type: "DISCONNECT" });
  assert.equal(state.askInFlight, false);
  // Even if a late broker answer arrives, it can only be text.
  const late = completeAsk(state, "Late answer", "broker");
  assert.equal(late.delivery, "text-only");
  assert.equal(late.playback.state, "idle");
});

test("turning private audio ON is not treated as losing it", () => {
  let state = pairedState();
  state = applyDeviceEvent(state, { type: "SET_PRIVATE_AUDIO", connected: false });
  state = applyDeviceEvent(state, { type: "SET_PRIVATE_AUDIO", connected: true });
  assert.equal(state.device.privateAudioConnected, true);
  assert.doesNotMatch(state.status, /Private audio unavailable/);
});

test("forget during playback stops speech and unpairs", () => {
  const asked = askLensMate(pairedState(), { hasPhoto: true, question: "Explain this page" });
  const forgotten = applyDeviceEvent(asked, { type: "FORGET" });
  assert.equal(forgotten.device.link, "unpaired");
  assert.equal(forgotten.playback.state, "stopped");
  assert.equal(forgotten.delivery, "text-only");
});

test("playback pause/resume/stop and resume refusal without private route", () => {
  let state = askLensMate(pairedState(), { hasPhoto: true, question: "Explain this page" });
  state = pausePlayback(state);
  assert.equal(state.playback.state, "paused");
  state = resumePlayback(state);
  assert.equal(state.playback.state, "playing");

  state = pausePlayback(state);
  state = applyDeviceEvent(state, { type: "SET_PRIVATE_AUDIO", connected: false });
  assert.equal(state.playback.state, "stopped");
  assert.equal(resumePlayback(state).playback.state, "stopped");

  const playing = askLensMate(pairedState(), { hasPhoto: true, question: "Explain this page" });
  assert.equal(stopPlayback(playing).delivery, "text-only");
});

test("playback advances to finished and speech estimate is bounded", () => {
  let state = askLensMate(pairedState(), { hasPhoto: true, question: "Explain this page" });
  state = advancePlayback(state, 0.5);
  assert.equal(state.playback.progress, 0.5);
  state = advancePlayback(state, 0.6);
  assert.equal(state.playback.state, "finished");
  assert.equal(estimateSpeechSeconds(""), 2);
  assert.equal(estimateSpeechSeconds("word ".repeat(500)), 60);
});

test("bus question refuses confirmation without reliable data", () => {
  const result = askLensMate(pairedState(), { hasPhoto: true, question: "Is that my bus?" });
  assert.match(result.answer, /cannot confirm/);
});

test("cloud image plan caps the long edge for landscape and portrait photos", () => {
  assert.deepEqual(planCloudImageSize(4032, 3024), { width: 1280, height: 960, resized: true });
  assert.deepEqual(planCloudImageSize(3024, 4032), { width: 960, height: 1280, resized: true });
});

test("cloud image plan never upscales a small photo and rejects bad dimensions", () => {
  assert.deepEqual(planCloudImageSize(800, 600), { width: 800, height: 600, resized: false });
  assert.throws(() => planCloudImageSize(0, 600), /positive/);
});

test("failed or restarted ask never leaves a stale answer looking current", () => {
  const answered = completeAsk(pairedState(), "Old answer", "mock");
  assert.equal(answered.answer, "Old answer");
  const failed = failAsk(answered, "Broker failed");
  assert.equal(failed.answer, "");
  assert.equal(failed.delivery, "none");
  const restarted = beginAsk(answered);
  assert.equal(restarted.answer, "");
  assert.equal(restarted.playback.state, "idle");
});
