import assert from "node:assert/strict";
import test from "node:test";

import { EncryptedMemory, LensMatePrototype } from "./lensmate-core.mjs";

function makePrototype({ connected = true, playback = { completed: true } } = {}) {
  const played = [];
  const privateAudio = {
    connected,
    async play(answer) {
      played.push(answer);
      if (playback.disconnect) this.connected = false;
      return playback;
    },
  };
  const prototype = new LensMatePrototype({
    privateAudio,
    aiResponder: async ({ question }) => `Answer to: ${question}`,
  });
  return { prototype, privateAudio, played };
}

test("deliberate ask lights capture indicator before capture and plays privately", async () => {
  const { prototype, played } = makePrototype();

  const result = await prototype.ask({
    photo: Buffer.from("fake-photo"),
    question: "What does that sign say?",
  });

  assert.equal(result.ok, true);
  assert.equal(result.delivery, "private-audio");
  assert.equal(result.phoneSpeakerUsed, false);
  assert.deepEqual(played, ["Answer to: What does that sign say?"]);
  assert.ok(
    prototype.events.indexOf("capture-light-on") <
      prototype.events.indexOf("photo-captured"),
  );
  assert.equal(prototype.captureLightOn, false);
  assert.equal(prototype.state, "idle");
});

test("physical mute refuses the question before capture", async () => {
  const { prototype } = makePrototype();
  prototype.setMicrophoneMuted(true);

  const result = await prototype.ask({
    photo: Buffer.from("fake-photo"),
    question: "What am I looking at?",
  });

  assert.deepEqual(result, { ok: false, reason: "microphone-muted" });
  assert.equal(prototype.events.includes("photo-captured"), false);
  assert.equal(prototype.captureLightOn, false);
});

test("missing private audio returns text and never uses phone speaker", async () => {
  const { prototype, played } = makePrototype({ connected: false });

  const result = await prototype.ask({
    photo: Buffer.from("fake-photo"),
    question: "Read this page",
  });

  assert.equal(result.delivery, "text");
  assert.equal(result.phoneSpeakerUsed, false);
  assert.deepEqual(played, []);
});

test("disconnect during playback stops speech without phone-speaker fallback", async () => {
  const { prototype } = makePrototype({
    playback: { completed: false, disconnect: true },
  });

  const result = await prototype.ask({
    photo: Buffer.from("fake-photo"),
    question: "Is that my bus?",
  });

  assert.equal(result.delivery, "text-after-disconnect");
  assert.equal(result.phoneSpeakerUsed, false);
  assert.ok(prototype.events.includes("private-audio-disconnected-speech-stopped"));
});

test("remember stores ciphertext and supports recall then delete", () => {
  const memory = new EncryptedMemory(Buffer.alloc(32, 7));
  const prototype = new LensMatePrototype({
    memory,
    privateAudio: { connected: true, async play() { return { completed: true }; } },
    aiResponder: async () => "unused",
  });

  const id = prototype.remember({
    photo: Buffer.from("photo-bytes"),
    note: "Gate closes at 9 PM",
  });
  const encrypted = prototype.inspectEncryptedMemory(id);

  assert.ok(encrypted.ciphertext);
  assert.equal(encrypted.ciphertext.includes("Gate closes"), false);
  assert.equal(prototype.recall(id).note, "Gate closes at 9 PM");
  assert.deepEqual(prototype.recall(id).photo, Buffer.from("photo-bytes"));
  assert.equal(prototype.deleteMemory(id), true);
  assert.equal(prototype.recall(id), null);
});
