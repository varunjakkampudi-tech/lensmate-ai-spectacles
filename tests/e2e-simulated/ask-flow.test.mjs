// End-to-end simulated ask flow: glasses protocol <-> phone PWA logic
// <-> broker (mock provider).
//
// Chain under test, using only existing modules:
//   glasses side  protocol/src (bootstrap hello, mutual signed-ephemeral
//                 auth over wire frames, sealed session frames, chunked
//                 media transfer) driven by a small simulated-glasses
//                 driver below — this stands in for firmware host logic,
//                 it does not run the C firmware.
//   phone side    mobile/prototype-pwa state/device/broker/flows/memory
//                 logic exactly as the PWA uses it.
//   broker side   broker/src/app.mjs createBrokerServer in mock provider
//                 mode on an ephemeral localhost port, reached through the
//                 PWA broker client's real fetch path.
//
// Proves (in simulation): deliberate-press-only capture, physical-mute
// refusal before capture and before any broker call, per-send consent,
// sealed transport of the photo, private-audio playback state, fail-closed
// to text (never phone speaker) when the private route drops before or
// during playback, encrypted remember/recall, and that no capture-light
// field or event exists anywhere in the flow.
// Does not prove: camera/mic/speaker/radio behaviour, BLE pairing, OS audio
// routing, speech recognition (the question is the PWA sign preset), image
// resizing (canvas work; only the size plan is checked), or real provider
// answers (broker mock mode). No real secrets: keys are generated in
// memory per run and the broker token is an obvious fake.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  ChunkReassembler,
  ProtocolError,
  beginSessionHandshake,
  decodeFrame,
  encodeAuthChallengeFrame,
  encodeAuthResponseFrame,
  encodeFrame,
  generateIdentityKeyPair,
  generateSessionId,
  negotiateSessionVersion,
  openSealedFrame,
  sealInnerFrame,
  validatePayload,
  verifyAuthResponseFrame,
} from "../../protocol/src/index.mjs";
import { createBrokerServer } from "../../broker/src/app.mjs";
import { askBroker } from "../../mobile/prototype-pwa/broker.mjs";
import { askBlockReason } from "../../mobile/prototype-pwa/device.mjs";
import { ASK_PRESETS } from "../../mobile/prototype-pwa/flows.mjs";
import {
  createMemoryRecord,
  decryptRecord,
  encryptRecord,
  generateMemoryKey,
  searchMemories,
} from "../../mobile/prototype-pwa/memory.mjs";
import {
  advancePlayback,
  applyDeviceEvent,
  askLensMate,
  beginAsk,
  completeAsk,
  createInitialState,
  disconnectPrivateAudio,
  planCloudImageSize,
  resumePlayback,
} from "../../mobile/prototype-pwa/state.mjs";

const FAKE_BROKER_TOKEN = "fake-simulated-device-token";
const SIGN_QUESTION = ASK_PRESETS.find((preset) => preset.id === "sign").question;

// Synthetic JPEG bytes (magic header + deterministic filler + EOI). Large
// enough to need several media chunks at the chunk size used below.
function syntheticJpeg(totalBytes = 9000) {
  const bytes = new Uint8Array(totalBytes);
  bytes.set([0xff, 0xd8, 0xff, 0xe0], 0);
  for (let i = 4; i < totalBytes - 2; i += 1) bytes[i] = (i * 31 + 7) % 251;
  bytes.set([0xff, 0xd9], totalBytes - 2);
  return bytes;
}

// ------------------------------------------------------------ simulated link
//
// One glasses endpoint + one phone endpoint with a real protocol session
// between them. Every session message travels as sealed wire bytes and is
// opened by the peer; nothing is passed by reference. `innerLog` records
// every opened inner frame in order for assertions.

const MEDIA_CAPS = {
  version: 1,
  photo: [{ codec: "jpeg", maxWidth: 1920, maxHeight: 1440, maxBytes: 2097152 }],
  video: [{
    codec: "mp4", maxWidth: 1280, maxHeight: 720, maxFps: 30,
    maxDurationMs: 60000, maxBitrateBps: 4000000, maxBytes: 33554432,
  }],
  audio: [{ codec: "opus", sampleRateHz: 16000, channels: 1, bitrateBps: 24000 }],
};
function makeLink() {
  const glassesIdentity = generateIdentityKeyPair();
  const phoneIdentity = generateIdentityKeyPair();
  const sessionId = generateSessionId();

  // Bootstrap hello (version 1 framing) + version negotiation, fail-closed
  // to a version 2 session.
  const hello = encodeFrame({
    type: "hello_request",
    sessionId: 0,
    sequence: 1,
    payload: {
      deviceId: "simulated-glasses-01",
      supportedVersions: [1, 2],
      capabilities: ["photo", "audio_request", "remember"],
      firmwareVersion: "0.1.0",
      hardwareRevision: "simulated-1",
      mediaCaps: MEDIA_CAPS,
    },
  });
  assert.equal(decodeFrame(hello).type, "hello_request");
  assert.equal(negotiateSessionVersion([1, 2], [1, 2]), 2);

  const glassesHandshake = beginSessionHandshake({
    role: "glasses",
    sessionId,
    localIdentityPrivateKey: glassesIdentity.privateKey,
    peerIdentityPublicKeyHex: phoneIdentity.publicKeyHex,
    peerIdentityFingerprintHex: phoneIdentity.fingerprintHex,
  });
  const phoneHandshake = beginSessionHandshake({
    role: "phone",
    sessionId,
    localIdentityPrivateKey: phoneIdentity.privateKey,
    peerIdentityPublicKeyHex: glassesIdentity.publicKeyHex,
  });

  // Mutual signed-ephemeral auth over version 2 wire frames.
  const phoneChallenge = encodeAuthChallengeFrame(phoneHandshake, 2);
  const glassesResponse = encodeAuthResponseFrame(glassesHandshake, phoneChallenge, 2);
  const glassesChallenge = encodeAuthChallengeFrame(glassesHandshake, 3);
  verifyAuthResponseFrame(phoneHandshake, glassesResponse);
  const phoneResponse = encodeAuthResponseFrame(phoneHandshake, glassesChallenge, 3);
  verifyAuthResponseFrame(glassesHandshake, phoneResponse);

  const glassesSession = glassesHandshake.complete();
  const phoneSession = phoneHandshake.complete();

  const link = {
    sessionId,
    muted: false,
    captureState: "idle",
    glassesEvents: [],
    innerLog: [], // { direction, type, payload }
    wireLog: [], // { direction, bytes } sealed frames only
    pwa: createInitialState(),

    sendToPhone(type, payload) {
      const bytes = sealInnerFrame(glassesSession, { type, payload });
      link.wireLog.push({ direction: "glasses_to_phone", bytes });
      assert.equal(decodeFrame(bytes).type, "sealed_frame");
      const inner = openSealedFrame(phoneSession, bytes);
      assert.equal(inner.type, type);
      link.innerLog.push({ direction: "glasses_to_phone", type, payload: inner.payload });
      return inner;
    },

    sendToGlasses(type, payload) {
      const bytes = sealInnerFrame(phoneSession, { type, payload });
      link.wireLog.push({ direction: "phone_to_glasses", bytes });
      assert.equal(decodeFrame(bytes).type, "sealed_frame");
      const inner = openSealedFrame(glassesSession, bytes);
      assert.equal(inner.type, type);
      link.innerLog.push({ direction: "phone_to_glasses", type, payload: inner.payload });
      return inner;
    },

    // Pair the PWA's simulated device state to match the protocol session.
    pairPwa() {
      link.pwa = applyDeviceEvent(link.pwa, { type: "START_PAIRING" });
      link.pwa = applyDeviceEvent(link.pwa, { type: "PAIR_SUCCESS" });
      assert.equal(link.pwa.device.link, "paired");
      assert.equal(link.pwa.device.privateAudioConnected, true);
    },

    // Flip the simulated physical mute switch: glasses report it over the
    // sealed session and the phone mirrors it into PWA device state.
    setMuted(muted) {
      link.muted = muted;
      link.glassesEvents.push(muted ? "mute-switch-muted" : "mute-switch-unmuted");
      link.sendToPhone("device_status", {
        batteryPercent: 82,
        charging: false,
        muteState: muted ? "muted" : "unmuted",
        captureState: link.captureState === "idle" ? "idle" : "capturing_photo",
        storageFreeBytes: 1048576,
      });
      link.pwa = applyDeviceEvent(link.pwa, { type: "SET_MUTED", muted });
    },

    // One deliberate ask press on the glasses. While muted the press is
    // refused on the glasses: a cancel frame, no capture, no media.
    // Unmuted: control event, capture state, then the photo as chunked
    // sealed media. Capture happens only inside this press — there is no
    // ambient path that produces frames.
    pressAsk({ photoBytes, requestId = 41, transferId = 7 } = {}) {
      link.glassesEvents.push("ask-pressed");
      if (link.muted) {
        link.glassesEvents.push("ask-refused-muted");
        const cancel = link.sendToPhone("cancel", {
          target: "capture",
          reason: "muted",
          requestId,
        });
        return { refused: true, reason: "muted", frames: [cancel] };
      }
      const frames = [];
      frames.push(link.sendToPhone("control_event", { event: "ask", requestId, uptimeMs: 60000 }));
      link.captureState = "capturing_photo";
      link.glassesEvents.push("photo-captured-no-capture-light");
      frames.push(link.sendToPhone("capture_state", {
        state: "capturing_photo",
        requestId,
        muteState: "unmuted",
        mediaKind: "photo",
        startedAtUptimeMs: 60000,
      }));
      const chunkSize = 4096;
      const metadata = {
        transferId,
        requestId,
        kind: "photo",
        mimeType: "image/jpeg",
        totalBytes: photoBytes.length,
        chunkSize,
        chunkCount: Math.ceil(photoBytes.length / chunkSize),
        sha256Hex: createHash("sha256").update(photoBytes).digest("hex"),
        width: 2560,
        height: 1440,
      };
      frames.push(link.sendToPhone("media_metadata", metadata));
      for (let index = 0; index < metadata.chunkCount; index += 1) {
        frames.push(link.sendToPhone("media_chunk", {
          transferId,
          chunkIndex: index,
          data: photoBytes.subarray(index * chunkSize, (index + 1) * chunkSize),
        }));
      }
      link.captureState = "idle";
      frames.push(link.sendToPhone("capture_state", {
        state: "idle",
        requestId: 0,
        muteState: "unmuted",
      }));
      return { refused: false, frames, metadata };
    },

    close() {
      glassesSession.close();
      phoneSession.close();
    },
  };

  // session_ready is the first phone->glasses sealed frame.
  const ready = link.sendToGlasses("session_ready", {
    heartbeatIntervalMs: 5000,
    maxFrameBytes: 16384,
    maxChunkBytes: 8192,
    authMethod: "signed_ephemeral_x25519",
  });
  assert.equal(ready.type, "session_ready");
  link.pairPwa();
  return link;
}

// Phone side: reassemble the photo from the opened media frames. Chunks are
// fed in reverse order to prove the transfer survives reordering, and the
// bytes are released only after the SHA-256 check inside assemble().
function phoneReceivePhoto(frames) {
  const metadata = frames.find((frame) => frame.type === "media_metadata").payload;
  const chunks = frames.filter((frame) => frame.type === "media_chunk").map((frame) => frame.payload);
  const reassembler = new ChunkReassembler(metadata);
  for (const chunk of [...chunks].reverse()) reassembler.addChunk(chunk);
  assert.equal(reassembler.isComplete, true);
  return reassembler.assemble();
}

// ------------------------------------------------------------- broker (mock)

async function startBrokerMock(t) {
  const logs = [];
  const server = createBrokerServer(
    {
      host: "127.0.0.1",
      port: 0,
      deviceTokens: [{ id: "simulated-phone", token: FAKE_BROKER_TOKEN }],
      providerMode: "mock",
    },
    { logger: (entry) => logs.push(entry) },
  );
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await server.broker.shutdown(500);
    server.closeAllConnections?.();
  });
  const url = `http://127.0.0.1:${server.address().port}`;

  // Counting fetch wrapper so tests can prove exactly when the broker was
  // (and was not) contacted, and with what body.
  const calls = [];
  const fetchImpl = async (target, options = {}) => {
    calls.push({
      url: String(target),
      body: options.body ? JSON.parse(options.body) : null,
    });
    return fetch(target, options);
  };
  return { url, logs, calls, fetchImpl };
}

// Drive the happy path up to a playing answer; returns everything a test
// needs to keep asserting on.
async function runAskToPlayback(t) {
  const link = makeLink();
  t.after(() => link.close());
  const broker = await startBrokerMock(t);
  const photoBytes = syntheticJpeg();

  // Nothing captures before the deliberate press: a heartbeat alone
  // produces no capture or media frames.
  link.sendToPhone("heartbeat", { uptimeMs: 59000 });
  assert.equal(
    link.innerLog.some((entry) => entry.type === "capture_state" || entry.type === "media_chunk"),
    false,
  );

  const press = link.pressAsk({ photoBytes });
  assert.equal(press.refused, false);
  assert.deepEqual(
    press.frames.map((frame) => frame.type),
    ["control_event", "capture_state", "media_metadata", "media_chunk", "media_chunk", "media_chunk", "capture_state"],
  );
  assert.equal(press.frames[0].payload.event, "ask");

  const received = phoneReceivePhoto(press.frames);
  assert.deepEqual(received, photoBytes);

  // Cloud-copy contract: the long edge is planned down to the 1280px cap
  // (the actual canvas re-encode is browser work, not simulated here).
  assert.deepEqual(planCloudImageSize(2560, 1440), { width: 1280, height: 720, resized: true });
  const imageDataUrl = `data:image/jpeg;base64,${Buffer.from(received).toString("base64")}`;

  assert.equal(askBlockReason(link.pwa.device), "");
  link.pwa = beginAsk(link.pwa);

  // Per-send consent: without it the PWA client refuses before any fetch.
  await assert.rejects(
    askBroker({
      url: broker.url,
      token: FAKE_BROKER_TOKEN,
      question: SIGN_QUESTION,
      imageDataUrl,
      consentToCloud: false,
      fetchImpl: broker.fetchImpl,
    }),
    /explicit consent/,
  );
  assert.equal(broker.calls.length, 0);

  const result = await askBroker({
    url: broker.url,
    token: FAKE_BROKER_TOKEN,
    question: SIGN_QUESTION,
    imageDataUrl,
    consentToCloud: true,
    fetchImpl: broker.fetchImpl,
  });
  assert.equal(result.providerMode, "mock");
  assert.match(result.answer, /Mock broker answer/);
  assert.equal(broker.calls.length, 1);
  assert.equal(broker.calls[0].body.consentToCloud, true);
  assert.equal(broker.calls[0].body.question, SIGN_QUESTION);
  assert.match(broker.calls[0].body.imageDataUrl, /^data:image\/jpeg;base64,/);
  // Broker logs carry no question, answer, or token.
  const logText = JSON.stringify(broker.logs);
  assert.equal(logText.includes(FAKE_BROKER_TOKEN), false);
  assert.equal(logText.includes(SIGN_QUESTION), false);
  assert.equal(logText.includes(result.answer), false);

  link.pwa = completeAsk(link.pwa, result.answer, "broker");
  return { link, broker, photoBytes, imageDataUrl, answer: result.answer };
}

// ------------------------------------------------------------------- tests

test("deliberate ask: sealed photo to broker mock, answer on private audio", async (t) => {
  const { link, answer } = await runAskToPlayback(t);

  assert.equal(link.pwa.answer, answer);
  assert.equal(link.pwa.delivery, "private-audio-simulated");
  assert.equal(link.pwa.playback.state, "playing");
  assert.match(link.pwa.events.join("\n"), /Deliberate capture received \(no capture light\)/);
  assert.match(link.pwa.events.join("\n"), /simulated private-audio playback started/);
  assert.equal(link.captureState, "idle");

  // The photo and question never travelled in plaintext on the glasses link:
  // every wire frame is a sealed_frame and none contains the JPEG header
  // run or the question text.
  for (const { bytes } of link.wireLog) {
    assert.equal(decodeFrame(bytes).type, "sealed_frame");
    assert.equal(Buffer.from(bytes).includes(SIGN_QUESTION), false);
    assert.equal(Buffer.from(bytes).includes(Buffer.from([0xff, 0xd8, 0xff, 0xe0])), false);
  }
});

test("muted ask is refused before capture and before any broker call", async (t) => {
  const link = makeLink();
  t.after(() => link.close());
  const broker = await startBrokerMock(t);

  link.setMuted(true);
  const status = link.innerLog.at(-1);
  assert.equal(status.type, "device_status");
  assert.equal(status.payload.muteState, "muted");
  assert.match(askBlockReason(link.pwa.device), /muted/i);

  const press = link.pressAsk({ photoBytes: syntheticJpeg() });
  assert.equal(press.refused, true);
  assert.equal(press.reason, "muted");
  assert.deepEqual(press.frames.map((frame) => frame.type), ["cancel"]);
  assert.equal(press.frames[0].payload.reason, "muted");
  // No capture state, no media, glasses never left idle.
  assert.equal(
    link.innerLog.some((entry) => entry.type === "capture_state" || entry.type.startsWith("media_")),
    false,
  );
  assert.equal(link.captureState, "idle");
  assert.ok(link.glassesEvents.includes("ask-refused-muted"));

  // The PWA refuses the same ask independently, and the broker is never
  // contacted in either refusal path.
  const refused = askLensMate(link.pwa, { hasPhoto: true, question: SIGN_QUESTION });
  assert.match(refused.status, /muted/i);
  assert.equal(refused.answer, "");
  assert.equal(broker.calls.length, 0);
  assert.equal(broker.logs.length, 0);

  // Unmuting clears the block again.
  link.setMuted(false);
  assert.equal(askBlockReason(link.pwa.device), "");
});

test("private-audio disconnect during playback fails closed to text", async (t) => {
  const { link, answer } = await runAskToPlayback(t);
  link.pwa = advancePlayback(link.pwa, 0.4);
  assert.equal(link.pwa.playback.state, "playing");

  link.pwa = disconnectPrivateAudio(link.pwa);
  assert.equal(link.pwa.playback.state, "stopped");
  assert.equal(link.pwa.playback.progress, 0.4);
  assert.equal(link.pwa.delivery, "text-only");
  assert.equal(link.pwa.answer, answer); // text remains
  assert.match(link.pwa.status, /Phone speaker not used/);

  // A stopped answer never resumes without the private route.
  const resumed = resumePlayback({ ...link.pwa, playback: { state: "paused", progress: 0.4 } });
  assert.equal(resumed.playback.state, "stopped");
  assert.equal(resumed.delivery, "text-only");
  assert.match(resumed.status, /Phone speaker not used/);

  // Phone tells the glasses to stop speech over the sealed session.
  const stop = link.sendToGlasses("control_event", {
    event: "stop_speech",
    requestId: 42,
    uptimeMs: 61000,
  });
  assert.equal(stop.payload.event, "stop_speech");

  // A full link disconnect afterwards changes nothing about delivery.
  link.pwa = applyDeviceEvent(link.pwa, { type: "DISCONNECT" });
  assert.equal(link.pwa.device.link, "disconnected");
  assert.equal(link.pwa.delivery, "text-only");
  assert.equal(link.pwa.answer, answer);
  assert.match(link.pwa.status, /Phone speaker not used/);
});

test("private audio lost before the answer arrives: text only, no speech", async (t) => {
  const link = makeLink();
  t.after(() => link.close());
  const broker = await startBrokerMock(t);

  const press = link.pressAsk({ photoBytes: syntheticJpeg() });
  const received = phoneReceivePhoto(press.frames);
  const imageDataUrl = `data:image/jpeg;base64,${Buffer.from(received).toString("base64")}`;

  link.pwa = beginAsk(link.pwa);
  assert.equal(link.pwa.askInFlight, true);
  link.pwa = disconnectPrivateAudio(link.pwa);
  assert.equal(link.pwa.askInFlight, false);
  assert.match(link.pwa.status, /Phone speaker not used/);

  // The broker answer may still arrive as text; speech never starts.
  const result = await askBroker({
    url: broker.url,
    token: FAKE_BROKER_TOKEN,
    question: SIGN_QUESTION,
    imageDataUrl,
    consentToCloud: true,
    fetchImpl: broker.fetchImpl,
  });
  link.pwa = completeAsk(link.pwa, result.answer, "broker");
  assert.equal(link.pwa.answer, result.answer);
  assert.equal(link.pwa.delivery, "text-only");
  assert.equal(link.pwa.playback.state, "idle");
  assert.match(link.pwa.status, /Phone speaker not used/);
  assert.match(link.pwa.events.join("\n"), /text only, phone speaker not used/);
});

test("remember then recall: encrypted at rest, searchable after decrypt", async (t) => {
  const { link, imageDataUrl, answer } = await runAskToPlayback(t);

  // Deliberate remember press on the glasses.
  const remember = link.sendToPhone("control_event", {
    event: "remember",
    requestId: 43,
    uptimeMs: 62000,
  });
  assert.equal(remember.payload.event, "remember");

  const note = "Synthetic sign memory note";
  const record = createMemoryRecord({
    kind: "answer",
    title: "Sign reading",
    note,
    tags: ["sign"],
    photoDataUrl: imageDataUrl,
    answer,
  });
  const key = await generateMemoryKey();
  const envelope = await encryptRecord(key, record);

  // Envelope is ciphertext only: no title, note, answer, or photo plaintext.
  assert.deepEqual(Object.keys(envelope).sort(), ["byteSize", "ciphertext", "id", "iv", "v"]);
  const stored = JSON.stringify(envelope);
  assert.equal(stored.includes(note), false);
  assert.equal(stored.includes("Sign reading"), false);
  assert.equal(stored.includes(answer), false);
  assert.equal(stored.includes(imageDataUrl.slice(0, 80)), false);

  // Recall decrypts back to the same record and is findable by search.
  const recalled = await decryptRecord(key, envelope);
  assert.equal(recalled.id, record.id);
  assert.equal(recalled.note, note);
  assert.equal(recalled.answer, answer);
  assert.equal(recalled.photoDataUrl, imageDataUrl);
  assert.equal(searchMemories([recalled], { query: "sign" }).length, 1);
  assert.equal(searchMemories([recalled], { query: "unrelated" }).length, 0);

  // A different key cannot recall it.
  const wrongKey = await generateMemoryKey();
  await assert.rejects(decryptRecord(wrongKey, envelope));
});

test("no capture light exists in the protocol, schema, or flow events", async (t) => {
  const { link } = await runAskToPlayback(t);
  link.setMuted(true);
  link.pressAsk({ photoBytes: syntheticJpeg() });

  // No inner payload in the whole flow carries a light/LED field.
  const collectKeys = (value, keys = []) => {
    if (value && typeof value === "object" && !(value instanceof Uint8Array)) {
      for (const [key, child] of Object.entries(value)) {
        keys.push(key);
        collectKeys(child, keys);
      }
    }
    return keys;
  };
  for (const entry of link.innerLog) {
    for (const key of collectKeys(entry.payload)) {
      assert.doesNotMatch(key, /light|led/i, `${entry.type} payload key ${key}`);
    }
  }

  // The codec rejects a capture-light field outright (unknown field), so a
  // peer cannot add one without a protocol change.
  assert.throws(
    () => validatePayload("capture_state", {
      state: "capturing_photo",
      requestId: 1,
      muteState: "unmuted",
      mediaKind: "photo",
      captureLight: true,
    }),
    (error) => error instanceof ProtocolError && error.field === "capture_state.captureLight",
  );

  // The protocol schema/constants define no such field either.
  for (const file of ["../../protocol/schema.json", "../../protocol/constants.json"]) {
    const text = readFileSync(new URL(file, import.meta.url), "utf8");
    assert.doesNotMatch(text, /captureLight|capture_light/i, file);
  }

  // Glasses events record the absence explicitly and never an illumination.
  assert.ok(link.glassesEvents.includes("photo-captured-no-capture-light"));
  for (const event of link.glassesEvents) {
    if (event.includes("light")) assert.equal(event, "photo-captured-no-capture-light");
  }
});
