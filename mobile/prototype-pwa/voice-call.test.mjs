import assert from "node:assert/strict";
import test from "node:test";
import {
  buildInterruptEvent,
  buildPhotoContextEvent,
  connectVoiceCall,
  createVoiceCallState,
  voiceCallBlockReason,
  voiceCallTransition,
} from "./voice-call.mjs";
import { startVoiceSessionBroker } from "./broker.mjs";

test("call blocked without pairing, consent, private audio, or while muted", () => {
  const good = { consent: true, microphoneMuted: false, privateAudioVerified: true, paired: true };
  assert.equal(voiceCallBlockReason(good), "");
  assert.match(voiceCallBlockReason({ ...good, paired: false }), /not paired/);
  assert.match(voiceCallBlockReason({ ...good, microphoneMuted: true }), /muted/);
  assert.match(voiceCallBlockReason({ ...good, privateAudioVerified: false }), /never use the phone speaker/);
  assert.match(voiceCallBlockReason({ ...good, consent: false }), /Consent/);
});

test("state machine: start, live with cap, photo, end; illegal events are no-ops", () => {
  const now = new Date("2026-12-24T00:00:00Z");
  let state = createVoiceCallState();
  assert.equal(voiceCallTransition(state, { type: "LIVE" }), state);
  state = voiceCallTransition(state, { type: "START" }, now);
  state = voiceCallTransition(state, { type: "LIVE", maxSessionSeconds: 300 }, now);
  assert.equal(state.status, "live");
  assert.equal(state.endsAt, "2026-12-24T00:05:00.000Z");
  state = voiceCallTransition(state, { type: "PHOTO_SHARED" });
  assert.equal(state.photoShared, true);
  state = voiceCallTransition(state, { type: "END", reason: "muted" });
  assert.equal(state.status, "ended");
  assert.equal(state.lastError, "muted");
});

test("photo context accepts only resized JPEG; interrupt is response.cancel", () => {
  const event = buildPhotoContextEvent("data:image/jpeg;base64,QUJD");
  assert.equal(event.type, "conversation.item.create");
  assert.equal(event.item.content[1].type, "input_image");
  assert.throws(() => buildPhotoContextEvent("data:image/png;base64,QUJD"), /resized JPEG/);
  assert.deepEqual(buildInterruptEvent(), { type: "response.cancel" });
});

test("broker client refuses without consent/private audio and sends attestations", async () => {
  await assert.rejects(startVoiceSessionBroker({
    url: "https://broker.example.com", token: "t", consentToVoiceCall: false,
    privateAudioVerified: true, microphoneMuted: false,
  }), /Consent/);
  let seen;
  const session = await startVoiceSessionBroker({
    url: "https://broker.example.com", token: "device-token",
    consentToVoiceCall: true, privateAudioVerified: true, microphoneMuted: false,
    fetchImpl: async (url, options) => {
      seen = { url, options };
      return { ok: true, status: 200, json: async () => ({ providerMode: "mock", clientSecret: null, model: "mock", maxSessionSeconds: 300 }) };
    },
  });
  assert.equal(seen.url, "https://broker.example.com/v1/voice/session");
  assert.deepEqual(JSON.parse(seen.options.body), {
    consentToVoiceCall: true, privateAudioVerified: true, microphoneMuted: false,
  });
  assert.equal(session.maxSessionSeconds, 300);
});

test("WebRTC connect: mic only via injected capture, remote silent without private output, close stops tracks", async () => {
  let stopped = false;
  const track = { stop: () => { stopped = true; } };
  const stream = { getTracks: () => [track] };
  const sent = [];
  class FakePC {
    addTrack() {}
    createDataChannel() {
      this.channel = { readyState: "open", send: (data) => sent.push(JSON.parse(data)), close() {} };
      return this.channel;
    }
    async createOffer() { return { sdp: "offer-sdp" }; }
    async setLocalDescription() {}
    async setRemoteDescription(answer) { this.answer = answer; }
    close() { this.closed = true; }
  }
  const connection = await connectVoiceCall({
    clientSecret: "ek_test",
    getUserMedia: async () => stream,
    PeerConnection: FakePC,
    fetchImpl: async (url, options) => {
      assert.equal(options.headers.authorization, "Bearer ek_test");
      assert.equal(options.body, "offer-sdp");
      return { ok: true, status: 200, text: async () => "answer-sdp" };
    },
  });
  connection.interrupt();
  connection.sharePhoto("data:image/jpeg;base64,QUJD");
  assert.equal(sent[0].type, "response.cancel");
  assert.equal(sent[1].type, "conversation.item.create");
  assert.equal(sent[2].type, "response.create");
  connection.close();
  assert.equal(stopped, true);
});

test("provider/link loss reports onClose; owner close does not", async () => {
  const closes = [];
  let pcRef;
  class FakePC {
    constructor() { pcRef = this; this.connectionState = "connected"; }
    addTrack() {}
    createDataChannel() {
      this.channel = { readyState: "open", send() {}, close() { this.onclose?.(); } };
      return this.channel;
    }
    async createOffer() { return { sdp: "offer" }; }
    async setLocalDescription() {}
    async setRemoteDescription() {}
    close() {}
  }
  const connection = await connectVoiceCall({
    clientSecret: "ek_test",
    getUserMedia: async () => ({ getTracks: () => [{ stop() {} }] }),
    PeerConnection: FakePC,
    fetchImpl: async () => ({ ok: true, status: 200, text: async () => "answer" }),
    onClose: (reason) => closes.push(reason),
  });
  pcRef.connectionState = "failed";
  pcRef.onconnectionstatechange();
  assert.deepEqual(closes, ["connection-failed"]);
  connection.close(); // owner-initiated: channel onclose must not re-report
  assert.deepEqual(closes, ["connection-failed"]);
});

test("session cap is clamped to the broker ceiling", () => {
  const now = new Date("2026-12-24T00:00:00Z");
  let state = voiceCallTransition(createVoiceCallState(), { type: "START" }, now);
  state = voiceCallTransition(state, { type: "LIVE", maxSessionSeconds: 999999 }, now);
  assert.equal(state.endsAt, "2026-12-24T00:30:00.000Z");
});

test("hung SDP exchange times out and stops microphone tracks", async () => {
  let stopped = false;
  class FakePC {
    addTrack() {}
    createDataChannel() { return { readyState: "connecting", send() {}, close() {} }; }
    async createOffer() { return { sdp: "offer" }; }
    async setLocalDescription() {}
    async setRemoteDescription() {}
    close() { this.closed = true; }
  }
  await assert.rejects(connectVoiceCall({
    clientSecret: "ek_test",
    connectTimeoutMs: 20,
    getUserMedia: async () => ({ getTracks: () => [{ stop: () => { stopped = true; } }] }),
    PeerConnection: FakePC,
    fetchImpl: (url, options) => new Promise((_, reject) => {
      options.signal.addEventListener("abort", () => reject(new Error("aborted")));
    }),
  }), /did not answer in time/);
  assert.equal(stopped, true);
});

test("link loss is reported once even if channel and peer both close", async () => {
  const closes = [];
  let pcRef;
  class FakePC {
    constructor() { pcRef = this; this.connectionState = "connected"; }
    addTrack() {}
    createDataChannel() {
      this.channel = { readyState: "open", send() {}, close() {} };
      return this.channel;
    }
    async createOffer() { return { sdp: "offer" }; }
    async setLocalDescription() {}
    async setRemoteDescription() {}
    close() {}
  }
  const connection = await connectVoiceCall({
    clientSecret: "ek_test",
    getUserMedia: async () => ({ getTracks: () => [{ stop() {} }] }),
    PeerConnection: FakePC,
    fetchImpl: async () => ({ ok: true, status: 200, text: async () => "answer" }),
    onClose: (reason) => closes.push(reason),
  });
  pcRef.connectionState = "failed";
  pcRef.onconnectionstatechange();
  pcRef.channel.onclose();
  pcRef.onconnectionstatechange();
  assert.deepEqual(closes, ["connection-failed"]);
  connection.close();
  assert.throws(() => connection.sharePhoto("data:image/jpeg;base64,QUJD"), /not live/);
});
