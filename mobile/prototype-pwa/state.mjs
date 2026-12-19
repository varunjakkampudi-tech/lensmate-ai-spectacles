// App-level state for the companion prototype: simulated device link,
// ask flow, and simulated private-audio playback.
//
// Playback decision: this PWA never uses speechSynthesis or any real audio
// output. A browser cannot prove the answer would stay on a private route,
// so "playback" is a simulated state machine (playing/paused/finished) and
// the answer is always also shown as text. Any disconnect — device link or
// private-audio route, before or during playback or an in-flight ask —
// stops playback and fails closed to text. The phone speaker is never used.

import { askBlockReason, createDeviceState, deviceTransition } from "./device.mjs";

export function createInitialState() {
  return {
    device: createDeviceState(),
    status: "Ready. Pair the simulated glasses link to begin.",
    answer: "",
    delivery: "none", // none | private-audio-simulated | text-only
    playback: { state: "idle", progress: 0 }, // idle|playing|paused|finished|stopped
    askInFlight: false,
    events: ["Prototype ready (simulated glasses link)"],
  };
}

function withEvent(state, event) {
  return { ...state, events: [...state.events, event] };
}

function fail(state, status) {
  return { ...state, status, answer: "", delivery: "none", playback: { state: "idle", progress: 0 }, events: [...state.events, status] };
}

// Apply a device event and enforce fail-closed rules on top of it:
// losing the link or the private route stops speech and any in-flight ask
// presentation, switching delivery to text. Never phone speaker.
export function applyDeviceEvent(state, event) {
  const device = deviceTransition(state.device, event);
  if (device === state.device) return state;
  let next = { ...state, device };

  const lostPrivateRoute =
    (event.type === "DISCONNECT" || event.type === "ERROR" || event.type === "FORGET") ||
    (event.type === "SET_PRIVATE_AUDIO" && event.connected === false);

  if (lostPrivateRoute) {
    const wasPlaying = next.playback.state === "playing" || next.playback.state === "paused";
    next = {
      ...next,
      playback: wasPlaying ? { state: "stopped", progress: next.playback.progress } : next.playback,
      delivery: next.answer ? "text-only" : next.delivery,
      askInFlight: false,
      status: next.answer
        ? "Private audio unavailable; answer shown as text. Phone speaker not used."
        : "Private audio unavailable; text only. Phone speaker not used.",
    };
    next = withEvent(next, "Private audio lost; speech stopped, no phone-speaker fallback");
  } else if (event.type === "SET_PRIVATE_AUDIO" && event.connected === true) {
    next = { ...next, status: "Private audio connected (simulated)." };
  }
  return next;
}

export function disconnectPrivateAudio(state) {
  return applyDeviceEvent(state, { type: "SET_PRIVATE_AUDIO", connected: false });
}

// Local (mock) ask. The broker path in app.js uses beginAsk/completeAsk with
// the same guards so mute/disconnect rules cannot be bypassed.
export function askLensMate(state, { hasPhoto, question }) {
  const blocked = askBlockReason(state.device);
  if (blocked) return fail(state, blocked);
  if (!hasPhoto) return fail(state, "Capture or choose a photo first.");
  if (!question?.trim()) return fail(state, "Ask a question first.");
  return completeAsk(state, mockAnswer(question.trim()), "mock");
}

export function beginAsk(state) {
  return { ...state, askInFlight: true, status: "Asking…", answer: "", delivery: "none", playback: { state: "idle", progress: 0 } };
}

export function completeAsk(state, answer, source = "broker") {
  const canPlay = state.device.link === "paired" && state.device.privateAudioConnected;
  return {
    ...state,
    askInFlight: false,
    status: canPlay
      ? "Answer playing on simulated private audio (also shown as text)"
      : "Answer shown as text. Phone speaker not used.",
    answer,
    delivery: canPlay ? "private-audio-simulated" : "text-only",
    playback: canPlay ? { state: "playing", progress: 0 } : { state: "idle", progress: 0 },
    events: [
      ...state.events,
      "Deliberate capture received (no capture light)",
      canPlay
        ? `Answer received (${source}); simulated private-audio playback started`
        : `Answer received (${source}); text only, phone speaker not used`,
    ],
  };
}

export function failAsk(state, message) {
  return {
    ...state,
    askInFlight: false,
    status: message,
    answer: "",
    delivery: "none",
    playback: { state: "idle", progress: 0 },
    events: [...state.events, message],
  };
}

// ------------------------------------------------------- simulated playback

export function estimateSpeechSeconds(answer) {
  const words = String(answer ?? "").trim().split(/\s+/).filter(Boolean).length;
  return Math.min(60, Math.max(2, Math.round(words / 2.5)));
}

export function pausePlayback(state) {
  if (state.playback.state !== "playing") return state;
  return { ...state, playback: { ...state.playback, state: "paused" }, status: "Playback paused (simulated private audio)" };
}

export function resumePlayback(state) {
  if (state.playback.state !== "paused") return state;
  if (state.device.link !== "paired" || !state.device.privateAudioConnected) {
    // Fail closed: a paused answer never resumes onto the phone speaker.
    return {
      ...state,
      playback: { state: "stopped", progress: state.playback.progress },
      delivery: state.answer ? "text-only" : state.delivery,
      status: "Private audio unavailable; answer shown as text. Phone speaker not used.",
      events: [...state.events, "Resume refused without private audio; text only"],
    };
  }
  return { ...state, playback: { ...state.playback, state: "playing" }, status: "Playback resumed (simulated private audio)" };
}

export function stopPlayback(state) {
  if (state.playback.state !== "playing" && state.playback.state !== "paused") return state;
  return {
    ...state,
    playback: { state: "stopped", progress: state.playback.progress },
    delivery: state.answer ? "text-only" : state.delivery,
    status: "Playback stopped. Answer remains as text.",
    events: [...state.events, "Playback stopped by user; text remains"],
  };
}

export function advancePlayback(state, fraction) {
  if (state.playback.state !== "playing") return state;
  const progress = Math.min(1, Math.max(0, state.playback.progress + fraction));
  if (progress >= 1) {
    return {
      ...state,
      playback: { state: "finished", progress: 1 },
      status: "Answer finished (simulated private audio). Text remains below.",
    };
  }
  return { ...state, playback: { state: "playing", progress } };
}

function mockAnswer(question) {
  const q = question.toLowerCase();
  if (q.includes("bus")) {
    return "I cannot confirm this is your bus without reliable route and location data. Use the bus check below.";
  }
  if (q.includes("sign") || q.includes("read")) {
    return "Prototype answer: the sign text would be read here after the AI broker is connected.";
  }
  if (q.includes("remember")) {
    return "Use Remember this to save this photo and note in encrypted prototype storage.";
  }
  return "Prototype answer: AI vision will answer here after the broker is connected and you consent to send this photo.";
}

export const CLOUD_IMAGE_MAX_DIMENSION = 1280;
export const CLOUD_IMAGE_JPEG_QUALITY = 0.82;

// Plan the cloud copy of a photo: cap the long edge so paid vision calls stay
// cheap, never upscale, and keep the original untouched for saved memories.
export function planCloudImageSize(width, height, maxDimension = CLOUD_IMAGE_MAX_DIMENSION) {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    throw new Error("Image dimensions must be positive numbers.");
  }
  if (!Number.isFinite(maxDimension) || maxDimension <= 0) {
    throw new Error("Maximum dimension must be a positive number.");
  }
  const scale = Math.min(1, maxDimension / Math.max(width, height));
  return {
    width: Math.max(1, Math.round(width * scale)),
    height: Math.max(1, Math.round(height * scale)),
    resized: scale < 1,
  };
}
