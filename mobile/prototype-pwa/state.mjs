export function createInitialState() {
  return {
    glassesConnected: true,
    microphoneMuted: false,
    privateAudioConnected: true,
    batteryPercent: 82,
    status: "Ready",
    answer: "",
    delivery: "none",
    events: ["Prototype ready"],
  };
}

export function askLensMate(state, { hasPhoto, question }) {
  if (!state.glassesConnected) {
    return fail(state, "Glasses are not connected.");
  }
  if (state.microphoneMuted) {
    return fail(state, "Microphone is muted. Question refused before capture.");
  }
  if (!hasPhoto) {
    return fail(state, "Capture or choose a photo first.");
  }
  if (!question?.trim()) {
    return fail(state, "Ask a question first.");
  }

  const answer = mockAnswer(question.trim());
  const delivery = state.privateAudioConnected ? "private-audio-simulated" : "text-only";
  return {
    ...state,
    status: state.privateAudioConnected ? "Answer sent to private audio" : "Answer shown as text",
    answer,
    delivery,
    events: [
      ...state.events,
      "Deliberate capture received (no capture light)",
      state.privateAudioConnected
        ? "Private audio route simulated"
        : "Private audio unavailable; text only, phone speaker not used",
    ],
  };
}

export function disconnectPrivateAudio(state) {
  return {
    ...state,
    privateAudioConnected: false,
    status: "Private audio disconnected",
    delivery: state.answer ? "text-only" : state.delivery,
    events: [...state.events, "Private audio disconnected; speech stopped, no phone-speaker fallback"],
  };
}

function fail(state, status) {
  return {
    ...state,
    status,
    answer: "",
    delivery: "none",
    events: [...state.events, status],
  };
}

function mockAnswer(question) {
  const q = question.toLowerCase();
  if (q.includes("sign") || q.includes("read")) {
    return "Prototype answer: the sign text would be read here after the AI broker is connected.";
  }
  if (q.includes("bus")) {
    return "Prototype answer: I cannot confirm this is your bus without reliable route and location data.";
  }
  if (q.includes("remember")) {
    return "Use Remember this to save this photo and note in encrypted prototype storage.";
  }
  return `Prototype answer to “${question}”: AI vision will answer here after the broker is connected.`;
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
