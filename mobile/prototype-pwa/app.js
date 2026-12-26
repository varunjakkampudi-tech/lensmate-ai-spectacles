// LensMate companion prototype UI.
//
// Honest boundaries: the glasses link, mute, battery, firmware, and private
// audio are simulated (see device.mjs/state.mjs). Real: AES-GCM encrypted
// memories, the 1280px cloud-photo resize, and broker HTTP requests made
// only with per-send consent. No speechSynthesis and no phone-speaker
// fallback anywhere: answers are text plus a simulated playback state.

import {
  advancePlayback,
  applyDeviceEvent,
  askLensMate,
  beginAsk,
  completeAsk,
  createInitialState,
  estimateSpeechSeconds,
  failAsk,
  pausePlayback,
  planCloudImageSize,
  resumePlayback,
  stopPlayback,
  CLOUD_IMAGE_JPEG_QUALITY,
} from "./state.mjs";
import { askBlockReason, deviceStatusLabel } from "./device.mjs";
import {
  allTags,
  buildExport,
  ciphertextBytes,
  createMemoryRecord,
  decryptRecord,
  editMemoryRecord,
  encryptRecord,
  exportRawKey,
  formatBytes,
  generateMemoryKey,
  importRawKey,
  parseImport,
  searchMemories,
  validateMemoryDraft,
} from "./memory.mjs";
import { askBroker, BrokerError, checkBrokerHealth, checkClaimBroker, connectVoiceCall, createVoiceCallState, startVoiceSessionBroker, validateBrokerSettings, validateBrokerUrl, voiceCallBlockReason, voiceCallTransition } from "./broker.mjs";
import { ASK_PRESETS, evaluateBusCheck, formatClaimAnswer, parseSources, sourceLinesToSources, validateBusInputs, validateClaimInputs } from "./flows.mjs";
import { APP_VERSION, appendLog, buildDiagnosticsExport } from "./diagnostics.mjs";

const $ = (id) => document.getElementById(id);
const MEMORIES_KEY = "lensmate-prototype-memories";
const KEY_KEY = "lensmate-prototype-key"; // prototype-only; production = Keychain/Keystore
const SETTINGS_KEY = "lensmate-prototype-settings";
const TOKEN_KEY = "lensmate-prototype-token"; // sessionStorage only

let state = createInitialState();
let logEntries = [];
let drainedEvents = 0;
let photoDataUrl = "";
let pendingAnswerMemory = "";
let cloudPhotoDataUrl = "";
let brokerHealth = null;
let storageStats = null;
let memoryCache = []; // decrypted records
let undecryptable = []; // envelopes that failed to decrypt
let askAbort = null;
let photoSelection = 0; // guards async photo prep against out-of-order completion
let pairingTimer = null;
let playbackTimer = null;
let deferredInstall = null;
let voiceCall = createVoiceCallState();
let voiceConnection = null;
let voiceCallTimer = null;
let voiceCallGeneration = 0; // invalidates in-flight starts after end/mute/disconnect

// ---------------------------------------------------------------- utilities

// Focus must never be dropped to <body> when the focused control hides,
// disables, or is removed by a re-render (pair -> cancel -> disconnect,
// pause -> resume, delete a memory, ...). Remember the last focused
// element; after a render, if focus was lost because that element is now
// gone/hidden/disabled, move to the logical successor instead.
let lastFocused = null;
document.addEventListener("focusin", (event) => {
  lastFocused = event.target;
});
const FOCUS_SUCCESSORS = {
  pairButton: ["cancelPairButton", "disconnectButton", "statusText"],
  cancelPairButton: ["disconnectButton", "pairButton", "statusText"],
  disconnectButton: ["reconnectButton", "statusText"],
  reconnectButton: ["disconnectButton", "statusText"],
  forgetButton: ["pairButton", "statusText"],
  askButton: ["cancelAskButton", "answerHeading", "statusText"],
  cancelAskButton: ["askButton", "statusText"],
  claimButton: ["cancelClaimButton", "statusText"],
  cancelClaimButton: ["claimButton", "statusText"],
  pauseButton: ["resumeButton", "answerHeading", "statusText"],
  resumeButton: ["pauseButton", "answerHeading", "statusText"],
  stopButton: ["answerHeading", "statusText"],
};
function isFocusableNow(el) {
  return Boolean(
    el && el.isConnected && !el.disabled && !el.hidden && el.getClientRects().length > 0,
  );
}
function restoreFocusIfLost() {
  if (document.activeElement !== document.body || !lastFocused) return;
  if (isFocusableNow(lastFocused)) return; // user clicked empty space; leave focus alone
  const candidates = [...(FOCUS_SUCCESSORS[lastFocused.id] || [])];
  if (lastFocused.dataset?.memoryAction) candidates.push("memoryCount");
  for (const id of candidates) {
    const target = $(id);
    if (isFocusableNow(target)) {
      target.focus();
      return;
    }
  }
}

// Result live regions exist from page load (visually hidden while empty) so
// screen readers announce the change; revealing is just dropping the class.
function showResult(el, text) {
  el.textContent = text;
  el.classList.remove("visually-hidden");
}

function log(category, message) {
  logEntries = appendLog(logEntries, category, message);
  renderLog();
}

// Mirror state.mjs events into the redacted diagnostics log.
function drainStateEvents() {
  while (drainedEvents < state.events.length) {
    log("system", state.events[drainedEvents]);
    drainedEvents += 1;
  }
}

function setState(next, { focusAnswer = false } = {}) {
  state = next;
  drainStateEvents();
  renderStatus();
  renderDevice();
  renderAnswer();
  syncPlaybackTimer();
  if (focusAnswer && state.answer) $("answerHeading").focus();
  else restoreFocusIfLost();
}

function showErrors(errors) {
  // errors: [{ fieldId, errorId, message }]
  clearFieldErrors();
  const list = $("errorList");
  list.replaceChildren();
  for (const { fieldId, errorId, message } of errors) {
    if (errorId) {
      const errorEl = $(errorId);
      errorEl.textContent = message;
      errorEl.hidden = false;
    }
    if (fieldId) $(fieldId).setAttribute("aria-invalid", "true");
    const item = document.createElement("li");
    if (fieldId) {
      const link = document.createElement("a");
      link.href = `#${fieldId}`;
      link.textContent = message;
      link.addEventListener("click", (event) => {
        event.preventDefault();
        $(fieldId).focus();
      });
      item.append(link);
    } else {
      item.textContent = message;
    }
    list.append(item);
  }
  $("errorSummary").hidden = errors.length === 0;
  if (errors.length) $("errorSummary").focus();
}

function clearFieldErrors() {
  document.querySelectorAll(".field-error").forEach((el) => {
    el.hidden = true;
    el.textContent = "";
  });
  document.querySelectorAll("[aria-invalid]").forEach((el) => el.removeAttribute("aria-invalid"));
  $("errorSummary").hidden = true;
}

function downloadJson(filename, value) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link); // some browsers ignore clicks on detached links
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function failWith(message, category = "error") {
  log(category, message);
  setState(failAsk(state, message));
}

// ---------------------------------------------------------------- rendering

function renderStatus() {
  $("statusText").textContent = state.status;
  const pill = $("connectionPill");
  pill.textContent = deviceStatusLabel(state.device);
  pill.className = `pill ${state.device.link === "paired" ? "ok" : state.device.link === "error" ? "bad" : "warn"}`;
  $("batteryBadge").textContent =
    state.device.batteryPercent == null ? "--%" : `${state.device.batteryPercent}%`;
  $("batteryBadge").setAttribute(
    "aria-label",
    state.device.batteryPercent == null
      ? "Simulated glasses battery unavailable"
      : `Simulated glasses battery ${state.device.batteryPercent} percent`,
  );
}

function renderDevice() {
  const device = state.device;
  $("deviceStateLabel").textContent =
    device.link === "paired" ? "Connected" : device.link === "pairing" ? "Pairing…" : device.link === "disconnected" ? "Disconnected" : device.link === "error" ? "Pairing failed" : "Not paired";
  $("deviceBattery").textContent =
    device.batteryPercent == null ? "—" : `${device.batteryPercent}% (simulated)`;
  $("deviceFirmware").textContent = device.firmwareVersion || "—";
  $("deviceCapture").textContent = device.captureState === "capturing" ? "Capturing (simulated)" : "Idle";
  $("deviceMute").textContent = device.microphoneMuted ? "Muted (simulated)" : "Unmuted (simulated)";
  $("deviceAudio").textContent = device.privateAudioConnected ? "Connected" : "Text only";

  $("pairButton").hidden = !(device.link === "unpaired" || device.link === "error");
  $("cancelPairButton").hidden = device.link !== "pairing";
  $("disconnectButton").hidden = device.link !== "paired";
  $("reconnectButton").hidden = device.link !== "disconnected";
  $("forgetButton").hidden = device.link === "unpaired" || device.link === "pairing";

  const muteToggle = $("muteToggle");
  muteToggle.disabled = device.link !== "paired";
  muteToggle.checked = device.microphoneMuted;
  const audioToggle = $("privateAudioToggle");
  audioToggle.disabled = device.link !== "paired";
  audioToggle.checked = device.privateAudioConnected;
  $("muteHint").textContent = device.link === "paired"
    ? "On the real glasses this switch cuts mic power. Here it refuses questions before capture."
    : "Pair the glasses first — this switch is disabled until then. On the real glasses it cuts mic power.";
  $("privateAudioHint").textContent = device.link === "paired"
    ? "Off means text only. The phone speaker is never used."
    : "Pair the glasses first — this switch is disabled until then. Off means text only; the phone speaker is never used.";
}

function renderAnswer() {
  $("answerBox").hidden = !state.answer;
  $("answerText").textContent = state.answer;
  $("deliveryText").textContent =
    state.delivery === "private-audio-simulated"
      ? "Simulated private-audio delivery. No phone speaker used; no sound is produced by this prototype."
      : state.delivery === "text-only"
        ? "Text only because private audio is unavailable. No phone speaker used."
        : "";
  const playback = state.playback;
  $("playbackControls").hidden = playback.state === "idle";
  $("playbackProgress").value = Math.round(playback.progress * 100);
  $("playbackProgress").textContent = `${Math.round(playback.progress * 100)}%`;
  $("playbackLabel").textContent = `Simulated private-audio playback: ${playback.state}`;
  $("pauseButton").hidden = playback.state !== "playing";
  $("resumeButton").hidden = playback.state !== "paused";
  $("stopButton").hidden = !(playback.state === "playing" || playback.state === "paused");
  $("cancelAskButton").hidden = !state.askInFlight;
  $("cancelClaimButton").hidden = !state.askInFlight;
  $("askButton").disabled = state.askInFlight;
  $("claimButton").disabled = state.askInFlight;
}

function renderLog() {
  const list = $("eventLog");
  list.replaceChildren(
    ...logEntries.map((entry) => {
      const item = document.createElement("li");
      item.textContent = `${new Date(entry.at).toLocaleTimeString()} [${entry.category}] ${entry.message}`;
      return item;
    }),
  );
  list.scrollTop = list.scrollHeight;
}

function renderDiagnostics() {
  $("diagVersion").textContent = APP_VERSION;
  $("diagBroker").textContent = brokerHealth
    ? brokerHealth.ok
      ? `OK (${brokerHealth.providerMode}) at ${new Date(brokerHealth.checkedAt).toLocaleTimeString()}`
      : `Failed (${brokerHealth.errorKind || "error"})`
    : "Not checked";
  $("diagStorage").textContent = storageStats
    ? `${storageStats.memoryCount} memories, ${formatBytes(storageStats.ciphertextBytes)} ciphertext`
    : "—";
}

// ------------------------------------------------------- simulated playback

function syncPlaybackTimer() {
  if (state.playback.state === "playing" && !playbackTimer) {
    const tickSeconds = 0.25;
    playbackTimer = setInterval(() => {
      const total = estimateSpeechSeconds(state.answer);
      setState(advancePlayback(state, tickSeconds / total));
    }, tickSeconds * 1000);
  } else if (state.playback.state !== "playing" && playbackTimer) {
    clearInterval(playbackTimer);
    playbackTimer = null;
  }
}

// ------------------------------------------------------------------- device

function dispatchDevice(event, statusMessage) {
  const next = applyDeviceEvent(state, event);
  if (next === state) return;
  // Losing the link, the private-audio route, or muting mid-ask aborts the
  // broker request too: fail closed, never finish a send the user just
  // withdrew the conditions for.
  const withdrawsAsk =
    ["DISCONNECT", "ERROR", "FORGET"].includes(event.type) ||
    (event.type === "SET_PRIVATE_AUDIO" && !event.connected) ||
    (event.type === "SET_MUTED" && event.muted);
  if (withdrawsAsk && askAbort) askAbort.abort();
  if (withdrawsAsk) endVoiceCall("Voice call ended: mute, disconnect, or private-audio loss.");
  setState(statusMessage ? { ...next, status: statusMessage } : next);
}

$("pairButton").addEventListener("click", () => {
  dispatchDevice({ type: "START_PAIRING" }, "Pairing… (simulated link)");
  log("device", "Simulated pairing started");
  pairingTimer = setTimeout(() => {
    pairingTimer = null;
    const simulateFail = $("simulateFailToggle").checked;
    $("simulateFailToggle").checked = false; // one-shot: hint says next attempt only
    if (simulateFail) {
      dispatchDevice(
        { type: "PAIR_FAILURE", message: "Simulated pairing failed. Try pairing again." },
        "Pairing failed (simulated). You can try again.",
      );
      log("device", "Simulated pairing failed");
    } else {
      dispatchDevice({ type: "PAIR_SUCCESS" }, "Paired (simulated link). Ready to ask.");
      log("device", "Simulated pairing succeeded");
    }
  }, 900);
});

$("cancelPairButton").addEventListener("click", () => {
  if (pairingTimer) clearTimeout(pairingTimer);
  pairingTimer = null;
  dispatchDevice({ type: "PAIR_CANCEL" }, "Pairing cancelled (simulated link).");
  log("device", "Simulated pairing cancelled");
});

$("disconnectButton").addEventListener("click", () => {
  dispatchDevice({ type: "DISCONNECT" });
  log("device", "Simulated glasses disconnected");
});

$("reconnectButton").addEventListener("click", () => {
  dispatchDevice({ type: "RECONNECT" }, "Reconnected (simulated link).");
  log("device", "Simulated glasses reconnected");
});

$("forgetButton").addEventListener("click", () => {
  if (!window.confirm("Forget the simulated glasses? You will need to pair again. Memories are not deleted.")) return;
  dispatchDevice({ type: "FORGET" }, "Device forgotten (simulated link). Pair to use LensMate again.");
  log("device", "Simulated device forgotten");
});

$("muteToggle").addEventListener("change", (event) => {
  dispatchDevice(
    { type: "SET_MUTED", muted: event.target.checked },
    event.target.checked ? "Microphone muted (simulated). Questions will be refused." : "Microphone unmuted (simulated).",
  );
  log("device", event.target.checked ? "Simulated mic mute on" : "Simulated mic mute off");
});

$("privateAudioToggle").addEventListener("change", (event) => {
  if (!event.target.checked) {
    dispatchDevice({ type: "SET_PRIVATE_AUDIO", connected: false });
    log("device", "Simulated private audio disconnected; text only");
  } else {
    dispatchDevice(
      { type: "SET_PRIVATE_AUDIO", connected: true },
      "Private audio connected (simulated).",
    );
    log("device", "Simulated private audio connected");
  }
});

// --------------------------------------------------------------------- photo

// The Capture quick action is a real button (keyboard-focusable, unlike a
// label) that opens the same photo picker as the Ask photo box.
function gateCapture(event) {
  const blocked = askBlockReason(state.device);
  if (!blocked) return false;
  event?.preventDefault();
  showErrors([{ message: blocked }]);
  setState({ ...state, status: blocked });
  return true;
}
$("captureButton").addEventListener("click", (event) => { if (!gateCapture(event)) $("photoInput").click(); });
$("photoInput").addEventListener("click", (event) => gateCapture(event));

$("photoInput").addEventListener("change", async (event) => {
  const [file] = event.target.files;
  event.target.value = "";
  if (!file) return;
  // A second selection while the first is still being resized must win:
  // without this, the slower first photo could overwrite the cloud copy
  // and the user would consent to sending a photo they no longer see.
  const selection = ++photoSelection;
  if (file.type && !file.type.startsWith("image/")) {
    failWith("That file is not an image. Choose a photo.");
    return;
  }
  if (file.size > 25 * 1024 * 1024) {
    failWith("That photo is larger than 25 MB. Choose a smaller photo.");
    return;
  }
  try {
    const selectedDataUrl = await fileToDataUrl(file);
    if (selection !== photoSelection) return; // superseded by a newer photo
    photoDataUrl = selectedDataUrl;
    cloudPhotoDataUrl = "";
    $("photoPreview").src = photoDataUrl;
    $("photoPreview").hidden = false;
    $("photoPlaceholder").hidden = true;
    // Original stays untouched for preview and encrypted memories. Only the
    // broker gets a resized, re-encoded copy: cheaper paid vision calls and
    // camera metadata (including location) stripped by the re-encode.
    const cloud = await prepareCloudPhoto(file).catch(() => null);
    if (selection !== photoSelection) return; // superseded while resizing
    cloudPhotoDataUrl = cloud?.dataUrl || "";
    $("photoMeta").textContent = cloud
      ? `Photo ready. Cloud copy prepared at ${cloud.width}x${cloud.height} JPEG (1280px cap); original kept on this device.`
      : "Photo ready, but the resized cloud copy could not be prepared, so cloud sending is blocked for this photo. Choose another photo to send to the broker.";
    log("ask", cloud ? "Photo selected; cloud copy prepared" : "Photo selected; cloud copy failed");
    setState({ ...state, status: "Photo ready" });
    // Wherever the photo was picked from (Capture tile or Ask box), bring
    // the preview and question into view instead of leaving the user at
    // the top wondering whether anything happened.
    $("askSection").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  } catch {
    if (selection === photoSelection) {
      failWith("That photo could not be read. Choose a different photo.");
    }
  }
});

async function prepareCloudPhoto(file) {
  const bitmap = await createImageBitmap(file, { imageOrientation: "from-image" });
  try {
    const plan = planCloudImageSize(bitmap.width, bitmap.height);
    const canvas = document.createElement("canvas");
    canvas.width = plan.width;
    canvas.height = plan.height;
    const context = canvas.getContext("2d");
    if (!context) return null;
    // JPEG has no transparency: flatten onto white instead of the default
    // black, which would hide dark text in a transparent screenshot.
    context.fillStyle = "#ffffff";
    context.fillRect(0, 0, plan.width, plan.height);
    context.drawImage(bitmap, 0, 0, plan.width, plan.height);
    const blob = await new Promise((resolve) =>
      canvas.toBlob(resolve, "image/jpeg", CLOUD_IMAGE_JPEG_QUALITY),
    );
    // toBlob may fall back to PNG where JPEG encoding is unsupported; only
    // a real JPEG is the agreed cloud copy.
    if (!blob || blob.type !== "image/jpeg") return null;
    return { dataUrl: await fileToDataUrl(blob), width: plan.width, height: plan.height };
  } finally {
    bitmap.close?.();
  }
}

function fileToDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(new Error("read failed"));
    reader.readAsDataURL(file);
  });
}

// ----------------------------------------------------------------------- ask

document.querySelectorAll("[data-preset]").forEach((button) => {
  button.addEventListener("click", () => {
    const preset = ASK_PRESETS.find((item) => item.id === button.dataset.preset);
    if (!preset) return;
    $("question").value = preset.question;
    $("question").focus();
  });
});

function brokerSettingsFromUi() {
  return { url: $("brokerUrl").value, token: $("brokerToken").value };
}

function showBrokerErrors(errors) {
  const list = [];
  if (errors.url) list.push({ fieldId: "brokerUrl", errorId: "brokerUrlError", message: errors.url });
  if (errors.token) list.push({ fieldId: "brokerToken", errorId: "brokerTokenError", message: errors.token });
  showErrors(list);
  return list.length > 0;
}

// Shared broker round-trip. Consent is consumed (unchecked) by the caller
// after every attempt so each send needs a fresh explicit consent.
async function brokerAsk(question) {
  // Consent is consumed on every attempt, including validation failures,
  // so a fixed form still needs a fresh explicit consent to send.
  try {
    return await brokerAskOnce(question);
  } finally {
    $("cloudConsent").checked = false;
  }
}

async function brokerAskOnce(question) {
  if (state.askInFlight) return null; // one broker request at a time
  const { url, token } = brokerSettingsFromUi();
  const { errors } = validateBrokerSettings({ url, token });
  if (showBrokerErrors(errors)) return null;
  if (!cloudPhotoDataUrl) {
    showErrors([
      {
        message:
          "No resized cloud copy is ready, so nothing was sent. The original photo is never sent because it may contain camera metadata. Choose the photo again.",
      },
    ]);
    return null;
  }
  askAbort = new AbortController();
  setState(beginAsk(state));
  log("broker", "Broker ask started with per-send consent");
  try {
    const result = await askBroker({
      url,
      token,
      question,
      imageDataUrl: cloudPhotoDataUrl,
      consentToCloud: true,
      signal: askAbort.signal,
    });
    log("broker", `Broker ask succeeded (${result.providerMode} mode)`);
    return result;
  } catch (error) {
    const message =
      error instanceof BrokerError ? error.message : "Broker request failed unexpectedly.";
    log("broker", `Broker ask failed (${error instanceof BrokerError ? error.kind : "unknown"})`);
    failWith(`${message} Your photo and question stayed on this device; you can retry.`, "broker");
    return null;
  } finally {
    askAbort = null;
    renderAnswer();
  }
}

// Text-only claim check through the broker. No photo is sent; consent is
// consumed by the caller after every attempt, exactly like brokerAsk.
async function brokerClaimCheck(claim, sources) {
  try {
    return await brokerClaimCheckOnce(claim, sources);
  } finally {
    $("cloudConsent").checked = false; // per-send consent consumed either way
  }
}

async function brokerClaimCheckOnce(claim, sources) {
  if (state.askInFlight) return null; // one broker request at a time
  const { url, token } = brokerSettingsFromUi();
  const { errors } = validateBrokerSettings({ url, token });
  if (showBrokerErrors(errors)) return null;
  askAbort = new AbortController();
  setState(beginAsk(state));
  log("broker", "Broker claim check started with per-send consent");
  try {
    const result = await checkClaimBroker({
      url,
      token,
      claim,
      sources,
      consentToCloud: true,
      signal: askAbort.signal,
    });
    log("broker", `Broker claim check succeeded (${result.providerMode} mode, verdict ${result.verdict})`);
    return result;
  } catch (error) {
    const message =
      error instanceof BrokerError ? error.message : "Broker claim check failed unexpectedly.";
    log("broker", `Broker claim check failed (${error instanceof BrokerError ? error.kind : "unknown"})`);
    failWith(`${message} Your claim and sources stayed on this device; you can retry.`, "broker");
    return null;
  } finally {
    askAbort = null;
    renderAnswer();
  }
}

$("askForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (state.askInFlight) return;
  clearFieldErrors();
  const question = $("question").value.trim();
  const blocked = askBlockReason(state.device);
  if (blocked) {
    showErrors([{ message: blocked }]);
    setState(failAsk(state, blocked));
    return;
  }
  if (!photoDataUrl) {
    showErrors([{ fieldId: "photoInput", message: "Capture or choose a photo first." }]);
    return;
  }
  if (!question) {
    showErrors([{ fieldId: "question", errorId: "questionError", message: "Ask a question first." }]);
    return;
  }

  if (!$("cloudConsent").checked) {
    log("ask", "Mock ask answered on device (no cloud consent)");
    setState(askLensMate(state, { hasPhoto: true, question }), { focusAnswer: true });
    return;
  }

  const result = await brokerAsk(question);
  if (result) setState(completeAsk(state, result.answer, "broker"), { focusAnswer: true });
});

$("cancelAskButton").addEventListener("click", () => {
  askAbort?.abort();
  log("ask", "Ask cancelled by user");
});

// ---------------------------------------------------------------- voice call
// Deliberate start only. Mock broker sessions exercise the full flow with
// no microphone and no spending; real sessions connect WebRTC with the
// ephemeral secret and keep remote audio silent in this prototype because
// the private route is simulated (never the phone speaker).
function renderVoiceCall() {
  const live = voiceCall.status === "live";
  const busy = live || voiceCall.status === "connecting";
  $("startVoiceCallButton").hidden = busy;
  $("endVoiceCallButton").hidden = !busy;
  $("interruptVoiceCallButton").hidden = !live;
  $("sharePhotoVoiceCallButton").hidden = !live;
  $("voiceCallStatus").textContent =
    voiceCall.status === "live"
      ? `Voice call live${voiceCall.photoShared ? " · photo shared" : ""}. Talk naturally; Interrupt stops the current answer.`
      : voiceCall.status === "connecting"
        ? "Connecting voice call…"
        : voiceCall.lastError || "Voice call idle.";
}

function endVoiceCall(reason = "Voice call ended.") {
  voiceCallGeneration += 1;
  if (voiceCallTimer) { clearTimeout(voiceCallTimer); voiceCallTimer = null; }
  if (voiceConnection) { voiceConnection.close(); voiceConnection = null; }
  if (voiceCall.status === "live" || voiceCall.status === "connecting") {
    voiceCall = voiceCallTransition(voiceCall, { type: "END", reason });
    log("voice", reason);
  }
  $("voiceConsent").checked = false; // consent is per call
  renderVoiceCall();
}

$("startVoiceCallButton").addEventListener("click", async () => {
  const blocked = voiceCallBlockReason({
    consent: $("voiceConsent").checked,
    microphoneMuted: state.device.microphoneMuted,
    privateAudioVerified: state.device.privateAudioConnected,
    paired: state.device.link === "paired",
  });
  if (blocked) {
    showErrors([{ message: blocked }]);
    voiceCall = { ...voiceCall, lastError: blocked };
    renderVoiceCall();
    return;
  }
  const { url, token } = brokerSettingsFromUi();
  const { errors } = validateBrokerSettings({ url, token });
  if (showBrokerErrors(errors)) return;
  voiceCall = voiceCallTransition(voiceCall, { type: "START" });
  const generation = ++voiceCallGeneration;
  const superseded = () => generation !== voiceCallGeneration;
  renderVoiceCall();
  try {
    const session = await startVoiceSessionBroker({
      url,
      token,
      consentToVoiceCall: true,
      privateAudioVerified: true,
      microphoneMuted: false,
    });
    if (superseded()) return; // muted/disconnected/ended while minting
    if (session.providerMode !== "mock") {
      const connection = await connectVoiceCall({
        clientSecret: session.clientSecret,
        onEvent: () => {},
        onClose: () => { if (!superseded()) endVoiceCall("Voice call ended: connection lost."); },
      });
      if (superseded()) { connection.close(); return; }
      voiceConnection = connection;
    }
    voiceCall = voiceCallTransition(voiceCall, { type: "LIVE", maxSessionSeconds: session.maxSessionSeconds });
    // Same 1800s ceiling as the state machine; a bad cap fails closed fast.
    const capSeconds = Math.min(1800, Math.max(0, Number(session.maxSessionSeconds) || 0));
    voiceCallTimer = setTimeout(
      () => endVoiceCall("Voice call ended at the session limit."),
      capSeconds * 1000,
    );
    log("voice", `Voice call live (${session.providerMode}, cap ${capSeconds}s)`);
  } catch (error) {
    if (superseded()) return;
    voiceCall = voiceCallTransition(voiceCall, {
      type: "ERROR",
      message: error instanceof BrokerError ? error.message : "Voice call could not start.",
    });
    $("voiceConsent").checked = false;
    log("voice", "Voice call failed to start");
  }
  renderVoiceCall();
});

$("endVoiceCallButton").addEventListener("click", () => endVoiceCall());
$("interruptVoiceCallButton").addEventListener("click", () => {
  if (!voiceConnection) { log("voice", "Interrupt noted (mock call, nothing sent)"); return; }
  voiceConnection.interrupt();
  log("voice", "Voice call interrupted by owner");
});
$("sharePhotoVoiceCallButton").addEventListener("click", () => {
  if (!cloudPhotoDataUrl) {
    showErrors([{ message: "Choose a photo first; only the resized copy can be shared in a voice call." }]);
    return;
  }
  if (!voiceConnection) {
    showErrors([{ message: "Photo sharing needs a live voice connection; mock calls send nothing." }]);
    return;
  }
  try {
    voiceConnection.sharePhoto(cloudPhotoDataUrl);
    voiceCall = voiceCallTransition(voiceCall, { type: "PHOTO_SHARED" });
    log("voice", "Photo shared in voice call by owner tap");
  } catch (error) {
    showErrors([{ message: error.message }]);
  }
  renderVoiceCall();
});

$("cancelClaimButton").addEventListener("click", () => {
  askAbort?.abort();
  log("ask", "Claim check cancelled by user");
});

$("pauseButton").addEventListener("click", () => setState(pausePlayback(state)));
$("resumeButton").addEventListener("click", () => setState(resumePlayback(state)));
$("stopButton").addEventListener("click", () => setState(stopPlayback(state)));

$("saveAnswerButton").addEventListener("click", () => {
  if (!$("memoryTitle").value.trim()) $("memoryTitle").value = "Saved answer";
  pendingAnswerMemory = state.answer;
  $("memoryNote").value = "";
  $("memoryTitle").focus();
  setState({ ...state, status: "Answer copied into Remember this. Add tags, then save." });
});

// ------------------------------------------------------------------ bus flow

$("busForm").addEventListener("submit", (event) => {
  event.preventDefault();
  clearFieldErrors();
  const inputs = {
    expectedRoute: $("busRoute").value,
    visibleRoute: $("busVisibleRoute").value,
    location: $("busLocation").value,
  };
  const errors = validateBusInputs(inputs);
  const list = [];
  if (errors.expectedRoute) list.push({ fieldId: "busRoute", errorId: "busRouteError", message: errors.expectedRoute });
  if (errors.location) list.push({ fieldId: "busLocation", errorId: "busLocationError", message: errors.location });
  if (list.length) {
    showErrors(list);
    return;
  }
  // No live route-data source exists in this prototype, so dataTimestamp is
  // null and evaluateBusCheck refuses. That refusal is the product rule.
  const result = evaluateBusCheck({ ...inputs, dataTimestamp: null });
  showResult($("busResult"), result.message);
  log("ask", `Bus check decision: ${result.decision}`);
  setState({ ...state, status: result.message });
});

// ---------------------------------------------------------------- claim flow

$("claimForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (state.askInFlight) return;
  clearFieldErrors();
  const claim = $("claimText").value;
  const sourcesText = $("claimSources").value;
  const consent = $("claimConsent").checked;
  const errors = validateClaimInputs({ claim, consent, sourcesText });
  const list = [];
  if (errors.claim) list.push({ fieldId: "claimText", errorId: "claimError", message: errors.claim });
  if (errors.sources) list.push({ fieldId: "claimSources", errorId: "claimSourcesError", message: errors.sources });
  if (errors.consent) list.push({ fieldId: "claimConsent", errorId: "claimConsentError", message: errors.consent });
  if (list.length) {
    showErrors(list);
    return;
  }
  const blocked = askBlockReason(state.device);
  if (blocked) {
    showErrors([{ message: blocked }]);
    return;
  }
  if (!$("cloudConsent").checked) {
    showErrors([
      {
        fieldId: "cloudConsent",
        message:
          "Claim checking sends the claim and sources to the broker, so it also needs the per-send cloud consent in the Ask section.",
      },
    ]);
    return;
  }
  const sources = parseSources(sourcesText);
  const result = await brokerClaimCheck(claim, sourceLinesToSources(sources));
  $("claimConsent").checked = false; // consent consumed either way
  if (!result) return;
  const formatted = formatClaimAnswer(`Verdict: ${result.verdict}.\n${result.answer}`, sources);
  showResult($("claimResult"), formatted.text);
  log("ask", formatted.valid ? "Claim check completed" : "Claim check completed with banned-language warning");
  setState({ ...state, status: "Claim check complete. Result shown in the claim section." });
  $("claimResult").focus?.();
});

// -------------------------------------------------------------------- broker

function persistBrokerUrl() {
  try {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify({ brokerUrl: $("brokerUrl").value.trim() }));
  } catch {
    // Storage may be unavailable (private mode); settings just won't persist.
  }
}

$("brokerUrl").addEventListener("change", persistBrokerUrl);
$("brokerToken").addEventListener("change", () => {
  try {
    // Session storage only: cleared when the tab closes or on Lock.
    if ($("brokerToken").value) sessionStorage.setItem(TOKEN_KEY, $("brokerToken").value);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Token then lives only in the field for this page view.
  }
});

$("healthButton").addEventListener("click", async () => {
  clearFieldErrors();
  const validated = validateBrokerUrl($("brokerUrl").value);
  if (!validated.ok) {
    showErrors([{ fieldId: "brokerUrl", errorId: "brokerUrlError", message: validated.error }]);
    return;
  }
  persistBrokerUrl();
  $("healthButton").disabled = true;
  const resultEl = $("healthResult");
  showResult(resultEl, "Checking broker health…");
  try {
    brokerHealth = await checkBrokerHealth({ url: validated.url });
    resultEl.textContent = `Broker is reachable. Provider mode: ${brokerHealth.providerMode}. Model configured: ${brokerHealth.modelConfigured ? "yes" : "no"}. No token, photo, or question was sent for this check.`;
    log("broker", `Health check ok (${brokerHealth.providerMode} mode)`);
  } catch (error) {
    const kind = error instanceof BrokerError ? error.kind : "unknown";
    brokerHealth = { ok: false, errorKind: kind, checkedAt: new Date().toISOString() };
    resultEl.textContent = `${error instanceof BrokerError ? error.message : "Health check failed."} Recovery: check the URL, confirm the broker is running, then retry.`;
    log("broker", `Health check failed (${kind})`);
  }
  $("healthButton").disabled = false;
  renderDiagnostics();
});

$("lockButton").addEventListener("click", () => {
  askAbort?.abort(); // locking withdraws the token mid-send too
  $("brokerToken").value = "";
  $("cloudConsent").checked = false;
  $("claimConsent").checked = false;
  try {
    sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Nothing else to clear.
  }
  log("broker", "Locked: token and consents cleared");
  setState({ ...state, status: "Locked. Device token cleared from this session." });
  $("brokerToken").focus();
});

// -------------------------------------------------------------------- memory

function loadEnvelopes() {
  try {
    const parsed = JSON.parse(localStorage.getItem(MEMORIES_KEY) || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveEnvelopes(envelopes) {
  localStorage.setItem(MEMORIES_KEY, JSON.stringify(envelopes));
}

let memoryKeyPromise = null;
function getMemoryKey() {
  if (!memoryKeyPromise) {
    memoryKeyPromise = (async () => {
      const stored = localStorage.getItem(KEY_KEY);
      if (stored) return importRawKey(stored);
      const key = await generateMemoryKey();
      // Prototype-only key storage (see README): production must use
      // Keychain/Keystore-backed non-exportable keys instead.
      localStorage.setItem(KEY_KEY, await exportRawKey(key));
      return key;
    })();
  }
  return memoryKeyPromise;
}

async function refreshMemories() {
  const envelopes = loadEnvelopes();
  const key = await getMemoryKey();
  memoryCache = [];
  undecryptable = [];
  for (const envelope of envelopes) {
    try {
      memoryCache.push(await decryptRecord(key, envelope));
    } catch {
      undecryptable.push(envelope);
    }
  }
  memoryCache.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  await refreshStorageStats(envelopes);
  renderTagFilter();
  renderMemories();
}

async function refreshStorageStats(envelopes = loadEnvelopes()) {
  let usageBytes = null;
  let quotaBytes = null;
  try {
    const estimate = await navigator.storage?.estimate?.();
    usageBytes = estimate?.usage ?? null;
    quotaBytes = estimate?.quota ?? null;
  } catch {
    // Estimate is best-effort only.
  }
  storageStats = {
    memoryCount: envelopes.length,
    ciphertextBytes: ciphertextBytes(envelopes),
    usageBytes,
    quotaBytes,
  };
  $("storageInfo").textContent =
    `Storage: ${storageStats.memoryCount} encrypted memories, ` +
    `${formatBytes(storageStats.ciphertextBytes)} of ciphertext` +
    (usageBytes != null ? `; browser reports ${formatBytes(usageBytes)} used` : "") +
    (quotaBytes != null ? ` of ${formatBytes(quotaBytes)} available.` : ".");
  renderDiagnostics();
}

function renderTagFilter() {
  const select = $("memoryTagFilter");
  const current = select.value;
  select.replaceChildren(new Option("All tags", ""));
  for (const tag of allTags(memoryCache)) select.append(new Option(tag, tag));
  select.value = [...select.options].some((option) => option.value === current) ? current : "";
}

function memoryItemElement(record) {
  const article = document.createElement("article");
  article.className = "memory-item";
  if (record.photoDataUrl) {
    const img = document.createElement("img");
    img.loading = "lazy";
    img.decoding = "async";
    img.src = record.photoDataUrl;
    img.alt = record.title ? `Saved memory photo: ${record.title}` : "Saved memory photo";
    article.append(img);
  }
  const heading = document.createElement("h3");
  heading.textContent = record.title || (record.kind === "photo" ? "Saved photo" : "Saved memory");
  article.append(heading);
  if (record.note) {
    const note = document.createElement("p");
    note.textContent = record.note;
    article.append(note);
  }
  if (record.answer) {
    const answer = document.createElement("p");
    answer.textContent = record.answer;
    article.append(answer);
  }
  if (record.tags.length) {
    const tags = document.createElement("p");
    tags.className = "tags";
    tags.textContent = record.tags.map((tag) => `#${tag}`).join(" ");
    article.append(tags);
  }
  const meta = document.createElement("small");
  meta.textContent =
    `${record.kind} · saved ${new Date(record.createdAt).toLocaleString()}` +
    (record.updatedAt !== record.createdAt
      ? ` · edited ${new Date(record.updatedAt).toLocaleString()}`
      : "");
  article.append(meta);

  const row = document.createElement("div");
  row.className = "button-row";
  const memoryName = record.title || (record.kind === "photo" ? "Saved photo" : "Saved memory");
  const editButton = document.createElement("button");
  editButton.type = "button";
  editButton.textContent = "Edit";
  editButton.setAttribute("aria-label", `Edit memory: ${memoryName}`);
  editButton.dataset.memoryAction = "edit";
  editButton.dataset.memoryId = record.id;
  editButton.addEventListener("click", () => {
    const existing = article.querySelector(".memory-edit");
    if (existing) { existing.querySelector("input, textarea")?.focus(); return; } // one edit form per memory
    const form = editFormElement(record, article);
    article.append(form);
    form.querySelector("input, textarea")?.focus(); // focus only works once attached
  });
  const exportButton = document.createElement("button");
  exportButton.type = "button";
  exportButton.textContent = "Export";
  exportButton.setAttribute("aria-label", `Export memory: ${memoryName}`);
  exportButton.dataset.memoryAction = "export";
  exportButton.dataset.memoryId = record.id;
  exportButton.addEventListener("click", () => exportMemories([record]));
  const deleteButton = document.createElement("button");
  deleteButton.type = "button";
  deleteButton.className = "danger";
  deleteButton.textContent = "Delete";
  deleteButton.setAttribute("aria-label", `Delete memory: ${memoryName}`);
  deleteButton.dataset.memoryAction = "delete";
  deleteButton.dataset.memoryId = record.id;
  deleteButton.addEventListener("click", () => deleteMemory(record.id).catch(reportUnexpected));
  row.append(editButton, exportButton, deleteButton);
  article.append(row);
  return article;
}

function editFormElement(record, article) {
  const form = document.createElement("form");
  form.className = "memory-edit";
  const fields = {};
  for (const [name, label, value] of [
    ["title", "Title", record.title],
    ["note", "Note", record.note],
    ["tags", "Tags (comma separated)", record.tags.join(", ")],
  ]) {
    const labelEl = document.createElement("label");
    labelEl.className = "field";
    const span = document.createElement("span");
    span.textContent = label;
    const input = name === "note" ? document.createElement("textarea") : document.createElement("input");
    if (name !== "note") input.type = "text";
    input.value = value;
    input.setAttribute("aria-label", `${label} for memory: ${record.title || "Saved memory"}`);
    labelEl.append(span, input);
    form.append(labelEl);
    fields[name] = input;
  }
  const row = document.createElement("div");
  row.className = "button-row";
  const save = document.createElement("button");
  save.type = "submit";
  save.className = "primary-inline";
  save.textContent = "Save changes";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.textContent = "Cancel";
  cancel.addEventListener("click", () => {
    form.remove();
    article.querySelector('[data-memory-action="edit"]')?.focus();
  });
  row.append(save, cancel);
  form.append(row);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const edited = editMemoryRecord(record, {
        title: fields.title.value,
        note: fields.note.value,
        tags: fields.tags.value,
      });
      const key = await getMemoryKey();
      const envelope = await encryptRecord(key, edited);
      saveEnvelopes(loadEnvelopes().map((item) => (item.id === record.id ? envelope : item)));
      log("memory", "Memory edited and re-encrypted");
      setState({ ...state, status: "Memory updated and re-encrypted." });
      await refreshMemories();
      document.querySelector(`[data-memory-action="edit"][data-memory-id="${record.id}"]`)?.focus();
      restoreFocusIfLost();
    } catch {
      failWith("Memory could not be saved. Storage may be full; export or delete memories, then retry.");
    }
  });
  return form;
}

function renderMemories() {
  const filtered = searchMemories(memoryCache, {
    query: $("memorySearch").value,
    kind: $("memoryKindFilter").value,
    tag: $("memoryTagFilter").value,
  });
  $("memoryCount").textContent =
    memoryCache.length === 0 && undecryptable.length === 0
      ? "No saved memories yet."
      : `Showing ${filtered.length} of ${memoryCache.length} memories` +
        (undecryptable.length ? `; ${undecryptable.length} could not be decrypted.` : ".");
  const list = $("memoryList");
  list.replaceChildren(...filtered.map(memoryItemElement));
  restoreFocusIfLost();
  for (const envelope of undecryptable) {
    const article = document.createElement("article");
    article.className = "memory-item";
    const text = document.createElement("p");
    text.textContent =
      "This memory could not be decrypted (the prototype key may have been cleared). It cannot be recovered; you can delete it.";
    const button = document.createElement("button");
    button.type = "button";
    button.className = "danger";
    button.textContent = "Delete undecryptable memory";
    button.addEventListener("click", () => deleteMemory(envelope.id, false).catch(reportUnexpected));
    article.append(text, button);
    list.append(article);
  }
}

async function deleteMemory(id, confirmFirst = true) {
  if (confirmFirst && !window.confirm("Delete this memory permanently? This cannot be undone.")) return;
  saveEnvelopes(loadEnvelopes().filter((envelope) => envelope.id !== id));
  log("memory", "Memory deleted");
  setState({ ...state, status: "Memory deleted." });
  await refreshMemories();
}

function exportMemories(records) {
  if (!records.length) {
    setState({ ...state, status: "There are no memories to export yet. Save one first." });
    $("memoryCount").focus();
    return;
  }
  const confirmed = window.confirm(
    `Export ${records.length} ${records.length === 1 ? "memory" : "memories"} as DECRYPTED JSON?\n\n` +
      "The file is plaintext: anyone who gets it can read the titles, notes, answers, and photos. " +
      "Store it somewhere private.",
  );
  if (!confirmed) {
    log("memory", "Decrypted export cancelled at warning");
    return;
  }
  downloadJson("lensmate-memories-export.json", buildExport(records));
  log("memory", `Decrypted export downloaded (${records.length} records)`);
  setState({ ...state, status: "Decrypted export downloaded. Keep the file private." });
}

$("memoryForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  clearFieldErrors();
  const draft = pendingAnswerMemory
    ? { kind: "answer", title: $("memoryTitle").value, note: $("memoryNote").value, tags: $("memoryTags").value, answer: pendingAnswerMemory, photoDataUrl: "" }
    : { title: $("memoryTitle").value, note: $("memoryNote").value, tags: $("memoryTags").value, photoDataUrl };
  const problem = validateMemoryDraft(draft);
  if (problem) {
    showErrors([{ fieldId: "memoryNote", errorId: "memoryError", message: problem }]);
    return;
  }
  try {
    const record = createMemoryRecord(draft);
    const key = await getMemoryKey();
    const envelope = await encryptRecord(key, record);
    saveEnvelopes([envelope, ...loadEnvelopes()]);
    $("memoryTitle").value = "";
    $("memoryNote").value = "";
    $("memoryTags").value = "";
    pendingAnswerMemory = "";
    photoDataUrl = ""; cloudPhotoDataUrl = "";
    $("photoPreview").hidden = true; $("photoPreview").removeAttribute("src");
    $("photoPlaceholder").hidden = false;
    $("photoMeta").textContent = "No photo selected yet.";
    log("memory", "Memory saved as ciphertext");
    setState({ ...state, status: "Memory saved encrypted." });
    await refreshMemories();
  } catch {
    failWith("Memory could not be saved. Storage may be full; export or delete memories, then retry.");
  }
});

for (const id of ["memorySearch", "memoryKindFilter", "memoryTagFilter"]) {
  $(id).addEventListener("input", renderMemories);
  $(id).addEventListener("change", renderMemories);
}

$("exportAllButton").addEventListener("click", () => {
  if (undecryptable.length && !window.confirm(`${undecryptable.length} memories could not be decrypted and will NOT be included in this export. Continue?`)) return;
  exportMemories(memoryCache);
});

$("importInput").addEventListener("change", async (event) => {
  const [file] = event.target.files;
  event.target.value = "";
  if (!file) return;
  if (file.size > 10 * 1024 * 1024) { showErrors([{ message: "Import file is larger than 10 MB. Nothing was imported." }]); return; }
  try {
    const { records, skipped } = parseImport(await file.text());
    const key = await getMemoryKey();
    const envelopes = [];
    for (const record of records) envelopes.push(await encryptRecord(key, record));
    saveEnvelopes([...envelopes, ...loadEnvelopes()]);
    log("memory", `Imported ${records.length} memories (${skipped} skipped)`);
    setState({
      ...state,
      status: `Imported ${records.length} memories${skipped ? `; ${skipped} invalid entries skipped` : ""}. They are now encrypted on this device.`,
    });
    await refreshMemories();
  } catch (error) {
    showErrors([{ message: `${error.message} Nothing was imported.` }]);
    log("memory", "Import failed; nothing imported");
  }
});

$("deleteAllButton").addEventListener("click", async () => {
  const count = loadEnvelopes().length;
  if (!count) {
    setState({ ...state, status: "There are no memories to delete." });
    $("memoryCount").focus();
    return;
  }
  if (!window.confirm(`Delete all ${count} memories permanently? This cannot be undone. Export first if you need them.`)) return;
  saveEnvelopes([]);
  log("memory", "All memories deleted");
  setState({ ...state, status: "All memories deleted." });
  await refreshMemories().catch(reportUnexpected);
});

// --------------------------------------------------------------- diagnostics

$("exportLogButton").addEventListener("click", () => {
  downloadJson(
    "lensmate-diagnostics.json",
    buildDiagnosticsExport({ entries: logEntries, brokerHealth, storage: storageStats }),
  );
  log("system", "Redacted diagnostics exported");
  setState({ ...state, status: "Redacted diagnostics downloaded." });
});

$("clearLogButton").addEventListener("click", () => {
  const hadEntries = logEntries.length > 0;
  logEntries = [];
  renderLog();
  setState({ ...state, status: hadEntries ? "Diagnostics log cleared." : "Diagnostics log is already empty." });
});

// ------------------------------------------------------ PWA: install/update

window.addEventListener("beforeinstallprompt", (event) => {
  event.preventDefault();
  deferredInstall = event;
  $("installBanner").hidden = false;
});

$("installButton").addEventListener("click", async () => {
  if (!deferredInstall) { $("installBanner").hidden = true; setState({ ...state, status: "Install is not available in this browser right now." }); return; }
  deferredInstall.prompt();
  const choice = await deferredInstall.userChoice.catch(() => null);
  log("system", `Install prompt ${choice?.outcome || "dismissed"}`);
  deferredInstall = null;
  $("installBanner").hidden = true;
});

function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return;
  navigator.serviceWorker
    .register("service-worker.js")
    .then((registration) => {
      const offerUpdate = (worker) => {
        if (!worker) return;
        $("updateBanner").hidden = false;
        $("updateButton").onclick = () => {
          $("updateButton").disabled = true;
          $("updateButton").textContent = "Updating…";
          worker.postMessage({ type: "SKIP_WAITING" });
        };
      };
      if (registration.waiting && navigator.serviceWorker.controller) offerUpdate(registration.waiting);
      registration.addEventListener("updatefound", () => {
        const worker = registration.installing;
        worker?.addEventListener("statechange", () => {
          if (worker.state === "installed" && navigator.serviceWorker.controller) offerUpdate(worker);
        });
      });
    })
    .catch(() => log("system", "Service worker registration failed; offline mode unavailable"));
  // Reload only for a genuine update. On first install the worker claims
  // this page, which also fires controllerchange; reloading then would
  // yank focus and any half-typed input away on the very first visit.
  const hadController = Boolean(navigator.serviceWorker.controller);
  let reloading = false;
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (!hadController || reloading) return;
    reloading = true;
    window.location.reload();
  });
}

// ---------------------------------------------------------------------- init

function reportUnexpected() {
  log("error", "Unexpected error; the app state was kept and you can retry");
  setState({ ...state, status: "Something went wrong. Your memories and settings were kept; please retry." });
}

window.addEventListener("unhandledrejection", (event) => {
  event.preventDefault();
  reportUnexpected();
});
function renderOnlineState() {
  $("offlineBanner").hidden = navigator.onLine;
}
window.addEventListener("online", () => { renderOnlineState(); log("system", "Browser is online"); });
window.addEventListener("offline", () => {
  renderOnlineState();
  log("system", "Browser is offline; broker asks will fail, memories still work");
});
// Short shared/deep-link aliases canonicalise to the real section id:
// #ask is the natural link people share, #askSection is the section.
// Every section gets its natural short name so no shared link lands on
// the route error.
const ROUTE_ALIASES = {
  home: "main",
  ask: "askSection",
  memory: "memorySection",
  memories: "memorySection",
  device: "deviceSection",
  glasses: "deviceSection",
  settings: "deviceSection",
  more: "moreSection",
  bus: "busSection",
  claim: "claimSection",
  broker: "brokerSection",
  diagnostics: "diagnosticsSection",
};
// After a route navigation the nav state belongs to the route, not to
// whichever section the scroll observer happens to report while the
// programmatic scroll settles. Scroll tracking resumes after the guard.
let routeNavGuardUntil = 0;
function renderRouteState() {
  routeNavGuardUntil = Date.now() + 1200;
  let hash = location.hash.slice(1);
  const canonical = ROUTE_ALIASES[hash];
  if (canonical) {
    hash = canonical;
    // Canonicalise in place: no extra history entry for the alias, and
    // replaceState fires no hashchange, so scroll explicitly below.
    history.replaceState(null, "", `#${hash}`);
  }
  // Secondary tools live collapsed in More; a deep link into one opens it.
  const target = hash && document.getElementById(hash);
  const more = target && target.closest && target.closest("details.more");
  if (more) { more.open = true; target.scrollIntoView({ block: "start" }); }
  else if (canonical && target) target.scrollIntoView({ block: "start", behavior: "instant" });
  $("routeError").hidden = !hash || Boolean(target);
  syncBottomNav(hash ? `#${hash}` : "#main");
}
// The bottom nav must say where the user actually is: sync aria-current
// from the hash on navigation and from scroll position while browsing.
function syncBottomNav(href) {
  const canonicalHref = ROUTE_ALIASES[href.slice(1)] ? `#${ROUTE_ALIASES[href.slice(1)]}` : href;
  document.querySelectorAll(".bottom-nav a").forEach((link) => {
    if (link.getAttribute("href") === canonicalHref) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
}
window.addEventListener("hashchange", renderRouteState);
// Start scroll tracking only after the initial route has rendered:
// an observer created at module load reports the pre-scroll position
// first and would override the deep link's nav state (e.g. marking
// Home active for a #ask link).
function startNavObserver() {
  if (!("IntersectionObserver" in window)) return;
  const navTargets = { homeSection: "#main", askSection: "#askSection", memorySection: "#memorySection", deviceSection: "#deviceSection" };
  const observer = new IntersectionObserver(
    (entries) => {
      if (Date.now() < routeNavGuardUntil) return;
      for (const entry of entries) if (entry.isIntersecting) syncBottomNav(navTargets[entry.target.id]);
    },
    { rootMargin: "-40% 0px -55% 0px" },
  );
  for (const id of Object.keys(navTargets)) { const el = $(id); if (el) observer.observe(el); }
}

async function init() {
  try {
    const settings = JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}");
    if (settings.brokerUrl) $("brokerUrl").value = settings.brokerUrl;
  } catch {
    // Corrupt settings are ignored; defaults apply.
  }
  try {
    const token = sessionStorage.getItem(TOKEN_KEY);
    if (token) $("brokerToken").value = token;
  } catch {
    // Session storage unavailable; token must be re-entered.
  }
  log("system", `Prototype ready (app ${APP_VERSION}, simulated glasses link)`);
  setState(state);
  renderDiagnostics();
  registerServiceWorker();
  renderOnlineState();
  renderRouteState();
  startNavObserver();
  try {
    await refreshMemories();
  } finally {
    // The loader must never strand the user on a spinner, even if memory
    // storage fails to load.
    clearTimeout(window.__lensmateLoaderTimer); document.getElementById("appLoader")?.remove();
  }
}

init().catch((error) => {
  clearTimeout(window.__lensmateLoaderTimer); document.getElementById("appLoader")?.remove();
  reportUnexpected(error);
});
