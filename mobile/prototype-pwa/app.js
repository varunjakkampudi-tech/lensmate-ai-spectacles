import {
  askLensMate,
  CLOUD_IMAGE_JPEG_QUALITY,
  createInitialState,
  disconnectPrivateAudio,
  planCloudImageSize,
} from "./state.mjs";

const $ = (id) => document.getElementById(id);
let state = createInitialState();
let photoDataUrl = "";
let cloudPhotoDataUrl = "";

const statusEl = $("status");
const answerBox = $("answerBox");
const answerEl = $("answer");
const deliveryEl = $("delivery");
const eventLog = $("eventLog");
const memoryList = $("memoryList");

function render() {
  statusEl.textContent = state.status;
  answerBox.hidden = !state.answer;
  answerEl.textContent = state.answer;
  deliveryEl.textContent =
    state.delivery === "private-audio-simulated"
      ? "Simulated private-audio delivery. No phone speaker used."
      : state.delivery === "text-only"
        ? "Text only because private audio is unavailable. No phone speaker used."
        : "";
  eventLog.innerHTML = state.events.map((event) => `<li>${escapeHtml(event)}</li>`).join("");
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[char]);
}

$("photoInput").addEventListener("change", async (event) => {
  const [file] = event.target.files;
  if (!file) return;
  photoDataUrl = await fileToDataUrl(file);
  cloudPhotoDataUrl = "";
  $("photoPreview").src = photoDataUrl;
  $("photoPreview").hidden = false;
  $("photoPlaceholder").hidden = true;
  // Original stays untouched for preview and encrypted memories. Only the
  // broker gets a resized, re-encoded copy: cheaper paid vision calls and
  // camera metadata (including location) stripped by the re-encode.
  const cloud = await prepareCloudPhoto(file).catch(() => null);
  cloudPhotoDataUrl = cloud?.dataUrl || "";
  const cloudEvent = cloud
    ? `Cloud copy prepared at ${cloud.width}x${cloud.height} JPEG for the AI broker`
    : "Cloud copy could not be prepared; original would be sent if you ask";
  state = {
    ...state,
    status: "Photo ready",
    events: [...state.events, "Photo selected for deliberate question", cloudEvent],
  };
  render();
});

document.querySelectorAll("[data-question]").forEach((button) => {
  button.addEventListener("click", () => {
    $("question").value = button.dataset.question;
    $("question").focus();
  });
});

$("askButton").addEventListener("click", async () => {
  const question = $("question").value;
  state = askLensMate(state, {
    hasPhoto: Boolean(photoDataUrl),
    question,
  });
  render();

  const brokerUrl = $("brokerUrl").value.trim().replace(/\/$/, "");
  const brokerToken = $("brokerToken").value.trim();
  if (!state.answer || !$("cloudConsent").checked) return;
  if (!brokerUrl || !brokerToken) {
    state = {
      ...state,
      status: "Broker URL/token missing; mock answer kept",
      events: [...state.events, "Broker not configured; mock answer kept"],
    };
    render();
    return;
  }

  state = { ...state, status: "Asking AI broker…", events: [...state.events, "Photo and question sent to broker with consent"] };
  render();
  try {
    const response = await fetch(`${brokerUrl}/v1/ask`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${brokerToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ question, imageDataUrl: cloudPhotoDataUrl || photoDataUrl, consentToCloud: true }),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || `Broker returned ${response.status}`);
    state = {
      ...state,
      status: state.privateAudioConnected ? "Broker answer sent to private audio" : "Broker answer shown as text",
      answer: payload.answer,
      events: [...state.events, `Broker answer received (${payload.providerMode || "unknown"} mode)`],
    };
  } catch (error) {
    state = {
      ...state,
      status: "Broker request failed; mock answer kept",
      events: [...state.events, `Broker request failed: ${error.message}`],
    };
  }
  render();
});

$("muteToggle").addEventListener("change", (event) => {
  state = {
    ...state,
    microphoneMuted: event.target.checked,
    status: event.target.checked ? "Microphone muted" : "Microphone unmuted",
    events: [...state.events, event.target.checked ? "Physical mic mute simulated on" : "Physical mic mute simulated off"],
  };
  render();
});

$("privateAudioToggle").addEventListener("change", (event) => {
  if (!event.target.checked) {
    state = disconnectPrivateAudio(state);
  } else {
    state = {
      ...state,
      privateAudioConnected: true,
      status: "Private audio connected",
      events: [...state.events, "Private audio route simulated connected"],
    };
  }
  render();
});

$("rememberButton").addEventListener("click", async () => {
  const note = $("memoryNote").value.trim();
  if (!photoDataUrl && !note) {
    state = { ...state, status: "Add a photo or note before saving", events: [...state.events, "Remember refused: nothing to save"] };
    render();
    return;
  }

  const record = await encryptMemory({ photoDataUrl, note, createdAt: new Date().toISOString() });
  const records = loadRecords();
  records.unshift(record);
  localStorage.setItem("lensmate-prototype-memories", JSON.stringify(records));
  $("memoryNote").value = "";
  state = { ...state, status: "Memory saved encrypted", events: [...state.events, "Remember this saved as ciphertext"] };
  render();
  await renderMemories();
});

async function renderMemories() {
  const records = loadRecords();
  if (!records.length) {
    memoryList.innerHTML = "<p class=\"note\">No saved memories yet.</p>";
    return;
  }

  const items = [];
  for (const record of records) {
    try {
      const memory = await decryptMemory(record);
      items.push(`
        <article class="memory-item">
          ${memory.photoDataUrl ? `<img src="${memory.photoDataUrl}" alt="Saved memory" />` : ""}
          <p>${escapeHtml(memory.note || "Saved photo")}</p>
          <small>${new Date(memory.createdAt).toLocaleString()}</small><br />
          <button type="button" data-delete="${record.id}">Delete memory</button>
        </article>`);
    } catch {
      items.push(`<article class="memory-item"><p>Memory could not be decrypted.</p><button type="button" data-delete="${record.id}">Delete memory</button></article>`);
    }
  }
  memoryList.innerHTML = items.join("");
  memoryList.querySelectorAll("[data-delete]").forEach((button) => {
    button.addEventListener("click", async () => {
      const remaining = loadRecords().filter((record) => record.id !== button.dataset.delete);
      localStorage.setItem("lensmate-prototype-memories", JSON.stringify(remaining));
      state = { ...state, status: "Memory deleted", events: [...state.events, "Encrypted memory deleted"] };
      render();
      await renderMemories();
    });
  });
}

function loadRecords() {
  try {
    return JSON.parse(localStorage.getItem("lensmate-prototype-memories") || "[]");
  } catch {
    return [];
  }
}

async function getPrototypeKey() {
  const stored = localStorage.getItem("lensmate-prototype-key");
  if (stored) {
    return crypto.subtle.importKey("raw", base64ToBytes(stored), "AES-GCM", false, ["encrypt", "decrypt"]);
  }
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const raw = await crypto.subtle.exportKey("raw", key);
  localStorage.setItem("lensmate-prototype-key", bytesToBase64(new Uint8Array(raw)));
  return key;
}

async function encryptMemory(memory) {
  const key = await getPrototypeKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(memory));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return {
    id: crypto.randomUUID(),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

async function decryptMemory(record) {
  const key = await getPrototypeKey();
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(record.iv) },
    key,
    base64ToBytes(record.ciphertext),
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

async function prepareCloudPhoto(file) {
  const bitmap = await createImageBitmap(file, { imageOrientation: "from-image" });
  try {
    const plan = planCloudImageSize(bitmap.width, bitmap.height);
    const canvas = document.createElement("canvas");
    canvas.width = plan.width;
    canvas.height = plan.height;
    const context = canvas.getContext("2d");
    if (!context) return null;
    context.drawImage(bitmap, 0, 0, plan.width, plan.height);
    const blob = await new Promise((resolve) =>
      canvas.toBlob(resolve, "image/jpeg", CLOUD_IMAGE_JPEG_QUALITY),
    );
    if (!blob) return null;
    return { dataUrl: await fileToDataUrl(blob), width: plan.width, height: plan.height };
  } finally {
    bitmap.close?.();
  }
}

function fileToDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}

function bytesToBase64(bytes) {
  let binary = "";
  bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
  return btoa(binary);
}

function base64ToBytes(base64) {
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
}

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("service-worker.js").catch(() => {});
}

render();
renderMemories();
