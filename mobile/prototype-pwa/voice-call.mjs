// Voice-call client: deliberate, private, fail-closed.
//
// A call starts only from an explicit owner action with per-call consent,
// an unmuted microphone, and a verified private audio route. It ends
// immediately on owner stop, mute, private-route loss, disconnect, error,
// or the broker's session cap. Remote audio is never attached to an
// audible element unless the caller proves a private output route; in
// this prototype the route is simulated, so remote audio stays muted and
// only call state is shown. The phone speaker is never a fallback.

export const VOICE_CALL_STATES = ["idle", "connecting", "live", "ending", "ended", "error"];

export function createVoiceCallState() {
  return { status: "idle", startedAt: null, endsAt: null, lastError: "", photoShared: false };
}

export function voiceCallBlockReason({ consent, microphoneMuted, privateAudioVerified, paired } = {}) {
  if (!paired) return "Glasses are not paired (simulated link). Pair first.";
  if (microphoneMuted) return "Microphone is muted. Unmute on the glasses to start a voice call.";
  if (!privateAudioVerified) return "Private audio is not connected. Voice calls never use the phone speaker.";
  if (consent !== true) return "Consent is required for this voice call.";
  return "";
}

export function voiceCallTransition(state, event, now = new Date()) {
  switch (event?.type) {
    case "START":
      if (state.status === "connecting" || state.status === "live") return state;
      return { status: "connecting", startedAt: null, endsAt: null, lastError: "", photoShared: false };
    case "LIVE": {
      if (state.status !== "connecting") return state;
      const capMs = Math.max(0, Number(event.maxSessionSeconds) || 0) * 1000;
      return {
        ...state,
        status: "live",
        startedAt: now.toISOString(),
        endsAt: capMs ? new Date(now.getTime() + capMs).toISOString() : null,
      };
    }
    case "PHOTO_SHARED":
      if (state.status !== "live") return state;
      return { ...state, photoShared: true };
    case "END":
      if (state.status === "idle" || state.status === "ended") return state;
      return { ...state, status: "ended", lastError: event.reason || "" };
    case "ERROR":
      return { ...state, status: "error", lastError: event.message || "Voice call failed." };
    case "RESET":
      return createVoiceCallState();
    default:
      return state;
  }
}

// Deliberate photo context: one resized JPEG, sent only when the owner
// taps "share this photo" during a live call. Never automatic, never a
// stream, never the original file.
export function buildPhotoContextEvent(imageDataUrl) {
  if (!/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(String(imageDataUrl ?? ""))) {
    throw new Error("A resized JPEG copy is required to share a photo in a voice call.");
  }
  return {
    type: "conversation.item.create",
    item: {
      type: "message",
      role: "user",
      content: [
        { type: "input_text", text: "This is what I am looking at now. Use it only for this conversation." },
        { type: "input_image", image_url: imageDataUrl },
      ],
    },
  };
}

export function buildInterruptEvent() {
  return { type: "response.cancel" };
}

/**
 * Connect a WebRTC voice call with an ephemeral client secret.
 * Dependencies are injectable for tests. `audibleOutput` must be an
 * element already routed to a verified private output; when omitted the
 * remote track is received but kept silent (prototype behaviour).
 */
export async function connectVoiceCall({
  clientSecret,
  callsUrl = "https://api.openai.com/v1/realtime/calls",
  getUserMedia,
  PeerConnection,
  fetchImpl = fetch,
  audibleOutput = null,
  onEvent = () => {},
  onRemoteTrack = () => {},
  onClose = () => {},
} = {}) {
  if (!clientSecret) throw new Error("Voice session secret is missing.");
  const media = getUserMedia ?? ((constraints) => navigator.mediaDevices.getUserMedia(constraints));
  const PC = PeerConnection ?? globalThis.RTCPeerConnection;
  if (!PC) throw new Error("WebRTC is not available in this browser.");

  const stream = await media({ audio: { echoCancellation: true, noiseSuppression: true } });
  const pc = new PC();
  let closed = false;
  const stopTracks = () => stream.getTracks().forEach((track) => track.stop());

  try {
    for (const track of stream.getTracks()) pc.addTrack(track, stream);
    pc.ontrack = (event) => {
      onRemoteTrack(event);
      if (audibleOutput && event.streams?.[0]) {
        audibleOutput.srcObject = event.streams[0];
      }
      // No verified private output: remote audio is intentionally silent.
    };
    const channel = pc.createDataChannel("oai-events");
    channel.onmessage = (event) => {
      try { onEvent(JSON.parse(event.data)); } catch { /* ignore malformed events */ }
    };
    // Provider/link loss must end the call fail-closed, never leave a
    // live-looking session with the microphone open.
    channel.onclose = () => { if (!closed) onClose("connection-closed"); };
    pc.onconnectionstatechange = () => {
      if (!closed && ["disconnected", "failed", "closed"].includes(pc.connectionState)) {
        onClose(`connection-${pc.connectionState}`);
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const response = await fetchImpl(callsUrl, {
      method: "POST",
      headers: { authorization: `Bearer ${clientSecret}`, "content-type": "application/sdp" },
      body: offer.sdp,
    });
    if (!response.ok) throw new Error(`Voice provider rejected the call (HTTP ${response.status}).`);
    await pc.setRemoteDescription({ type: "answer", sdp: await response.text() });

    return {
      peerConnection: pc,
      dataChannel: channel,
      sendEvent(event) {
        if (channel.readyState === "open") channel.send(JSON.stringify(event));
      },
      interrupt() {
        if (channel.readyState === "open") channel.send(JSON.stringify(buildInterruptEvent()));
      },
      sharePhoto(imageDataUrl) {
        if (channel.readyState !== "open") throw new Error("Voice call is not live yet.");
        channel.send(JSON.stringify(buildPhotoContextEvent(imageDataUrl)));
        channel.send(JSON.stringify({ type: "response.create" }));
      },
      close() {
        if (closed) return;
        closed = true;
        try { channel.close(); } catch { /* already closed */ }
        stopTracks();
        pc.close();
        if (audibleOutput) audibleOutput.srcObject = null;
      },
    };
  } catch (error) {
    stopTracks();
    pc.close();
    throw error;
  }
}
