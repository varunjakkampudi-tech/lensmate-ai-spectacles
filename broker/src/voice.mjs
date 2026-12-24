// Voice-call session minting (speech-to-speech conversation).
//
// Architecture: the broker never relays audio. It authenticates the device
// token, checks explicit per-call consent plus the private-audio and mute
// attestations, reserves quota for the capped session, then mints a
// short-lived ephemeral client secret. The phone connects directly to the
// provider over WebRTC with that secret; the provider key stays here.
//
// Provider choice (researched 2026-12-24, see docs/voice-call.md):
// OpenAI Realtime supports browser/mobile WebRTC with ephemeral client
// secrets. OpenRouter Realtime (alpha) is server-side WebSocket only with
// no browser client secrets, so using it would force the broker to relay
// raw audio — worse for privacy and latency. It is not wired up.

export const VOICE_INSTRUCTIONS =
  "You are LensMate, a personal assistant heard privately through spectacles. " +
  "Keep spoken answers short and clear. If a photo is shared, describe only what is visible " +
  "and say when the view is unclear instead of guessing. Never identify people. " +
  "If asked to remember, save, send, buy, or act outside this conversation, explain that " +
  "the owner must confirm that action in the app first.";

export class VoiceError extends Error {
  constructor(kind, clientError, clientStatus = 502) {
    super(clientError);
    this.name = "VoiceError";
    this.kind = kind;
    this.clientError = clientError;
    this.clientStatus = clientStatus;
  }
}

// Validate the client's per-call attestations. All three are required:
// consent to stream voice to the provider for this call only, a verified
// private audio route (never the phone speaker), and microphone unmuted.
// The physical mute switch on the glasses remains the real gate; this is
// the software fail-closed mirror of it.
export function validateVoiceSessionRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { error: "invalid_voice_request" };
  }
  if (body.consentToVoiceCall !== true) return { error: "voice_consent_required" };
  if (body.privateAudioVerified !== true) return { error: "private_audio_required" };
  if (body.microphoneMuted !== false) return { error: "microphone_muted" };
  return { ok: true };
}

// Session configuration attached to the ephemeral secret. Server VAD with
// interruption lets the owner barge in mid-answer, like a phone call.
// Transcription is off by default: nothing is retained unless the owner
// later chooses to save a note.
export function buildVoiceSessionConfig(config) {
  return {
    type: "realtime",
    model: config.voiceModel,
    instructions: VOICE_INSTRUCTIONS,
    audio: {
      input: {
        turn_detection: {
          type: "server_vad",
          create_response: true,
          interrupt_response: true,
          silence_duration_ms: 500,
        },
      },
      output: { voice: config.voiceName },
    },
    tool_choice: "none",
  };
}

/**
 * Mint an ephemeral voice session.
 * Returns { clientSecret, expiresAt, model, maxSessionSeconds, providerMode }.
 * In mock mode no secret is minted and no network call is made, so the full
 * consent/quota/UI flow can be tested without spending.
 */
export async function mintVoiceSession(config, fetchImpl = fetch) {
  if (config.voiceMode === "mock") {
    return {
      clientSecret: null,
      expiresAt: null,
      model: "mock",
      maxSessionSeconds: config.voiceMaxSessionSeconds,
      providerMode: "mock",
    };
  }
  if (config.voiceMode !== "openai-realtime") {
    throw new VoiceError("disabled", "voice_not_configured", 503);
  }
  let response;
  try {
    response = await fetchImpl(`${config.voiceBaseUrl}/realtime/client_secrets`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${config.voiceApiKey}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        expires_after: { anchor: "created_at", seconds: 60 },
        session: buildVoiceSessionConfig(config),
      }),
      signal: AbortSignal.timeout(config.providerTimeoutMs),
    });
  } catch {
    throw new VoiceError("network", "voice_provider_unavailable", 502);
  }
  if (!response.ok) {
    // Never forward provider bodies: they can echo request detail.
    const status = response.status === 429 ? 429 : 502;
    throw new VoiceError("provider", status === 429 ? "voice_rate_limited" : "voice_provider_unavailable", status);
  }
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new VoiceError("bad-response", "voice_provider_unavailable", 502);
  }
  const clientSecret = typeof payload?.value === "string" ? payload.value : "";
  if (!clientSecret) throw new VoiceError("bad-response", "voice_provider_unavailable", 502);
  return {
    clientSecret,
    expiresAt: typeof payload.expires_at === "number" ? payload.expires_at : null,
    model: config.voiceModel,
    maxSessionSeconds: config.voiceMaxSessionSeconds,
    providerMode: "openai-realtime",
  };
}
