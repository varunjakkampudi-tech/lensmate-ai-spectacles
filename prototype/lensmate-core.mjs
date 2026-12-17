import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";

/**
 * Software prototype of the LensMate interaction and privacy state machine.
 *
 * This deliberately models only behaviour that can be proven before buying
 * hardware: deliberate capture, capture-light ordering, physical-mute refusal,
 * private-audio fail-closed playback, and encrypted remember/recall/delete.
 * It does not prove camera quality, microphone quality, radio reliability,
 * battery life, heat, or wearability.
 */

export class EncryptedMemory {
  #key;
  #records = new Map();

  constructor(key = randomBytes(32)) {
    if (!Buffer.isBuffer(key) || key.length !== 32) {
      throw new TypeError("EncryptedMemory requires a 32-byte key");
    }
    this.#key = Buffer.from(key);
  }

  save({ photo = null, note = "" } = {}) {
    if (!photo && !note.trim()) {
      throw new TypeError("A memory needs a photo, a note, or both");
    }

    const id = randomUUID();
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.#key, iv);
    const plaintext = Buffer.from(
      JSON.stringify({
        photo: photo ? Buffer.from(photo).toString("base64") : null,
        note,
        savedAt: new Date().toISOString(),
      }),
      "utf8",
    );
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);

    this.#records.set(id, {
      iv: iv.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    });
    return id;
  }

  recall(id) {
    const record = this.#records.get(id);
    if (!record) return null;

    const decipher = createDecipheriv(
      "aes-256-gcm",
      this.#key,
      Buffer.from(record.iv, "base64"),
    );
    decipher.setAuthTag(Buffer.from(record.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(record.ciphertext, "base64")),
      decipher.final(),
    ]);
    const parsed = JSON.parse(plaintext.toString("utf8"));
    return {
      photo: parsed.photo ? Buffer.from(parsed.photo, "base64") : null,
      note: parsed.note,
      savedAt: parsed.savedAt,
    };
  }

  delete(id) {
    return this.#records.delete(id);
  }

  /** Test/inspection helper: returns ciphertext only, never plaintext. */
  inspectEncryptedRecord(id) {
    const record = this.#records.get(id);
    return record ? { ...record } : null;
  }
}

export class LensMatePrototype {
  #aiResponder;
  #privateAudio;
  #memory;
  #events = [];

  constructor({ aiResponder, privateAudio, memory = new EncryptedMemory() }) {
    if (typeof aiResponder !== "function") {
      throw new TypeError("aiResponder must be a function");
    }
    if (!privateAudio || typeof privateAudio.play !== "function") {
      throw new TypeError("privateAudio.play must be a function");
    }
    this.#aiResponder = aiResponder;
    this.#privateAudio = privateAudio;
    this.#memory = memory;
    this.state = "idle";
    this.captureLightOn = false;
    this.microphoneMuted = false;
    this.phoneSpeakerUsed = false;
  }

  get events() {
    return [...this.#events];
  }

  setMicrophoneMuted(muted) {
    this.microphoneMuted = Boolean(muted);
    this.#record(muted ? "microphone-muted" : "microphone-unmuted");
    return this.microphoneMuted;
  }

  async ask({ photo, question } = {}) {
    if (this.state !== "idle") {
      return { ok: false, reason: "busy", state: this.state };
    }
    if (!photo) return { ok: false, reason: "photo-required" };
    if (!question?.trim()) return { ok: false, reason: "question-required" };
    if (this.microphoneMuted) {
      this.#record("question-refused-muted");
      return { ok: false, reason: "microphone-muted" };
    }

    this.state = "capturing";
    this.#setCaptureLight(true);
    this.#record("photo-captured");
    this.#record("question-recorded");

    try {
      this.state = "thinking";
      const answer = await this.#aiResponder({ photo, question: question.trim() });
      if (!answer?.trim()) throw new Error("AI responder returned no answer");

      if (!this.#privateAudio.connected) {
        this.#record("private-audio-unavailable-text-only");
        return {
          ok: true,
          answer,
          delivery: "text",
          phoneSpeakerUsed: false,
        };
      }

      this.state = "speaking";
      const playback = await this.#privateAudio.play(answer);
      if (playback?.completed === false || !this.#privateAudio.connected) {
        this.#record("private-audio-disconnected-speech-stopped");
        return {
          ok: true,
          answer,
          delivery: "text-after-disconnect",
          phoneSpeakerUsed: false,
        };
      }

      this.#record("private-answer-played");
      return {
        ok: true,
        answer,
        delivery: "private-audio",
        phoneSpeakerUsed: false,
      };
    } finally {
      this.#setCaptureLight(false);
      this.state = "idle";
    }
  }

  remember({ photo = null, note = "" } = {}) {
    const id = this.#memory.save({ photo, note });
    this.#record("memory-saved-encrypted");
    return id;
  }

  recall(id) {
    const memory = this.#memory.recall(id);
    this.#record(memory ? "memory-recalled" : "memory-not-found");
    return memory;
  }

  deleteMemory(id) {
    const deleted = this.#memory.delete(id);
    this.#record(deleted ? "memory-deleted" : "memory-delete-missed");
    return deleted;
  }

  inspectEncryptedMemory(id) {
    return this.#memory.inspectEncryptedRecord(id);
  }

  #setCaptureLight(on) {
    this.captureLightOn = on;
    this.#record(on ? "capture-light-on" : "capture-light-off");
  }

  #record(event) {
    this.#events.push(event);
  }
}
