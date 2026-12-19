import test from "node:test";
import assert from "node:assert/strict";
import {
  askBlockReason,
  createDeviceState,
  deviceStatusLabel,
  deviceTransition,
} from "./device.mjs";

function paired() {
  let device = createDeviceState();
  device = deviceTransition(device, { type: "START_PAIRING" });
  device = deviceTransition(device, { type: "PAIR_SUCCESS" });
  return device;
}

test("pairing flow: unpaired -> pairing -> paired with simulated status fields", () => {
  const device = paired();
  assert.equal(device.link, "paired");
  assert.equal(device.batteryPercent, 82);
  assert.match(device.firmwareVersion, /simulated/);
  assert.equal(device.privateAudioConnected, true);
  assert.match(deviceStatusLabel(device), /simulated link/);
});

test("pairing failure lands in error and can retry; cancel returns to unpaired", () => {
  let device = deviceTransition(createDeviceState(), { type: "START_PAIRING" });
  device = deviceTransition(device, { type: "PAIR_FAILURE", message: "nope" });
  assert.equal(device.link, "error");
  assert.equal(device.lastError, "nope");
  device = deviceTransition(device, { type: "START_PAIRING" });
  assert.equal(device.link, "pairing");
  device = deviceTransition(device, { type: "PAIR_CANCEL" });
  assert.equal(device.link, "unpaired");
});

test("disconnect clears private audio and capture; reconnect restores pairing", () => {
  let device = deviceTransition(paired(), { type: "SET_CAPTURE_STATE", captureState: "capturing" });
  device = deviceTransition(device, { type: "DISCONNECT" });
  assert.equal(device.link, "disconnected");
  assert.equal(device.privateAudioConnected, false);
  assert.equal(device.captureState, "idle");
  device = deviceTransition(device, { type: "RECONNECT" });
  assert.equal(device.link, "paired");
  assert.equal(device.privateAudioConnected, true);
});

test("forget resets everything; illegal transitions are no-ops", () => {
  const device = paired();
  assert.equal(deviceTransition(device, { type: "START_PAIRING" }), device);
  assert.equal(deviceTransition(device, { type: "PAIR_SUCCESS" }), device);
  assert.equal(deviceTransition(device, { type: "NOPE" }), device);
  const forgotten = deviceTransition(device, { type: "FORGET" });
  assert.deepEqual(forgotten, createDeviceState());
});

test("mute and private-audio toggles only apply while paired", () => {
  const unpaired = createDeviceState();
  assert.equal(deviceTransition(unpaired, { type: "SET_MUTED", muted: true }), unpaired);
  const muted = deviceTransition(paired(), { type: "SET_MUTED", muted: true });
  assert.equal(muted.microphoneMuted, true);
  assert.match(askBlockReason(muted), /muted/);
});

test("askBlockReason covers every non-ready state and clears when paired", () => {
  assert.match(askBlockReason(createDeviceState()), /not paired/);
  assert.match(askBlockReason(deviceTransition(createDeviceState(), { type: "START_PAIRING" })), /Pairing/);
  assert.match(askBlockReason(deviceTransition(paired(), { type: "DISCONNECT" })), /disconnected/);
  assert.match(askBlockReason(deviceTransition(paired(), { type: "ERROR" })), /error/);
  assert.equal(askBlockReason(paired()), "");
});

test("reconnect does not silently re-enable private audio the owner turned off", () => {
  let device = paired();
  device = deviceTransition(device, { type: "SET_PRIVATE_AUDIO", connected: false });
  device = deviceTransition(device, { type: "DISCONNECT" });
  device = deviceTransition(device, { type: "RECONNECT" });
  assert.equal(device.link, "paired");
  assert.equal(device.privateAudioConnected, false);
});
