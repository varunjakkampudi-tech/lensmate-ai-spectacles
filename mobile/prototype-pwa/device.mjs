// Simulated glasses-link state machine.
//
// IMPORTANT: this PWA has no Bluetooth/BLE access to real glasses. Every
// transition here models the *shape* of the production pairing flow so the
// UI, privacy rules, and fail-closed behaviour can be tested before hardware
// exists. Nothing in this module proves a real radio link, battery reading,
// firmware version, or private-audio route. The UI must label it simulated.

export const DEVICE_STATES = ["unpaired", "pairing", "paired", "disconnected", "error"];

export const SIMULATED_FIRMWARE_VERSION = "simulated-0.0.0";

export function createDeviceState() {
  return {
    link: "unpaired", // unpaired | pairing | paired | disconnected | error
    deviceId: null,
    batteryPercent: null, // simulated value only while paired
    microphoneMuted: false, // simulated physical mute switch
    captureState: "idle", // idle | capturing
    firmwareVersion: null, // placeholder, simulated while paired
    privateAudioConnected: false, // simulated private route
    privateAudioWanted: true, // owner preference; reconnect must not silently re-enable a route turned off
    lastError: "",
    pairedAt: null,
  };
}

const SIMULATED_DEVICE_ID = "simulated-glasses-01";
const SIMULATED_BATTERY_PERCENT = 82;

// Pure transition function. Unknown or illegal events return the state
// unchanged (with no throw) so UI races cannot corrupt the machine; callers
// can compare references to detect a no-op.
export function deviceTransition(device, event, now = new Date()) {
  switch (event?.type) {
    case "START_PAIRING":
      if (device.link !== "unpaired" && device.link !== "error") return device;
      return { ...device, link: "pairing", lastError: "" };

    case "PAIR_SUCCESS":
      if (device.link !== "pairing") return device;
      return {
        ...device,
        link: "paired",
        deviceId: SIMULATED_DEVICE_ID,
        batteryPercent: SIMULATED_BATTERY_PERCENT,
        firmwareVersion: SIMULATED_FIRMWARE_VERSION,
        privateAudioConnected: device.privateAudioWanted !== false,
        captureState: "idle",
        lastError: "",
        pairedAt: now.toISOString(),
      };

    case "PAIR_FAILURE":
      if (device.link !== "pairing") return device;
      return {
        ...createDeviceState(),
        link: "error",
        lastError: event.message || "Simulated pairing failed.",
      };

    case "PAIR_CANCEL":
      if (device.link !== "pairing") return device;
      return { ...createDeviceState(), link: "unpaired" };

    case "DISCONNECT":
      if (device.link !== "paired") return device;
      // Disconnect ends capture and the private-audio route immediately.
      return {
        ...device,
        link: "disconnected",
        privateAudioConnected: false,
        captureState: "idle",
        lastError: event.message || "",
      };

    case "RECONNECT":
      if (device.link !== "disconnected") return device;
      return {
        ...device,
        link: "paired",
        privateAudioConnected: device.privateAudioWanted !== false,
        captureState: "idle",
        lastError: "",
      };

    case "FORGET":
      if (device.link === "unpaired") return device;
      return createDeviceState();

    case "SET_MUTED":
      // The physical mute switch exists on the glasses; in simulation it can
      // only change while paired, mirroring a real switch on a live device.
      if (device.link !== "paired") return device;
      return { ...device, microphoneMuted: Boolean(event.muted) };

    case "SET_PRIVATE_AUDIO":
      if (device.link !== "paired") return device;
      return { ...device, privateAudioConnected: Boolean(event.connected), privateAudioWanted: Boolean(event.connected) };

    case "SET_CAPTURE_STATE":
      if (device.link !== "paired") return device;
      if (event.captureState !== "idle" && event.captureState !== "capturing") return device;
      return { ...device, captureState: event.captureState };

    case "ERROR":
      if (device.link === "unpaired") return device;
      return {
        ...device,
        link: "error",
        privateAudioConnected: false,
        captureState: "idle",
        lastError: event.message || "Simulated device error.",
      };

    case "RESET":
      return createDeviceState();

    default:
      return device;
  }
}

export function isPaired(device) {
  return device.link === "paired";
}

// Why an ask must be refused right now, or "" when it may proceed.
// Mute is checked before capture: a muted question never reaches the camera.
export function askBlockReason(device) {
  if (device.link === "unpaired") return "Glasses are not paired (simulated link). Pair first.";
  if (device.link === "pairing") return "Pairing is still in progress (simulated link).";
  if (device.link === "disconnected") return "Glasses are disconnected (simulated link). Reconnect first.";
  if (device.link === "error") return "Glasses link is in an error state (simulated link). Forget and pair again.";
  if (device.microphoneMuted) return "Microphone is muted. Question refused before capture.";
  return "";
}

export function deviceStatusLabel(device) {
  switch (device.link) {
    case "unpaired":
      return "Not paired (simulated link)";
    case "pairing":
      return "Pairing… (simulated link)";
    case "paired":
      return "Paired (simulated link)";
    case "disconnected":
      return "Disconnected (simulated link)";
    case "error":
      return "Link error (simulated link)";
    default:
      return "Unknown (simulated link)";
  }
}
