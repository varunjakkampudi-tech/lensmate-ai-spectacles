# Architecture

## Boundary

```text
Glasses
  camera + microphone + speaker + controls + capture light + mic mute + battery
        |
        | authenticated wireless link
        v
Phone companion
  pairing + settings + AI requests + encrypted media/memory + recall/delete
        |
        | authenticated HTTPS
        v
Broker
  provider credentials + model allowlist + privacy controls + quotas + spend limits
        |
        v
AI provider
```

## Glasses

- Deliberate ask/capture controls and cancel/stop-speech control.
- Camera for one-photo questions, photos, and short videos.
- Microphone for deliberate questions and commands.
- Speaker or bone-conduction output for private answers.
- Visible capture light and physical microphone mute.
- Battery, USB-C charging, and battery-state reporting.
- Authenticated wireless link for control, audio, and media transfer.

Preferred first prototype: compact ESP32-S3 camera module on the bench, then a wearable frame, then a custom
split-temple PCB only after camera, audio, radio, heat, and battery behavior are measured. Final parts are
frozen only after the owner approves the budget and exact bill of materials.

## Phone companion

- Pair and authenticate the glasses.
- Receive audio and media with integrity checks, retry/resume, and cancellation.
- Send only the minimum request needed through the broker.
- Store saved media and notes encrypted.
- Provide recall, search, edit, export, delete, privacy controls, device status, and diagnostics.
- Fail closed if the private audio route disconnects.

## Broker

Keep the broker minimal. It exists to keep provider credentials out of the glasses and app and to enforce
authentication, model allowlists, privacy rules, quotas, and spend limits. It is not a general platform.

## Protocol

The glasses-to-phone protocol must support:

- Pairing and authenticated sessions with replay protection.
- Button/control events and capture-light state.
- Bounded voice request and answer audio.
- Photo/video metadata and chunked transfer with integrity verification.
- Acknowledgements, retry/resume, cancellation, and resource limits.
- Battery, mute, error, and disconnect state.

Protocol fields are never reused. Incompatible changes get a new version.

## Decisions still open

- Prototype budget ceiling.
- Exact camera, audio, battery, and frame parts.
- Phone platform priority and companion framework.
- Photo/video quality targets after hardware selection.
- Battery-life and frame-style targets.
- Prescription-lens requirement.
