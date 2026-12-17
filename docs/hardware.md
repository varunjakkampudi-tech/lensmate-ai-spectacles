# Hardware plan

## Principle

Hardware first. Prove one complete interaction on the bench before building a polished frame or custom PCB.

## Bench prototype

The bench prototype must prove:

- One deliberate press captures one photo.
- The capture light is visible before and during capture.
- The microphone records only the deliberate question.
- Physical mute stops microphone input immediately.
- The phone receives the photo and question.
- The answer plays through the glasses speaker.
- Disconnecting private audio cannot leak sound through the phone speaker.
- “Remember this” saves encrypted data that survives restart and can be recalled and deleted.

Preferred starting point: a compact ESP32-S3 camera development module plus microphone, amplifier/speaker,
button, capture LED, mute switch, battery, and USB-C charging. Exact parts require a live bill of materials
with India prices, stock, shipping, and taxes. No purchase is authorised by this document.

## Wearable Version 1

After the bench interaction works:

- Move electronics into a wearable spectacles frame.
- Split weight and battery across the temples where practical.
- Measure heat, battery life, radio reliability, audio quality, camera quality, and comfort.
- Iterate the frame for fit, controls, capture light visibility, and mute access.
- Keep Version 1 display-free.

## Custom PCB Version 2

Design a custom split-temple PCB only after the bench and wearable prototypes establish:

- Camera and video performance.
- Microphone and speaker quality.
- Wireless transfer speed and reliability.
- Power draw, heat, charging, and battery size.
- Frame dimensions and component placement.

## Quality targets to freeze with parts

Before claiming “high quality,” record targets and measurements for:

- Photo dimensions, focus, low-light readability, and sign-reading distance.
- Video dimensions, frame rate, clip duration, stability, and audio.
- Question-to-first-audio latency and speech-recognition accuracy.
- Transfer duration, retry behavior, and failure handling.
- Battery life, standby drain, charging time, heat, mass, and wear comfort.

ESP32-S3 photo capture is feasible. Smooth high-quality video is the main technical risk and must be measured,
not promised.
