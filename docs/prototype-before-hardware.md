# Prototype before hardware purchase

Decision: build and test the software interaction first, then buy the bench electronics.

## Why

The highest-risk product rules are behavioural, not electronic: deliberate capture, visible capture
state, microphone mute, private-audio failure behaviour, and encrypted memory. Those can be proven in a
simulator at zero hardware cost. Buying boards first would not make those rules safer.

## Gate to purchase

Do not pay for the bench bill of materials until all of these pass:

1. Deliberate ask flow with capture-light ordering.
2. Muted microphone refuses capture/question.
3. Private-audio playback succeeds only through the private route.
4. Missing or disconnected private audio fails closed to text, never the phone speaker.
5. Encrypted remember, recall, and delete work, with ciphertext-only storage inspection.
6. The exact delivered hardware total and delivery destination are confirmed.

The executable prototype and tests live in [`../prototype/`](../prototype/).

## What still needs hardware

Camera and video quality, microphone and speaker quality, wireless transfer, battery, heat, charging,
frame fit, capture-light visibility, and true physical mute behaviour remain unproven until the bench
prototype is assembled and measured.
