# Device acceptance

Record the commit, hardware revision, firmware version, phone model and OS, test conditions, result, and
failures for each run. Keep captures, recordings, credentials, and identifying details out of source control.

| Check          | Required observation                                                                                                                                 | Evidence |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| Pairing        | Pair physical spectacles with the phone. Reject unpaired or replayed senders. Disconnect ends capture and speech.                                    | Pending  |
| Privacy state  | Camera and microphone stay idle before activation. No capture light is fitted. Physical mute stops mic input immediately.                | Pending  |
| Ask and read   | Press once, ask “What does that sign say?”, capture one photo, and hear the correct private answer through the glasses.                              | Pending  |
| Uncertain view | Repeat with glare or blur. LensMate asks for a clearer view instead of guessing.                                                                     | Pending  |
| Photo/video    | Capture deliberate photo and short video. Verify dimensions, duration, integrity, encrypted storage, viewing, export, and delete.                    | Pending  |
| Private audio  | Disconnect before playback and mid-sentence, reconnect, and receive a call. Any phone-speaker fallback fails.                                        | Pending  |
| Memory         | No entry before explicit save. Say “remember this,” restart, recall, delete, restart, and verify absence.                                            | Pending  |
| Bus check      | Confirm only when visible route, location, and current route data agree. Refuse on stale or conflicting data.                                       | Pending  |
| Claim review   | With consent, check one claim against cited reliable sources. Separate uncertainty from contradiction. Never infer intent.                           | Pending  |
| Battery/heat   | Record mixed ask/capture battery use, standby drain, charging time, heat, throttling, and shutdown behavior.                                         | Pending  |
| Voice call     | Deliberate start only (no wake word/ambient listening); natural multi-turn talk; speaking or short press interrupts mid-answer; optional one deliberate photo context; physical mute, disconnect, private-audio loss, provider loss, session cap and deliberate end each stop mic and audio immediately with no phone-speaker fallback; nothing recorded/saved without explicit save. Measure latency, echo at glasses mic/speaker distance, BLE full-duplex throughput and per-minute cost. | Pending  |
| Wearability    | Record mass, fit, pressure points, heat, controls and mute over extended wear, targeting eight hours.                                 | Pending  |

Simulator, phone-camera, and bench-module checks do not pass these physical-spectacles checks.
