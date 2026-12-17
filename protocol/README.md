# Protocol

Versioned glasses-to-phone protocol definitions will live here.

Required message groups:

- Pairing, authenticated session, replay protection, and disconnect.
- Control events, capture-light state, mute state, battery, and errors.
- Bounded voice request and answer audio.
- Photo/video metadata and chunked media transfer.
- Integrity checks, acknowledgements, retry/resume, cancellation, and resource limits.

Protocol fields are never reused. Incompatible changes get a new version.
