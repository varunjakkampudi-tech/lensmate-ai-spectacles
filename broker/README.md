# Broker

Minimal authenticated AI relay.

Responsibilities:

- Keep provider credentials out of the glasses and mobile app.
- Authenticate the phone/device.
- Enforce model allowlists, request limits, quotas, and spend caps.
- Apply privacy rules and redact logs.
- Return bounded, cancellable AI responses.

Do not turn the broker into a general platform. Add only what the simple LensMate tasks need.
