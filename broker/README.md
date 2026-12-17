# LensMate AI broker

Minimal authenticated relay between the phone companion and a vision AI provider. Provider keys stay
on the broker server, never in the glasses or phone app.

## Flow

```text
Glasses photo + question
  -> phone companion
  -> POST /v1/ask on this broker
  -> vision AI provider
  -> answer text
  -> phone speech
  -> glasses private speaker
```

## Run locally in mock mode

```bash
LENSMATE_DEVICE_TOKEN=dev-token npm run broker
```

Health check:

```bash
curl http://127.0.0.1:8787/health
```

Ask request:

```bash
curl -X POST http://127.0.0.1:8787/v1/ask \
  -H 'authorization: Bearer dev-token' \
  -H 'content-type: application/json' \
  -d '{"question":"What does that sign say?","imageDataUrl":"data:image/jpeg;base64,...","consentToCloud":true}'
```

## Connect a real vision provider

Copy [`.env.example`](.env.example) to `.env` on the server and set:

- `AI_PROVIDER_MODE=openai-compatible`
- `AI_PROVIDER_BASE_URL` — for example OpenRouter or another OpenAI-compatible endpoint
- `AI_PROVIDER_API_KEY`
- `AI_PROVIDER_MODEL` — default: `openai/gpt-4o-mini`, verified with a real OpenRouter sign-reading
  test on 2026-12-17. `google/gemini-2.5-flash-lite` was blocked by the account zero-data-retention
  guardrail in that test, so do not make it the default without rechecking provider policy settings.
- `AI_ALLOWED_MODELS` — comma-separated allowlist containing that model
- `LENSMATE_DEVICE_TOKEN` — a long random token used by the phone companion

Then run with the environment loaded by your process manager / shell. Do not commit `.env`.

## Privacy and limits

- Device-token authentication is required.
- `consentToCloud: true` is required for every ask.
- Images are forwarded to the configured provider and are not stored by this broker.
- Request body, question length, daily requests, and per-minute requests are bounded.
- Logs must never include image data, questions, answers, device tokens, or provider keys.
- The system prompt forbids person identification and lie-detection claims.
- Production deployment still needs HTTPS, durable quota/spend accounting, token rotation/revocation,
  and provider cost verification.
