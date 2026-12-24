# LensMate product

## Goal

Build personal AI spectacles similar in spirit to Meta AI glasses, focused on a few simple tasks and owner
control.

Wear the glasses, ask about what you are looking at, and hear the answer privately in your ear. If something
matters, say “remember this” and ask for the photo or note later. The glasses handle the camera, microphone,
speaker, and controls. The phone handles AI requests and encrypted storage.

## Version 1 tasks

1. **Ask about what I see.** Start deliberately with a control, ask a question, capture one photo only when
   vision is needed, and hear a short private answer through the glasses.
2. **Read or explain.** Read signs, labels, pages, or screens, or explain what is visible. If the view is
   blurred, dark, or ambiguous, ask for a clearer view instead of guessing.
3. **Photo and video.** Take high-quality photos and short videos on command. Transfer them to the phone and
   store them encrypted. The owner can view, export, share, or delete them.
4. **Remember this.** Save a photo, answer, or note only after an explicit request. Recall, search, edit,
   export, or delete it later.
5. **Is that my bus?** Answer only when the visible route, location, and current route data agree. Refuse to
   confirm when data is stale, missing, or conflicting.
6. **Talk.** Start a voice conversation deliberately and talk naturally, including
   interrupting mid-answer, like a mobile voice-agent call. Optionally share one deliberate
   photo into the conversation. End deliberately; mute, disconnect, or private-audio loss
   ends the call at once. See [`voice-call.md`](voice-call.md).
7. **Check a claim.** With consent, compare something heard with reliable cited sources. Separate uncertainty
   from contradiction. Never claim lie detection or infer intent.

## Privacy and safety

- No always-on recording or background camera use.
- No capture light.
- Physical microphone mute stops microphone input immediately.
- The owner controls capture, saving, and cloud sending.
- Unsaved media and request audio are not retained by default.
- Saved media and notes are encrypted on the phone.
- Answers play only through the glasses or another verified private route. Disconnect stops speech or
  switches to text; it never falls back to the phone speaker.
- No face recognition, person identification, voice identification, or people search.
- Provider credentials never go in the glasses or mobile app.

## Out of scope

- Display or augmented reality.
- Phone calls to people, messages, social posting, music controls, shopping, payments, or autonomous actions.
- Ambient conversation listening, live translation, live captions, navigation, or continuous scene tracking.
- Person recognition or people reminders.
- Wake-word listening as a Version 1 requirement.
- Cloud memory by default.

## Completion

Version 1 is complete only when the physical spectacles and paired phone pass the acceptance checks in
[`acceptance.md`](acceptance.md). Simulator, phone-camera, and bench-module results are development evidence,
not proof that the spectacles work.
