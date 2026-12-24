// Voice-call client lives in broker.mjs so the deployed PWA shell only
// loads modules the Pages artifact stages; this shim keeps the module
// path stable for tests and future extraction.
export {
  VOICE_CALL_STATES,
  buildInterruptEvent,
  buildPhotoContextEvent,
  connectVoiceCall,
  createVoiceCallState,
  voiceCallBlockReason,
  voiceCallTransition,
} from "./broker.mjs";
