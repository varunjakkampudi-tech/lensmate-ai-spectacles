/**
 * LensMate glasses-to-phone protocol v2, public entry point.
 * See ../README.md for the wire format and security responsibilities.
 * Bootstrap frames are version 1; auth and sealed session traffic are
 * version 2. There is no version 1 session fallback.
 */
export * from "./codec.mjs";
export { SequenceWindow } from "./replay.mjs";
export { ChunkReassembler } from "./reassembly.mjs";
export * from "./session.mjs";
export * from "./wire.mjs";
export * from "./pairing-sender.mjs";
