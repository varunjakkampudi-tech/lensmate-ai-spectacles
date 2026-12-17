# Ed25519 on-device: component decision

Status: **chosen and wired, not yet compile-verified with ESP-IDF or run on hardware.**
Checked 2026-12-18. This document records why, what was rejected, and what still has to be
proven before anyone claims the handshake works on device.

## Problem

Protocol v2 fixes Ed25519 identity signatures over the signed-ephemeral auth transcript
(`protocol/`, `firmware/components/lm_core/include/lm_session_crypto.h`). The ESP32-S3
backend binds SHA-256, HKDF-SHA256, AES-256-GCM, X25519, and the CSPRNG to ESP-IDF/mbedTLS
PSA Crypto, but mbedTLS provides no Ed25519. Until now `ed25519_sign`/`ed25519_verify`
failed closed with `LM_ERR_NOT_SUPPORTED`, so the mutual handshake could not complete on
device. Substituting another signature scheme is not allowed: it would be a protocol
change, not an implementation choice. Hand-rolling or vendoring unreviewed Ed25519 code
is also not allowed.

## Decision

Use **libsodium via the official `espressif/libsodium` ESP Component Registry component**,
pinned exactly (`==1.0.21`, the registry latest when checked) in
`firmware/components/lm_core/idf_component.yml`, for **Ed25519 sign/verify only**:

- Glue is `firmware/components/lm_core/src/lm_ed25519_sodium.c` behind the existing
  `lm_crypto_ops_t` vtable. No other primitive moves to libsodium; PSA keeps SHA-256,
  HKDF, AES-GCM, X25519, and randomness. Libsodium's RNG is never called — signing is
  deterministic, and ESP32 RNG entropy rules (RF/SAR-ADC dependence) stay with the
  already-chosen PSA path instead of becoming a second, unreviewed entropy decision.
- Sign: `crypto_sign_seed_keypair` expands the protocol's 32-byte RFC 8032 seed to
  libsodium's 64-byte secret key on the stack, `crypto_sign_detached` signs, and both
  derived keys are `sodium_memzero`d before returning. The caller still owns and must
  zeroize its seed copy; identity-key storage remains the separate open decision in
  `security.md`.
- Verify: `crypto_sign_verify_detached`; any failure is the generic
  `LM_ERR_AUTH_FAILED`. Libsodium verification is strict (canonical `S`, small-order
  rejection), which is the behaviour we want against a radio peer.
- `sodium_init()` runs in `lm_crypto_platform_init()` (0/1 = ready, -1 = `LM_ERR_HW`)
  and defensively in each op (idempotent upstream).
- Fail-closed when absent: libsodium is deliberately not in CMake `REQUIRES`. The
  component manager's default private requirement supplies the include path/link when it
  resolves the manifest; without the component (manager disabled, not downloaded),
  `lm_ed25519_sodium.c` compiles to a stub returning `LM_ERR_NOT_SUPPORTED`,
  `lm_crypto_platform_ed25519_available()` is false, and the handshake cannot complete.
  There is no fallback scheme and no plaintext session path.
- Exact pin, not a range: a crypto dependency must not upgrade silently. Bumping is a
  deliberate change with the host vectors re-run and `firmware/dependencies.lock`
  regenerated/committed after the first successful ESP-IDF build.

## Alternatives considered

| Option | License | Size | Maintenance / audit | ESP-IDF integration | Verdict |
| --- | --- | --- | --- | --- | --- |
| **libsodium (`espressif/libsodium` 1.0.21)** | ISC (permissive; compatible with this proprietary repo, keep the notice in the component) | Registry archive ~2.43 MB source; linked flash cost unknown until first `idf.py size` — must be measured, not guessed. Only sign/verify objects should link, but that is a claim to verify in the map file | Actively maintained upstream (1.0.21 Jan 2026, 1.0.22 Apr 2026; registry lagged at 1.0.21 when checked); long audit history; 1.0.21 includes the `crypto_core_ed25519_is_valid_point` small-order security fix from 1.0.20-stable | First-class: Espressif moved libsodium out of ESP-IDF into the Component Registry in IDF 5.0; declares ESP-IDF >=4.2; seed-based API matches the protocol exactly | **Chosen.** Only option that is vetted, maintained, seed-compatible, and registry-integrated without vendoring |
| Monocypher 4.0.3 | BSD-2-Clause OR CC0-1.0 | Smallest credible option: one C file + header, plus the optional Ed25519 file | Maintained (4.0.3 Jun 2026); Cure53 audit of 3.1.1 (2020) incl. the optional Ed25519 file, no high/critical findings | No official ESP registry component found; adoption means vendoring `monocypher.c/.h` + `src/optional/monocypher-ed25519.c/.h` into this repo and owning updates | Rejected for now, kept as the size fallback. Two traps: the default `crypto_eddsa_*` uses BLAKE2b and is **not** Ed25519-compatible (must use optional `crypto_ed25519_*`), and vendoring contradicts the no-unreviewed-crypto rule unless we do a real review + update process. Revisit only if libsodium's measured flash cost does not fit |
| TweetNaCl (C) | Public domain | Tiny: ~809 lines / ~16.6 KB source | Effectively frozen since the 2014 paper; the JS port's maintainer calls it finished and points new users to libsodium/WebCrypto; signature verification is permissive by current standards (malleability) | None; vendoring only | Rejected. Auditable and historically important, but unmaintained, permissive verification, and a combined-message API that invites glue mistakes. Size does not outweigh that for an identity key |

WolfSSL/mbedTLS-PSA alternatives were not pursued: switching the whole PSA backend to
gain one primitive is a much larger change than adding one registry component, and
mbedTLS itself simply has no Ed25519 to enable.

## Risks and open verification (release blockers, not paperwork)

1. **Not compile-verified.** ESP-IDF is unavailable in the current environment, so the
   manifest resolution, private-requirement include path, `COMPONENT_LIB` compile
   definition, and linking are all unproven. First check is
   `firmware/scripts/build-idf.sh` (CI `firmware-idf` job, `espressif/idf:v5.3`), then
   commit `firmware/dependencies.lock`.
2. **Registry lag.** Upstream libsodium 1.0.22 exists; the registry offered 1.0.21 when
   checked. Before release, re-check the registry, review the upstream changelog for
   security fixes, and bump the exact pin deliberately if a newer component exists.
3. **Flash/RAM cost unmeasured.** Record `idf.py size` / map-file contribution of
   libsodium on ESP32-S3. If it does not fit the partition budget, the fallback decision
   is Monocypher with a vendoring review — not a hand-rolled implementation.
4. **ESP port patches.** The registry component is Espressif's port of upstream
   libsodium; its SHA-512 path interacts with mbedTLS hardware-SHA configuration.
   On-device proof must run the RFC 8032 + LensMate transcript vectors on real
   ESP32-S3 hardware (sign and verify, tamper rejection) before pairing is claimed
   working. Host proof is not device proof.
5. **Timing.** Measure sign/verify latency and stack use on device; set handshake
   expiry/rate limits from measurements (`docs/ble-gatt.md` TODO), not guesses.
6. **Key generation/storage unchanged.** This decision covers sign/verify of a seed the
   caller supplies. Generating the identity seed (platform CSPRNG) and storing it
   (secure element / NVS encryption / flash encryption) are still open, separate
   decisions. No secret is stored by this code.
7. **Privacy invariants unchanged.** No capture light, physical microphone mute,
   deliberate capture only, and no phone-speaker fallback are unaffected by this change
   and must stay that way.

## Host proof

- `firmware/host-tests/test_crypto_openssl.c` (test-only OpenSSL backend, never linked
  into firmware) now also pins RFC 8032 §7.1 TEST 1, so seed/public/signature byte
  conventions are checked against the RFC, not only against the JS vectors.
- `firmware/host-tests/test_ed25519_sodium.c` compiles the **production glue**
  (`lm_ed25519_sodium.c`, opted in with `LM_ED25519_USE_LIBSODIUM=1`) against a system
  libsodium when one is installed, and checks RFC 8032 TEST 1 plus byte-equality with
  the LensMate JS transcript signature, wrong-key/tamper rejection, and argument
  validation. Without libsodium headers it is skipped loudly, like the OpenSSL binary.
  Other host binaries keep the fail-closed stub even if libsodium is installed.

## Sources (checked 2026-12-18)

- ESP Component Registry, `espressif/libsodium` 1.0.21 (dependencies, versions/archive
  size, ISC license, ESP-IDF >=4.2):
  https://components.espressif.com/components/espressif/libsodium/versions/1.0.21/dependencies?language=en
- ESP-IDF migration guide: libsodium moved to the Component Registry:
  https://docs.espressif.com/projects/esp-idf/en/v5.0.2/esp32s2/migration-guides/release-5.x/removed-components.html
- IDF Component Manager manifest reference (`require: private` default, version ranges):
  https://espressif-docs.readthedocs-hosted.com/projects/idf-component-manager/en/v1.3.2/reference/manifest_file.html
- libsodium changelog (1.0.21/1.0.22, Ed25519 point-validation fix):
  https://raw.githubusercontent.com/jedisct1/libsodium/master/ChangeLog
- Monocypher manual: default EdDSA is BLAKE2b, not Ed25519-compatible; use
  `crypto_ed25519_sign`:
  https://monocypher.org/manual/eddsa
- Cure53 Monocypher audit (3.1.1, 2020, incl. optional Ed25519 files):
  https://cure53.de/pentest-report_monocypher.pdf
- TweetNaCl paper (2014; ~809 lines, public domain):
  https://sustainablesoftware.info/docs/tweetnacl-20140917.pdf
