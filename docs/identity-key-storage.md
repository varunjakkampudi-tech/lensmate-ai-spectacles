# Identity key storage design

Status: **boundary implemented and host-tested; encrypted provisioning not done, no eFuse burned, not
run on hardware.** Code: `firmware/components/lm_core/include/lm_identity_store.h` (+ `.c`), wired at
boot in `firmware/main/app_main.c`. This document is the decision record the code comments point at.
Threat model context: [`security.md`](security.md); pairing flow: [`ble-gatt.md`](ble-gatt.md).

## What is stored

One versioned blob record (108 bytes, fixed layout) in the default NVS partition, namespace
`lm_identity`, key `record_v1`:

| Field | Size | Secret? |
| --- | ---: | --- |
| magic + version + flags + reserved | 8 | no |
| Ed25519 identity seed | 32 | **yes — the only long-term secret on the glasses** |
| Local identity public key | 32 | no |
| Paired phone identity public key | 32 | no (integrity matters: swapping it re-pairs the glasses) |
| CRC32 | 4 | corruption detection only, **not a MAC** |

A single blob avoids torn multi-key updates. The CRC catches corruption/torn writes; it gives no
authenticity against an attacker who can write flash and recompute it. Authenticity has to come from
encrypted storage plus secure boot (below) — anyone claiming the CRC protects the peer key is wrong.

Not stored on the glasses, by design: session keys (RAM only, zeroized on close), ephemeral keys
(single-attempt, zeroized), media (RAM only, `storage_none`), provider credentials (never on device),
Wi-Fi credentials (no provisioning design yet; if added they land in the same NVS partition and inherit
whatever encryption decision is made here — one more reason to make it before adding them).

Key generation is outside the store: the pairing layer generates the seed on-device from the platform
CSPRNG, derives the public key (libsodium seed keypair, see `lm_session_crypto.h`), and calls
`lm_identity_store_save_verified()`, which proves seed↔public match by sign/verify before persisting.
A seed imported from a phone, a file, or this repo must never be saved. There is no backup/export of
the seed by design: losing it means factory reset and re-pairing with a fresh identity.

## The rule the code enforces

`lm_identity_store_save()` refuses to persist the seed unless the backend attests
`encrypted_at_rest`, or the caller explicitly passed the bench-only plaintext allowance at init
(`LM_IDENTITY_ALLOW_PLAINTEXT_BENCH`, kept out of committed config by
`firmware/scripts/check-invariants.sh`). Consequences, stated plainly:

- **Current bench config** (no NVS encryption, no flash encryption, no secure boot): identity saving
  is refused by default. A bench build may opt into plaintext with a loud log line, and that identity
  is disposable — it must never be treated as, or migrated into, a production identity.
- There is no silent downgrade path. If encrypted provisioning is missing or broken, pairing fails
  closed instead of quietly storing a plaintext seed.

## NVS encryption and flash encryption are different features

This is the part that is easy to get wrong, so it is spelled out (ESP-IDF ESP32-S3 docs:
[NVS encryption](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-reference/storage/nvs_encryption.html),
[flash encryption](https://docs.espressif.com/projects/esp-idf/en/release-v5.2/esp32s3/security/flash-encryption.html)):

- **Flash encryption** encrypts the off-chip flash contents (bootloader, partition table, app, and
  partitions flagged `encrypted`) with a key in eFuse that software cannot read. **It does not
  encrypt NVS partitions** — the NVS library is not directly compatible with it. Turning on flash
  encryption alone leaves the identity seed and NimBLE bond keys readable in the NVS partition. The
  current `partitions.csv` has no `encrypted` flag on `nvs`, and adding one would not fix this.
- **NVS encryption** (`CONFIG_NVS_ENCRYPTION`) encrypts NVS entries with XTS-AES at the NVS library
  level (page headers stay visible). It covers every namespace in the partition, so enabling it also
  encrypts NimBLE bond storage. Two key-protection schemes exist on ESP32-S3:
  1. **HMAC scheme** (`CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC`): XTS keys are derived at each boot by
     the HMAC peripheral from a read-protected eFuse key block (`CONFIG_NVS_SEC_HMAC_EFUSE_KEY_ID`,
     purpose `HMAC_UP`). No `nvs_keys` partition, keys never stored in flash, works **without** flash
     encryption. Costs one of the six eFuse key blocks, permanently.
  2. **Flash-encryption scheme** (`CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC`): XTS keys live in a
     4 KB `nvs_keys` partition (type `data`, subtype `nvs_keys`, flagged `encrypted`) that flash
     encryption protects. Requires flash encryption enabled, the extra partition in
     `partitions.csv`, and that partition completely erased before first use (keys are generated
     into an empty partition; a non-empty one is treated as corrupt).

### Recommendation

**HMAC scheme for NVS encryption, adopted together with flash encryption (release mode) and Secure
Boot v2 as one provisioning step before any wearable build** — not piecemeal on the bench board:

- HMAC scheme keeps NVS keys out of flash entirely and does not depend on the `nvs_keys` partition
  dance; it also protects identity/bonds even if a future build mistake weakens flash-encryption
  config. The cost is one eFuse key block, which the budget below can afford.
- Flash encryption + secure boot are still required for the rest of the story: without secure boot,
  an attacker with physical access can flash modified firmware that simply reads the seed out of RAM
  or NVS at runtime — encrypted storage does not help against running attacker code. Without flash
  encryption, firmware and any future data partitions are readable/replaceable offline.
- All three are one-way eFuse decisions. Enabling any of them before the update path exists can
  brick the update story: flash-encryption **release mode** disables UART download encryption
  (`DIS_DOWNLOAD_MANUAL_ENCRYPT`, write-protected `SPI_BOOT_CRYPT_CNT`), so new firmware then arrives
  only via OTA. Signed OTA partitions (`ota_0`/`ota_1`/`otadata`, absent today) and the signing-key
  custody decision are prerequisites, not follow-ups. Development mode exists for bench experiments
  on a sacrificial board and must never be described as production protection.
- Migration is destructive: a plaintext NVS partition cannot be read after NVS encryption is enabled.
  Provisioning = erase NVS, generate a fresh identity, re-pair. That is acceptable exactly because
  bench identities are disposable (above).

### eFuse key-block budget (ESP32-S3, 6 blocks: `BLOCK_KEY0`–`BLOCK_KEY5`)

Planned allocation, to be confirmed against the ESP-IDF version in use before burning anything:

| Block | Purpose |
| --- | --- |
| 1 block | Flash encryption XTS-AES-128 key (2 blocks if XTS-AES-256 is chosen) |
| 1 block | NVS encryption HMAC key (`HMAC_UP`) |
| 1 block | Secure Boot v2 signing-key digest |
| remainder | Reserved (key rotation digests, future features); do not spend casually |

Also one-way and to be decided in the same step: JTAG / USB-Serial-JTAG disable, secure download
mode, UART ROM log/download restrictions. Each closes a debug path the bench still needs, which is
why none of this happens on the bench board.

### What encrypted storage does not solve

- **Rollback/replay of flash contents.** XTS encryption gives confidentiality, not authenticity or
  anti-rollback for data partitions. An attacker who can write flash can restore an old encrypted NVS
  image (old identity/peer/bonds) and the device will accept it. Secure boot authenticates code, not
  NVS contents. Residual risk accepted for Version 1; revisit if a monotonic counter (eFuse) design
  is ever justified.
- **Runtime extraction.** Seed is in RAM briefly for signing; callers zeroize immediately after use
  (boot code already zeroizes its load copy and keeps only presence flags). Glitching/fault attacks
  and lab extraction are out of scope for Version 1 and must not be claimed as defended.
- **A secure element was considered and deferred.** It would keep the seed off the SoC entirely, but
  common low-cost parts sign with ECDSA P-256, not Ed25519 — adopting one likely forces a protocol
  change — and the bench pin plan has no spare I2C pair (only D7/GPIO44 is free; sharing the camera
  SCCB bus needs electrical review). Revisit at the wearable-revision board spin with a part whose
  Ed25519 custody is verified from its datasheet, not assumed.

## Unpair vs factory reset

Different operations, different guarantees (`lm_identity_store.h`):

- **Unpair** (`lm_identity_store_clear_peer` + `lm_radio_forget_bonds`): drops the paired phone
  identity and BLE bonds, keeps the local identity. Either half alone is not an unpair.
- **Factory reset** (`lm_identity_store_factory_reset`): destroys local identity + peer. Steps:
  overwrite blob with zeros and commit → erase key and commit → erase the whole default NVS partition
  (sector erase; also destroys NimBLE bonds and any other NVS user) → verify the record reads back
  absent. The returned level is reported honestly:
  - `LM_IDENTITY_RESET_STORE_ERASED`: partition erased and verified absent. Strongest this firmware
    can do.
  - `LM_IDENTITY_RESET_KEY_ERASED`: only overwrite + key erase completed. NVS is log-structured, so
    old entry bytes can remain in flash pages until compaction — **this is not zeroization of the
    medium** and must not be described as such.
- eFuse keys are not erased by factory reset (they cannot be). They protect future data; after a
  partition erase there is no old ciphertext left for them to decrypt. Flash remanence beyond sector
  erase (wear-leveling inside the flash chip, bad blocks) is outside firmware control.
- Preconditions: radio quiesced (stopped or never started — never erase bond storage under a running
  BLE stack), RAM record copies zeroized by the caller, reboot before pairing again, and the phone
  side forgets the glasses too (including the iOS Settings bond, per `ble-gatt.md`).
- **No reset gesture is wired yet.** Extra-long press already means video; the owner gesture +
  confirmation (impossible to trigger in a pocket, hard to trigger by accident, still usable when
  the phone is lost) is an open product decision. Until it exists, factory reset is reachable only
  from code/tests, which is the safe failure mode.

## Corruption and recovery

Load distinguishes absent (`LM_ERR_NOT_FOUND`, first pairing) from corrupt (`LM_ERR_CORRUPT`: bad
magic/version/flags, CRC mismatch, inconsistent shape, oversized blob). Corrupt records are never
auto-erased and never "repaired" into a usable identity: boot logs the failure, pairing stays
disabled, and owner factory reset is the recovery path. This avoids a glitch silently destroying the
identity (and the evidence that something is wrong).

## Verification status

- Host-tested with a fake backend (`firmware/host-tests`): save/load round-trip, plaintext refusal
  and bench opt-in, verified-save mismatch refusal, corrupt/truncated/oversized record rejection,
  peer pin/clear, reflection rejection, factory-reset levels (with and without whole-store erase),
  reset verification failure, RAM zeroization.
- Not proven: the ESP-IDF NVS backend compiling under ESP-IDF, any behaviour on hardware, NVS/flash
  encryption provisioning, eFuse burning, reset gesture, pairing-layer key generation. Each needs
  the bench/provisioning steps above; none is claimed done here.
