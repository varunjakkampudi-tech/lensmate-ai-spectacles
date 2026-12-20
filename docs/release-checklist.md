# Release checklist

Use this for every promotion from `develop` to `main` and every broker deployment. Check items only
with evidence (command output, recorded test, or inspected setting). Unchecked items are known
limitations and must be named in the release notes.

## Code

- [ ] Working tree clean; release commit identified by full SHA.
- [ ] `npm run check` passes locally on the release commit.
- [ ] CI passes on the same commit (software suite, native iOS package/app Simulator build, responsive PWA browser checks, broker image build, firmware host tests and ESP-IDF compile).
- [ ] Review uploaded PWA screenshots at 320, 360, 390, 430 and 768 CSS px; verify narrow-width text and control sizes, not only overflow.
- [ ] Review the uploaded iPhone Simulator home screenshot for safe-area, text, and control clipping; inspect remaining native screens manually in Simulator.
- [ ] No secrets, captures, recordings, or personal data in the diff or history being promoted.
- [ ] README and roadmap status match reality; nothing simulated is described as real.
- [ ] Dependencies audited; any new dependency justified in the commit or docs.

## Broker deployment

- [ ] Deployed from the release commit; version/commit recorded on the host.
- [ ] HTTPS with valid certificate; HTTP redirects or is refused; broker binds localhost only.
- [ ] Firewall exposes only 80/443 (and restricted SSH); broker port not reachable externally.
- [ ] Provider key and device tokens exist only in server environment/secret store, file mode 600.
- [ ] Production config validation passes; placeholder tokens and mock mode refused in production.
- [ ] Quota/spend state volume backed up; restore tested once.
- [ ] Logs reviewed: structured, non-sensitive, rotated; no question/image/answer/token content.
- [ ] Health and readiness endpoints verified from outside; alert or manual check routine defined.
- [ ] Token rotation/revocation procedure rehearsed with a throwaway token.
- [ ] Provider key monthly cap and privacy (zero-data-retention, no-training) settings re-verified.

## Phone companion

- [ ] Native iOS package tests and unsigned Simulator app build pass in CI.
- [ ] Review all native iOS screens in a Simulator at phone and tablet sizes, with Dynamic Type and VoiceOver.
- [ ] Pairing, disconnect, and forget-device flows verified on the target phone/OS.
- [ ] Private-audio disconnect and incoming-call behaviour verified; no phone-speaker fallback.
- [ ] Memory encryption keys in platform secure storage; restart recall/delete verified.
- [ ] Export warning shown; exported file handling explained to the owner.
- [ ] Accessibility pass: labels, focus order, live regions, contrast, reduced motion.

## Firmware and hardware

- [ ] ESP-IDF build from clean checkout succeeds; binary size and partition fit recorded.
- [ ] Pin map verified against the board schematic before flashing; camera pins confirmed.
- [ ] Mute switch continuity measured: microphone power actually cut.
- [ ] Onboard always-powered microphone never initialised (code) and disabled/removed (wearable).
- [ ] Battery, charging, heat, and shutdown behaviour measured and recorded.
- [ ] Acceptance table in `acceptance.md` filled for this hardware revision.

## Owner decisions recorded

- [ ] Budget/spend changes approved explicitly.
- [ ] Any privacy trade-off change (capture indication, cloud consent defaults, provider settings)
      approved explicitly and written into `security.md`.
- [ ] Known limitations list agreed for the release notes.
