# Screenshot review

Manual review 2026-12-20 (Chromium, local PWA build): home screen
inspected at 320, 360, 390, 430 and 768 CSS px. Result: no horizontal
overflow, no clipped tiles, quick actions (Ask/Capture/Remember) fully
visible, status tiles readable, bottom nav correct, Theme A consistent.
320px stacked quick actions confirmed. Screenshots retained in the
project goal files (screenshot-review-2026-12-20) and produced in CI
as the lensmate-mobile-visual artifact.

Native iOS: CI builds unsigned Simulator app, launches it and uploads
iphone-home.png (lensmate-ios-simulator artifact); the CI step passes.
Artifact download requires GitHub authentication, so pixel inspection
of the native screenshot from this environment is still pending;
device/hardware integration remains unverified. This is recorded
honestly rather than claimed.

CI evidence: run #79 on develop 8c6acb8 green (all five jobs), including
iOS Simulator build, app launch and iphone-home.png capture/upload.
CI now also validates the native screenshot is a non-trivial PNG
(size and dimensions) so a blank capture fails the job. Pixel-level
inspection still requires downloading the artifact with GitHub
authentication or a local Mac/simulator.
