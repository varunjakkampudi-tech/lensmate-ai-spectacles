# Screenshot review

Manual review 2026-12-20 (Chromium, local PWA build): home screen
inspected at 320, 360, 390, 430 and 768 CSS px. Result: no horizontal
overflow, no clipped tiles, quick actions (Ask/Capture/Remember) fully
visible, status tiles readable, bottom nav correct, Theme A consistent.
320px stacked quick actions confirmed. Screenshots retained in the
project goal files (screenshot-review-2026-12-20) and produced in CI
as the lensmate-mobile-visual artifact.

Native iOS: CI builds unsigned Simulator app, launches it and uploads
iphone-home.png (lensmate-ios-simulator artifact). The native home
screenshot was pixel-inspected 2026-12-20: it showed the last home
section running under the bottom tab bar and dark regions above and
below the paper screen. The ZStack paper background did not remove the
black regions: root cause was Info.plist declaring an empty
UILaunchStoryboardName, so iOS ran the app letterboxed at legacy
resolution with black bars outside the window itself. Fixed properly:
UILaunchScreen with LaunchBackground (Theme A paper) for full-screen
native resolution, UIUserInterfaceStyle Light, and an app-delegate
window background/tint in paper/accent, on top of the full-window
paper background, opaque paper navigation/tab bars, hidden
scroll-content background, and 32pt bottom clearance. A foundation
check now guards the launch-screen keys. Black bars then persisted
in the next CI screenshot (dark row sampled mid-screen): the real
root cause was project.yml's XcodeGen `info:`/`entitlements:` blocks:
they specified only `path:` with no `properties:`, so XcodeGen
regenerated App/Info.plist from empty properties on every
`xcodegen generate` in CI, discarding UILaunchScreen (and every other
hand-maintained key) before the build. Fixed by removing those
generation blocks (hand-maintained plist/entitlements referenced via
INFOPLIST_FILE/CODE_SIGN_ENTITLEMENTS only), guarding against their
return in the foundation check, asserting UILaunchScreen survives
generation and exists in the built app, logging the simulator
device, and failing CI if the screenshot's top/bottom rows are dark
(letterbox bars). Re-verification completed 2026-12-20: the CI Simulator
screenshot passed the top/bottom row check and was pixel-inspected —
no tab-bar overlap and no dark/black letterbox regions. The native
home screenshot gate is closed. Remaining: manual inspection of the
other native screens/accessibility layouts; device/hardware
integration remains unverified.

CI evidence: run #121 green (all five jobs), including iOS Simulator
build, app launch and iphone-home.png capture/upload. CI validates the
native screenshot is a non-trivial PNG (signature, ≥300×600, >10 KB)
and runs a pixel gate: mean brightness of rows 2/10/40 and
h−41/h−11/h−3 must each be ≥100, so letterbox black bars at the top
or bottom fail the job. The run #121 capture passed that gate and was
pixel-inspected with no dark/black regions.
