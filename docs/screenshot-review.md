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
in the next CI screenshot (dark row sampled mid-screen): XcodeGen
regenerates App/Info.plist and the entitlements file from the
`info:`/`entitlements:` properties in project.yml on every
`xcodegen generate` in CI, so any key declared only in the committed
plist is discarded before the build. The properties in project.yml
therefore declare UILaunchScreen (LaunchBackground), the light
interface style, bluetooth-central as the only background mode, the
Bluetooth and camera usage strings, and complete file protection —
matching the committed plists exactly, with deliberately no
microphone or speech-recognition usage string (the phone never
records audio). The foundation check guards both files so the two
cannot drift apart again. CI also fails if the screenshot's
top/bottom edge samples are dark (letterbox bars): it validates the
PNG signature, dimensions (at least 300×600) and size (over 10 KB),
then samples pixels near the top and bottom edges and fails on
black/dark bands. Re-verification completed 2026-12-20: the CI
Simulator screenshot passed that pixel gate and was pixel-inspected —
no tab-bar overlap and no dark/black letterbox regions. The native
home screenshot gate is closed. All five native tabs (Home/Ask/Memories/Device/Settings) and Home at
largest accessibility Dynamic Type are now CI-captured via
--lensmate-tab / --lensmate-dynamic-type launch arguments and
pixel-gated for letterbox bands; artifacts require visual inspection
on each release. Device/hardware integration remains unverified.

End-of-scroll captures: Home and Settings are also CI-captured
scrolled to their end via --lensmate-scroll=bottom, at normal type
and at largest accessibility Dynamic Type
(--lensmate-dynamic-type=accessibility), so last-section clearance
above the tab bar is evidenced rather than assumed. CI requires the
exact ten-capture set, pixel-gates every capture, and fails if a
bottom-scroll capture is identical to its top-of-scroll counterpart
where the content cannot fit one screen. These captures require
visual inspection in the next CI artifact before the end-of-scroll
gate is called closed.

CI evidence: native screenshot pixel gate green in CI; capture set
expanded to all tabs + accessibility Dynamic Type + Home/Settings
end-of-scroll (see workflow).
