# Release Qualification Checklist — Krotri Chat (`org.kysecurity.messages`)

1. **Build & Signing:**
   - [ ] `versionCode` strictly exceeds every previous `v*` tag in `app/build.gradle.kts`.
   - [ ] CI green on `main` (unit tests, lint, exported-component gate, fuzz, calls interop, keyring device tests).
   - [ ] Signed `krotriPlayRelease` AAB and `krotriGithubRelease` / `krotriFdroidRelease` APKs built via `.github/workflows/release.yml`.
2. **App Links & Play Console:**
   - [ ] Play App Signing SHA-256 fingerprint for `org.kysecurity.messages` added to `ky-kubernetes/cell/apps/android-signers.json` (`kymessages.play-release`).
   - [ ] `https://chat.krotri.app/.well-known/assetlinks.json` verified on device (`adb shell pm get-app-links org.kysecurity.messages`).
   - [ ] Play Console listing, Data Safety, content rating, and reviewer `KR-` pairing notes completed (and `USE_FULL_SCREEN_INTENT` declaration once incoming-call push ringing lands).
3. **Functional UAT on Staging:**
   - [ ] Hosted Krotri keyring sign-in, room send/receive, encrypted attachment upload/download, and E2EE voice/video call with web PWA.
   - [ ] Device re-registration recovery after server forgets device (`#23`) shows the dismissible notice and restores messaging.
   - [ ] Offline **Try demo** and `KR-` store-reviewer pairing verified.
