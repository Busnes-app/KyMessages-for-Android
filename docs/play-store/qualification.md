# Release Qualification Checklist — Krotri Chat (`org.kysecurity.messages`)

1. **Build & Signing:**
   - [ ] `versionCode` strictly exceeds every previous `v*` tag in `app/build.gradle.kts` and `versionName` does not decrease.
   - [ ] CI green on `main` (unit tests, `scripts/test_release_verify.py`, lint, exported-component gate, fuzz, calls interop, keyring device tests, canonical ZIP & fixture checks on release APKs).
   - [ ] `.github/workflows/release.yml` dispatched on `main` with `version` input (`validate-and-build` in `environment: play-build` with production `GOOGLE_SERVICES_JSON` → read-only `inspect-unsigned` with canonical ZIP + pinned `aapt2`/`bundletool` → isolated `sign-and-publish` in `environment: release` checking `gradle/release-signing-cert-sha256.txt`, signing AAB with `-sigfile RELEASE` and APKs with v2/v3 only verified at `--min-sdk-version 31`, verifying decompressed-entry equivalence, attesting provenance, creating the tag via Git Refs API, verifying uploaded draft assets by release ID, and publishing; `kyFdroid` is built and signed by the main F-Droid repo). Note: `release.yml` does not re-run unit tests or lint (it checks for a green `ci.yml` push run on `main`).
2. **App Links & Play Console:**
   - [ ] Play App Signing SHA-256 fingerprint for `org.kysecurity.messages` added to `ky-kubernetes/cell/apps/android-signers.json` (`kymessages.play-release`).
   - [ ] `https://chat.krotri.app/.well-known/assetlinks.json` verified on device (`adb shell pm get-app-links org.kysecurity.messages`).
   - [ ] Play Console listing, Data Safety, content rating, and reviewer `KR-` pairing notes completed (and `USE_FULL_SCREEN_INTENT` declaration once incoming-call push ringing lands).
3. **Functional UAT on Staging:**
   - [ ] Hosted Krotri keyring sign-in, room send/receive, encrypted attachment upload/download, and E2EE voice/video call with web PWA.
   - [ ] Device re-registration recovery after server forgets device (`#23`) shows the dismissible notice and restores messaging.
   - [ ] Offline **Try demo** and `KR-` store-reviewer pairing verified.
