# KyMessages for Android

## Purpose

Native Android client (`org.kysecurity.messages`) for `KyMessages-Native`: end-to-end encrypted chat, attachments, and calls using Material 3 and Jetpack Compose.

## Ownership

- Application ID `org.kysecurity.messages` (fixed; never rename).
- Channel build flavors:
  - `play`: Krotri Chat (launcher label `Chat`, default theme `heather-pair`, operator line `"Krotri is operated by busnes.app LLC. Built on Ky Technologies."`).
  - `github` and `fdroid`: KyMessages (launcher label `KyMessages`, default theme `busnes-pair`, operator line `"Built on Ky Technologies."`).
- Brand build metadata lives in `app/brand-build.json` and `app/brand-build-krotri.json` (generated from `ky-ui`), with Play-only palette resources in `app/src/play/res/` and Ky F-Droid metadata in `fastlane/metadata/android/en-US/`.

## Local Contracts

- **Core isolation:** `app/src/main/java/org/kysecurity/messages/core/` has zero `android.*`, `androidx.*`, or `com.google.*` imports so every protocol, TLS, and crypto contract runs in fast JVM tests.
- **UI rules:**
  - Account footer shows display name/username and role on the left, with Settings and Sign out as icon buttons on the right (never the visible text `"Sign out"`).
  - Account, Phones & apps, and Appearance live inside Settings, never as top-level navigation items.
  - Wide foldables (`>= 600.dp`) place the `NavigationRail` on the right by default, with a Left/Right switch in Settings → Appearance.
- **Security contracts:**
  - Private vulnerability reporting stays enabled in GitHub; `SECURITY.md` owns the linked reporting form.
  - `allowBackup="false"`, `fullBackupContent="false"`, `dataExtractionRules` excluding all cloud-backup and device-transfer domains, `usesCleartextTraffic="false"`, system CAs only (`network_security_config.xml`).
  - `FLAG_SECURE` and `setHideOverlayWindows(true)` on every activity (screenshots permitted only in debug builds compiled with `-PallowScreenshots=true`).
  - All production HTTP traffic passes through `DeviceTls.authApi()` (`CertFloor`: RSA >= 2048, EC >= 256, SHA-2+ signatures including RSASSA-PSS parameter checks; optional leaf-cert SHA-256 pin; redirects disabled).
  - Hosted Krotri accounts sign in via KyIdentity in the system browser (never an embedded WebView; no password enters the app or server) and pair via `POST /api/devices/pair/verify`. Self-hosted servers discover `GET /api/settings` and route email-first via `POST /api/auth/sign-in-route` with optional local PoW/MFA support and QR pairing.
  - Session credentials and device keys are sealed on disk via Android Keystore `AES/GCM/NoPadding` (StrongBox when available).
  - Exported components are strictly gated by `checkExportedComponents<Variant>`.
  - No Google Play Services, Firebase, analytics, or telemetry in F-Droid/GitHub builds (and none in Play builds without explicit coordinator/owner approval).
- **Dependency verification:** Any dependency change must regenerate `gradle/verification-metadata.xml` locally (`./gradlew --write-verification-metadata sha256 help`) in its own commit. Never regenerate in CI.

## Verification

- Unit tests, lint, and exported-component gate across all three flavors:
  ```bash
  ./gradlew \
    testPlayDebugUnitTest testGithubDebugUnitTest testFdroidDebugUnitTest \
    lintPlayDebug lintGithubDebug lintFdroidDebug \
    checkExportedComponentsPlayDebug checkExportedComponentsGithubDebug checkExportedComponentsFdroidDebug \
    checkExportedComponentsPlayRelease checkExportedComponentsGithubRelease checkExportedComponentsFdroidRelease
  ```
- Jazzer fuzz test: `JAZZER_FUZZ=1 ./gradlew testPlayDebugUnitTest --tests 'org.kysecurity.messages.core.PairPayloadFuzzTest'`
- Unsigned release assembly & Play-Services / cert-fixture checks: `./gradlew :app:assembleRelease`

## Child DOX Index

None yet.
