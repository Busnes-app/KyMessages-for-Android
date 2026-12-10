# KyMessages for Android

## Purpose

Native Android client (`org.kysecurity.messages`) for `KyMessages-Native`: end-to-end encrypted chat, attachments, and calls using Material 3 and Jetpack Compose.

## Ownership

- Application ID `org.kysecurity.messages` (fixed; never rename).
- Channel build flavors:
  - `play`: Krotri Chat (launcher label `Chat`, default theme `heather-pair`, operator line `"Krotri, built on Ky Technologies."`).
  - `github` and `fdroid`: KyMessages (launcher label `KyMessages`, default theme `busnes-pair`, operator line `"Built on Ky Technologies."`).
- Brand build metadata lives in `app/brand-build.json` and `app/brand-build-krotri.json` (generated from `ky-ui`), with Play-only palette and Krotri launcher icons in `app/src/play/res/`, Krotri Google Play store art in `store/play/en-US/images/` (`icon.png`, `featureGraphic.png`), Ky arch launcher icons in `app/src/main/res/`, and Ky F-Droid metadata in `fastlane/metadata/android/en-US/`.

## Local Contracts

- **Core isolation:** `app/src/main/java/org/kysecurity/messages/core/` (including `core/crypto/`, `core/keyring/`, `core/chat/`, and `core/calls/`) has zero `android.*`, `androidx.*`, or `com.google.*` imports so every protocol, TLS, crypto, keyring, chat, and call-state contract runs in fast JVM tests.
- **Hosted native keyring (`core/keyring/`, `keyring/`, `storage/KeyringSubkeyStore.kt`, `KeyringCallbackActivity.kt`):**
  - Compiled-in hosted origins (`https://chat.krotri.app` in non-staging builds; `https://chat.staging.krotri.app` only in the `staging` buildType, which rejects production Krotri origins/issuers) pin keyring mode ON regardless of unauthenticated `/api/settings` flags; other servers switch keyring mode on by server mode (`sign_in_mode == "hosted"` with `keyring` config), never by brand flavour. `https://chat.demo.krotri.app` (`KR-` review path) and offline **Try demo** stay non-keyring.
  - App Link pre-flight requires `minSdk >= 31`, `DOMAIN_STATE_VERIFIED` (`2`), **and** `DomainVerificationUserState.isLinkHandlingAllowed() == true`. Disabled link handling prompts with `Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS` without starting the flow; unlisted build signatures (`DOMAIN_STATE_NONE`/`SELECTED`) route via non-keyring QR pairing and display a clear locked state (never a per-app passphrase). `KeyringCallbackActivity` uses the `keyringCallbackHost` manifest placeholder (`chat.staging.krotri.app` exclusively in `staging`, `chat.krotri.app` exclusively in `debug`/`release`), gated by `checkExportedComponents<Variant>`.
  - Custom Tabs (`androidx.browser:browser`) launch only through `BrowserAllowList` (package + signing-cert SHA-256 pin; multi-signer APKs fail closed if any signer is unlisted; picker when default is unlisted; install links when none installed; never generic `ACTION_VIEW`).
  - `KeyringCallbackActivity` (`exported="true"`, `singleTask`, `excludeFromRecents="true"`, `noHistory="true"`, `autoVerify="true"` HTTPS App Link only — no custom scheme) verifies constant-time `state` BEFORE touching any live pending seed, strips `intent.data = null` and `setIntent(Intent())`, and hands the parsed callback in memory to `KeyringHandoffCoordinator`. Returning to `MainActivity` without a callback wipes the pending seed and shows *"Sign-in didn't finish — Try again"*.
  - Canonical `H` (`CanonicalTranscript.marshal`, rejecting lone UTF-16 surrogates, never `org.json.JSONArray`) and X-Wing opening are pinned in `KeyringVectorsTest` against frozen `app/src/test/resources/keyring/{keyringhandoff-vectors,xwing-vectors,keyring_xwing}.json` on BouncyCastle `1.87`.
  - Chat option (b) derives 32-byte `master` and `backup` wrap secrets (`app="messages"`, HKDF-SHA-256 under KyIdentity's `(org_id, sub)`) passed directly to `E2eeId.wrapRecovery` / `E2eeId.unwrapRecovery` (`CryptoEngine.setupIdentityWithKeyring` / `restoreWithKeyring` / `verifyKeyringEnvelope`); even when locally `VERIFIED`, `unlockOrProvisionChatCrypto` verifies the remote wrappers against the keyring secrets and local identity so pre-keyring legacy recovery-key identities fail closed (`Locked(errorCode="legacy_key", allowRetry=false)`) without overwriting or resetting. `403 reauthentication_required` restarts `/native/start` once with `fresh: true`. Hosted keyring sessions suppress 56-char recovery key prompts.
  - Cached 32-byte subkey is wrapped in `noBackupFilesDir/keyring-subkey.bin` under Android Keystore StrongBox (TEE fallback) with `setUnlockedDeviceRequired(true)`, canonical JSON AAD, and opt-in D1 `setUserAuthenticationRequired(true)` Settings toggle (timeout 0, per-operation platform `BiometricPrompt.CryptoObject(cipher)` with `doFinal` inside `onAuthenticationSucceeded`, never wiping on declined/unavailable auth). `KeyringSubkeyStore` serializes save, load, policy rotation, and wipe under one `subkeyLock` with a monotonic `subkeyGeneration` fence (never held across `BiometricPrompt`), and `KeyringHandoffCoordinator` fences all unlock/handoff completions with `sessionGeneration` so a rejection can never be superseded by a stale `Ready` or cache write. Hosted keyring accounts are gated by `HostedKeyringAccessGate` (`ui/KeyringLockScreen.kt`): `MainActivity` and `KyMessagesApp.launchBackgroundUnreadPoll` never construct `ChatEngine`, open local E2EE/chat stores, start sync/calls/polling, or render chat/search surfaces until `KeyringUiState.Ready` (non-keyring self-hosted accounts are unchanged). Centralized three-tier fail-closed `401`/`403` enforcement across `AuthApi` and `CallSocket` (startup validation, chat, key server, calls, and background unread polling): explicit sign-out or explicit `session_revoked`/`device_revoked` wipes subkey, Keystore alias, AND local E2EE/chat caches (Tier 1); any other `401` or session-route `403` (including offline past the 100-day server tombstone, and regardless of whether a diagnostic follow-up returns `5xx` or `200`) wipes the cached subkey, Keystore alias, and dead token while preserving unsynced local stores (Tier 2); **only** explicit `session_expired`/`device_expired` or a transient failure on the *original* request preserves the cached subkey (Tier 3).
  - Self-hosted Ky builds falling back on `404` from `/api/auth/sign-in-route` check `/api/settings` (`signInMode == HOSTED || ssoEnabled` → `SSO`, else `PASSWORD`).
- **E2EE crypto core (`core/crypto/`, `native/kymessages-crypto/`):**
  - Native Olm/Megolm runs through the pinned Rust JNI crate `native/kymessages-crypto` (`vodozemac = "=0.11.2"`, Rust `1.99.0`), built via `./scripts/build-vodozemac.sh --host|--android|--all`. Never commit compiled `.so` files.
  - Post-quantum E3/E7 (`XWing` HPKE KEM `0x647A`, `HybridSig` `mldsa65+ed25519`, `E2eeId`, `TrustEvaluator`, `CryptoEngine`) uses BouncyCastle `1.87` and matches `KyMessages-Native/internal/e2eeid/testdata/vectors.json` (77 vectors) and `trust_scenarios.json` (12 scenarios).
  - Encrypted file attachments use `AttachmentCipher` (`A256GCM-STREAM` v1: 64 KiB chunks, random 32-byte key + 7-byte nonce prefix, `nonce = prefix(7) || u32be(index) || final(0|1)`, AAD `"kymessages.attachment.v1\0" || kind || u32be(index) || final(0|1)`, SHA-256 over the full ciphertext stream, bounded to 16 MiB in-memory on Android), matching `KyMessages-Native/web/src/crypto/attachments.ts`.
  - Call keys use `kymessages.call_key.v3` (X-Wing `INFO_CALL_KEY = "kymessages.call-key.v1"` sealing the 43-char unpadded base64 key string inside Olm). Legacy `kymessages.call_key.v2` frames are refused loudly with `CryptoEngine.OLD_CALL_CLIENT` (`"Someone in this call has an older version of the app, so you cannot hear or see each other. They need to update or reload it."`) and never silently downgraded.
  - Device E2EE state, vodozemac pickle keys, and the local decrypted message cache (`storage/AndroidChatStorage.kt`) are sealed on disk via `KeystoreCipher`.
  - Keep `VodozemacNative` (`native <methods>`) and `io.livekit.android.e2ee.E2EEManager` (`frameCryptors`) in `app/proguard-rules.pro`.
- **Key verification (KM-2 H3, `core/crypto/SafetyNumber.kt`, `ui/VerifyKeys.kt`):** the conversation's "Verify keys" action lists the room's other members with ky-primitives' shared v1 safety number (`ky-kt/safety-number/v1`, SHA-256, app `kymessages`; the same number Chat web shows), both fingerprints and a verified mark. `app/src/test/resources/kt/safety-number.json` is a byte copy of ky-primitives `kt/testdata/safety-number.json` (`SafetyNumberTest`; CI fails on drift from upstream). The mark is part of the synced sealed pin set, in Chat web's record shape (`verified`, change count `vn`): the higher `vn` wins, a tie that disagrees reads as not verified, a mark applies only to exactly the shared pin with no change pending, and an accepted key change starts a record without it (`VerifiedMarkSyncTest`, which also opens a set as web writes it). Demo mode shows fixed sample keys in memory.
- **Chat, on-device search, and notifications (`core/chat/`, `notifications/`):**
  - `ChatEngine` syncs rooms/DMs, sends/decrypts Megolm text, thread replies, and encrypted attachments, and keeps an encrypted local cache.
  - `OnDeviceSearch` indexes decrypted messages strictly on-device; before returning results it checks `POST /api/v1/messages/state` to prune deleted or superseded messages. Queries never leave the device.
  - `MessageNotifier` and the unexported `UnreadPollJobService` (`JobScheduler`, 15-minute periodic pull persisted across reboots while signed in) display strictly zero-plaintext unread-count notifications (`VISIBILITY_PRIVATE`, no sender/room/body) with zero Google Play Services dependency.
- **E2EE calls (`core/calls/`, `calls/`, `ui/CallScreen.kt`):**
  - `CallKeys` enforces the departure barrier (mint before async I/O, suspend send and drop departed peer keys immediately, track `gone` up to 64 peers, buffer early hellos, retry delivery).
  - `CallFrameCipher` / `CallFrameFormat` and `RawCallKeyProvider` implement LiveKit `FrameCryptor` AES-256-GCM (`HKDF-SHA256`, salt `"LKFrameEncryptionKey"`, 128-byte zero info, 12-byte IV + `0x0C` + `keyIndex % 16` trailer, 16-slot ring, `discardFrameWhenCryptorNotReady = true`), matching `app/src/test/resources/calls/call-frame-vectors.json` from `KyMessages-Native`. String-key and shared-key `KeyProvider` APIs are refused; `suspendSend` and `dropPeer` overwrite slots with throwaway random keys.
  - `AndroidCallMediaBackend` runs LiveKit `Room` (`io.livekit:livekit-android:2.31.0`, `E2EEOptions(RawCallKeyProvider)`) for SFU calls and `livekit.org.webrtc.PeerConnection` + `FrameCryptorFactory` (VP8-only on member links, cryptors attached before SDP) for P2P calls, all routed through `DeviceTls.okHttpClientForHost` (`CertFloor`, optional leaf pin, redirects disabled).
  - `CallSessionCoordinator` enforces fail-closed guest consent (`"Continue without end-to-end encryption?"` held per call ID, rechecked when connecting to SFU, automatically re-encrypting when the last guest leaves), Hide IP escalation when SFU is available, and displays active-connection media protection (`End-to-end encrypted`, `Guests: in transit only`, `Relay: in transit only`, `Encrypted in transit`).
  - `CallForegroundService` is unexported (`android:exported="false"`, `microphone|camera` foreground types) with a zero-sensitive `VISIBILITY_PRIVATE` notification; `MainActivity` supports Picture-in-Picture and the active-call mini-bar (`ui/CallScreen.kt`).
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
  - `play` (Krotri) has `https://chat.krotri.app` built in and never shows server address entry: Krotri Account in the browser, a pairing code (`KR-` review codes route strictly to compiled-in `https://id.demo.krotri.app/review/pair` and pin the returned origin and payload to `https://chat.demo.krotri.app` via `core/ReviewPairing.kt`), or offline in-memory **Try demo** (`core/chat/DemoChat.kt`, zero disk/Keystore/network writes; `Exit demo` in Settings). `github` and `fdroid` keep the Hosted / Self-hosted / Pair tabs and refuse `KR-` codes locally. The signed-out screen ends with the footer every Ky app shares (`ui/LegalFooter.kt`): EULA and Privacy Policy on `play` only, then the operator line at the bottom (one line from 12sp down to 8sp, wrapped at 8sp only when that still overflows, never clipped). `SignInTabsTest`, `ReviewPairingTest` (JVM), and `SignInFooterTest` (device; CI only compiles it) cover these contracts. Dual-flavour CI galleries (`Play` and `Fdroid`) are generated by `scripts/capture-screenshots.sh` via `.github/workflows/screenshots.yml`.
  - Session credentials and device keys are sealed on disk via Android Keystore `AES/GCM/NoPadding` (StrongBox when available).
  - Exported components are strictly gated by `checkExportedComponents<Variant>`.
  - No Google Play Services, Firebase, analytics, or telemetry in F-Droid/GitHub builds (and none in Play builds without explicit coordinator/owner approval).
- **Dependency verification:** Any dependency change must regenerate `gradle/verification-metadata.xml` locally (`./gradlew --write-verification-metadata sha256 help`) in its own commit. Never regenerate in CI.

## Verification

- Rust vodozemac JNI tests and host/Android `.so` builds:
  ```bash
  (cd native/kymessages-crypto && cargo test --locked)
  ./scripts/build-vodozemac.sh --host
  ./scripts/build-vodozemac.sh --android
  ```
- Unit tests (including 77 `e2eeid` vectors, 12 `trust_scenarios.json` cases, and Olm/Megolm/QR/backup interop), lint, and exported-component gate across all three flavors:
  ```bash
  ./gradlew \
    testPlayDebugUnitTest testGithubDebugUnitTest testFdroidDebugUnitTest \
    lintPlayDebug lintGithubDebug lintFdroidDebug \
    checkExportedComponentsPlayDebug checkExportedComponentsGithubDebug checkExportedComponentsFdroidDebug \
    checkExportedComponentsPlayRelease checkExportedComponentsGithubRelease checkExportedComponentsFdroidRelease
  ```
- Optional real-server E2EE interop tests (with `PUSH_RELAY_URL=` and `APNS_RELAY_URL=` empty):
  - Messaging/crypto: `KYMESSAGES_SERVER_BIN=/path/to/kymessages-server ./gradlew testPlayDebugUnitTest --tests 'org.kysecurity.messages.core.crypto.RealKyMessagesServerCryptoTest'`
  - Calls + LiveKit SFU: `KYMESSAGES_SERVER_BIN=/path/to/kymessages-server KY_TEST_LIVEKIT_URL=ws://127.0.0.1:7880 ./gradlew testPlayDebugUnitTest --tests 'org.kysecurity.messages.core.calls.RealKyMessagesServerCallsTest'`
  - Real PWA + Android call interop (also runs in CI `calls-interop`): `scripts/run-pwa-call-interop.mjs`
- On-device tests (`connectedPlayDebugAndroidTest` / `am instrument`): `FrameCryptorDeviceInteropTest`, `SignInFooterTest`, and optional `LivePwaCallDeviceProofTest` (when passed `interopOrigin`/`interopRoomId`/`interopPass`/`interopCertPin`).
- Jazzer fuzz test: `JAZZER_FUZZ=1 ./gradlew testPlayDebugUnitTest --tests 'org.kysecurity.messages.core.PairPayloadFuzzTest'`
- Unsigned release assembly & Play-Services / cert-fixture / JNI ABI checks: `./gradlew :app:assembleRelease`
- Documentation manual build and local link/fragment check: `mdbook build docs && python3 scripts/check-docs.py`

## Child DOX Index

None yet.
