# Security Policy

## Reporting a Vulnerability

Please report security issues privately through [GitHub’s private vulnerability reporting form](https://github.com/Busnes-app/KyMessages-for-Android/security/advisories/new) rather than opening a public issue. Include reproduction steps, affected build flavor (`play`, `github`, or `fdroid`), and Android version.

## Security Model & Trust Boundary

KyMessages for Android is an end-to-end encrypted client for `KyMessages-Native`.

### What the server cannot see
- **Hosted account passwords:** Hosted Krotri accounts authenticate through KyIdentity in the system browser (OIDC with PKCE / OPAQUE) and pair via short-lived QR secrets; neither this app nor the KyMessages server handles hosted passwords.
- **Message, attachment, search, and call media content:** Rooms use `vodozemac = "=0.11.2"` Olm/Megolm (via `native/kymessages-crypto` JNI) with post-quantum X-Wing room-key sealing (`kymessages.room_key.v2`), hybrid `ML-DSA-65 + Ed25519` master identities, synced sealed contact pins, two-layer QR device verification, and X-Wing key backup. File attachments are encrypted client-side with `A256GCM-STREAM` v1 before upload (`POST /api/v1/rooms/{id}/attachments?encrypted=1`), with file keys and ciphertext SHA-256 carried only inside the Megolm envelope. Message search runs entirely on-device over the Keystore-encrypted local cache (pruned against `/api/v1/messages/state` for deletes/edits), and notifications display unread counts only with zero plaintext, sender, or room names.
- **Voice and video calls:** Member-only P2P and LiveKit SFU calls encrypt media frames end-to-end using LiveKit `FrameCryptor` AES-256-GCM (`HKDF-SHA256`, `LKFrameEncryptionKey`, 16-slot ring, `discardFrameWhenCryptorNotReady = true`), with raw 32-byte per-peer call keys sealed via post-quantum X-Wing inside Olm (`kymessages.call_key.v3`) and rotated on every participant departure. Legacy `kymessages.call_key.v2` clients are refused loudly without silent downgrade. Unencrypted guest calls require explicit per-call consent (`"Continue without end-to-end encryption?"`) naming the guests and stating that the server decides who counts as a guest; when the last guest leaves, media automatically re-encrypts. The call screen displays active-connection media protection (`End-to-end encrypted`, `Guests: in transit only`, `Relay: in transit only`, or `Encrypted in transit`).

### What the server can still do
- **Availability and metadata:** The server sees room membership, room names/topics, sender/recipient device IDs, timestamps, ciphertext sizes, reactions, call start/end/participants, and device public keys. It can refuse requests, withhold updates, or drop/delay delivery (mitigated by client-side device-list high-water marks, TOFU pinning, and rollback/fork detection).
- **Fresh-device TOFU bootstrap:** Per the `KyMessages-Native` E3 wire contract (`kymessages.qr-transfer.v1` carries strictly `Fields(master_seed, backup_seed)` for web PWA interop), a brand-new device with empty local storage has no pre-existing pin counter high-water mark; withholding `pins_sealed` during first bootstrap is within the E3 TOFU threat model and is mitigated by out-of-band fingerprint verification, while any rollback or fork after first observation is rejected locally.
- **SSO / OIDC initiation:** Browser-based OIDC sign-in runs in the system browser against the server's configured KyIdentity issuer; the app validates that server-provided redirect URLs use HTTPS without userinfo and never uses an embedded WebView.

### Device-side protections
- **Android Keystore:** Stored session tokens and device keys are sealed with AES-256-GCM in the Android Keystore (StrongBox when available, TEE otherwise).
- **No backups or screenshots:** `allowBackup="false"`, `fullBackupContent="false"`, `data_extraction_rules.xml` excludes every cloud-backup and device-transfer domain, and activities set `FLAG_SECURE` and `setHideOverlayWindows(true)`.
- **Transport security:** HTTPS only with `usesCleartextTraffic="false"`, system CAs only (`network_security_config.xml`), certificate strength floor (`RSA >= 2048`, `EC >= 256`, `SHA-2+` signatures), optional leaf-certificate SHA-256 pinning on pairing links, and HTTP redirects disabled.
- **Minimal attack surface:** Exported Android components are gated in CI by `checkExportedComponents<Variant>` to `MainActivity` (launcher) only.
- **Supply chain:** Gradle dependency verification (`gradle/verification-metadata.xml`), pinned GitHub Actions SHAs, CodeQL, and OpenSSF Scorecard.
