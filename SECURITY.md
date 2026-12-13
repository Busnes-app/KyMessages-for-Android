# Security Policy

KyMessages for Android is pre-release software (`0.1.0`, `versionCode = 1`). There are no supported production releases yet; security fixes target current `main`. No independent external security audit is claimed.

## Reporting a Vulnerability

Please report security issues privately through [GitHub’s private vulnerability reporting form](https://github.com/Busnes-app/KyMessages-for-Android/security/advisories/new) rather than opening a public issue. If GitHub is unavailable, email `hello@busnes.app` with `"Security: KyMessages Android"` in the subject. Include the affected commit or version, build flavor (`play`, `github`, or `fdroid`), Android version, impact, and reproduction steps, omitting real account tokens or private messages. Keep the report private until a fix and coordinated disclosure are ready.

We acknowledge reports within two business days, then provide severity and timeline. Target disclosure is 30 days for critical, 60 days for high, and 90 days for moderate issues; fixes precede disclosure. These match the [suite reporting commitments](https://github.com/Busnes-app/.github/blob/main/SECURITY.md).

## Development and Release Practices

- Primary development follows secure-design principles (fail-safe defaults, complete mediation, least privilege, separation of privilege, small mechanisms, open design, limited attack surface, and strict input allowlists) and common Android and Rust/JNI vulnerability mitigations.
- Major new functionality requires automated tests. Valid compiler and linter warnings are fixed; documented false positives are explained in source or check configuration.
- Full CI (unit tests, Rust JNI tests, Android lint with fatal security checks, exported-component gates, Jazzer fuzzing, CodeQL `security-and-quality`, and real-server call interop) runs on every pull request and `main` push. Confirmed medium-or-higher exploitable static or dynamic findings are resolved before release, and critical vulnerabilities are addressed promptly.
- Every user release requires a unique version name, increasing Android `versionCode`, recorded source commit, human-readable release notes, and explicit identification of any fixed publicly known CVE or security advisory. See [docs/src/releases.md](docs/src/releases.md).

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

## Preparing hosted TLS pins

Use OpenSSL 3 and Python 3.9+ on the operator workstation. Obtain each active
leaf certificate and the **distinct** standby public key from the TLS operator.
Verify ownership and the rotation plan independently. Supply one PEM certificate
or PEM SubjectPublicKeyInfo public key per file. Keep private keys with the
TLS operator. A certificate renewal that changes keys must use a key already
covered by installed clients.

```sh
python3 scripts/chat-pins.py \
  --production prod-leaf.pem prod-backup-public.pem \
  --staging staging-leaf.pem staging-backup-public.pem
```

The command prints candidate Android XML to stdout, with the active SHA-256
SPKI pin first for each exact chat domain. It makes no network requests and
does not install pins. Compare the hashes with the operator's records, then
review the XML for `app/src/main/res/xml/network_security_config.xml` and test
both keys and an unrelated key on Android before rollout. Never redirect
output onto the input XML. Self-hosted origins keep system trust and the
optional QR leaf pin. This generator alone does not enable hosted pinning.
