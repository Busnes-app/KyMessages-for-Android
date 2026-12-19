# Privacy and security

See the repository's [SECURITY.md](https://github.com/Busnes-app/KyMessages-for-Android/blob/main/SECURITY.md) for private vulnerability reporting and response timelines.

## End-to-end encryption

- **Messages:** Olm and Megolm via pinned Rust JNI crate `native/kymessages-crypto` (`vodozemac = "=0.11.2"`), with post-quantum X-Wing (`ML-KEM-768 + X25519`, HPKE KEM `0x647A`) room-key sealing (`kymessages.room_key.v2`) and hybrid `ML-DSA-65 + Ed25519` master identities (`HybridSig`) via BouncyCastle.
- **Attachments:** Client-side `A256GCM-STREAM` v1 (64 KiB chunks, per-file 32-byte key + 7-byte nonce prefix, bound AAD, ciphertext SHA-256).
- **Calls:** LiveKit `FrameCryptor` AES-256-GCM with per-peer 32-byte keys sealed via `kymessages.call_key.v3` (X-Wing inside Olm), departure-barrier key rotation on every join and departure (same-slot overwrite, acknowledged delivery, bounded receiver acceptance), a warning for media-server participants who are not on the roster, loud `v2` refusal, and explicit per-call consent for unencrypted guest calls.
- **Randomness:** Keys, IVs, salts, and nonces come exclusively from `java.security.SecureRandom`, Android Keystore, or `vodozemac`'s OS CSPRNG.

## Device and transport protections

- **Local storage:** Session tokens, device E2EE keys, vodozemac pickle keys, and the decrypted local message cache are sealed with Android Keystore AES-256-GCM (StrongBox when available, TEE otherwise).
- **Transport:** All production HTTP and WebSocket connections (`DeviceTls.authApi()` and `DeviceTls.okHttpClientForHost()`) enforce Android system CAs, `CertFloor` (`RSA >= 2048`, `EC >= 256`, `SHA-2+` signatures), optional leaf-certificate SHA-256 pinning, and no HTTP redirects.
- **Privacy hardening:** `allowBackup="false"`, `fullBackupContent="false"`, `data_extraction_rules.xml` excludes cloud backup and device transfer, `FLAG_SECURE` and `setHideOverlayWindows(true)` protect activities against screenshots and overlays, notifications contain unread counts only, and zero Google Play Services, Firebase, ads, or analytics SDKs are included.
- **Minimal exported surface:** CI gates exported Android components (`checkExportedComponents<Variant>`) to `MainActivity` (launcher), `KeyringCallbackActivity` (verified HTTPS App Link callback for hosted keyring sign-in, no custom URL scheme), and AndroidX `ProfileInstallReceiver` (platform `DUMP` permission).

## Trust boundaries and limits

The server can observe metadata (room membership, device IDs, timestamps, ciphertext sizes, call start/end) and can attempt rollback or withholding attacks (mitigated after first observation by TOFU pins and high-water marks; verify safety numbers out of band). Rooted-device malware and compromised OS/Keystore environments are outside the app's boundary. No independent external cryptographic audit is claimed.
