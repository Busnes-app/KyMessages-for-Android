# Google Play Data Safety — Krotri Chat (`org.kysecurity.messages`)

- **Collected data (for app functionality and account management only):**
  - Account info (username, display name, user ID): encrypted in transit, used for sign-in and displaying room membership.
  - Messages, files, and voice/video calls: end-to-end encrypted on device before transmission; server relays ciphertext only.
  - Device encryption public keys (Curve25519, Ed25519, X-Wing): uploaded to enable end-to-end encrypted messaging and calls.
- **Shared with third parties:** None.
- **Analytics / Crash reporting / Advertising SDKs:** None.
- **Security practices:**
  - Data encrypted in transit (HTTPS/TLS with certificate strength floor and leaf pinning).
  - End-to-end encrypted messages, attachments, and calls.
  - Users can request account deletion via their Krotri Account (`https://id.krotri.app`).
