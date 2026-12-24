# Changelog

## Unreleased

- Sign-out and local storage recovery: a sign-out that could not be saved yet is retried and finished before the account opens again, chats are deleted only after everything that writes to them has ended, a reset of saved contact keys stays visible after a restart, and a new sign-in never replaces an account whose sign-out is unfinished. If a new sign-in cannot be saved on the device, the account in use stays as it was. A sign-in that stops halfway never leaves its new session open on the server, as long as the device can reach it now or later. When a server changes to keyring sign-in, a paused account stays paused until the server has answered. When another account takes the place of the one signed in, the earlier account's encryption key is deleted with its chats, also if the new sign-in then fails. A session counts as saved only once its file is in place. While a session is paused, the app keeps asking the server whether it was ended, also during and after a new sign-in.
- Settings links accounts on the hosted server to the account page in the browser, where you can delete your Krotri account and everything in all Krotri apps.

- Fix read marks: rooms you have read no longer stay unread on the server and your other devices.

- Refresh serde_json to 1.0.157 and add offline preparation of hosted Android certificate pins.

- Krotri (`play`) operator line now reads "Krotri, built on Ky Technologies." (Krotri is a registered d/b/a; legal pages still name busnes.app LLC).
- End-to-end encrypted 1:1 and group voice & video calls using LiveKit `FrameCryptor` (`io.livekit:livekit-android:2.31.0`) for both LiveKit SFU and P2P calls, post-quantum `kymessages.call_key.v3` (X-Wing inside Olm) key exchange with departure barrier, explicit `v2` client refusal, per-call guest consent boundary, Hide IP relay escalation, Picture-in-Picture, active-call mini-bar, and unexported foreground call service.
- Link the private vulnerability reporting form from the security policy.

- Initial Android scaffold (`org.kysecurity.messages`) with `play` (Krotri Chat), `github`, and `fdroid` (KyMessages) brand flavors.
- Material 3 + Jetpack Compose shell with foldable right-default navigation rail, account footer icon controls, and Settings (Account, Phones & apps, Appearance, About).
- Hosted SSO initiation, self-hosted discovery/email-first routing, QR device pairing (`POST /api/devices/pair/verify`), local PoW/MFA sign-in, TLS `CertFloor`, and Android Keystore AES-256-GCM session storage.
