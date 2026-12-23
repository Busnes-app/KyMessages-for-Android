# Changelog

## Unreleased

- Files stay with a message that was edited on the web. When the server can't show the right first copy of the message, the app says that its files aren't available instead of dropping them, and asks for it again later. Files that were already readable stay readable.
- Every file a message names is shown: one that the server doesn't list reads "attachment unavailable", and files the message doesn't name are hidden and counted. Files from before encryption show by name.
- Messages stored by an earlier version of the app can be edited again.
- A message is sent also when one member's device has no key left to encrypt to, as in the web app. That device gets the key with the next message. If nobody else in the chat could read the message, it isn't sent and the app says so, naming anyone whose encryption key changed.
- An account that can't be used in the app, such as an administrator's, is told to use a browser.
- "Verified device" is shown after the same check of this device's keys and device list that every message goes through.
- When the server doesn't list an encryption key that this device knows, the app says so and changes nothing.
- Before it creates an account's first encryption identity, the app asks whether this is your first time using Chat. If it isn't, it creates nothing and says what to do next.
- A contact's device keys are stored once the contact's identity vouches for them, and a stored count or version number is always one this device signed or could open.
- Sign-out and local storage recovery: a sign-out that could not be saved yet is retried and finished before the account opens again, chats are deleted only after everything that writes to them has ended, and a reset of saved contact keys stays visible after a restart.
- Settings links accounts on the hosted server to the account page in the browser, where you can delete your Krotri account and everything in all Krotri apps.

- Fix read marks: rooms you have read no longer stay unread on the server and your other devices.

- Refresh serde_json to 1.0.157 and add offline preparation of hosted Android certificate pins.

- Krotri (`play`) operator line now reads "Krotri, built on Ky Technologies." (Krotri is a registered d/b/a; legal pages still name busnes.app LLC).
- End-to-end encrypted 1:1 and group voice & video calls using LiveKit `FrameCryptor` (`io.livekit:livekit-android:2.31.0`) for both LiveKit SFU and P2P calls, post-quantum `kymessages.call_key.v3` (X-Wing inside Olm) key exchange with departure barrier, explicit `v2` client refusal, per-call guest consent boundary, Hide IP relay escalation, Picture-in-Picture, active-call mini-bar, and unexported foreground call service.
- Link the private vulnerability reporting form from the security policy.

- Initial Android scaffold (`org.kysecurity.messages`) with `play` (Krotri Chat), `github`, and `fdroid` (KyMessages) brand flavors.
- Material 3 + Jetpack Compose shell with foldable right-default navigation rail, account footer icon controls, and Settings (Account, Phones & apps, Appearance, About).
- Hosted SSO initiation, self-hosted discovery/email-first routing, QR device pairing (`POST /api/devices/pair/verify`), local PoW/MFA sign-in, TLS `CertFloor`, and Android Keystore AES-256-GCM session storage.
