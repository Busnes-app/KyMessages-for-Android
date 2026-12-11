# Introduction

KyMessages for Android (`org.kysecurity.messages`) is the native Android client for [KyMessages-Native](https://github.com/Busnes-app/KyMessages-Native), built with Material 3 and Jetpack Compose.

It provides end-to-end encrypted direct messages, group rooms, threaded replies, encrypted file attachments, on-device message search, contact key verification, and end-to-end encrypted 1:1 and group voice and video calls without Google Play Services, Firebase, ads, or analytics.

## Build variants

| Variant | Brand | Launcher label | Default theme | Server target |
| --- | --- | --- | --- | --- |
| `krotriPlay` | Krotri Chat | `Chat` | Heather (Light / Dark) | Built-in `https://chat.krotri.app` |
| `krotriGithub` | Krotri Chat | `Chat` | Heather (Light / Dark) | Built-in `https://chat.krotri.app` |
| `krotriFdroid` | Krotri Chat | `Chat` | Heather (Light / Dark) | Built-in `https://chat.krotri.app` |
| `kyFdroid` | KyMessages | `KyMessages` | Busnes (Light / Dark) | Hosted or self-hosted origin |

All four variants share the application ID `org.kysecurity.messages` and target Android 16 (API 36, `minSdk = 31`).

## Pre-release status

KyMessages for Android is pre-release software (`0.1.0`, `versionCode = 1`). See [Versions and releases](releases.md) for development snapshot identification and release requirements.

## Where to go next

- [Getting started](getting-started.md) — sign in to a hosted Krotri account, connect to a self-hosted server, or try offline demo mode.
- [Device pairing](pairing.md) — pair a phone via QR code, manual pairing URI, or Krotri store-review code.
- [Chats, attachments and search](chats.md) — send encrypted messages, threads, reactions, and attachments, and search locally.
- [Voice and video calls](calls.md) — join encrypted 1:1 and group calls, manage guest consent, and hide your IP via relay.
- [Verify keys and encryption backup](verify-keys.md) — compare safety numbers, mark contacts verified, and back up or transfer E2EE keys.
