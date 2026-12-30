# Architecture and API reference

## Package layout

- `app/src/main/java/org/kysecurity/messages/core/` — pure Kotlin/Java protocol, TLS (`Tls.kt`, `TlsPin.kt`), pairing (`PairPayload.kt`, `ReviewPairing.kt`), authentication (`AuthApi.kt`, `PowSolver.kt`), E2EE crypto (`core/crypto/`), chat sync and on-device search (`core/chat/`), and call state/signaling (`core/calls/`). Zero `android.*`, `androidx.*`, or `com.google.*` imports (`SourceRulesTest`).
- `native/kymessages-crypto/` — pinned Rust JNI wrapper around `vodozemac = "=0.11.2"` (`edition = "2024"`, zero `unsafe` blocks outside `#[unsafe(no_mangle)]` FFI export attributes).
- `app/src/main/java/org/kysecurity/messages/storage/` — Android Keystore AES-256-GCM wrappers (`KeystoreCipher`, `SessionStore`, `AndroidCryptoStorage`, `AndroidChatStorage`). The E2EE state is one sealed root file and up to 256 sealed files of room keys that it names (`core/crypto/PartedCryptoStore`).
- `app/src/main/java/org/kysecurity/messages/calls/` & `notifications/` — LiveKit/WebRTC media backend, foreground call service, and `JobScheduler` unread poller.
- `app/src/main/java/org/kysecurity/messages/ui/` — Material 3 Jetpack Compose screens and `ky-ui` theme pairs.

## External inputs and URI formats

- **Device pairing (`PairPayload.parse`):** JSON `{"action":"ky_pair","app_url":"https://...","secret":"<48-hex>",...}` or `kymessages://pair?host=https://...&secret=<48-hex>[&pin=sha256/<b64>]` (max 2,048 chars).
- **Review pairing (`krotri` builds only):** `KR-` codes sent exclusively to `https://id.demo.krotri.app/review/pair`, requiring returned origin `https://chat.demo.krotri.app`.

## Server HTTP and WebSocket API surface

All production requests pass through `DeviceTls` with bearer authentication and redirects disabled.

| Area | Endpoints |
| --- | --- |
| Discovery & auth | `GET /api/settings`, `POST /api/auth/sign-in-route`, `POST /api/auth/mfa/totp`, `POST /api/auth/mfa/recovery-code`, `POST /api/devices/pair/verify` |
| Bootstrap & chat | `GET /api/v1/bootstrap`, `GET /api/v1/users`, `GET`/`POST /api/v1/rooms`, `GET /api/v1/rooms/{id}`, `GET`/`POST /api/v1/rooms/{id}/messages`, `PUT`/`DELETE /api/v1/rooms/{id}/messages/{msgId}`, `PUT`/`DELETE /api/v1/rooms/{id}/messages/{msgId}/reactions/{emoji}`, `POST /api/v1/rooms/{id}/read`, `POST /api/v1/messages/state` |
| Encrypted attachments | `POST /api/v1/rooms/{id}/attachments?encrypted=1`, `GET /api/v1/attachments/{attachmentId}` |
| E2EE keys & pairings | `POST /api/v1/keys/upload`, `POST /api/v1/keys/query`, `POST /api/v1/keys/claim`, `GET`/`POST /api/v1/to-device`, `POST /api/v1/to-device/ack`, `GET`/`PUT /api/v1/keys/master`, `GET`/`PUT /api/v1/keys/pins`, `PUT /api/v1/keys/devices/{deviceId}/signature`, `DELETE /api/v1/keys/devices/{deviceId}`, `/api/v1/keys/pairings/{pairingId}` (`/join`, `/sealed`, `/consume`) |
| Calls & realtime | WebSocket `/api/v1/ws`, `GET /api/v1/rooms/{id}/calls/state`, `POST /api/v1/rooms/{id}/calls/join`, `POST /api/v1/rooms/{id}/calls/leave`, `POST /api/v1/rooms/{id}/calls/escalate` |

## Error handling

- Network, TLS, and HTTP failures surface structured typed results and never silently downgrade encryption or bypass certificate checks.
- Missing or changed peer keys block silent re-encryption until verified or accepted; incompatible `call_key.v2` frames raise `CryptoEngine.OLD_CALL_CLIENT`.
