# Voice and video calls

KyMessages for Android supports end-to-end encrypted 1:1 and group voice and video calls over both P2P WebRTC and LiveKit SFU transports.

## Joining and controlling a call

- Start or join a room call from the conversation header. The app joins via `POST /api/v1/rooms/{id}/calls/join`, coordinates signaling over the authenticated `/api/v1/ws` WebSocket, and leaves via `POST /api/v1/rooms/{id}/calls/leave`.
- Active calls run inside an unexported foreground call service (`CallForegroundService`), support Picture-in-Picture and an active-call mini-bar, and switch cleanly between P2P and LiveKit SFU (`POST /api/v1/rooms/{id}/calls/escalate`).
- Enable **Hide IP** during a call to escalate media through the relay rather than direct peer ICE candidates.

## Media encryption and departure barrier

- Member-only calls encrypt media frames end-to-end using LiveKit `FrameCryptor` AES-256-GCM (`HKDF-SHA256`, `LKFrameEncryptionKey`, 16-slot ring, `discardFrameWhenCryptorNotReady = true`).
- Raw 32-byte per-peer call keys are exchanged via `kymessages.call_key.v3` (post-quantum X-Wing sealing inside Olm).
- `CallKeys` enforces a departure barrier: when any participant leaves, the app mints and distributes fresh sender keys before resuming media encryption.
- Legacy `kymessages.call_key.v2` clients are refused loudly with a visible incompatibility notice and never silently downgraded.

## Guest calls and protection indicators

- The call screen displays the active protection state: `End-to-end encrypted`, `Guests: in transit only`, `Relay: in transit only`, or `Encrypted in transit`.
- Calls with external guests who cannot participate in E2EE require explicit per-call consent (`"Continue without end-to-end encryption?"`) naming the guests and stating that the server decides who counts as a guest. When the last guest leaves, media automatically re-encrypts.
