# Voice and video calls

KyMessages for Android supports end-to-end encrypted 1:1 and group voice and video calls over both P2P WebRTC and LiveKit SFU transports.

## Joining and controlling a call

- Start or join a room call from the conversation header. The app joins via `POST /api/v1/rooms/{id}/calls/join`, coordinates signaling over the authenticated `/api/v1/ws` WebSocket, and leaves via `POST /api/v1/rooms/{id}/calls/leave`.
- Active calls run inside an unexported foreground call service (`CallForegroundService`), support Picture-in-Picture and an active-call mini-bar, and switch cleanly between P2P and LiveKit SFU (`POST /api/v1/rooms/{id}/calls/escalate`).
- Enable **Hide IP** during a call to escalate media through the relay rather than direct peer ICE candidates.

## Direct calls

Without the call server, media goes directly from phone to phone. These rules are the same in every Chat app:

- Before the first call of each account, the app says that the other people in a direct call can see your internet address (IP address), and you theirs. It asks once per account and device. Cancelling it also declines the call that is ringing. If the server has a call server, the question also says that **Hide IP** hides it during the call, and that the others may already have seen it by then.
- A direct link has 45 seconds to be answered and then 15 seconds to connect. One that fails is reported to the server, which can move the call to its call server. If no link works and the call does not move, the call ends, and the screen says why and offers **Join again**.
- While a link does not work, the call screen names the person you are not connected with. It also says when you are alone in the call.
- Video in a direct call works up to the number of people the server names. Above that, the camera waits up to 10 seconds for the call to move to the call server. If it does not move, the camera stays off and the call goes on with voice.

## Media encryption and departure barrier

- Member-only calls encrypt media frames end-to-end using LiveKit `FrameCryptor` AES-256-GCM (`HKDF-SHA256`, `LKFrameEncryptionKey`, 16-slot ring, `discardFrameWhenCryptorNotReady = true`).
- Raw 32-byte per-peer call keys are exchanged via `kymessages.call_key.v3` (post-quantum X-Wing sealing inside Olm).
- `CallKeys` enforces a departure barrier: when any participant leaves, the app mints and distributes fresh sender keys before resuming media encryption.
- Every join and departure rotates each sender's key (call key rotation v2). A sender's key always occupies one slot of the ring and is overwritten in place: generations advance by 16, keys for every participant go out together, and newer clients acknowledge each key so the sender can resend it. Receivers accept only newer keys within a budget that joins, departures and their own recovery requests earn, and a receiver whose media stops opening asks the sender for its current key again, backing off from 5 to 40 seconds. Older clients in the same call keep working.
- If the app cannot set its own call key, the call ends rather than sending media under a stale key.
- When the call runs through the media server, anyone connected to it who is not on the call's roster is named in a warning on the call screen. If the call is not end-to-end encrypted, the warning says they may receive its audio and video.
- Legacy `kymessages.call_key.v2` clients are refused loudly with a visible incompatibility notice and never silently downgraded.

## Guest calls and protection indicators

- The call screen displays the active protection state: `End-to-end encrypted`, `Guests: in transit only`, `Relay: in transit only`, or `Encrypted in transit`.
- Calls with external guests who cannot participate in E2EE require explicit per-call consent (`"Continue without end-to-end encryption?"`) naming the guests and stating that the server decides who counts as a guest. When the last guest leaves, media automatically re-encrypts.
