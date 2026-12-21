# Legacy call key fixtures (rotation v2 §5.4)

Byte-exact copies of KyMessages-for-Android `9f0b3e3` (0.1.0, livekit-android 2.31.0):

- `CallKeys.kt.txt`: `app/src/main/java/org/kysecurity/messages/core/calls/CallKeys.kt`
  (blob `ba9ea5f015f28a4be41c19f2babee07c95aea938`). The compiled copy is
  `app/src/test/java/org/kysecurity/messages/legacy/calls/CallKeys.kt`, identical except for
  its package line.
- `RawCallKeyProvider.kt.txt`: `app/src/main/java/org/kysecurity/messages/calls/RawCallKeyProvider.kt`
  (blob `3dc53a0246e9d68c2938ab2ee9918c1fd7ce46ad`). It cannot compile against livekit-android
  2.32 (it calls the now-internal `E2EEManager.addPublishedTrack`), so the JVM replay models it
  as it reads: every key at `generation % 16` of a 16-slot ring.

`CallKeyInteropTest` fails if any of them stops matching. Never edit them.
