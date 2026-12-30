# Verify keys and encryption backup

## Contact key verification (safety numbers)

1. Open a conversation and choose **Verify keys**.
2. The screen lists the room's other members with:
   - The suite's shared v1 safety number (`ky-kt/safety-number/v1`, SHA-256, app label `kymessages` — matching Chat web), formatted in groups for out-of-band comparison.
   - Both identity fingerprints.
   - A verified mark you can toggle once you have confirmed the number out of band.
3. Verified marks are stored inside the synced sealed contact pin set (`verified` + change counter `vn`). A higher `vn` wins; a conflicting tie reads as unverified. A mark applies only to the exact pinned key with no key change pending; accepting a key change starts a new unverified record.

## Key changes and trust evaluation

- A verified mark shows only after the app checked this device, your synced list of verified contacts and the contact's present key. If a check can't be finished, the app says so; choose **Retry**.
- `TrustEvaluator` tracks per-contact device lists and pin-set high-water marks to detect unexpected identity changes, forks, or rollbacks after initial trust-on-first-use (TOFU) observation.
- Demo mode displays fixed sample keys in memory so you can preview the verification UI without touching real keys.

## Key backup and QR device transfer

- Open **Settings → Encryption & device verification** (`EncryptionSettingsCard`) to manage your device identity, post-quantum X-Wing key backup, and two-layer QR transfer (`kymessages.qr-transfer.v1`) when linking a new device.
- Keep your recovery key or backup secret outside the server; the server only stores ciphertext it cannot decrypt.
- A new device takes the backup over a few pages at a time and keeps each of them. If the connection breaks, the device stays verified, the app shows that older messages are not all restored yet, and it goes on by itself.

## Message keys that arrive

- The app keeps a message key only for a chat you are in.
- The key of a new message goes into your key backup before the message shows. If the server doesn't answer within two seconds, the message shows and the key is saved later.
- Your key backup takes a key once its sender is known to be a member of that chat. A key from somebody who has left still opens their messages on this device, but isn't put into the backup. Before you sign out, the app warns you that such keys are only on this device.
- If the members of a chat can't be loaded, its keys stay on the server. The app asks again by itself, and the messages open then.

## After the server was restored from a backup

The app gives the server back what this device has kept: your encryption identity, your device list, your list of verified contacts and message keys. If **Settings → Encryption & device verification** says that the server needs your keys back, confirm it's you there, or sign out and sign in again. A device that was removed stays removed. If you verify it again, it is listed as a new device.
