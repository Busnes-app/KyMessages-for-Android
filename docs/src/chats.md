# Chats, attachments and search

## Rooms, direct messages and threads

- Browse joined rooms and direct messages from the main chat list, create rooms or DMs, send Megolm-encrypted text messages, reply in threads, edit or delete your own messages, add or remove emoji reactions, and update read markers.
- Decrypted messages are cached locally in `AndroidChatStorage` encrypted with Android Keystore AES-256-GCM.

## Encrypted file attachments

- Attachments are encrypted on the device before upload using `AttachmentCipher` (`A256GCM-STREAM` v1): 64 KiB chunks, a fresh 32-byte key and 7-byte nonce prefix per attachment, authenticated AAD binding chunk index and final-chunk flag, and SHA-256 over the ciphertext stream.
- The app uploads ciphertext to `POST /api/v1/rooms/{id}/attachments?encrypted=1` and sends the decryption key and ciphertext SHA-256 only inside the Megolm-encrypted room message.
- On Android, in-memory attachment processing is bounded to 16 MiB.

## On-device search

- Open **Search** to find messages across your decrypted local cache (`OnDeviceSearch`).
- Search queries never leave the device. Before displaying matches, the app checks `POST /api/v1/messages/state` to prune messages that have been deleted or superseded on the server.

## Unread notifications

- `UnreadPollJobService` (unexported `JobScheduler` service, 15-minute periodic poll while signed in) checks for unread counts without Google Play Services or Firebase.
- `MessageNotifier` posts `VISIBILITY_PRIVATE` notifications without message plaintext, sender names, or room names. With Krotri Account sign-in they always read "New message"; with a server of your own they show the number of unread messages.

## Messages that are not shown

With Krotri Account sign-in, Chat takes only end-to-end encrypted messages. For any other message the app keeps no text, files, or sender name, and shows "This message was not end-to-end encrypted, so it is not shown." instead. Beside it stands the name from your organization's directory, or "Unknown sender".
