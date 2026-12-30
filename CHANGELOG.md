# Changelog

## Unreleased

- After a restore, messages from a device that has since signed out stay readable, under the same rules as in the web app.
- Messages also stay readable after a restore when their sender has left the room, or when you accept their changed identity later.
- The key of a new message is saved in your key backup before the message shows or is sent. If the server doesn't answer within two seconds, the message shows anyway and the key is saved later.
- While your older messages are restored, the app says so, and that it can take a few minutes.
- With Krotri Account sign-in, Chat shows only end-to-end encrypted messages. In place of any other message it says that it is not shown.
- A message key that arrives is kept only for a chat you are in. It goes into your key backup once its sender is known to be a member of that chat. If the members can't be loaded, the key stays on the server and the app asks again by itself.
- The question before a sign-out that would delete message keys also counts keys that never go into the backup, such as those from a device that isn't verified.
- With Krotri Account sign-in, notifications about messages always read "New message", and a call that rings or was missed shows as "Incoming call" or "Missed call", without a name.
- Message keys are stored in many small encrypted files instead of one, so saving and opening stay quick with a long history. The app moves them over by itself the first time it opens them. An earlier version of the app can't open them afterwards.
- When you verify a new phone, your older messages' keys are stored as they arrive. If the connection breaks, the app keeps what it has, says that the restore isn't finished, and goes on by itself.
- The sender's name shows with a message, below the ID that was checked. Before, only the ID showed.
- The app's encryption library also loads on phones that use 16 KB memory pages.
- After your key backup was deleted on another device, this phone fills the new one only once it has checked that the server shows your own signed identity and backup key and that the phone is still on your device list. If it can't check that, it keeps the keys and tries again later.
- Once a newer version of an edited message was shown on this device, an older one is not shown in its place, in chats and in search.
- After the server was restored from a backup, messages that it no longer has stay on this phone, with a note, instead of showing as deleted. A message is only shown as deleted when the server says that it was.
- Search says so when some edited messages aren't loaded yet and results may be missing.
- An edit is saved only over the version it was made from. If the message was edited elsewhere in the meantime, the app loads that version instead of overwriting it.
- After an attachment is saved, the short notice says so without the file's name.
- When this phone no longer has access to your account, its open screens close and the sign-in screen says that its messages, keys and drafts were deleted from the phone, once that is finished.
- After that, if no other account has data in the app and it has used Krotri Account sign-in only with the built-in server, the whole app is reset and closes. You can open it again and sign in.
- When you come back to the app after a while, chats show once the server has confirmed your access. Without a connection they show after three seconds, as long as the last confirmation is less than a day old. With a server of your own there is no such limit of a day.
- If saved data can't be opened, you can now remove everything from this phone and start again.
- While an account is signed in, another one can sign in only after you sign out. The sign-out question also mentions drafts that haven't been sent.
- After the server was restored from a backup, the app gives it back the encryption identity, device list and saved contact keys that it had since, backs up message keys again that the server lost, and sends with new keys. If the server first wants a fresh sign-in for that, Settings says so.
- A device that was removed from somebody's list stays removed. Messages it sent before can still be read. If you verify it again, it is listed as a new device.
- Message keys that arrive are backed up right away, not only when you send a message, so a new device can read what you only received.
- When your key backup is full, the app says so, and it asks before a sign-out that would delete message keys stored only on this device. Keys the backup didn't take are offered again later.
- Files stay with a message that was edited on the web. When the server can't show the right first copy of the message, the app says that its files aren't available instead of dropping them, and asks for it again later. Files that were already readable stay readable.
- Every file a message names is shown: one that the server doesn't list reads "attachment unavailable", and files the message doesn't name are hidden and counted. Files from before encryption show by name.
- Messages stored by an earlier version of the app can be edited again.
- A message is sent also when one member's device has no key left to encrypt to, as in the web app. That device gets the key with the next message. If nobody else in the chat could read the message, it isn't sent and the app says so, naming anyone whose encryption key changed.
- A stored message keeps its sender, whatever a later answer for it says.
- An account that can't be used in the app, such as an administrator's, is told to use a browser.
- "Verified device" is shown after the same check of this device's keys and device list that every message goes through.
- When the server doesn't list an encryption key that this device knows, the app says so and changes nothing. If the server shows an older key than the one on this device, the device keeps its own.
- "Verify keys" shows a contact as verified only after this device, your saved list of verified contacts and the contact's present key could be checked; otherwise it says so and offers to try again.
- Before it creates an account's first encryption identity, the app asks whether this is your first time using Chat, and names the account that is signing in. If it isn't, it creates nothing and says what to do next.
- A contact's device keys are stored once the contact's identity vouches for them, and a stored count or version number is always one this device signed or could open.
- Direct calls follow the same rules as in the browser: before the first call of an account Chat says that the others can see your internet address and, where the server has a call server, that Hide IP hides it during the call, a call that cannot connect ends and says why, the names of people you have no connection with are shown, and a lost call can be joined again with Hide IP as it was. If the server allows video only in smaller calls, the camera waits until the call has moved to the call server, or Chat says why it stays off. A camera or microphone that the call server does not take is shown as off. When a third person joins, the connections between the others stay as they are. If signing in is needed again just as a call starts, Chat says so and no longer closes.
- While Hide IP is on or asked for, a call never opens a new direct connection; without a call server it ends. A call also ends at once, with the reason, when the server can't serve it, and goes on with the microphone when Android refuses the camera in the background.
- When an organization is suspended, Chat keeps the account and its messages on the device, says why access is paused, and opens again by itself once the organization is active.
- While access is paused or locked, Chat keeps checking in the background whether the account still exists, so the end of an account also takes effect when nobody opens the app.
- Sign-out and local storage recovery: a sign-out that could not be saved yet is retried and finished before the account opens again, chats are deleted only after everything that writes to them has ended, a reset of saved contact keys stays visible after a restart, and a new sign-in never replaces an account whose sign-out is unfinished. If a new sign-in cannot be saved on the device, the account in use stays as it was. A sign-in that stops halfway never leaves its new session open on the server, as long as the device can reach it now or later. When a server changes to keyring sign-in, a paused account stays paused until the server has answered. A session counts as saved only once its file is in place. While a session is paused, the app keeps asking the server whether it was ended, also during and after a new sign-in.
- Settings links accounts on the hosted server to the account page in the browser, where you can delete your Krotri account and everything in all Krotri apps.
- Signed in to Krotri, Chat asks the server to confirm the device after a restart of the phone and at least once every 24 hours. Until it does, messages stay hidden on the device; nothing is deleted, and Chat opens again by itself. Call notifications that name a person are removed at the same time. The phone's date and time settings play no part.
- Calls: everybody stays connected while another person joins, and a call that can't start because access has just been paused says so. The incoming call screen closes as soon as the call is over.
- Saving an attachment: if it can't be saved, the new empty file is removed again, and a file that held something before stays. Saving over a longer file leaves nothing of the old one at the end.

- Fix read marks: rooms you have read no longer stay unread on the server and your other devices.

- Refresh serde_json to 1.0.157 and add offline preparation of hosted Android certificate pins.

- Krotri (`play`) operator line now reads "Krotri, built on Ky Technologies." (Krotri is a registered d/b/a; legal pages still name busnes.app LLC).
- End-to-end encrypted 1:1 and group voice & video calls using LiveKit `FrameCryptor` (`io.livekit:livekit-android:2.31.0`) for both LiveKit SFU and P2P calls, post-quantum `kymessages.call_key.v3` (X-Wing inside Olm) key exchange with departure barrier, explicit `v2` client refusal, per-call guest consent boundary, Hide IP relay escalation, Picture-in-Picture, active-call mini-bar, and unexported foreground call service.
- Link the private vulnerability reporting form from the security policy.

- Initial Android scaffold (`org.kysecurity.messages`) with `play` (Krotri Chat), `github`, and `fdroid` (KyMessages) brand flavors.
- Material 3 + Jetpack Compose shell with foldable right-default navigation rail, account footer icon controls, and Settings (Account, Phones & apps, Appearance, About).
- Hosted SSO initiation, self-hosted discovery/email-first routing, QR device pairing (`POST /api/devices/pair/verify`), local PoW/MFA sign-in, TLS `CertFloor`, and Android Keystore AES-256-GCM session storage.
