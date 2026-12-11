# Troubleshooting

## Cannot connect to a self-hosted server

- **Cleartext or redirect refused:** KyMessages requires HTTPS (`usesCleartextTraffic="false"`), disables HTTP redirects, and trusts system CAs only. Confirm the URL uses `https://` with no path, query, fragment, or userinfo, and points directly at the final origin.
- **Certificate floor failure (`CertificateException`):** Every certificate in the server's validated chain must use RSA >= 2048 bits or EC >= 256 bits, and every non-root-anchor verified certificate must use a SHA-2 or stronger signature (including RSASSA-PSS digest and MGF1 parameters). Replace weak certificates on the server or proxy.
- **Pinned leaf mismatch:** If you paired with a `pin=sha256/...` value and the server's leaf certificate changed, generate a fresh pairing payload from an active session.

## Pairing code rejected

- Ensure the QR code or `kymessages://pair` URI has not expired (`expires` timestamp) and contains the 48-character lowercase hex `secret`.
- `KR-` review codes work only on `krotri` builds (`krotriPlay`, `krotriGithub`, `krotriFdroid`) and are refused locally on `kyFdroid`.

## Key loading or verification errors

- If loading a room's keys fails, the UI displays the error with a **Retry** action rather than showing an empty conversation.
- If a contact's identity key changed, compare their safety number out of band under **Verify keys** before accepting the change.

## Calls: incompatible older client

- If another participant runs an older client that only speaks `kymessages.call_key.v2`, KyMessages refuses to downgrade media encryption and displays: `"Someone in this call has an older version of the app, so you cannot hear or see each other. They need to update or reload it."` Ask that participant to update or reload their client.

## Filing a bug report

If the problem persists, open an issue in [GitHub Issues](https://github.com/Busnes-app/KyMessages-for-Android/issues) with your build flavor, Android version, commit/version, and steps to reproduce. Do not include account tokens, recovery keys, or private message content.
