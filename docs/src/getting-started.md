# Getting started

## Requirements

- Android 12 (API 31) or later.
- Either a hosted Krotri account (`play` flavor) or an account on a `KyMessages-Native` server reachable over HTTPS (`github` and `fdroid` flavors).

## Sign in on the `play` (Krotri Chat) flavor

The `play` flavor targets `https://chat.krotri.app` automatically and hides server address entry.

1. **Sign in with Krotri Account:** taps open the system browser for OIDC sign-in against KyIdentity (never an embedded WebView; passwords never enter the app).
2. **Pair with a code or QR:** scan a device-pairing QR code from an existing signed-in session or enter a pairing code. See [Device pairing](pairing.md).
3. **Try demo:** opens an offline, in-memory sample workspace (`DemoChat`) with sample rooms, threads, and contact keys. Demo mode writes nothing to disk, Android Keystore, or the network. Exit it from **Settings → Account → Exit demo**.

## Sign in on the `github` and `fdroid` (KyMessages) flavors

1. Choose **Hosted**, **Self-hosted**, or **Pair**.
2. For a self-hosted server, enter the server's HTTPS origin (for example `https://chat.example.com`). The app queries `GET /api/settings` and routes your email via `POST /api/auth/sign-in-route`.
3. Complete browser-based OIDC sign-in, or complete local email/password sign-in with proof-of-work and TOTP/recovery-code MFA when required by the server.
4. Production builds refuse plaintext `http://` origins, embedded credentials (`user:pass@host`), paths/queries/fragments on origins, and HTTP redirects.

## Next steps

- [Pair an additional device](pairing.md)
- [Start messaging and searching](chats.md)
- [Verify contact keys](verify-keys.md)
