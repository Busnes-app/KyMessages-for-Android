# Device pairing

Device pairing links a phone to an existing signed-in session using a short-lived single-use secret from `POST /api/devices/pair/init` and completes sign-in through `POST /api/devices/pair/verify`.

## Accepted pairing formats

`PairPayload.parse` accepts two strict formats (maximum 2,048 characters):

1. **JSON QR payload** (produced by `KyMessages-Native`):
   ```json
   {
     "action": "ky_pair",
     "app_name": "KyMessages",
     "app_url": "https://chat.example.com",
     "secret": "<48 lowercase hex characters>",
     "expires": 1700000000,
     "pin": "sha256/<base64-spki-or-leaf-digest>"
   }
   ```
   Unknown JSON keys are rejected. `pin` and `expires` are optional.
2. **Manual pairing URI:**
   ```text
   kymessages://pair?host=https://chat.example.com&secret=<48-hex>[&pin=sha256/<base64>]
   ```

Production builds require bare `https://` origins with no userinfo, path, query, or fragment. Malformed secrets, non-HTTPS origins, or invalid `pin` formats fail closed.

## Optional TLS leaf pinning

When a pairing payload includes a valid `pin=sha256/<base64>` value, `FloorTrustManager` verifies the server's leaf certificate against both Android's system trust store plus `CertFloor` and the pinned SHA-256 digest before sending request bytes. Different pins use distinct `SSLContext` instances so resumed TLS sessions cannot cross pins.

## Krotri review codes (`krotri` builds only)

In `krotri` builds (`krotriPlay`, `krotriGithub`, `krotriFdroid`), `KR-` review codes are routed exclusively to the compiled-in `https://id.demo.krotri.app/review/pair` endpoint (`ReviewPairing.kt`), and the returned origin and pairing payload must match `https://chat.demo.krotri.app`. The `kyFdroid` build refuses `KR-` codes locally.
