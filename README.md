# KyMessages for Android

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17534/badge)](https://www.bestpractices.dev/projects/17534)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Busnes-app/KyMessages-for-Android/badge)](https://scorecard.dev/viewer/?uri=github.com/Busnes-app/KyMessages-for-Android)

Native Android client (`org.kysecurity.messages`) for [KyMessages-Native](https://github.com/Busnes-app/KyMessages-Native) — end-to-end encrypted chat, attachments, and calls.

This is pre-release software. Read the [documentation manual](docs/src/introduction.md) for setup, pairing, chat, calls, key verification, troubleshooting, and API reference. Report bugs or request features in [Issues](https://github.com/Busnes-app/KyMessages-for-Android/issues).

## Build Variants

| Variant | Brand | Launcher label | Default theme | Distribution |
|---|---|---|---|---|
| `krotriPlay` | Krotri Chat | `Chat` | Heather (Light/Dark) | Google Play |
| `krotriGithub` | Krotri Chat | `Chat` | Heather (Light/Dark) | GitHub Releases (Google-free) |
| `krotriFdroid` | Krotri Chat | `Chat` | Heather (Light/Dark) | Krotri F-Droid repo (Google-free) |
| `kyFdroid` | KyMessages | `KyMessages` | Busnes (Light/Dark) | Main F-Droid repo (Google-free) |

All four variants share the application ID `org.kysecurity.messages` and target Android 16 (API 36, minSdk 31). `kyPlay` and `kyGithub` are disabled.

## Building & Testing

Requires JDK 25 and Android SDK 36.1.

```bash
./gradlew \
  testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest \
  lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug \
  checkExportedComponentsKrotriPlayDebug checkExportedComponentsKrotriGithubDebug \
  checkExportedComponentsKrotriFdroidDebug checkExportedComponentsKyFdroidDebug
```

Build unsigned release APKs for all flavors:

```bash
./gradlew :app:assembleRelease
```

## Versions and Release Notes

Current development version: `0.1.0` (`versionCode = 1`, pre-release). See [CHANGELOG.md](CHANGELOG.md) and [docs/src/releases.md](docs/src/releases.md) for current changes and release requirements.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for issue reporting, pull-request requirements, automated test expectations, and warning policy.

## Security

See [SECURITY.md](SECURITY.md) for the security model, trust boundary, and private vulnerability reporting instructions.

## License

MIT — see [LICENSE](LICENSE). The native Rust JNI crate under `native/kymessages-crypto` is licensed under Apache-2.0.
