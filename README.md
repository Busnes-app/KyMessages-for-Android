# KyMessages for Android

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17534/badge)](https://www.bestpractices.dev/projects/17534)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Busnes-app/KyMessages-for-Android/badge)](https://scorecard.dev/viewer/?uri=github.com/Busnes-app/KyMessages-for-Android)

Native Android client (`org.kysecurity.messages`) for [KyMessages-Native](https://github.com/Busnes-app/KyMessages-Native) — end-to-end encrypted chat, attachments, and calls.

## Build Flavors

| Flavor | Brand | Launcher label | Default theme | Distribution |
|---|---|---|---|---|
| `play` | Krotri Chat | `Chat` | Heather (Light/Dark) | Google Play |
| `github` | KyMessages | `KyMessages` | Busnes (Light/Dark) | GitHub Releases |
| `fdroid` | KyMessages | `KyMessages` | Busnes (Light/Dark) | F-Droid |

All flavors share the application ID `org.kysecurity.messages` and target Android 16 (API 36, minSdk 31).

## Building & Testing

Requires JDK 25 and Android SDK 36.1.

```bash
./gradlew \
  testPlayDebugUnitTest testGithubDebugUnitTest testFdroidDebugUnitTest \
  lintPlayDebug lintGithubDebug lintFdroidDebug \
  checkExportedComponentsPlayDebug checkExportedComponentsGithubDebug checkExportedComponentsFdroidDebug
```

Build unsigned release APKs for all flavors:

```bash
./gradlew :app:assembleRelease
```

## Security

See [SECURITY.md](SECURITY.md) for the security model, trust boundary, and vulnerability reporting instructions.

## License

MIT — see [LICENSE](LICENSE).
