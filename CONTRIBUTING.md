# Contributing

Contributions, bug reports, and feature requests are welcome through GitHub.

## Reporting Bugs and Requesting Features

- File bugs and enhancement requests in [GitHub Issues](https://github.com/Busnes-app/KyMessages-for-Android/issues). Include the commit or build variant (`krotriPlay`, `krotriGithub`, `krotriFdroid`, or `kyFdroid`), Android version, reproduction steps, and observed vs. expected behavior.
- Report security vulnerabilities privately following [SECURITY.md](SECURITY.md) rather than opening a public issue.

## Pull Requests

1. Read [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md) before making changes.
2. **Automated tests are required for major new functionality** and bug fixes. Keep protocol, TLS, cryptographic, chat, and call-state logic in `app/src/main/java/org/kysecurity/messages/core/` with zero Android framework imports so it remains covered by fast JVM unit tests and fuzzers.
3. **Address compiler and linter warnings:** fix valid warnings rather than suppressing them. If a warning is a genuine false positive, document the reason directly in source or check configuration.
4. Run unit tests, Rust JNI tests, lint, exported-component gates, and documentation checks before opening a PR:
   ```bash
   (cd native/kymessages-crypto && cargo test --locked)
   ./scripts/build-vodozemac.sh --host
   ./gradlew \
     testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest \
     lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug \
     checkExportedComponentsKrotriPlayDebug checkExportedComponentsKrotriGithubDebug \
     checkExportedComponentsKrotriFdroidDebug checkExportedComponentsKyFdroidDebug \
     checkExportedComponentsKrotriPlayRelease checkExportedComponentsKrotriGithubRelease \
     checkExportedComponentsKrotriFdroidRelease checkExportedComponentsKyFdroidRelease \
     checkExportedComponentsKrotriPlayStaging checkExportedComponentsKrotriGithubStaging \
     checkExportedComponentsKrotriFdroidStaging checkExportedComponentsKyFdroidStaging
   mdbook build docs && python3 scripts/check-docs.py
   ```
5. Any Gradle dependency addition or version bump must regenerate `gradle/verification-metadata.xml` locally (`./gradlew --write-verification-metadata sha256 help`) in its own commit. Never regenerate verification metadata in CI.
6. Update documentation (`docs/` and `CHANGELOG.md`) when behavior or user-facing workflows change.
