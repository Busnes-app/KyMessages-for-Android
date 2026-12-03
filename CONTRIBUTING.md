# Contributing

1. Read `AGENTS.md` and `SECURITY.md` before making changes.
2. Keep protocol and cryptographic logic in `app/src/main/java/org/kysecurity/messages/core/` with zero Android framework imports so it stays covered by fast JVM unit tests and fuzzers.
3. Run unit tests, lint, and exported-component gates across all three flavors (`play`, `github`, `fdroid`) before opening a PR.
4. Any Gradle dependency addition or version bump must update `gradle/verification-metadata.xml` locally (`./gradlew --write-verification-metadata sha256 help`) in its own commit.
