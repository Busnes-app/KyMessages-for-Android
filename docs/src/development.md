# Development and testing

## Prerequisites

- JDK 25 (Temurin OpenJDK)
- Android SDK 36.1 (`compileSdk = 36.1`, `minSdk = 31`, `targetSdk = 36`)
- Rust `1.99.0` (pinned in `native/kymessages-crypto/rust-toolchain.toml`) with Android NDK targets for `.so` builds
- `mdbook` `0.5.4` and Python 3 for documentation builds and link checks

## Build and verification commands

1. **Rust JNI unit tests and native library build:**
   ```bash
   (cd native/kymessages-crypto && cargo test --locked)
   ./scripts/build-vodozemac.sh --host
   ./scripts/build-vodozemac.sh --android
   ```
2. **Unit tests, Android lint, and exported-component gate (all 4 variants):**
   ```bash
   ./gradlew \
     testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest \
     lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug \
     compileKrotriPlayDebugAndroidTestKotlin compileKyFdroidDebugAndroidTestKotlin \
     checkExportedComponentsKrotriPlayDebug checkExportedComponentsKrotriGithubDebug \
     checkExportedComponentsKrotriFdroidDebug checkExportedComponentsKyFdroidDebug \
     checkExportedComponentsKrotriPlayRelease checkExportedComponentsKrotriGithubRelease \
     checkExportedComponentsKrotriFdroidRelease checkExportedComponentsKyFdroidRelease \
     checkExportedComponentsKrotriPlayStaging checkExportedComponentsKrotriGithubStaging \
     checkExportedComponentsKrotriFdroidStaging checkExportedComponentsKyFdroidStaging
   ```
3. **Jazzer fuzz test (`PairPayload.parse`):**
   ```bash
   JAZZER_FUZZ=1 ./gradlew testKrotriPlayDebugUnitTest --tests 'org.kysecurity.messages.core.PairPayloadFuzzTest'
   ```
4. **Unsigned release assembly (includes Play Services / Firebase / cert-fixture / ABI checks in CI):**
   ```bash
   ./gradlew :app:assembleRelease
   ```
5. **Documentation manual build and link/fragment check:**
   ```bash
   mdbook build docs && python3 scripts/check-docs.py
   ```

## Dependency verification

Gradle verifies every dependency against `gradle/verification-metadata.xml` (SHA-256) and `gradle-wrapper.properties` pins `distributionSha256Sum`. Update `gradle/verification-metadata.xml` locally in its own commit (`./gradlew --write-verification-metadata sha256 help`) whenever adding or updating dependencies; CI fails if the file drifts.
