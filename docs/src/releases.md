# Versions and releases

KyMessages for Android has no published user release yet. Its current development version is `0.1.0`, with Android `versionCode = 1`. Identify any development source snapshot by its full Git commit ID as well as its display version.

The human-written [CHANGELOG.md](https://github.com/Busnes-app/KyMessages-for-Android/blob/main/CHANGELOG.md) records changes in the current development series. The Android **Settings → About** screen displays the installed version.

## Release requirements

Before publishing a user release:

1. Obtain maintainer release authorization. Documentation or badge updates alone do not authorize a tag, release, or store submission.
2. Assign a unique version name, increase Android `versionCode`, and record the exact source commit so every release is uniquely identifiable and retrievable from Git.
3. Promote the changelog into dated human-readable release notes describing user-visible behavior and any upgrade or server-compatibility requirements.
4. Explicitly identify every fixed publicly known project vulnerability that has a CVE or equivalent security advisory identifier.
5. Pass full CI (unit tests, Rust JNI tests, Android lint, exported-component gates, Jazzer fuzzing, CodeQL, real-server call interop, and release assembly) and resolve confirmed medium-or-higher exploitable findings before release.
6. Verify production builds exclude test CAs, fixture keys, and screenshot build flags (`-PallowScreenshots`), and use an approved signing process.

The [OpenSSF Best Practices form (project 17534)](https://www.bestpractices.dev/en/projects/17534/passing) reports live project practice status and is not a claim of release readiness or an independent security audit.
