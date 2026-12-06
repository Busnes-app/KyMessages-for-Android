# Contributing

See [CONTRIBUTING.md](https://github.com/Busnes-app/KyMessages-for-Android/blob/main/CONTRIBUTING.md) and [AGENTS.md](https://github.com/Busnes-app/KyMessages-for-Android/blob/main/AGENTS.md) in the repository root.

## Summary of expectations

- **Bug reports and feature requests:** open an issue in [GitHub Issues](https://github.com/Busnes-app/KyMessages-for-Android/issues).
- **Security reports:** use private vulnerability reporting as described in [SECURITY.md](https://github.com/Busnes-app/KyMessages-for-Android/blob/main/SECURITY.md).
- **Automated tests:** required for major new functionality and bug fixes. Keep core protocol and crypto code Android-free under `core/`.
- **Compiler and linter warnings:** fix valid warnings; document false positives explicitly in source or check configuration.
- **Dependencies:** regenerate `gradle/verification-metadata.xml` locally in its own commit when changing dependencies.
