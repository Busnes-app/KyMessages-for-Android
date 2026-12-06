# Settings and sign-out

Access **Settings** from the account footer icon button. Account, Phones & apps, Encryption & device verification, and Appearance live inside Settings rather than as top-level navigation tabs.

## Settings sections

- **Account:** displays your signed-in username, role, and server origin (or **Exit demo** when in offline demo mode).
- **Phones & apps:** manage linked devices and pairing flows.
- **Encryption & device verification:** view device verification status and manage E2EE key backup.
- **Appearance:** choose from the `ky-ui` color pairs in light, dark, or system mode. On wide screens and foldables (`>= 600dp`), the navigation rail defaults to the right side and can be switched between Left and Right here.
- **About:** displays the app brand, build flavor, and display version (`0.1.0`).

## Sign-out

Tap the sign-out icon button in the account footer to sign out of the current device. Signing out clears the stored session token from `SessionStore` and stops background unread polling.
