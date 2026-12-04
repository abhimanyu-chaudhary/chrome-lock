# Chrome Lock — Offline Browser Protector

Chrome Lock is a Manifest V3 Chrome extension that password-protects your browser session with a password or Google Authenticator (TOTP), stashes your open tabs cleanly, and runs 100% offline with zero network calls (`connect-src 'none'`).

- **Live Showcase & Download:** [lock.selfmadeabhimanyu.com](https://lock.selfmadeabhimanyu.com)

---

## Screenshots

### Lock Screen (Password, 2FA & Custom Note)
![Chrome Lock Screen](screenshots/lock-screen.png)

### Popup Dashboard & Security Controls
![Chrome Lock Popup Dashboard](screenshots/popup-dashboard.png)

---

## Features

- **Instant Lock:** Lock via toolbar popup, right-click menu (`Lock Browser Now`), or shortcut (`Cmd+Shift+L` on Mac / `Alt+Shift+L` on Windows/Linux).
- **Session Stash & Restore:** Saves open windows, bounds, and pinned tabs before locking and restores them after unlocking.
- **Google Authenticator (Offline 2FA):** Generates an offline QR code (`HMAC-SHA1` TOTP) so you can unlock with a 6-digit authenticator code.
- **Auto-Lock Triggers:** Lock on Chrome startup, after idle inactivity, or when your OS screen locks/sleeps.
- **Safe Domain Whitelist:** Keep selected domains (such as Spotify or Google Docs) open while locking all other tabs.
- **Offline Recovery & Brute-Force Protection:** PBKDF2 (`100,000` iterations) password hashing, security question, 16-character offline recovery key, auto-reset timer, exponential cooldown after 5 failed attempts, and local audit log.

---

## Install in Chrome (Developer Mode)

1. Download **`downloads/chrome-lock-v1.0.0.zip`** (or clone this repo) and unzip it.
2. Open **`chrome://extensions`** in Chrome and enable **Developer mode**.
3. Click **Load unpacked** and select the unzipped folder containing `manifest.json`.
