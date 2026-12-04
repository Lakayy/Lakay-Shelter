# Security

LakayShelter v2.0.0 is an offline vault for crypto seed phrases and private keys. This page says what it protects against, how, and where its limits are.

## Threat model

**It protects against:**

- Theft or loss of the vault file or the USB drive: without the password, the file cannot be read.
- A damaged or half-written file, or a crash or power loss while saving: saves are verified and atomic, and the previous version is kept as `.bak`.
- Silent tampering with the file: any change to the encrypted data or its header makes opening fail.
- Two LakayShelter windows overwriting each other: the second save is refused.

**It does NOT protect against:**

- Malware or a keylogger on your PC (it can read your password and your seeds while the vault is open).
- Someone looking at your screen (or a camera, or screen sharing) while you use View.
- A weak or reused password. The minimum is 12 characters; a long passphrase is much better.
- Loss of the password. There is no recovery.

## Technical choices

- **Key derivation:** Argon2id, 512 MiB memory (524288 KiB), 6 passes, 4 lanes, 16-byte random salt, 32-byte key. The password is Unicode-normalized (NFC) first. Opening a vault with a different cost is bounded by sanity limits so a hostile file cannot demand absurd resources.
- **Encryption:** AES-256-GCM with a fresh random 12-byte nonce for every save. All entries (labels, secrets, kinds, dates) are inside the encrypted payload.
- **Authenticated header:** the format name, version and key-derivation parameters (including the salt) are bound to the ciphertext as additional authenticated data. Changing them makes decryption fail.
- **Visible in the file:** format name, version, key-derivation parameters, nonce, and the approximate size of the content. Nothing else.
- **Saves:** write to a temporary file in the same folder, flush to disk, read it back and decrypt it to check it matches, copy the current vault to `shelter.vault.bak`, then atomically replace the vault. If any step fails, the existing vault is untouched. After a password change the `.bak` is rewritten with the new password. Backups you made with `Backup` before changing the password still open with the OLD password: make a new backup and delete the old ones.
- **Conflict detection:** before each save the file on disk is compared with what was loaded; if another window changed it, nothing is saved.
- **Backups:** the copy is written the same way and verified by decrypting it.
- **Wrong passwords:** the app adds an increasing delay (1, 2, 4, 8, 16, then 30 seconds), kept in memory only. This slows down typing mistakes in the app; the protection against someone with a copy of the file is Argon2id, not this delay.
- **No network:** LakayShelter's own code never imports any networking module (tests check this), and the build excludes the Qt network and PDF components; `tools\inspect_exe.py` checks the exe and lists any bundled socket or TLS library as a warning. No secret, label or password is written outside the vault file. Besides `%APPDATA%\LakayShelter\settings.json` (only the path of the last vault), Windows itself may remember folder paths used in file dialogs, and the exe unpacks program files (no secrets) into `%TEMP%`.
- **Auto-lock:** after 5 minutes without keyboard or mouse activity in the app, the vault is locked, dialogs are closed and fields are cleared. The Backup file chooser, if open, stays on screen (it shows file names only).
- **No copying from View:** View does not allow selecting or copying text, so seeds are not put in the clipboard by the app. A seed you paste into Add was in your clipboard before: clear it (Win+V, then Clear all).

## Honest limits

- **Memory:** Python cannot reliably erase secrets from memory. While the vault is unlocked, and possibly for some time afterwards, seeds and the key may remain in RAM, swap file or hibernation file. Locking drops the references but does not guarantee erasure.
- **Unsigned exe:** `LakayShelter.exe` is not code-signed, so Windows SmartScreen may warn. Check the SHA-256 against `SHA256SUMS.txt` from the Releases page.
- **Build not reproducible:** building from source does not give a byte-identical exe, so you cannot confirm the published exe by rebuilding it. Dependency versions are pinned in `requirements.txt`.
- **UI tested manually:** the engine (encryption, storage, validation) has automated tests. The Qt interface is checked by hand.
- **No independent audit:** the code has been reviewed by its author and by AI-assisted review only, not by an external security firm.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Contact the author privately on Telegram: [@Lakay1733](https://t.me/Lakay1733). Describe what you found and how to reproduce it. For anything that is not a vulnerability, [GitHub issues](https://github.com/Lakayy/Lakay-Shelter/issues) are fine.
