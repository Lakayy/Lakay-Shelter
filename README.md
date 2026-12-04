# LakayShelter

LakayShelter is a small Windows program that keeps your crypto seed phrases and private keys in one password-protected, encrypted file. It works fully offline: it never connects to the internet.

You choose where the vault file (`shelter.vault`) lives, for example on a USB drive. Without your password, the file is unreadable.

Supported formats (checked when you add a seed): BIP39 phrases (12, 15, 18, 21 or 24 words, with checksum), 64-character hex keys, EVM private keys (`0x` + 64 hex, Ethereum and compatible chains), XRP family seeds (`s...`, including `sEd...`), WIF and compressed WIF, xprv, BIP38, and Solana 64-byte keys. Anything else can still be saved if you tick `Save anyway (unrecognized format)`.

## Download & verify

1. Go to the [Releases page](https://github.com/Lakayy/Lakay-Shelter/releases) and download `LakayShelter.exe` and `SHA256SUMS.txt` from the latest v2 release.
2. Open `cmd` in the folder where you saved them and run:

   ```
   certutil -hashfile LakayShelter.exe SHA256
   ```

3. Compare the long value printed with the one in `SHA256SUMS.txt`. They must be identical. If they are not, delete the file and do not run it. This checks that the download was not corrupted or swapped in transit.

The program is not code-signed, so Windows SmartScreen may warn you on first launch. Verifying the hash is how you check that the file is the one published.

## Quick start

- **Create**: click `Create new vault...`, pick a folder, choose a password (at least 12 characters). A vault file `shelter.vault` is created there.
- **Open**: pick your `shelter.vault` file, type the password, click `Unlock`. After a wrong password you must wait before trying again (1, 2, 4, 8, 16 seconds, then 30 seconds).
- **Add**: click `Add`, give a label, paste the seed or key, click `Save`.
- **View**: select one or more entries and click `View` to show their secrets (with nothing selected, all entries are shown). Close the window when you are done.
- **Backup**: click `Backup` and choose a location on another drive. The copy is checked after writing; you see `Backup verified: <path>`.
- **Lock**: click `Lock`. The vault is also locked automatically after 5 minutes without activity in the app, and when you close the window.

You can also rename a label (`Edit label`), delete an entry, or `Change password`.

After changing the password, backups you made earlier with `Backup` still open with the OLD password. Make a new backup and delete the old ones. If the `.bak` file next to your vault opens (because the vault file is damaged), use `Backup` right away to save a fresh copy, then use that copy.

## Important warnings

- **If you forget your password, your seeds are lost forever.** Nobody can recover it, not even the author.
- **Keep a backup on another drive.** One USB drive can be lost, broken or stolen. Use `Backup` regularly.
- **Anyone who can see your screen while you use View can read your seeds.** Check that nobody (and no camera) is watching, and do not share your screen.

## What it does NOT do

- No network access: no internet, no cloud, no sync, no updates.
- No password recovery and no reset.
- No copy button, and View does not allow copying. When you paste a seed into Add, it was in your clipboard: clear it afterwards (Win+V, then Clear all), especially if clipboard history or sync is on.
- It does not protect you from malware or a keylogger on your PC. See [SECURITY.md](SECURITY.md).

## Run from source

Requires Python 3.14 on Windows. In `cmd`, from the project folder:

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m pytest
set PYTHONPATH=src
python -m lakayshelter
```

## Build the exe

With the venv active, from the project folder:

```
pyinstaller --clean LakayShelter.spec
python tools\inspect_exe.py dist\LakayShelter.exe
```

The result is `dist\LakayShelter.exe` (single file, no console). The inspection script lists the exe contents and checks that the network and PDF Qt components are not included.

## Older versions

!!! SECURITY WARNING - DO NOT USE LakayShelter v1.3 !!!
Version 1.3 stores seed phrases and private keys UNENCRYPTED in seeds.json.
If you entered real seeds in v1.3, consider them exposed: move your funds to new wallets.
Use v2.0.0 or later. If you ever entered real seeds in v1.3, consider them exposed and move your funds to new wallets.

Older scripts are kept in the [`legacy`](legacy/) folder for history only. Do not use them for real seeds.

## License

[GPL-3.0](LICENSE).

## Contact

Telegram [@Lakay1733](https://t.me/Lakay1733) or [GitHub issues](https://github.com/Lakayy/Lakay-Shelter/issues). To report a security problem, see [SECURITY.md](SECURITY.md).
