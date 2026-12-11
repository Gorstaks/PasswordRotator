# PasswordRotator

A Windows utility that keeps a local account's password unknown to any person. The account signs in with a blank password once per boot; the password changes to a random value the moment it signs in, then every 10 minutes.

## How it works

Two scheduled tasks:

| Task | Runs as | What it does |
|---|---|---|
| `PasswordRotator-Boot` | SYSTEM, at startup | Sets the password to blank before anyone signs in. Then watches the Windows sessions (every 200 ms) and sets a random 48-character password the moment the account signs in. |
| `PasswordRotator-Logon` | the account, at sign-in | Rotates at once if the password is still blank (backup for the boot task), then every 10 minutes while the desktop is signed in. |

The blank password works for exactly one sign-in per boot. No password is stored anywhere and there is no autologon. This is the same model as `GnyidaAutoRotate` in Gnyida.

## Installation

Run `PasswordRotator.exe` from the desktop of the account to protect and accept the UAC prompt. No switch, no reboot. It:

1. copies itself to `%ProgramFiles%\PasswordRotator` (writable only by administrators, because the boot task runs it as SYSTEM),
2. lowers the local minimum password length to 0 if needed (uninstall restores it),
3. blanks the password and registers both tasks,
4. starts the logon task, which rotates the password right away, and confirms the rotation.

An installation of 0.0.2 (autologon model) is removed during install: its tasks, its autologon setting and its LSA `DefaultPassword` secret.

## Usage

```
PasswordRotator.exe               Install and start rotation now
PasswordRotator.exe --force       Same, skipping the blank-password policy check
PasswordRotator.exe --uninstall   Blank the password, then remove the tasks
--quiet                           No message box; result as exit code (0 ok, 1 failed, 3 installed but first rotation not confirmed)
--boot / --session                Used by the scheduled tasks
```

State and log: `%ProgramData%\PasswordRotator` (`state.json`, `events.log`). The log never contains a password.

## Consequences (read before installing)

- From boot until the first sign-in, anyone at the keyboard can sign in to this account without a password.
- Signing in again after sign-out, or unlocking a locked session, needs a password nobody knows. Restart to get the blank password back.
- Each change is an administrative password set. DPAPI-protected data under the previous password (saved browser logins, Credential Manager, EFS files, certificate private keys) can become unreadable.
- Services, scheduled tasks and network shares that store this account's password stop working.
- Any process running as SYSTEM or administrator can set the password. This does not defend against them.

## Building

```powershell
.\build.ps1
```

Needs the .NET SDK. Output: `releases\0.0.3\PasswordRotator.exe`.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Release and build dependencies

- **Dependencies:** Windows, PowerShell, and the .NET Framework 4.8 compiler (`csc.exe`); no third-party packages are used.
- **Version:** update the version string in `build.ps1` and keep it in `MAJOR.MINOR.PATCH` form.
- **Build:** run `./build.ps1` in PowerShell from the repository root; it writes `releases\<version>\PasswordRotator.exe`.
- **Publish manually:** authenticate `gh` with `gh auth login`, then run `gh release create v<VERSION> releases\<VERSION>\PasswordRotator.exe --title "PasswordRotator <VERSION>" --generate-notes`; alternatively create the tag/release in GitHub and upload the executable. Pushing code does not build or publish a release.
