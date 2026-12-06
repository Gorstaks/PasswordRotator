# Changelog

## v0.0.3 (2026-12-06)

### Changed - same model as GnyidaAutoRotate
- Replaces the autologon model. Two tasks: `PasswordRotator-Boot` (SYSTEM) blanks the password at startup, before sign-in, then rotates it the moment the account signs in; `PasswordRotator-Logon` rotates at once if it is still blank, then every 10 minutes while signed in. The blank password works for one sign-in per boot. No password is stored (no LSA `DefaultPassword` secret) and there is no autologon.
- The sources are GnyidaAutoRotate's (`RotationPolicy.cs`, `Rotator.cs`, `Scheduler.cs`, `NativeMethods.cs`) with PasswordRotator names: tasks `PasswordRotator-Boot` / `PasswordRotator-Logon`, state in `%ProgramData%\PasswordRotator`, mutex `Global\PasswordRotator.<SID>`.
- First run needs no switch and no reboot: running the exe copies it to `%ProgramFiles%\PasswordRotator`, installs, starts the logon task and waits up to 30 seconds for the first rotation to be confirmed.
- Upgrade from 0.0.2 removes its tasks (`PasswordRotatorStartup`, `PasswordRotator`), its autologon setting and its LSA `DefaultPassword` secret.
- `--rotate` is gone; `--uninstall` now restores a blank password instead of leaving an unknown one.
- WinExe with message boxes for install and uninstall (`--quiet` for exit code only), so the tasks run without a console window.
- `build.ps1` uses `dotnet publish`; the .NET Framework `csc.exe` cannot compile the current C# sources.

## v0.0.2 (2026-10-28)

### Changes
- Updated project to use .NET Framework 4.8
- Updated project structure for standalone distribution
- Added build script (build.ps1)
- Added comprehensive README.md documentation
- Added CHANGELOG.md for version tracking
- Updated namespace from Sentinel.AutoRotate to PasswordRotator

### Technical
- Project file updated for v0.0.2 release
- Output binary renamed to PasswordRotator.exe

## v0.0.1 (Initial Release)

### Features
- Initial implementation with password rotation
- Scheduled task registration
- Autologon management
- LSA secret storage
- UAC policy configuration