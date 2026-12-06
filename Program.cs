// =============================================================================
// PasswordRotator (PasswordRotator.exe)
//
// WHAT THIS TOOL DOES
//   Keeps one local Windows account's password unknown to any person. Two scheduled tasks:
//     PasswordRotator-Boot   SYSTEM, at startup: sets the password to blank before anyone signs in, then
//                            rotates it to a random 48-character password the moment the account signs in.
//     PasswordRotator-Logon  the account, at sign-in: rotates at once if the password is still blank (backup
//                            for the boot task), then every 10 minutes while the desktop is signed in.
//   The blank password works for exactly one sign-in per boot. No password is stored. There is no autologon.
//   Same model as GnyidaAutoRotate in Gnyida.
//
// FIRST RUN
//   Run PasswordRotator.exe (no switch) from the desktop of the account to protect and accept the UAC
//   prompt. It copies itself to %ProgramFiles%\PasswordRotator, registers both tasks, blanks the password
//   and starts the logon task, which rotates the password right away. No reboot and no extra switch.
//
// KNOWN CONSEQUENCES (read before enabling)
//   - Each password change is an administrative set, not a password change, because the old password is
//     not known. DPAPI-protected data encrypted under the previous password becomes unreadable: saved
//     browser logins, Credential Manager entries, EFS files and certificate private keys.
//   - Signing in again after sign-out, or unlocking a locked session, needs a password nobody knows. The
//     blank password is only valid again after the next boot.
//   - Services, scheduled tasks and network shares that store this account's password stop working
//     at the next rotation.
//   - A physical attacker or any process running as SYSTEM or administrator can set the password.
//
// MODES
//   (none) / --install   install and start (administrator, from the target account's desktop).
//   --force              with --install: skip the blank-password policy check.
//   --quiet              no message box; result only as the exit code.
//   --boot               SYSTEM boot task.
//   --session            logon task.
//   --uninstall          blank the password, remove the tasks and the 0.0.2 autologon.
// =============================================================================

using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace PasswordRotator;

internal static class Program
{
    private const string Usage =
        "PasswordRotator - keeps a local account password unknown: blank before sign-in, rotated at sign-in and every 10 minutes.\n" +
        "Usage:\n" +
        "  PasswordRotator.exe               Install and start rotation now (administrator, from the account's desktop).\n" +
        "  PasswordRotator.exe --force       Same, skipping the blank-password policy check.\n" +
        "  PasswordRotator.exe --uninstall   Blank the password and remove the tasks.\n" +
        "  --boot / --session                Used by the scheduled tasks.";

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr owner, string text, string caption, uint type);
    private const uint MB_ICONINFORMATION = 0x40, MB_ICONERROR = 0x10;

    private static int Main(string[] args)
    {
        bool force = args.Any(a => a.Equals("--force", StringComparison.OrdinalIgnoreCase));
        bool quiet = args.Any(a => a.Equals("--quiet", StringComparison.OrdinalIgnoreCase));
        bool hosted = args.Any(a => a.Equals("--hosted", StringComparison.OrdinalIgnoreCase));
        string mode = args.FirstOrDefault(a => !a.Equals("--force", StringComparison.OrdinalIgnoreCase) &&
                                               !a.Equals("--quiet", StringComparison.OrdinalIgnoreCase) &&
                                               !a.Equals("--hosted", StringComparison.OrdinalIgnoreCase))?.Trim().ToLowerInvariant() ?? string.Empty;
        try
        {
            switch (mode)
            {
                case "":
                case "--install":
                    if (hosted) return DeployHosted(force);
                    int rc = Deploy(force);
                    if (!quiet) Report(rc);
                    return rc;
                case "--host":
                {
                    // Runs inside the Sentinel service (SYSTEM) and replaces both scheduled tasks. Stops when Sentinel sets
                    // the stop event: --stop-event <name>, default Global\Sentinel.Stop.
                    int si = Array.FindIndex(args, a => a.Equals("--stop-event", StringComparison.OrdinalIgnoreCase));
                    string stopName = si >= 0 && si + 1 < args.Length ? args[si + 1] : @"Global\Sentinel.Stop";
                    using (var stop = new EventWaitHandle(false, EventResetMode.ManualReset, stopName))
                        return Rotator.RunHost(stop);
                }
                case "--boot":
                    return Rotator.RunBoot();
                case "--session":
                    return Rotator.RunSession();
                case "--uninstall":
                    int u = Rotator.Uninstall();
                    if (!quiet)
                        MessageBoxW(IntPtr.Zero, u == 0 ? "PasswordRotator removed. The account password is blank." :
                            "Uninstall could not restore a blank password; the boot task was kept so the next boot retries. See " + LogFile + ".",
                            "PasswordRotator", u == 0 ? MB_ICONINFORMATION : MB_ICONERROR);
                    return u;
                default:
                    if (!quiet) MessageBoxW(IntPtr.Zero, Usage, "PasswordRotator", MB_ICONINFORMATION);
                    return 2;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException || ex is IOException || ex is UnauthorizedAccessException || ex is System.ComponentModel.Win32Exception || ex is TimeoutException)
        {
            Rotator.Log("ERROR (" + (mode.Length == 0 ? "install" : mode) + "): " + ex.Message);
            if (!quiet && (mode == "" || mode == "--install" || mode == "--uninstall"))
                MessageBoxW(IntPtr.Zero, ex.Message + "\n\nSee " + LogFile + ".", "PasswordRotator", MB_ICONERROR);
            return 1;
        }
    }

    private static string LogFile => Path.Combine(Rotator.StateDirectory, "events.log");

    /// <summary>
    /// Copies this exe to %ProgramFiles%\PasswordRotator (administrator-only, so the SYSTEM boot task cannot be
    /// hijacked), then installs from there. Running the installed copy again reinstalls in place.
    /// </summary>
    private static int Deploy(bool force)
    {
        string installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PasswordRotator");
        string installed = Path.Combine(installDir, "PasswordRotator.exe");
        string self = Path.GetFullPath(Process.GetCurrentProcess().MainModule.FileName);

        if (!string.Equals(self, Path.GetFullPath(installed), StringComparison.OrdinalIgnoreCase))
        {
            // An earlier copy may be running from the tasks; stop it so the file can be replaced.
            if (Scheduler.Exists(Scheduler.LogonTask)) Scheduler.End(Scheduler.LogonTask);
            if (Scheduler.Exists(Scheduler.BootTask)) Scheduler.End(Scheduler.BootTask);
            Directory.CreateDirectory(installDir);
            for (int attempt = 1; ; attempt++)
            {
                try { File.Copy(self, installed, overwrite: true); break; }
                catch (IOException) when (attempt < 20) { Thread.Sleep(500); }
            }
            Rotator.Log("Copied " + self + " to " + installed + ".");
        }

        int rc = Rotator.Install(force, installed);
        if (rc != 0) return rc;

        // Install started the logon task, which rotates the blank password at once. Confirm it.
        var wait = Stopwatch.StartNew();
        while (wait.Elapsed < TimeSpan.FromSeconds(30))
        {
            RotatorState? state = Rotator.LoadState();
            if (state != null && !RotationPolicy.StillBlank(state)) return 0;
            Thread.Sleep(250);
        }
        Rotator.Log("Installed, but the first rotation was not confirmed within 30 seconds.");
        return NotConfirmed;
    }

    /// <summary>
    /// Install for Sentinel: no copy to Program Files\PasswordRotator and no scheduled tasks. Sentinel runs this
    /// exe from its own (administrator-only) folder as a SYSTEM child with --host, which blanks the password at
    /// boot and rotates it from sign-in on. An earlier standalone install (tasks and its folder) is removed.
    /// </summary>
    private static int DeployHosted(bool force)
    {
        string self = Path.GetFullPath(Process.GetCurrentProcess().MainModule.FileName);
        int rc = Rotator.Install(force, self, hosted: true);
        if (rc != 0) return rc;

        string oldDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PasswordRotator");
        if (Directory.Exists(oldDir) && !string.Equals(Path.GetDirectoryName(self), oldDir, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                foreach (string f in Directory.GetFiles(oldDir, "*", SearchOption.AllDirectories))
                    File.SetAttributes(f, FileAttributes.Normal);
                Directory.Delete(oldDir, true);
                Rotator.Log("Removed the standalone copy in " + oldDir + ".");
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                Rotator.Log("Could not remove " + oldDir + ": " + ex.Message);
            }
        }
        return 0;
    }

    private const int NotConfirmed = 3;

    private static void Report(int rc)
    {
        if (rc == NotConfirmed)
            MessageBoxW(IntPtr.Zero,
                "PasswordRotator is installed, but the first rotation was not confirmed within 30 seconds. " +
                "The password may still be blank. See " + LogFile + ".",
                "PasswordRotator", MB_ICONERROR);
        else if (rc == 0)
            MessageBoxW(IntPtr.Zero,
                "PasswordRotator is installed and the password has been rotated.\n\n" +
                "From now on the password is blank before sign-in, changes to a random value the moment you sign in, " +
                "and changes again every 10 minutes. Signing in again needs a restart.",
                "PasswordRotator", MB_ICONINFORMATION);
        else
            MessageBoxW(IntPtr.Zero, "PasswordRotator was not installed. See " + LogFile + ".", "PasswordRotator", MB_ICONERROR);
    }
}
