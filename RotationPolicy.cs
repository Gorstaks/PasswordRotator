// Pure decision logic for the rotation loop and password generation.
// No Windows calls here, so the rules can be checked without a desktop session.

using System;
using System.Globalization;
using System.Runtime.Serialization;
using System.Security.Cryptography;

namespace PasswordRotator;

/// <summary>
/// Non-secret installation state, stored as JSON in the protected state directory.
/// Uses DataContractJsonSerializer, which ships with .NET Framework 4.8. System.Text.Json does not
/// load on this target runtime and crashed the installer during its first save.
/// </summary>
[DataContract]
internal sealed class RotatorState
{
    [DataMember] public bool Installed { get; set; }
    [DataMember] public bool RotationEnabled { get; set; }
    [DataMember] public string Account { get; set; } = string.Empty;
    [DataMember] public string Sid { get; set; } = string.Empty;

    /// <summary>ISO-8601 UTC instant of the boot that the last boot reset belongs to.</summary>
    [DataMember] public string BootUtc { get; set; } = string.Empty;

    /// <summary>True once the blank reset for the current boot succeeded.</summary>
    [DataMember] public bool ResetSucceeded { get; set; }

    /// <summary>ISO-8601 UTC instant when the last boot reset succeeded.</summary>
    [DataMember] public string ResetUtc { get; set; } = string.Empty;

    /// <summary>
    /// ISO-8601 UTC instant of the last rotation since the current boot reset; empty while the password is
    /// still the blank one from that reset. The first rotation happens as soon as the account signs in.
    /// Absent (null) in state files written by earlier releases, which means the same as empty.
    /// </summary>
    [DataMember] public string? RotatedUtc { get; set; } = string.Empty;

    /// <summary>
    /// True when install lowered the local minimum password length so a blank password is
    /// accepted. Only an install of this tool lowers it, and uninstall puts the original back.
    /// </summary>
    [DataMember] public bool PolicyAdjusted { get; set; }

    /// <summary>The minimum password length in effect before install lowered it.</summary>
    [DataMember] public uint OriginalMinPasswordLength { get; set; }
}

internal enum RotationAction
{
    /// <summary>Installation is missing, disabled, or this session is not the target desktop.</summary>
    Stop,

    /// <summary>The boot reset has not succeeded for the current boot yet.</summary>
    WaitingForReset,

    /// <summary>Another process rotated the password; restart the ten-minute timer from that rotation.</summary>
    StartTimer,

    /// <summary>Timer running; the interval has not elapsed.</summary>
    Waiting,

    /// <summary>Set a new random password: the first one right after sign-in, then every interval.</summary>
    Rotate,
}

/// <summary>What the SYSTEM boot task does while it waits for the target account to sign in.</summary>
internal enum LogonAction
{
    /// <summary>Installation missing or disabled, or no valid boot reset for this boot. Exit.</summary>
    Stop,

    /// <summary>The account has not signed in yet; keep watching.</summary>
    WaitForSignIn,

    /// <summary>The account just signed in with the blank password; rotate now.</summary>
    Rotate,

    /// <summary>The first rotation for this boot is already done (by this task or the session worker). Exit.</summary>
    Done,
}

internal static class RotationPolicy
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(10);

    // Boot instants computed from tick counts can differ by a few seconds between calls.
    private static readonly TimeSpan BootTolerance = TimeSpan.FromMinutes(2);

    /// <summary>True while the password is still the blank one set by the current boot reset.</summary>
    public static bool StillBlank(RotatorState state)
    {
        return string.IsNullOrEmpty(state.RotatedUtc);
    }

    /// <summary>Session worker (runs in the target account's desktop session).</summary>
    public static RotationAction Decide(RotatorState? state, bool sessionMatches, DateTime currentBootUtc, string? timerToken, TimeSpan elapsed)
    {
        if (state is null || !state.Installed || !state.RotationEnabled || !sessionMatches)
            return RotationAction.Stop;
        if (!state.ResetSucceeded || !IsSameBoot(state.BootUtc, currentBootUtc))
            return RotationAction.WaitingForReset;
        // The account is signed in and the password is still blank: rotate immediately, not after ten minutes.
        if (StillBlank(state))
            return RotationAction.Rotate;
        if (!string.Equals(timerToken, state.RotatedUtc, StringComparison.Ordinal))
            return RotationAction.StartTimer;
        if (elapsed < Interval)
            return RotationAction.Waiting;
        return RotationAction.Rotate;
    }

    /// <summary>SYSTEM boot task, after the blank reset: rotate the moment the target account signs in.</summary>
    public static LogonAction DecideAtSignIn(RotatorState? state, DateTime currentBootUtc, bool targetSignedIn)
    {
        if (state is null || !state.Installed || !state.RotationEnabled)
            return LogonAction.Stop;
        if (!state.ResetSucceeded || !IsSameBoot(state.BootUtc, currentBootUtc))
            return LogonAction.Stop;
        if (!StillBlank(state))
            return LogonAction.Done;
        if (!targetSignedIn)
            return LogonAction.WaitForSignIn;
        return LogonAction.Rotate;
    }

    public static bool IsSameBoot(string storedUtc, DateTime currentBootUtc)
    {
        if (string.IsNullOrEmpty(storedUtc)) return false;
        if (!DateTime.TryParse(storedUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime stored))
            return false;
        return Math.Abs((stored.ToUniversalTime() - currentBootUtc.ToUniversalTime()).TotalSeconds) < BootTolerance.TotalSeconds;
    }

    /// <summary>A 48-character password with 256 bits of randomness, always nonempty.</summary>
    public static string NewRandomPassword()
    {
        byte[] bytes = new byte[32];
        try
        {
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            return "Aa1!" + Convert.ToBase64String(bytes);
        }
        finally
        {
            Array.Clear(bytes, 0, bytes.Length);
        }
    }
}
