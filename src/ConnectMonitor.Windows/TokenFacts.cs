using System;
using System.Runtime.InteropServices;

namespace ConnectMonitor.Windows;

/// <summary>
/// What the current token can actually do. Group membership alone is not enough: a
/// restricted token can carry an enabled Administrators group with every privilege
/// stripped and a low integrity level, and the system then refuses a trace session.
/// </summary>
public static class TokenFacts
{
    private const uint TokenQuery = 0x0008;
    private const int TokenElevationClass = 20;
    private const int TokenIntegrityLevelClass = 25;

    /// <summary>Token facts used for messages and for the "ask for elevation" decision.</summary>
    public readonly record struct Snapshot(bool Elevated, string IntegrityLevel)
    {
        /// <summary>
        /// True when the token is elevated and is not held at a lowered integrity level.
        /// A restricted token can report elevation while its rights are stripped, and the
        /// system then refuses a trace session; the integrity level is what exposes that.
        /// </summary>
        public bool CanCreateTraceSession => Elevated
            && (string.Equals(IntegrityLevel, "high", StringComparison.Ordinal)
                || string.Equals(IntegrityLevel, "system", StringComparison.Ordinal));
    }

    public static Snapshot Read()
    {
        if (!Native.OpenProcessToken(Native.GetCurrentProcess(), TokenQuery, out var token))
        {
            return new Snapshot(false, "unknown");
        }

        try
        {
            return new Snapshot(ReadElevation(token), ReadIntegrity(token));
        }
        finally
        {
            _ = Native.CloseHandle(token);
        }
    }

    private static bool ReadElevation(IntPtr token)
    {
        var buffer = Marshal.AllocHGlobal(4);
        try
        {
            if (!Native.GetTokenInformation(token, TokenElevationClass, buffer, 4, out _))
            {
                return false;
            }

            return Marshal.ReadInt32(buffer) != 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string ReadIntegrity(IntPtr token)
    {
        if (!Native.GetTokenInformation(token, TokenIntegrityLevelClass, IntPtr.Zero, 0, out var size)
            && Marshal.GetLastWin32Error() != 122)
        {
            return "unknown";
        }

        if (size <= 0)
        {
            return "unknown";
        }

        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!Native.GetTokenInformation(token, TokenIntegrityLevelClass, buffer, size, out _))
            {
                return "unknown";
            }

            var label = Marshal.PtrToStructure<TokenMandatoryLabel>(buffer);
            if (label.Label.Sid == IntPtr.Zero)
            {
                return "unknown";
            }

            var countPointer = Native.GetSidSubAuthorityCount(label.Label.Sid);
            var count = countPointer == IntPtr.Zero ? (byte)0 : Marshal.ReadByte(countPointer);
            if (count == 0)
            {
                return "unknown";
            }

            var ridPointer = Native.GetSidSubAuthority(label.Label.Sid, (uint)(count - 1));
            var rid = ridPointer == IntPtr.Zero ? 0u : (uint)Marshal.ReadInt32(ridPointer);
            return rid switch
            {
                0x0000 => "untrusted",
                0x1000 => "low",
                0x2000 => "medium",
                0x3000 => "high",
                0x4000 => "system",
                _ => "unknown",
            };
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenMandatoryLabel
    {
        public SidAndAttributes Label;
    }

    private static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetTokenInformation(IntPtr token, int informationClass, IntPtr buffer, uint length, out uint returned);

        [DllImport("advapi32.dll")]
        public static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);

        [DllImport("advapi32.dll")]
        public static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr handle);
    }
}
