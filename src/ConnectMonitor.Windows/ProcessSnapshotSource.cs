using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;

namespace ConnectMonitor.Windows;

/// <summary>
/// Process scan through the Tool Help snapshot. Name and parent come from the snapshot
/// itself; the executable path and creation time are read per process when access allows,
/// and stay null otherwise. A missing path or time is reported as unknown, never guessed.
/// </summary>
public sealed class ProcessSnapshotSource : IProcessSnapshotSource
{
    private const uint Th32csSnapProcess = 0x00000002;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int ErrorNoMoreFiles = 18;

    public Task<IReadOnlyList<ProcessRow>> ReadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.Run(Read, cancellationToken);
    }

    /// <summary>Reads one scan. Runs on the caller's thread; the caller decides about timeouts.</summary>
    public static IReadOnlyList<ProcessRow> Read()
    {
        var snapshot = Native.CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1))
        {
            var code = Marshal.GetLastWin32Error();
            throw new SnapshotSourceException("process scan failed: CreateToolhelp32Snapshot returned " + code, code);
        }

        var rowSize = Marshal.SizeOf<ProcessEntry32W>();
        var buffer = Marshal.AllocHGlobal(rowSize);
        try
        {
            // The API reads dwSize first; the rest of the structure may stay zeroed.
            Marshal.WriteInt32(buffer, rowSize);
            var rows = new List<ProcessRow>(256);
            if (!Native.Process32FirstW(snapshot, buffer))
            {
                var code = Marshal.GetLastWin32Error();
                if (code != ErrorNoMoreFiles)
                {
                    // An empty scan is a valid answer; a failed scan is not.
                    throw new SnapshotSourceException("process scan failed: Process32First returned " + code, code);
                }

                return rows;
            }

            var processIdOffset = Marshal.OffsetOf<ProcessEntry32W>(nameof(ProcessEntry32W.ProcessId)).ToInt32();
            var parentIdOffset = Marshal.OffsetOf<ProcessEntry32W>(nameof(ProcessEntry32W.ParentProcessId)).ToInt32();
            var exeNameOffset = Marshal.OffsetOf<ProcessEntry32W>(nameof(ProcessEntry32W.ExeFile)).ToInt32();
            do
            {
                var pid = Marshal.ReadInt32(buffer, processIdOffset);
                var parentPid = Marshal.ReadInt32(buffer, parentIdOffset);
                var name = Marshal.PtrToStringUni(IntPtr.Add(buffer, exeNameOffset)) ?? string.Empty;
                rows.Add(BuildRow(pid, parentPid, name));
            }
            while (Native.Process32NextW(snapshot, buffer));

            return rows;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            _ = Native.CloseHandle(snapshot);
        }
    }

    private static ProcessRow BuildRow(int pid, int parentPid, string name)
    {
        string? path = null;
        DateTimeOffset? startedAt = null;
        var handle = Native.OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle != IntPtr.Zero)
        {
            try
            {
                path = ReadImagePath(handle);
                startedAt = ReadCreationTime(handle);
            }
            finally
            {
                _ = Native.CloseHandle(handle);
            }
        }

        return new ProcessRow(pid, parentPid, name, path, startedAt);
    }

    private static string? ReadImagePath(IntPtr handle)
    {
        var buffer = new char[1024];
        var size = (uint)buffer.Length;
        if (!Native.QueryFullProcessImageNameW(handle, 0, buffer, ref size))
        {
            return null;
        }

        // The reported size includes the terminating null, which must not become part of the
        // path: a path with a trailing '\0' compares unequal to the same path without it.
        var length = (int)Math.Min(size, (uint)buffer.Length);
        while (length > 0 && buffer[length - 1] == '\0')
        {
            length--;
        }

        return new string(buffer, 0, length);
    }

    private static DateTimeOffset? ReadCreationTime(IntPtr handle)
    {
        if (!Native.GetProcessTimes(handle, out var creation, out _, out _, out _))
        {
            return null;
        }

        var ticks = ((long)creation.HighDateTime << 32) | creation.LowDateTime;
        if (ticks <= 0)
        {
            return null;
        }

        try
        {
            return new DateTimeOffset(DateTime.FromFileTimeUtc(ticks), TimeSpan.Zero);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint LowDateTime;
        public uint HighDateTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32W
    {
        public uint Size;
        public uint Usage;
        public int ProcessId;
        public IntPtr DefaultHeapId;
        public uint ModuleId;
        public uint Threads;
        public int ParentProcessId;
        public int PriClassBase;
        public uint Flags;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string ExeFile;
    }

    private static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

        [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool Process32FirstW(IntPtr snapshot, IntPtr entry);

        [DllImport("kernel32.dll", EntryPoint = "Process32NextW", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool Process32NextW(IntPtr snapshot, IntPtr entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

        // CharSet.Unicode is required: with the default ANSI marshalling the UTF-16 text the
        // function writes came back as interleaved bytes and the path was unusable.
        [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, [Out] char[] name, ref uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetProcessTimes(IntPtr process, out FileTime creation, out FileTime exit, out FileTime kernel, out FileTime user);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr handle);
    }
}
