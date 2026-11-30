using System;
using System.ComponentModel;
using System.Diagnostics;
using ConnectMonitor.Windows;

namespace ConnectMonitor.App;

/// <summary>
/// Standard UAC elevation for the full trace. The window asks once at start; a refused
/// prompt is not repeated and the app keeps working in the limited (sockets only) mode.
/// </summary>
internal static class Elevation
{
    /// <summary>
    /// True when the token can create a trace session. Group membership is checked too:
    /// an unelevated administrator has the group, but not the rights.
    /// </summary>
    public static bool IsElevated()
    {
        return TokenFacts.Read().CanCreateTraceSession;
    }

    /// <summary>
    /// Relaunches this executable through the shell "runas" verb. Returns true when the new
    /// elevated process took over (the caller must exit); false when the user cancelled or
    /// the system refused, so the caller continues in the limited mode.
    /// </summary>
    public static bool TryRelaunchElevated()
    {
        var path = Environment.ProcessPath;
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        var start = new ProcessStartInfo
        {
            FileName = path,
            UseShellExecute = true,
            Verb = "runas",
            Arguments = "--elevated",
            WorkingDirectory = Environment.CurrentDirectory,
        };

        try
        {
            using var process = Process.Start(start);
            return process != null;
        }
        catch (Win32Exception)
        {
            // The user pressed "No" on the consent prompt: one attempt only, no repeating.
            return false;
        }
    }
}
