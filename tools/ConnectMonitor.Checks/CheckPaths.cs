using System;
using System.Collections.Generic;
using System.IO;

namespace ConnectMonitor.Checks;

/// <summary>
/// Chooses a directory the check can really write to. A temporary directory is not always
/// writable: %TEMP% can point at a shared root where creating a subdirectory is denied, and
/// then a check would die while opening its log instead of doing its work. Candidates are
/// tried in order and the first one that accepts a probe file wins; when none does, the
/// check keeps running and writes to the console only.
/// </summary>
internal static class CheckPaths
{
    private const string Folder = "connectmonitor-checks";

    private static readonly object Sync = new();
    private static string? _resolved;
    private static string? _note;

    /// <summary>Writable directory for check output, or null when only the console works.</summary>
    public static string? Directory
    {
        get
        {
            lock (Sync)
            {
                if (_resolved != null || _note != null)
                {
                    return _resolved;
                }

                var candidates = new List<string>();
                var temp = Path.GetTempPath();
                candidates.Add(Path.Combine(temp, Folder));
                var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrEmpty(local))
                {
                    candidates.Add(Path.Combine(local, "ConnectMonitor", "logs", Folder));
                }

                var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrEmpty(profile))
                {
                    candidates.Add(Path.Combine(profile, ".connectmonitor", "logs", Folder));
                }

                var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrEmpty(common))
                {
                    candidates.Add(Path.Combine(common, "ConnectMonitor", "logs", Folder));
                }

                var reasons = new List<string>();
                foreach (var candidate in candidates)
                {
                    if (TryPrepare(candidate, out var reason))
                    {
                        _resolved = candidate;
                        _note = string.Equals(candidate, candidates[0], StringComparison.OrdinalIgnoreCase)
                            ? null
                            : "the temporary directory is not writable, logs go to " + candidate + " (" + reasons[0] + ")";
                        return _resolved;
                    }

                    reasons.Add(candidate + ": " + reason);
                }

                _note = "no writable log directory, logs go to the console only: " + string.Join("; ", reasons);
                return null;
            }
        }
    }

    /// <summary>Why the first candidate was refused, when a fallback was used.</summary>
    public static string? Note
    {
        get
        {
            lock (Sync)
            {
                _ = Directory;
                return _note;
            }
        }
    }

    private static bool TryPrepare(string directory, out string reason)
    {
        reason = string.Empty;
        try
        {
            System.IO.Directory.CreateDirectory(directory);
            var probe = Path.Combine(directory, "probe-" + Guid.NewGuid().ToString("N") + ".tmp");
            File.WriteAllText(probe, "probe");
            File.Delete(probe);
            return true;
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException or NotSupportedException or ArgumentException)
        {
            reason = exception.GetType().Name + ": " + exception.Message;
            return false;
        }
    }
}
