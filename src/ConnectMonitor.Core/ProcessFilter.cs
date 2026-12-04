using System;
using System.Collections.Generic;

namespace ConnectMonitor.Core;

/// <summary>
/// Process selection: match by a part of the name or of the executable path, and walk
/// the parent links to find descendants.
///
/// Both operations are pure: they work on one scan and never touch the system, so the
/// same rules can be tested without any process running.
/// </summary>
public static class ProcessFilter
{
    /// <summary>
    /// Pids whose name or executable path contains <paramref name="needle"/>,
    /// case-insensitive. An empty needle selects nothing.
    /// </summary>
    public static IReadOnlySet<int> FindByNeedle(string? needle, IReadOnlyList<ProcessRow> rows)
    {
        var result = new HashSet<int>();
        var text = (needle ?? string.Empty).Trim();
        if (text.Length == 0 || rows == null)
        {
            return result;
        }

        foreach (var row in rows)
        {
            if (Contains(row.Name, text) || (row.ExecutablePath != null && Contains(row.ExecutablePath, text)))
            {
                result.Add(row.Pid);
            }
        }

        return result;
    }

    /// <summary>Parent pid -> child pids, built once from one scan.</summary>
    public static IReadOnlyDictionary<int, List<int>> BuildChildrenMap(IReadOnlyList<ProcessRow> rows)
    {
        var map = new Dictionary<int, List<int>>();
        if (rows == null)
        {
            return map;
        }

        foreach (var row in rows)
        {
            if (!map.TryGetValue(row.ParentPid, out var children))
            {
                children = new List<int>();
                map[row.ParentPid] = children;
            }

            children.Add(row.Pid);
        }

        return map;
    }

    /// <summary>
    /// All descendants of the given pids, iteratively. The visited set guarantees that a
    /// cycle in the parent links (a reused pid can produce one) terminates.
    /// </summary>
    public static IReadOnlySet<int> CollectDescendants(IEnumerable<int> parentPids, IReadOnlyList<ProcessRow> rows)
    {
        var found = new HashSet<int>();
        var map = BuildChildrenMap(rows);
        var visited = new HashSet<int>(parentPids ?? Array.Empty<int>());
        var frontier = new Stack<int>(visited);
        while (frontier.Count > 0)
        {
            var current = frontier.Pop();
            if (!map.TryGetValue(current, out var children))
            {
                continue;
            }

            foreach (var child in children)
            {
                if (!visited.Add(child))
                {
                    continue;
                }

                found.Add(child);
                frontier.Push(child);
            }
        }

        return found;
    }

    /// <summary>Target pids plus descendants when the option is enabled.</summary>
    public static IReadOnlySet<int> BuildTrackedSet(
        IReadOnlySet<int> targetPids,
        IReadOnlyList<ProcessRow> rows,
        bool includeChildren)
    {
        var tracked = new HashSet<int>(targetPids);
        if (!includeChildren)
        {
            return tracked;
        }

        tracked.UnionWith(CollectDescendants(targetPids, rows));
        return tracked;
    }

    /// <summary>
    /// Names of the given pids from one scan, so the window can print a pid with the
    /// executable it belongs to. A pid that the scan no longer sees is left out.
    /// </summary>
    public static IReadOnlyDictionary<int, string> NameMap(IReadOnlyList<ProcessRow> rows, IReadOnlySet<int> pids)
    {
        var names = new Dictionary<int, string>();
        if (rows == null || pids == null)
        {
            return names;
        }

        foreach (var row in rows)
        {
            if (pids.Contains(row.Pid) && !string.IsNullOrEmpty(row.Name))
            {
                names[row.Pid] = row.Name;
            }
        }

        return names;
    }

    /// <summary>Start time as the identity part of a key; a missing time cannot identify an instance.</summary>
    public static bool TryGetKey(ProcessRow row, out ProcessKey key)
    {
        if (row.StartedAt.HasValue)
        {
            key = new ProcessKey(row.Pid, row.StartedAt.Value);
            return true;
        }

        key = default;
        return false;
    }

    private static bool Contains(string? value, string needle)
    {
        return value != null && value.Contains(needle, StringComparison.OrdinalIgnoreCase);
    }
}
