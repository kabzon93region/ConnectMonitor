using System;
using System.Collections.Generic;
using System.Globalization;
using ConnectMonitor.Windows;

namespace ConnectMonitor.Checks;

/// <summary>
/// Lists the trace sessions this app owns and, with <c>--clean</c>, stops the ones nobody
/// consumes. A window killed without a stop leaves its session running: the session keeps
/// collecting every AFD and DNS event, its buffers fill, and the system then drops the events of
/// the newer sessions too, so a live window shows nothing but losses.
/// </summary>
internal static class SessionsCheck
{
    private const string Prefix = "connectmonitor";
    private const byte InformationalLevel = 4;

    public static int Run(string[] args)
    {
        var clean = Array.Exists(args, argument => string.Equals(argument, "--clean", StringComparison.OrdinalIgnoreCase));
        using var log = new CheckLog("sessions");
        var token = TokenFacts.Read();
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "start: trace sessions of prefix '{0}', clean={1}, elevated={2}, integrity={3}, log={4}",
            Prefix,
            clean ? "yes" : "no",
            token.Elevated ? "yes" : "no",
            token.IntegrityLevel,
            log.Path));

        // The list of running sessions comes from the trace controller: a lowered or restricted
        // token asks for it and is refused, which must not look like "no sessions".
        if (!token.CanCreateTraceSession)
        {
            log.Warn("listing the running sessions needs an elevated token with high integrity; run this check elevated");
            log.Finish("no access");
            return 2;
        }

        var session = new EtwSession(
            EtwSession.CreateUniqueName(Prefix),
            new[] { EtwProviderSubscription.Create(EtwSession.AfdProviderGuid, InformationalLevel) });
        try
        {
            log.Section("1/3: sessions before");
            var before = List(session, log);
            if (before == null)
            {
                return Unreadable(log);
            }

            if (before.Count == 0)
            {
                log.Info("no session of this app is running");
            }

            if (!clean)
            {
                log.Finish("listed " + before.Count.ToString(CultureInfo.InvariantCulture) + " session(s)");
                return 0;
            }

            log.Section("2/3: stop the sessions nobody consumes");
            var removed = session.RemoveStaleSessions();
            log.Info(string.Format(CultureInfo.InvariantCulture, "removed {0} stale session(s)", removed));

            log.Section("3/3: sessions after");
            var left = List(session, log);
            if (left == null)
            {
                return Unreadable(log);
            }

            var leftStale = 0;
            foreach (var name in left)
            {
                if (session.IsStale(name))
                {
                    leftStale++;
                }
            }

            log.Check(
                "no session without its owner is left running",
                leftStale == 0,
                leftStale == 0
                    ? "before=" + before.Count.ToString(CultureInfo.InvariantCulture) + ", removed=" + removed.ToString(CultureInfo.InvariantCulture)
                    : "left=" + leftStale.ToString(CultureInfo.InvariantCulture));

            var passed = leftStale == 0;
            log.Finish(passed ? "pass" : "mismatch");
            return passed ? 0 : 1;
        }
        finally
        {
            session.Dispose();
        }
    }

    /// <summary>
    /// Lists the sessions of this app. A null result means the list could not be read as a whole:
    /// an empty list must never stand for "the enumeration failed".
    /// </summary>
    private static List<string>? List(EtwSession session, CheckLog log)
    {
        var names = new List<string>();
        var running = EtwSession.RunningSessions();
        if (!EtwSession.LastEnumerateComplete)
        {
            log.Info(string.Format(
                CultureInfo.InvariantCulture,
                "enumeration: code={0}, sessions={1}, complete=no",
                EtwSession.LastEnumerateCode,
                EtwSession.LastEnumerateCount));
            return null;
        }

        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "enumeration: code={0}, sessions={1}, complete=yes",
            EtwSession.LastEnumerateCode,
            EtwSession.LastEnumerateCount));

        foreach (var name in running)
        {
            if (!session.Owns(name))
            {
                continue;
            }

            names.Add(name);
            var owner = EtwSession.OwnerPidOf(name);
            var created = EtwSession.TrySessionCreatedAt(name, out var at)
                ? at.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "Z"
                : "unknown";
            log.Info(string.Format(
                CultureInfo.InvariantCulture,
                "session {0}: owner pid={1}, alive={2}, created={3}, stale={4}",
                name,
                owner,
                owner > 0 && EtwSession.IsOwnerProcessAlive(owner) ? "yes" : "no",
                created,
                session.IsStale(name) ? "yes" : "no"));
        }

        return names;
    }

    private static int Unreadable(CheckLog log)
    {
        log.Warn("the session list is not readable as a whole; a result built on it would be a guess");
        log.Finish("no access");
        return 2;
    }
}
