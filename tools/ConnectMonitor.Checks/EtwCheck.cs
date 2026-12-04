using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Principal;
using System.Threading;
using ConnectMonitor.Core;
using ConnectMonitor.Windows;

namespace ConnectMonitor.Checks;

/// <summary>
/// Headless proof that the live ETW path really reads the fields the monitor needs.
///
/// The check starts the same kind of real-time session the window uses, asks a child
/// process of this executable to open one loopback TCP connection and to resolve one
/// system DNS name, and then verifies the observations: AFD socket creation names that
/// child, the connect event carries the loopback address and port with a success status,
/// the DNS query names the same process and the answer carries an address.
///
/// Exit codes: 0 all checks passed, 1 a field did not match, 2 no trace session or rights.
/// </summary>
internal static class EtwCheck
{
    private const string DnsName = "www.example.com";
    private const int CollectMilliseconds = 5000;
    private const int SettleMilliseconds = 1000;
    private const int AcceptTimeoutMilliseconds = 10000;
    private const byte InformationalLevel = 4;
    private const string ElevatedMarker = "--elevated";
    private const string LogPathMarker = "--log-path";
    private static readonly TimeSpan ElevatedRunTimeout = TimeSpan.FromMinutes(5);

    public static int Run(string[] args)
    {
        using var log = new CheckLog("etw", ReadOption(args, LogPathMarker));
        var token = TokenFacts.Read();
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "start: etw check, pid={0}, admin={1}, elevated={2}, integrity={3}, os={4}, log={5}",
            Environment.ProcessId,
            IsAdministrator() ? "yes" : "no",
            token.Elevated ? "yes" : "no",
            token.IntegrityLevel,
            Environment.OSVersion.VersionString,
            log.Path));

        // A console can report membership of the Administrators group while the token is
        // held at a lowered integrity level; the system then refuses a trace session. Asking
        // Windows for elevation once creates a fresh token, so the check works from any
        // console instead of demanding one specific window.
        if (!token.CanCreateTraceSession && !HasMarker(args, ElevatedMarker))
        {
            log.Info("this token cannot create a trace session: asking Windows for elevation once");
            if (TryRelaunchElevated(log, out var childExit))
            {
                log.Info("elevated run finished with code " + childExit.ToString(CultureInfo.InvariantCulture));
                log.Finish(childExit == 0 ? "OK (elevated run)" : "FAIL (elevated run)");
                return childExit;
            }

            log.Warn("elevation was not granted; the check continues with the current token");
        }

        log.Section("stage 1/6: structure layout");
        var layoutProblems = EtwSession.CheckLayout();
        foreach (var problem in layoutProblems)
        {
            log.Error("structure layout: " + problem);
        }

        if (layoutProblems.Length > 0)
        {
            log.Finish("FAIL - unsupported structure layout");
            return 2;
        }

        log.Info("structure layout matches the x64 headers");

        log.Section("stage 2/6: sessions");
        var primaryName = EtwSession.CreateUniqueName("ConnectMonitorCheck");
        var foreignName = EtwSession.CreateUniqueName("ConnectMonitorCheckForeign");
        var observations = new List<EtwObservation>();
        var gate = new object();
        using var session = new EtwSession(primaryName, new[]
        {
            EtwProviderSubscription.Create(EtwSession.AfdProviderGuid, InformationalLevel),
            EtwProviderSubscription.Create(EtwSession.DnsClientProviderGuid, InformationalLevel),
        });
        session.Observation += observation =>
        {
            lock (gate)
            {
                observations.Add(observation);
            }
        };
        session.Faulted += exception => log.Error(string.Format(
            CultureInfo.InvariantCulture,
            "trace fault: {0} (code {1})",
            exception.Message,
            exception.Code));

        if (EtwSession.SessionExists(primaryName))
        {
            log.Error("a session with the generated name already exists: " + primaryName);
            log.Finish("FAIL - session name collision");
            return 1;
        }

        try
        {
            session.Start();
        }
        catch (EtwSourceException exception)
        {
            log.Error(string.Format(
                CultureInfo.InvariantCulture,
                "trace unavailable: {0} (code {1})",
                exception.Message,
                exception.Code));
            if (exception.Code == 5)
            {
                // Group membership is not rights: say what the token really is, so the next
                // attempt is made in the owner's own administrator console instead of guessing.
                log.Error(string.Format(
                    CultureInfo.InvariantCulture,
                    "StartTrace was denied: this process has elevated={0}, integrity={1}; "
                        + "run this check from your own administrator console (Start menu -> Terminal (Admin))",
                    token.Elevated ? "yes" : "no",
                    token.IntegrityLevel));
            }

            log.Finish("FAIL - no trace session");
            return 2;
        }

        log.Info("session started: " + primaryName);

        using var foreign = new EtwSession(foreignName, new[]
        {
            EtwProviderSubscription.Create(EtwSession.AfdProviderGuid, InformationalLevel),
        });
        var foreignStarted = false;
        try
        {
            foreign.Start();
            foreignStarted = true;
            log.Info("second session started: " + foreignName);
        }
        catch (EtwSourceException exception)
        {
            log.Warn(string.Format(
                CultureInfo.InvariantCulture,
                "second session did not start: {0} (code {1})",
                exception.Message,
                exception.Code));
        }

        Thread.Sleep(SettleMilliseconds);

        log.Section("stage 3/6: traffic");
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var listenerPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        log.Info("loopback listener: 127.0.0.1:" + listenerPort.ToString(CultureInfo.InvariantCulture));

        Process? child = null;
        var childDnsAnswers = 0;
        try
        {
            child = StartChild(listenerPort);
            log.Info(string.Format(
                CultureInfo.InvariantCulture,
                "child started: pid={0}, dns name={1}",
                child.Id,
                DnsName));

            var accept = listener.AcceptTcpClientAsync();
            if (!accept.Wait(AcceptTimeoutMilliseconds))
            {
                log.Warn("the child connection did not arrive within " + AcceptTimeoutMilliseconds.ToString(CultureInfo.InvariantCulture) + " ms");
            }
            else
            {
                accept.Result.Dispose();
                log.Info("loopback connection accepted");
            }

            log.Section("stage 4/6: collecting events");
            var deadline = Environment.TickCount64 + CollectMilliseconds;
            while (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(100);
            }

            childDnsAnswers = WaitForChild(child, log);
        }
        finally
        {
            listener.Stop();
        }

        log.Section("stage 5/6: stop");
        var lostBeforeStop = session.ReadLostStatistics();
        if (lostBeforeStop == null)
        {
            log.Warn("lost counters are not available (not measured, not zero)");
        }
        else
        {
            log.Info(string.Format(
                CultureInfo.InvariantCulture,
                "lost counters: session events lost={0}, real-time buffers lost={1}, consumer events lost={2}",
                lostBeforeStop.SessionEventsLost,
                lostBeforeStop.SessionRealTimeBuffersLost,
                lostBeforeStop.ConsumerEventsLost));
        }

        var stopwatch = Stopwatch.StartNew();
        var stopCode = session.Stop(TimeSpan.FromSeconds(5));
        stopwatch.Stop();
        log.Info(string.Format(CultureInfo.InvariantCulture, "primary session stopped in {0:0.00} s, code={1}", stopwatch.Elapsed.TotalSeconds, stopCode));

        log.Section("stage 6/6: verdict");
        EtwObservation[] snapshot;
        lock (gate)
        {
            snapshot = observations.ToArray();
        }

        LogHistogram(snapshot, log);
        LogSamples(snapshot, log);

        var childPid = child?.Id ?? -1;
        var checks = new List<bool>();

        var creates = snapshot
            .Where(item => item.Kind == EtwObservationKind.SocketCreated && item.OwnerProcessId == childPid)
            .ToList();
        checks.Add(creates.Count > 0);
        log.Check(
            "AFD socket creation names the test process",
            creates.Count > 0,
            string.Format(CultureInfo.InvariantCulture, "pid={0}, events={1}", childPid, creates.Count));

        var connects = snapshot
            .Where(item => item.Kind == EtwObservationKind.ConnectAttempt && item.HeaderProcessId == childPid)
            .ToList();
        var loopback = connects
            .Where(item => SockaddrParser.TryParse(item.Address, out var endpoint)
                && endpoint.Port == listenerPort
                && IPAddress.IsLoopback(endpoint.Address))
            .ToList();
        checks.Add(loopback.Count > 0);
        log.Check(
            "AFD connect event has loopback address and listener port",
            loopback.Count > 0,
            string.Format(
                CultureInfo.InvariantCulture,
                "pid={0}, connects={1}, matching={2}, first raw={3}",
                childPid,
                connects.Count,
                loopback.Count,
                connects.Count == 0 ? "none" : Hex(connects[0].Address)));

        var success = loopback.Where(item => item.Status == 0).ToList();
        checks.Add(success.Count > 0);
        log.Check(
            "AFD connect event carries a success status",
            success.Count > 0,
            string.Format(
                CultureInfo.InvariantCulture,
                "statuses={0}",
                loopback.Count == 0 ? "none" : string.Join(",", loopback.Select(item => item.Status?.ToString(CultureInfo.InvariantCulture) ?? "absent"))));

        var queries = snapshot
            .Where(item => item.Kind == EtwObservationKind.DnsQuery && item.HeaderProcessId == childPid)
            .ToList();
        var named = queries.Where(item => NameMatches(item.QueryName, DnsName)).ToList();
        checks.Add(named.Count > 0);
        log.Check(
            "DNS query event names the test process and the name it asked for",
            named.Count > 0,
            string.Format(
                CultureInfo.InvariantCulture,
                "pid={0}, queries={1}, matching={2}, first name={3}",
                childPid,
                queries.Count,
                named.Count,
                queries.Count == 0 ? "none" : queries[0].QueryName ?? "absent"));

        // Only answers that carry the requested name prove anything about this query:
        // other names of the same process are unrelated traffic, and an answer without
        // the name cannot be attributed. The status decides whether an empty result
        // field is a failure of the parser or an environment without an answer.
        var answers = snapshot
            .Where(item => item.Kind == EtwObservationKind.DnsResponse && item.HeaderProcessId == childPid)
            .ToList();
        var namedAnswers = answers.Where(item => NameMatches(item.QueryName, DnsName)).ToList();
        var successfulAnswers = namedAnswers.Where(item => item.Status == 0).ToList();
        var withAddress = successfulAnswers.Where(item => HasIpv4(item.QueryResults)).ToList();
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "answers for the test process: {0}, with the requested name: {1}, successful: {2}; first: {3}",
            answers.Count,
            namedAnswers.Count,
            successfulAnswers.Count,
            answers.Count == 0 ? "none" : DescribeAnswer(answers[0])));
        if (successfulAnswers.Count > 0)
        {
            // A successful answer without an address is a parser failure, not an environment fact.
            checks.Add(withAddress.Count > 0);
            log.Check(
                "DNS answer event carries an address",
                withAddress.Count > 0,
                string.Format(
                    CultureInfo.InvariantCulture,
                    "successful answers={0}, with address={1}, first={2}",
                    successfulAnswers.Count,
                    withAddress.Count,
                    DescribeAnswer(successfulAnswers[0])));
        }
        else
        {
            log.Warn("no successful DNS answer for the requested name in this environment; the answer check is not counted");
        }

        var stoppedCleanly = !EtwSession.SessionExists(primaryName);
        checks.Add(stoppedCleanly);
        log.Check("our session disappears after Stop", stoppedCleanly, primaryName);

        checks.Add(stopCode == 0);
        log.Check(
            "Stop reports a clean removal",
            stopCode == 0,
            "code=" + stopCode.ToString(CultureInfo.InvariantCulture));

        checks.Add(stopwatch.Elapsed.TotalSeconds <= 5.0);
        log.Check(
            "Stop returns within 5 s",
            stopwatch.Elapsed.TotalSeconds <= 5.0,
            string.Format(CultureInfo.InvariantCulture, "{0:0.00} s", stopwatch.Elapsed.TotalSeconds));

        if (foreignStarted)
        {
            var foreignAlive = EtwSession.SessionExists(foreignName);
            checks.Add(foreignAlive);
            log.Check("a foreign session survives our Stop", foreignAlive, foreignName);

            // The second session is cleaned up only after its survival was checked.
            var foreignStopCode = foreign.Stop(TimeSpan.FromSeconds(5));
            log.Info(string.Format(CultureInfo.InvariantCulture, "second session stopped, code={0}", foreignStopCode));
        }

        var passed = checks.All(item => item);
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "observations={0}, relevant={1}, checks passed={2}/{3}",
            session.RecordsSeen,
            session.RecordsRelevant,
            checks.Count(item => item),
            checks.Count));
        log.Finish(passed ? "OK" : "FAIL");
        return passed ? 0 : 1;
    }

    private static Process StartChild(int port)
    {
        var (host, prefix) = ResolveHost();
        var startInfo = new ProcessStartInfo
        {
            FileName = host,
            UseShellExecute = false,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        foreach (var argument in prefix)
        {
            startInfo.ArgumentList.Add(argument);
        }

        startInfo.ArgumentList.Add("traffic");
        startInfo.ArgumentList.Add(port.ToString(CultureInfo.InvariantCulture));
        startInfo.ArgumentList.Add(DnsName);
        var process = Process.Start(startInfo);
        if (process == null)
        {
            throw new InvalidOperationException("the test process did not start");
        }

        return process;
    }

    private static (string Host, string[] Prefix) ResolveHost()
    {
        var processPath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(processPath))
        {
            throw new InvalidOperationException("the current executable path is unavailable");
        }

        var name = System.IO.Path.GetFileNameWithoutExtension(processPath);
        var assembly = Assembly.GetEntryAssembly()?.Location;
        if (string.Equals(name, "dotnet", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(assembly))
        {
            return (processPath, new[] { assembly });
        }

        return (processPath, Array.Empty<string>());
    }

    private static int WaitForChild(Process child, CheckLog log)
    {
        if (!child.WaitForExit(8000))
        {
            log.Warn("the test process did not exit in time; it is stopped here");
            try
            {
                child.Kill();
            }
            catch (InvalidOperationException)
            {
                // Already gone: nothing to stop.
            }

            return 0;
        }

        log.Info(string.Format(CultureInfo.InvariantCulture, "test process exited with code {0}", child.ExitCode));
        return child.ExitCode == 0 ? 1 : 0;
    }

    private static void LogHistogram(IReadOnlyCollection<EtwObservation> observations, CheckLog log)
    {
        if (observations.Count == 0)
        {
            log.Warn("no observations at all: the session started, but nothing arrived");
            return;
        }

        var groups = observations
            .GroupBy(item => new { item.EventId, item.Kind })
            .OrderByDescending(group => group.Count())
            .Take(20);
        foreach (var group in groups)
        {
            log.Info(string.Format(
                CultureInfo.InvariantCulture,
                "  event id={0} kind={1} count={2}",
                group.Key.EventId,
                group.Key.Kind,
                group.Count()));
        }
    }

    private static void LogSamples(IReadOnlyCollection<EtwObservation> observations, CheckLog log)
    {
        foreach (var kind in new[]
        {
            EtwObservationKind.SocketCreated,
            EtwObservationKind.ConnectAttempt,
            EtwObservationKind.DnsQuery,
            EtwObservationKind.DnsResponse,
        })
        {
            var sample = observations.FirstOrDefault(item => item.Kind == kind);
            if (sample == null)
            {
                log.Info("  sample " + kind + ": none");
                continue;
            }

            log.Info(string.Format(
                CultureInfo.InvariantCulture,
                "  sample {0}: id={1} v={2} level={3} headerPid={4} owner={5} endpoint={6} status={7} address={8} len={9} name={10} results={11}",
                kind,
                sample.EventId,
                sample.Version,
                sample.Level,
                sample.HeaderProcessId,
                sample.OwnerProcessId?.ToString(CultureInfo.InvariantCulture) ?? "absent",
                sample.EndpointId?.ToString("X", CultureInfo.InvariantCulture) ?? "absent",
                sample.Status?.ToString(CultureInfo.InvariantCulture) ?? "absent",
                Hex(sample.Address),
                sample.AddressLength?.ToString(CultureInfo.InvariantCulture) ?? "absent",
                sample.QueryName ?? "absent",
                Truncate(sample.QueryResults)));
        }
    }

    private static bool NameMatches(string? observed, string expected)
    {
        if (observed == null)
        {
            return false;
        }

        return string.Equals(observed.TrimEnd('.'), expected, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The same rule the app uses, so the check cannot pass on an address the app drops.</summary>
    private static bool HasIpv4(string? text)
    {
        return HostNames.ExtractIpv4(text).Count > 0;
    }

    private static string Hex(byte[]? value)
    {
        return value == null || value.Length == 0 ? "absent" : Convert.ToHexString(value);
    }

    private static string Truncate(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "absent";
        }

        return value.Length <= 120 ? value : value.Substring(0, 120) + "...";
    }

    /// <summary>One answer in a log line: id, requested name, status and the raw result field.</summary>
    private static string DescribeAnswer(EtwObservation answer)
    {
        return string.Format(
            CultureInfo.InvariantCulture,
            "id={0}, name={1}, status={2}, results={3}",
            answer.EventId,
            answer.QueryName ?? "absent",
            answer.Status?.ToString(CultureInfo.InvariantCulture) ?? "absent",
            Truncate(answer.QueryResults));
    }

    private static string? ReadOption(string[] args, string name)
    {
        for (var index = 0; index + 1 < args.Length; index++)
        {
            if (string.Equals(args[index], name, StringComparison.OrdinalIgnoreCase))
            {
                return args[index + 1];
            }
        }

        return null;
    }

    private static bool HasMarker(string[] args, string marker)
    {
        return args.Any(argument => string.Equals(argument, marker, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Starts this check again through the Windows elevation prompt. The elevated copy writes
    /// its own log to a path both tokens can reach, and the line-by-line result is echoed here
    /// so the owner does not have to hunt for a second window.
    /// </summary>
    private static bool TryRelaunchElevated(CheckLog log, out int exitCode)
    {
        exitCode = 2;
        var executable = Environment.ProcessPath;
        if (string.IsNullOrEmpty(executable))
        {
            log.Warn("the executable path is unknown; ask for a console with administrator rights yourself");
            return false;
        }

        var childLog = ChildLogPath();
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = true,
            Verb = "runas",
        };
        start.ArgumentList.Add("etw");
        start.ArgumentList.Add(ElevatedMarker);
        if (childLog != null)
        {
            start.ArgumentList.Add(LogPathMarker);
            start.ArgumentList.Add(childLog);
        }

        Process? child = null;
        try
        {
            child = Process.Start(start);
            if (child == null)
            {
                log.Warn("the elevated process did not start");
                return false;
            }

            if (!child.WaitForExit(ElevatedRunTimeout))
            {
                log.Warn("the elevated run did not finish within " + ElevatedRunTimeout.TotalMinutes.ToString(CultureInfo.InvariantCulture) + " min");
                return false;
            }

            exitCode = child.ExitCode;
            EchoChildLog(log, childLog);
            return true;
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            log.Warn("the elevation request failed: " + exception.Message);
            return false;
        }
        finally
        {
            child?.Dispose();
        }
    }

    private static string? ChildLogPath()
    {
        // The path is only built here: this token may not be allowed to create the directory,
        // while the elevated copy can. The parent reads the file after the elevated run.
        var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrEmpty(common))
        {
            return null;
        }

        return Path.Combine(common, "ConnectMonitor", "logs", "etw-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".log");
    }

    private static void EchoChildLog(CheckLog log, string? childLog)
    {
        if (childLog == null || !File.Exists(childLog))
        {
            log.Info("the elevated run kept no log file; its summary was shown in its own window");
            return;
        }

        log.Info("elevated run log: " + childLog);
        try
        {
            foreach (var line in File.ReadLines(childLog).TakeLast(40))
            {
                log.Info("  | " + line);
            }
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            log.Warn("the elevated log is not readable: " + exception.Message);
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }
}
