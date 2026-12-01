using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ConnectMonitor.Core;

namespace ConnectMonitor.Checks;

/// <summary>
/// Measures the app's own path from a parsed evidence observation to a journal line on the
/// same synthetic workload in both implementations: 7 000 confirmed connect failures and
/// 3 000 requested names, three repeats each. The kernel trace is not part of this number;
/// what is measured is the work the app does per observation (dedupe, formatting, append).
///
/// A second run forces the journal limit to prove that a capped journal reports the loss
/// instead of silently dropping lines.
///
/// Exit codes: 0 both sides produced the same number of lines and no line was misattributed,
/// 1 a value differs, 2 the Python side failed.
/// </summary>
internal static class ParityBench
{
    private const int ConnectCases = 7000;
    private const int DnsCases = 3000;
    private const int Repeats = 3;
    private const int ForcedLimit = 500;
    private static readonly TimeSpan PythonTimeout = TimeSpan.FromSeconds(240);

    public static int Run(string[] args)
    {
        using var log = new CheckLog("bench");
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "start: journal benchmark, pid={0}, log={1}",
            Environment.ProcessId,
            log.Path));

        const int pid = 4242;

        log.Section("stage 1/5: C# repeats");
        // One warm-up pass: the first pass pays for JIT compilation, which is not the
        // steady-state cost of the app and would otherwise land entirely in repeat 1.
        MeasureCsharp(log, pid, -1);
        var csharp = new List<BenchSample>();
        for (var repeat = 0; repeat < Repeats; repeat++)
        {
            csharp.Add(MeasureCsharp(log, pid, repeat));
        }

        log.Section("stage 2/5: the forced journal limit in C#");
        var forced = MeasureForcedLimit(log, pid);

        log.Section("stage 3/5: the forced session queue in C#");
        var queue = MeasureQueueLimit(log);

        log.Section("stage 4/5: Python repeats");
        var python = RunPython(log);
        if (python == null)
        {
            log.Finish("FAIL - the Python side did not produce a report");
            return 2;
        }

        log.Section("stage 5/5: comparison and verdict");
        var checks = new List<(string Label, bool Passed, string Detail)>();
        foreach (var sample in csharp)
        {
            checks.Add((
                "C# produced every line of the workload",
                sample.Lines == ConnectCases + DnsCases,
                "lines=" + sample.Lines.ToString(CultureInfo.InvariantCulture)));
            checks.Add((
                "C# attributes every line to a tracked pid",
                sample.ForeignPids == 0,
                "foreign pids=" + sample.ForeignPids.ToString(CultureInfo.InvariantCulture)));
        }

        foreach (var sample in python.Samples)
        {
            checks.Add((
                "Python produced every line of the workload",
                sample.Lines == ConnectCases + DnsCases,
                "lines=" + sample.Lines.ToString(CultureInfo.InvariantCulture)));
        }

        checks.Add((
            "the forced queue drops are counted, not hidden",
            queue.Counted > 0 && queue.Counted >= queue.Refused && queue.Ok,
            "accepted=" + queue.Accepted.ToString(CultureInfo.InvariantCulture)
                + ", refused=" + queue.Refused.ToString(CultureInfo.InvariantCulture)
                + ", counted=" + queue.Counted.ToString(CultureInfo.InvariantCulture)));

        checks.Add((
            "the forced socket limit is visible in the C# journal",
            forced.Truncated && forced.SocketsSeen <= ForcedLimit,
            "truncated=" + forced.Truncated + ", sockets=" + forced.SocketsSeen.ToString(CultureInfo.InvariantCulture)));
        foreach (var sample in csharp)
        {
            checks.Add((
                "the repeat map stays under its limit",
                sample.DedupeKeys is > 0 and <= 4000,
                "keys=" + sample.DedupeKeys.ToString(CultureInfo.InvariantCulture)));
        }

        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "{0,-10} {1,8} {2,9} {3,9} {4,10} {5,10}",
            "side",
            "lines",
            "p50 ms",
            "p95 ms",
            "cpu ms",
            "mem MB"));
        foreach (var sample in csharp)
        {
            log.Info(Format("C#", sample));
        }

        foreach (var sample in python.Samples)
        {
            log.Info(Format("Python", sample));
        }

        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "repeat maps: C# keys={0}; Python keys after prune={1} (limit 4000)",
            string.Join("/", csharp.Select(sample => sample.DedupeKeys.ToString(CultureInfo.InvariantCulture))),
            python.ForcedDedupeKeys));

        var passed = checks.All(item => item.Passed);
        foreach (var item in checks)
        {
            log.Check(item.Label, item.Passed, item.Detail);
        }

        log.Finish(passed ? "OK" : "FAIL");
        return passed ? 0 : 1;
    }

    private static QueueResult MeasureQueueLimit(CheckLog log)
    {
        // A session whose queue is much smaller than the burst: the extra observations have
        // to be refused and counted, so a full queue is a visible loss instead of a stall.
        const int capacity = 64;
        var journal = new Journal(new JournalOptions { Version = "5.2" });
        var diagnostics = new Diagnostics();
        using var session = new MonitorSession(
            journal,
            diagnostics,
            new FakeProcesses(),
            new FakeSockets(),
            queueCapacity: capacity);
        var name = System.IO.Path.GetFileNameWithoutExtension(Environment.ProcessPath) ?? "ConnectMonitor.Checks";
        var start = session.Start(new SessionRequest(name, TimeSpan.FromSeconds(1), IncludeChildren: false, IncludeUdp: false));
        if (!start.Started)
        {
            log.Error("the queue probe session did not start: " + start.Status);
            return new QueueResult(0, 0, 0, false);
        }

        var accepted = 0;
        var rejected = 0;
        var timestamp = DateTimeOffset.UtcNow;
        for (var index = 0; index < 4000; index++)
        {
            var observation = new EtwObservation
            {
                Kind = EtwObservationKind.SocketCreated,
                EventId = 1000,
                Version = 0,
                Level = 4,
                HeaderProcessId = 0,
                OwnerProcessId = Environment.ProcessId,
                Timestamp = timestamp,
                EndpointId = (ulong)index,
            };
            if (session.TryEnqueue(observation))
            {
                accepted++;
            }
            else
            {
                rejected++;
            }
        }

        var snapshot = session.Diagnostics;
        var pending = session.PendingEvents;
        var stopped = session.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        var result = new QueueResult(accepted, rejected, (int)snapshot.QueueDrops, snapshot.HasLosses && pending <= capacity && stopped.Stopped);
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "queue capacity {0}: accepted={1}, refused={2}, counted drops={3}, pending={4}, stopped={5}",
            capacity,
            accepted,
            rejected,
            snapshot.QueueDrops,
            pending,
            stopped.Stopped));
        return result;
    }

    private static string Format(string side, PythonSample sample)
    {
        return string.Format(
            CultureInfo.InvariantCulture,
            "{0,-10} {1,8} {2,9:F3} {3,9:F3} {4,10:F1} {5,10}",
            side,
            sample.Lines,
            sample.P50Ms,
            sample.P95Ms,
            sample.CpuMs,
            sample.MemoryMb.HasValue ? sample.MemoryMb.Value.ToString("F1", CultureInfo.InvariantCulture) : "n/a");
    }

    private static string Format(string side, BenchSample sample)
    {
        return string.Format(
            CultureInfo.InvariantCulture,
            "{0,-10} {1,8} {2,9:F3} {3,9:F3} {4,10:F1} {5,10:F1}",
            side,
            sample.Lines,
            sample.P50Ms,
            sample.P95Ms,
            sample.CpuMs,
            sample.MemoryMb);
    }

    private static BenchSample MeasureCsharp(CheckLog log, int pid, int repeat)
    {
        var journal = new Journal(new JournalOptions { Version = "5.2" });
        journal.BeginSession("parity", TimeSpan.FromSeconds(1), includeChildren: true, includeUdp: true);
        var started = DateTimeOffset.Now;
        var key = new ProcessKey(pid, started);
        var track = new ProcessTrack(new HashSet<int> { pid }, new HashSet<int> { pid });
        var connects = new ConnectEvidence(started);
        var dns = new DnsEvidence(now: () => DateTimeOffset.Now);
        var latencies = new List<double>(ConnectCases + DnsCases);
        var lines = 0;
        var foreign = 0;
        var watch = Stopwatch.StartNew();
        var cpuBefore = Process.GetCurrentProcess().TotalProcessorTime;
        var memoryBefore = Process.GetCurrentProcess().WorkingSet64;

        for (var index = 0; index < ConnectCases; index++)
        {
            var endpoint = (ulong)(0x100000 + index);
            connects.Feed(new EtwObservation
            {
                Kind = EtwObservationKind.SocketCreated,
                EventId = 1000,
                Version = 0,
                Level = 4,
                HeaderProcessId = 0,
                OwnerProcessId = pid,
                Timestamp = started,
                EndpointId = endpoint,
            });

            var status = index % 2 == 0 ? ConnectOutcomeMap.StatusConnectionRefused : ConnectOutcomeMap.StatusIoTimeout;
            var observation = new EtwObservation
            {
                Kind = EtwObservationKind.ConnectAttempt,
                EventId = 1017,
                Version = 0,
                Level = 4,
                HeaderProcessId = 0,
                Timestamp = started,
                EndpointId = endpoint,
                Status = status,
                Address = Sockaddr(1000 + index),
                AddressLength = 16,
            };

            var stopwatch = Stopwatch.StartNew();
            var record = connects.Feed(observation);
            if (record != null)
            {
                var entry = journal.AddConnectEvent(record, track, null);
                stopwatch.Stop();
                if (entry != null)
                {
                    lines++;
                    latencies.Add(stopwatch.Elapsed.TotalMilliseconds);
                    if (!entry.Text.Contains("PID=" + pid.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal))
                    {
                        foreign++;
                    }
                }
            }
        }

        for (var index = 0; index < DnsCases; index++)
        {
            var observation = new EtwObservation
            {
                Kind = EtwObservationKind.DnsQuery,
                EventId = 3006,
                Version = 0,
                Level = 4,
                HeaderProcessId = pid,
                Timestamp = started,
                QueryName = "host-" + index.ToString(CultureInfo.InvariantCulture) + ".example.test",
                QueryTypeValue = 1,
            };

            var stopwatch = Stopwatch.StartNew();
            var query = dns.Feed(observation, key);
            if (query != null)
            {
                var entry = journal.AddTarget(query, track);
                stopwatch.Stop();
                if (entry != null)
                {
                    lines++;
                    latencies.Add(stopwatch.Elapsed.TotalMilliseconds);
                }
            }
        }

        watch.Stop();
        var cpu = Process.GetCurrentProcess().TotalProcessorTime - cpuBefore;
        var memory = Process.GetCurrentProcess().WorkingSet64 - memoryBefore;
        var sample = new BenchSample(
            repeat,
            lines,
            Percentile(latencies, 0.50),
            Percentile(latencies, 0.95),
            cpu.TotalMilliseconds,
            Math.Max(0, memory) / (1024.0 * 1024.0),
            foreign,
            journal.EventDedupeKeys);
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "{0}: lines={1}, wall={2:F1} ms, cpu={3:F1} ms, p50={4:F3} ms, p95={5:F3} ms, truncated={6}",
            repeat < 0 ? "C# warm-up" : "C# repeat " + (repeat + 1).ToString(CultureInfo.InvariantCulture),
            sample.Lines,
            watch.Elapsed.TotalMilliseconds,
            sample.CpuMs,
            sample.P50Ms,
            sample.P95Ms,
            journal.Truncated));
        return sample;
    }

    private static ForcedResult MeasureForcedLimit(CheckLog log, int pid)
    {
        // The socket map is the app's own bounded collection with a visible loss line, so the
        // forced-overflow proof uses it instead of a silent pause. The entry cap keeps the
        // newest lines and drops the oldest without a line of its own, exactly like the Python
        // widget thinning; that difference is reported, not hidden.
        var journal = new Journal(new JournalOptions { Version = "5.2", MaxSockets = ForcedLimit });
        journal.BeginSession("parity", TimeSpan.FromSeconds(1), includeChildren: true, includeUdp: true);
        var track = new ProcessTrack(new HashSet<int> { pid }, new HashSet<int> { pid });
        var tcp = new List<TcpConnection>(ConnectCases);
        for (var index = 0; index < ConnectCases; index++)
        {
            tcp.Add(new TcpConnection(
                pid,
                System.Net.IPAddress.Loopback,
                1000 + index,
                System.Net.IPAddress.Parse("198.18.5.119"),
                443,
                TcpConnectionState.Established));
        }

        var snapshot = new SocketSnapshot(tcp, Array.Empty<UdpEndpoint>(), null);
        journal.ApplySnapshot(track, snapshot, null);
        var statistics = journal.Statistics(0, 1, 1);
        var result = new ForcedResult(journal.Entries.Count, journal.Truncated, journal.EventDedupeKeys, statistics.SocketsSeen);
        log.Info(string.Format(
            CultureInfo.InvariantCulture,
            "forced socket limit {0}: lines={1}, truncated={2}, sockets kept={3}, dedupe keys={4}, total lines={5}",
            ForcedLimit,
            result.Lines,
            result.Truncated,
            result.SocketsSeen,
            result.DedupeKeys,
            journal.TotalLines));
        return result;
    }
    private static PythonBenchReport? RunPython(CheckLog log)
    {
        var script = System.IO.Path.Combine(RepoRoot(), "scripts", "parity_bench.py");
        if (!File.Exists(script))
        {
            log.Error("the Python side is missing: " + script);
            return null;
        }

        var directory = CheckPaths.Directory;
        if (directory == null)
        {
            log.Error("no writable directory for the Python report");
            return null;
        }

        var report = System.IO.Path.Combine(directory, "bench-python-" + Guid.NewGuid().ToString("N") + ".json");
        var start = new ProcessStartInfo("python")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add(script);
        start.ArgumentList.Add("--out");
        start.ArgumentList.Add(report);
        start.ArgumentList.Add("--repeats");
        start.ArgumentList.Add(Repeats.ToString(CultureInfo.InvariantCulture));
        start.ArgumentList.Add("--forced-limit");
        start.ArgumentList.Add(ForcedLimit.ToString(CultureInfo.InvariantCulture));

        log.Info("running " + string.Join(" ", start.ArgumentList) + " with timeout " + PythonTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture) + " s");
        try
        {
            using var process = Process.Start(start);
            if (process == null)
            {
                log.Error("python did not start");
                return null;
            }

            if (!process.WaitForExit((int)PythonTimeout.TotalMilliseconds))
            {
                log.Error("python did not finish within " + PythonTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture) + " s");
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // Exited between the timeout and the kill.
                }

                return null;
            }

            log.Info("python exit code=" + process.ExitCode.ToString(CultureInfo.InvariantCulture));
            if (process.ExitCode != 0 || !File.Exists(report))
            {
                return null;
            }

            return JsonSerializer.Deserialize<PythonBenchReport>(File.ReadAllText(report), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or InvalidOperationException or JsonException)
        {
            log.Error("python failed: " + exception.Message);
            return null;
        }
    }

    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null)
        {
            if (File.Exists(System.IO.Path.Combine(directory.FullName, "ConnectMonitor.slnx")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        return AppContext.BaseDirectory;
    }

    /// <summary>sockaddr_in bytes of 127.0.0.1 with the given port, as an AF_INET connect event carries them.</summary>
    private static byte[] Sockaddr(int port)
    {
        var bytes = new byte[16];
        bytes[0] = 2;
        bytes[1] = 0;
        bytes[2] = (byte)(port >> 8);
        bytes[3] = (byte)(port & 0xFF);
        bytes[4] = 127;
        bytes[8] = 1;
        return bytes;
    }

    private static double Percentile(List<double> values, double percentile)
    {
        if (values.Count == 0)
        {
            return 0;
        }

        var sorted = values.OrderBy(value => value).ToList();
        var index = (int)Math.Ceiling(percentile * sorted.Count) - 1;
        return sorted[Math.Clamp(index, 0, sorted.Count - 1)];
    }

    private readonly record struct BenchSample(int Repeat, int Lines, double P50Ms, double P95Ms, double CpuMs, double MemoryMb, int ForeignPids, int DedupeKeys);

    private readonly record struct ForcedResult(int Lines, bool Truncated, int DedupeKeys, int SocketsSeen);

    private readonly record struct QueueResult(int Accepted, int Refused, int Counted, bool Ok);

    private sealed class FakeProcesses : IProcessSnapshotSource
    {
        public Task<IReadOnlyList<ProcessRow>> ReadAsync(CancellationToken cancellationToken)
        {
            var name = System.IO.Path.GetFileName(Environment.ProcessPath) ?? "ConnectMonitor.Checks.exe";
            IReadOnlyList<ProcessRow> rows = new[]
            {
                new ProcessRow(Environment.ProcessId, 0, name, Environment.ProcessPath, DateTimeOffset.Now.AddMinutes(-1)),
            };
            return Task.FromResult(rows);
        }
    }

    private sealed class FakeSockets : ISocketSnapshotSource
    {
        public Task<SocketSnapshot> ReadAsync(bool includeUdp, CancellationToken cancellationToken)
        {
            return Task.FromResult(new SocketSnapshot(Array.Empty<TcpConnection>(), Array.Empty<UdpEndpoint>(), null));
        }
    }
    private sealed class PythonBenchReport
    {
        [System.Text.Json.Serialization.JsonPropertyName("samples")]
        public List<PythonSample> Samples { get; set; } = new();

        [System.Text.Json.Serialization.JsonPropertyName("forced_dedupe_keys")]
        public int ForcedDedupeKeys { get; set; }
    }

    private sealed class PythonSample
    {
        [System.Text.Json.Serialization.JsonPropertyName("repeat")]
        public int Repeat { get; set; }

        [System.Text.Json.Serialization.JsonPropertyName("lines")]
        public int Lines { get; set; }

        [System.Text.Json.Serialization.JsonPropertyName("p50_ms")]
        public double P50Ms { get; set; }

        [System.Text.Json.Serialization.JsonPropertyName("p95_ms")]
        public double P95Ms { get; set; }

        [System.Text.Json.Serialization.JsonPropertyName("cpu_ms")]
        public double CpuMs { get; set; }

        [System.Text.Json.Serialization.JsonPropertyName("memory_mb")]
        public double? MemoryMb { get; set; }
    }
}
