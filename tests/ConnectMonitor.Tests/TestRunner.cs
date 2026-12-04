using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;

namespace ConnectMonitor.Tests;

/// <summary>Marks a public instance method as one test case.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class FactAttribute : Attribute
{
}

/// <summary>
/// Minimal test runner: the repository has no package source, so the runner is part of
/// the solution instead of an external test framework. Every case gets a fresh instance
/// of its class; the first exception fails the case and the message is printed.
///
/// Usage: ConnectMonitor.Tests [--filter substring]
/// Exit:  0 all cases passed, 1 at least one failed, 2 the filter matched nothing.
/// </summary>
internal sealed class TestRunner
{
    private readonly List<string> _lines = new();
    private string _logPath = string.Empty;

    public static int Run(string? filter)
    {
        var runner = new TestRunner();
        return runner.Execute(filter);
    }

    private int Execute(string? filter)
    {
        // The temp directory belongs to the machine, not to us: a locked-down %TEMP% must
        // cost the log file, never the run.
        var directory = Path.Combine(Path.GetTempPath(), "connectmonitor-tests");
        try
        {
            Directory.CreateDirectory(directory);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            directory = string.Empty;
            Console.WriteLine("WARN  the temp directory is not writable, the log stays in the console: " + exception.Message);
        }

        _logPath = directory.Length == 0
            ? "console only"
            : Path.Combine(
                directory,
                string.Format(CultureInfo.InvariantCulture, "tests-{0}.log", DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)));

        Write("INFO", "start: C# tests, filter=" + (filter ?? "<none>") + ", log=" + _logPath);
        var cases = Discover(filter);
        if (cases.Count == 0)
        {
            Write("ERROR", "no test case matches the filter: " + (filter ?? "<none>"));
            Flush();
            return 2;
        }

        var failed = 0;
        var started = DateTime.UtcNow;
        foreach (var testCase in cases)
        {
            var caseWatch = System.Diagnostics.Stopwatch.StartNew();
            string? failure = null;
            try
            {
                var instance = Activator.CreateInstance(testCase.Type);
                testCase.Method.Invoke(instance, null);
            }
            catch (TargetInvocationException exception)
            {
                failure = Describe(exception.InnerException ?? exception);
            }
            catch (Exception exception)
            {
                failure = Describe(exception);
            }

            caseWatch.Stop();
            if (failure == null)
            {
                Write("INFO", string.Format(
                    CultureInfo.InvariantCulture,
                    "{0}.{1} ... PASS {2:0.000}s",
                    testCase.Type.Name,
                    testCase.Method.Name,
                    caseWatch.Elapsed.TotalSeconds));
            }
            else
            {
                failed++;
                Write("ERROR", string.Format(
                    CultureInfo.InvariantCulture,
                    "{0}.{1} ... FAIL {2:0.000}s: {3}",
                    testCase.Type.Name,
                    testCase.Method.Name,
                    caseWatch.Elapsed.TotalSeconds,
                    failure));
            }
        }

        var elapsed = (DateTime.UtcNow - started).TotalSeconds;
        Write(
            failed == 0 ? "INFO" : "ERROR",
            string.Format(
                CultureInfo.InvariantCulture,
                "result: {0}/{1} passed, {2} failed, {3:0.00}s",
                cases.Count - failed,
                cases.Count,
                failed,
                elapsed));
        Flush();
        return failed == 0 ? 0 : 1;
    }

    private List<TestCase> Discover(string? filter)
    {
        var cases = new List<TestCase>();
        foreach (var type in typeof(TestRunner).Assembly.GetTypes().OrderBy(item => item.Name, StringComparer.Ordinal))
        {
            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Instance).OrderBy(item => item.Name, StringComparer.Ordinal))
            {
                if (method.GetCustomAttribute<FactAttribute>() == null || method.GetParameters().Length != 0)
                {
                    continue;
                }

                var fullName = type.Name + "." + method.Name;
                if (!string.IsNullOrEmpty(filter) && !fullName.Contains(filter, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                cases.Add(new TestCase(type, method));
            }
        }

        return cases;
    }

    private static string Describe(Exception exception)
    {
        var text = exception.GetType().Name + ": " + exception.Message;
        return text.Replace("\r", " ").Replace("\n", " ");
    }

    private void Write(string level, string message)
    {
        var line = string.Format(
            CultureInfo.InvariantCulture,
            "[{0}] {1,-5} {2}",
            DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
            level,
            message);
        Console.WriteLine(line);
        _lines.Add(line);
    }

    private void Flush()
    {
        if (_logPath == "console only")
        {
            Console.WriteLine("[log] unavailable: %TEMP% is not writable");
            return;
        }

        try
        {
            File.WriteAllLines(_logPath, _lines, new UTF8Encoding(false));
            Console.WriteLine("[log] " + _logPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // An existing directory can still refuse the file: the run stays a run.
            Console.WriteLine("[log] unavailable: " + exception.Message);
        }
    }

    private readonly record struct TestCase(Type Type, MethodInfo Method);
}
