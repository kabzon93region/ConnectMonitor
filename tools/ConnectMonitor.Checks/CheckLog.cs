using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ConnectMonitor.Checks;

/// <summary>
/// Console and file log of a check run: timestamp, level, message in both places.
/// The file lives under %TEMP% and never inside the repository.
/// </summary>
internal sealed class CheckLog : IDisposable
{
    private readonly object _sync = new();
    private readonly StreamWriter _writer;
    private bool _completed;

    public CheckLog(string name)
    {
        var directory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "connectmonitor-checks");
        Directory.CreateDirectory(directory);
        Path = System.IO.Path.Combine(
            directory,
            string.Format(CultureInfo.InvariantCulture, "{0}-{1}.log", name, DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)));
        _writer = new StreamWriter(Path, append: false, new UTF8Encoding(false))
        {
            AutoFlush = true,
        };
    }

    public string Path { get; }

    public void Info(string message)
    {
        Write("INFO", message);
    }

    public void Warn(string message)
    {
        Write("WARN", message);
    }

    public void Error(string message)
    {
        Write("ERROR", message);
    }

    public void Section(string title)
    {
        Write("INFO", "== " + title + " ==");
    }

    public void Check(string label, bool passed, string detail)
    {
        var line = string.Format(
            CultureInfo.InvariantCulture,
            "{0,-52} {1}   {2}",
            label,
            passed ? "PASS" : "FAIL",
            detail);
        Write("INFO", line);
    }

    /// <summary>Writes the final lines, closes the file and reports its hash.</summary>
    public string Finish(string result)
    {
        if (_completed)
        {
            return string.Empty;
        }

        _completed = true;
        Write("INFO", "result: " + result + ", log=" + Path);
        lock (_sync)
        {
            _writer.Dispose();
        }

        var hash = ComputeHash(Path);
        Console.WriteLine("[{0}] INFO  log sha256={1}", DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture), hash);
        return hash;
    }

    public void Dispose()
    {
        if (_completed)
        {
            return;
        }

        _completed = true;
        lock (_sync)
        {
            _writer.Dispose();
        }
    }

    private static string ComputeHash(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (IOException)
        {
            return "unavailable";
        }
    }

    private void Write(string level, string message)
    {
        var line = string.Format(
            CultureInfo.InvariantCulture,
            "[{0}] {1,-5} {2}",
            DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
            level,
            message);
        lock (_sync)
        {
            Console.WriteLine(line);
            _writer.WriteLine(line);
        }
    }
}
