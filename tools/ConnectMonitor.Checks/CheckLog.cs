using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ConnectMonitor.Checks;

/// <summary>
/// Console and file log of a check run: timestamp, level, message in both places.
/// The file lives outside the repository; when no directory accepts a file the check still
/// runs and reports to the console instead of failing at start.
/// </summary>
internal sealed class CheckLog : IDisposable
{
    private readonly object _sync = new();
    private readonly StreamWriter? _writer;
    private bool _completed;

    public CheckLog(string name, string? explicitPath = null)
    {
        var directory = CheckPaths.Directory;
        var path = explicitPath ?? (directory == null
            ? string.Empty
            : System.IO.Path.Combine(directory, string.Format(
                CultureInfo.InvariantCulture,
                "{0}-{1}.log",
                name,
                DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture))));
        Path = path.Length == 0 ? "console only" : path;

        if (path.Length > 0)
        {
            try
            {
                var parent = System.IO.Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(parent))
                {
                    System.IO.Directory.CreateDirectory(parent);
                }

                _writer = new StreamWriter(path, append: false, new UTF8Encoding(false))
                {
                    AutoFlush = true,
                };
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
            {
                Path = "console only";
                Note = "the log file is not writable (" + exception.Message + "); the check continues on the console";
            }
        }

        if (Note == null && CheckPaths.Note != null)
        {
            Note = CheckPaths.Note;
        }

        if (Note != null)
        {
            Write("WARN", Note);
        }
    }

    public string Path { get; private set; }

    /// <summary>Set when the preferred log place had to be replaced; printed once.</summary>
    public string? Note { get; }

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
            _writer?.Dispose();
        }

        var hash = _writer == null ? "unavailable" : ComputeHash(Path);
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
            _writer?.Dispose();
        }
    }

    private static string ComputeHash(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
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
            try
            {
                _writer?.WriteLine(line);
            }
            catch (IOException)
            {
                // A log that stopped accepting lines must not stop the check itself.
            }
        }
    }
}
