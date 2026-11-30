using System;
using System.IO;
using System.Text;

namespace ConnectMonitor.Core;

/// <summary>
/// Writes the export exactly as the window shows it: UTF-8 without a byte order mark, one
/// line per journal line, in order. The writer lives here so the encoding is checked by a
/// test instead of being repeated in the window.
/// </summary>
public static class JournalExport
{
    /// <summary>UTF-8 without a BOM: the export is readable by any text editor.</summary>
    public static readonly Encoding Utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    public static byte[] ToBytes(string text)
    {
        if (text == null)
        {
            throw new ArgumentNullException(nameof(text));
        }

        return Utf8.GetBytes(text);
    }

    /// <summary>Writes the export of <paramref name="journal"/> and returns the path.</summary>
    public static string Write(Journal journal, ExportContext context, string path)
    {
        if (journal == null)
        {
            throw new ArgumentNullException(nameof(journal));
        }

        if (string.IsNullOrEmpty(path))
        {
            throw new ArgumentException("the export path is empty", nameof(path));
        }

        File.WriteAllText(path, journal.BuildExport(context), Utf8);
        return path;
    }
}
