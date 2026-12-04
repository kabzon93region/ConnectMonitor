using System;
using System.Collections.Generic;
using System.Globalization;

namespace ConnectMonitor.Core;

/// <summary>
/// Text rules for names and addresses taken from provider events.
///
/// A name is kept only when it looks like a host name: not an option string, not an
/// address, no spaces. Addresses are extracted from answer text as they are written there,
/// without inventing a value when the text does not contain one.
/// </summary>
public static class HostNames
{
    private const int MaxNameLength = 254;

    /// <summary>Returns a usable host name or null. Never guesses a name from unrelated text.</summary>
    public static string? Clean(string? value)
    {
        if (value == null)
        {
            return null;
        }

        var text = value.Trim().TrimEnd('.');
        if (text.Length == 0 || text.Length > MaxNameLength)
        {
            return null;
        }

        // The provider reports ASCII names. Only these characters are accepted, and at
        // least one letter is required: an address or a broken fragment is not a name.
        var hasLetter = false;
        foreach (var character in text)
        {
            if (IsAsciiLetter(character))
            {
                hasLetter = true;
                continue;
            }

            var allowed = character is >= '0' and <= '9' or '.' or '-' or '_';
            if (!allowed)
            {
                return null;
            }
        }

        return hasLetter ? text : null;
    }

    /// <summary>All IPv4 addresses of the text, in the order they appear, without duplicates.</summary>
    public static IReadOnlyList<string> ExtractIpv4(string? text)
    {
        var result = new List<string>();
        if (string.IsNullOrEmpty(text))
        {
            return result;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var token in text.Split(new[] { ';', ',', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = NormalizeMappedIpv4(token.Trim());
            if (!IsIpv4(candidate))
            {
                continue;
            }

            if (seen.Add(candidate))
            {
                result.Add(candidate);
            }
        }

        return result;
    }

    /// <summary>True for a dotted quad with every part in range.</summary>
    public static bool IsIpv4(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        var parts = value.Split('.');
        if (parts.Length != 4)
        {
            return false;
        }

        foreach (var part in parts)
        {
            if (part.Length == 0 || part.Length > 3)
            {
                return false;
            }

            foreach (var character in part)
            {
                if (character is < '0' or > '9')
                {
                    return false;
                }
            }

            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// An IPv4 address written in its IPv6-mapped form ("::ffff:198.18.8.69") is the same
    /// address as the socket table shows, so the two spellings must meet. Anything else is
    /// returned unchanged and then rejected by the IPv4 check.
    /// </summary>
    private static string NormalizeMappedIpv4(string token)
    {
        const string Prefix = "::ffff:";
        if (token.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            return token.Substring(Prefix.Length);
        }

        return token;
    }

    private static bool IsAsciiLetter(char character)
    {
        return character is >= 'a' and <= 'z' or >= 'A' and <= 'Z';
    }
}
