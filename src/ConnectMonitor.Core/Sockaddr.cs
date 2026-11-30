using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace ConnectMonitor.Core;

/// <summary>An address and port decoded from a sockaddr structure.</summary>
public readonly record struct SockaddrEndpoint(IPAddress Address, int Port)
{
    public override string ToString()
    {
        return string.Concat(Address.ToString(), ":", Port.ToString(CultureInfo.InvariantCulture));
    }
}

/// <summary>
/// Decodes the binary sockaddr values that the AFD provider reports.
///
/// sockaddr_in layout: family (2 bytes, host order), port (2 bytes, network order),
/// address (4 bytes, network order). sockaddr_in6 follows the same pattern with a
/// 16-byte address and a scope id. A value that does not match a known family yields
/// nothing: an unparsable address is never guessed from unrelated text.
/// </summary>
public static class SockaddrParser
{
    public const ushort FamilyInterNetwork = 2;
    public const ushort FamilyInterNetworkV6 = 23;

    private const int Ipv4Length = 16;
    private const int Ipv6Length = 28;

    public static bool TryParse(byte[]? raw, out SockaddrEndpoint endpoint)
    {
        if (raw == null)
        {
            endpoint = default;
            return false;
        }

        return TryParse(raw.AsSpan(), out endpoint);
    }

    public static bool TryParse(ReadOnlySpan<byte> raw, out SockaddrEndpoint endpoint)
    {
        endpoint = default;
        if (raw.Length < 8)
        {
            return false;
        }

        var family = (ushort)(raw[0] | (raw[1] << 8));
        var port = (raw[2] << 8) | raw[3];
        if (port <= 0 || port > ushort.MaxValue)
        {
            return false;
        }

        switch (family)
        {
            case FamilyInterNetwork:
            {
                if (raw.Length < Ipv4Length)
                {
                    return false;
                }

                Span<byte> address = stackalloc byte[4];
                raw.Slice(4, 4).CopyTo(address);
                endpoint = new SockaddrEndpoint(new IPAddress(address), port);
                return true;
            }

            case FamilyInterNetworkV6:
            {
                if (raw.Length < Ipv6Length)
                {
                    return false;
                }

                Span<byte> address = stackalloc byte[16];
                raw.Slice(8, 16).CopyTo(address);
                endpoint = new SockaddrEndpoint(new IPAddress(address), port);
                return true;
            }

            default:
                return false;
        }
    }

    /// <summary>Address text without a port, or null when the value cannot be decoded.</summary>
    public static string? ParseAddressText(byte[]? raw)
    {
        return TryParse(raw, out var endpoint) ? endpoint.Address.ToString() : null;
    }

    /// <summary>Port from a sockaddr value, or null when it is absent or out of range.</summary>
    public static int? ParsePort(byte[]? raw)
    {
        return TryParse(raw, out var endpoint) ? endpoint.Port : null;
    }

    /// <summary>True when the value is a socket address of a family this parser understands.</summary>
    public static bool HasKnownFamily(byte[]? raw)
    {
        if (raw == null || raw.Length < 2)
        {
            return false;
        }

        var family = (ushort)(raw[0] | (raw[1] << 8));
        return family is FamilyInterNetwork or FamilyInterNetworkV6;
    }

    /// <summary>Family name for diagnostics; "unknown" when the bytes are not an address.</summary>
    public static string DescribeFamily(byte[]? raw)
    {
        if (raw == null || raw.Length < 2)
        {
            return "absent";
        }

        var family = (ushort)(raw[0] | (raw[1] << 8));
        return family switch
        {
            FamilyInterNetwork => "IPv4",
            FamilyInterNetworkV6 => "IPv6",
            _ => "unknown (" + family.ToString(CultureInfo.InvariantCulture) + ")",
        };
    }

    /// <summary>Address family used by the socket snapshot and by the journal.</summary>
    public static AddressFamily ToAddressFamily(byte[]? raw)
    {
        if (raw == null || raw.Length < 2)
        {
            return AddressFamily.Unknown;
        }

        var family = (ushort)(raw[0] | (raw[1] << 8));
        return family switch
        {
            FamilyInterNetwork => AddressFamily.InterNetwork,
            FamilyInterNetworkV6 => AddressFamily.InterNetworkV6,
            _ => AddressFamily.Unknown,
        };
    }
}
