using System;

namespace ConnectMonitor.Core;

/// <summary>Kinds of provider events the monitor understands.</summary>
public enum EtwObservationKind
{
    SocketCreated,
    SocketClosed,
    SocketCleanup,
    ConnectAttempt,
    DnsQuery,
    DnsResponse,
}

/// <summary>
/// One trace event converted to plain data while the native event record was still valid.
/// Everything is copied out of the record; nothing points into ETW memory. This type is the
/// boundary between the Windows source and the platform-independent evidence rules.
/// </summary>
public sealed record EtwObservation
{
    public required EtwObservationKind Kind { get; init; }

    public required int EventId { get; init; }

    public required byte Version { get; init; }

    public required byte Level { get; init; }

    /// <summary>Process id from the event header. For socket creation this is the kernel context, not the owner.</summary>
    public required int HeaderProcessId { get; init; }

    public required DateTimeOffset Timestamp { get; init; }

    /// <summary>Endpoint pointer of an AFD event, when the provider reported one.</summary>
    public ulong? EndpointId { get; init; }

    /// <summary>Owning process from the socket creation payload; null when it was not readable.</summary>
    public int? OwnerProcessId { get; init; }

    /// <summary>NTSTATUS of a connect event or of a DNS result.</summary>
    public uint? Status { get; init; }

    /// <summary>Raw sockaddr bytes of a connect event that carries an address.</summary>
    public byte[]? Address { get; init; }

    public uint? AddressLength { get; init; }

    /// <summary>Name requested by the process, as reported by the DNS client provider.</summary>
    public string? QueryName { get; init; }

    public ushort? QueryTypeValue { get; init; }

    /// <summary>Raw answer text of a DNS result event; addresses are extracted by the DNS evidence.</summary>
    public string? QueryResults { get; init; }
}
