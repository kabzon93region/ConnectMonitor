using System;
using System.Collections.Generic;
using System.Globalization;

namespace ConnectMonitor.Core;

/// <summary>Confirmed outcome of a TCP connect attempt. "None" means nothing is proven yet.</summary>
public enum ConnectOutcome
{
    None = 0,
    Connected = 1,
    Refused = 2,
    TimedOut = 3,
    Unreachable = 4,
    Reset = 5,
}

/// <summary>One connect attempt whose owner socket was observed earlier in the same session.</summary>
public sealed record ConnectRecord(
    int Pid,
    string? Address,
    int? Port,
    uint? Status,
    ConnectOutcome Outcome,
    int EventId,
    ulong? EndpointId,
    DateTimeOffset Timestamp)
{
    /// <summary>True when the outcome is a confirmed failure, not a pending or unknown state.</summary>
    public bool IsFailure => Outcome is ConnectOutcome.Refused or ConnectOutcome.TimedOut
        or ConnectOutcome.Unreachable or ConnectOutcome.Reset;

    /// <summary>Endpoint text for the journal, or a placeholder when the event carried no address.</summary>
    public string EndpointText => Address == null
        ? "?"
        : Port.HasValue
            ? string.Concat(Address, ":", Port.Value.ToString(CultureInfo.InvariantCulture))
            : Address;
}

/// <summary>
/// Maps an NTSTATUS value to a connect outcome. Only documented codes get a result:
/// a pending status, an absent status and every unknown code stay "None" instead of being
/// reported as a failure (the Python version labelled any unknown number as failed).
/// </summary>
public static class ConnectOutcomeMap
{
    public const uint StatusPending = 0x00000103;
    public const uint StatusSuccess = 0x00000000;
    public const uint StatusConnectionRefused = 0xC0000236;
    public const uint StatusIoTimeout = 0xC00000B5;
    public const uint StatusNetworkUnreachable = 0xC000023C;
    public const uint StatusHostUnreachable = 0xC000023D;
    public const uint StatusRemoteNotListening = 0xC000013C;
    public const uint StatusConnectionReset = 0xC000020D;

    public static ConnectOutcome Map(uint? status)
    {
        if (!status.HasValue)
        {
            return ConnectOutcome.None;
        }

        return status.Value switch
        {
            StatusSuccess => ConnectOutcome.Connected,
            StatusConnectionRefused => ConnectOutcome.Refused,
            StatusIoTimeout => ConnectOutcome.TimedOut,
            StatusNetworkUnreachable => ConnectOutcome.Unreachable,
            StatusHostUnreachable => ConnectOutcome.Unreachable,
            StatusRemoteNotListening => ConnectOutcome.Unreachable,
            StatusConnectionReset => ConnectOutcome.Reset,
            StatusPending => ConnectOutcome.None,
            _ => ConnectOutcome.None,
        };
    }

    /// <summary>Journal word for a confirmed outcome; null when nothing is proven.</summary>
    public static string? Label(ConnectOutcome outcome)
    {
        return outcome switch
        {
            ConnectOutcome.Connected => "connected",
            ConnectOutcome.Refused => "refused",
            ConnectOutcome.TimedOut => "timed out",
            ConnectOutcome.Unreachable => "unreachable",
            ConnectOutcome.Reset => "reset",
            _ => null,
        };
    }
}

/// <summary>
/// Correlates AFD socket creation with connect events of the same endpoint pointer.
///
/// The owner comes only from the creation payload: the event header carries the kernel
/// context, not the process that opened the socket. A connect event that cannot be matched
/// to a creation in the same session is dropped and counted; it is never attributed by
/// time, address or guess. A new creation for an endpoint replaces the previous binding, so
/// a reused endpoint or pid cannot inherit the old owner.
/// </summary>
public sealed class ConnectEvidence
{
    private const int MaxBindings = 20000;
    private const byte MaxSupportedVersion = 1;

    private readonly Dictionary<ulong, Binding> _bindings = new();
    private readonly DateTimeOffset _sessionStarted;
    private readonly object _sync = new();
    private int _unmatchedConnects;
    private int _unsupportedVersions;
    private int _staleEvents;
    private int _droppedBindings;

    public ConnectEvidence(DateTimeOffset sessionStarted)
    {
        _sessionStarted = sessionStarted;
    }

    /// <summary>Connect events whose socket creation was not observed in this session.</summary>
    public int UnmatchedConnects
    {
        get
        {
            lock (_sync)
            {
                return _unmatchedConnects;
            }
        }
    }

    /// <summary>Events of a version this build does not understand; they are not used.</summary>
    public int UnsupportedVersions
    {
        get
        {
            lock (_sync)
            {
                return _unsupportedVersions;
            }
        }
    }

    /// <summary>Events older than the session start; they belong to an earlier run.</summary>
    public int StaleEvents
    {
        get
        {
            lock (_sync)
            {
                return _staleEvents;
            }
        }
    }

    /// <summary>Connections dropped from the binding map because it reached its limit.</summary>
    public int DroppedBindings
    {
        get
        {
            lock (_sync)
            {
                return _droppedBindings;
            }
        }
    }

    public int ActiveBindings
    {
        get
        {
            lock (_sync)
            {
                return _bindings.Count;
            }
        }
    }

    /// <summary>Feeds one observation; returns a record only for a matched connect attempt.</summary>
    public ConnectRecord? Feed(EtwObservation observation)
    {
        if (observation == null)
        {
            throw new ArgumentNullException(nameof(observation));
        }

        lock (_sync)
        {
            if (observation.Version > MaxSupportedVersion)
            {
                _unsupportedVersions++;
                return null;
            }

            if (observation.Timestamp < _sessionStarted)
            {
                _staleEvents++;
                return null;
            }

            switch (observation.Kind)
            {
                case EtwObservationKind.SocketCreated:
                    Bind(observation);
                    return null;

                case EtwObservationKind.SocketClosed:
                case EtwObservationKind.SocketCleanup:
                    if (observation.EndpointId.HasValue)
                    {
                        _bindings.Remove(observation.EndpointId.Value);
                    }

                    return null;

                case EtwObservationKind.ConnectAttempt:
                    return Match(observation);

                default:
                    return null;
            }
        }
    }

    /// <summary>The source lost events: the endpoint owners can no longer be trusted.</summary>
    public void HandleLostEvents()
    {
        lock (_sync)
        {
            _droppedBindings += _bindings.Count;
            _bindings.Clear();
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            _bindings.Clear();
            _unmatchedConnects = 0;
            _unsupportedVersions = 0;
            _staleEvents = 0;
            _droppedBindings = 0;
        }
    }

    private void Bind(EtwObservation observation)
    {
        var owner = observation.OwnerProcessId;
        var endpoint = observation.EndpointId;
        if (!owner.HasValue || owner.Value <= 0 || !endpoint.HasValue)
        {
            // Without an owner and the endpoint pointer there is nothing to correlate later.
            return;
        }

        if (_bindings.Count >= MaxBindings)
        {
            _droppedBindings += _bindings.Count;
            _bindings.Clear();
        }

        _bindings[endpoint.Value] = new Binding(owner.Value, observation.Timestamp);
    }

    private ConnectRecord? Match(EtwObservation observation)
    {
        var endpoint = observation.EndpointId;
        if (!endpoint.HasValue || !_bindings.TryGetValue(endpoint.Value, out var binding))
        {
            _unmatchedConnects++;
            return null;
        }

        if (observation.Timestamp < binding.CreatedAt)
        {
            // An event older than the socket it claims to belong to is out of order.
            _unmatchedConnects++;
            return null;
        }

        var address = SockaddrParser.ParseAddressText(observation.Address);
        var port = SockaddrParser.ParsePort(observation.Address);
        var outcome = ConnectOutcomeMap.Map(observation.Status);
        return new ConnectRecord(
            binding.Pid,
            address,
            port,
            observation.Status,
            outcome,
            observation.EventId,
            endpoint,
            observation.Timestamp);
    }

    private readonly record struct Binding(int Pid, DateTimeOffset CreatedAt);
}
