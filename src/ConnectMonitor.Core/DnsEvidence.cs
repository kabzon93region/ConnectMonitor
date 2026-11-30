using System;
using System.Collections.Generic;

namespace ConnectMonitor.Core;

/// <summary>A name a tracked process asked the system resolver for.</summary>
public sealed record DnsQueryRecord(int Pid, string Name, DateTimeOffset Timestamp);

/// <summary>
/// Names and addresses proven by the DNS client events of the processes themselves.
///
/// A name is attached to an address only when the same process instance received a
/// successful answer that contains that address, the binding has not expired and no other
/// name claims the same address for the same instance. The shared resolver cache is never
/// read, so a name can only come from a query of that process.
/// </summary>
public sealed class DnsEvidence
{
    /// <summary>When the answer carries no usable TTL the link lives at most 60 s.</summary>
    public static readonly TimeSpan DefaultValidity = TimeSpan.FromSeconds(60);

    private const int MaxBindings = 20000;
    private const byte MaxSupportedVersion = 1;

    private readonly List<Binding> _bindings = new();
    private readonly TimeSpan _defaultValidity;
    private readonly Func<DateTimeOffset> _now;
    private readonly object _sync = new();
    private int _acceptedAnswers;
    private int _rejectedAnswers;
    private int _unsupportedVersions;

    public DnsEvidence(TimeSpan? defaultValidity = null, Func<DateTimeOffset>? now = null)
    {
        _defaultValidity = defaultValidity ?? DefaultValidity;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Answers that produced at least one binding.</summary>
    public int AcceptedAnswers
    {
        get
        {
            lock (_sync)
            {
                return _acceptedAnswers;
            }
        }
    }

    /// <summary>Answers that were errors, carried no address or carried no usable name.</summary>
    public int RejectedAnswers
    {
        get
        {
            lock (_sync)
            {
                return _rejectedAnswers;
            }
        }
    }

    /// <summary>Events of a version this build does not understand.</summary>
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

    public int ActiveBindings
    {
        get
        {
            lock (_sync)
            {
                Prune();
                return _bindings.Count;
            }
        }
    }

    /// <summary>
    /// Feeds one observation. A query produces a target record; an answer produces
    /// bindings and no record. An answer never turns into a connection.
    /// </summary>
    public DnsQueryRecord? Feed(EtwObservation observation, ProcessKey? processKey, TimeSpan? validity = null)
    {
        if (observation == null)
        {
            throw new ArgumentNullException(nameof(observation));
        }

        lock (_sync)
        {
            return FeedCore(observation, processKey, validity);
        }
    }

    private DnsQueryRecord? FeedCore(EtwObservation observation, ProcessKey? processKey, TimeSpan? validity)
    {
        if (observation.Version > MaxSupportedVersion)
        {
            _unsupportedVersions++;
            return null;
        }

        if (observation.Kind == EtwObservationKind.DnsQuery)
        {
            var queryName = HostNames.Clean(observation.QueryName);
            return queryName == null
                ? null
                : new DnsQueryRecord(observation.HeaderProcessId, queryName, observation.Timestamp);
        }

        if (observation.Kind != EtwObservationKind.DnsResponse)
        {
            return null;
        }

        var name = HostNames.Clean(observation.QueryName);
        var addresses = HostNames.ExtractIpv4(observation.QueryResults);
        if (name == null || addresses.Count == 0)
        {
            _rejectedAnswers++;
            return null;
        }

        // Only a zero status with addresses proves the answer; a missing status is unknown,
        // not success, and a non-zero status is an error answer.
        if (!observation.Status.HasValue || observation.Status.Value != 0)
        {
            _rejectedAnswers++;
            return null;
        }

        Prune();
        var expiresAt = _now() + (validity ?? _defaultValidity);
        foreach (var address in addresses)
        {
            Add(new Binding(observation.HeaderProcessId, processKey, name, address, expiresAt));
        }

        _acceptedAnswers++;
        return null;
    }

    /// <summary>
    /// Name proven for this address and this process instance, or null when nothing is
    /// proven (no answer, another process, another instance, expiry, or two names).
    /// </summary>
    public string? NameFor(int pid, string? address, ProcessKey? processKey)
    {
        if (string.IsNullOrEmpty(address))
        {
            return null;
        }

        lock (_sync)
        {
            return NameForCore(pid, address, processKey);
        }
    }

    private string? NameForCore(int pid, string? address, ProcessKey? processKey)
    {
        Prune();
        string? found = null;
        foreach (var binding in _bindings)
        {
            if (binding.Pid != pid || !string.Equals(binding.Address, address, StringComparison.Ordinal))
            {
                continue;
            }

            if (!SameIdentity(binding.ProcessKey, processKey))
            {
                continue;
            }

            if (found != null && !string.Equals(found, binding.Name, StringComparison.OrdinalIgnoreCase))
            {
                // Two different names for one address: no proven name.
                return null;
            }

            found ??= binding.Name;
        }

        return found;
    }

    /// <summary>The source lost events: the name links can no longer be trusted.</summary>
    public void HandleLostEvents()
    {
        lock (_sync)
        {
            _bindings.Clear();
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            _bindings.Clear();
            _acceptedAnswers = 0;
            _rejectedAnswers = 0;
            _unsupportedVersions = 0;
        }
    }

    private static bool SameIdentity(ProcessKey? left, ProcessKey? right)
    {
        // Without a start time on both sides the instance is not proven: the link is not
        // carried across that ambiguity, because a reused pid would inherit the name.
        return left.HasValue && right.HasValue && left.Value == right.Value;
    }

    private void Add(Binding binding)
    {
        if (_bindings.Count >= MaxBindings)
        {
            _bindings.Clear();
        }

        _bindings.Add(binding);
    }

    private void Prune()
    {
        if (_bindings.Count == 0)
        {
            return;
        }

        var now = _now();
        _bindings.RemoveAll(binding => binding.ExpiresAt <= now);
    }

    private readonly record struct Binding(
        int Pid,
        ProcessKey? ProcessKey,
        string Name,
        string Address,
        DateTimeOffset ExpiresAt);
}
