using System;

namespace ConnectMonitor.Core;

/// <summary>
/// A normalized trace source: the platform adapter owns the session and translates native
/// records into <see cref="EtwObservation"/>; everything above it is platform independent.
/// </summary>
public interface IEtwSource : IDisposable
{
    /// <summary>Raised on the trace thread for every observation; do not block there.</summary>
    event Action<EtwObservation>? Observation;

    /// <summary>Raised once when the trace thread stops after a successful start.</summary>
    event Action<string>? Faulted;

    bool IsRunning { get; }

    /// <summary>Starts the session; throws when the system refuses (for example without rights).</summary>
    void Start();

    /// <summary>Stops the session and waits at most <paramref name="timeout"/>; returns a Win32 code.</summary>
    int Stop(TimeSpan timeout);

    /// <summary>Counters of the session, or null when they are not readable.</summary>
    TraceLostCounters? ReadLostStatistics();
}
