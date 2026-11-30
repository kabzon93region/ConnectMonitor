using System;
using ConnectMonitor.Core;

namespace ConnectMonitor.Windows;

/// <summary>
/// Ties the native ETW session to the platform independent <see cref="IEtwSource"/>: the
/// AFD provider gives socket owners and connect outcomes, the DNS client provider gives the
/// names the tracked processes asked for. Level 4 is the informational level those events use.
/// </summary>
public sealed class EtwSourceAdapter : IEtwSource
{
    private const byte InformationalLevel = 4;

    private readonly EtwSession _session;
    private readonly Action<EtwObservation> _forwardObservation;
    private readonly Action<EtwSourceException> _forwardFault;
    private bool _disposed;

    public EtwSourceAdapter()
    {
        _session = new EtwSession(
            EtwSession.CreateUniqueName("connectmonitor"),
            new[]
            {
                EtwProviderSubscription.Create(EtwSession.AfdProviderGuid, InformationalLevel),
                EtwProviderSubscription.Create(EtwSession.DnsClientProviderGuid, InformationalLevel),
            });
        _forwardObservation = observation => Observation?.Invoke(observation);
        _forwardFault = exception => Faulted?.Invoke(exception.Message);
        _session.Observation += _forwardObservation;
        _session.Faulted += _forwardFault;
    }

    public event Action<EtwObservation>? Observation;

    public event Action<string>? Faulted;

    public bool IsRunning => _session.IsRunning;

    public void Start()
    {
        _session.Start();
    }

    public int Stop(TimeSpan timeout)
    {
        return _session.Stop(timeout);
    }

    public TraceLostCounters? ReadLostStatistics()
    {
        return _session.ReadLostStatistics();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _session.Observation -= _forwardObservation;
        _session.Faulted -= _forwardFault;
        _session.Dispose();
    }
}
