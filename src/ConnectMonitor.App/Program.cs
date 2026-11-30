using System;
using System.Linq;
using System.Windows;

namespace ConnectMonitor.App;

/// <summary>
/// Entry point. When the process is not elevated it asks Windows once for elevation, because
/// the connection events need rights; a refused prompt leaves a working snapshot-only window.
/// </summary>
internal static class Program
{
    private const string ElevatedMarker = "--elevated";

    [STAThread]
    public static void Main(string[] args)
    {
        var alreadyRelaunched = args.Any(argument => string.Equals(argument, ElevatedMarker, StringComparison.OrdinalIgnoreCase));
        if (!alreadyRelaunched && !Elevation.IsElevated() && Elevation.TryRelaunchElevated())
        {
            return;
        }

        var application = new Application
        {
            ShutdownMode = ShutdownMode.OnMainWindowClose,
        };
        application.Run(new MainWindow(Elevation.IsElevated()));
    }
}
