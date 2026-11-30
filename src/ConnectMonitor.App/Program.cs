using System;
using System.Linq;
using System.Windows;

namespace ConnectMonitor.App;

/// <summary>
/// Entry point. When the process is not elevated it asks Windows once for elevation, because
/// the connection events need rights; a refused prompt leaves a working snapshot-only window.
/// <c>--limited</c> skips the prompt deliberately, so the window can be started and checked
/// without administrator rights, like <c>run.cmd limited</c> of the Python version.
/// </summary>
internal static class Program
{
    private const string ElevatedMarker = "--elevated";
    private const string LimitedMarker = "--limited";

    [STAThread]
    public static void Main(string[] args)
    {
        var alreadyRelaunched = args.Any(argument => string.Equals(argument, ElevatedMarker, StringComparison.OrdinalIgnoreCase));
        var limited = args.Any(argument => string.Equals(argument, LimitedMarker, StringComparison.OrdinalIgnoreCase));
        if (!limited && !alreadyRelaunched && !Elevation.IsElevated() && Elevation.TryRelaunchElevated())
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
