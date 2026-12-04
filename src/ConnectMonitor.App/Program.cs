using System;
using System.Globalization;
using System.Linq;
using System.Windows;

namespace ConnectMonitor.App;

/// <summary>
/// Entry point. When the process is not elevated it asks Windows once for elevation, because
/// the connection events need rights; a refused prompt leaves a working snapshot-only window.
/// <c>--limited</c> skips the prompt deliberately, so the window can be started and checked
/// without administrator rights, like <c>run.cmd limited</c> of the Python version.
/// <c>--self-test</c> builds the window without showing it and exits, so a broken theme or
/// control template fails as a code instead of a blank screen.
/// </summary>
internal static class Program
{
    private const string ElevatedMarker = "--elevated";
    private const string LimitedMarker = "--limited";
    private const string SelfTestMarker = "--self-test";

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Any(argument => string.Equals(argument, SelfTestMarker, StringComparison.OrdinalIgnoreCase)))
        {
            return SelfTest();
        }

        var alreadyRelaunched = args.Any(argument => string.Equals(argument, ElevatedMarker, StringComparison.OrdinalIgnoreCase));
        var limited = args.Any(argument => string.Equals(argument, LimitedMarker, StringComparison.OrdinalIgnoreCase));
        if (!limited && !alreadyRelaunched && !Elevation.IsElevated() && Elevation.TryRelaunchElevated())
        {
            return 0;
        }

        var application = new Application
        {
            ShutdownMode = ShutdownMode.OnMainWindowClose,
        };
        application.Run(new MainWindow(Elevation.IsElevated()));
        return 0;
    }

    /// <summary>
    /// Builds the window without showing it: brushes, implicit styles and the control templates
    /// are applied here, so their mistakes surface as exit code 1 instead of on the screen. The
    /// process list is also laid out headless: a long executable path must make the row wider
    /// than the window, otherwise the path is cut and the owner sees a trimmed list again.
    /// </summary>
    private static int SelfTest()
    {
        try
        {
            var application = new Application();
            var window = new MainWindow(Elevation.IsElevated());
            window.Close();

            var list = MainWindow.MeasureProcessList();
            Console.Error.WriteLine(
                "self-test: process list pixel-scrolling="
                + list.PixelScrolling
                + " plain-panel="
                + list.PlainPanel
                + " extent="
                + list.Extent.ToString("0.0", CultureInfo.InvariantCulture)
                + " viewport="
                + list.Viewport.ToString("0.0", CultureInfo.InvariantCulture));
            if (!list.PixelScrolling || !list.PlainPanel || list.Viewport <= 0 || list.Extent <= list.Viewport)
            {
                Console.Error.WriteLine(
                    "self-test failed: the process list would cut a long path (pixel-scrolling, plain panel and a wider row are all required)");
                return 1;
            }

            application.Shutdown();
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("self-test failed: " + exception);
            return 1;
        }
    }
}
