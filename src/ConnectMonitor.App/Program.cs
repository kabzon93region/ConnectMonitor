using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ConnectMonitor.Core;

namespace ConnectMonitor.App;

/// <summary>
/// Entry point. When the process is not elevated it asks Windows once for elevation, because
/// the connection events need rights; a refused prompt leaves a working snapshot-only window.
/// <c>--limited</c> skips the prompt deliberately, so the window can be started and checked
/// without administrator rights, like <c>run.cmd limited</c> of the Python version.
/// <c>--self-test</c> builds the window without showing it and exits, so a broken theme or
/// control template fails as a code instead of a blank screen.
/// <c>--render-check &lt;file.png&gt;</c> draws the real process list into a picture without
/// showing a window, so the layout can be looked at and measured while developing.
/// </summary>
internal static class Program
{
    private const string ElevatedMarker = "--elevated";
    private const string LimitedMarker = "--limited";
    private const string SelfTestMarker = "--self-test";
    private const string RenderCheckMarker = "--render-check";
    private const string ScanPathsMarker = "--scan-paths";

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Any(argument => string.Equals(argument, SelfTestMarker, StringComparison.OrdinalIgnoreCase)))
        {
            return SelfTest();
        }

        if (args.Any(argument => string.Equals(argument, RenderCheckMarker, StringComparison.OrdinalIgnoreCase)))
        {
            return RenderCheck(args);
        }

        if (args.Any(argument => string.Equals(argument, ScanPathsMarker, StringComparison.OrdinalIgnoreCase)))
        {
            return ScanPaths();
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
    /// Prints what the real process scan returns for every visible process: pid, name, path and
    /// its length. Used to tell a cut path apart from a cut row.
    /// </summary>
    private static int ScanPaths()
    {
        try
        {
            var source = new ConnectMonitor.Windows.ProcessSnapshotSource();
            var rows = source.ReadAsync(CancellationToken.None).GetAwaiter().GetResult();

            foreach (var row in rows.OrderBy(row => row.Pid))
            {
                var path = row.ExecutablePath ?? "(none)";
                Console.Error.WriteLine(
                    row.Pid.ToString(CultureInfo.InvariantCulture) + "\t" + row.Name + "\t" + path.Length.ToString(CultureInfo.InvariantCulture) + "\t" + path);
            }

            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("scan-paths failed: " + exception);
            return 1;
        }
    }
    /// <summary>
    /// Draws the process list at a fixed size into a PNG and prints the measured widths, so the
    /// layout can be judged from the picture instead of from a guess.
    /// </summary>
    private static int RenderCheck(string[] args)
    {
        const double Height = 420;
        try
        {
            var path = Path.Combine(Path.GetTempPath(), "connectmonitor-list.png");
            for (var index = 0; index < args.Length - 1; index++)
            {
                if (string.Equals(args[index], RenderCheckMarker, StringComparison.OrdinalIgnoreCase))
                {
                    path = args[index + 1];
                    break;
                }
            }

            var rows = new List<ProcessRow>
            {
                new(5888, 1, "AdjustService.exe", @"C:\Program Files (x86)\Gigabyte\AppCenter\AdjustService.exe", null),
                new(13616, 1, "ApplicationFrameHost.exe", @"C:\Windows\System32\ApplicationFrameHost.exe", null),
                new(25464, 1, "bash.exe", @"C:\Program Files\Git\bin\bash.exe", null),
                new(51412, 1, "bash.exe", null, null),
                new(1044, 1, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", null),
                new(2168, 1, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", null),
            };

            var application = new Application();

            // The shipped composition, laid out at the client size of the 900x560 dialog.
            var (dialogPanel, _, dialogList, dialogFooter) = MainWindow.CreateProcessDialogContent();
            dialogPanel.Resources = MainWindow.ThemeResources();
            MainWindow.FillProcessList(dialogList, rows);

            dialogPanel.Measure(new Size(884, 521));
            dialogPanel.Arrange(new Rect(0, 0, 884, 521));
            dialogPanel.UpdateLayout();
            dialogFooter.Text = MainWindow.SummarizeProcessListLayout(dialogPanel);
            Console.Error.WriteLine("dialog " + dialogFooter.Text);
            dialogPanel.UpdateLayout();
            Save(dialogPanel, 884, 521, Path.Combine(Path.GetDirectoryName(path) ?? ".", "dialog.png"));
            Console.Error.WriteLine("render: " + Path.Combine(Path.GetDirectoryName(path) ?? ".", "dialog.png"));

            foreach (var width in new[] { 860.0, 460.0 })
            {
                var host = MainWindow.BuildProcessListHarness(rows, width, Height);
                host.Measure(new Size(width, Height));
                host.Arrange(new Rect(0, 0, width, Height));
                host.UpdateLayout();

                Console.Error.WriteLine("width=" + width.ToString("0", CultureInfo.InvariantCulture));
                Console.Error.WriteLine(MainWindow.DescribeProcessListLayout(host));

                var file = width > 800 ? path : Path.Combine(Path.GetDirectoryName(path) ?? ".", "list-narrow.png");
                Save(host, (int)width, (int)Height, file);
                Console.Error.WriteLine("render: " + file);
            }

            application.Shutdown();
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("render-check failed: " + exception);
            return 1;
        }
    }

    /// <summary>Draws an arranged element into a PNG file.</summary>
    private static void Save(FrameworkElement host, int width, int height, string file)
    {
        var bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(host);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using (var stream = File.Create(file))
        {
            encoder.Save(stream);
        }
    }
    /// <summary>
    /// Builds the window without showing it: brushes, implicit styles and the control templates
    /// are applied here, so their mistakes surface as exit code 1 instead of on the screen. The
    /// process list is also laid out headless at a narrow width: a long executable path must
    /// wrap inside its column and leave nothing cut, otherwise the owner sees a trimmed list.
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
                "self-test: process row wraps="
                + list.Wraps
                + " fits-width="
                + list.FitsWidth
                + " path-width="
                + list.PathWidth.ToString("0.0", CultureInfo.InvariantCulture)
                + " row-height="
                + list.RowHeight.ToString("0.0", CultureInfo.InvariantCulture));
            if (!list.Wraps || !list.FitsWidth || list.PathWidth <= 0 || list.RowHeight <= 20)
            {
                Console.Error.WriteLine(
                    "self-test failed: the process row would cut or hide a long path");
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
