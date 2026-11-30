using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using ConnectMonitor.Core;
using ConnectMonitor.Windows;
using Microsoft.Win32;

namespace ConnectMonitor.App;

/// <summary>
/// The window: process selection, the same controls as the Python version, and the journal.
/// All system work happens in <see cref="MonitorController"/>; the window only drains the
/// queue on its own thread and never lets a background thread touch a control.
/// </summary>
internal sealed class MainWindow : Window
{
    private const string AppTitle = "Connection Monitor 5.2";
    private const int MaxJournalCharacters = 400_000;

    private static readonly Brush GrayBrush = new SolidColorBrush(Color.FromRgb(0x66, 0x66, 0x66));
    private static readonly Brush GreenBrush = new SolidColorBrush(Color.FromRgb(0x1B, 0x7F, 0x37));
    private static readonly Brush RedBrush = new SolidColorBrush(Color.FromRgb(0xB3, 0x26, 0x1E));

    private readonly bool _elevated;
    private readonly MonitorController _controller;
    private readonly DispatcherTimer _timer;
    private readonly TextBox _filterBox = new() { Width = 280, VerticalContentAlignment = VerticalAlignment.Center };
    private readonly TextBox _intervalBox = new() { Width = 50, Text = "1", VerticalContentAlignment = VerticalAlignment.Center };
    private readonly CheckBox _childrenBox = new() { Content = "Child procs", IsChecked = true, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
    private readonly CheckBox _udpBox = new() { Content = "UDP endpoints", IsChecked = true, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
    private readonly Label _pidsLabel = new() { Content = "PIDs: -", Foreground = GrayBrush };
    private readonly Label _statusLabel = new() { Content = "Ready", Foreground = GrayBrush };
    private readonly Label _modeLabel = new() { Content = "Connection events: not attached", Foreground = GrayBrush };
    private readonly Label _statsLabel = new() { Content = "Sockets: 0 | UDP: 0 | Active now: 0 | PIDs: 0 (target: 0)", Foreground = GrayBrush };
    private readonly TextBlock _diagnosticsText = new()
    {
        Foreground = GrayBrush,
        FontSize = 11,
        TextWrapping = TextWrapping.Wrap,
        Margin = new Thickness(0, 2, 0, 0),
    };
    private readonly TextBox _journal = new()
    {
        IsReadOnly = true,
        AcceptsReturn = true,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
        FontFamily = new FontFamily("Consolas"),
        TextWrapping = TextWrapping.NoWrap,
        MinHeight = 240,
    };

    private Button _startButton = null!;
    private Button _stopButton = null!;
    private Button _findButton = null!;
    private Button _listButton = null!;
    private bool _busy;

    public MainWindow(bool elevated)
    {
        _elevated = elevated;
        Title = AppTitle + (elevated ? " [ADMIN]" : " [limited - run as Admin]");
        Width = 1020;
        Height = 720;
        MinWidth = 820;
        MinHeight = 520;
        Content = BuildUi();

        _controller = new MonitorController(
            new ProcessSnapshotSource(),
            new SocketSnapshotSource(),
            () => new EtwSourceAdapter());
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(200) };
        _timer.Tick += (_, _) => Refresh();
        Loaded += (_, _) =>
        {
            _timer.Start();
            Refresh();
        };
        Closed += (_, _) =>
        {
            _timer.Stop();
            _controller.Dispose();
        };
    }

    private UIElement BuildUi()
    {
        var grid = new Grid { Margin = new Thickness(8) };
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var selection = new GroupBox { Header = "Process Selection", Padding = new Thickness(8) };
        var selectionStack = new StackPanel();
        var row1 = new StackPanel { Orientation = Orientation.Horizontal };
        row1.Children.Add(new Label { Content = "Name:", VerticalAlignment = VerticalAlignment.Center });
        row1.Children.Add(_filterBox);
        _findButton = CreateButton("Find", FindClicked);
        _listButton = CreateButton("List All", ListAllClicked);
        row1.Children.Add(_findButton);
        row1.Children.Add(_listButton);
        row1.Children.Add(new Label { Content = "Every(s):", Margin = new Thickness(16, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
        row1.Children.Add(_intervalBox);
        row1.Children.Add(_childrenBox);
        row1.Children.Add(_udpBox);
        selectionStack.Children.Add(row1);
        selectionStack.Children.Add(_pidsLabel);
        selection.Content = selectionStack;
        Grid.SetRow(selection, 0);
        grid.Children.Add(selection);

        var controls = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        _startButton = CreateButton("Start", StartClicked);
        _stopButton = CreateButton("Stop", StopClicked);
        _stopButton.IsEnabled = false;
        controls.Children.Add(_startButton);
        controls.Children.Add(_stopButton);
        controls.Children.Add(CreateButton("Export", ExportClicked));
        controls.Children.Add(CreateButton("Clear", ClearClicked));
        controls.Children.Add(_statusLabel);
        Grid.SetRow(controls, 1);
        grid.Children.Add(controls);

        var stats = new StackPanel { Margin = new Thickness(0, 4, 0, 6) };
        var counters = new StackPanel { Orientation = Orientation.Horizontal };
        counters.Children.Add(_statsLabel);
        counters.Children.Add(new Label { Content = "   " });
        counters.Children.Add(_modeLabel);
        stats.Children.Add(counters);
        stats.Children.Add(_diagnosticsText);
        Grid.SetRow(stats, 2);
        grid.Children.Add(stats);

        var journalFrame = new GroupBox { Header = "Journal", Padding = new Thickness(4) };
        journalFrame.Content = _journal;
        Grid.SetRow(journalFrame, 3);
        grid.Children.Add(journalFrame);

        var hint = new Label
        {
            Foreground = GrayBrush,
            Content = "TCP states are confirmed; UDP lines show the local endpoint only - "
                + "Windows reports no peer or state for it. Names come only from DNS queries of the watched process.",
        };
        Grid.SetRow(hint, 4);
        grid.Children.Add(hint);

        return grid;
    }

    private static Button CreateButton(string text, RoutedEventHandler handler)
    {
        var button = new Button
        {
            Content = text,
            Padding = new Thickness(12, 3, 12, 3),
            Margin = new Thickness(4, 0, 0, 0),
        };
        button.Click += handler;
        return button;
    }

    private void Refresh()
    {
        var lines = _controller.DrainMessages();
        if (lines.Count > 0)
        {
            AppendLines(lines);
        }

        _statsLabel.Content = _controller.StatisticsText;
        _diagnosticsText.Text = string.Join(" | ", _controller.DiagnosticsSnapshot.ToLines());
        _statusLabel.Content = _controller.Status;
        SetStatusColor(_controller.Status);
        _modeLabel.Content = _controller.EventsAvailable
            ? "Connection events: on"
            : "Connection events: sockets only";
        _modeLabel.Foreground = _controller.EventsAvailable ? GreenBrush : GrayBrush;
        _startButton.IsEnabled = !_busy && _controller.CanStart;
        _stopButton.IsEnabled = !_busy && _controller.CanStop;
        _findButton.IsEnabled = !_busy;
        _listButton.IsEnabled = !_busy;
        UpdatePidsLabel();
    }

    private void AppendLines(IReadOnlyList<JournalEntry> lines)
    {
        var builder = new System.Text.StringBuilder();
        foreach (var line in lines)
        {
            builder.Append(line.ToDisplayLine()).Append('\n');
        }

        _journal.AppendText(builder.ToString());
        TrimJournalText();
        _journal.ScrollToEnd();
    }

    private async void StartClicked(object sender, RoutedEventArgs e)
    {
        if (!TryParseInterval(out var interval))
        {
            SetStatus("Every(s) must be a number between 0.5 and 60.");
            return;
        }

        _busy = true;
        Refresh();
        try
        {
            var result = await _controller.StartAsync(
                _filterBox.Text,
                interval,
                _childrenBox.IsChecked == true,
                _udpBox.IsChecked == true);
            if (result.Started)
            {
                // The session starts from an empty journal; rebuild the text from it so a
                // timer tick that drained the banner early cannot hide it.
                ReloadJournalFromController();
            }

            SetStatus(result.Message);
        }
        finally
        {
            _busy = false;
            Refresh();
        }
    }

    private async void StopClicked(object sender, RoutedEventArgs e)
    {
        _busy = true;
        Refresh();
        _statusLabel.Content = "Stopping...";
        try
        {
            var message = await _controller.StopAsync(TimeSpan.FromSeconds(5));
            SetStatus(message);
        }
        finally
        {
            _busy = false;
            Refresh();
        }
    }

    private async void FindClicked(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }

        var needle = _filterBox.Text.Trim();
        if (needle.Length == 0)
        {
            SetStatus("Enter part of the process name or path first.");
            return;
        }

        _busy = true;
        Refresh();
        try
        {
            var scan = await _controller.ScanProcessesAsync(TimeSpan.FromSeconds(5));
            if (!scan.Ok)
            {
                _pidsLabel.Content = "PIDs: scan failed";
                _pidsLabel.Foreground = RedBrush;
                SetStatus("Process scan failed: " + scan.Error);
                return;
            }

            var pids = ProcessFilter.FindByNeedle(needle, scan.Rows);
            _pidsLabel.Content = pids.Count == 0
                ? "PIDs: not found"
                : "PIDs: " + string.Join(", ", pids.OrderBy(pid => pid));
            _pidsLabel.Foreground = pids.Count == 0 ? RedBrush : GreenBrush;
            SetStatus(pids.Count == 0 ? "PIDs: not found" : "PIDs: " + pids.Count.ToString(CultureInfo.InvariantCulture));
        }
        finally
        {
            _busy = false;
            Refresh();
        }
    }

    private async void ListAllClicked(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }

        _busy = true;
        Refresh();
        ProcessScanResult scan;
        try
        {
            scan = await _controller.ScanProcessesAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            _busy = false;
            Refresh();
        }

        if (!scan.Ok)
        {
            SetStatus("Process scan failed: " + scan.Error);
            return;
        }

        var rows = scan.Rows;
        var dialog = new Window
        {
            Title = "All processes",
            Owner = this,
            Width = 640,
            Height = 480,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
        };
        var panel = new DockPanel { Margin = new Thickness(8) };
        var search = new TextBox { Margin = new Thickness(0, 0, 0, 6) };
        DockPanel.SetDock(search, Dock.Top);
        panel.Children.Add(search);
        var list = new ListBox { FontFamily = new FontFamily("Consolas") };
        panel.Children.Add(list);
        dialog.Content = panel;

        void Fill()
        {
            var text = search.Text.Trim();
            list.Items.Clear();
            foreach (var row in rows.Where(row => text.Length == 0
                || row.Name.Contains(text, StringComparison.OrdinalIgnoreCase)
                || (row.ExecutablePath != null && row.ExecutablePath.Contains(text, StringComparison.OrdinalIgnoreCase))))
            {
                list.Items.Add(new ProcessItem(row));
            }
        }

        search.TextChanged += (_, _) => Fill();
        list.MouseDoubleClick += (_, _) =>
        {
            if (list.SelectedItem is ProcessItem item)
            {
                _filterBox.Text = item.Row.Name;
                dialog.Close();
                FindClicked(this, new RoutedEventArgs());
            }
        };
        Fill();
        dialog.ShowDialog();
    }

    private void ExportClicked(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Export the journal",
            FileName = "connectmonitor-export-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".txt",
            Filter = "Text files (*.txt)|*.txt|All files (*.*)|*.*",
            DefaultExt = ".txt",
        };
        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var path = _controller.Export(dialog.FileName);
            SetStatus("Exported: " + path);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            SetStatus("Export failed: " + exception.Message);
        }
    }

    private void ClearClicked(object sender, RoutedEventArgs e)
    {
        _controller.Clear();
        _journal.Clear();
        SetStatus("Cleared");
    }

    private void ReloadJournalFromController()
    {
        // One atomic copy of the journal and the queue: a line added meanwhile is either in
        // the copy or arrives as the next delta, so the text matches the export exactly.
        var entries = _controller.TakeJournalSnapshot();
        var builder = new System.Text.StringBuilder();
        foreach (var entry in entries)
        {
            builder.Append(entry.ToDisplayLine()).Append('\n');
        }

        _journal.Text = builder.ToString();
        TrimJournalText();
        _journal.ScrollToEnd();
    }

    private void TrimJournalText()
    {
        if (_journal.Text.Length <= MaxJournalCharacters)
        {
            return;
        }

        var cut = _journal.Text.IndexOf('\n', _journal.Text.Length - MaxJournalCharacters / 2);
        if (cut > 0)
        {
            _journal.Text = _journal.Text.Substring(cut + 1);
        }
    }

    private void UpdatePidsLabel()
    {
        if (_controller.IsRunning)
        {
            var pids = _controller.TargetPids;
            _pidsLabel.Content = pids.Count == 0
                ? "PIDs: not found"
                : "PIDs: " + string.Join(", ", pids);
            _pidsLabel.Foreground = pids.Count == 0 ? RedBrush : GreenBrush;
        }
    }

    private bool TryParseInterval(out TimeSpan interval)
    {
        interval = TimeSpan.FromSeconds(1);
        var text = _intervalBox.Text.Trim().Replace(',', '.');
        if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds))
        {
            return false;
        }

        interval = TimeSpan.FromSeconds(seconds);
        return interval >= SessionRequest.MinimumInterval && interval <= SessionRequest.MaximumInterval;
    }

    private void SetStatus(string text)
    {
        _statusLabel.Content = text;
        SetStatusColor(text);
    }

    private void SetStatusColor(string text)
    {
        var lower = text.ToLowerInvariant();
        _statusLabel.Foreground = lower.Contains("failed", StringComparison.Ordinal)
            || lower.Contains("not found", StringComparison.Ordinal)
            || lower.Contains("must be", StringComparison.Ordinal)
            ? RedBrush
            : lower.Contains("monitoring", StringComparison.Ordinal) || lower.Contains("exported", StringComparison.Ordinal)
                ? GreenBrush
                : GrayBrush;
    }

    /// <summary>One line of the "List All" dialog.</summary>
    private sealed class ProcessItem
    {
        public ProcessItem(ProcessRow row)
        {
            Row = row;
        }

        public ProcessRow Row { get; }

        public override string ToString()
        {
            return string.Format(
                CultureInfo.InvariantCulture,
                "{0,7}  {1}  {2}",
                Row.Pid,
                Row.Name,
                Row.ExecutablePath ?? "(path not readable)");
        }
    }
}
