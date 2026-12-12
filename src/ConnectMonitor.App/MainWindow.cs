using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Media.Imaging;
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
    private const int MaxJournalCharacters = 400_000;
    private const int MaxShownPids = 5;

    private static readonly Brush WindowBrush = Solid(0x1E, 0x1E, 0x1E);
    private static readonly Brush SurfaceBrush = Solid(0x25, 0x25, 0x26);
    private static readonly Brush FieldBrush = Solid(0x2A, 0x2A, 0x2B);
    private static readonly Brush HoverBrush = Solid(0x33, 0x33, 0x35);
    private static readonly Brush SelectionBrush = Solid(0x0B, 0x4A, 0x7A);
    private static readonly Brush EdgeBrush = Solid(0x3F, 0x3F, 0x46);
    private static readonly Brush GrayBrush = Solid(0x9C, 0x9C, 0x9C);
    private static readonly Brush TextBrush = Solid(0xD6, 0xD6, 0xD6);
    private static readonly Brush GreenBrush = Solid(0x3F, 0xB9, 0x50);
    private static readonly Brush RedBrush = Solid(0xF4, 0x87, 0x71);
    private static string? _buildStamp;

    /// <summary>
    /// One row of the process dialog: the pid in a column of its own, then the name, then the
    /// whole executable path. The path column takes the rest of the width and wraps its text,
    /// so a long path is fully readable instead of being cut at the window edge.
    /// </summary>
    private static readonly DataTemplate ProcessRowTemplate = (DataTemplate)System.Windows.Markup.XamlReader.Parse(@"
<DataTemplate xmlns=""http://schemas.microsoft.com/winfx/2006/xaml/presentation""
              xmlns:x=""http://schemas.microsoft.com/winfx/2006/xaml"">
  <Grid>
    <Grid.ColumnDefinitions>
      <ColumnDefinition Width=""Auto"" />
      <ColumnDefinition Width=""Auto"" />
      <ColumnDefinition Width=""*"" />
    </Grid.ColumnDefinitions>
    <TextBlock Grid.Column=""0"" Text=""{Binding Pid}"" MinWidth=""76"" TextAlignment=""Right"" Margin=""0,0,12,0"" />
    <TextBlock Grid.Column=""1"" Text=""{Binding Name}"" MinWidth=""200"" Margin=""0,0,12,0"" />
    <TextBlock Grid.Column=""2"" Text=""{Binding Path}"" TextWrapping=""Wrap"" ToolTip=""{Binding Path}"" />
  </Grid>
</DataTemplate>");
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
        Background = SurfaceBrush,
        Foreground = TextBrush,
        BorderBrush = EdgeBrush,
    };

    private Button _startButton = null!;
    private Button _stopButton = null!;
    private Button _findButton = null!;
    private Button _listButton = null!;
    private bool _busy;

    public MainWindow(bool elevated)
    {
        _elevated = elevated;
        Title = AppTitle() + (elevated ? " [ADMIN]" : " [limited - run as Admin]") + " - build " + BuildStamp();
        Icon = LoadWindowIcon();
        Width = 1020;
        Height = 720;
        MinWidth = 820;
        MinHeight = 520;
        ApplyTheme(this);
        Content = BuildUi();

        _controller = new MonitorController(
            new ProcessSnapshotSource(),
            new SocketSnapshotSource(),
            () => new EtwSourceAdapter(),
            journalOptions: new JournalOptions { Version = ProductVersion() });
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

        var selection = new GroupBox { Header = HeaderText("Process Selection"), Padding = new Thickness(8) };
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

        var journalFrame = new GroupBox { Header = HeaderText("Journal"), Padding = new Thickness(4) };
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

    private static TextBlock HeaderText(string text)
    {
        // The stock header renders with the system colour, which is dark on the dark theme.
        return new TextBlock { Text = text, Foreground = TextBrush, FontWeight = FontWeights.SemiBold };
    }

    private static SolidColorBrush Solid(byte red, byte green, byte blue)
    {
        var brush = new SolidColorBrush(Color.FromRgb(red, green, blue));
        brush.Freeze();
        return brush;
    }

    /// <summary>
    /// The dark theme: window, text fields, lists and buttons of this window and of the
    /// process dialog. Buttons get a flat template, because the stock one paints a light
    /// face over any background it is given.
    /// </summary>
    private static void ApplyTheme(Window window)
    {
        window.Background = WindowBrush;
        window.Foreground = TextBrush;
        window.Resources = CreateThemeResources();
    }

    private static ResourceDictionary CreateThemeResources()
    {
        var resources = new ResourceDictionary();

        var label = new Style(typeof(Label));
        label.Setters.Add(new Setter(ForegroundProperty, TextBrush));
        resources.Add(typeof(Label), label);

        // No implicit TextBlock style: a style setter beats inheritance, so it would paint
        // over the green and red text that the window sets on purpose. Plain text blocks
        // inherit the window foreground instead.

        var textBox = new Style(typeof(TextBox));
        textBox.Setters.Add(new Setter(BackgroundProperty, FieldBrush));
        textBox.Setters.Add(new Setter(ForegroundProperty, TextBrush));
        textBox.Setters.Add(new Setter(BorderBrushProperty, EdgeBrush));
        textBox.Setters.Add(new Setter(TextBoxBase.CaretBrushProperty, TextBrush));
        resources.Add(typeof(TextBox), textBox);

        var checkBox = new Style(typeof(CheckBox));
        checkBox.Setters.Add(new Setter(ForegroundProperty, TextBrush));
        checkBox.Setters.Add(new Setter(TemplateProperty, CheckBoxTemplate()));
        resources.Add(typeof(CheckBox), checkBox);

        var scrollBar = new Style(typeof(ScrollBar));
        scrollBar.Setters.Add(new Setter(BackgroundProperty, SurfaceBrush));
        scrollBar.Setters.Add(new Setter(BorderBrushProperty, EdgeBrush));
        scrollBar.Setters.Add(new Setter(TemplateProperty, ScrollBarTemplate()));
        resources.Add(typeof(ScrollBar), scrollBar);

        var button = new Style(typeof(Button));
        button.Setters.Add(new Setter(BackgroundProperty, FieldBrush));
        button.Setters.Add(new Setter(ForegroundProperty, TextBrush));
        button.Setters.Add(new Setter(BorderBrushProperty, EdgeBrush));
        button.Setters.Add(new Setter(BorderThicknessProperty, new Thickness(1)));
        button.Setters.Add(new Setter(TemplateProperty, FlatButtonTemplate()));
        var buttonHover = new Trigger { Property = IsMouseOverProperty, Value = true };
        buttonHover.Setters.Add(new Setter(BackgroundProperty, HoverBrush));
        button.Triggers.Add(buttonHover);
        var buttonPressed = new Trigger { Property = ButtonBase.IsPressedProperty, Value = true };
        buttonPressed.Setters.Add(new Setter(BackgroundProperty, SelectionBrush));
        button.Triggers.Add(buttonPressed);
        var buttonDisabled = new Trigger { Property = IsEnabledProperty, Value = false };
        buttonDisabled.Setters.Add(new Setter(ForegroundProperty, GrayBrush));
        button.Triggers.Add(buttonDisabled);
        resources.Add(typeof(Button), button);

        var groupBox = new Style(typeof(GroupBox));
        groupBox.Setters.Add(new Setter(ForegroundProperty, TextBrush));
        groupBox.Setters.Add(new Setter(BorderBrushProperty, EdgeBrush));
        resources.Add(typeof(GroupBox), groupBox);

        var listBox = new Style(typeof(ListBox));
        listBox.Setters.Add(new Setter(BackgroundProperty, SurfaceBrush));
        listBox.Setters.Add(new Setter(ForegroundProperty, TextBrush));
        listBox.Setters.Add(new Setter(BorderBrushProperty, EdgeBrush));
        resources.Add(typeof(ListBox), listBox);

        var listItem = new Style(typeof(ListBoxItem));
        listItem.Setters.Add(new Setter(BackgroundProperty, SurfaceBrush));
        listItem.Setters.Add(new Setter(ForegroundProperty, TextBrush));
        var itemHover = new Trigger { Property = IsMouseOverProperty, Value = true };
        itemHover.Setters.Add(new Setter(BackgroundProperty, HoverBrush));
        listItem.Triggers.Add(itemHover);
        var itemSelected = new Trigger { Property = ListBoxItem.IsSelectedProperty, Value = true };
        itemSelected.Setters.Add(new Setter(BackgroundProperty, SelectionBrush));
        itemSelected.Setters.Add(new Setter(ForegroundProperty, Brushes.White));
        listItem.Triggers.Add(itemSelected);
        resources.Add(typeof(ListBoxItem), listItem);

        return resources;
    }

    private static ControlTemplate FlatButtonTemplate()
    {
        var border = new FrameworkElementFactory(typeof(Border));
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(BackgroundProperty));
        border.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(BorderBrushProperty));
        border.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(BorderThicknessProperty));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(3));

        var content = new FrameworkElementFactory(typeof(ContentPresenter));
        content.SetValue(HorizontalAlignmentProperty, HorizontalAlignment.Center);
        content.SetValue(VerticalAlignmentProperty, VerticalAlignment.Center);
        content.SetValue(MarginProperty, new TemplateBindingExtension(PaddingProperty));
        border.AppendChild(content);

        var template = new ControlTemplate(typeof(Button)) { VisualTree = border };
        return template;
    }

    /// <summary>
    /// A dark scroll bar: a track with a draggable thumb and invisible page buttons, so the
    /// stock light arrows do not appear inside the dark journal and list.
    /// </summary>
    private static ControlTemplate ScrollBarTemplate()
    {
        return ParseTemplate(@"
<ControlTemplate xmlns=""http://schemas.microsoft.com/winfx/2006/xaml/presentation""
                 xmlns:x=""http://schemas.microsoft.com/winfx/2006/xaml""
                 TargetType=""ScrollBar"">
  <Grid Background=""#252526"">
    <Track x:Name=""PART_Track"" IsDirectionReversed=""True"">
      <Track.DecreaseRepeatButton>
        <RepeatButton x:Name=""Decrease"" Command=""{x:Static ScrollBar.PageUpCommand}""
                      Opacity=""0"" Focusable=""False"" IsTabStop=""False"" />
      </Track.DecreaseRepeatButton>
      <Track.Thumb>
        <Thumb Background=""#3F3F46"">
          <Thumb.Template>
            <ControlTemplate TargetType=""Thumb"">
              <Border x:Name=""Face"" Background=""{TemplateBinding Background}"" CornerRadius=""4"" Margin=""2"" />
              <ControlTemplate.Triggers>
                <Trigger Property=""IsMouseOver"" Value=""True"">
                  <Setter TargetName=""Face"" Property=""Background"" Value=""#4A4A52"" />
                </Trigger>
                <Trigger Property=""IsDragging"" Value=""True"">
                  <Setter TargetName=""Face"" Property=""Background"" Value=""#5A5A64"" />
                </Trigger>
              </ControlTemplate.Triggers>
            </ControlTemplate>
          </Thumb.Template>
        </Thumb>
      </Track.Thumb>
      <Track.IncreaseRepeatButton>
        <RepeatButton x:Name=""Increase"" Command=""{x:Static ScrollBar.PageDownCommand}""
                      Opacity=""0"" Focusable=""False"" IsTabStop=""False"" />
      </Track.IncreaseRepeatButton>
    </Track>
  </Grid>
  <ControlTemplate.Triggers>
    <Trigger Property=""Orientation"" Value=""Vertical"">
      <Setter Property=""Width"" Value=""12"" />
    </Trigger>
    <Trigger Property=""Orientation"" Value=""Horizontal"">
      <Setter Property=""Height"" Value=""12"" />
      <Setter TargetName=""PART_Track"" Property=""IsDirectionReversed"" Value=""False"" />
      <Setter TargetName=""Decrease"" Property=""Command"" Value=""{x:Static ScrollBar.PageLeftCommand}"" />
      <Setter TargetName=""Increase"" Property=""Command"" Value=""{x:Static ScrollBar.PageRightCommand}"" />
    </Trigger>
  </ControlTemplate.Triggers>
</ControlTemplate>");
    }

    /// <summary>
    /// The stock check box draws a light system box; this one is a dark square with a green
    /// mark, so the state stays readable on the dark theme.
    /// </summary>
    private static ControlTemplate CheckBoxTemplate()
    {
        return ParseTemplate(@"
<ControlTemplate xmlns=""http://schemas.microsoft.com/winfx/2006/xaml/presentation""
                 xmlns:x=""http://schemas.microsoft.com/winfx/2006/xaml""
                 TargetType=""CheckBox"">
  <StackPanel Orientation=""Horizontal"">
    <Border x:Name=""Box"" Width=""14"" Height=""14"" CornerRadius=""2"" BorderThickness=""1""
            BorderBrush=""#3F3F46"" Background=""#2A2A2B""
            VerticalAlignment=""Center"" Margin=""0,0,6,0"">
      <Path x:Name=""Mark"" Data=""M 2,7 L 5,10 L 11,3"" Stroke=""#3FB950"" StrokeThickness=""2""
            Visibility=""Hidden"" HorizontalAlignment=""Center"" VerticalAlignment=""Center"" />
    </Border>
    <ContentPresenter RecognizesAccessKey=""True"" VerticalAlignment=""Center"" />
  </StackPanel>
  <ControlTemplate.Triggers>
    <Trigger Property=""IsChecked"" Value=""True"">
      <Setter TargetName=""Mark"" Property=""Visibility"" Value=""Visible"" />
      <Setter TargetName=""Box"" Property=""BorderBrush"" Value=""#3FB950"" />
    </Trigger>
    <Trigger Property=""IsMouseOver"" Value=""True"">
      <Setter TargetName=""Box"" Property=""BorderBrush"" Value=""#D6D6D6"" />
    </Trigger>
  </ControlTemplate.Triggers>
</ControlTemplate>");
    }

    private static ControlTemplate ParseTemplate(string xaml)
    {
        return (ControlTemplate)System.Windows.Markup.XamlReader.Parse(xaml);
    }
    /// <summary>
    /// One pid with the executable it belongs to, as the Python version showed it; the
    /// list is cut at five pids so the label of a wide selection stays one line.
    /// </summary>
    private static string FormatPids(IReadOnlyList<int> pids, IReadOnlyDictionary<int, string>? names)
    {
        if (pids.Count == 0)
        {
            return "PIDs: not found";
        }

        var shown = new List<string>();
        foreach (var pid in pids.OrderBy(pid => pid).Take(MaxShownPids))
        {
            var text = pid.ToString(CultureInfo.InvariantCulture);
            if (names != null && names.TryGetValue(pid, out var name) && !string.IsNullOrEmpty(name))
            {
                text += "(" + name + ")";
            }

            shown.Add(text);
        }

        var label = "PIDs: " + string.Join(", ", shown);
        if (pids.Count > MaxShownPids)
        {
            label += " +" + (pids.Count - MaxShownPids).ToString(CultureInfo.InvariantCulture) + " more";
        }

        return label;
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
        _journal.AppendText(BuildJournalText(lines));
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
            _pidsLabel.Content = FormatPids(pids.OrderBy(pid => pid).ToArray(), ProcessFilter.NameMap(scan.Rows, pids));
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
            Title = "All processes - build " + BuildStamp(),
            Owner = this,
            Width = 900,
            Height = 560,
            MinWidth = 480,
            MinHeight = 320,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
        };
        dialog.Icon = LoadWindowIcon();
        ApplyTheme(dialog);
        var (panel, search, list) = CreateProcessDialogContent();
        dialog.Content = panel;
        void Fill()
        {
            var text = search.Text.Trim();
            list.Items.Clear();
            foreach (var row in rows
                .Where(row => text.Length == 0
                    || row.Name.Contains(text, StringComparison.OrdinalIgnoreCase)
                    || (row.ExecutablePath != null && row.ExecutablePath.Contains(text, StringComparison.OrdinalIgnoreCase)))
                .OrderBy(row => row.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(row => row.Pid))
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
        dialog.ContentRendered += (_, _) =>
        {
            // Diagnosis must never cost the dialog: the log is written and its path goes to the
            // status line, a failure there is reported the same way.
            try
            {
                ReportListLayout(dialog);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                SetStatus("List All: layout log unavailable: " + exception.Message);
            }
        };

        // The status line must keep the log path while the dialog is open, so the refresh that
        // rewrites it from the controller pauses for the modal window.
        _timer.Stop();
        try
        {
            dialog.ShowDialog();
        }
        finally
        {
            _timer.Start();
            Refresh();
        }
    }

    /// <summary>
    /// The content of the process dialog: the search box and the list. Built in one place so the
    /// render check draws exactly what the owner sees.
    /// </summary>
    internal static (DockPanel Panel, TextBox Search, ListBox List) CreateProcessDialogContent()
    {
        var panel = new DockPanel { Margin = new Thickness(8) };
        var search = new TextBox { Margin = new Thickness(0, 0, 0, 6) };
        DockPanel.SetDock(search, Dock.Top);
        panel.Children.Add(search);
        var list = CreateProcessList();
        panel.Children.Add(list);
        return (panel, search, list);
    }
    /// <summary>
    /// Writes the measured layout of the open dialog to a log and returns its path or the reason
    /// it could not be written. The numbers say which element cut a path, and the write time of
    /// the program file shows whether the running copy is the one that was just built.
    /// </summary>
    private string ReportListLayout(Window dialog)
    {
        var program = RunningFile();
        var text = string.Join(
            Environment.NewLine,
            new[]
            {
                "dialog actual=" + Number(dialog.ActualWidth) + "x" + Number(dialog.ActualHeight)
                    + " device=" + Number(dialog.Width) + "x" + Number(dialog.Height),
                "program: " + (program.Length == 0 ? "unknown" : program) + " written " + BuildStamp(),
                DescribeProcessListLayout(dialog),
            });

        foreach (var directory in LogDirectories())
        {
            try
            {
                Directory.CreateDirectory(directory);
                var path = Path.Combine(
                    directory,
                    "connectmonitor-list-layout-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".log");
                File.WriteAllText(path, text, JournalExport.Utf8);
                SetStatus("List All: layout log " + path);
                return path;
            }
            catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
            {
                // The next candidate gets a turn; the reason is shown if every one fails.
                if (directory == LogDirectories().Last())
                {
                    SetStatus("List All: layout log failed: " + exception.Message);
                    return "unavailable: " + exception.Message;
                }
            }
        }

        SetStatus("List All: layout log failed: no writable directory");
        return "unavailable: no writable directory";
    }

    /// <summary>Where the layout log may live, the same order the checks use.</summary>
    private static IEnumerable<string> LogDirectories()
    {
        yield return Path.Combine(Path.GetTempPath(), "connectmonitor-layout-logs");
        yield return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ConnectMonitor",
            "logs");
        yield return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ConnectMonitor",
            "logs");
    }

    /// <summary>
    /// The exe this process was started from. A one-file build keeps the assemblies inside the
    /// exe, so naming the exe gives the same answer for a folder build and for a one-file build.
    /// </summary>
    private static string RunningFile()
    {
        return Environment.ProcessPath ?? string.Empty;
    }

    /// <summary>
    /// The version as the program shows it: the project file sets it once and both the window title
    /// and the export header follow, so a build never prints a stale number.
    /// </summary>
    internal static string ProductVersion()
    {
        var version = typeof(MainWindow).Assembly.GetName().Version;
        if (version == null)
        {
            return string.Empty;
        }

        if (version.Revision > 0)
        {
            return version.ToString();
        }

        return version.Build >= 0 ? version.ToString(3) : version.ToString(2);
    }

    /// <summary>The window title: the product name with the version from the assembly.</summary>
    private static string AppTitle()
    {
        var version = ProductVersion();
        return version.Length == 0 ? "Connection Monitor" : "Connection Monitor " + version;
    }

    /// <summary>Write time of the running program: what a screenshot shows to spot a stale copy.</summary>
    private static string BuildStamp()
    {
        if (_buildStamp != null)
        {
            return _buildStamp;
        }

        var file = RunningFile();
        _buildStamp = file.Length == 0 || !File.Exists(file)
            ? "unknown"
            : File.GetLastWriteTime(file).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        return _buildStamp;
    }

    /// <summary>
    /// The icon drawn by <c>scripts\make-icon.ps1</c> and embedded into the assembly: the window,
    /// the task bar, the shortcut and the setup all show the same mark.
    /// </summary>
    internal static ImageSource LoadWindowIcon()
    {
        var icon = new BitmapImage(new Uri("pack://application:,,,/Assets/connectmonitor.ico", UriKind.Absolute));
        icon.Freeze();
        return icon;
    }

    /// <summary>
    /// The process list of the dialog. A long path wraps inside the row instead of running
    /// past the window edge or hiding behind a sideways scroll: whatever the window width,
    /// the whole path is on screen.
    /// </summary>
    internal static ListBox CreateProcessList()
    {
        var list = new ListBox
        {
            FontFamily = new FontFamily("Consolas"),
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            ItemTemplate = ProcessRowTemplate,
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(list, ScrollBarVisibility.Disabled);
        return list;
    }

    /// <summary>
    /// Lays the real list out at a narrow width without showing it and reports what a long path
    /// does there: it must wrap, nothing may stick out of its text block, and the row must grow
    /// taller than one line. This is the check the owner's screenshot failed.
    /// </summary>
    internal static (bool Wraps, bool FitsWidth, double PathWidth, double RowHeight) MeasureProcessList(double width = 460)
    {
        var list = CreateProcessList();
        var path = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        list.Items.Add(new ProcessItem(new ProcessRow(4242, 1, "chrome.exe", path, null)));

        var host = new Border { Width = width, Height = 240, Background = SurfaceBrush, Child = list, Resources = ThemeResources() };
        host.Measure(new Size(width, 240));
        host.Arrange(new Rect(0, 0, width, 240));
        host.UpdateLayout();

        var item = FindFirst<ListBoxItem>(list);
        var block = item == null ? null : FindPathText(item);
        if (item == null || block == null)
        {
            return (false, false, 0, 0);
        }

        return (
            block.TextWrapping == TextWrapping.Wrap,
            block.ActualWidth + 0.5 >= block.DesiredSize.Width,
            block.ActualWidth,
            item.ActualHeight);
    }

    private static TextBlock? FindPathText(DependencyObject root)
    {
        var blocks = new List<TextBlock>();
        Collect(root, blocks);
        TextBlock? widest = null;
        foreach (var block in blocks)
        {
            if (widest == null || block.Text.Length > widest.Text.Length)
            {
                widest = block;
            }
        }

        return widest;
    }

    /// <summary>The theme resources, so a preview can be laid out outside the window.</summary>
    internal static ResourceDictionary ThemeResources()
    {
        return CreateThemeResources();
    }

    /// <summary>
    /// The real process list with sample rows in a fixed-size frame, without a window. Used by
    /// <c>--render-check</c> to judge the row layout from a picture.
    /// </summary>
    internal static FrameworkElement BuildProcessListHarness(IReadOnlyList<ProcessRow> rows, double width, double height)
    {
        var list = CreateProcessList();
        foreach (var row in rows)
        {
            list.Items.Add(new ProcessItem(row));
        }

        return new Border
        {
            Background = SurfaceBrush,
            Width = width,
            Height = height,
            Resources = ThemeResources(),
            Child = list,
        };
    }

    /// <summary>Puts the rows into a process list; shared by the dialog and the render check.</summary>
    internal static void FillProcessList(ListBox list, IReadOnlyList<ProcessRow> rows)
    {
        foreach (var row in rows)
        {
            list.Items.Add(new ProcessItem(row));
        }
    }
    /// <summary>
    /// Everything that decides whether a row shows its whole path: the sizes of the list, the
    /// row and every text block, the wrapping mode and the clipping that actually happened.
    /// </summary>
    internal static string DescribeProcessListLayout(FrameworkElement host)
    {
        var lines = new List<string>();
        var list = FindFirst<ListBox>(host);
        if (list == null)
        {
            return "layout: the list was not built";
        }

        var dpi = VisualTreeHelper.GetDpi(list);
        lines.Add("dpi=" + Number(dpi.DpiScaleX) + "x" + Number(dpi.DpiScaleY));
        var viewer = FindFirst<ScrollViewer>(list);
        lines.Add("list actual=" + Number(list.ActualWidth) + "x" + Number(list.ActualHeight)
            + " align=" + list.HorizontalContentAlignment
            + " panel=" + (list.ItemsPanel?.LoadContent()?.GetType().Name ?? "none")
            + " extent=" + Number(viewer?.ExtentWidth ?? 0)
            + " viewport=" + Number(viewer?.ViewportWidth ?? 0)
            + " hscroll=" + (viewer?.ComputedHorizontalScrollBarVisibility.ToString() ?? "none")
            + " realized-panel=" + RealizedPanelName(list));
        lines.Add("items=" + list.Items.Count.ToString(CultureInfo.InvariantCulture));
        var item = FindFirst<ListBoxItem>(list);
        if (item == null)
        {
            lines.Add("layout: no row was generated");
            return string.Join(Environment.NewLine, lines);
        }

        lines.Add("row actual=" + Number(item.ActualWidth) + "x" + Number(item.ActualHeight)
            + " align=" + item.HorizontalContentAlignment);
        var blocks = new List<TextBlock>();
        Collect(item, blocks);
        foreach (var block in blocks)
        {
            lines.Add("text=\"" + block.Text + "\""
                + " actual=" + Number(block.ActualWidth) + "x" + Number(block.ActualHeight)
                + " desired=" + Number(block.DesiredSize.Width) + "x" + Number(block.DesiredSize.Height)
                + " wrap=" + block.TextWrapping
                + " trim=" + block.TextTrimming
                + " font=" + ((block.FontFamily?.Source) ?? "?") + "/" + Number(block.FontSize)
                + " margin=" + block.Margin
                + " clipped=" + (block.ActualWidth + block.Margin.Left + block.Margin.Right + 0.5 < block.DesiredSize.Width));
        }

        return string.Join(Environment.NewLine, lines);
    }
    /// <summary>One line with the facts that decide a cut path, for the render check of the dialog.</summary>
    internal static string SummarizeProcessListLayout(FrameworkElement host)
    {
        var list = FindFirst<ListBox>(host);
        if (list == null)
        {
            return "layout: the list was not built";
        }

        var dpi = VisualTreeHelper.GetDpi(list);
        var viewer = FindFirst<ScrollViewer>(list);
        var item = FindFirst<ListBoxItem>(list);
        var block = item == null ? null : FindPathText(item);
        return "layout: dpi=" + Number(dpi.DpiScaleX)
            + " panel=" + RealizedPanelName(list)
            + " list=" + Number(list.ActualWidth)
            + " row=" + (item == null ? "none" : Number(item.ActualWidth) + "x" + Number(item.ActualHeight))
            + " path=" + (block == null ? "none" : Number(block.ActualWidth) + "x" + Number(block.ActualHeight))
            + " wrap=" + (block?.TextWrapping.ToString() ?? "none")
            + " clipped=" + (block != null && block.ActualWidth + 0.5 < block.DesiredSize.Width)
            + " items=" + list.Items.Count.ToString(CultureInfo.InvariantCulture);
    }
    private static string Number(double value)
    {
        return value.ToString("0.0", CultureInfo.InvariantCulture);
    }

    /// <summary>The panel that actually stacks the rows, not the one asked for in the template.</summary>
    private static string RealizedPanelName(ListBox list)
    {
        var presenter = FindFirst<ItemsPresenter>(list);
        if (presenter == null || VisualTreeHelper.GetChildrenCount(presenter) == 0)
        {
            return "none";
        }

        return VisualTreeHelper.GetChild(presenter, 0).GetType().Name;
    }

    private static T? FindFirst<T>(DependencyObject root)
        where T : DependencyObject
    {
        if (root is T found)
        {
            return found;
        }

        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var index = 0; index < count; index++)
        {
            var child = FindFirst<T>(VisualTreeHelper.GetChild(root, index));
            if (child != null)
            {
                return child;
            }
        }

        return null;
    }

    private static void Collect(DependencyObject root, List<TextBlock> blocks)
    {
        if (root is TextBlock block)
        {
            blocks.Add(block);
        }

        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var index = 0; index < count; index++)
        {
            Collect(VisualTreeHelper.GetChild(root, index), blocks);
        }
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
        _journal.Text = BuildJournalText(entries);
        TrimJournalText();
        _journal.ScrollToEnd();
    }

    /// <summary>
    /// Text of the given journal lines: one display line each, every one closed by a newline.
    /// Both the appended batch and the rebuilt journal come from here, so the two paths cannot
    /// drift apart when the line format changes.
    /// </summary>
    private static string BuildJournalText(IReadOnlyList<JournalEntry> entries)
    {
        var builder = new System.Text.StringBuilder();
        foreach (var entry in entries)
        {
            builder.Append(entry.ToDisplayLine()).Append('\n');
        }

        return builder.ToString();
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
            _pidsLabel.Content = FormatPids(pids, _controller.ProcessNames);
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

    /// <summary>One row of the "List All" dialog, bound by <see cref="ProcessRowTemplate"/>.</summary>
    private sealed class ProcessItem
    {
        public ProcessItem(ProcessRow row)
        {
            Row = row;
            Pid = row.Pid.ToString(CultureInfo.InvariantCulture);
            Name = row.Name;
            Path = row.ExecutablePath ?? "(path not readable)";
        }

        public ProcessRow Row { get; }

        public string Pid { get; }

        public string Name { get; }

        /// <summary>The whole executable path: the row has room for it and a tooltip repeats it.</summary>
        public string Path { get; }

        public override string ToString()
        {
            return string.Format(CultureInfo.InvariantCulture, "{0,7}  {1}  {2}", Pid, Name, Path);
        }
    }
}
