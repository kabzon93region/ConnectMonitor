using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;

namespace ConnectMonitor.Checks;

/// <summary>
/// Foreign process of the parity scenario: it is not the checker, so a selection by the
/// checker's name must not include it, while its sockets still have to appear in the
/// system tables. It holds a listening socket, a connected socket and one UDP endpoint,
/// records one refused attempt, writes the fixture facts to a JSON file and keeps the
/// sockets open long enough for both implementations to read the tables.
///
/// Exit codes: 0 the fixture is written and held, 2 a socket step failed.
/// </summary>
internal static class ParityChild
{
    private const int DefaultHoldMilliseconds = 6000;

    public static int Run(string[] args)
    {
        if (args.Length < 3)
        {
            Console.Error.WriteLine("parity-child needs: <parent-port> <json-path> [hold-ms]");
            return 2;
        }

        if (!int.TryParse(args[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var parentPort)
            || parentPort <= 0
            || parentPort > 65535)
        {
            Console.Error.WriteLine("parity-child: invalid parent port: " + args[1]);
            return 2;
        }

        var jsonPath = args[2];
        var hold = DefaultHoldMilliseconds;
        if (args.Length > 3 && int.TryParse(args[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) && parsed > 0)
        {
            hold = parsed;
        }

        var facts = new ParityChildFacts { Pid = Environment.ProcessId };
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        facts.ListenPort = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        facts.UdpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;

        using var client = new TcpClient();
        try
        {
            client.Connect(IPAddress.Loopback, parentPort);
        }
        catch (SocketException exception)
        {
            Console.Error.WriteLine("parity-child: connect to the parent failed: " + exception.Message);
            return 2;
        }

        facts.ConnectLocalPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;

        // A port bound and released right away is closed; connecting to it is refused by
        // the system, not by a timer of this tool.
        var closedPort = 0;
        using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            closedPort = ((IPEndPoint)probe.LocalEndPoint!).Port;
        }

        facts.RefusedPort = closedPort;
        using (var refused = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            refused.ReceiveTimeout = 1000;
            try
            {
                refused.Connect(IPAddress.Loopback, closedPort);
                facts.RefusedResult = "no-error";
            }
            catch (SocketException exception)
            {
                facts.RefusedResult = exception.SocketErrorCode.ToString();
            }
        }

        var options = new JsonSerializerOptions { WriteIndented = true };
        File.WriteAllText(jsonPath, JsonSerializer.Serialize(facts, options));
        Console.WriteLine(string.Format(
            CultureInfo.InvariantCulture,
            "parity-child: pid={0} listen={1} udp={2} connect={3} refused={4} result={5}",
            facts.Pid,
            facts.ListenPort,
            facts.UdpPort,
            facts.ConnectLocalPort,
            facts.RefusedPort,
            facts.RefusedResult));

        Thread.Sleep(hold);
        return 0;
    }

    internal sealed class ParityChildFacts
    {
        public int Pid { get; set; }

        public int ListenPort { get; set; }

        public int UdpPort { get; set; }

        public int ConnectLocalPort { get; set; }

        public int RefusedPort { get; set; }

        public string? RefusedResult { get; set; }
    }
}
