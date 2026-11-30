using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace ConnectMonitor.Checks;

/// <summary>
/// Child process of the ETW check. It makes exactly two things observable by the
/// provider: one TCP connection to the loopback listener of the parent and one DNS
/// query for the given name. Both belong to this process, so the parent can verify
/// that the events name the right owner.
///
/// Exit codes: 0 the name resolved, 3 the name did not resolve, 4 the connection failed,
/// 5 a step timed out. A resolved name is the only case in which an answer event must
/// exist.
/// </summary>
internal static class TrafficChild
{
    private const int ConnectTimeoutMilliseconds = 5000;
    private const int ResolveTimeoutMilliseconds = 8000;
    private const int KeepOpenMilliseconds = 400;

    public static int Run(string[] args)
    {
        if (args.Length < 3)
        {
            Console.Error.WriteLine("traffic needs: <port> <dns-name>");
            return 2;
        }

        if (!int.TryParse(args[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var port) || port <= 0 || port > 65535)
        {
            Console.Error.WriteLine("traffic: invalid port: " + args[1]);
            return 2;
        }

        var name = args[2];
        Console.WriteLine(string.Format(
            CultureInfo.InvariantCulture,
            "child[{0}]: connecting to 127.0.0.1:{1}",
            Environment.ProcessId,
            port));

        using var client = new TcpClient();
        try
        {
            var connect = client.ConnectAsync(IPAddress.Loopback, port);
            if (!connect.Wait(ConnectTimeoutMilliseconds))
            {
                Console.Error.WriteLine("child: connect timed out after " + ConnectTimeoutMilliseconds.ToString(CultureInfo.InvariantCulture) + " ms");
                return 5;
            }
        }
        catch (Exception exception) when (exception is SocketException or AggregateException)
        {
            Console.Error.WriteLine("child: connect failed: " + exception.Message);
            return 4;
        }

        Console.WriteLine("child: tcp connected");

        IPAddress[] addresses;
        try
        {
            var resolve = Task.Run(() => Dns.GetHostAddresses(name));
            if (!resolve.Wait(ResolveTimeoutMilliseconds))
            {
                Console.Error.WriteLine("child: dns query timed out after " + ResolveTimeoutMilliseconds.ToString(CultureInfo.InvariantCulture) + " ms");
                return 5;
            }

            addresses = resolve.Result;
        }
        catch (Exception exception) when (exception is SocketException or AggregateException)
        {
            Console.Error.WriteLine("child: dns query failed: " + exception.Message);
            return 3;
        }

        Console.WriteLine(string.Format(
            CultureInfo.InvariantCulture,
            "child: dns answers={0}, first={1}",
            addresses.Length,
            addresses.Length == 0 ? "none" : addresses[0].ToString()));

        Thread.Sleep(KeepOpenMilliseconds);
        return addresses.Length > 0 ? 0 : 3;
    }
}
