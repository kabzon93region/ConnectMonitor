using System;

namespace ConnectMonitor.Checks;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            PrintUsage();
            return 2;
        }

        switch (args[0])
        {
            case "etw":
                return EtwCheck.Run(args);
            case "snapshot":
                return SnapshotCheck.Run(args);
            case "journal":
                return JournalCheck.Run(args);
            case "traffic":
                return TrafficChild.Run(args);
            case "parity":
                return ParityScenario.Run(args);
            case "parity-child":
                return ParityChild.Run(args);
            case "bench":
                return ParityBench.Run(args);
            case "sessions":
                return SessionsCheck.Run(args);
            case "help":
            case "--help":
            case "-h":
                PrintUsage();
                return 0;
            default:
                Console.Error.WriteLine("unknown command: " + args[0]);
                PrintUsage();
                return 2;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("ConnectMonitor.Checks <command>");
        Console.WriteLine("  etw      live check of Winsock-AFD and DNS-Client events; 0 pass, 1 mismatch, 2 no access or source");
        Console.WriteLine("  snapshot live check of the process and socket tables; 0 pass, 1 mismatch, 2 no source");
        Console.WriteLine("  journal  live check of journal lines and the export; 0 pass, 1 mismatch, 2 no source");
        Console.WriteLine("  traffic  internal: child process that makes one loopback connection and one DNS query");
        Console.WriteLine("  parity   compares the Python and the C# implementations on one live fixture; 0 pass, 1 mismatch, 2 setup");
        Console.WriteLine("  parity-child internal: foreign process holding sockets for the parity check");
        Console.WriteLine("  bench    measures the journal path on 10 000 observations, three repeats; 0 pass, 1 mismatch, 2 setup");
        Console.WriteLine("  sessions lists the trace sessions of this app; --clean also stops the sessions of dead owners; 0 pass, 1 mismatch, 2 no access");
        Console.WriteLine("  help     this text");
    }
}
