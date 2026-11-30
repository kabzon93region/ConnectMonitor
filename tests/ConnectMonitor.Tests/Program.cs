using System;

namespace ConnectMonitor.Tests;

internal static class Program
{
    private static int Main(string[] args)
    {
        string? filter = null;
        for (var index = 0; index < args.Length; index++)
        {
            if (string.Equals(args[index], "--filter", StringComparison.Ordinal) && index + 1 < args.Length)
            {
                filter = args[index + 1];
                index++;
            }
        }

        return TestRunner.Run(filter);
    }
}
