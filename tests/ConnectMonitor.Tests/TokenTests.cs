using ConnectMonitor.Windows;

namespace ConnectMonitor.Tests;

/// <summary>
/// The token facts decide whether the window asks for elevation and what the ETW check
/// prints. They must never claim more rights than the token has: a restricted token can
/// carry an enabled Administrators group with the integrity level lowered.
/// </summary>
public sealed class TokenTests
{
    [Fact]
    public void TokenFactsReportAKnownIntegrityLevel()
    {
        var token = TokenFacts.Read();

        TestAssert.IsTrue(
            token.IntegrityLevel is "untrusted" or "low" or "medium" or "high" or "system" or "unknown",
            "the integrity level is one of the documented names: " + token.IntegrityLevel);
        TestAssert.AreEqual(
            token.Elevated && (token.IntegrityLevel == "high" || token.IntegrityLevel == "system"),
            token.CanCreateTraceSession,
            "the trace session is promised only for an elevated token above medium integrity");
    }
}
