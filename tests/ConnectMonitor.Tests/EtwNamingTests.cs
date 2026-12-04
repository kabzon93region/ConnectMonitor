using System;
using ConnectMonitor.Windows;

namespace ConnectMonitor.Tests;

/// <summary>
/// The session name carries the owner pid and the moment it was made: the stale-session cleanup
/// reads both back to tell the session of a killed window from the session of a running copy, and
/// from the session of a newer process that inherited the same pid. The names are the only input,
/// so the parsing is checked here without starting a trace.
/// </summary>
public sealed class EtwNamingTests
{
    [Fact]
    public void UniqueNameCarriesThePrefixTheOwnerAndTheTicks()
    {
        var name = EtwSession.CreateUniqueName("connectmonitor");
        var before = DateTimeOffset.UtcNow.AddSeconds(-1);

        TestAssert.AreEqual("connectmonitor", EtwSession.SessionPrefixOf(name), "the prefix is the part before the owner pid: " + name);
        TestAssert.AreEqual(Environment.ProcessId, EtwSession.OwnerPidOf(name), "the pid of this process is read back: " + name);
        TestAssert.IsTrue(EtwSession.TrySessionCreatedAt(name, out var created), "the moment is read back: " + name);
        TestAssert.IsTrue(created > before && created <= DateTimeOffset.UtcNow.AddSeconds(1), "the moment is close to now: " + created.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public void PrefixKeepsItsOwnDashes()
    {
        TestAssert.AreEqual("my-app-check", EtwSession.SessionPrefixOf("my-app-check-1234-639319830777107364"), "only the pid and the ticks are cut from the right");
        TestAssert.AreEqual(1234, EtwSession.OwnerPidOf("my-app-check-1234-639319830777107364"), "the pid is the second part from the right");
        TestAssert.IsTrue(EtwSession.TrySessionCreatedAt("my-app-check-1234-639319830777107364", out _), "the ticks are the last part");
    }

    [Fact]
    public void NameWithoutAPidHasNoOwner()
    {
        TestAssert.AreEqual(string.Empty, EtwSession.SessionPrefixOf("connectmonitor"), "a bare name has no prefix separator");
        TestAssert.AreEqual(0, EtwSession.OwnerPidOf("connectmonitor"), "a bare name has no owner");
        TestAssert.IsFalse(EtwSession.TrySessionCreatedAt("connectmonitor", out _), "a bare name has no moment");
        TestAssert.AreEqual("connectmonitor", EtwSession.SessionPrefixOf("connectmonitor-abc-1"), "the prefix still stops before a word");
        TestAssert.AreEqual(0, EtwSession.OwnerPidOf("connectmonitor-abc-1"), "a word instead of a pid is not an owner");
        TestAssert.AreEqual(0, EtwSession.OwnerPidOf("connectmonitor-0-1"), "pid 0 never belongs to a session");
    }

    [Fact]
    public void NameWithAWrongMomentIsNotOurs()
    {
        TestAssert.AreEqual(1234, EtwSession.OwnerPidOf("connectmonitor-1234-notticks"), "the pid is still readable");
        TestAssert.IsFalse(EtwSession.TrySessionCreatedAt("connectmonitor-1234-notticks", out _), "a word instead of ticks is not a moment");
        TestAssert.IsFalse(EtwSession.TrySessionCreatedAt("connectmonitor-1234-0", out _), "zero ticks are not a moment");
        TestAssert.IsFalse(EtwSession.TrySessionCreatedAt("connectmonitor-1234- 5", out _), "a padded number is not a moment");
    }

    [Fact]
    public void StaleRuleKeepsTheSessionsOfLiveProcesses()
    {
        var mine = new EtwSession(EtwSession.CreateUniqueName("connectmonitor"), Providers());
        try
        {
            var own = EtwSession.CreateUniqueName("connectmonitor");
            TestAssert.IsTrue(mine.Owns(own), "a second name of the same family belongs to the family");
            TestAssert.IsFalse(mine.IsStale(own), "a session made now has no dead owner");
            TestAssert.IsFalse(
                mine.Owns("connectmonitor-1234-notticks"),
                "a name without a moment is not ours, even with our prefix");

            var foreign = new EtwSession("someone-else-1234-639319830777107364", Providers());
            try
            {
                TestAssert.IsFalse(mine.Owns("someone-else-1234-639319830777107364"), "a foreign prefix is not ours");
                TestAssert.IsFalse(mine.IsStale("someone-else-1234-639319830777107364"), "a foreign session is never stale for us");
                TestAssert.IsFalse(foreign.Owns("connectmonitor-1234-639319830777107364"), "our prefix is not its family");
            }
            finally
            {
                foreign.Dispose();
            }
        }
        finally
        {
            mine.Dispose();
        }
    }

    [Fact]
    public void SessionOfADeadOwnerIsStale()
    {
        var mine = new EtwSession(EtwSession.CreateUniqueName("connectmonitor"), Providers());
        try
        {
            TestAssert.IsTrue(
                mine.IsStale("connectmonitor-999999-639319830777107364"),
                "a session whose owner pid does not exist is stale");
            TestAssert.IsFalse(
                mine.IsStale("connectmonitor-999999-notticks"),
                "a name without a moment is not treated as ours");
        }
        finally
        {
            mine.Dispose();
        }
    }

    [Fact]
    public void SessionOfAReusedPidIsStale()
    {
        var mine = new EtwSession(EtwSession.CreateUniqueName("connectmonitor"), Providers());
        try
        {
            var oldMoment = new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero).Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture);
            var name = "connectmonitor-" + Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture) + "-" + oldMoment;
            TestAssert.IsTrue(mine.Owns(name), "the name belongs to our family");
            TestAssert.IsTrue(
                mine.IsStale(name),
                "an alive pid that started after the session is a recycled pid, so the session has nobody");
        }
        finally
        {
            mine.Dispose();
        }
    }

    [Fact]
    public void EmptyAnswerIsFinalOnlyWhenTheControllerAcceptedTheQuery()
    {
        TestAssert.IsTrue(EtwSession.IsEmptyAnswerFinal(0), "success with no session is a complete answer");
        TestAssert.IsTrue(EtwSession.IsEmptyAnswerFinal(122), "a probe that asks for the size with no session is complete");
        TestAssert.IsTrue(EtwSession.IsEmptyAnswerFinal(234), "more data with no session is complete");
        TestAssert.IsFalse(EtwSession.IsEmptyAnswerFinal(5), "access denied is not an empty list");
        TestAssert.IsFalse(EtwSession.IsEmptyAnswerFinal(4201), "an unknown instance is not an empty list");
    }

    private static EtwProviderSubscription[] Providers()
    {
        return new[] { EtwProviderSubscription.Create(EtwSession.AfdProviderGuid, 4) };
    }
}
