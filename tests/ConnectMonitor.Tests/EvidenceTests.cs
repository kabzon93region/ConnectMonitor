using System;
using System.Buffers.Binary;
using ConnectMonitor.Core;

namespace ConnectMonitor.Tests;

/// <summary>
/// Evidence rules for AFD connect events and DNS answers: who owns a socket, which status
/// counts as a result, and when a name may be attached to an address.
/// </summary>
public sealed class EvidenceTests
{
    private static readonly DateTimeOffset SessionStart = new(2026, 11, 30, 15, 0, 0, TimeSpan.Zero);
    private static readonly byte[] RemoteSockaddr = Sockaddr("198.18.5.119", 443);
    private static readonly ProcessKey Instance = new(42, SessionStart);

    [Fact]
    public void SocketCreationBindsThePayloadOwnerNotTheHeaderPid()
    {
        var evidence = new ConnectEvidence(SessionStart);

        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0xAA, owner: 42));
        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0xAA, status: 0xC0000236, address: RemoteSockaddr));

        TestAssert.IsNotNull(record, "the connect event of the created socket is matched");
        TestAssert.AreEqual(42, record!.Pid, "the owner comes from the creation payload, not the header");
        TestAssert.AreEqual(ConnectOutcome.Refused, record.Outcome, "the documented code is a refusal");
    }

    [Fact]
    public void ConnectWithoutObservedCreationProducesNothing()
    {
        var evidence = new ConnectEvidence(SessionStart);

        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0xBB, status: 0, address: RemoteSockaddr));

        TestAssert.IsNull(record, "an unmatched connect is not attributed");
        TestAssert.AreEqual(1, evidence.UnmatchedConnects, "the drop is counted");
    }

    [Fact]
    public void ClosedSocketDropsTheBinding()
    {
        var evidence = new ConnectEvidence(SessionStart);
        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0xCC, owner: 42));
        evidence.Feed(Afd(EtwObservationKind.SocketClosed, headerPid: 4, endpoint: 0xCC));

        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0xCC, status: 0));

        TestAssert.IsNull(record, "a closed socket cannot own a later connect");
        TestAssert.AreEqual(1, evidence.UnmatchedConnects, "the drop is counted");
    }

    [Fact]
    public void NewCreationForTheSameEndpointReplacesTheOwner()
    {
        var evidence = new ConnectEvidence(SessionStart);
        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0xDD, owner: 42));
        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0xDD, owner: 77, at: SessionStart.AddSeconds(1)));

        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 77, endpoint: 0xDD, status: 0));

        TestAssert.IsNotNull(record, "the connect is matched");
        TestAssert.AreEqual(77, record!.Pid, "a reused endpoint belongs to the latest owner");
    }

    [Fact]
    public void PendingAndMissingStatusProveNothing()
    {
        var evidence = new ConnectEvidence(SessionStart);
        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0x11, owner: 42));

        var pending = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0x11, status: ConnectOutcomeMap.StatusPending));
        var absent = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0x11, status: null));

        TestAssert.IsNotNull(pending, "the attempt itself is a record");
        TestAssert.AreEqual(ConnectOutcome.None, pending!.Outcome, "a pending status has no result");
        TestAssert.IsNull(ConnectOutcomeMap.Label(pending.Outcome), "a pending attempt has no result word");
        TestAssert.AreEqual(ConnectOutcome.None, absent!.Outcome, "a missing status has no result");
    }

    [Fact]
    public void UnknownStatusCodeIsNotAFailure()
    {
        TestAssert.AreEqual(ConnectOutcome.None, ConnectOutcomeMap.Map(0x80000001), "an unknown code proves nothing");
        TestAssert.AreEqual(ConnectOutcome.None, ConnectOutcomeMap.Map(0xDEADBEEF), "a foreign code proves nothing");
        TestAssert.AreEqual(ConnectOutcome.None, ConnectOutcomeMap.Map(null), "an absent code proves nothing");
    }

    [Fact]
    public void DocumentedCodesMapToConfirmedOutcomes()
    {
        TestAssert.AreEqual(ConnectOutcome.Connected, ConnectOutcomeMap.Map(0x00000000), "success is connected");
        TestAssert.AreEqual(ConnectOutcome.Refused, ConnectOutcomeMap.Map(0xC0000236), "status is refused");
        TestAssert.AreEqual(ConnectOutcome.TimedOut, ConnectOutcomeMap.Map(0xC00000B5), "status is timed out");
        TestAssert.AreEqual(ConnectOutcome.Unreachable, ConnectOutcomeMap.Map(0xC000023C), "network unreachable");
        TestAssert.AreEqual(ConnectOutcome.Unreachable, ConnectOutcomeMap.Map(0xC000023D), "host unreachable");
        TestAssert.AreEqual(ConnectOutcome.Reset, ConnectOutcomeMap.Map(0xC000020D), "reset");
        TestAssert.AreEqual("refused", ConnectOutcomeMap.Label(ConnectOutcome.Refused), "the journal word");
        TestAssert.AreEqual("timed out", ConnectOutcomeMap.Label(ConnectOutcome.TimedOut), "the journal word");
    }

    [Fact]
    public void AttemptsAddressAndPortComeFromTheSockaddr()
    {
        var evidence = new ConnectEvidence(SessionStart);
        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0x22, owner: 42));

        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0x22, status: 0, address: RemoteSockaddr));

        TestAssert.IsNotNull(record, "the attempt is a record");
        TestAssert.AreEqual("198.18.5.119", record!.Address, "the address is decoded from the sockaddr");
        TestAssert.AreEqual(443, record.Port, "the port is decoded from the sockaddr");
        TestAssert.AreEqual("198.18.5.119:443", record.EndpointText, "the endpoint text for the journal");
        TestAssert.IsTrue(record.IsFailure == false, "a successful attempt is not a failure");
    }

    [Fact]
    public void EventsBeforeTheSessionStartAreStale()
    {
        var evidence = new ConnectEvidence(SessionStart);

        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0x33, owner: 42, at: SessionStart.AddMinutes(-1)));
        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0x33, status: 0));

        TestAssert.IsNull(record, "an event from before the session cannot bind a socket now");
        TestAssert.IsTrue(evidence.StaleEvents > 0, "the stale event is counted");
    }

    [Fact]
    public void LostEventsDropTheEndpointOwners()
    {
        var evidence = new ConnectEvidence(SessionStart);
        evidence.Feed(Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0x44, owner: 42));

        evidence.HandleLostEvents();
        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0x44, status: 0));

        TestAssert.IsNull(record, "after lost events the owner cannot be trusted");
        TestAssert.AreEqual(0, evidence.ActiveBindings, "the bindings are gone");
    }

    [Fact]
    public void UnsupportedEventVersionIsNotUsed()
    {
        var evidence = new ConnectEvidence(SessionStart);
        var created = Afd(EtwObservationKind.SocketCreated, headerPid: 4, endpoint: 0x55, owner: 42) with { Version = 7 };

        evidence.Feed(created);
        var record = evidence.Feed(Afd(EtwObservationKind.ConnectAttempt, headerPid: 42, endpoint: 0x55, status: 0));

        TestAssert.IsNull(record, "an unknown event version is not decoded");
        TestAssert.AreEqual(1, evidence.UnsupportedVersions, "the version is counted");
    }

    [Fact]
    public void AnswerLinksEveryAddressOfTheSameProcess()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        dns.Feed(Answer(42, "example.com", "93.184.215.14;93.184.215.15"), Instance);

        TestAssert.AreEqual("example.com", dns.NameFor(42, "93.184.215.14", Instance), "the first address is linked");
        TestAssert.AreEqual("example.com", dns.NameFor(42, "93.184.215.15", Instance), "the second address is linked too");
        TestAssert.AreEqual(1, dns.AcceptedAnswers, "the answer is counted once");
    }

    [Fact]
    public void AnswerOfAnotherProcessIsNotUsed()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        dns.Feed(Answer(42, "example.com", "93.184.215.14"), Instance);

        TestAssert.IsNull(dns.NameFor(43, "93.184.215.14", new ProcessKey(43, SessionStart)), "another process gets no name");
        TestAssert.IsNull(dns.NameFor(42, "93.184.215.99", Instance), "another address gets no name");
    }

    [Fact]
    public void ErrorAnswerCreatesNoName()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        dns.Feed(Answer(42, "example.com", "93.184.215.14", status: 9003), Instance);

        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", Instance), "an error answer proves no name");
        TestAssert.AreEqual(1, dns.RejectedAnswers, "the rejection is counted");
    }

    [Fact]
    public void TwoNamesForOneAddressGiveNoName()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        dns.Feed(Answer(42, "first.example.com", "93.184.215.14"), Instance);
        dns.Feed(Answer(42, "second.example.com", "93.184.215.14"), Instance);

        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", Instance), "a conflict gives no proven name");
    }

    [Fact]
    public void ExpiredLinkGivesNoName()
    {
        var now = SessionStart;
        var dns = new DnsEvidence(now: () => now);

        dns.Feed(Answer(42, "example.com", "93.184.215.14"), Instance);
        now = SessionStart.AddSeconds(61);

        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", Instance), "a link older than 60 s is not used");
    }

    [Fact]
    public void ReusedPidGivesNoName()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        dns.Feed(Answer(42, "example.com", "93.184.215.14"), Instance);
        var restarted = new ProcessKey(42, SessionStart.AddMinutes(5));

        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", restarted), "a new instance with the same pid inherits nothing");
    }

    [Fact]
    public void UnknownInstanceNeverGetsAName()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        dns.Feed(Answer(42, "example.com", "93.184.215.14"), null);
        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", null), "without a start time the instance is not proven");

        dns.Feed(Answer(43, "example.org", "93.184.215.20"), null);
        TestAssert.IsNull(dns.NameFor(43, "93.184.215.20", new ProcessKey(43, SessionStart)), "a known instance does not borrow an unknown one");
    }

    [Fact]
    public void AnswerWithoutStatusCreatesNoName()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        dns.Feed(Answer(42, "example.com", "93.184.215.14", status: null), Instance);

        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", Instance), "an unconfirmed answer proves no name");
        TestAssert.AreEqual(1, dns.RejectedAnswers, "the unconfirmed answer is counted");
    }

    [Fact]
    public void QueryIsATargetNotAConnection()
    {
        var dns = new DnsEvidence(now: () => SessionStart);

        var record = dns.Feed(Query(42, "example.com."), Instance);

        TestAssert.IsNotNull(record, "the query is reported");
        TestAssert.AreEqual("example.com", record!.Name, "the trailing dot is removed");
        TestAssert.AreEqual(42, record.Pid, "the query names its process");
        TestAssert.AreEqual(0, dns.ActiveBindings, "a query links no address");
        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", Instance), "a query creates no name link");
    }

    [Fact]
    public void LostEventsDropNameLinks()
    {
        var dns = new DnsEvidence(now: () => SessionStart);
        dns.Feed(Answer(42, "example.com", "93.184.215.14"), Instance);

        dns.HandleLostEvents();

        TestAssert.IsNull(dns.NameFor(42, "93.184.215.14", Instance), "after lost events the links are gone");
    }

    [Fact]
    public void NamesThatAreNotHostNamesAreRejected()
    {
        TestAssert.IsNull(HostNames.Clean("1.2.3.4"), "an address is not a name");
        TestAssert.IsNull(HostNames.Clean("no name"), "a string with a space is not a name");
        TestAssert.IsNull(HostNames.Clean("   "), "an empty string is not a name");
        TestAssert.IsNull(HostNames.Clean("---.."), "text without a letter is not a name");
        TestAssert.IsNull(HostNames.Clean("пример.рф"), "the provider reports ASCII names, others are not treated as names");
        TestAssert.AreEqual("Example.COM", HostNames.Clean(" Example.COM. "), "the name is trimmed and kept as asked");

        TestAssert.AreEqual(2, HostNames.ExtractIpv4("93.184.215.14;93.184.215.15").Count, "two addresses are read");
        TestAssert.AreEqual(1, HostNames.ExtractIpv4("93.184.215.14,93.184.215.14").Count, "a duplicate is dropped");
        TestAssert.AreEqual(0, HostNames.ExtractIpv4("not an address").Count, "text yields no address");
        TestAssert.AreEqual(0, HostNames.ExtractIpv4("300.1.1.1").Count, "an out-of-range part yields no address");

        // The resolver in this environment answers with IPv4 addresses in their IPv6-mapped
        // form; the socket table shows the plain IPv4 spelling, so both must meet.
        var mapped = HostNames.ExtractIpv4("::ffff:198.18.8.69;");
        TestAssert.AreEqual(1, mapped.Count, "a mapped address is recognised");
        TestAssert.AreEqual("198.18.8.69", mapped[0], "the mapped address is stored as plain IPv4");
        TestAssert.AreEqual(1, HostNames.ExtractIpv4("::FFFF:198.18.8.69").Count, "the prefix is case-insensitive");
        TestAssert.AreEqual(0, HostNames.ExtractIpv4("::ffff:300.1.1.1").Count, "a mapped range violation is still rejected");
    }

    private static EtwObservation Afd(
        EtwObservationKind kind,
        int headerPid,
        ulong? endpoint,
        int? owner = null,
        uint? status = null,
        byte[]? address = null,
        DateTimeOffset? at = null)
    {
        return new EtwObservation
        {
            Kind = kind,
            EventId = kind == EtwObservationKind.ConnectAttempt ? 1018 : 1000,
            Version = 0,
            Level = 4,
            HeaderProcessId = headerPid,
            Timestamp = at ?? SessionStart.AddSeconds(2),
            EndpointId = endpoint,
            OwnerProcessId = owner,
            Status = status,
            Address = address,
        };
    }

    private static EtwObservation Query(int pid, string name)
    {
        return new EtwObservation
        {
            Kind = EtwObservationKind.DnsQuery,
            EventId = 3006,
            Version = 0,
            Level = 4,
            HeaderProcessId = pid,
            Timestamp = SessionStart.AddSeconds(3),
            QueryName = name,
            QueryTypeValue = 1,
        };
    }

    private static EtwObservation Answer(int pid, string name, string results, uint? status = 0)
    {
        return new EtwObservation
        {
            Kind = EtwObservationKind.DnsResponse,
            EventId = 3008,
            Version = 0,
            Level = 4,
            HeaderProcessId = pid,
            Timestamp = SessionStart.AddSeconds(3),
            QueryName = name,
            QueryResults = results,
            Status = status,
        };
    }

    private static byte[] Sockaddr(string address, int port)
    {
        var buffer = new byte[16];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(0, 2), 2);
        buffer[2] = (byte)(port >> 8);
        buffer[3] = (byte)(port & 0xFF);
        var parts = address.Split('.');
        for (var index = 0; index < 4; index++)
        {
            buffer[4 + index] = byte.Parse(parts[index]);
        }

        return buffer;
    }
}

