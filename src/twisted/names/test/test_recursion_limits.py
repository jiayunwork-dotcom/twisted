# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Tests for keyword-only C{recursion_limits} support and recursive query
sharing in L{twisted.names.server.DNSServerFactory}.

The deterministic tests drive the factory with recording protocols and a
controllable fake recursive client, and exercise the real
L{dns.DNSDatagramProtocol}/L{dns.DNSProtocol} transport classes together
with the repository's in-memory UDP fixture
(L{twisted.names.test.test_util.MemoryReactor}) and the real
L{twisted.names.cache.CacheResolver}.  One end-to-end test also exercises
real loopback UDP sockets between two L{DNSServerFactory} instances and
L{twisted.names.client.Resolver} clients.
"""


import struct
import time

from twisted.internet import defer, reactor
from twisted.internet.error import ConnectionDone
from twisted.internet.task import Clock
from twisted.internet.testing import StringTransport
from twisted.names import cache, dns, server
from twisted.names.client import Resolver
from twisted.names.error import (
    AuthoritativeDomainError,
    DNSQueryRefusedError,
    DomainError,
)
from twisted.names.test import test_util
from twisted.python import failure
from twisted.trial import unittest


def makeRecord(name=b"example.com", address="192.0.2.1", ttl=60, auth=False):
    """
    Build an authoritative-looking L{dns.RRHeader} holding an A record.
    """
    return dns.RRHeader(
        name=name,
        type=dns.A,
        cls=dns.IN,
        ttl=ttl,
        payload=dns.Record_A(address, ttl=ttl),
        auth=auth,
    )


def makeMessage(mid=1, name=b"example.com", qtype=dns.A, qcls=dns.IN):
    """
    Build a DNS query L{dns.Message} with a single question.
    """
    message = dns.Message(id=mid)
    message.addQuery(name, qtype, qcls)
    return message


def decodePacket(data):
    """
    Decode a raw DNS datagram into a L{dns.Message}.
    """
    message = dns.Message()
    message.fromStr(data)
    return message


class RecordingProtocol:
    """
    A partial DNS protocol which records every message handed to
    C{writeMessage}.

    It supports both the TCP-style one-argument call and the UDP-style
    C{(message, address)} call made by L{DNSServerFactory.sendReply}.
    """

    def __init__(self):
        self.messages = []

    def writeMessage(self, message, address=None):
        self.messages.append((message, address))


class ControllableClient:
    """
    A fake recursive client chain whose queries return held deferreds.

    Every call to C{query} is recorded and a new L{Deferred} is stored in
    C{deferreds}; tests settle them explicitly.
    """

    def __init__(self):
        self.queries = []
        self.deferreds = []

    def query(self, query, timeout=None):
        self.queries.append(query)
        deferred = defer.Deferred()
        self.deferreds.append(deferred)
        return deferred

    def succeedLast(self, result):
        """
        Succeed the most recently started lookup with C{result}.
        """
        self.deferreds[-1].callback(result)

    def failLast(self, exception):
        """
        Fail the most recently started lookup with C{exception}.
        """
        self.deferreds[-1].errback(failure.Failure(exception))


class ImmediateResolver:
    """
    A fake resolver which immediately returns a fixed result or failure.
    """

    def __init__(self, result=None, exception=None):
        self._result = result
        self._exception = exception
        self.queries = []

    def query(self, query, timeout=None):
        self.queries.append(query)
        if self._exception is not None:
            return defer.fail(failure.Failure(self._exception))
        return defer.succeed(self._result)


class CountingCache(cache.CacheResolver):
    """
    A L{CacheResolver} which counts C{cacheResult} calls.
    """

    def __init__(self, reactor=None):
        super().__init__(reactor=reactor or Clock())
        self.writeCount = 0

    def cacheResult(self, query, payload, cacheTime=None):
        self.writeCount += 1
        return super().cacheResult(query, payload, cacheTime)


class RecursionLimitsValidationTests(unittest.TestCase):
    """
    Validation and default behaviour of the keyword-only
    C{recursion_limits} parameter.
    """

    def test_omittedDisablesLimiting(self):
        """
        Omitting C{recursion_limits} keeps the historical unbounded path.
        """
        factory = server.DNSServerFactory()
        self.assertIsNone(factory.recursion_limits)
        self.assertIsNone(factory._recursionCoordinator)
        self.assertIs(factory._localResolver, factory.resolver)
        self.assertIsNone(factory._recursiveResolver)

    def test_noneDisablesLimiting(self):
        """
        Explicitly passing L{None} is equivalent to omitting the argument.
        """
        factory = server.DNSServerFactory(recursion_limits=None)
        self.assertIsNone(factory.recursion_limits)
        self.assertIsNone(factory._recursionCoordinator)

    def test_validLimitsStored(self):
        """
        A valid C{(lookups, waiters)} tuple is stored on the factory.
        """
        factory = server.DNSServerFactory(recursion_limits=(3, 7))
        self.assertEqual(factory.recursion_limits, (3, 7))
        self.assertIsNotNone(factory._recursionCoordinator)

    def test_keywordOnly(self):
        """
        C{recursion_limits} cannot be passed as a fifth positional argument.
        """
        self.assertRaises(
            TypeError,
            server.DNSServerFactory,
            None,
            None,
            None,
            0,
            (1, 1),
        )

    def test_invalidValuesRaiseValueError(self):
        """
        Anything which is not L{None} or a tuple of two positive plain
        integers raises L{ValueError}; booleans are invalid too.
        """
        invalidValues = [
            (),
            (1,),
            (1, 2, 3),
            [1, 2],
            [1],
            "12",
            1,
            1.5,
            b"ab",
            (0, 1),
            (1, 0),
            (-1, 1),
            (1, -2),
            (0, 0),
            (True, 1),
            (1, False),
            (True, True),
            (False, False),
            (1.0, 2),
            (1, 2.0),
            ("1", 2),
            (1, "2"),
            (None, 1),
            (1, None),
            (object(), 1),
        ]
        for value in invalidValues:
            try:
                server.DNSServerFactory(recursion_limits=value)
            except ValueError:
                continue
            else:
                self.fail(
                    "recursion_limits=%r was accepted but should raise "
                    "ValueError" % (value,)
                )

    def test_validBoundaryValues(self):
        """
        The smallest positive integers are accepted.
        """
        factory = server.DNSServerFactory(recursion_limits=(1, 1))
        self.assertEqual(factory.recursion_limits, (1, 1))


class QueryKeyTests(unittest.TestCase):
    """
    The sharing key folds ASCII case only and includes type and class.
    """

    def test_caseInsensitiveAsciiName(self):
        q1 = dns.Query(b"Example.COM", dns.A, dns.IN)
        q2 = dns.Query(b"example.com", dns.A, dns.IN)
        q3 = dns.Query(b"EXAMPLE.COM", dns.A, dns.IN)
        self.assertEqual(
            server._recursionQuestionKey(q1),
            server._recursionQuestionKey(q2),
        )
        self.assertEqual(
            server._recursionQuestionKey(q2),
            server._recursionQuestionKey(q3),
        )

    def test_typeAndClassMatter(self):
        base = server._recursionQuestionKey(dns.Query(b"example.com", dns.A, dns.IN))
        self.assertNotEqual(
            base,
            server._recursionQuestionKey(dns.Query(b"example.com", dns.AAAA, dns.IN)),
        )
        self.assertNotEqual(
            base,
            server._recursionQuestionKey(dns.Query(b"example.com", dns.A, dns.CH)),
        )

    def test_nonAsciiBytesAreNotLowercased(self):
        """
        bytes.lower only folds ASCII letters, matching the requirement.
        """
        key = server._recursionQuestionKey(dns.Query(b"\xff.com", dns.A, dns.IN))
        self.assertEqual(key[0], b"\xff.com")


class RecursionFlowTests(unittest.TestCase):
    """
    Query ordering, fallback conditions and basic sharing behaviour.
    """

    def test_firstQueryStartsOneLookupAndInitiatorCounts(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 2))
        protocol = RecordingProtocol()
        message = makeMessage(mid=1)

        factory.messageReceived(message, protocol, None)

        self.assertEqual(len(client.queries), 1)
        self.assertEqual(client.queries[0].name.name, b"example.com")
        groups = list(factory._recursionCoordinator._groups.values())
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(len(group.waiters), 1)
        self.assertIs(group.waiters[0].message, message)
        self.assertIs(group.waiters[0].protocol, protocol)

    def test_sameQuestionSharesAcrossCaseAndTransport(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(4, 3))
        tcpProtocol = RecordingProtocol()
        udpProtocol = RecordingProtocol()

        factory.messageReceived(
            makeMessage(mid=1, name=b"Example.COM"), tcpProtocol, None
        )
        factory.messageReceived(
            makeMessage(mid=2, name=b"exAMPLE.com"),
            udpProtocol,
            ("127.0.0.1", 53001),
        )

        # One lookup covers the whole recursive client chain.
        self.assertEqual(len(client.queries), 1)
        # The shared lookup keeps the initiator's (case-preserved) question.
        self.assertEqual(client.queries[0].name.name, b"Example.COM")
        group = next(iter(factory._recursionCoordinator._groups.values()))
        self.assertEqual(len(group.waiters), 2)

        # Different type or class is a different question.
        factory.messageReceived(
            makeMessage(mid=3, qtype=dns.AAAA), RecordingProtocol(), None
        )
        factory.messageReceived(
            makeMessage(mid=4, qcls=dns.CH), RecordingProtocol(), None
        )
        self.assertEqual(len(client.queries), 3)

    def test_authorityAnswerBypassesLimitsAndClient(self):
        authority = ImmediateResolver(result=([makeRecord(auth=True)], [], []))
        cache = CountingCache()
        client = ControllableClient()
        factory = server.DNSServerFactory(
            authorities=[authority],
            caches=[cache],
            clients=[client],
            recursion_limits=(1, 1),
        )
        protocol = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=7), protocol, None)

        self.assertEqual(len(client.queries), 0)
        self.assertEqual(cache.writeCount, 0)
        self.assertEqual(len(protocol.messages), 1)
        reply, address = protocol.messages[0]
        self.assertIsNone(address)
        self.assertEqual(reply.id, 7)
        self.assertEqual(reply.rCode, dns.OK)
        self.assertTrue(reply.auth)
        self.assertEqual(len(reply.answers), 1)
        # No recursion group was created.
        self.assertEqual(factory._recursionCoordinator._groups, {})

    def test_cacheHitBypassesClientAndDoesNotWriteBack(self):
        clock = Clock()
        cache = CountingCache(reactor=clock)
        cachedRecord = makeRecord(name=b"cached.example")
        cache.cache[dns.Query(b"cached.example", dns.A, dns.IN)] = (
            clock.seconds(),
            ([cachedRecord], [], []),
        )
        client = ControllableClient()
        factory = server.DNSServerFactory(
            caches=[cache], clients=[client], recursion_limits=(1, 1)
        )
        protocol = RecordingProtocol()

        factory.messageReceived(
            makeMessage(mid=8, name=b"cached.example"), protocol, None
        )

        self.assertEqual(len(client.queries), 0)
        # Seeding populated the dict directly; the hit path must not call
        # cacheResult again.
        self.assertEqual(cache.writeCount, 0)
        reply = protocol.messages[0][0]
        self.assertEqual(reply.rCode, dns.OK)
        self.assertEqual(reply.id, 8)
        self.assertEqual(reply.answers[0].payload.dottedQuad(), "192.0.2.1")

    def test_domainErrorFromLocalChainFallsThroughToRecursive(self):
        authority = ImmediateResolver(exception=DomainError(b"example.com"))
        client = ControllableClient()
        factory = server.DNSServerFactory(
            authorities=[authority],
            clients=[client],
            recursion_limits=(1, 1),
        )
        protocol = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=9), protocol, None)

        self.assertEqual(len(authority.queries), 1)
        self.assertEqual(len(client.queries), 1)
        # The recursive lookup is still pending, so no reply yet.
        self.assertEqual(protocol.messages, [])

        client.succeedLast(([makeRecord()], [], []))
        self.assertEqual(len(protocol.messages), 1)
        self.assertEqual(protocol.messages[0][0].rCode, dns.OK)

    def test_timeoutAndNotImplementedFallThrough(self):
        for exception in (defer.TimeoutError(), NotImplementedError()):
            client = ControllableClient()
            local = ImmediateResolver(exception=exception)
            factory = server.DNSServerFactory(
                authorities=[local],
                clients=[client],
                recursion_limits=(1, 1),
            )
            factory.messageReceived(makeMessage(mid=10), RecordingProtocol(), None)
            self.assertEqual(
                len(client.queries), 1, "expected fallback for %r" % (exception,)
            )

    def test_authoritativeDomainErrorHaltsWithoutRecursion(self):
        authority = ImmediateResolver(
            exception=AuthoritativeDomainError(b"example.com")
        )
        client = ControllableClient()
        factory = server.DNSServerFactory(
            authorities=[authority],
            clients=[client],
            recursion_limits=(1, 1),
        )
        protocol = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=11), protocol, None)

        self.assertEqual(len(client.queries), 0)
        self.assertEqual(len(protocol.messages), 1)
        self.assertEqual(protocol.messages[0][0].rCode, dns.ENAME)

    def test_unexpectedLocalErrorUsesServerErrorRule(self):
        authority = ImmediateResolver(exception=KeyError("boom"))
        client = ControllableClient()
        factory = server.DNSServerFactory(
            authorities=[authority],
            clients=[client],
            recursion_limits=(1, 1),
        )
        protocol = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=12), protocol, None)

        self.assertEqual(len(client.queries), 0)
        self.assertEqual(protocol.messages[0][0].rCode, dns.ESERVER)
        errors = self.flushLoggedErrors(KeyError)
        self.assertEqual(len(errors), 1)


class CapacityTests(unittest.TestCase):
    """
    Lookup and waiter slot enforcement.
    """

    def test_waiterCapRefusesImmediatelyAndDoesNotStartLookup(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 2))
        protocols = [RecordingProtocol() for _ in range(3)]

        for index, protocol in enumerate(protocols, start=1):
            factory.messageReceived(makeMessage(mid=100 + index), protocol, None)

        # Only the initiating lookup exists; the third request was refused.
        self.assertEqual(len(client.queries), 1)
        self.assertEqual([len(protocol.messages) for protocol in protocols], [0, 0, 1])

        refused = protocols[2].messages[0][0]
        self.assertEqual(refused.rCode, dns.EREFUSED)
        self.assertEqual(refused.id, 103)
        self.assertTrue(refused.answer)
        # The refused reply carries the original question section verbatim.
        self.assertEqual(len(refused.queries), 1)
        self.assertEqual(refused.queries[0].name.name, b"example.com")
        # All three record sections are empty.
        self.assertEqual(refused.answers, [])
        self.assertEqual(refused.authority, [])
        self.assertEqual(refused.additional, [])
        # The refused request did not create another group.
        self.assertEqual(len(factory._recursionCoordinator._groups), 1)

    def test_waiterCapOneRefusesSecondIdenticalRequest(self):
        """
        With C{waiters=1} the initiating request is the only allowed
        waiter; a second identical question is refused without a new lookup.
        """
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 1))
        first = RecordingProtocol()
        second = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=1), first, None)
        factory.messageReceived(makeMessage(mid=2, name=b"EXAMPLE.COM"), second, None)

        self.assertEqual(len(client.queries), 1)
        self.assertEqual(first.messages, [])
        self.assertEqual(len(second.messages), 1)
        refused = second.messages[0][0]
        self.assertEqual(refused.rCode, dns.EREFUSED)
        self.assertEqual(refused.id, 2)
        self.assertEqual(refused.answers, [])

        # After the lookup settles the initiator gets its answer and a
        # later identical question starts a fresh lookup.
        client.succeedLast(([makeRecord()], [], []))
        self.assertEqual(first.messages[0][0].rCode, dns.OK)

        third = RecordingProtocol()
        factory.messageReceived(makeMessage(mid=3), third, None)
        self.assertEqual(len(client.queries), 2)

    def test_lookupCapRefusesNewQuestion(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 1))
        first = RecordingProtocol()
        second = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=1, name=b"one.example"), first, None)
        factory.messageReceived(makeMessage(mid=2, name=b"two.example"), second, None)

        self.assertEqual(len(client.queries), 1)
        self.assertEqual(first.messages, [])
        self.assertEqual(len(second.messages), 1)
        self.assertEqual(second.messages[0][0].rCode, dns.EREFUSED)
        self.assertEqual(second.messages[0][0].id, 2)

    def test_lookupSlotFreedWhenLookupSettles(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 1))
        first = RecordingProtocol()
        refused = RecordingProtocol()
        retry = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=1, name=b"one.example"), first, None)
        factory.messageReceived(makeMessage(mid=2, name=b"two.example"), refused, None)
        self.assertEqual(refused.messages[0][0].rCode, dns.EREFUSED)

        # Settling the only lookup frees its lookup slot.
        client.succeedLast(([makeRecord(name=b"one.example")], [], []))
        self.assertEqual(factory._recursionCoordinator._groups, {})

        # A later different question can now start a fresh lookup.
        factory.messageReceived(makeMessage(mid=3, name=b"two.example"), retry, None)
        self.assertEqual(len(client.queries), 2)
        client.succeedLast(([makeRecord(name=b"two.example")], [], []))
        self.assertEqual(retry.messages[0][0].rCode, dns.OK)


class SharedReplyTests(unittest.TestCase):
    """
    Fan-out of a shared lookup result to all still-waiting requests.
    """

    def test_successRepliesWithEachRequestIdAndQuestion(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 3))
        tcp = RecordingProtocol()
        udp = RecordingProtocol()
        tcp2 = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=11, name=b"shared.example"), tcp, None)
        factory.messageReceived(
            makeMessage(mid=22, name=b"SHARED.EXAMPLE"),
            udp,
            ("192.0.2.10", 5353),
        )
        factory.messageReceived(makeMessage(mid=33, name=b"Shared.Example"), tcp2, None)

        record = makeRecord(name=b"shared.example")
        client.succeedLast(([record], [], []))

        self.assertEqual(len(tcp.messages), 1)
        self.assertEqual(len(udp.messages), 1)
        self.assertEqual(len(tcp2.messages), 1)

        reply1, address1 = tcp.messages[0]
        reply2, address2 = udp.messages[0]
        reply3, address3 = tcp2.messages[0]

        self.assertEqual((reply1.id, reply1.rCode), (11, dns.OK))
        self.assertEqual(reply1.queries[0].name.name, b"shared.example")
        self.assertIsNone(address1)

        self.assertEqual((reply2.id, reply2.rCode), (22, dns.OK))
        # Each reply preserves its own (differently cased) question.
        self.assertEqual(reply2.queries[0].name.name, b"SHARED.EXAMPLE")
        self.assertEqual(address2, ("192.0.2.10", 5353))

        self.assertEqual((reply3.id, reply3.rCode), (33, dns.OK))
        self.assertEqual(reply3.queries[0].name.name, b"Shared.Example")
        self.assertIsNone(address3)

        # All waiters receive the shared record lists.
        for reply in (reply1, reply2, reply3):
            self.assertIs(reply.answers[0], record)
            self.assertEqual(reply.answers[0].payload.dottedQuad(), "192.0.2.1")
            self.assertTrue(reply.recAv)

    def test_failureRepliesWithErrorCodeToEachWaiter(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 2))
        first = RecordingProtocol()
        second = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=41, name=b"fail.example"), first, None)
        factory.messageReceived(makeMessage(mid=42, name=b"FAIL.EXAMPLE"), second, None)

        client.failLast(DomainError(b"fail.example"))

        self.assertEqual(first.messages[0][0].rCode, dns.ENAME)
        self.assertEqual(first.messages[0][0].id, 41)
        self.assertEqual(second.messages[0][0].rCode, dns.ENAME)
        self.assertEqual(second.messages[0][0].id, 42)
        # Error replies carry empty record sections.
        self.assertEqual(first.messages[0][0].answers, [])
        self.assertEqual(second.messages[0][0].authority, [])

    def test_unexpectedFailureLoggedOnceForSharedLookup(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 2))
        first = RecordingProtocol()
        second = RecordingProtocol()

        factory.messageReceived(makeMessage(mid=51), first, None)
        factory.messageReceived(makeMessage(mid=52), second, None)

        client.failLast(KeyError("upstream broke"))

        self.assertEqual(first.messages[0][0].rCode, dns.ESERVER)
        self.assertEqual(second.messages[0][0].rCode, dns.ESERVER)
        errors = self.flushLoggedErrors(KeyError)
        self.assertEqual(len(errors), 1)


class CacheWriteTests(unittest.TestCase):
    """
    Cache write-back rules for shared recursive results.
    """

    def test_sharedSuccessWritesCacheOnceWithWaiters(self):
        cache = CountingCache()
        client = ControllableClient()
        factory = server.DNSServerFactory(
            caches=[cache], clients=[client], recursion_limits=(1, 2)
        )
        first = RecordingProtocol()
        second = RecordingProtocol()

        factory.messageReceived(
            makeMessage(mid=61, name=b"cached-shared.example"), first, None
        )
        factory.messageReceived(
            makeMessage(mid=62, name=b"CACHED-SHARED.EXAMPLE"),
            second,
            ("127.0.0.1", 53),
        )

        record = makeRecord(name=b"cached-shared.example")
        client.succeedLast(([record], [dns.RRHeader()], []))

        self.assertEqual(cache.writeCount, 1)
        self.assertEqual(len(cache.cache), 1)
        cachedQuery = next(iter(cache.cache))
        self.assertEqual(cachedQuery.name.name.lower(), b"cached-shared.example")
        # Both waiters still get their replies.
        self.assertEqual(first.messages[0][0].id, 61)
        self.assertEqual(second.messages[0][0].id, 62)

    def test_sharedSuccessWritesCacheOnceWhenNoWaitersRemain(self):
        cache = CountingCache()
        client = ControllableClient()
        factory = server.DNSServerFactory(
            caches=[cache], clients=[client], recursion_limits=(1, 2)
        )
        first = RecordingProtocol()
        udpProtocol = dns.DNSDatagramProtocol(
            factory, reactor=test_util.MemoryReactor()
        )

        factory.messageReceived(
            makeMessage(mid=71, name=b"orphan.example"), first, None
        )
        factory.messageReceived(
            makeMessage(mid=72, name=b"orphan.example"),
            udpProtocol,
            ("127.0.0.1", 40001),
        )

        # Both waiters leave before the lookup settles: one TCP connection
        # is lost and the UDP listener is stopped.
        factory.connectionLost(first)
        udpProtocol.stopProtocol()

        group = next(iter(factory._recursionCoordinator._groups.values()))
        self.assertEqual(group.waiters, [])

        client.succeedLast(([makeRecord(name=b"orphan.example")], [], []))

        # The result is still cached exactly once.
        self.assertEqual(cache.writeCount, 1)
        self.assertEqual(len(cache.cache), 1)
        # Nobody receives a reply.
        self.assertEqual(first.messages, [])

    def test_emptyRecursiveSuccessIsNotCached(self):
        cache = CountingCache()
        client = ControllableClient()
        factory = server.DNSServerFactory(
            caches=[cache], clients=[client], recursion_limits=(1, 1)
        )
        protocol = RecordingProtocol()

        factory.messageReceived(
            makeMessage(mid=81, name=b"empty.example"), protocol, None
        )
        client.succeedLast(([], [], []))

        self.assertEqual(cache.writeCount, 0)
        self.assertEqual(cache.cache, {})
        reply = protocol.messages[0][0]
        self.assertEqual(reply.rCode, dns.OK)
        self.assertEqual(reply.answers, [])

    def test_recursiveFailureIsNotCached(self):
        cache = CountingCache()
        client = ControllableClient()
        factory = server.DNSServerFactory(
            caches=[cache], clients=[client], recursion_limits=(1, 1)
        )
        protocol = RecordingProtocol()

        factory.messageReceived(
            makeMessage(mid=82, name=b"fail-cache.example"), protocol, None
        )
        client.failLast(DomainError(b"fail-cache.example"))

        self.assertEqual(cache.writeCount, 0)
        self.assertEqual(cache.cache, {})
        self.assertEqual(protocol.messages[0][0].rCode, dns.ENAME)


class ProtocolLifecycleCleanupTests(unittest.TestCase):
    """
    Immediate waiter slot release on TCP disconnect and UDP stop.
    """

    def test_tcpDisconnectReleasesAllWaitersAndLateJoinWorks(self):
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 3))

        # A real L{dns.DNSProtocol} wired to an in-memory transport.
        tcpProtocol = dns.DNSProtocol(factory)
        tcpTransport = StringTransport()
        tcpProtocol.makeConnection(tcpTransport)
        self.assertIn(tcpProtocol, factory.connections)

        factory.messageReceived(
            makeMessage(mid=91, name=b"tcp-clean.example"), tcpProtocol, None
        )
        # A second pipelined question on the same connection shares.
        factory.messageReceived(
            makeMessage(mid=92, name=b"tcp-clean.example"), tcpProtocol, None
        )

        group = next(iter(factory._recursionCoordinator._groups.values()))
        self.assertEqual(len(group.waiters), 2)

        # The TCP connection drops: both requests arrived over this same
        # protocol, so both waiter slots are released immediately.
        tcpProtocol.connectionLost(failure.Failure(ConnectionDone("connection closed")))
        self.assertNotIn(tcpProtocol, factory.connections)
        self.assertEqual(group.waiters, [])
        # The lookup itself is still in flight and keeps its lookup slot.
        self.assertIn(group.key, factory._recursionCoordinator._groups)

        # A later identical question from a new TCP connection joins the
        # still-unfinished lookup and occupies a freed waiter slot.
        newTcp = dns.DNSProtocol(factory)
        newTransport = StringTransport()
        newTcp.makeConnection(newTransport)
        factory.messageReceived(
            makeMessage(mid=93, name=b"TCP-CLEAN.EXAMPLE"), newTcp, None
        )
        self.assertEqual(len(client.queries), 1)
        self.assertEqual(len(group.waiters), 1)
        self.assertIs(group.waiters[0].protocol, newTcp)

        client.succeedLast(([makeRecord(name=b"tcp-clean.example")], [], []))

        # The disconnected connection's transport never received a reply.
        self.assertEqual(tcpTransport.value(), b"")
        # The new connection received a correctly framed reply with its id.
        data = newTransport.value()
        length = struct.unpack("!H", data[:2])[0]
        reply = dns.Message()
        reply.fromStr(data[2 : 2 + length])
        self.assertEqual(reply.id, 93)
        self.assertEqual(reply.rCode, dns.OK)

    def test_udpStopProtocolReleasesListenerWaitersAndRelisten(self):
        memoryReactor = test_util.MemoryReactor()
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 2))
        udpProtocol = dns.DNSDatagramProtocol(factory, reactor=memoryReactor)
        firstTransport = memoryReactor.listenUDP(
            53001, udpProtocol, interface="127.0.0.1"
        )

        firstAddr = ("127.0.0.1", 40001)
        secondAddr = ("127.0.0.1", 40002)
        udpProtocol.datagramReceived(
            makeMessage(mid=101, name=b"udp-clean.example").toStr(), firstAddr
        )
        udpProtocol.datagramReceived(
            makeMessage(mid=102, name=b"udp-clean.example").toStr(), secondAddr
        )

        self.assertEqual(len(client.queries), 1)
        group = next(iter(factory._recursionCoordinator._groups.values()))
        self.assertEqual(len(group.waiters), 2)

        # The spec's exact trigger: stopping the UDP listener protocol.
        udpProtocol.stopProtocol()
        self.assertEqual(group.waiters, [])
        self.assertIsNone(udpProtocol.transport)
        self.assertEqual(firstTransport._sentPackets, [])

        # The same protocol object listens again on another port.
        secondTransport = memoryReactor.listenUDP(
            53002, udpProtocol, interface="127.0.0.1"
        )
        lateAddr = ("127.0.0.1", 40003)
        udpProtocol.datagramReceived(
            makeMessage(mid=103, name=b"UDP-CLEAN.EXAMPLE").toStr(), lateAddr
        )

        # The late question shares the lookup which is still in flight.
        self.assertEqual(len(client.queries), 1)
        self.assertEqual(len(group.waiters), 1)

        client.succeedLast(([makeRecord(name=b"udp-clean.example")], [], []))

        # Only the late waiter gets a packet, on the new transport and
        # addressed to its source; the stopped listener never replies.
        self.assertEqual(len(secondTransport._sentPackets), 1)
        packet, destination = secondTransport._sentPackets[0]
        self.assertEqual(destination, lateAddr)
        reply = decodePacket(packet)
        self.assertEqual(reply.id, 103)
        self.assertEqual(reply.rCode, dns.OK)
        self.assertEqual(firstTransport._sentPackets, [])

    def test_udpStopReleasesWaitersAcrossAllGroups(self):
        memoryReactor = test_util.MemoryReactor()
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(2, 2))
        udpProtocol = dns.DNSDatagramProtocol(factory, reactor=memoryReactor)
        memoryReactor.listenUDP(53003, udpProtocol, interface="127.0.0.1")

        udpProtocol.datagramReceived(
            makeMessage(mid=111, name=b"one.example").toStr(),
            ("127.0.0.1", 41001),
        )
        udpProtocol.datagramReceived(
            makeMessage(mid=112, name=b"two.example").toStr(),
            ("127.0.0.1", 41002),
        )

        self.assertEqual(len(client.queries), 2)
        self.assertEqual(len(factory._recursionCoordinator._groups), 2)

        udpProtocol.stopProtocol()

        for group in factory._recursionCoordinator._groups.values():
            self.assertEqual(group.waiters, [])

        # Settling both lookups must not send anything because nobody waits.
        for deferred in client.deferreds:
            deferred.callback(([makeRecord()], [], []))

        # stopProtocol detached the transport and reset protocol state.
        self.assertIsNone(udpProtocol.transport)
        self.assertEqual(udpProtocol.liveMessages, {})

    def test_tcpAndUdpSameQuestionShareOneLookup(self):
        memoryReactor = test_util.MemoryReactor()
        client = ControllableClient()
        factory = server.DNSServerFactory(clients=[client], recursion_limits=(1, 2))

        tcpProtocol = dns.DNSProtocol(factory)
        tcpTransport = StringTransport()
        tcpProtocol.makeConnection(tcpTransport)

        udpProtocol = dns.DNSDatagramProtocol(factory, reactor=memoryReactor)
        udpTransport = memoryReactor.listenUDP(
            53004, udpProtocol, interface="127.0.0.1"
        )

        factory.messageReceived(
            makeMessage(mid=121, name=b"cross-transport.example"),
            tcpProtocol,
            None,
        )
        udpProtocol.datagramReceived(
            makeMessage(mid=122, name=b"CROSS-TRANSPORT.EXAMPLE").toStr(),
            ("127.0.0.1", 42001),
        )

        self.assertEqual(len(client.queries), 1)
        group = next(iter(factory._recursionCoordinator._groups.values()))
        self.assertEqual(len(group.waiters), 2)

        client.succeedLast(([makeRecord(name=b"cross-transport.example")], [], []))

        # TCP reply is length-framed on the StringTransport with id 121.
        tcpData = tcpTransport.value()
        tcpLength = struct.unpack("!H", tcpData[:2])[0]
        tcpReply = dns.Message()
        tcpReply.fromStr(tcpData[2 : 2 + tcpLength])
        self.assertEqual(tcpReply.id, 121)
        self.assertEqual(tcpReply.rCode, dns.OK)

        # UDP reply is a raw datagram on the memory transport with id 122.
        self.assertEqual(len(udpTransport._sentPackets), 1)
        udpReply = decodePacket(udpTransport._sentPackets[0][0])
        self.assertEqual(udpReply.id, 122)
        self.assertEqual(udpReply.rCode, dns.OK)


class RealTransportIntegrationTests(unittest.TestCase):
    """
    End-to-end behaviour over real loopback UDP sockets, using a real
    upstream L{DNSServerFactory} with a controllable authoritative
    resolver, the real L{CacheResolver} and real L{client.Resolver}
    requesters.
    """

    def setUp(self):
        self.upstreamAuthority = _ControllableAuthority()
        self.upstreamFactory = server.DNSServerFactory(
            authorities=[self.upstreamAuthority]
        )
        self.upstreamUDP = dns.DNSDatagramProtocol(self.upstreamFactory)
        self.upstreamPort = reactor.listenUDP(
            0, self.upstreamUDP, interface="127.0.0.1"
        )
        self.addCleanup(self.upstreamPort.stopListening)
        self.upstreamAddress = (
            "127.0.0.1",
            self.upstreamPort.getHost().port,
        )

        self.cache = CountingCache(reactor=Clock())
        self.downstreamClient = Resolver(servers=[self.upstreamAddress])
        self.downstreamFactory = server.DNSServerFactory(
            caches=[self.cache],
            clients=[self.downstreamClient],
            recursion_limits=(1, 2),
        )
        self.downstreamUDP = dns.DNSDatagramProtocol(self.downstreamFactory)
        self.downstreamPort = reactor.listenUDP(
            0, self.downstreamUDP, interface="127.0.0.1"
        )
        self.addCleanup(self.downstreamPort.stopListening)
        self.downstreamAddress = (
            "127.0.0.1",
            self.downstreamPort.getHost().port,
        )

        # Separate client resolvers so the requester-side deduplication in
        # client.Resolver does not mask factory-level sharing.
        self.requesters = [Resolver(servers=[self.downstreamAddress]) for _ in range(3)]
        self.okResults = []
        self.refusedFailures = []

    def _waitUntil(self, predicate, timeout=5.0, interval=0.01):
        """
        Poll C{predicate} on the real reactor until it is true.
        """
        deferred = defer.Deferred()
        deadline = time.monotonic() + timeout

        def tick():
            if predicate():
                deferred.callback(None)
            elif time.monotonic() > deadline:
                deferred.errback(AssertionError("timed out waiting for condition"))
            else:
                reactor.callLater(interval, tick)

        reactor.callLater(interval, tick)
        return deferred

    def test_realUdpSharingWaiterRefusalAndCache(self):
        for index, requester in enumerate(self.requesters):
            query = requester.lookupAddress("shared.example.com")

            def recordOk(result, index=index):
                self.okResults.append((index, result))
                return result

            def recordRefused(fail):
                self.refusedFailures.append(fail)
                return None

            query.addCallback(recordOk)
            query.addErrback(recordRefused)

        coordinator = self.downstreamFactory._recursionCoordinator

        def allAdmissionsSettled():
            groups = list(coordinator._groups.values())
            return (
                len(self.refusedFailures) == 1
                and len(groups) == 1
                and len(groups[0].waiters) == 2
                and len(self.upstreamAuthority.queries) == 1
            )

        def releaseUpstreamAndCheck(_):
            self.assertEqual(len(self.upstreamAuthority.queries), 1)
            record = makeRecord(name=b"shared.example", address="203.0.113.9")
            self.upstreamAuthority.deferreds[0].callback(([record], [], []))
            return self._waitUntil(lambda: len(self.okResults) == 2)

        def assertCacheHit(result):
            answers, authority, additional = result
            self.assertEqual(len(answers), 1)
            self.assertEqual(answers[0].payload.dottedQuad(), "203.0.113.9")
            self.assertEqual(len(self.upstreamAuthority.queries), 1)
            self.assertEqual(self.cache.writeCount, 1)

        def assertSharedOutcome(_):
            self.assertEqual(len(self.okResults), 2)
            self.assertEqual(len(self.refusedFailures), 1)
            self.assertTrue(self.refusedFailures[0].check(DNSQueryRefusedError))
            # Exactly one recursive lookup reached the upstream chain.
            self.assertEqual(len(self.upstreamAuthority.queries), 1)
            # The shared success was cached exactly once.
            self.assertEqual(self.cache.writeCount, 1)
            self.assertEqual(len(self.cache.cache), 1)

            # A follow-up query is answered from the cache without another
            # upstream lookup or another cache write.
            followUp = Resolver(servers=[self.downstreamAddress])
            followDeferred = followUp.lookupAddress("shared.example.com")
            return followDeferred.addCallback(assertCacheHit)

        return (
            self._waitUntil(allAdmissionsSettled)
            .addCallback(releaseUpstreamAndCheck)
            .addCallback(assertSharedOutcome)
        )


class _ControllableAuthority:
    """
    An authoritative resolver whose single query deferred is held by the
    test so upstream latency can be controlled.
    """

    def __init__(self):
        self.queries = []
        self.deferreds = []

    def query(self, query, timeout=None):
        self.queries.append(query)
        deferred = defer.Deferred()
        self.deferreds.append(deferred)
        return deferred
