# -*- test-case-name: twisted.names.test.test_names,twisted.names.test.test_server -*-
# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Async DNS server

Future plans:
    - Better config file format maybe
    - Make sure to differentiate between different classes
    - notice truncation bit

Important: No additional processing is done on some of the record types.
This violates the most basic RFC and is just plain annoying
for resolvers to deal with.  Fix it.

@author: Jp Calderone
"""

import time

from twisted.internet import defer, protocol
from twisted.names import dns, resolve
from twisted.python import failure, log


def _validateRecursionLimits(recursion_limits):
    """
    Validate the C{recursion_limits} constructor argument.

    @param recursion_limits: L{None} to leave recursion unlimited and use
        the historical behaviour, or a tuple of exactly two positive
        integers C{(lookups, waiters)}.

    @return: L{None} when recursion limiting is disabled, otherwise the
        validated C{(lookups, waiters)} tuple.

    @raise ValueError: If C{recursion_limits} is neither L{None} nor a
        tuple of two positive integers.  Booleans are rejected even though
        they are instances of L{int}.
    """
    if recursion_limits is None:
        return None

    if not isinstance(recursion_limits, tuple) or len(recursion_limits) != 2:
        raise ValueError(
            "recursion_limits must be None or a tuple of two positive "
            "integers (lookups, waiters); got %r" % (recursion_limits,)
        )

    lookups, waiters = recursion_limits
    for name, value in (("lookups", lookups), ("waiters", waiters)):
        # bool is a subclass of int, but True/False are not valid limits.
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(
                "recursion_limits %s must be a positive integer; got %r" % (name, value)
            )

    return (lookups, waiters)


def _recursionQuestionKey(query):
    """
    Compute the identity key of a DNS question for recursion sharing.

    Names are equal when their ASCII letters differ only in case (using
    L{bytes.lower}, which only folds ASCII letters); the query type and
    class must also match.

    @param query: The question to key.
    @type query: L{dns.Query}

    @return: A hashable C{(lower-case-name, type, class)} key.
    @rtype: L{tuple}
    """
    return (query.name.name.lower(), query.type, query.cls)


class _RecursionWaiter:
    """
    A single client request which is waiting for a shared recursive lookup.

    @ivar message: The original request message.  Its own id and question
        section are used when building the reply.
    @type message: L{dns.Message}

    @ivar protocol: The protocol which received the request.
    @type protocol: L{dns.DNSProtocol} or L{dns.DNSDatagramProtocol}

    @ivar address: The origin address for a UDP request, or L{None} for a
        TCP stream request.
    @type address: L{tuple} or L{None}
    """

    __slots__ = ("message", "protocol", "address")

    def __init__(self, message, protocol, address):
        self.message = message
        self.protocol = protocol
        self.address = address


class _RecursionGroup:
    """
    One in-progress recursive lookup for a single question key together
    with the requests sharing its result.

    @ivar key: The L{_recursionQuestionKey} identity of the question.
    @ivar query: The question used to start the shared lookup; it is also
        the key passed to the cache when the lookup succeeds.
    @ivar maxWaiters: The maximum number of requests which may share the
        lookup, including the request which started it.
    @ivar waiters: The requests still waiting for the result.
    @ivar deferred: The deferred returned by the recursive client chain.
    """

    __slots__ = ("key", "query", "maxWaiters", "waiters", "deferred")

    def __init__(self, key, query, maxWaiters):
        self.key = key
        self.query = query
        self.maxWaiters = maxWaiters
        self.waiters = []
        self.deferred = None

    def hasWaiterRoom(self):
        """
        @return: L{True} if another request may join this lookup.
        @rtype: L{bool}
        """
        return len(self.waiters) < self.maxWaiters

    def addWaiter(self, waiter):
        """
        Add a request to the set of waiters.
        """
        self.waiters.append(waiter)

    def removeProtocol(self, protocol):
        """
        Remove every waiter which arrived over C{protocol}.

        Removed requests never receive the lookup result and their waiter
        slots are freed immediately.
        """
        self.waiters = [
            waiter for waiter in self.waiters if waiter.protocol is not protocol
        ]


class _RecursionCoordinator:
    """
    Coalesce identical recursive questions and enforce the factory's
    recursion limits.

    At most C{maxLookups} distinct recursive lookups are active at once.
    Questions which are equal ignoring ASCII letter case in the name and
    which have the same type and class share one lookup covering the whole
    recursive client chain, whether they arrived over TCP or UDP.  Each
    lookup accepts at most C{maxWaiters} waiting requests, counting the
    initiating request.

    When either the lookup slots or the waiter slots are exhausted the new
    request is immediately answered with L{dns.EREFUSED} and no recursive
    lookup is started for it.

    @ivar _factory: The L{DNSServerFactory} which owns this coordinator.
    @ivar _maxLookups: Maximum number of concurrent shared lookups.
    @ivar _maxWaiters: Maximum number of waiters per shared lookup.
    @ivar _groups: Active lookup groups keyed by L{_recursionQuestionKey}.
    """

    def __init__(self, factory, maxLookups, maxWaiters):
        self._factory = factory
        self._maxLookups = maxLookups
        self._maxWaiters = maxWaiters
        self._groups = {}

    def admit(self, query, message, protocol, address):
        """
        Admit a request which has passed the authoritative and cache
        stages and reached the recursive client stage.

        The request either joins an existing shared lookup, starts a new
        shared lookup (if a lookup slot is free), or is refused immediately
        with L{dns.EREFUSED} when a capacity limit is reached.

        @param query: The first question in C{message}.
        @type query: L{dns.Query}

        @param message: The original request message.
        @type message: L{dns.Message}

        @param protocol: The protocol which received the message.
        @type protocol: L{dns.DNSProtocol} or L{dns.DNSDatagramProtocol}

        @param address: The origin address for UDP, or L{None} for TCP.
        @type address: L{tuple} or L{None}
        """
        key = _recursionQuestionKey(query)
        waiter = _RecursionWaiter(message, protocol, address)
        group = self._groups.get(key)

        if group is None:
            if len(self._groups) >= self._maxLookups:
                self._factory._replyRecursionRefused(message, protocol, address)
                return

            group = _RecursionGroup(key, query, self._maxWaiters)
            self._groups[key] = group
            # The initiating request occupies the first waiter slot.
            group.addWaiter(waiter)
            self._start(group)
            return

        if not group.hasWaiterRoom():
            self._factory._replyRecursionRefused(message, protocol, address)
            return

        group.addWaiter(waiter)

    def protocolLost(self, protocol):
        """
        Release all waiter slots held by requests received over
        C{protocol}.

        This is called when a TCP connection is lost or when a UDP listener
        protocol has L{dns.DNSDatagramProtocol.stopProtocol} called on it.
        The affected requests receive no reply.  Shared lookups they were
        waiting on continue until they settle and keep occupying their
        lookup slot until then.
        """
        for group in list(self._groups.values()):
            group.removeProtocol(protocol)

    def _start(self, group):
        """
        Start the single recursive lookup for C{group} over the factory's
        complete recursive client chain.
        """
        try:
            deferred = self._factory._recursiveResolver.query(group.query)
        except Exception:
            # A misbehaving resolver may raise synchronously; turn that
            # into a failed lookup so the lookup slot is always released.
            deferred = defer.fail(failure.Failure())

        group.deferred = deferred
        deferred.addCallbacks(
            self._lookupSucceeded,
            self._lookupFailed,
            callbackArgs=(group,),
            errbackArgs=(group,),
        )

    def _lookupSucceeded(self, result, group):
        """
        Handle a successful shared recursive lookup: write the result to
        the cache at most once and reply to every still-waiting request.
        """
        # The lookup slot is released as soon as the lookup settles.
        self._groups.pop(group.key, None)

        answers, authority, additional = result
        recordCount = len(answers) + len(authority) + len(additional)

        if self._factory.cache and recordCount:
            # Cache the shared result exactly once, even when no waiter
            # remains to receive a reply.
            self._factory.cache.cacheResult(group.query, result)

        self._factory._verboseLog(
            "Lookup found %d record%s" % (recordCount, recordCount != 1 and "s" or "")
        )

        for waiter in group.waiters:
            self._factory._replyRecursionSuccess(waiter, result)

    def _lookupFailed(self, fail, group):
        """
        Handle a failed shared recursive lookup and reply to every
        still-waiting request using the usual response-code rules.
        """
        # The lookup slot is released as soon as the lookup settles.
        self._groups.pop(group.key, None)

        if fail.check(dns.DomainError, dns.AuthoritativeDomainError):
            rCode = dns.ENAME
        else:
            rCode = dns.ESERVER
            log.err(fail)

        self._factory._verboseLog("Lookup failed")

        for waiter in group.waiters:
            self._factory._replyRecursionError(waiter, fail, rCode)


class DNSServerFactory(protocol.ServerFactory):
    """
    Server factory and tracker for L{DNSProtocol} connections.  This class also
    provides records for responses to DNS queries.

    @ivar cache: A L{Cache<twisted.names.cache.CacheResolver>} instance whose
        C{cacheResult} method is called when a response is received from one of
        C{clients}. Defaults to L{None} if no caches are specified. See
        C{caches} of L{__init__} for more details.
    @type cache: L{Cache<twisted.names.cache.CacheResolver>} or L{None}

    @ivar canRecurse: A flag indicating whether this server is capable of
        performing recursive DNS resolution.
    @type canRecurse: L{bool}

    @ivar resolver: A L{resolve.ResolverChain} containing an ordered list of
        C{authorities}, C{caches} and C{clients} to which queries will be
        dispatched.
    @type resolver: L{resolve.ResolverChain}

    @ivar verbose: See L{__init__}

    @ivar connections: A list of all the connected L{DNSProtocol} instances
        using this object as their controller.
    @type connections: C{list} of L{DNSProtocol} instances

    @ivar protocol: A callable used for building a DNS stream protocol. Called
        by L{DNSServerFactory.buildProtocol} and passed the L{DNSServerFactory}
        instance as the one and only positional argument.  Defaults to
        L{dns.DNSProtocol}.
    @type protocol: L{IProtocolFactory} constructor

    @ivar _messageFactory: A response message constructor with an initializer
         signature matching L{dns.Message.__init__}.
    @type _messageFactory: C{callable}

    @ivar recursion_limits: L{None} when recursion is unbounded (the
        historical behaviour), otherwise the validated
        C{(lookups, waiters)} tuple supplied to L{__init__}.
    @type recursion_limits: L{tuple} of two L{int} or L{None}
    """

    # Type is wrong.  See: https://twistedmatrix.com/trac/ticket/10004#ticket
    protocol = dns.DNSProtocol  # type: ignore[assignment]
    cache = None
    _messageFactory = dns.Message

    def __init__(
        self,
        authorities=None,
        caches=None,
        clients=None,
        verbose=0,
        *,
        recursion_limits=None,
    ):
        """
        @param authorities: Resolvers which provide authoritative answers.
        @type authorities: L{list} of L{IResolver} providers

        @param caches: Resolvers which provide cached non-authoritative
            answers. The first cache instance is assigned to
            C{DNSServerFactory.cache} and its C{cacheResult} method will be
            called when a response is received from one of C{clients}.
        @type caches: L{list} of L{Cache<twisted.names.cache.CacheResolver>} instances

        @param clients: Resolvers which are capable of performing recursive DNS
            lookups.
        @type clients: L{list} of L{IResolver} providers

        @param verbose: An integer controlling the verbosity of logging of
            queries and responses. Default is C{0} which means no logging. Set
            to C{2} to enable logging of full query and response messages.
        @type verbose: L{int}

        @param recursion_limits: Keyword-only controls for sharing and
            limiting recursive lookups when upstream resolvers are slow.

            Pass L{None} (the default) to preserve the historical behaviour,
            in which every query independently traverses the resolver chain.

            Otherwise pass a tuple C{(lookups, waiters)} of two positive
            integers.  At most C{lookups} distinct recursive lookups may be
            in progress at once (one lookup covers the whole C{clients}
            chain), and identical questions -- equal DNS names after
            ASCII-case folding, with the same type and class, from either
            TCP or UDP -- share a lookup, with at most C{waiters} requests
            waiting on each lookup (the initiating request counts).  When
            a lookup or waiter slot is unavailable the new request is
            answered immediately with L{dns.EREFUSED} and no recursive
            lookup is started.  Answers from the authoritative resolvers
            or caches are unaffected by these limits.

            A TCP connection loss releases all waiter slots held by that
            connection; calling L{dns.DNSDatagramProtocol.stopProtocol} on a
            UDP listener releases all waiter slots held by that listener.
            Shared successful results are written to C{cache} exactly once
            when they contain any records.

            Booleans, non-integers, non-positive values and tuples of the
            wrong length are invalid and raise L{ValueError}.
        @type recursion_limits: L{tuple} of two L{int} or L{None}

        @raise ValueError: If C{recursion_limits} is not L{None} and is not
            a tuple of exactly two positive integers.
        """
        resolvers = []
        if authorities is not None:
            resolvers.extend(authorities)
        if caches is not None:
            resolvers.extend(caches)
        if clients is not None:
            resolvers.extend(clients)

        self.canRecurse = not not clients
        self.resolver = resolve.ResolverChain(resolvers)
        self.verbose = verbose
        if caches:
            self.cache = caches[-1]
        self.connections = []

        self.recursion_limits = _validateRecursionLimits(recursion_limits)
        if self.recursion_limits is None:
            # Historical, unbounded behaviour: handleQuery dispatches the
            # whole chain directly.
            self._recursionCoordinator = None
            self._localResolver = self.resolver
            self._recursiveResolver = None
        else:
            maxLookups, maxWaiters = self.recursion_limits
            self._recursionCoordinator = _RecursionCoordinator(
                self, maxLookups, maxWaiters
            )
            # The authoritative and cache stages keep running ahead of the
            # recursive clients; only the client tail is coalesced and
            # limited.  These chains wrap the same resolver objects that
            # were assembled into self.resolver.
            self._localResolver = resolve.ResolverChain(
                list(authorities or []) + list(caches or [])
            )
            self._recursiveResolver = resolve.ResolverChain(list(clients or []))

    def _verboseLog(self, *args, **kwargs):
        """
        Log a message only if verbose logging is enabled.

        @param args: Positional arguments which will be passed to C{log.msg}
        @param kwargs: Keyword arguments which will be passed to C{log.msg}
        """
        if self.verbose > 0:
            log.msg(*args, **kwargs)

    def buildProtocol(self, addr):
        p = self.protocol(self)
        p.factory = self
        return p

    def connectionMade(self, protocol):
        """
        Track a newly connected L{DNSProtocol}.

        @param protocol: The protocol instance to be tracked.
        @type protocol: L{dns.DNSProtocol}
        """
        self.connections.append(protocol)

    def connectionLost(self, protocol):
        """
        Stop tracking a no-longer connected L{DNSProtocol} and immediately
        release every recursion waiter slot held by requests received over
        C{protocol}.

        L{dns.DNSDatagramProtocol.stopProtocol} also reports a stopped UDP
        listener through this method; UDP protocols are not kept in
        L{connections}, so their removal is tolerated.  Waiters released
        this way never receive a reply, even if the same UDP protocol
        object is listening again later.

        @param protocol: The tracked protocol instance which has been
            lost or stopped.
        @type protocol: L{dns.DNSProtocol} or L{dns.DNSDatagramProtocol}
        """
        try:
            self.connections.remove(protocol)
        except ValueError:
            # A UDP datagram protocol is not tracked in self.connections.
            pass

        if self._recursionCoordinator is not None:
            self._recursionCoordinator.protocolLost(protocol)

    def sendReply(self, protocol, message, address):
        """
        Send a response C{message} to a given C{address} via the supplied
        C{protocol}.

        Message payload will be logged if C{DNSServerFactory.verbose} is C{>1}.

        @param protocol: The DNS protocol instance to which to send the message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The DNS message to be sent.
        @type message: L{dns.Message}

        @param address: The address to which the message will be sent or L{None}
            if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}
        """
        if self.verbose > 1:
            s = " ".join([str(a.payload) for a in message.answers])
            auth = " ".join([str(a.payload) for a in message.authority])
            add = " ".join([str(a.payload) for a in message.additional])
            if not s:
                log.msg("Replying with no answers")
            else:
                log.msg("Answers are " + s)
                log.msg("Authority is " + auth)
                log.msg("Additional is " + add)

        if address is None:
            protocol.writeMessage(message)
        else:
            protocol.writeMessage(message, address)

        self._verboseLog(
            "Processed query in %0.3f seconds" % (time.time() - message.timeReceived)
        )

    def _responseFromMessage(
        self, message, rCode=dns.OK, answers=None, authority=None, additional=None
    ):
        """
        Generate a L{Message} instance suitable for use as the response to
        C{message}.

        C{queries} will be copied from the request to the response.

        C{rCode}, C{answers}, C{authority} and C{additional} will be assigned to
        the response, if supplied.

        The C{recAv} flag will be set on the response if the C{canRecurse} flag
        on this L{DNSServerFactory} is set to L{True}.

        The C{auth} flag will be set on the response if *any* of the supplied
        C{answers} have their C{auth} flag set to L{True}.

        The response will have the same C{maxSize} as the request.

        Additionally, the response will have a C{timeReceived} attribute whose
        value is that of the original request and the

        @see: L{dns._responseFromMessage}

        @param message: The request message
        @type message: L{Message}

        @param rCode: The response code which will be assigned to the response.
        @type message: L{int}

        @param answers: An optional list of answer records which will be
            assigned to the response.
        @type answers: L{list} of L{dns.RRHeader}

        @param authority: An optional list of authority records which will be
            assigned to the response.
        @type authority: L{list} of L{dns.RRHeader}

        @param additional: An optional list of additional records which will be
            assigned to the response.
        @type additional: L{list} of L{dns.RRHeader}

        @return: A response L{Message} instance.
        @rtype: L{Message}
        """
        if answers is None:
            answers = []
        if authority is None:
            authority = []
        if additional is None:
            additional = []
        authoritativeAnswer = False
        for x in answers:
            if x.isAuthoritative():
                authoritativeAnswer = True
                break

        response = dns._responseFromMessage(
            responseConstructor=self._messageFactory,
            message=message,
            recAv=self.canRecurse,
            rCode=rCode,
            auth=authoritativeAnswer,
        )

        # XXX: Timereceived is a hack which probably shouldn't be tacked onto
        # the message. Use getattr here so that we don't have to set the
        # timereceived on every message in the tests. See #6957.
        response.timeReceived = getattr(message, "timeReceived", None)

        # XXX: This is another hack. dns.Message.decode sets maxSize=0 which
        # means that responses are never truncated. I'll maintain that behaviour
        # here until #6949 is resolved.
        response.maxSize = message.maxSize

        response.answers = answers
        response.authority = authority
        response.additional = additional

        return response

    def gotResolverResponse(self, response, protocol, message, address):
        """
        A callback used by L{DNSServerFactory.handleQuery} for handling the
        deferred response from C{self.resolver.query}.

        Constructs a response message by combining the original query message
        with the resolved answer, authority and additional records.

        Marks the response message as authoritative if any of the resolved
        answers are found to be authoritative.

        The resolved answers count will be logged if C{DNSServerFactory.verbose}
        is C{>1}.

        @param response: Answer records, authority records and additional records
        @type response: L{tuple} of L{list} of L{dns.RRHeader} instances

        @param protocol: The DNS protocol instance to which to send a response
            message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The original DNS query message for which a response
            message will be constructed.
        @type message: L{dns.Message}

        @param address: The address to which the response message will be sent
            or L{None} if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}
        """
        ans, auth, add = response
        response = self._responseFromMessage(
            message=message, rCode=dns.OK, answers=ans, authority=auth, additional=add
        )
        self.sendReply(protocol, response, address)

        l = len(ans) + len(auth) + len(add)
        self._verboseLog("Lookup found %d record%s" % (l, l != 1 and "s" or ""))

        if self.cache and l:
            self.cache.cacheResult(message.queries[0], (ans, auth, add))

    def gotResolverError(self, failure, protocol, message, address):
        """
        A callback used by L{DNSServerFactory.handleQuery} for handling deferred
        errors from C{self.resolver.query}.

        Constructs a response message from the original query message by
        assigning a suitable error code to C{rCode}.

        An error message will be logged if C{DNSServerFactory.verbose} is C{>1}.

        @param failure: The reason for the failed resolution (as reported by
            C{self.resolver.query}).
        @type failure: L{Failure<twisted.python.failure.Failure>}

        @param protocol: The DNS protocol instance to which to send a response
            message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The original DNS query message for which a response
            message will be constructed.
        @type message: L{dns.Message}

        @param address: The address to which the response message will be sent
            or L{None} if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}
        """
        if failure.check(dns.DomainError, dns.AuthoritativeDomainError):
            rCode = dns.ENAME
        else:
            rCode = dns.ESERVER
            log.err(failure)

        response = self._responseFromMessage(message=message, rCode=rCode)

        self.sendReply(protocol, response, address)
        self._verboseLog("Lookup failed")

    def handleQuery(self, message, protocol, address):
        """
        Called by L{DNSServerFactory.messageReceived} when a query message is
        received.

        Takes the first query from the received message and dispatches it to
        C{self.resolver.query}.

        Adds callbacks L{DNSServerFactory.gotResolverResponse} and
        L{DNSServerFactory.gotResolverError} to the resulting deferred.

        Note: Multiple queries in a single message are not supported because
        there is no standard way to respond with multiple rCodes, auth,
        etc. This is consistent with other DNS server implementations. See
        U{http://tools.ietf.org/html/draft-ietf-dnsext-edns1-03} for a proposed
        solution.

        @param protocol: The DNS protocol instance to which to send a response
            message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The original DNS query message for which a response
            message will be constructed.
        @type message: L{dns.Message}

        @param address: The address to which the response message will be sent
            or L{None} if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}

        @return: A C{deferred} which fires with the resolved result or error of
            the first query in C{message}.
        @rtype: L{Deferred<twisted.internet.defer.Deferred>}
        """
        query = message.queries[0]

        if self._recursionCoordinator is None:
            return (
                self.resolver.query(query)
                .addCallback(self.gotResolverResponse, protocol, message, address)
                .addErrback(self.gotResolverError, protocol, message, address)
            )

        return self._handleLimitedQuery(message, protocol, address, query)

    def _handleLimitedQuery(self, message, protocol, address, query):
        """
        Walk the authoritative and cache stages before engaging the
        recursion coordinator.

        The local chain is the prefix of the usual
        L{resolve.ResolverChain}; only when it fails with one of the same
        failures that L{resolve.FailureHandler} treats as a signal to try
        the next resolver is the question handed to the recursion
        coordinator, which applies sharing and limits to the whole
        recursive client chain.

        @return: The deferred returned by the local resolver chain.
        @rtype: L{Deferred<twisted.internet.defer.Deferred>}
        """
        return self._localResolver.query(query).addCallbacks(
            self._gotLocalResolverResponse,
            self._gotLocalResolverError,
            callbackArgs=(message, protocol, address),
            errbackArgs=(message, protocol, address, query),
        )

    def _gotLocalResolverResponse(self, response, message, protocol, address):
        """
        Reply to a query answered by an authoritative resolver or a cache.

        Such answers are served directly without consuming recursion
        capacity and, unlike recursive results, are not written back to
        the cache.
        """
        answers, authority, additional = response
        reply = self._responseFromMessage(
            message=message,
            rCode=dns.OK,
            answers=answers,
            authority=authority,
            additional=additional,
        )
        self.sendReply(protocol, reply, address)

        recordCount = len(answers) + len(authority) + len(additional)
        self._verboseLog(
            "Lookup found %d record%s" % (recordCount, recordCount != 1 and "s" or "")
        )

    def _gotLocalResolverError(self, failure, message, protocol, address, query):
        """
        Decide whether a failure from the authoritative/cache stages
        falls through to the recursive clients, mirroring the trap used by
        L{resolve.FailureHandler}.

        @param failure: The failure from the local resolver chain.
        @type failure: L{Failure<twisted.python.failure.Failure>}
        """
        if failure.check(dns.DomainError, defer.TimeoutError, NotImplementedError):
            self._recursionCoordinator.admit(query, message, protocol, address)
        else:
            self.gotResolverError(failure, protocol, message, address)

    def _replyRecursionRefused(self, message, protocol, address):
        """
        Send an immediate L{dns.EREFUSED} response with empty answer,
        authority and additional sections because a recursion capacity
        limit was reached.  No recursive lookup is started.
        """
        response = self._responseFromMessage(message=message, rCode=dns.EREFUSED)
        self.sendReply(protocol, response, address)
        self._verboseLog("Refused query: recursion limits reached")

    def _replyRecursionSuccess(self, waiter, result):
        """
        Send a shared successful recursive result to one waiting request.

        The response is built from the waiting request's own message so
        that it carries that request's original id and question section.
        """
        answers, authority, additional = result
        response = self._responseFromMessage(
            message=waiter.message,
            rCode=dns.OK,
            answers=answers,
            authority=authority,
            additional=additional,
        )
        self.sendReply(waiter.protocol, response, waiter.address)

    def _replyRecursionError(self, waiter, failure, rCode):
        """
        Send a shared recursive lookup failure to one waiting request using
        the same response-code mapping as L{gotResolverError}.
        """
        response = self._responseFromMessage(message=waiter.message, rCode=rCode)
        self.sendReply(waiter.protocol, response, waiter.address)

    def handleInverseQuery(self, message, protocol, address):
        """
        Called by L{DNSServerFactory.messageReceived} when an inverse query
        message is received.

        Replies with a I{Not Implemented} error by default.

        An error message will be logged if C{DNSServerFactory.verbose} is C{>1}.

        Override in a subclass.

        @param protocol: The DNS protocol instance to which to send a response
            message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The original DNS query message for which a response
            message will be constructed.
        @type message: L{dns.Message}

        @param address: The address to which the response message will be sent
            or L{None} if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}
        """
        message.rCode = dns.ENOTIMP
        self.sendReply(protocol, message, address)
        self._verboseLog(f"Inverse query from {address!r}")

    def handleStatus(self, message, protocol, address):
        """
        Called by L{DNSServerFactory.messageReceived} when a status message is
        received.

        Replies with a I{Not Implemented} error by default.

        An error message will be logged if C{DNSServerFactory.verbose} is C{>1}.

        Override in a subclass.

        @param protocol: The DNS protocol instance to which to send a response
            message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The original DNS query message for which a response
            message will be constructed.
        @type message: L{dns.Message}

        @param address: The address to which the response message will be sent
            or L{None} if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}
        """
        message.rCode = dns.ENOTIMP
        self.sendReply(protocol, message, address)
        self._verboseLog(f"Status request from {address!r}")

    def handleNotify(self, message, protocol, address):
        """
        Called by L{DNSServerFactory.messageReceived} when a notify message is
        received.

        Replies with a I{Not Implemented} error by default.

        An error message will be logged if C{DNSServerFactory.verbose} is C{>1}.

        Override in a subclass.

        @param protocol: The DNS protocol instance to which to send a response
            message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The original DNS query message for which a response
            message will be constructed.
        @type message: L{dns.Message}

        @param address: The address to which the response message will be sent
            or L{None} if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}
        """
        message.rCode = dns.ENOTIMP
        self.sendReply(protocol, message, address)
        self._verboseLog(f"Notify message from {address!r}")

    def handleOther(self, message, protocol, address):
        """
        Called by L{DNSServerFactory.messageReceived} when a message with
        unrecognised I{OPCODE} is received.

        Replies with a I{Not Implemented} error by default.

        An error message will be logged if C{DNSServerFactory.verbose} is C{>1}.

        Override in a subclass.

        @param protocol: The DNS protocol instance to which to send a response
            message.
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param message: The original DNS query message for which a response
            message will be constructed.
        @type message: L{dns.Message}

        @param address: The address to which the response message will be sent
            or L{None} if C{protocol} is a stream protocol.
        @type address: L{tuple} or L{None}
        """
        message.rCode = dns.ENOTIMP
        self.sendReply(protocol, message, address)
        self._verboseLog("Unknown op code (%d) from %r" % (message.opCode, address))

    def messageReceived(self, message, proto, address=None):
        """
        L{DNSServerFactory.messageReceived} is called by protocols which are
        under the control of this L{DNSServerFactory} whenever they receive a
        DNS query message or an unexpected / duplicate / late DNS response
        message.

        L{DNSServerFactory.allowQuery} is called with the received message,
        protocol and origin address. If it returns L{False}, a C{dns.EREFUSED}
        response is sent back to the client.

        Otherwise the received message is dispatched to one of
        L{DNSServerFactory.handleQuery}, L{DNSServerFactory.handleInverseQuery},
        L{DNSServerFactory.handleStatus}, L{DNSServerFactory.handleNotify}, or
        L{DNSServerFactory.handleOther} depending on the I{OPCODE} of the
        received message.

        If C{DNSServerFactory.verbose} is C{>0} all received messages will be
        logged in more or less detail depending on the value of C{verbose}.

        @param message: The DNS message that was received.
        @type message: L{dns.Message}

        @param proto: The DNS protocol instance which received the message
        @type proto: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param address: The address from which the message was received. Only
            provided for messages received by datagram protocols. The origin of
            Messages received from stream protocols can be gleaned from the
            protocol C{transport} attribute.
        @type address: L{tuple} or L{None}
        """
        message.timeReceived = time.time()

        if self.verbose:
            if self.verbose > 1:
                s = " ".join([str(q) for q in message.queries])
            else:
                s = " ".join(
                    [dns.QUERY_TYPES.get(q.type, "UNKNOWN") for q in message.queries]
                )
            if not len(s):
                log.msg(f"Empty query from {address or proto.transport.getPeer()!r}")
            else:
                log.msg(f"{s} query from {address or proto.transport.getPeer()!r}")

        if not self.allowQuery(message, proto, address):
            message.rCode = dns.EREFUSED
            self.sendReply(proto, message, address)
        elif message.opCode == dns.OP_QUERY:
            self.handleQuery(message, proto, address)
        elif message.opCode == dns.OP_INVERSE:
            self.handleInverseQuery(message, proto, address)
        elif message.opCode == dns.OP_STATUS:
            self.handleStatus(message, proto, address)
        elif message.opCode == dns.OP_NOTIFY:
            self.handleNotify(message, proto, address)
        else:
            self.handleOther(message, proto, address)

    def allowQuery(self, message, protocol, address):
        """
        Called by L{DNSServerFactory.messageReceived} to decide whether to
        process a received message or to reply with C{dns.EREFUSED}.

        This default implementation permits anything but empty queries.

        Override in a subclass to implement alternative policies.

        @param message: The DNS message that was received.
        @type message: L{dns.Message}

        @param protocol: The DNS protocol instance which received the message
        @type protocol: L{dns.DNSDatagramProtocol} or L{dns.DNSProtocol}

        @param address: The address from which the message was received. Only
            provided for messages received by datagram protocols. The origin of
            Messages received from stream protocols can be gleaned from the
            protocol C{transport} attribute.
        @type address: L{tuple} or L{None}

        @return: L{True} if the received message contained one or more queries,
            else L{False}.
        @rtype: L{bool}
        """
        return len(message.queries)
