:LastChangedDate: $LastChangedDate$
:LastChangedRevision: $LastChangedRevision$
:LastChangedBy: $LastChangedBy$

Creating a custom server
========================
The builtin DNS server plugin is useful,
but the beauty of Twisted Names is that you can build your own custom servers and clients using the names components.

 - In this section you will learn about the components required to build a simple DNS server.
 - You will then learn how to create a custom DNS server which calculates responses dynamically.

A simple forwarding DNS server
------------------------------
Lets start by creating a simple forwarding DNS server, which forwards all requests to an upstream server (or servers).

:download:`simple_server.py <listings/names/simple_server.py>`

.. literalinclude:: listings/names/simple_server.py

In this example we are passing a :py:class:`client.Resolver <twisted.names.client.Resolver>` instance
to the :py:class:`DNSServerFactory <twisted.names.server.DNSServerFactory>`
and we are configuring that client to use the upstream DNS servers which are specified in a local ``resolv.conf`` file.

Also note that we start the server listening on both UDP and TCP ports.
This is a standard requirement for DNS servers.

You can test the server using ``dig``.
For example:

.. code-block:: console

    $ dig -p 10053 @127.0.0.1 example.com SOA +short
    sns.dns.icann.org. noc.dns.icann.org. 2013102791 7200 3600 1209600 3600

Limiting and sharing recursive lookups
--------------------------------------
When the upstream resolvers are slow, a forwarding server may keep answering
questions it is authoritative for or has cached, while limiting how many
recursive lookups and how many waiting requests it still tracks.

Pass the keyword-only ``recursion_limits=(lookups, waiters)`` argument to
:py:class:`DNSServerFactory <twisted.names.server.DNSServerFactory>`:

.. code-block:: python

    from twisted.internet import reactor
    from twisted.names import cache, client, dns, server

    caching = cache.CacheResolver()
    upstream = client.Resolver(resolv="/etc/resolv.conf")

    factory = server.DNSServerFactory(
        caches=[caching],
        clients=[upstream],
        recursion_limits=(16, 32),
    )

    udp_protocol = dns.DNSDatagramProtocol(controller=factory)
    reactor.listenUDP(10053, udp_protocol)
    reactor.listenTCP(10053, factory)

    reactor.run()

The two values are positive integers:

* ``lookups`` is the maximum number of distinct recursive lookups that the
  factory may have in progress at the same time.  One lookup covers the
  entire ``clients`` chain, including its fallback behaviour.
* ``waiters`` is the maximum number of requests that may share a single
  unfinished lookup.  The request which starts the lookup counts as the
  first waiter.

A question is shared with an existing lookup when its DNS name is equal
after ignoring the case of ASCII letters and its record type and class are
the same.  Identical questions arriving over UDP and TCP share the same
lookup.  Every still-waiting request is answered with its own original
message id and question section, using the normal success and error response
rules.

Queries still traverse the authoritative resolvers, then the caches, then
the recursive clients in that order, and fallback between stages follows
the usual rules.  Answers from an authoritative resolver or a cache are
sent immediately and are not subject to the limits.  If no lookup slot or
no waiter slot is available, the new request is answered at once with
``dns.EREFUSED`` and empty answer, authority and additional sections, and
no recursive lookup is started for it.

Waiter slots are released immediately when a TCP connection is lost or when
``DNSDatagramProtocol.stopProtocol`` is called on a UDP listener; requests
which left a lookup this way never receive a reply, even if the same UDP
protocol object is used to listen again.  A recursive lookup occupies a
lookup slot only until it succeeds or fails; before it finishes, a later
identical question can still join it whenever a waiter slot is free.

When a shared recursive lookup succeeds and its three record sections
contain any records, the result is written to the factory cache exactly
once, even if no request remains waiting.  Recursive failures, direct
authoritative answers and cache hits are not written back to the cache.

Omitting ``recursion_limits`` or passing ``None`` preserves the previous
unbounded behaviour.  When enabled, the value must be a tuple of exactly two
positive integers; a list, a wrong-length tuple, zero or negative values,
non-integers and booleans are all invalid and raise :class:`ValueError`.

A server which computes responses dynamically
---------------------------------------------
Now suppose we want to create a bespoke DNS server which responds to certain hostname queries
by dynamically calculating the resulting IP address, while passing all other queries to another DNS server.
Queries for hostnames matching the pattern **workstation{0-9}+**
will result in an IP address where the last octet matches the workstation number.

We'll write a custom resolver which we insert before the standard client resolver.
The custom resolver will be queried first.

Here's the code:

:download:`override_server.py <listings/names/override_server.py>`

.. literalinclude:: listings/names/override_server.py

Notice that ``DynamicResolver.query`` returns a :py:class:`Deferred <twisted.internet.defer.Deferred>`.
On success, it returns three lists of DNS records (answers, authority, additional),
which will be encoded by :py:class:`dns.Message <twisted.names.dns.Message>` and returned to the client.
On failure, it returns a :py:class:`DomainError <twisted.names.error.DomainError>`,
which is a signal that the query should be dispatched to the next client resolver in the list.

.. note::
   The fallback behaviour is actually handled by :py:class:`ResolverChain <twisted.names.resolve.ResolverChain>`.

   ResolverChain is a proxy for other resolvers.
   It takes a list of :py:class:`IResolver <twisted.internet.interfaces.IResolver>` providers
   and queries each one in turn until it receives an answer, or until the list is exhausted.

   Each :py:class:`IResolver <twisted.internet.interfaces.IResolver>` in the chain may return a deferred :py:class:`DomainError <twisted.names.error.DomainError>`,
   which is a signal that :py:class:`ResolverChain <twisted.names.resolve.ResolverChain>` should query the next chained resolver.

   The :py:class:`DNSServerFactory <twisted.names.server.DNSServerFactory>` constructor takes a list of authoritative resolvers, caches and client resolvers
   and ensures that they are added to the :py:class:`ResolverChain <twisted.names.resolve.ResolverChain>` in the correct order.

Let's use ``dig`` to see how this server responds to requests that match the pattern we specified:

.. code-block:: console

    $ dig -p 10053 @127.0.0.1 workstation1.example.com A +short
    172.0.2.1

    $ dig -p 10053 @127.0.0.1 workstation100.example.com A +short
    172.0.2.100

And if we issue a request that doesn't match the pattern:

.. code-block:: console

    $ dig -p 10053 @localhost www.example.com A +short
    93.184.216.119

Further Reading
---------------
For simplicity, the examples above use the ``reactor.listenXXX`` APIs.
But your application will be more flexible if you use the :doc:`Twisted Application APIs <../../core/howto/application>`,
along with the :doc:`Twisted plugin system <../../core/howto/plugin>` and ``twistd``.
Read the source code of :py:mod:`names.tap <twisted.names.tap>` to see how the ``twistd names`` plugin works.
