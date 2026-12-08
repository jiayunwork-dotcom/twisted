``twisted.names.server.DNSServerFactory`` now accepts a keyword-only
``recursion_limits=(lookups, waiters)`` argument which coalesces identical
concurrent recursive questions across TCP and UDP and bounds the number of
active recursive lookups and waiting requests.  Capacity exhaustion is
answered immediately with ``dns.EREFUSED``; TCP disconnects and UDP
``stopProtocol`` release the associated waiter slots, and shared successful
recursive results are cached exactly once.
