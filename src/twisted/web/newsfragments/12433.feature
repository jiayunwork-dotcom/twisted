twisted.web.static.DeliveryGrants provides a persistent, one-time
download-grant registry backed by SQLite.  Passing an instance as the
C{grants} argument of twisted.web.static.File protects regular files:
GET and HEAD requests must present a single valid C{X-Download-Grant}
header whose token is registered with the SHA-256 digest of the file
being served.  A grant is consumed at most once, immediately before the
first non-empty response body write, and survives process restarts.
