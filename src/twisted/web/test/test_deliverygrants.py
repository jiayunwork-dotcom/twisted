# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Tests for L{twisted.web.static.DeliveryGrants} and the grant-protected
behavior of L{twisted.web.static.File}.
"""

from __future__ import annotations

import errno
import hashlib
import os
import sqlite3
import subprocess
import sys
import threading
from io import BytesIO

from twisted.internet import abstract
from twisted.python.filepath import FilePath
from twisted.trial.unittest import TestCase
from twisted.web import http, server, static
from twisted.web.test._util import _render
from twisted.web.test.requesthelper import DummyRequest

VALID_TOKEN = "0123456789abcdef" * 2
VALID_DIGEST = "a" * 64


def digestOf(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _BrokenConnection:
    """
    A connection stand-in whose every operation fails like SQLite would.
    """

    def execute(self, *args, **kwargs):
        raise sqlite3.OperationalError("simulated database failure")

    def commit(self):
        raise sqlite3.OperationalError("simulated database failure")

    def close(self):
        pass


class FakeFile:
    """
    An in-memory file object exposing the small surface L{File} and the
    static producers use, including C{fileno}/C{seek}/C{tell}.
    """

    def __init__(self, data, mode=0o100644):
        self._buffer = BytesIO(data)
        self._mode = mode
        self.closed = False
        self.readCount = 0
        self.seekCount = 0

    def read(self, size=-1):
        self.readCount += 1
        return self._buffer.read(size)

    def seek(self, offset, whence=0):
        self.seekCount += 1
        return self._buffer.seek(offset, whence)

    def tell(self):
        return self._buffer.tell()

    def fileno(self):
        # Any small non-negative integer works because os.fstat is patched.
        return 3

    def close(self):
        self.closed = True


class BlockingFile(FakeFile):
    """
    A file whose reads block until an event is set, simulating a wedged
    filesystem read while a request is in flight.
    """

    def __init__(self, data, mode=0o100644):
        super().__init__(data, mode)
        self.enterRead = threading.Event()
        self.releaseRead = threading.Event()

    def read(self, size=-1):
        self.enterRead.set()
        self.releaseRead.wait(10)
        return super().read(size)


class FailingReadFile(FakeFile):
    """
    A file whose read raises L{OSError}.
    """

    def read(self, size=-1):
        raise OSError("simulated read failure")


class FailingWriteRequest(DummyRequest):
    """
    A request whose first non-empty C{write} raises.
    """

    def write(self, data):
        if data:
            raise RuntimeError("simulated write failure")
        super().write(data)


def patchFstat(case, statResult):
    """
    Make C{os.fstat} return C{statResult} for the fake file descriptors.
    """
    realFstat = os.fstat

    def fakeFstat(fd):
        if fd == 3:
            return statResult
        return realFstat(fd)

    case.patch(os, "fstat", fakeFstat)


class DeliveryGrantsStoreTests(TestCase):
    """
    Tests for the L{DeliveryGrants} registry itself.
    """

    def setUp(self):
        self.dbPath = self.mktemp()
        self.store = static.DeliveryGrants(self.dbPath)

    def test_issueAndStatus(self):
        """
        A newly issued grant is C{ready}; the stored digest is recorded.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        self.assertEqual(self.store.status(VALID_TOKEN), "ready")
        self.assertEqual(self.store.digest(VALID_TOKEN), VALID_DIGEST)

    def test_issueRejectsBadTokens(self):
        """
        Tokens must be exactly 32 lowercase hexadecimal characters.
        """
        badTokens = [
            "",
            "g" * 32,
            "A" * 32,
            "0" * 31,
            "0" * 33,
            b"0" * 32,
            None,
            1234,
        ]
        for token in badTokens:
            with self.assertRaises(ValueError):
                self.store.issue(token, VALID_DIGEST)

    def test_issueRejectsBadDigests(self):
        """
        Digests must be exactly 64 lowercase hexadecimal characters.
        """
        badDigests = [
            "",
            "g" * 64,
            "A" * 64,
            "0" * 63,
            "0" * 65,
            b"a" * 64,
            None,
        ]
        for digest in badDigests:
            with self.assertRaises(ValueError):
                self.store.issue(VALID_TOKEN, digest)

    def test_issueDuplicateTokenRaises(self):
        """
        Registering the same token twice raises L{ValueError} and leaves the
        original grant untouched.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        with self.assertRaises(ValueError):
            self.store.issue(VALID_TOKEN, digestOf(b"other"))
        self.assertEqual(self.store.status(VALID_TOKEN), "ready")
        self.assertEqual(self.store.digest(VALID_TOKEN), VALID_DIGEST)

    def test_statusUnknownToken(self):
        """
        Unknown or malformed tokens report L{None} rather than raising.
        """
        self.assertIsNone(self.store.status("f" * 32))
        self.assertIsNone(self.store.status("not-a-token"))
        self.assertIsNone(self.store.digest("not-a-token"))

    def test_revokeReadyGrant(self):
        """
        Revoking a ready grant succeeds and moves it to C{revoked}.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        self.assertTrue(self.store.revoke(VALID_TOKEN))
        self.assertEqual(self.store.status(VALID_TOKEN), "revoked")

    def test_revokeIsIdempotent(self):
        """
        Revoking a revoked, spent or unknown token returns L{False}.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        self.assertTrue(self.store.revoke(VALID_TOKEN))
        self.assertFalse(self.store.revoke(VALID_TOKEN))
        self.assertFalse(self.store.revoke("f" * 32))
        self.assertFalse(self.store.revoke("malformed"))

        spent = "b" * 32
        self.store.issue(spent, VALID_DIGEST)
        self.assertTrue(self.store.consume(spent))
        self.assertFalse(self.store.revoke(spent))

    def test_consumeIsOneShot(self):
        """
        Only the first consume of a ready grant succeeds; afterwards the
        grant is C{spent} and further consumes return L{False}.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        self.assertTrue(self.store.consume(VALID_TOKEN))
        self.assertEqual(self.store.status(VALID_TOKEN), "spent")
        self.assertFalse(self.store.consume(VALID_TOKEN))

    def test_consumeRevokedFails(self):
        """
        A revoked grant can no longer be consumed.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        self.store.revoke(VALID_TOKEN)
        self.assertFalse(self.store.consume(VALID_TOKEN))
        self.assertEqual(self.store.status(VALID_TOKEN), "revoked")

    def test_consumeUnknownFails(self):
        """
        Consuming an unknown or malformed token returns L{False}.
        """
        self.assertFalse(self.store.consume("f" * 32))
        self.assertFalse(self.store.consume("malformed"))

    def test_statePersistsAcrossReopen(self):
        """
        A second L{DeliveryGrants} on the same database file sees all
        states left by the first one.
        """
        ready = "1" * 32
        spent = "2" * 32
        revoked = "3" * 32
        for token in (ready, spent, revoked):
            self.store.issue(token, VALID_DIGEST)
        self.store.consume(spent)
        self.store.revoke(revoked)
        self.store.close()

        reopened = static.DeliveryGrants(self.dbPath)
        self.assertEqual(reopened.status(ready), "ready")
        self.assertEqual(reopened.status(spent), "spent")
        self.assertEqual(reopened.status(revoked), "revoked")
        self.assertIsNone(reopened.status("4" * 32))

    def test_concurrentConsumeHasSingleWinner(self):
        """
        When many threads consume the same token at once, exactly one wins.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        results = []
        resultsLock = threading.Lock()

        def consume():
            won = self.store.consume(VALID_TOKEN)
            with resultsLock:
                results.append(won)

        threads = [threading.Thread(target=consume) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 7)
        self.assertEqual(self.store.status(VALID_TOKEN), "spent")

    def test_crossProcessConsumeHasSingleWinner(self):
        """
        Several real processes racing to consume the same token produce
        exactly one winner because the SQL update is atomic.
        """
        self.store.issue(VALID_TOKEN, VALID_DIGEST)
        worker = (
            "import sys\n"
            "from twisted.web import static\n"
            "store = static.DeliveryGrants(sys.argv[1])\n"
            "print('WON' if store.consume(sys.argv[2]) else 'LOST')\n"
        )
        processes = []
        for _ in range(4):
            processes.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-c",
                        worker,
                        self.dbPath,
                        VALID_TOKEN,
                    ],
                    stdout=subprocess.PIPE,
                )
            )
        outcomes = []
        for process in processes:
            stdout, _ = process.communicate(timeout=60)
            self.assertEqual(process.returncode, 0)
            outcomes.append(stdout.strip())
        self.assertEqual(sorted(outcomes), [b"LOST", b"LOST", b"LOST", b"WON"])
        self.assertEqual(self.store.status(VALID_TOKEN), "spent")

    def test_databaseErrorWrapped(self):
        """
        SQLite errors surface as L{DeliveryGrantError}.
        """
        self.store.close()

        def brokenExecute(*args, **kwargs):
            raise sqlite3.OperationalError("simulated database failure")

        # sqlite3.Connection is a built-in type and cannot be monkeypatched
        # at the class level, so break the instance's method instead.
        self.patch(self.store, "_connection", _BrokenConnection())
        with self.assertRaises(static.DeliveryGrantError):
            self.store.issue(VALID_TOKEN, VALID_DIGEST)
        with self.assertRaises(static.DeliveryGrantError):
            self.store.status(VALID_TOKEN)
        with self.assertRaises(static.DeliveryGrantError):
            self.store.consume(VALID_TOKEN)
        with self.assertRaises(static.DeliveryGrantError):
            self.store.revoke(VALID_TOKEN)

        # And a failure while opening a brand new database is wrapped too.
        def brokenConnect(*args, **kwargs):
            raise sqlite3.OperationalError("cannot open database")

        self.patch(static.sqlite3, "connect", brokenConnect)
        with self.assertRaises(static.DeliveryGrantError):
            static.DeliveryGrants(self.mktemp())


class GrantedFileTestMixin:
    """
    Shared setup for L{File} grant-protection tests.
    """

    content = b"the quick brown fox jumps over the lazy dog" * 64

    def setUpGrant(self):
        self.base = FilePath(self.mktemp())
        self.base.makedirs()
        self.filePath = self.base.child("data.bin")
        self.filePath.setContent(self.content)
        self.digest = digestOf(self.content)
        self.dbPath = self.mktemp()
        self.store = static.DeliveryGrants(self.dbPath)
        self.token = VALID_TOKEN
        self.store.issue(self.token, self.digest)
        self.resource = static.File(self.filePath.path, grants=self.store)

    def makeRequest(self, method=b"GET", token=None, extraHeaders=None):
        request = DummyRequest([b""])
        request.method = method
        if token is not None:
            request.requestHeaders.addRawHeader(static.File._grantHeader, token)
        for name, value in (extraHeaders or {}).items():
            request.requestHeaders.addRawHeader(name, value)
        return request

    def render(self, resource, request):
        result = resource.render(request)
        if isinstance(result, bytes):
            if result:
                request.write(result)
            request.finish()
        else:
            self.assertIs(result, server.NOT_DONE_YET)
        return result

    def useFakeFile(self, fakeFile):
        """
        Point the resource at C{fakeFile} and patch C{os.fstat} so the
        descriptor claims to be a regular file of the right size.
        """
        self.resource.openForReading = lambda: fakeFile
        statResult = os.stat_result(
            (0o100644, 0, 0, 1, 0, 0, len(self.content), 0, 0, 0)
        )
        patchFstat(self, statResult)
        return fakeFile


class GrantValidationTests(GrantedFileTestMixin, TestCase):
    """
    Tests for grant validation at the front door.
    """

    def setUp(self):
        self.setUpGrant()

    def test_missingHeaderForbidden(self):
        """
        A GET without C{X-Download-Grant} gets a generic 403 and no file
        data; the grant is not consumed and the response reveals nothing
        about the file's own length or modification time.
        """
        request = self.makeRequest()
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        body = b"403\r\n"
        self.assertEqual(b"".join(request.written), body)
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"content-length"),
            [str(len(body)).encode()],
        )
        self.assertIsNone(request.responseHeaders.getRawHeaders(b"last-modified"))
        self.assertIsNone(request.responseHeaders.getRawHeaders(b"accept-ranges"))
        self.assertEqual(self.store.status(self.token), "ready")

    def test_malformedHeaderForbidden(self):
        """
        Headers that are not exactly one 32 lowercase hex token get 403.
        """
        for value in (b"", b"zzz", b"Z" * 32, b"0" * 31, b"0 " * 16):
            request = self.makeRequest(extraHeaders={static.File._grantHeader: value})
            self.render(self.resource, request)
            self.assertEqual(request.responseCode, http.FORBIDDEN, value)
        self.assertEqual(self.store.status(self.token), "ready")

    def test_duplicateHeaderForbidden(self):
        """
        More than one grant header is rejected as invalid.
        """
        request = self.makeRequest(token=self.token)
        request.requestHeaders.addRawHeader(static.File._grantHeader, b"b" * 32)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        self.assertEqual(self.store.status(self.token), "ready")

    def test_unknownTokenForbidden(self):
        """
        A syntactically valid but unregistered token gets 403.
        """
        request = self.makeRequest(token="f" * 32)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)

    def test_spentTokenForbidden(self):
        """
        A grant can only be used once.
        """
        self.store.consume(self.token)
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)

    def test_revokedTokenForbidden(self):
        """
        A revoked grant is refused.
        """
        self.store.revoke(self.token)
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        self.assertEqual(b"".join(request.written), b"403\r\n")

    def test_headAlsoRequiresGrant(self):
        """
        HEAD requests are guarded just like GET requests.
        """
        request = self.makeRequest(method=b"HEAD")
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)

    def test_databaseFailureGives503(self):
        """
        A grant database failure produces 503 and no file data.
        """
        self.patch(self.store, "_connection", _BrokenConnection())
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.SERVICE_UNAVAILABLE)
        self.assertEqual(b"".join(request.written), b"503\r\n")


class GrantedDeliveryTests(GrantedFileTestMixin, TestCase):
    """
    Tests for successful deliveries and their consumption semantics.
    """

    def setUp(self):
        self.setUpGrant()

    def test_getDeliversFileAndConsumesGrant(self):
        """
        A valid GET returns the exact file contents with matching length
        and leaves the grant spent.
        """
        request = self.makeRequest(token=self.token)
        d = _render(self.resource, request)
        self.successResultOf(d)
        self.assertEqual(request.responseCode, http.OK)
        self.assertEqual(b"".join(request.written), self.content)
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"content-length"),
            [str(len(self.content)).encode()],
        )
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"accept-ranges"),
            [b"bytes"],
        )
        self.assertEqual(self.store.status(self.token), "spent")

    def test_headDoesNotConsume(self):
        """
        A valid HEAD returns file headers, an empty body and leaves the
        grant ready.
        """
        request = self.makeRequest(method=b"HEAD", token=self.token)
        self.render(self.resource, request)
        self.assertEqual(b"".join(request.written), b"")
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"content-length"),
            [str(len(self.content)).encode()],
        )
        self.assertEqual(self.store.status(self.token), "ready")
        # The same token can then drive a real GET.
        second = self.makeRequest(token=self.token)
        self.successResultOf(_render(self.resource, second))
        self.assertEqual(self.store.status(self.token), "spent")

    def test_notModifiedDoesNotConsume(self):
        """
        A 304 response has no body and leaves the grant ready.
        """
        request = self.makeRequest(token=self.token)

        def cached(when):
            request.setResponseCode(http.NOT_MODIFIED)
            return http.CACHED

        request.setLastModified = cached
        result = self.render(self.resource, request)
        self.assertEqual(result, b"")
        self.assertEqual(request.responseCode, http.NOT_MODIFIED)
        self.assertEqual(self.store.status(self.token), "ready")

    def test_digestMismatchIsConflictAndDoesNotConsume(self):
        """
        If the file's digest no longer matches the grant, the response is
        409 with no file metadata and the grant stays ready.
        """
        other = static.DeliveryGrants(self.mktemp())
        other.issue(self.token, digestOf(b"completely different contents"))
        resource = static.File(self.filePath.path, grants=other)
        request = DummyRequest([b""])
        request.requestHeaders.addRawHeader(
            static.File._grantHeader, self.token.encode()
        )
        self.render(resource, request)
        self.assertEqual(request.responseCode, http.CONFLICT)
        self.assertEqual(b"".join(request.written), b"409\r\n")
        self.assertEqual(other.status(self.token), "ready")
        # No file-derived headers leak into the error response.
        names = [name.lower() for name, _ in request.responseHeaders.getAllRawHeaders()]
        self.assertNotIn(b"last-modified", names)
        self.assertNotIn(b"accept-ranges", names)

    def test_replacedFileUsesSingleOpenDescriptor(self):
        """
        Replacing the file on disk after the grant was issued causes a 409
        because the response is built from the single descriptor that was
        actually opened and its digest no longer matches.
        """
        request = self.makeRequest(token=self.token)
        originalDigest = self.digest

        # Swap the path's contents after issue time; the grant still names
        # the original digest.
        self.filePath.setContent(b"different bytes on disk now")
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.CONFLICT)
        self.assertEqual(self.store.status(self.token), "ready")
        self.assertEqual(self.store.digest(self.token), originalDigest)

    def test_singleRangeDelivery(self):
        """
        A single satisfiable range returns 206 with the requested slice and
        spends the grant.
        """
        request = self.makeRequest(
            token=self.token, extraHeaders={b"range": b"bytes=10-19"}
        )
        self.successResultOf(_render(self.resource, request))
        self.assertEqual(request.responseCode, http.PARTIAL_CONTENT)
        self.assertEqual(b"".join(request.written), self.content[10:20])
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"content-length"),
            [b"10"],
        )
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"content-range"),
            [b"bytes 10-19/%d" % (len(self.content),)],
        )
        self.assertEqual(self.store.status(self.token), "spent")

    def test_unsatisfiableRangeIs416AndDoesNotConsume(self):
        """
        A range past the end of the file gives 416 and keeps the grant.
        """
        start = len(self.content) + 10
        request = self.makeRequest(
            token=self.token,
            extraHeaders={b"range": ("bytes=%d-" % (start,)).encode()},
        )
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.REQUESTED_RANGE_NOT_SATISFIABLE)
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"content-range"),
            [b"bytes */%d" % (len(self.content),)],
        )
        self.assertEqual(b"".join(request.written), b"")
        self.assertEqual(self.store.status(self.token), "ready")

    def test_multipleRangesAre416AndDoNotConsume(self):
        """
        Multi-range requests are rejected with 416 and do not spend the
        grant.
        """
        request = self.makeRequest(
            token=self.token,
            extraHeaders={b"range": b"bytes=0-3,5-8"},
        )
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.REQUESTED_RANGE_NOT_SATISFIABLE)
        self.assertEqual(b"".join(request.written), b"")
        self.assertEqual(self.store.status(self.token), "ready")

    def test_malformedRangeIsIgnored(self):
        """
        A syntactically invalid Range header is ignored, as on the
        unprotected path, and the whole file is delivered.
        """
        request = self.makeRequest(
            token=self.token, extraHeaders={b"range": b"words=0-10"}
        )
        self.successResultOf(_render(self.resource, request))
        self.assertEqual(request.responseCode, http.OK)
        self.assertEqual(b"".join(request.written), self.content)
        self.assertEqual(self.store.status(self.token), "spent")

    def test_readFailureBeforeBodyKeepsGrant(self):
        """
        If reading the file fails before any body write, the grant is not
        consumed and the response does not deliver data.
        """
        self.useFakeFile(FailingReadFile(self.content))
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        self.assertEqual(self.store.status(self.token), "ready")

    def test_emptyFileGetDoesNotConsume(self):
        """
        A GET that carries no non-empty body leaves the grant ready, even
        though it returns a normal 200 with a zero content length.
        """
        emptyPath = self.base.child("empty.bin")
        emptyPath.setContent(b"")
        emptyDigest = digestOf(b"")
        emptyToken = "e" * 32
        self.store.issue(emptyToken, emptyDigest)
        resource = static.File(emptyPath.path, grants=self.store)

        request = DummyRequest([b""])
        request.requestHeaders.addRawHeader(
            static.File._grantHeader, emptyToken.encode()
        )
        self.successResultOf(_render(resource, request))
        self.assertEqual(request.responseCode, http.OK)
        self.assertEqual(b"".join(request.written), b"")
        self.assertEqual(
            request.responseHeaders.getRawHeaders(b"content-length"), [b"0"]
        )
        self.assertEqual(self.store.status(emptyToken), "ready")

        # The grant can be used again for a real, non-empty delivery.
        second = DummyRequest([b""])
        second.requestHeaders.addRawHeader(
            static.File._grantHeader, emptyToken.encode()
        )
        self.successResultOf(_render(resource, second))
        self.assertEqual(self.store.status(emptyToken), "ready")

    def test_openFailureIsForbiddenAndKeepsGrant(self):
        """
        If the file cannot be opened, the client gets the same generic 403
        as for an invalid grant and no file information is disclosed.
        """

        def refuseToOpen():
            raise OSError(errno.EACCES, "permission denied")

        self.resource.openForReading = refuseToOpen
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        self.assertEqual(b"".join(request.written), b"403\r\n")
        self.assertEqual(self.store.status(self.token), "ready")

    def test_nonRegularFileIsForbiddenAndKeepsGrant(self):
        """
        A descriptor that is not a regular file is refused without leaking
        details or consuming the grant.
        """
        fakeFile = self.useFakeFile(FakeFile(self.content))
        directoryStat = os.stat_result(
            (0o040755, 0, 0, 1, 0, 0, len(self.content), 0, 0, 0)
        )
        patchFstat(self, directoryStat)
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        self.assertTrue(fakeFile.closed)
        self.assertEqual(self.store.status(self.token), "ready")

    def test_firstWriteFailureStillSpendsGrant(self):
        """
        Once consumption has been persisted, a failing first write does not
        return the grant.
        """
        request = FailingWriteRequest([b""])
        request.method = b"GET"
        request.requestHeaders.addRawHeader(
            static.File._grantHeader, self.token.encode()
        )
        with self.assertRaises(RuntimeError):
            self.resource.render(request)
        self.assertEqual(self.store.status(self.token), "spent")

    def test_disconnectedBeforeConsumeKeepsGrant(self):
        """
        A client that disconnects before the body starts does not spend the
        grant.
        """
        request = self.makeRequest(token=self.token)
        request._disconnected = True
        result = self.render(self.resource, request)
        self.assertEqual(result, b"")
        self.assertEqual(self.store.status(self.token), "ready")

    def test_consumeRaceLoserGets403(self):
        """
        If the grant is spent between validation and consumption, the
        loser gets 403 and produces no body.
        """
        realConsume = self.store.consume

        def raceConsume(token):
            # Simulate another request winning first.
            realConsume(token)
            return realConsume(token)

        self.patch(self.store, "consume", raceConsume)
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        self.assertEqual(b"".join(request.written), b"403\r\n")
        self.assertEqual(self.store.status(self.token), "spent")

    def test_consumeDatabaseFailureGives503(self):
        """
        A database failure at consumption time gives 503, no body and no
        grant consumption.
        """

        def brokenConsume(token):
            raise static.DeliveryGrantError("simulated database failure")

        self.patch(self.store, "consume", brokenConsume)
        request = self.makeRequest(token=self.token)
        self.render(self.resource, request)
        self.assertEqual(request.responseCode, http.SERVICE_UNAVAILABLE)
        self.assertEqual(b"".join(request.written), b"503\r\n")
        self.assertEqual(self.store.status(self.token), "ready")

    def test_grantsPropagateToChildren(self):
        """
        Files reached by traversing a granted directory inherit the same
        registry and enforce the header.
        """
        base = FilePath(self.mktemp())
        base.makedirs()
        base.child("child.bin").setContent(self.content)
        root = static.File(base.path, grants=self.store)
        from twisted.web import resource as webResource

        request = DummyRequest([b"child.bin"])
        child = webResource.getChildForRequest(root, request)
        self.assertIs(child.grants, self.store)

        # No header on the child request: 403.
        bare = DummyRequest([b"child.bin"])
        self.render(child, bare)
        self.assertEqual(bare.responseCode, http.FORBIDDEN)

    def test_noGrantsMeansLegacyBehavior(self):
        """
        Omitting grants (or passing None) leaves ordinary File behavior
        intact, including multi-range support.
        """
        plain = static.File(self.filePath.path)
        self.assertIsNone(plain.grants)
        request = DummyRequest([b""])
        self.successResultOf(_render(plain, request))
        self.assertEqual(request.responseCode, http.OK)
        self.assertEqual(b"".join(request.written), self.content)

        ranged = DummyRequest([b""])
        ranged.requestHeaders.addRawHeader(b"range", b"bytes=0-3,5-8")
        self.successResultOf(_render(plain, ranged))
        self.assertEqual(ranged.responseCode, http.PARTIAL_CONTENT)


class GrantConcurrencyTests(GrantedFileTestMixin, TestCase):
    """
    Tests for blocking operations and cross-request concurrency.
    """

    def setUp(self):
        self.setUpGrant()

    def test_revokeWhileGetBlockedInRead(self):
        """
        A GET stuck reading the file (before consumption) can be revoked
        from another thread; once the read unblocks the request is refused
        and the grant stays revoked.
        """
        blocking = self.useFakeFile(BlockingFile(self.content))
        request = self.makeRequest(token=self.token)

        def renderInThread():
            self.render(self.resource, request)

        thread = threading.Thread(target=renderInThread)
        thread.start()
        self.assertTrue(blocking.enterRead.wait(10))

        # The hung GET must not block unrelated store operations.
        self.assertTrue(self.store.revoke(self.token))
        self.assertEqual(self.store.status(self.token), "revoked")

        # And another grant can still be spent meanwhile.
        otherToken = "b" * 32
        self.store.issue(otherToken, self.digest)
        self.assertTrue(self.store.consume(otherToken))

        blocking.releaseRead.set()
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(request.responseCode, http.FORBIDDEN)
        self.assertEqual(b"".join(request.written), b"403\r\n")
        self.assertEqual(self.store.status(self.token), "revoked")

    def test_headCompletesWhileGetHung(self):
        """
        A valid HEAD with the same token completes even while a GET on
        that token is blocked before consumption.
        """
        blocking = self.useFakeFile(BlockingFile(self.content))
        hungRequest = self.makeRequest(token=self.token)
        thread = threading.Thread(
            target=lambda: self.render(self.resource, hungRequest)
        )
        thread.start()
        self.assertTrue(blocking.enterRead.wait(10))
        try:
            head = self.makeRequest(method=b"HEAD", token=self.token)
            # HEAD opens its own (real) file; the blocking fake only
            # affects the hung GET because it was installed after the
            # resource was created.  Re-point HEAD at a normal fake so the
            # test stays in-memory, sharing the patched fstat.
            headResource = static.File(self.filePath.path, grants=self.store)
            headResource.openForReading = lambda: FakeFile(self.content)
            self.render(headResource, head)
            self.assertEqual(b"".join(head.written), b"")
            self.assertEqual(
                head.responseHeaders.getRawHeaders(b"content-length"),
                [str(len(self.content)).encode()],
            )
            self.assertEqual(self.store.status(self.token), "ready")
        finally:
            blocking.releaseRead.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_concurrentGetsOnlyOneDeliversBody(self):
        """
        Two GETs racing for the same token: exactly one spends it and
        delivers; the other gets 403 with no body.
        """
        requests = [self.makeRequest(token=self.token) for _ in range(2)]
        outcomes = []
        outcomesLock = threading.Lock()

        def renderOne(request):
            try:
                self.render(self.resource, request)
                with outcomesLock:
                    outcomes.append((request.responseCode, b"".join(request.written)))
            except BaseException as e:  # pragma: no cover - failure signal
                with outcomesLock:
                    outcomes.append(("ERROR", repr(e).encode()))

        threads = [
            threading.Thread(target=renderOne, args=(request,)) for request in requests
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        for thread in threads:
            self.assertFalse(thread.is_alive())

        codes = sorted(code for code, _ in outcomes)
        self.assertEqual(codes, [http.OK, http.FORBIDDEN])
        bodies = sorted(body for _, body in outcomes)
        self.assertEqual(bodies, [b"403\r\n", self.content])
        self.assertEqual(self.store.status(self.token), "spent")


class HashFileTests(TestCase):
    """
    Tests for the L{_hashFile} helper.
    """

    def test_hashRewindsToStart(self):
        """
        L{_hashFile} returns the SHA-256 of the whole file and restores the
        original stream position.
        """
        data = b"hashing works" * 1000
        stream = BytesIO(data)
        stream.seek(0)
        self.assertEqual(static._hashFile(stream), digestOf(data))
        self.assertEqual(stream.tell(), 0)
        # The stream is still fully readable.
        self.assertEqual(stream.read(), data)

    def test_hashRespectsChunking(self):
        """
        Files larger than one buffer still hash correctly.
        """
        data = b"z" * (abstract.FileDescriptor.bufferSize * 3 + 7)
        self.assertEqual(static._hashFile(BytesIO(data)), digestOf(data))
