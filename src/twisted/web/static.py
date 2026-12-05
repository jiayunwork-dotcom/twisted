# -*- test-case-name: twisted.web.test.test_static -*-
# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Static resources for L{twisted.web}.
"""

from __future__ import annotations

import errno
import hashlib
import itertools
import mimetypes
import os
import re
import sqlite3
import stat
import threading
import time
import warnings
from html import escape
from typing import Any, Callable, Dict, Optional, Sequence, Tuple
from urllib.parse import quote, unquote

from zope.interface import implementer

from incremental import Version
from typing_extensions import Literal

from twisted.internet import abstract, interfaces
from twisted.python import components, filepath, log
from twisted.python.compat import nativeString, networkString
from twisted.python.deprecate import deprecated
from twisted.python.runtime import platformType
from twisted.python.url import URL
from twisted.python.util import InsensitiveDict
from twisted.web import http, resource, server
from twisted.web.util import redirectTo

dangerousPathError = resource._UnsafeNoResource("Invalid request URL.")


def isDangerous(path):
    return path == b".." or b"/" in path or networkString(os.sep) in path


class Data(resource.Resource):
    """
    This is a static, in-memory resource.
    """

    def __init__(self, data, type):
        """
        @param data: The bytes that make up this data resource.
        @type data: L{bytes}

        @param type: A native string giving the Internet media type for this
            content.
        @type type: L{str}
        """
        resource.Resource.__init__(self)
        self.data = data
        self.type = type

    def render_GET(self, request):
        request.setHeader(b"content-type", networkString(self.type))
        request.setHeader(b"content-length", b"%d" % (len(self.data),))
        if request.method == b"HEAD":
            return b""
        return self.data

    render_HEAD = render_GET


@deprecated(Version("Twisted", 16, 0, 0))
def addSlash(request):
    """
    Add a trailing slash to C{request}'s URI. Deprecated, do not use.
    """
    return _addSlash(request)


def _addSlash(request):
    """
    Add a trailing slash to C{request}'s URI.

    @param request: The incoming request to add the ending slash to.
    @type request: An object conforming to L{twisted.web.iweb.IRequest}

    @return: A URI with a trailing slash, with query and fragment preserved.
    @rtype: L{bytes}
    """
    url = URL.fromText(request.uri.decode("ascii"))
    # Add an empty path segment at the end, so that it adds a trailing slash
    url = url.replace(path=list(url.path) + [""])
    return url.asText().encode("ascii")


class Redirect(resource.Resource):
    def __init__(self, request):
        resource.Resource.__init__(self)
        self.url = _addSlash(request)

    def render(self, request):
        return redirectTo(self.url, request)


class Registry(components.Componentized):
    """
    I am a Componentized object that will be made available to internal Twisted
    file-based dynamic web content such as .rpy and .epy scripts.
    """

    def __init__(self):
        components.Componentized.__init__(self)
        self._pathCache = {}

    def cachePath(self, path, rsrc):
        self._pathCache[path] = rsrc

    def getCachedPath(self, path):
        return self._pathCache.get(path)


def loadMimeTypes(mimetype_locations=None, init=mimetypes.init):
    """
    Produces a mapping of extensions (with leading dot) to MIME types.

    It does this by calling the C{init} function of the L{mimetypes} module.
    This will have the side effect of modifying the global MIME types cache
    in that module.

    Multiple file locations containing mime-types can be passed as a list.
    The files will be sourced in that order, overriding mime-types from the
    files sourced beforehand, but only if a new entry explicitly overrides
    the current entry.

    @param mimetype_locations: Optional. List of paths to C{mime.types} style
        files that should be used.
    @type mimetype_locations: iterable of paths or L{None}
    @param init: The init function to call. Defaults to the global C{init}
        function of the C{mimetypes} module. For internal use (testing) only.
    @type init: callable
    """
    init(mimetype_locations)
    mimetypes.types_map.update(
        {
            ".conf": "text/plain",
            ".diff": "text/plain",
            ".flac": "audio/x-flac",
            ".java": "text/plain",
            ".oz": "text/x-oz",
            ".swf": "application/x-shockwave-flash",
            ".wml": "text/vnd.wap.wml",
            ".xul": "application/vnd.mozilla.xul+xml",
            ".patch": "text/plain",
        }
    )
    return mimetypes.types_map


def getTypeAndEncoding(filename, types, encodings, defaultType):
    p, ext = filepath.FilePath(filename).splitext()
    ext = filepath._coerceToFilesystemEncoding("", ext.lower())
    if ext in encodings:
        enc = encodings[ext]
        ext = os.path.splitext(p)[1].lower()
    else:
        enc = None
    type = types.get(ext, defaultType)
    return type, enc


class DeliveryGrantError(Exception):
    """
    Base class for errors raised while accessing a L{DeliveryGrants}
    database.

    L{File} turns these into C{503 Service Unavailable} responses so that
    database problems never result in file data being delivered without a
    valid grant.
    """


class DeliveryGrants:
    """
    A persistent, one-time download-grant registry backed by a local SQLite
    database.

    Each grant is identified by a 32 character lowercase hexadecimal
    C{token} and records the 64 character lowercase hexadecimal SHA-256
    C{digest} of the file that the token authorizes delivery of.  A grant
    moves through the states C{ready}, C{spent} and C{revoked}: it starts
    C{ready}, is atomically marked C{spent} exactly once when a response
    body is delivered, and may be C{revoked} until it has been spent.

    The database lives on the local filesystem and may be opened by more
    than one process at the same time: state changes are single, atomic SQL
    statements, so a token can only be spent by one request even when many
    processes serve the same database.  Reopening a database with a new
    L{DeliveryGrants} instance makes all previously issued grants visible
    again.

    Typical use, where a separate publishing step records the grant and the
    web layer enforces it::

        import hashlib
        from twisted.web import static

        def publish(filePath, token):
            digest = hashlib.sha256(
                open(filePath, "rb").read()
            ).hexdigest()
            store.issue(token, digest)

        store = static.DeliveryGrants("/var/lib/downloads/grants.sqlite")
        root = static.File("/var/lib/downloads", grants=store)

    A client then presents its token in a single request header::

        GET /report.pdf HTTP/1.1
        X-Download-Grant: 0123456789abcdef0123456789abcdef

    @see: L{File}, which accepts an instance of this class with its
        C{grants} parameter.
    """

    READY = "ready"
    SPENT = "spent"
    REVOKED = "revoked"

    _STATES = frozenset((READY, SPENT, REVOKED))

    _tokenPattern = re.compile(r"[0-9a-f]{32}\Z")
    _digestPattern = re.compile(r"[0-9a-f]{64}\Z")

    def __init__(self, db_path: str):
        """
        Open (creating if necessary) the grant database at C{db_path}.

        @param db_path: Filesystem path of the SQLite database file.
        @type db_path: L{str}

        @raise DeliveryGrantError: If the database cannot be opened or
            initialized.
        """
        self._lock = threading.Lock()
        connection = None
        try:
            connection = sqlite3.connect(
                db_path,
                check_same_thread=False,
                timeout=30.0,
            )
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS delivery_grant (
                    token TEXT PRIMARY KEY,
                    digest TEXT NOT NULL,
                    status TEXT NOT NULL
                )
                """)
            connection.commit()
        except sqlite3.Error as e:
            if connection is not None:
                connection.close()
            raise DeliveryGrantError(str(e)) from e
        self._connection: sqlite3.Connection = connection

    def _validToken(self, token):
        return (
            isinstance(token, str) and self._tokenPattern.fullmatch(token) is not None
        )

    def _validDigest(self, digest):
        return (
            isinstance(digest, str)
            and self._digestPattern.fullmatch(digest) is not None
        )

    def issue(self, token: str, digest: str) -> None:
        """
        Register a new, unused grant.

        @param token: A 32 character lowercase hexadecimal grant token.
        @type token: L{str}

        @param digest: The 64 character lowercase hexadecimal SHA-256
            digest of the whole file the token authorizes.
        @type digest: L{str}

        @raise ValueError: If either argument is malformed or C{token} has
            already been registered.
        @raise DeliveryGrantError: If the database cannot be written to.
        """
        if not self._validToken(token) or not self._validDigest(digest):
            raise ValueError(
                "token must be 32 lowercase hex characters and digest must "
                "be 64 lowercase hex characters"
            )
        with self._lock:
            try:
                self._connection.execute(
                    "INSERT INTO delivery_grant (token, digest, status) "
                    "VALUES (?, ?, ?)",
                    (token, digest, self.READY),
                )
                self._connection.commit()
            except sqlite3.IntegrityError as e:
                raise ValueError(f"token already registered: {token}") from e
            except sqlite3.Error as e:
                raise DeliveryGrantError(str(e)) from e

    def _lookup(self, token: str) -> Optional[Tuple[str, str]]:
        if not self._validToken(token):
            return None
        with self._lock:
            try:
                row = self._connection.execute(
                    "SELECT digest, status FROM delivery_grant WHERE token = ?",
                    (token,),
                ).fetchone()
            except sqlite3.Error as e:
                raise DeliveryGrantError(str(e)) from e
        if row is None or row[1] not in self._STATES:
            return None
        return str(row[0]), str(row[1])

    def status(self, token: str) -> Optional[str]:
        """
        Return the state of a grant.

        @return: L{READY}, L{SPENT}, L{REVOKED}, or L{None} if no grant with
            this token exists (including when C{token} is syntactically
            invalid).
        @rtype: L{str} or L{None}

        @raise DeliveryGrantError: If the database cannot be read.
        """
        row = self._lookup(token)
        if row is None:
            return None
        return row[1]

    def digest(self, token: str) -> Optional[str]:
        """
        Return the registered file digest for a token.

        @return: The digest, or L{None} if no grant with this token exists.
        @rtype: L{str} or L{None}

        @raise DeliveryGrantError: If the database cannot be read.
        """
        row = self._lookup(token)
        if row is None:
            return None
        return row[0]

    def consume(self, token: str) -> bool:
        """
        Atomically mark a C{ready} grant as C{spent}.

        The update is a single conditional SQL statement, so at most one
        caller (across every process sharing the database) can win the race
        for a given token.

        @return: L{True} if this call spent the grant, L{False} if it did
            not exist or was no longer C{ready}.
        @rtype: L{bool}

        @raise DeliveryGrantError: If the database cannot be written to.
        """
        if not self._validToken(token):
            return False
        with self._lock:
            try:
                cursor = self._connection.execute(
                    "UPDATE delivery_grant SET status = ? "
                    "WHERE token = ? AND status = ?",
                    (self.SPENT, token, self.READY),
                )
                self._connection.commit()
                return cursor.rowcount == 1
            except sqlite3.Error as e:
                raise DeliveryGrantError(str(e)) from e

    def revoke(self, token: str) -> bool:
        """
        Revoke a grant that has not been spent yet.

        @return: L{True} if the grant was C{ready} and is now revoked,
            L{False} otherwise (already spent, already revoked, unknown or
            syntactically invalid).
        @rtype: L{bool}

        @raise DeliveryGrantError: If the database cannot be written to.
        """
        if not self._validToken(token):
            return False
        with self._lock:
            try:
                cursor = self._connection.execute(
                    "UPDATE delivery_grant SET status = ? "
                    "WHERE token = ? AND status = ?",
                    (self.REVOKED, token, self.READY),
                )
                self._connection.commit()
                return cursor.rowcount == 1
            except sqlite3.Error as e:
                raise DeliveryGrantError(str(e)) from e

    def close(self) -> None:
        """
        Close the underlying database connection.
        """
        with self._lock:
            self._connection.close()


def _hashFile(fileObject, bufferSize=abstract.FileDescriptor.bufferSize):
    """
    Compute the hexadecimal SHA-256 digest of an open file.

    The file is hashed from its current position and then rewound to that
    position so the caller can stream its contents afterwards.

    @param fileObject: A binary file positioned at the start of the data
        to hash.
    @param bufferSize: Maximum number of bytes read per iteration.
    @return: The 64 character lowercase hexadecimal digest.
    @rtype: L{str}

    @raise OSError: If the file cannot be read or rewound.
    """
    start = fileObject.tell()
    try:
        digest = hashlib.sha256()
        while True:
            chunk = fileObject.read(bufferSize)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        fileObject.seek(start)


class File(resource.Resource, filepath.FilePath[str]):
    """
    File is a resource that represents a plain non-interpreted file
    (although it can look for an extension like .rpy or .cgi and hand the
    file to a processor for interpretation if you wish). Its constructor
    takes a file path.

    Alternatively, you can give a directory path to the constructor. In this
    case the resource will represent that directory, and its children will
    be files underneath that directory. This provides access to an entire
    filesystem tree with a single Resource.

    If you map the URL 'http://server/FILE' to a resource created as
    File('/tmp'), then http://server/FILE/ will return an HTML-formatted
    listing of the /tmp/ directory, and http://server/FILE/foo/bar.html will
    return the contents of /tmp/foo/bar.html .

    @cvar childNotFound: L{Resource} used to render 404 Not Found error pages.
    @cvar forbidden: L{Resource} used to render 403 Forbidden error pages.

    @ivar contentTypes: a mapping of extensions to MIME types used to set the
        default value for the Content-Type header.
        It is initialized with the values returned by L{loadMimeTypes}.
    @type contentTypes: C{dict}

    @ivar contentEncodings: a mapping of extensions to encoding types used to
        set default value for the Content-Encoding header.
    @type contentEncodings: C{dict}
    """

    contentTypes = loadMimeTypes()

    contentEncodings = {".gz": "gzip", ".bz2": "bzip2"}

    processors: Dict[str, Callable[[str, Any], Data]] = {}

    indexNames = ["index", "index.html", "index.htm", "index.rpy"]

    type = None

    def __init__(
        self,
        path: str,
        defaultType: str = "text/html",
        ignoredExts: Sequence[str] = (),
        registry: Registry | None = None,
        allowExt: Literal[0] = 0,
        grants: DeliveryGrants | None = None,
    ) -> None:
        """
        Create a file with the given path.

        @param path: The filename of the file from which this L{File} will
            serve data.
        @type path: C{str}

        @param defaultType: A I{major/minor}-style MIME type specifier
            indicating the I{Content-Type} with which this L{File}'s data
            will be served if a MIME type cannot be determined based on
            C{path}'s extension.
        @type defaultType: C{str}

        @param ignoredExts: A sequence giving the extensions of paths in the
            filesystem which will be ignored for the purposes of child
            lookup.  For example, if C{ignoredExts} is C{(".bar",)} and
            C{path} is a directory containing a file named C{"foo.bar"}, a
            request for the C{"foo"} child of this resource will succeed
            with a L{File} pointing to C{"foo.bar"}.

        @param registry: The registry object being used to handle this
            request.  If L{None}, one will be created.
        @type registry: L{Registry}

        @param allowExt: Ignored parameter, only present for backwards
            compatibility.  Do not pass a value for this parameter.

        @param grants: An optional L{DeliveryGrants} registry.  When given,
            GET and HEAD requests for regular files served by this resource
            (and similar files it creates while traversing directories)
            must carry a valid, unused C{X-Download-Grant} header whose
            token is registered in this store with the SHA-256 digest of
            the file being served.  When L{None}, the resource behaves
            exactly as it does without grant protection.
        @type grants: L{DeliveryGrants} or L{None}
        """
        resource.Resource.__init__(self)
        filepath.FilePath.__init__(self, path)
        self.defaultType = defaultType
        if ignoredExts in (0, 1) or allowExt:
            warnings.warn("ignoredExts should receive a list, not a boolean")
            if ignoredExts or allowExt:
                self.ignoredExts = ["*"]
            else:
                self.ignoredExts = []
        else:
            self.ignoredExts = list(ignoredExts)
        self.registry = registry or Registry()
        self.grants = grants

    def ignoreExt(self, ext):
        """Ignore the given extension.

        Serve file.ext if file is requested
        """
        self.ignoredExts.append(ext)

    childNotFound = resource._UnsafeNoResource("File not found.")
    forbidden = resource._UnsafeForbiddenResource()

    def directoryListing(self):
        """
        Return a resource that generates an HTML listing of the
        directory this path represents.

        @return: A resource that renders the directory to HTML.
        @rtype: L{DirectoryLister}
        """
        path = self.path
        names = self.listNames()
        return DirectoryLister(
            path, names, self.contentTypes, self.contentEncodings, self.defaultType
        )

    def getChild(self, path, request):
        """
        If this L{File}"s path refers to a directory, return a L{File}
        referring to the file named C{path} in that directory.

        If C{path} is the empty string, return a L{DirectoryLister}
        instead.

        @param path: The current path segment.
        @type path: L{bytes}

        @param request: The incoming request.
        @type request: An that provides L{twisted.web.iweb.IRequest}.

        @return: A resource representing the requested file or
            directory, or L{NoResource} if the path cannot be
            accessed.
        @rtype: An object that provides L{resource.IResource}.
        """
        if isinstance(path, bytes):
            try:
                # Request calls urllib.unquote on each path segment,
                # leaving us with raw bytes.
                path = path.decode("utf-8")
            except UnicodeDecodeError:
                log.err(None, f"Could not decode path segment as utf-8: {path!r}")
                return self.childNotFound

        self.restat(reraise=False)

        if not self.isdir():
            return self.childNotFound

        if path:
            try:
                fpath = self.child(path)
            except filepath.InsecurePath:
                return self.childNotFound
        else:
            fpath = self.childSearchPreauth(*self.indexNames)
            if fpath is None:
                return self.directoryListing()

        if not fpath.exists():
            fpath = fpath.siblingExtensionSearch(*self.ignoredExts)
            if fpath is None:
                return self.childNotFound

        extension = fpath.splitext()[1]
        if platformType == "win32":
            # don't want .RPY to be different than .rpy, since that would allow
            # source disclosure.
            processor = InsensitiveDict(self.processors).get(extension)
        else:
            processor = self.processors.get(extension)
        if processor:
            return resource.IResource(processor(fpath.path, self.registry))
        return self.createSimilarFile(fpath.path)

    # methods to allow subclasses to e.g. decrypt files on the fly:
    def openForReading(self):
        """Open a file and return it."""
        return self.open()

    def getFileSize(self):
        """Return file size."""
        return self.getsize()

    def _parseRangeHeader(self, range):
        """
        Parse the value of a Range header into (start, stop) pairs.

        In a given pair, either of start or stop can be None, signifying that
        no value was provided, but not both.

        @return: A list C{[(start, stop)]} of pairs of length at least one.

        @raise ValueError: if the header is syntactically invalid or if the
            Bytes-Unit is anything other than "bytes'.
        """
        try:
            kind, value = range.split(b"=", 1)
        except ValueError:
            raise ValueError("Missing '=' separator")
        kind = kind.strip()
        if kind != b"bytes":
            raise ValueError(f"Unsupported Bytes-Unit: {kind!r}")
        unparsedRanges = list(filter(None, map(bytes.strip, value.split(b","))))
        parsedRanges = []
        for byteRange in unparsedRanges:
            try:
                start, end = byteRange.split(b"-", 1)
            except ValueError:
                raise ValueError(f"Invalid Byte-Range: {byteRange!r}")
            if start:
                try:
                    start = int(start)
                except ValueError:
                    raise ValueError(f"Invalid Byte-Range: {byteRange!r}")
            else:
                start = None
            if end:
                try:
                    end = int(end)
                except ValueError:
                    raise ValueError(f"Invalid Byte-Range: {byteRange!r}")
            else:
                end = None
            if start is not None:
                if end is not None and start > end:
                    # Start must be less than or equal to end or it is invalid.
                    raise ValueError(f"Invalid Byte-Range: {byteRange!r}")
            elif end is None:
                # One or both of start and end must be specified.  Omitting
                # both is invalid.
                raise ValueError(f"Invalid Byte-Range: {byteRange!r}")
            parsedRanges.append((start, end))
        return parsedRanges

    def _rangeToOffsetAndSize(self, start, end):
        """
        Convert a start and end from a Range header to an offset and size.

        This method checks that the resulting range overlaps with the resource
        being served (and so has the value of C{getFileSize()} as an indirect
        input).

        Either but not both of start or end can be L{None}:

         - Omitted start means that the end value is actually a start value
           relative to the end of the resource.

         - Omitted end means the end of the resource should be the end of
           the range.

        End is interpreted as inclusive, as per RFC 2616.

        If this range doesn't overlap with any of this resource, C{(0, 0)} is
        returned, which is not otherwise a value return value.

        @param start: The start value from the header, or L{None} if one was
            not present.
        @param end: The end value from the header, or L{None} if one was not
            present.
        @return: C{(offset, size)} where offset is how far into this resource
            this resource the range begins and size is how long the range is,
            or C{(0, 0)} if the range does not overlap this resource.
        """
        size = self.getFileSize()
        if start is None:
            start = size - end
            end = size
        elif end is None:
            end = size
        elif end < size:
            end += 1
        elif end > size:
            end = size
        if start >= size:
            start = end = 0
        return start, (end - start)

    def _contentRange(self, offset, size):
        """
        Return a string suitable for the value of a Content-Range header for a
        range with the given offset and size.

        The offset and size are not sanity checked in any way.

        @param offset: How far into this resource the range begins.
        @param size: How long the range is.
        @return: The value as appropriate for the value of a Content-Range
            header.
        """
        return networkString(
            "bytes %d-%d/%d" % (offset, offset + size - 1, self.getFileSize())
        )

    def _doSingleRangeRequest(self, request, startAndEnd):
        """
        Set up the response for Range headers that specify a single range.

        This method checks if the request is satisfiable and sets the response
        code and Content-Range header appropriately.  The return value
        indicates which part of the resource to return.

        @param request: The Request object.
        @param startAndEnd: A 2-tuple of start of the byte range as specified by
            the header and the end of the byte range as specified by the header.
            At most one of the start and end may be L{None}.
        @return: A 2-tuple of the offset and size of the range to return.
            offset == size == 0 indicates that the request is not satisfiable.
        """
        start, end = startAndEnd
        offset, size = self._rangeToOffsetAndSize(start, end)
        if offset == size == 0:
            # This range doesn't overlap with any of this resource, so the
            # request is unsatisfiable.
            request.setResponseCode(http.REQUESTED_RANGE_NOT_SATISFIABLE)
            request.setHeader(
                b"content-range", networkString("bytes */%d" % (self.getFileSize(),))
            )
        else:
            request.setResponseCode(http.PARTIAL_CONTENT)
            request.setHeader(b"content-range", self._contentRange(offset, size))
        return offset, size

    def _doMultipleRangeRequest(self, request, byteRanges):
        """
        Set up the response for Range headers that specify a single range.

        This method checks if the request is satisfiable and sets the response
        code and Content-Type and Content-Length headers appropriately.  The
        return value, which is a little complicated, indicates which parts of
        the resource to return and the boundaries that should separate the
        parts.

        In detail, the return value is a tuple rangeInfo C{rangeInfo} is a
        list of 3-tuples C{(partSeparator, partOffset, partSize)}.  The
        response to this request should be, for each element of C{rangeInfo},
        C{partSeparator} followed by C{partSize} bytes of the resource
        starting at C{partOffset}.  Each C{partSeparator} includes the
        MIME-style boundary and the part-specific Content-type and
        Content-range headers.  It is convenient to return the separator as a
        concrete string from this method, because this method needs to compute
        the number of bytes that will make up the response to be able to set
        the Content-Length header of the response accurately.

        @param request: The Request object.
        @param byteRanges: A list of C{(start, end)} values as specified by
            the header.  For each range, at most one of C{start} and C{end}
            may be L{None}.
        @return: See above.
        """
        matchingRangeFound = False
        rangeInfo = []
        contentLength = 0
        boundary = networkString(f"{int(time.time() * 1000000):x}{os.getpid():x}")
        if self.type:
            contentType = self.type
        else:
            contentType = b"bytes"  # It's what Apache does...
        for start, end in byteRanges:
            partOffset, partSize = self._rangeToOffsetAndSize(start, end)
            if partOffset == partSize == 0:
                continue
            contentLength += partSize
            matchingRangeFound = True
            partContentRange = self._contentRange(partOffset, partSize)
            partSeparator = networkString(
                (
                    "\r\n"
                    "--%s\r\n"
                    "Content-type: %s\r\n"
                    "Content-range: %s\r\n"
                    "\r\n"
                )
                % (
                    nativeString(boundary),
                    nativeString(contentType),
                    nativeString(partContentRange),
                )
            )
            contentLength += len(partSeparator)
            rangeInfo.append((partSeparator, partOffset, partSize))
        if not matchingRangeFound:
            request.setResponseCode(http.REQUESTED_RANGE_NOT_SATISFIABLE)
            request.setHeader(b"content-length", b"0")
            request.setHeader(
                b"content-range", networkString("bytes */%d" % (self.getFileSize(),))
            )
            return [], b""
        finalBoundary = b"\r\n--" + boundary + b"--\r\n"
        rangeInfo.append((finalBoundary, 0, 0))
        request.setResponseCode(http.PARTIAL_CONTENT)
        request.setHeader(
            b"content-type",
            networkString(f'multipart/byteranges; boundary="{nativeString(boundary)}"'),
        )
        request.setHeader(
            b"content-length", b"%d" % (contentLength + len(finalBoundary),)
        )
        return rangeInfo

    def _setContentHeaders(self, request, size=None):
        """
        Set the Content-length and Content-type headers for this request.

        This method is not appropriate for requests for multiple byte ranges;
        L{_doMultipleRangeRequest} will set these headers in that case.

        @param request: The L{twisted.web.http.Request} object.
        @param size: The size of the response.  If not specified, default to
            C{self.getFileSize()}.
        """
        if size is None:
            size = self.getFileSize()
        request.setHeader(b"content-length", b"%d" % (size,))
        if self.type:
            request.setHeader(b"content-type", networkString(self.type))
        if self.encoding:
            request.setHeader(b"content-encoding", networkString(self.encoding))

    def makeProducer(self, request, fileForReading):
        """
        Make a L{StaticProducer} that will produce the body of this response.

        This method will also set the response code and Content-* headers.

        @param request: The L{twisted.web.http.Request} object.
        @param fileForReading: The file object containing the resource.
        @return: A L{StaticProducer}.  Calling C{.start()} on this will begin
            producing the response.
        """
        byteRange = request.getHeader(b"range")
        if byteRange is None:
            self._setContentHeaders(request)
            request.setResponseCode(http.OK)
            return NoRangeStaticProducer(request, fileForReading)
        try:
            parsedRanges = self._parseRangeHeader(byteRange)
        except ValueError:
            log.msg(f"Ignoring malformed Range header {byteRange.decode()!r}")
            self._setContentHeaders(request)
            request.setResponseCode(http.OK)
            return NoRangeStaticProducer(request, fileForReading)

        if len(parsedRanges) == 1:
            offset, size = self._doSingleRangeRequest(request, parsedRanges[0])
            self._setContentHeaders(request, size)
            return SingleRangeStaticProducer(request, fileForReading, offset, size)
        else:
            rangeInfo = self._doMultipleRangeRequest(request, parsedRanges)
            return MultipleRangeStaticProducer(request, fileForReading, rangeInfo)

    def render_GET(self, request):
        """
        Begin sending the contents of this L{File} (or a subset of the
        contents, based on the 'range' header) to the given request.
        """
        if self.grants is not None:
            # Directory listings keep their legacy behavior; regular files
            # are handled by the grant-guarded path below.
            self.restat(False)
            if not self.isdir():
                return self._renderGranted(request)

        self.restat(False)

        if self.type is None:
            self.type, self.encoding = getTypeAndEncoding(
                self.basename(),
                self.contentTypes,
                self.contentEncodings,
                self.defaultType,
            )

        if not self.exists():
            return self.childNotFound.render(request)

        if self.isdir():
            return self.redirect(request)

        request.setHeader(b"accept-ranges", b"bytes")

        try:
            fileForReading = self.openForReading()
        except OSError as e:
            if e.errno == errno.EACCES:
                return self.forbidden.render(request)
            else:
                raise

        if request.setLastModified(self.getModificationTime()) is http.CACHED:
            # `setLastModified` also sets the response code for us, so if the
            # request is cached, we close the file now that we've made sure that
            # the request would otherwise succeed and return an empty body.
            fileForReading.close()
            return b""

        if request.method == b"HEAD":
            # Set the content headers here, rather than making a producer.
            self._setContentHeaders(request)
            # We've opened the file to make sure it's accessible, so close it
            # now that we don't need it.
            fileForReading.close()
            return b""

        producer = self.makeProducer(request, fileForReading)
        producer.start()

        # and make sure the connection doesn't get closed
        return server.NOT_DONE_YET

    render_HEAD = render_GET

    _grantHeader = b"x-download-grant"

    def _simpleError(self, request, code):
        """
        Render a short, generic error response that contains no information
        about the file backing this resource.

        @return: The fixed response body, which the request machinery writes
            and finishes synchronously.
        @rtype: L{bytes}
        """
        body = networkString("%d\r\n" % (code,))
        request.setResponseCode(code)
        request.setHeader(b"content-type", b"text/plain; charset=utf-8")
        request.setHeader(b"content-length", b"%d" % (len(body),))
        return body

    def _grantToken(self, request):
        """
        Extract and validate the single C{X-Download-Grant} header value.

        @return: The token, or L{None} if the header is missing, repeated
            or syntactically invalid.
        @rtype: L{str} or L{None}
        """
        values = request.requestHeaders.getRawHeaders(self._grantHeader)
        if not values or len(values) != 1:
            return None
        value = values[0]
        if not isinstance(value, bytes):
            return None
        try:
            token = value.decode("ascii")
        except UnicodeDecodeError:
            return None
        if self.grants._validToken(token):
            return token
        return None

    def _rangeFromDescriptor(self, startAndEnd, fileSize, request):
        """
        Translate a single parsed range into an offset and size using the
        size of the already-opened file descriptor, and set the 206/416
        response code and Content-Range header.

        Unlike L{_doSingleRangeRequest}, this never stats the path again,
        so every number in the response is derived from the same file whose
        digest matched the grant.

        @return: C{(offset, size)}, or C{(0, 0)} for an unsatisfiable range.
        @rtype: L{tuple} of L{int}
        """
        start, end = startAndEnd
        if start is None:
            start = fileSize - end
            end = fileSize
        elif end is None:
            end = fileSize
        elif end < fileSize:
            end += 1
        elif end > fileSize:
            end = fileSize
        if start >= fileSize:
            request.setResponseCode(http.REQUESTED_RANGE_NOT_SATISFIABLE)
            request.setHeader(
                b"content-range",
                networkString("bytes */%d" % (fileSize,)),
            )
            return 0, 0
        size = end - start
        request.setResponseCode(http.PARTIAL_CONTENT)
        request.setHeader(
            b"content-range",
            networkString("bytes %d-%d/%d" % (start, start + size - 1, fileSize)),
        )
        return start, size

    def _renderGranted(self, request):
        """
        Render a GET or HEAD request guarded by an L{DeliveryGrants}
        registry.

        No file-derived response header or body byte is sent until the
        grant has been validated and the digest of the opened file matches
        the digest the grant was issued for.  Grants are only consumed by
        GET requests, immediately before the first non-empty body write.
        """
        grants = self.grants
        token = self._grantToken(request)
        if token is None:
            return self._simpleError(request, http.FORBIDDEN)

        try:
            row = grants._lookup(token)
        except DeliveryGrantError:
            return self._simpleError(request, http.SERVICE_UNAVAILABLE)
        if row is None or row[1] != DeliveryGrants.READY:
            # Missing, unknown, already spent or revoked: the responses are
            # deliberately identical so the store cannot be probed.
            return self._simpleError(request, http.FORBIDDEN)
        expectedDigest = row[0]

        # render_GET has already called restat() before dispatching here.
        if self.type is None:
            self.type, self.encoding = getTypeAndEncoding(
                self.basename(),
                self.contentTypes,
                self.contentEncodings,
                self.defaultType,
            )
        if not self.exists() or self.isdir():
            return self._simpleError(request, http.FORBIDDEN)

        try:
            fileForReading = self.openForReading()
        except OSError:
            # Do not distinguish "missing" from "forbidden": revealing the
            # file's status would leak information past the grant check.
            return self._simpleError(request, http.FORBIDDEN)

        # Until the producer takes ownership, every exit path must close
        # this descriptor itself.
        handedOff = False
        try:
            try:
                statResult = os.fstat(fileForReading.fileno())
            except OSError:
                return self._simpleError(request, http.FORBIDDEN)
            if not stat.S_ISREG(statResult.st_mode):
                return self._simpleError(request, http.FORBIDDEN)

            # Everything from this point on (digest, length, conditional
            # checks and the body) comes from this single open file
            # descriptor, so replacing the path on disk cannot swap the
            # file underneath us.
            try:
                actualDigest = _hashFile(fileForReading)
            except OSError:
                return self._simpleError(request, http.FORBIDDEN)
            if actualDigest != expectedDigest:
                # The file no longer matches the grant.  This must not
                # consume the grant and must not reveal file metadata.
                return self._simpleError(request, http.CONFLICT)

            request.setHeader(b"accept-ranges", b"bytes")
            if request.setLastModified(statResult.st_mtime) is http.CACHED:
                # A 304 carries no body; the grant stays ready.
                return b""

            if request.method == b"HEAD":
                # HEAD never consumes a grant.  These headers describe
                # exactly the digest-matching file and nothing else.
                self._setContentHeaders(request, size=statResult.st_size)
                return b""

            rangeHeader = request.getHeader(b"range")
            parsedRanges = None
            if rangeHeader is not None:
                try:
                    parsedRanges = self._parseRangeHeader(rangeHeader)
                except ValueError:
                    # Malformed Range headers are ignored, as in the
                    # unprotected code path.
                    rangeHeader = None
                if rangeHeader is not None and len(parsedRanges) > 1:
                    # Multiple ranges are not supported for granted
                    # deliveries.
                    request.setResponseCode(http.REQUESTED_RANGE_NOT_SATISFIABLE)
                    request.setHeader(
                        b"content-range",
                        networkString("bytes */%d" % (statResult.st_size,)),
                    )
                    request.setHeader(b"content-length", b"0")
                    return b""

            # A GET that reaches this point is about to start a producer.
            # A disconnected client cannot receive a body, so do not
            # spend the grant.
            if getattr(request, "_disconnected", False) or getattr(
                request, "disconnected", False
            ):
                return b""

            if rangeHeader is None:
                producer = NoRangeStaticProducer(request, fileForReading)
                request.setResponseCode(http.OK)
                responseSize = statResult.st_size
            else:
                offset, responseSize = self._rangeFromDescriptor(
                    parsedRanges[0], statResult.st_size, request
                )
                if offset == responseSize == 0:
                    # Unsatisfiable range: 416, no body, no consumption.
                    self._setContentHeaders(request, size=0)
                    return b""
                producer = SingleRangeStaticProducer(
                    request, fileForReading, offset, responseSize
                )
            self._setContentHeaders(request, size=responseSize)

            if responseSize == 0:
                # A GET with no non-empty body never consumes a grant.
                return b""

            # Persist consumption before any non-empty body byte is
            # written.  From here on the grant is spent for good, even if
            # the first write fails, the client disconnects or the process
            # exits.
            try:
                won = grants.consume(token)
            except DeliveryGrantError:
                return self._simpleError(request, http.SERVICE_UNAVAILABLE)
            if not won:
                # Another request (possibly in another process) spent or
                # revoked the grant while we were preparing the response.
                return self._simpleError(request, http.FORBIDDEN)
            handedOff = True
        except BaseException:
            fileForReading.close()
            raise
        finally:
            if not handedOff:
                fileForReading.close()

        producer.start()
        return server.NOT_DONE_YET

    def redirect(self, request):
        return redirectTo(_addSlash(request), request)

    def listNames(self):
        if not self.isdir():
            return []
        directory = self.listdir()
        directory.sort()
        return directory

    def listEntities(self):
        return list(
            map(
                lambda fileName, self=self: self.createSimilarFile(
                    os.path.join(self.path, fileName)
                ),
                self.listNames(),
            )
        )

    def createSimilarFile(self, path):
        f = self.__class__(
            path,
            self.defaultType,
            self.ignoredExts,
            self.registry,
            grants=self.grants,
        )
        # refactoring by steps, here - constructor should almost certainly take these
        f.processors = self.processors
        f.indexNames = self.indexNames[:]
        f.childNotFound = self.childNotFound
        return f


@implementer(interfaces.IPullProducer)
class StaticProducer:
    """
    Superclass for classes that implement the business of producing.

    @ivar request: The L{IRequest} to write the contents of the file to.
    @ivar fileObject: The file the contents of which to write to the request.
    """

    bufferSize = abstract.FileDescriptor.bufferSize

    def __init__(self, request, fileObject):
        """
        Initialize the instance.
        """
        self.request = request
        self.fileObject = fileObject

    def start(self):
        raise NotImplementedError(self.start)

    def resumeProducing(self):
        raise NotImplementedError(self.resumeProducing)

    def stopProducing(self):
        """
        Stop producing data.

        L{twisted.internet.interfaces.IProducer.stopProducing}
        is called when our consumer has died, and subclasses also call this
        method when they are done producing data.
        """
        self.fileObject.close()
        self.request = None


class NoRangeStaticProducer(StaticProducer):
    """
    A L{StaticProducer} that writes the entire file to the request.
    """

    def start(self):
        self.request.registerProducer(self, False)

    def resumeProducing(self):
        if not self.request:
            return
        data = self.fileObject.read(self.bufferSize)
        if data:
            # this .write will spin the reactor, calling .doWrite and then
            # .resumeProducing again, so be prepared for a re-entrant call
            self.request.write(data)
        else:
            self.request.unregisterProducer()
            self.request.finish()
            self.stopProducing()


class SingleRangeStaticProducer(StaticProducer):
    """
    A L{StaticProducer} that writes a single chunk of a file to the request.
    """

    def __init__(self, request, fileObject, offset, size):
        """
        Initialize the instance.

        @param request: See L{StaticProducer}.
        @param fileObject: See L{StaticProducer}.
        @param offset: The offset into the file of the chunk to be written.
        @param size: The size of the chunk to write.
        """
        StaticProducer.__init__(self, request, fileObject)
        self.offset = offset
        self.size = size

    def start(self):
        self.fileObject.seek(self.offset)
        self.bytesWritten = 0
        self.request.registerProducer(self, 0)

    def resumeProducing(self):
        if not self.request:
            return
        data = self.fileObject.read(min(self.bufferSize, self.size - self.bytesWritten))
        if data:
            self.bytesWritten += len(data)
            # this .write will spin the reactor, calling .doWrite and then
            # .resumeProducing again, so be prepared for a re-entrant call
            self.request.write(data)
        if self.request and self.bytesWritten == self.size:
            self.request.unregisterProducer()
            self.request.finish()
            self.stopProducing()


class MultipleRangeStaticProducer(StaticProducer):
    """
    A L{StaticProducer} that writes several chunks of a file to the request.
    """

    def __init__(self, request, fileObject, rangeInfo):
        """
        Initialize the instance.

        @param request: See L{StaticProducer}.
        @param fileObject: See L{StaticProducer}.
        @param rangeInfo: A list of tuples C{[(boundary, offset, size)]}
            where:
             - C{boundary} will be written to the request first.
             - C{offset} the offset into the file of chunk to write.
             - C{size} the size of the chunk to write.
        """
        StaticProducer.__init__(self, request, fileObject)
        self.rangeInfo = rangeInfo

    def start(self):
        self.rangeIter = iter(self.rangeInfo)
        self._nextRange()
        self.request.registerProducer(self, 0)

    def _nextRange(self):
        self.partBoundary, partOffset, self._partSize = next(self.rangeIter)
        self._partBytesWritten = 0
        self.fileObject.seek(partOffset)

    def resumeProducing(self):
        if not self.request:
            return
        data = []
        dataLength = 0
        done = False
        while dataLength < self.bufferSize:
            if self.partBoundary:
                dataLength += len(self.partBoundary)
                data.append(self.partBoundary)
                self.partBoundary = None
            p = self.fileObject.read(
                min(
                    self.bufferSize - dataLength,
                    self._partSize - self._partBytesWritten,
                )
            )
            self._partBytesWritten += len(p)
            dataLength += len(p)
            data.append(p)
            if self.request and self._partBytesWritten == self._partSize:
                try:
                    self._nextRange()
                except StopIteration:
                    done = True
                    break
        self.request.write(b"".join(data))
        if done:
            self.request.unregisterProducer()
            self.request.finish()
            self.stopProducing()


class ASISProcessor(resource.Resource):
    """
    Serve files exactly as responses without generating a status-line or any
    headers.  Inspired by Apache's mod_asis.
    """

    def __init__(self, path, registry=None):
        resource.Resource.__init__(self)
        self.path = path
        self.registry = registry or Registry()

    def render(self, request):
        request.startedWriting = 1
        res = File(self.path, registry=self.registry)
        return res.render(request)


def formatFileSize(size):
    """
    Format the given file size in bytes to human readable format.
    """
    if size < 1024:
        return "%iB" % size
    elif size < (1024**2):
        return "%iK" % (size / 1024)
    elif size < (1024**3):
        return "%iM" % (size / (1024**2))
    else:
        return "%iG" % (size / (1024**3))


class DirectoryLister(resource.Resource):
    """
    Print the content of a directory.

    @ivar template: page template used to render the content of the directory.
        It must contain the format keys B{header} and B{tableContent}.
    @type template: C{str}

    @ivar linePattern: template used to render one line in the listing table.
        It must contain the format keys B{class}, B{href}, B{text}, B{size},
        B{type} and B{encoding}.
    @type linePattern: C{str}

    @ivar contentTypes: a mapping of extensions to MIME types used to populate
        the information of a member of this directory.
        It is initialized with the value L{File.contentTypes}.
    @type contentTypes: C{dict}

    @ivar contentEncodings: a mapping of extensions to encoding types.
        It is initialized with the value L{File.contentEncodings}.
    @type contentEncodings: C{dict}

    @ivar defaultType: default type used when no mimetype is detected.
    @type defaultType: C{str}

    @ivar dirs: filtered content of C{path}, if the whole content should not be
        displayed (default to L{None}, which means the actual content of
        C{path} is printed).
    @type dirs: L{None} or C{list}

    @ivar path: directory which content should be listed.
    @type path: C{str}
    """

    template = """<html>
<head>
<title>%(header)s</title>
<style>
.even-dir { background-color: #efe0ef }
.even { background-color: #eee }
.odd-dir {background-color: #f0d0ef }
.odd { background-color: #dedede }
.icon { text-align: center }
.listing {
    margin-left: auto;
    margin-right: auto;
    width: 50%%;
    padding: 0.1em;
    }

body { border: 0; padding: 0; margin: 0; background-color: #efefef; }
h1 {padding: 0.1em; background-color: #777; color: white; border-bottom: thin white dashed;}

</style>
</head>

<body>
<h1>%(header)s</h1>

<table>
    <thead>
        <tr>
            <th>Filename</th>
            <th>Size</th>
            <th>Content type</th>
            <th>Content encoding</th>
        </tr>
    </thead>
    <tbody>
%(tableContent)s
    </tbody>
</table>

</body>
</html>
"""

    linePattern = """<tr class="%(class)s">
    <td><a href="%(href)s">%(text)s</a></td>
    <td>%(size)s</td>
    <td>%(type)s</td>
    <td>%(encoding)s</td>
</tr>
"""

    def __init__(
        self,
        pathname,
        dirs=None,
        contentTypes=File.contentTypes,
        contentEncodings=File.contentEncodings,
        defaultType="text/html",
    ):
        resource.Resource.__init__(self)
        self.contentTypes = contentTypes
        self.contentEncodings = contentEncodings
        self.defaultType = defaultType
        # dirs allows usage of the File to specify what gets listed
        self.dirs = dirs
        self.path = pathname

    def _getFilesAndDirectories(self, directory):
        """
        Helper returning files and directories in given directory listing, with
        attributes to be used to build a table content with
        C{self.linePattern}.

        @return: tuple of (directories, files)
        @rtype: C{tuple} of C{list}
        """
        files = []
        dirs = []

        for path in directory:
            if isinstance(path, bytes):
                path = path.decode("utf8")

            url = quote(path, "/")
            escapedPath = escape(path)
            childPath = filepath.FilePath(self.path).child(path)

            if childPath.isdir():
                dirs.append(
                    {
                        "text": escapedPath + "/",
                        "href": url + "/",
                        "size": "",
                        "type": "[Directory]",
                        "encoding": "",
                    }
                )
            else:
                mimetype, encoding = getTypeAndEncoding(
                    path, self.contentTypes, self.contentEncodings, self.defaultType
                )
                try:
                    size = childPath.getsize()
                except OSError:
                    continue
                files.append(
                    {
                        "text": escapedPath,
                        "href": url,
                        "type": "[%s]" % mimetype,
                        "encoding": (encoding and "[%s]" % encoding or ""),
                        "size": formatFileSize(size),
                    }
                )
        return dirs, files

    def _buildTableContent(self, elements):
        """
        Build a table content using C{self.linePattern} and giving elements odd
        and even classes.
        """
        tableContent = []
        rowClasses = itertools.cycle(["odd", "even"])
        for element, rowClass in zip(elements, rowClasses):
            element["class"] = rowClass
            tableContent.append(self.linePattern % element)
        return tableContent

    def render(self, request):
        """
        Render a listing of the content of C{self.path}.
        """
        request.setHeader(b"content-type", b"text/html; charset=utf-8")
        if self.dirs is None:
            directory = os.listdir(self.path)
            directory.sort()
        else:
            directory = self.dirs

        dirs, files = self._getFilesAndDirectories(directory)

        tableContent = "".join(self._buildTableContent(dirs + files))

        header = "Directory listing for {}".format(
            escape(unquote(nativeString(request.uri))),
        )

        done = self.template % {"header": header, "tableContent": tableContent}
        done = done.encode("utf8")

        return done

    def __repr__(self) -> str:
        return "<DirectoryLister of %r>" % self.path

    __str__ = __repr__
