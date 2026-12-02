"""Loopback HTTP reader for the stored query index (`cl.query-local`).

The process binds only to `127.0.0.1` or `::1`. Any other address raises
`CertLedgerError` before a socket is created. The only network fetch is
`GET /reissue/<slug>/<index>?fetch=1`, which downloads the certificate's
first CRL URL. That download ignores proxy environment variables and the
operating system trust store, and it does not check the CRL signature.

GET routes, and the function that builds the document:

- `/logs` calls `answer_logs`.
- `/entry/<64 hex characters>/logs` calls `answer_identity`.
- `/ca/<64 hex characters>/issued` calls `answer_issuer`.
- `/spki/<64 hex characters>` calls `answer_subject`.
- `/serial/<text>` calls `answer_serial` with that path segment unchanged.
- `/name/<text>` calls `answer_name` after percent-decoding the segment.
- `/usage/<bit>` calls `answer_usage` (`keyCertSign` and the other key-usage names).
- `/eku/<purpose>` calls `answer_eku` (`codeSigning` or a dotted purpose id).
- `/filter/subordinate-ca` and `/filter/code-signing` call `answer_filter`.
- `/leaf/<slug>/<index>` calls `view_leaf` and reads that preserve directory.
  A hit's `log_slug` and `leaf_index` are those two segments. The same path
  with `Accept: application/pkix-cert` returns those certificate bytes.
- `/aggregates` returns the rollup document passed to `listening`, or an
  `unbuilt` document when none was passed.
- `/admin` reads and writes the retention policy. `GET` returns
  `certledger.retention/1`. `POST` accepts that document as JSON or as the
  admin form. `/admin/check` runs `decide` for one subject name, its subject
  alternative names, one purpose and the class flags. The saved `include_sans`
  flag decides whether those alternative names match a domain.
- `/admin/status` reads and writes operator controls
  (`certledger.ops-status/1`). Counts on that page come from the coverage and
  aggregates passed to `listening`. `POST` accepts the form. A pause is a
  record: it does not stop a crawl and does not delete stored bytes. When
  `status_path` is unset, the page still renders and a post is refused.
- `/status` returns `certledger.index-status/1`. It has no post. Pause records
  and operator notes stay on the admin document. `may_claim_absent` is false
  and every log is `complete: false`.
- `/keys` counts subject public keys shared by more than one certificate.
  The body is `certledger.key-reuse/1`. The same certificate in several logs
  is not that count.
- `/name/<text>` also counts the name in `search-demand.json` beside the
  retention file, when that file is configured. `/searches` is that list.
  `/searches/rescan` reads the stored index for names requested at least
  three times and returns the leaves to keep. It does not fetch a log.
- `/find?name=<text>` calls `answer_name` with the percent-decoded `name`
  query parameter. A missing `name` is the same refusal a bad path already
  returns. The answered name is counted in `search-demand.json` the same way
  `/name/` counts one, when a retention file is configured. `POST` is not
  this route.
- `/reissue` lists DNS names that have exactly two `x509` certificates
  under one issuer. `/reissue/<slug>/<index>` reads that leaf's CRL URLs.
  `?fetch=1` downloads the first URL. Without it, the browser is left to
  open the URL itself.
- `/wall` calls `certledger.wall.summarize` when that module imports, and the
  claim flag on that document is forced false. When the import fails, the
  body is status 200 and `certledger.wall/1`: empty `rules`, the stored-prefix
  limits, and a note that the wall is not built yet.
- `/cas` calls `certledger.issuerfiles.summarize` with the preserve directory
  passed to `listening`. When that import fails, or the directory was not
  passed, the body is `certledger.ca-roster/1` with `issuer_files` 0 and
  `logs` empty. JSON adds `root_agreement` when get-roots captures are on
  disk: that count is logs. The HTML page adds `root_matrix`, which counts
  operators. Two logs of one operator are one operator.
- `/cas/roots/<64 hex characters>` is one certificate against every captured
  list, grouped by operator. `/cas/cert/<64 hex characters>` returns catalog
  bytes, or the captured get-roots bytes when the catalog does not hold them.
- `/cas/tree` reads the `certledger.ca-catalog/1` file passed to `listening`
  and returns `certledger.ca-tree/1`. When no file was passed, the grade is
  `unbuilt`. The page is the stored chains only. `may_claim_absent` is false.
  When `CERTLEDGER_DATA/anchors/index.json` has get-roots captures, a
  chain-ending certificate is marked with how many of those lists include it.
  One log is not enough. The log roots page counts operators.

A name segment that contains `/` after decoding is not the name route. Any
other method or path is status 400 and `answer_serial` of an empty serial,
which is grade `refused`. Grade `refused` is status 400. Every other grade,
including `none-seen-partial` and `not-in-stored-prefix`, is status 200. The
body is JSON. Empty and refused answers are still JSON bodies.
"""

from __future__ import annotations

import importlib
import json
import re
import socket
import socketserver
import sqlite3
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .catree import certificate_der, tree_from_catalog
from .datapath import DataPathUnset, data_root
from .errors import CertLedgerError
from .keyreuse import summarize as summarize_keys
from .leafview import _load, certificate_bytes, view_leaf
from .opsstatus import (
    OpsStatusRejected,
    controls_from_body,
    index_document,
    load_controls,
    save_controls,
    status_document,
)
from .opsstatus import (
    refused as ops_refused,
)
from .queryanswer import (
    answer_eku,
    answer_filter,
    answer_identity,
    answer_issuer,
    answer_logs,
    answer_name,
    answer_serial,
    answer_subject,
    answer_usage,
)
from .queryhtml import render_html
from .queryrollup import unbuilt
from .queryschema import connect
from .reissue import summarize as summarize_reissue
from .retention import (
    MAX_BODY,
    RetentionRejected,
    add_pin,
    decision_from_fields,
    default_policy,
    load_policy,
    origin_errors,
    parse_form,
    pin_from_fields,
    policy_from_body,
    refused,
    save_policy,
)
from .revocation import check_certificate
from .rootlists import (
    across_logs,
    chain_end_counts,
    different_subjects,
    fill_subjects,
    list_agreement,
    load_root_view,
)
from .searchdemand import (
    blank_summary,
)
from .searchdemand import (
    record as record_search,
)
from .searchdemand import (
    rescan as rescan_searches,
)
from .searchdemand import (
    summarize as summarize_searches,
)
from .untrusted import load_listed_index

__all__ = ["dispatch", "listening"]

_LOOPBACK = frozenset({"127.0.0.1", "::1"})
_HEX = frozenset("0123456789abcdefABCDEF")
_ENTRY = re.compile(r"/entry/([0-9a-fA-F]{64})/logs")
_ISSUER = re.compile(r"/ca/([0-9a-fA-F]{64})/issued")
_SUBJECT = re.compile(r"/spki/([0-9a-fA-F]{64})")
_SERIAL = re.compile(r"/serial/([^/]*)")
_NAME = re.compile(r"/name/([^/]*)")
_USAGE = re.compile(r"/usage/([^/]*)")
_EKU = re.compile(r"/eku/([^/]*)")
_FILTER = re.compile(r"/filter/(subordinate-ca|code-signing)")
_LEAF = re.compile(r"/leaf/([a-z0-9][a-z0-9-]{0,63})/([0-9]{1,18})")
_CERT = re.compile(r"/cas/cert/([0-9a-f]{64})")
_ROOT = re.compile(r"/cas/roots/([0-9a-f]{64})")
_REISSUE_LEAF = re.compile(r"/reissue/([a-z0-9][a-z0-9-]{0,63})/([0-9]{1,18})")


def dispatch(
    method: str,
    path: str,
    connection: sqlite3.Connection,
    coverage: Mapping[str, Any],
    aggregates: Mapping[str, Any] | None = None,
    entries: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Status and answer document.

    `path` may include a query string. `/find` reads `name`.
    `/reissue/<slug>/<index>` reads `fetch`. Other routes ignore the query.
    Any method other than `GET` is the refusal a bad path already returns,
    including `POST /find`.
    """
    if method != "GET":
        return _refused(connection, coverage)
    target = path.split("?", 1)[0]
    if target == "/aggregates":
        document = unbuilt(coverage) if aggregates is None else dict(aggregates)
        document["may_claim_absent"] = False
        return _with_status(document)
    if target == "/logs":
        return _with_status(answer_logs(coverage))
    if target == "/keys":
        document = summarize_keys(connection)
        document["may_claim_absent"] = False
        return _with_status(document)
    if target == "/wall":
        return _with_status(_wall_document(connection))
    if target == "/reissue":
        return _with_status(summarize_reissue(connection))
    reissue = _REISSUE_LEAF.fullmatch(target)
    if reissue is not None:
        fetch = _query_value(path, "fetch") == "1"
        return _reissue_check(entries, reissue.group(1), int(reissue.group(2)), fetch=fetch)
    if target == "/cas":
        return _with_status(_ca_roster(entries))
    if target == "/find":
        named = _query_value(path, "name")
        if named is None:
            return _refused(connection, coverage)
        return _with_status(answer_name(connection, _percent_decode(named), coverage))
    identity = _capture(_ENTRY, target)
    if identity is not None:
        return _with_status(answer_identity(connection, bytes.fromhex(identity), coverage))
    issuer = _capture(_ISSUER, target)
    if issuer is not None:
        return _with_status(answer_issuer(connection, bytes.fromhex(issuer), coverage))
    subject = _capture(_SUBJECT, target)
    if subject is not None:
        return _with_status(answer_subject(connection, bytes.fromhex(subject), coverage))
    serial = _capture(_SERIAL, target)
    if serial is not None:
        return _with_status(answer_serial(connection, serial, coverage))
    name = _capture(_NAME, target)
    if name is not None:
        decoded = _percent_decode(name)
        if "/" not in decoded:
            return _with_status(answer_name(connection, decoded, coverage))
    usage = _capture(_USAGE, target)
    if usage is not None:
        return _with_status(answer_usage(connection, _percent_decode(usage), coverage))
    purpose = _capture(_EKU, target)
    if purpose is not None:
        return _with_status(answer_eku(connection, _percent_decode(purpose), coverage))
    named = _capture(_FILTER, target)
    if named is not None:
        return _with_status(answer_filter(connection, named, coverage))
    leaf = _LEAF.fullmatch(target)
    if leaf is not None:
        return _with_status(view_leaf(entries, leaf.group(1), int(leaf.group(2)), coverage))
    return _refused(connection, coverage)


@contextmanager
def listening(
    index_path: Path,
    coverage: Mapping[str, Any],
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    aggregates: Mapping[str, Any] | None = None,
    entries: Path | None = None,
    retention_path: Path | None = None,
    status_path: Path | None = None,
    catalog_path: Path | None = None,
) -> Iterator[tuple[str, int]]:
    """Bind and serve until the context exits. Yield `(host, bound_port)`.

    `host` must be `127.0.0.1` or `::1`. Any other address raises
    `certledger.errors.CertLedgerError` before a socket is created. `port` 0
    asks the operating system for a port. `retention_path` is the policy file
    `GET /admin` reads and `POST /admin` writes. Unset, the page shows the
    starting policy and a post is refused. `status_path` is the operator file
    `GET /admin/status` reads and `POST /admin/status` writes. Unset, that
    page still renders from the coverage and aggregates given here, and a
    post is refused. `catalog_path` is a `certledger.ca-catalog/1` file.
    `GET /cas/tree` reads it. Unset, that page still renders with grade
    `unbuilt`.
    """
    if host not in _LOOPBACK:
        raise CertLedgerError(
            f"{host} is not a loopback address. This reader binds only to 127.0.0.1 or ::1."
        )
    server = _QueryServer(
        (host, port),
        index_path,
        coverage,
        aggregates,
        entries,
        retention_path,
        status_path,
        catalog_path,
    )
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.2},
        name="certledger-query-local",
        daemon=True,
    )
    thread.start()
    try:
        yield host, _bound_port(server)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _capture(pattern: re.Pattern[str], path: str) -> str | None:
    """The single captured segment when `path` matches `pattern` exactly."""
    found = pattern.fullmatch(path)
    if found is None:
        return None
    return found.group(1)


def _with_status(document: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """400 when the grade is refused, and 200 for every other grade."""
    status = 400 if document.get("grade") == "refused" else 200
    return status, document


def _refused(
    connection: sqlite3.Connection, coverage: Mapping[str, Any]
) -> tuple[int, dict[str, Any]]:
    """An unmatched method or path is a refused empty serial, still a JSON document."""
    return _with_status(answer_serial(connection, "", coverage))


def _query_value(path: str, key: str) -> str | None:
    """The raw query value for `key`, or None when that parameter was not supplied.

    The value is not percent-decoded here. A plus sign stays a plus sign.
    The first occurrence wins. A field with no `=` is not a value.
    """
    if "?" not in path:
        return None
    query = path.split("?", 1)[1]
    for part in query.split("&"):
        field, separator, value = part.partition("=")
        if separator and field == key:
            return value
    return None


def _summarize_document(module_name: str, *args: Any) -> dict[str, Any] | None:
    """One `summarize` document, or None when that module does not import.

    The claim flag on a returned document is false. The caller's arguments
    are passed through unchanged.
    """
    try:
        module = importlib.import_module(module_name)
    except ImportError:
        return None
    loaded: Any = module
    raw = loaded.summarize(*args)
    if not isinstance(raw, Mapping):
        raise CertLedgerError("summarize did not return a document")
    document = dict(raw)
    document["may_claim_absent"] = False
    return document


def _reissue_check(
    entries: Path | None, slug: str, leaf_index: int, *, fetch: bool
) -> tuple[int, dict[str, Any]]:
    """CRL URLs for one stored leaf, and a download only when `fetch` is true."""
    if entries is None:
        document = check_certificate(None, fetch=False)
        document["note"] = (
            "the preserve directory was not passed, so the certificate bytes are not here"
        )
    else:
        record, _notes = _load(entries / slug, leaf_index)
        certificate = None if record is None else record.signed_certificate()
        document = check_certificate(certificate, fetch=fetch)
        if record is None:
            document["note"] = "this leaf is not in the preserve directory that was passed"
    document["log_slug"] = slug
    document["leaf_index"] = leaf_index
    document["may_claim_absent"] = False
    return 200, document


def _wall_document(connection: sqlite3.Connection) -> dict[str, Any]:
    """`certledger.wall/1` from `certledger.wall`, or the unbuilt document."""
    document = _summarize_document("certledger.wall", connection)
    if document is not None:
        return document
    return {
        "schema": "certledger.wall/1",
        "may_claim_absent": False,
        "limits": ["stored prefix only", "single path"],
        "rules": [],
        "note": "the wall is not built yet",
    }


def _ca_roster(entries: Path | None) -> dict[str, Any]:
    """Issuer files under `entries`, or an empty roster when that is unavailable."""
    if entries is not None:
        document = _summarize_document("certledger.issuerfiles", entries)
        if document is not None:
            return _with_agreement(document)
    return _with_agreement(
        {
            "schema": "certledger.ca-roster/1",
            "may_claim_absent": False,
            "limits": ["stored prefix only", "single path"],
            "issuer_files": 0,
            "logs": [],
        }
    )


_VIEWER_SCRIPT = Path(__file__).resolve().parents[1] / "viewer" / "dist" / "certificate.js"


def _catalog_certificate(path: Path | None, sha256: str) -> bytes | None:
    """Certificate bytes from the catalog file, or None when it has no such row."""
    if path is None or not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return certificate_der(raw, sha256)


def _catalog_tree(path: Path | None) -> dict[str, Any]:
    """`certledger.ca-tree/1` from a catalog file, or grade `unbuilt`."""
    if path is None or not path.is_file():
        return tree_from_catalog(None)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return tree_from_catalog(None)
    return tree_from_catalog(raw, root_logs=_root_logs_for(raw))


_listed_cache: tuple[int, dict[str, frozenset[str]]] | None = None
_listed_lock = threading.Lock()
_root_cache: tuple[str, int, dict[str, Any]] | None = None
_root_lock = threading.Lock()


def _with_agreement(document: dict[str, Any]) -> dict[str, Any]:
    """Attach captured-list agreement when the anchor index is on disk."""
    listed = _captured_lists()
    if listed is None:
        return document
    enriched = dict(document)
    enriched["root_agreement"] = list_agreement(listed)
    return enriched


def _root_logs_for(catalog: object) -> dict[str, int] | None:
    """How many captured lists include each chain-ending certificate."""
    listed = _captured_lists()
    if listed is None:
        return None
    return chain_end_counts(catalog, listed)


def _captured_lists() -> dict[str, frozenset[str]] | None:
    try:
        index = data_root() / "anchors" / "index.json"
    except DataPathUnset:
        return None
    if not index.is_file():
        return None
    try:
        stamp = index.stat().st_mtime_ns
    except OSError:
        return None
    global _listed_cache
    with _listed_lock:
        if _listed_cache is None or _listed_cache[0] != stamp:
            _listed_cache = (stamp, load_listed_index(index))
        return _listed_cache[1]


def _root_view() -> dict[str, Any] | None:
    """Captured logs and certificate paths. Subjects stay unparsed until asked."""
    try:
        index = data_root() / "anchors" / "index.json"
    except DataPathUnset:
        return None
    if not index.is_file():
        return None
    try:
        stamp = index.stat().st_mtime_ns
    except OSError:
        return None
    key = str(index)
    global _root_cache
    with _root_lock:
        if _root_cache is None or _root_cache[0] != key or _root_cache[1] != stamp:
            _root_cache = (key, stamp, load_root_view(index))
        return _root_cache[2]


def _matrix_view() -> dict[str, Any] | None:
    """The root view with certificate subjects and the operator matrix filled in."""
    view = _root_view()
    if view is None:
        return None
    with _root_lock:
        fill_subjects(view)
    return view


def _attach_root_keys(document: dict[str, Any]) -> dict[str, Any]:
    """Accepted roots that share a key and differ in subject, when the capture is on disk."""
    view = _matrix_view()
    if view is None:
        return document
    subjects = view.get("subjects")
    spkis = view.get("spkis")
    if not isinstance(subjects, Mapping) or not isinstance(spkis, Mapping):
        return document
    enriched = dict(document)
    enriched["root_keys"] = different_subjects(subjects, spkis)
    return enriched


def _attach_matrix(document: dict[str, Any]) -> dict[str, Any]:
    view = _matrix_view()
    if view is None or not isinstance(view.get("matrix"), Mapping):
        return document
    enriched = dict(document)
    enriched["root_matrix"] = view["matrix"]
    return enriched


def _anchor_der(sha256: str) -> bytes | None:
    """Certificate bytes from a captured get-roots list, when the file is on disk."""
    view = _root_view()
    if view is None:
        return None
    paths = view.get("paths")
    if not isinstance(paths, Mapping):
        return None
    der_path = paths.get(sha256)
    if not isinstance(der_path, Path):
        return None
    try:
        return der_path.read_bytes()
    except OSError:
        return None


def _percent_decode(text: str) -> str:
    """Decode `%HH` escapes as UTF-8. A plus sign stays a plus sign.

    This is the only transform applied to a name segment. An escape that is
    not two hex digits is copied through. Invalid UTF-8 becomes U+FFFD.
    """
    if "%" not in text:
        return text
    raw = bytearray()
    index = 0
    size = len(text)
    while index < size:
        character = text[index]
        if (
            character == "%"
            and index + 2 < size
            and text[index + 1] in _HEX
            and text[index + 2] in _HEX
        ):
            raw.append(int(text[index + 1 : index + 3], 16))
            index += 3
            continue
        raw.extend(character.encode("utf-8"))
        index += 1
    return bytes(raw).decode("utf-8", "replace")


def _wants_html(headers: Any) -> bool:
    """True when the request asks for a page. JSON clients omit `text/html`."""
    accept = headers.get("Accept") if headers is not None else None
    return isinstance(accept, str) and "text/html" in accept


def _wants_certificate(headers: Any) -> bool:
    """True when the request asks for the stored certificate and not a page."""
    accept = headers.get("Accept") if headers is not None else None
    if not isinstance(accept, str) or "text/html" in accept:
        return False
    return "application/pkix-cert" in accept


def _read_body(handler: _Handler) -> bytes:
    """The request body, bounded. A missing length is refused rather than read to EOF."""
    length = handler.headers.get("Content-Length")
    if length is None:
        raise RetentionRejected(["content length is required"])
    try:
        size = int(length)
    except ValueError as exc:
        raise RetentionRejected(["content length is required"]) from exc
    if size <= 0:
        raise RetentionRejected(["the body is empty"])
    if size > MAX_BODY:
        raise RetentionRejected(["the body is larger than 256 KiB"])
    return handler.rfile.read(size)


def _field_back(fields: Mapping[str, list[str]]) -> str:
    """The certificate page to return to after a pin. Anything else is the retention page."""
    values = fields.get("back")
    raw = values[0] if values else ""
    path = raw.split("?", 1)[0]
    if not re.fullmatch(r"/[A-Za-z0-9_./-]*", path) or path.startswith("//"):
        path = "/admin"
    return f"{path}?pinned=1"


def _policy_or_default(path: Path | None) -> dict[str, Any]:
    """The saved policy, or the starting policy when the file cannot be read."""
    try:
        return load_policy(path)
    except CertLedgerError:
        return default_policy()


def _json_body(document: Mapping[str, Any]) -> bytes:
    """The answer document as ASCII JSON with a trailing newline."""
    text = json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    return text.encode("ascii")


def _open_index(path: Path) -> sqlite3.Connection:
    """One index connection shared by every request thread.

    `connect` creates the parent directory and the index tables. The connection
    it returns may be used only on the thread that opened it.
    `ThreadingHTTPServer` runs each request on a worker thread, so that
    connection is closed and the same file is opened with the thread check off.
    The handler does not close the connection this function returns.
    """
    prepared = connect(path)
    prepared.close()
    connection = sqlite3.connect(path, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _bound_port(server: socketserver.BaseServer) -> int:
    """The port the listening socket actually received."""
    address = server.server_address
    if isinstance(address, tuple) and len(address) >= 2 and isinstance(address[1], int):
        return address[1]
    raise CertLedgerError("the listening socket did not report a port")


def _demand_path(server: _QueryServer) -> Path | None:
    """The search counts beside the retention file, or none when retention is unset."""
    retention = server.retention_path
    if retention is None:
        return None
    return retention.with_name("search-demand.json")


class _QueryServer(ThreadingHTTPServer):
    """Loopback server. Request threads are daemons, and the accept loop polls."""

    daemon_threads = True
    allow_reuse_address = True
    # `serve_forever` polls on its own. This is the timeout `handle_request` would use.
    timeout = 0.5

    def __init__(
        self,
        server_address: tuple[str, int],
        index_path: Path,
        coverage: Mapping[str, Any],
        aggregates: Mapping[str, Any] | None = None,
        entries: Path | None = None,
        retention_path: Path | None = None,
        status_path: Path | None = None,
        catalog_path: Path | None = None,
    ) -> None:
        if server_address[0] == "::1":
            self.address_family = socket.AF_INET6
        self.coverage = coverage
        self.aggregates = aggregates
        self.entries = entries
        self.retention_path = retention_path
        self.status_path = status_path
        self.catalog_path = catalog_path
        self.query_lock = threading.Lock()
        self._index: sqlite3.Connection | None = None
        super().__init__(server_address, _Handler)
        try:
            self._index = _open_index(index_path)
        except BaseException:
            super().server_close()
            raise

    @property
    def connection(self) -> sqlite3.Connection:
        """The shared index connection, or an error once the server has closed it."""
        if self._index is None:
            raise CertLedgerError("the query index is already closed")
        return self._index

    def server_bind(self) -> None:
        """Bind the given address and do not look up a name for it.

        `HTTPServer.server_bind` records `socket.getfqdn` of the address. That
        call can send a DNS query. This reader keeps the address it was given.
        """
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host if isinstance(host, str) else ""
        self.server_port = port if isinstance(port, int) else 0

    def server_close(self) -> None:
        """Close the listening socket, then the index after in-flight queries finish."""
        super().server_close()
        with self.query_lock:
            index = self._index
            self._index = None
        if index is not None:
            index.close()


class _Handler(BaseHTTPRequestHandler):
    """One HTTP request, answered from the index. The accepted socket times out."""

    timeout = 5
    server: _QueryServer

    def handle_one_request(self) -> None:
        """Read one request and answer it. Every method goes through `dispatch`."""
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.send_error(414)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            self._answer()
            self.wfile.flush()
        except TimeoutError:
            self.close_connection = True
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _answer(self) -> None:
        """Write the status and body for this request. The index stays open."""
        self.close_connection = True
        target = self.path.split("?", 1)[0]
        if target == "/pin" and self.command == "POST":
            self._pin()
            return
        if target in {"/admin", "/admin/check"}:
            status, document, page = self._retention(target)
            if _wants_html(self.headers):
                self._send(status, "text/html; charset=utf-8", render_html(page, self.path))
            else:
                self._send(status, "application/json", _json_body(document))
            return
        if target == "/admin/status":
            status, document, page = self._ops_status()
            if _wants_html(self.headers):
                self._send(status, "text/html; charset=utf-8", render_html(page, self.path))
            else:
                self._send(status, "application/json", _json_body(document))
            return
        if target == "/viewer/certificate.js" and self.command == "GET":
            self._viewer_script()
            return
        leaf = _LEAF.fullmatch(target)
        if leaf is not None and self.command == "GET" and _wants_certificate(self.headers):
            body = certificate_bytes(self.server.entries, leaf.group(1), int(leaf.group(2)))
            if body is None:
                self._send(
                    404,
                    "text/plain; charset=utf-8",
                    b"this leaf has no certificate bytes\n",
                )
            else:
                self._send(200, "application/pkix-cert", body)
            return
        certificate = _CERT.fullmatch(target)
        if certificate is not None and self.command == "GET":
            body = _catalog_certificate(self.server.catalog_path, certificate.group(1))
            if body is None:
                body = _anchor_der(certificate.group(1))
            if body is None:
                self._send(
                    404,
                    "text/plain; charset=utf-8",
                    b"this catalog does not hold that certificate\n",
                )
            else:
                self._send(200, "application/pkix-cert", body)
            return
        root = _ROOT.fullmatch(target)
        if root is not None and self.command == "GET":
            self._root_detail(root.group(1))
            return
        if target == "/cas/tree" and self.command == "GET":
            document = _catalog_tree(self.server.catalog_path)
            if _wants_html(self.headers):
                self._send(200, "text/html; charset=utf-8", render_html(document, self.path))
            else:
                self._send(200, "application/json", _json_body(document))
            return
        if target == "/status" and self.command == "GET":
            document = index_document(self.server.coverage, self.server.aggregates)
            if _wants_html(self.headers):
                self._send(200, "text/html; charset=utf-8", render_html(document, self.path))
            else:
                self._send(200, "application/json", _json_body(document))
            return
        if target in {"/searches", "/searches/rescan"}:
            status, document = self._searches(target)
            body = (
                render_html(document, self.path)
                if _wants_html(self.headers)
                else _json_body(document)
            )
            kind = "text/html; charset=utf-8" if _wants_html(self.headers) else "application/json"
            self._send(status, kind, body)
            return
        server = self.server
        with server.query_lock:
            status, document = dispatch(
                self.command,
                self.path,
                server.connection,
                server.coverage,
                server.aggregates,
                server.entries,
            )
        self._count_search(target, document)
        if target == "/cas" and self.command == "GET" and _wants_html(self.headers):
            document = _attach_matrix(document)
        if target == "/keys" and self.command == "GET" and _wants_html(self.headers):
            document = _attach_root_keys(document)
        if _wants_html(self.headers):
            if target == "/":
                document = {"schema": "certledger.home/1"}
                status = 200
            self._send(status, "text/html; charset=utf-8", render_html(document, self.path))
        else:
            self._send(status, "application/json", _json_body(document))

    def _root_detail(self, sha256: str) -> None:
        """One certificate against every captured get-roots list."""
        view = _matrix_view()
        if view is None:
            self._send(
                404,
                "text/plain; charset=utf-8",
                b"captured lists are not on this machine\n",
            )
            return
        logs = view.get("logs")
        document = across_logs(sha256, logs if isinstance(logs, list) else ())
        if document is None:
            self._send(
                404,
                "text/plain; charset=utf-8",
                b"no captured get-roots list includes that certificate\n",
            )
            return
        subjects = view.get("subjects")
        if isinstance(subjects, Mapping):
            subject = subjects.get(sha256)
            if isinstance(subject, str):
                document["subject"] = subject
        spkis = view.get("spkis")
        if isinstance(spkis, Mapping):
            spki = spkis.get(sha256)
            if isinstance(spki, str) and len(spki) == 64:
                document["subject_spki"] = spki
        if _wants_html(self.headers):
            self._send(200, "text/html; charset=utf-8", render_html(document, self.path))
        else:
            self._send(200, "application/json", _json_body(document))

    def _count_search(self, target: str, document: Mapping[str, Any]) -> None:
        """Record an answered name search beside the retention file.

        `/name/<text>` and `/find` both count. A refused grade does not.
        """
        path = _demand_path(self.server)
        if path is None or not (target.startswith("/name/") or target == "/find"):
            return
        query = document.get("query")
        grade = document.get("grade")
        hits = document.get("hit_count")
        if not isinstance(query, Mapping) or grade == "refused" or not isinstance(hits, int):
            return
        value = query.get("value")
        if isinstance(value, str):
            record_search(path, value, hit_count=hits)

    def _searches(self, target: str) -> tuple[int, dict[str, Any]]:
        """The asked-for names, or the leaves those names have in this index."""
        if self.command != "GET":
            return 400, blank_summary()
        path = _demand_path(self.server)
        if path is None:
            return 200, blank_summary()
        if target == "/searches/rescan":
            with self.server.query_lock:
                document = rescan_searches(self.server.connection, path)
            return 200, document
        return 200, summarize_searches(path)

    def _viewer_script(self) -> None:
        """The certificate page script, built beside this repository."""
        try:
            payload = _VIEWER_SCRIPT.read_bytes()
        except OSError:
            self._send(
                404,
                "text/plain; charset=utf-8",
                b"the certificate page script is not built\n",
            )
            return
        self._send(200, "text/javascript; charset=utf-8", payload)

    def _pin(self) -> None:
        """Add one pin from a certificate page and return to that page."""
        server = self.server
        path = server.retention_path
        fields: dict[str, list[str]] = {}
        try:
            posted = origin_errors(self.headers.get("Origin"), self.headers.get("Host"))
            if posted:
                raise RetentionRejected(posted)
            if path is None:
                raise RetentionRejected(["no retention file is configured"])
            fields = parse_form(_read_body(self))
            pin, errors = pin_from_fields(fields)
            if pin is None:
                raise RetentionRejected(errors)
            with server.query_lock:
                policy = load_policy(path)
                updated, pin_errors = add_pin(policy, pin)
                if updated is None:
                    raise RetentionRejected(pin_errors)
                save_policy(path, updated)
        except RetentionRejected as exc:
            self._send(400, "application/json", _json_body(refused(exc.errors)))
            return
        except (OSError, CertLedgerError):
            self._send(
                400,
                "application/json",
                _json_body(refused(["the retention file could not be written"])),
            )
            return
        back = _field_back(fields)
        self.send_response(303)
        self.send_header("Location", back)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _retention(self, target: str) -> tuple[int, dict[str, Any], dict[str, Any]]:
        """Status, JSON document, and the page model for `/admin`."""
        server = self.server
        path = server.retention_path
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        saved = False
        decision: dict[str, Any] | None = None
        errors: list[str] = []
        try:
            if self.command == "POST":
                posted = origin_errors(self.headers.get("Origin"), self.headers.get("Host"))
                if posted:
                    raise RetentionRejected(posted)
                if target != "/admin":
                    raise RetentionRejected(["this path does not accept a post"])
                if path is None:
                    raise RetentionRejected(["no retention file is configured"])
                incoming = policy_from_body(_read_body(self), self.headers.get("Content-Type"))
                with server.query_lock:
                    try:
                        policy = save_policy(path, incoming)
                    except OSError as exc:
                        raise RetentionRejected(
                            ["the retention file could not be written"]
                        ) from exc
                saved = True
                status = 200
                document: dict[str, Any] = policy
            elif self.command != "GET":
                raise RetentionRejected(["this path does not accept that method"])
            else:
                try:
                    policy = load_policy(path)
                except CertLedgerError as exc:
                    raise RetentionRejected([str(exc)]) from exc
                if target == "/admin/check":
                    decision = decision_from_fields(
                        policy, parse_form(query.encode("ascii", "replace"))
                    )
                    document = decision
                    status = 400 if decision.get("grade") == "refused" else 200
                    if decision.get("grade") == "refused":
                        raw_errors = decision.get("errors")
                        errors = list(raw_errors) if isinstance(raw_errors, list) else []
                else:
                    document = policy
                    status = 200
        except RetentionRejected as exc:
            document = refused(exc.errors)
            status = 400
            errors = list(exc.errors)
            policy = exc.draft if exc.draft is not None else _policy_or_default(path)
            saved = False
        page = {
            "schema": "certledger.admin/1",
            "policy": policy,
            "errors": errors,
            "saved": saved,
            "decision": decision if query else None,
        }
        return status, document, page

    def _ops_status(self) -> tuple[int, dict[str, Any], dict[str, Any]]:
        """Status, JSON document, and the page model for `/admin/status`."""
        server = self.server
        path = server.status_path
        saved = False
        errors: list[str] = []
        try:
            if self.command == "POST":
                posted = origin_errors(self.headers.get("Origin"), self.headers.get("Host"))
                if posted:
                    raise OpsStatusRejected(posted)
                if path is None:
                    raise OpsStatusRejected(["no status file is configured"])
                try:
                    body = _read_body(self)
                except RetentionRejected as exc:
                    raise OpsStatusRejected(exc.errors) from exc
                incoming = controls_from_body(body, self.headers.get("Content-Type"))
                with server.query_lock:
                    try:
                        controls = save_controls(path, incoming)
                    except OSError as exc:
                        raise OpsStatusRejected(["the status file could not be written"]) from exc
                saved = True
                status = 200
                document = status_document(controls, server.coverage, server.aggregates)
            elif self.command != "GET":
                raise OpsStatusRejected(["this path does not accept that method"])
            else:
                controls = load_controls(path)
                document = status_document(controls, server.coverage, server.aggregates)
                status = 200
        except OpsStatusRejected as exc:
            document = ops_refused(exc.errors)
            status = 400
            errors = list(exc.errors)
            saved = False
            try:
                controls = load_controls(path)
            except OpsStatusRejected:
                controls = load_controls(None)
            view = status_document(controls, server.coverage, server.aggregates)
        else:
            view = document
        page = {
            "schema": "certledger.ops-admin/1",
            "status": view,
            "errors": errors,
            "saved": saved,
        }
        return status, document, page

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        """Write one response. The caller has already chosen the body."""
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        """Do not write an access line. This reader is not an access log."""
        del format, args
