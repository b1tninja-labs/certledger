"""Preserve frames are the bytes ``harvestio`` reads, and a short HTTP body is retried.

``encode_record`` is the writer in ``tools/preserve_beginnings.py``. ``iter_cle1_file`` is the
reader. One of the three records carries an extra longer than the reader's chunk, with the
record magic inside it, so a short read or a resync would not come back as the same entry.

``get_bytes`` is called against a local server. The first response is a truncated body
(``http.client.IncompleteRead``, which is not an ``OSError``) or a socket closed before the
status line (``http.client.RemoteDisconnected``). The second response is the body. A parallel
``--jobs`` failure is not covered: that path needs the log list and two live logs.
"""

from __future__ import annotations

import http.client
import importlib.util
import socket
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from certledger.harvestio import _CHUNK, RECORD_MAGIC, iter_cle1_file

_BODY = b"preserved-body"
_TOOL = Path(__file__).resolve().parents[1] / "tools" / "preserve_beginnings.py"


def _load_preserve() -> Any:
    spec = importlib.util.spec_from_file_location("preserve_beginnings_under_test", _TOOL)
    if spec is None or spec.loader is None:
        raise ImportError(_TOOL)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_preserve = _load_preserve()


def _no_sleep(_seconds: float) -> None:
    return None


def _read_request(conn: socket.socket) -> None:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 65536:
            break


class _DropOnce:
    """Serve one deliberate failure, then ``_BODY`` with a matching content length."""

    def __init__(self, kind: str) -> None:
        if kind not in {"incomplete", "remote"}:
            raise ValueError(kind)
        self.kind = kind
        self.hits = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(8)
        self._socket.settimeout(0.2)
        self.port = int(self._socket.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, name=f"drop-once-{kind}", daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/ct/v1/get-entries"

    def __enter__(self) -> _DropOnce:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._socket.close()
        self._thread.join(timeout=2)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._socket.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5)
            _read_request(conn)
            with self._lock:
                self.hits += 1
                drop = self.hits == 1
            if drop and self.kind == "remote":
                return
            if drop:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nxx"
                )
                return
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(_BODY)).encode("ascii")
                + b"\r\nConnection: close\r\n\r\n"
                + _BODY
            )
        except OSError:
            return
        finally:
            conn.close()


def _spy_urlopen(seen: list[BaseException]) -> Any:
    """Call the real opener and remember the exception ``get_bytes`` has to classify."""
    real = urllib.request.urlopen

    def urlopen(request: urllib.request.Request, timeout: float = 120) -> Any:
        try:
            response: Any = real(request, timeout=timeout)
        except Exception as exc:
            seen.append(exc)
            raise
        original = response.read

        def read(amt: int | None = None) -> Any:
            try:
                return original() if amt is None else original(amt)
            except Exception as exc:
                seen.append(exc)
                raise

        response.read = read
        return response

    return urlopen


def _retry_once(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> tuple[bytes, list[BaseException], int]:
    monkeypatch.setattr(_preserve.time, "sleep", _no_sleep)
    seen: list[BaseException] = []
    monkeypatch.setattr(urllib.request, "urlopen", _spy_urlopen(seen))
    with _DropOnce(kind) as server:
        body = _preserve.get_bytes(server.url, retries=2)
        hits = server.hits
    return body, seen, hits


def test_encode_record_round_trips_through_iter_cle1_file(tmp_path: Path) -> None:
    extra = b"\x00CLE1" + b"\xff" * _CHUNK
    records = (
        (0, b"leaf-zero", b"extra-zero"),
        (1, b"", extra),
        ((1 << 63) + 9, b"CLE1-inside-leaf", b""),
    )
    encoded = [
        _preserve.encode_record(index, leaf, extra_bytes) for index, leaf, extra_bytes in records
    ]
    assert _preserve.RECORD_MAGIC == RECORD_MAGIC
    header = 8 + 4 + 4
    for (_index, leaf, extra_bytes), blob in zip(records, encoded, strict=True):
        assert blob.startswith(RECORD_MAGIC)
        assert len(blob) == len(RECORD_MAGIC) + header + len(leaf) + len(extra_bytes)
    assert len(extra) > _CHUNK

    path = tmp_path / "shard-000000.cle1"
    path.write_bytes(b"".join(encoded))
    assert list(iter_cle1_file(path)) == list(records)


def test_get_bytes_retries_incomplete_read(monkeypatch: pytest.MonkeyPatch) -> None:
    body, seen, hits = _retry_once(monkeypatch, "incomplete")
    assert body == _BODY
    assert hits == 2
    assert len(seen) == 1
    assert isinstance(seen[0], http.client.IncompleteRead)
    assert not isinstance(seen[0], OSError | urllib.error.URLError)


def test_get_bytes_retries_remote_disconnected(monkeypatch: pytest.MonkeyPatch) -> None:
    body, seen, hits = _retry_once(monkeypatch, "remote")
    assert body == _BODY
    assert hits == 2
    assert len(seen) == 1
    assert isinstance(seen[0], http.client.RemoteDisconnected)
    assert not isinstance(seen[0], urllib.error.URLError)
