"""The byte stream of a stream session, as a raw binary file."""

from __future__ import annotations

import io
import threading

# Most bytes one native call moves.
_CHUNK = 64 * 1024
# The longest `close(linger)`, in seconds.
_MAX_LINGER = 120.0


class Stream(io.RawIOBase):
    """The byte stream of a session, from `Session.open_stream`.

    As any raw file, `read` and `readinto` return what is there and `write` returns how many
    bytes it took, which can be fewer than given. Wrap it in `io.BufferedReader` or
    `io.BufferedRWPair` for the usual file calls. One thread can read while another writes,
    closes or aborts.

    A call that fails raises an `OSError` subclass with `code`. A `TimeoutError` without a
    `code` is the limit of `settimeout`: the stream goes on.
    """

    def __init__(self, native) -> None:
        super().__init__()
        self._native = native
        self._timeout = None
        # What a `read()` or `readline()` had gathered when one of its reads raised.
        self._kept = bytearray()

    def __del__(self) -> None:
        # `io.RawIOBase` would call `close()` here, which waits for the peer. Dropping the native
        # object aborts the stream, or lets a shut one finish while the endpoint lives.
        pass

    @property
    def peer_id(self) -> str:
        """The authenticated peer: its device id, or its host id on the side that dialed."""
        return self._native.peer_id

    def readable(self) -> bool:
        self._checkClosed()
        return True

    def writable(self) -> bool:
        self._checkClosed()
        return True

    def settimeout(self, timeout: float | None) -> None:
        """Seconds that one read or write waits before `TimeoutError`; `None` waits for ever."""
        if timeout is not None:
            timeout = float(timeout)
            if not 0 <= timeout <= threading.TIMEOUT_MAX:
                raise ValueError("timeout must be a number of seconds, 0 or more")
        self._timeout = timeout

    def readinto(self, buffer) -> int:
        """Reads into `buffer`; 0 means that the peer ended its side."""
        self._checkClosed()
        with memoryview(buffer) as view, view.cast("B") as out:
            if not self._kept:
                return self._native.readinto(out, self._timeout)
            # A revoke reaches bytes that are kept here too.
            self._native.check()
            count = min(len(out), len(self._kept))
            out[:count] = self._kept[:count]
            del self._kept[:count]
            return count

    def readall(self) -> bytes:
        """Reads to the end of the peer's side."""
        return self._gather(_CHUNK, -1, None)

    def readline(self, size: int | None = -1) -> bytes:
        return self._gather(1, -1 if size is None else size, b"\n")

    def _gather(self, step: int, limit: int, stop: bytes | None) -> bytes:
        got = bytearray()
        try:
            while limit < 0 or len(got) < limit:
                chunk = self.read(step if limit < 0 else min(step, limit - len(got)))
                if not chunk:
                    break
                got += chunk
                if chunk == stop:
                    break
        except BaseException:
            # A timeout or Ctrl+C keeps these bytes: the next read starts with them.
            self._kept[:0] = got
            raise
        return bytes(got)

    def write(self, data) -> int:
        """Takes bytes of `data` into the send buffer and returns how many, at least one."""
        self._checkClosed()
        with memoryview(data) as view, view.cast("B") as raw:
            return self._native.write(bytes(raw[:_CHUNK]), self._timeout)

    def writelines(self, lines) -> None:
        for line in lines:
            view = memoryview(line).cast("B")
            while view:
                view = view[self.write(view) :]

    def shutdown_write(self) -> None:
        """Ends the write side. Every accepted byte still leaves, and reading goes on."""
        self._checkClosed()
        self._native.shutdown_write()

    def close(self, linger: float = 10.0) -> None:
        """Ends the write side, drops unread input and waits for the peer, `linger` s at most (120).

        Success means that the peer has read or discarded everything and has ended its side too.
        It does not prove that the peer read the bytes. After `linger` the stream is aborted and
        this raises `TimeoutError`; a stream that failed before raises its cause.
        """
        if self.closed:
            return
        if not 0 <= linger <= _MAX_LINGER:
            error = ValueError("linger must be a number of seconds from 0 to 120")
            error.code = "stream_invalid_config"
            raise error
        try:
            self._native.close(linger)
        finally:
            self._kept.clear()
            super().close()

    def abort(self) -> None:
        """Ends the stream at once in both directions. Never blocks."""
        self._native.abort()
        self._kept.clear()
        super().close()

    def __exit__(self, exc_type, exc, traceback) -> None:
        if exc_type is None:
            self.close()
        else:
            # Half a message must not look complete to the peer.
            self.abort()
