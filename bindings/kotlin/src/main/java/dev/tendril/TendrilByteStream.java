package dev.tendril;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The byte stream of a session, full-duplex and flow-controlled. Open it with {@code
 * TendrilSession.openStream}. One read and one write run side by side, and every method may be
 * called from any thread. Calls block: keep them off the main thread.
 *
 * <p>Close it when you are done: nothing else frees it. {@link #close()} delivers what was written
 * and waits for the peer; {@link #abort()} drops it at once, so use it on an error path. The stream
 * stays usable after its session and endpoint were closed, but {@code TendrilSession.close()} ends
 * an open stream as {@link #abort()} does.
 *
 * <p>A close ends the stream cleanly, also the one of {@code use {}} and of try-with-resources:
 * after a failure of your own that left the data incomplete, call {@link #abort()} first, or the
 * peer takes the part for the whole.
 *
 * <p>A time limit leaves the stream as it was: no byte is lost, repeated or reordered.
 */
public final class TendrilByteStream implements Closeable {
  /** How long {@link #close()} waits for the peer. */
  public static final long DEFAULT_LINGER_MS = 10_000;

  private static final int WOULD_BLOCK = 1;
  private static final int EOF = 2;

  private final Object lock = new Object();
  private final ReentrantLock writeTurn = new ReentrantLock();
  private final InputStream input = new Input();
  private final OutputStream output = new Output();

  // Guarded by lock. The handle is freed only when no call is running, and no call starts once
  // closed is set, except the abort.
  private long handle;
  private int calls;
  private boolean closeStarted;
  private boolean closeDone;
  private TendrilStreamException closeFailure;
  private volatile boolean closed;

  private volatile int soTimeout;
  private volatile int writeTimeout;

  TendrilByteStream(long handle) {
    this.handle = handle;
  }

  static TendrilByteStream open(long session, String optionsJson, long openTimeoutMs)
      throws IOException {
    return new TendrilByteStream(
        TendrilNative.sessionOpenStream(session, optionsJson, openTimeoutMs));
  }

  /** The read side. Its {@code read} returns -1 once the peer has ended its side. */
  public InputStream getInputStream() {
    return input;
  }

  /**
   * The write side. A write returns when its bytes are in a local buffer, which is not delivery: a
   * {@link #close()} that returns proves only that the peer has read or discarded them, and only an
   * answer of its application proves that it read them.
   * Closing either stream closes the whole byte stream, as with a socket: use {@link
   * #shutdownOutput()} to end only the write side.
   */
  public OutputStream getOutputStream() {
    return output;
  }

  /** The time limit of one read in milliseconds, 0 for none. */
  public int getSoTimeout() {
    return soTimeout;
  }

  /** Limits each read that starts from now on; 0, the default, waits for ever. */
  public void setSoTimeout(int timeoutMs) {
    if (timeoutMs < 0) {
      throw new IllegalArgumentException("timeoutMs must not be negative");
    }
    soTimeout = timeoutMs;
  }

  /** The time limit of one write in milliseconds, 0 for none. */
  public int getWriteTimeout() {
    return writeTimeout;
  }

  /**
   * Limits each write that starts from now on; 0, the default, waits for ever. The {@code
   * bytesTransferred} of the {@link SocketTimeoutException} tells how much of the write was
   * accepted.
   */
  public void setWriteTimeout(int timeoutMs) {
    if (timeoutMs < 0) {
      throw new IllegalArgumentException("timeoutMs must not be negative");
    }
    writeTimeout = timeoutMs;
  }

  /**
   * Ends the write side: every accepted byte still leaves and the peer then reads the end. Reading
   * goes on. A write that is running fails with {@code stream_closed}. Does not wait.
   */
  public void shutdownOutput() throws IOException {
    long stream = acquire();
    try {
      TendrilNative.streamShutdownWrite(stream);
    } finally {
      release();
    }
  }

  /** {@link #close(long)} with {@link #DEFAULT_LINGER_MS}. */
  @Override
  public void close() throws IOException {
    close(DEFAULT_LINGER_MS);
  }

  /**
   * Ends both sides, drops unread input and waits for {@code lingerMs} (at most 120000) until the
   * peer has read or discarded everything and has ended its side too. Returning means that it has.
   * The write side ends as with {@link #shutdownOutput()}: the peer reads a clean end, so call
   * {@link #abort()} instead after a failure that left the data incomplete.
   * After the wait the stream is aborted and this throws {@code stream_timeout}; {@link #abort()}
   * from another thread ends the wait. A stream that failed before throws that failure. Running
   * reads and writes fail with {@code stream_closed}. A second close waits for the first and ends
   * the same way; after {@link #abort()} it does nothing.
   */
  public void close(long lingerMs) throws IOException {
    if (lingerMs < 0) {
      throw new IllegalArgumentException("lingerMs must not be negative");
    }
    long stream = 0;
    synchronized (lock) {
      if (!closed) {
        closed = true;
        closeStarted = true;
        calls++;
        stream = handle;
      }
    }
    if (stream == 0) {
      awaitClose();
      return;
    }
    try {
      TendrilNative.streamClose(stream, lingerMs);
    } catch (TendrilStreamException e) {
      synchronized (lock) {
        closeFailure = e;
      }
      throw e;
    } finally {
      release();
      retire();
      synchronized (lock) {
        closeDone = true;
        lock.notifyAll();
      }
    }
  }

  /**
   * Ends the stream at once in both directions and frees it. Bytes that the peer has not read are
   * lost, and its calls fail with {@code stream_reset}. Running reads and writes here fail with
   * {@code stream_closed}.
   */
  public void abort() {
    long stream;
    synchronized (lock) {
      closed = true;
      stream = handle;
      if (stream != 0) {
        calls++;
      }
    }
    if (stream != 0) {
      try {
        TendrilNative.streamAbort(stream);
      } finally {
        release();
      }
    }
    retire();
  }

  private void awaitClose() throws TendrilStreamException {
    TendrilStreamException failure;
    boolean interrupted = false;
    synchronized (lock) {
      while (closeStarted && !closeDone) {
        try {
          lock.wait();
        } catch (InterruptedException e) {
          interrupted = true;
        }
      }
      failure = closeFailure;
    }
    if (interrupted) {
      Thread.currentThread().interrupt();
    }
    if (failure != null) {
      throw new TendrilStreamException(failure.getCode(), failure.getMessage());
    }
  }

  /** Counts a call on the handle. Package-private for the conformance test, as is release. */
  long acquire() throws TendrilStreamException {
    synchronized (lock) {
      if (closed) {
        throw closedFailure(0);
      }
      calls++;
      return handle;
    }
  }

  void release() {
    synchronized (lock) {
      if (--calls == 0) {
        lock.notifyAll();
      }
    }
  }

  /** Waits for the running calls and frees the handle. */
  private void retire() {
    long stream;
    boolean interrupted = false;
    synchronized (lock) {
      while (calls > 0) {
        try {
          lock.wait();
        } catch (InterruptedException e) {
          interrupted = true;
        }
      }
      stream = handle;
      handle = 0;
    }
    if (stream != 0) {
      TendrilNative.streamFree(stream);
    }
    if (interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  private static TendrilStreamException closedFailure(int accepted) {
    TendrilStreamException e = new TendrilStreamException("stream_closed", "the stream is closed");
    e.bytesTransferred = accepted;
    return e;
  }

  private static SocketTimeoutException timedOut(String what, int accepted) {
    SocketTimeoutException e = new SocketTimeoutException("stream " + what + " timed out");
    e.bytesTransferred = accepted;
    return e;
  }

  /** The time left of a limit in whole milliseconds, rounded up: -1 for none, 0 when it is over. */
  private static long left(int limitMs, long end) {
    if (limitMs == 0) {
      return -1;
    }
    long nanos = end - System.nanoTime();
    return nanos <= 0 ? 0 : (nanos + 999_999) / 1_000_000;
  }

  private int read(byte[] buf, int off, int len) throws IOException {
    checkRange(buf, off, len);
    int limit = soTimeout;
    long end = System.nanoTime() + limit * 1_000_000L;
    int[] count = new int[1];
    long stream = acquire();
    try {
      if (len == 0) {
        return 0;
      }
      while (true) {
        long wait = left(limit, end);
        if (wait == 0) {
          throw timedOut("read", 0);
        }
        int result = TendrilNative.streamRead(stream, buf, off, len, wait, count);
        if (result == EOF) {
          return -1;
        }
        if (result != WOULD_BLOCK) {
          return count[0];
        }
      }
    } finally {
      release();
    }
  }

  private void write(byte[] buf, int off, int len) throws IOException {
    checkRange(buf, off, len);
    int limit = writeTimeout;
    long end = System.nanoTime() + limit * 1_000_000L;
    takeWriteTurn(limit);
    try {
      long stream = acquire();
      try {
        int[] count = new int[1];
        int done = 0;
        while (done < len) {
          if (closed) {
            throw closedFailure(done);
          }
          long wait = left(limit, end);
          if (wait == 0) {
            throw timedOut("write", done);
          }
          count[0] = 0;
          try {
            TendrilNative.streamWrite(stream, buf, off + done, len - done, wait, count);
          } catch (TendrilStreamException e) {
            e.bytesTransferred = done + count[0];
            throw e;
          }
          done += count[0];
        }
      } finally {
        release();
      }
    } finally {
      writeTurn.unlock();
    }
  }

  private void takeWriteTurn(int limitMs) throws IOException {
    if (limitMs == 0) {
      writeTurn.lock();
      return;
    }
    // A free turn needs no wait, which would fail on an interrupted thread.
    if (writeTurn.tryLock()) {
      return;
    }
    try {
      if (writeTurn.tryLock(limitMs, TimeUnit.MILLISECONDS)) {
        return;
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted while waiting to write");
    }
    throw timedOut("write", 0);
  }

  private static void checkRange(byte[] buf, int off, int len) {
    if (off < 0 || len < 0 || len > buf.length - off) {
      throw new IndexOutOfBoundsException("off " + off + ", len " + len + ", size " + buf.length);
    }
  }

  private final class Input extends InputStream {
    @Override
    public int read() throws IOException {
      byte[] one = new byte[1];
      return TendrilByteStream.this.read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
    }

    @Override
    public int read(byte[] buf, int off, int len) throws IOException {
      return TendrilByteStream.this.read(buf, off, len);
    }

    @Override
    public void close() throws IOException {
      TendrilByteStream.this.close();
    }
  }

  private final class Output extends OutputStream {
    @Override
    public void write(int b) throws IOException {
      TendrilByteStream.this.write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] buf, int off, int len) throws IOException {
      TendrilByteStream.this.write(buf, off, len);
    }

    @Override
    public void close() throws IOException {
      TendrilByteStream.this.close();
    }
  }
}
