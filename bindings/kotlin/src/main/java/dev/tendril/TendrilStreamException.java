package dev.tendril;

import java.io.IOException;

/**
 * A byte stream call failed with a stable code.
 *
 * <p>{@link #getCode()} is {@code stream_closed} (this side closed, aborted or shut down), {@code
 * stream_reset} (the peer or the path ended the stream early), {@code stream_timeout} (keepalive,
 * write limit or linger is over), {@code stream_open_timeout}, {@code stream_busy} (the host is at
 * its stream limit), {@code stream_denied} (the required capability is missing), {@code
 * stream_protocol}, {@code stream_invalid_config}, {@code stream_not_negotiated}, {@code
 * stream_already_open}, {@code peer_revoked} or a {@code refused_*} code of the host; more may be
 * added. A new connection can help after {@code stream_open_timeout}, {@code stream_busy} (wait
 * first), {@code stream_reset} and {@code stream_timeout}.
 *
 * <p>A time limit of {@link TendrilByteStream#setSoTimeout} or {@link
 * TendrilByteStream#setWriteTimeout} is a {@link java.net.SocketTimeoutException} instead, after
 * which the stream goes on.
 */
public final class TendrilStreamException extends IOException {
  private static final long serialVersionUID = 1L;

  private final String code;

  /** How many bytes of a failed write were accepted. */
  int bytesTransferred;

  /**
   * @param code the stable machine code of the failure
   * @param message the redacted last-error text of the failing call
   */
  public TendrilStreamException(String code, String message) {
    super(message);
    this.code = code;
  }

  /** The stable machine code of the failure. */
  public String getCode() {
    return code;
  }

  /**
   * For a failed write, the bytes of it that were accepted: go on after them. Accepted is not
   * delivered. 0 for every other call.
   */
  public int getBytesTransferred() {
    return bytesTransferred;
  }
}
