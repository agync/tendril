package dev.tendril;

/**
 * A session call failed because of byte streams. A subclass of {@link IllegalStateException}.
 *
 * <p>{@link #getCode()} is {@code stream_unsupported} (a connect that asked for a stream, at a host
 * that does not accept streams) or {@code stream_session} (a message sent on a session that carries
 * a stream). The calls of a stream itself throw {@link TendrilStreamException}.
 */
public final class TendrilStreamStateException extends IllegalStateException {
  private static final long serialVersionUID = 1L;

  private final String code;

  /**
   * @param code the stable machine code of the failure
   * @param message the redacted last-error text of the failing call
   */
  public TendrilStreamStateException(String code, String message) {
    super(message);
    this.code = code;
  }

  /** The stable machine code of the failure. */
  public String getCode() {
    return code;
  }
}
