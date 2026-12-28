package dev.tendril;

/**
 * A grant on an open session failed with a stable core code. A subclass of {@link
 * IllegalStateException}.
 *
 * <p>{@link #getCode()} is {@code peer_revoked}, {@code peer_pending}, {@code peer_not_found} (not
 * on the roster, or known only as a host under a custom host id: pair it as a device), {@code
 * invalid_capability}, {@code invalid_timestamp} (a lifetime of 0), {@code frame_too_large} (more
 * than 32 KiB of grant JSON), {@code storage}, {@code closed} or {@code session_closed} (the
 * session has ended), {@code timeout} or {@code io} (the write failed); more may be added. After
 * {@code closed}, {@code session_closed}, {@code timeout} and {@code io} the grant can be saved on
 * the host without having reached the client: grant again on the next session. A dialed session
 * and bad JSON are a plain {@link IllegalStateException}.
 */
public final class TendrilGrantException extends IllegalStateException {
  private static final long serialVersionUID = 1L;

  private final String code;

  /**
   * @param code the stable machine code of the failure
   * @param message the redacted last-error text of the failing call
   */
  public TendrilGrantException(String code, String message) {
    super(message);
    this.code = code;
  }

  /** The stable machine code of the failure. */
  public String getCode() {
    return code;
  }
}
