package dev.tendril;

/**
 * A call failed with a stable core code that no other exception type carries, such as {@code
 * peer_not_found}, {@code io} or {@code version_downgrade}. More codes may be added. A subclass of
 * {@link IllegalStateException}.
 */
public final class TendrilCodedException extends IllegalStateException {
  private static final long serialVersionUID = 1L;

  private final String code;

  /**
   * @param code the stable machine code of the failure
   * @param message the redacted last-error text of the failing call
   */
  public TendrilCodedException(String code, String message) {
    super(message);
    this.code = code;
  }

  /** The stable machine code of the failure. */
  public String getCode() {
    return code;
  }
}
