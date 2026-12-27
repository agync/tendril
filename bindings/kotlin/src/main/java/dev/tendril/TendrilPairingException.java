package dev.tendril;

/**
 * A pairing, enrollment or confirmation failed with a stable core code. A subclass of {@link
 * IllegalStateException}, so existing catches keep working.
 *
 * <p>{@link #getCode()} is for example {@code pairing_auth_failed} (a wrong, expired, used or burned
 * code, not told apart), {@code pairing_code_invalid} (a malformed code, refused before any dial),
 * {@code pairing_code_burned}, {@code pairing_sas_mismatch}, {@code pairing_sas_required}, {@code
 * peer_not_found} or {@code storage}; more may be added. A refusal is a {@link
 * TendrilRefusedException}, and a failure with no stable code is a plain {@link
 * IllegalStateException}.
 */
public final class TendrilPairingException extends IllegalStateException {
  private static final long serialVersionUID = 1L;

  private final String code;

  /**
   * @param code the stable machine code of the failure
   * @param message the redacted last-error text of the failing call
   */
  public TendrilPairingException(String code, String message) {
    super(message);
    this.code = code;
  }

  /** The stable machine code of the failure. */
  public String getCode() {
    return code;
  }
}
