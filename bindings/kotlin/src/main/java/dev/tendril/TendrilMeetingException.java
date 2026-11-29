package dev.tendril;

/**
 * A meeting call failed with a stable core code. A subclass of {@link IllegalStateException}, so
 * existing catches keep working.
 *
 * <p>{@link #getCode()} is one of {@code meeting_relay_unsupported}, {@code
 * meeting_quota_exhausted}, {@code meeting_relay_full}, {@code meeting_relay_error}, {@code
 * meeting_admission_required}, {@code meeting_not_found}, {@code pairing_code_invalid} or {@code
 * invalid_pairing_uri}. A failure of the core with no stable code, such as malformed options or a
 * ttl outside 1 to 900, is a plain {@link IllegalStateException}. A null or non-UTF-16 argument
 * that the JNI layer rejects before the core runs is an {@link IllegalArgumentException}.
 */
public final class TendrilMeetingException extends IllegalStateException {
  private static final long serialVersionUID = 1L;

  private final String code;

  /**
   * @param code the stable machine code of the failure
   * @param message the redacted last-error text of the failing call
   */
  public TendrilMeetingException(String code, String message) {
    super(message);
    this.code = code;
  }

  /** The stable machine code of the failure. */
  public String getCode() {
    return code;
  }
}
