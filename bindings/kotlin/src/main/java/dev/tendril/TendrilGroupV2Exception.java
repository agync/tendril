package dev.tendril;

/**
 * A groups-v2 call failed with a stable core code. A subclass of {@link IllegalStateException}, so
 * existing catches keep working.
 *
 * <p>{@link #getCode()} is a stable Section 9 error code such as {@code group_equivocation}, {@code
 * group_member_revoked}, {@code group_manifest_too_large} or {@code group_bundle_too_large}. A
 * failure with no stable code is a plain {@link IllegalStateException}. A null or non-UTF-16
 * argument that the JNI layer rejects before the core runs is an {@link IllegalArgumentException}.
 */
public final class TendrilGroupV2Exception extends IllegalStateException {
  private static final long serialVersionUID = 1L;

  private final String code;

  /**
   * @param code the stable machine code of the failure
   * @param message the redacted last-error text of the failing call
   */
  public TendrilGroupV2Exception(String code, String message) {
    super(message);
    this.code = code;
  }

  /** The stable machine code of the failure. */
  public String getCode() {
    return code;
  }
}
