package app.hatchlock.vault;

import java.util.Objects;
import java.util.Set;

/**
 * A field to add, or the new state of a field to change (docs/vault-format-7.md, 9.3): its kind,
 * label, role and value. A {@code text} or {@code date} field has its value as text; a
 * {@code hidden} or {@code totp} value is a secret and is given as a {@code char[]} that this
 * object only refers to (the caller keeps ownership and wipes it). For a change, a null secret
 * keeps the current value of a hidden or TOTP field whose kind stays the same.
 * <p>
 * The label is trimmed (a writer rule); the role is {@code ""} or a role such as
 * {@code card.number} (9.6). A TOTP value is an {@code otpauth://totp/} URI or a bare base32 key,
 * normalised by the vault (11.1).
 */
public final class FieldDraft {

    public static final String TEXT = "text";
    public static final String HIDDEN = "hidden";
    public static final String TOTP = "totp";
    public static final String DATE = "date";
    /** The field kinds a writer of format 7 writes. */
    public static final Set<String> KINDS = Set.of(TEXT, HIDDEN, TOTP, DATE);

    private final String kind;
    private final String label;
    private final String role;
    private final String value;
    private final char[] secret;

    private FieldDraft(String kind, String label, String role, String value, char[] secret) {
        if (!KINDS.contains(Objects.requireNonNull(kind, "kind"))) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.UNKNOWN_FIELD_KIND,
                    "A field is text, hidden, totp or date, not \"" + kind + "\"", java.util.Map.of("kind", kind));
        }
        this.kind = kind;
        this.label = label == null ? "" : label.strip();
        this.role = role == null ? "" : role;
        boolean secretKind = kind.equals(HIDDEN) || kind.equals(TOTP);
        if (secretKind && value != null) {
            throw new IllegalArgumentException("The value of a " + kind + " field is a secret");
        }
        if (!secretKind && secret != null) {
            throw new IllegalArgumentException("A " + kind + " field has no secret value");
        }
        this.value = secretKind ? null : value == null ? "" : value;
        this.secret = secret;
    }

    /**
     * A field of any kind: {@code value} for text and date, {@code secret} for hidden and TOTP
     * (null to keep the current one on a change).
     *
     * @throws IllegalArgumentException for an unknown kind, or a value of the wrong form for the kind
     */
    public static FieldDraft of(String kind, String label, String role, String value, char[] secret) {
        return new FieldDraft(kind, label, role, value, secret);
    }

    public static FieldDraft text(String label, String role, String value) {
        return new FieldDraft(TEXT, label, role, value, null);
    }

    /** @param value {@code YYYY-MM-DD} or {@code YYYY-MM} */
    public static FieldDraft date(String label, String role, String value) {
        return new FieldDraft(DATE, label, role, value, null);
    }

    /** @param value the hidden value, referred to, not copied; null keeps the current one on a change */
    public static FieldDraft hidden(String label, String role, char[] value) {
        return new FieldDraft(HIDDEN, label, role, null, value);
    }

    /** @param value an otpauth://totp/ URI or a base32 key, referred to, not copied; null keeps the current one */
    public static FieldDraft totp(String label, String role, char[] value) {
        return new FieldDraft(TOTP, label, role, null, value);
    }

    public String kind() {
        return kind;
    }

    public String label() {
        return label;
    }

    public String role() {
        return role;
    }

    /** The value of a text or date field; null for hidden and TOTP. */
    public String value() {
        return value;
    }

    /** The secret value of a hidden or TOTP field, without a copy; null for text and date, or to keep it. */
    public char[] secret() {
        return secret;
    }

    boolean secretKind() {
        return kind.equals(HIDDEN) || kind.equals(TOTP);
    }

    /** Never prints a value. */
    @Override
    public String toString() {
        return "FieldDraft[" + kind + ", " + label + ", " + role + "]";
    }
}
