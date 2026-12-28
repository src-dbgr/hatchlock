package app.hatchlock.vault;

import java.util.Optional;

/**
 * The kinds of key slot (docs/vault-format-7.md, section 4). Each slot wraps
 * the same data key DK under a slot key derived from what the user holds. All four kinds are
 * defined from the first version with key slots (format 6) on, so that a version that cannot use a kind yet
 * still reads, keeps and verifies such slots (concept 15.7, rule 1). This version unlocks with
 * {@link #MASTER} and {@link #PASSKEY}; {@link #RECOVERY} opens only the recover flow.
 * <p>
 * The code is the {@code kind} column; the name is part of the slot's associated data
 * ({@link Slot#aad()}). Neither ever changes.
 */
public enum SlotKind {
    /** Master passphrase, with an optional key file (0 or 1 per vault). */
    MASTER(1, "master"),
    /** A passkey through the WebAuthn PRF extension (0 to 16). */
    PASSKEY(2, "passkey"),
    /** The recovery code (exactly 1 once recovery codes exist). */
    RECOVERY(3, "recovery"),
    /** A device key kept in the keychain of a native app (0 to 16). */
    DEVICE(4, "device");

    /** The highest code the {@code kind} column may hold (one byte in the manifest). */
    static final int MAX_CODE = 255;

    private final int code;
    private final String label;

    SlotKind(int code, String label) {
        this.code = code;
        this.label = label;
    }

    /** The value of the {@code kind} column. */
    public int code() {
        return code;
    }

    /** The name in the associated data, e.g. {@code "master"}. */
    public String label() {
        return label;
    }

    /** The kind with this code; empty for a code this version does not know (a newer kind). */
    public static Optional<SlotKind> of(int code) {
        for (SlotKind kind : values()) {
            if (kind.code == code) {
                return Optional.of(kind);
            }
        }
        return Optional.empty();
    }
}
