package app.hatchlock.vault;

/**
 * A finding of the password report ({@link PasswordHealth}) as the browser bridge shows it beside a login
 * (DESIGN.md 9.18): a flag only, never the password, a hash of it, its strength in bits or how many other entries
 * share it. The order of the constants is the order of the flags in a {@code candidates} answer.
 */
public enum HealthFlag {
    /** the strength is below {@link app.hatchlock.health.StrengthEstimate#WEAK_BELOW_BITS} */
    WEAK("weak"),
    /** another login outside the trash has the same password */
    REUSED("reused"),
    /** set more than {@link PasswordHealth#OLD_AFTER} ago */
    OLD("old"),
    /** found in the Pwned Passwords file of the last check with one, in this unlock, and not changed since */
    BREACHED("breached");

    private final String wire;

    HealthFlag(String wire) {
        this.wire = wire;
    }

    /** The name in the bridge's answers. */
    public String wire() {
        return wire;
    }

    /** The bit of this flag in {@link VaultService#bridgeHealth}'s mask. */
    public int bit() {
        return 1 << ordinal();
    }
}
