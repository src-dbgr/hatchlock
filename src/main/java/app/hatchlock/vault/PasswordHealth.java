package app.hatchlock.vault;

import java.util.List;
import java.util.UUID;

/**
 * The password report (DESIGN.md 9.16): the login passwords outside the trash that are weak, used by more than
 * one entry, or (when a Pwned Passwords file was given) known from leaks. Computed in memory when asked for; nothing of it is stored, and no password or hash of one leaves
 * the vault.
 *
 * @param checked       how many passwords were checked
 * @param issues        the entries with a leaked, weak or reused password: leaked first, then weakest first,
 *                      then by title
 * @param skipped       titles of entries whose password could not be opened (a damaged record)
 * @param breachChecked whether the passwords were also looked up in a Pwned Passwords file
 */
public record PasswordHealth(int checked, List<Issue> issues, List<String> skipped, boolean breachChecked) {

    public PasswordHealth {
        issues = List.copyOf(issues);
        skipped = List.copyOf(skipped);
    }

    /**
     * An entry with a leaked, weak or reused password.
     *
     * @param generated  whether the password is derived from a token (its strength is then exact)
     * @param bits       the strength in bits, rounded down: exact for a generated password, estimated otherwise
     * @param weak       below {@link app.hatchlock.health.StrengthEstimate#WEAK_BELOW_BITS}
     * @param reuseGroup 0 if no other entry has the same password; otherwise the same number for all entries
     *                   that share it (1, 2, … in the order of the report)
     * @param reuseCount how many entries share it (1 if none)
     * @param breached   how often the password appears in the Pwned Passwords file; 0 if not, or not checked
     */
    public record Issue(UUID id, String title, String username, boolean generated, int bits, boolean weak,
                        int reuseGroup, int reuseCount, long breached) {
    }
}
