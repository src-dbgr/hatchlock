package app.hatchlock.vault;

import java.util.List;
import java.util.UUID;

/**
 * The password report (DESIGN.md 9.16): the login passwords outside the trash that are weak, used by more than
 * one entry, (when a Pwned Passwords file was given) known from leaks, or not changed for over a year; and logins that are possibly duplicates of each other. Computed in memory when asked for; nothing of it is stored, and no password or hash of one leaves
 * the vault.
 *
 * @param checked       how many passwords were checked
 * @param issues        the entries with a leaked, weak, reused or old password: leaked first, then weakest first,
 *                      then by title
 * @param skipped       titles of entries whose password could not be opened (a damaged record)
 * @param breachChecked whether the passwords were also looked up in a Pwned Passwords file
 * @param duplicates    groups of logins outside the trash that are possibly for the same account, ordered by
 *                      site (the alphabetically first title of a group)
 */
public record PasswordHealth(int checked, List<Issue> issues, List<String> skipped, boolean breachChecked,
                             List<Duplicate> duplicates) {

    public PasswordHealth {
        issues = List.copyOf(issues);
        skipped = List.copyOf(skipped);
        duplicates = List.copyOf(duplicates);
    }

    /**
     * Logins that are possibly for the same account: the same site and username, or the same username and the
     * host of one's URL equal to the other's site or URL host.
     *
     * @param entries      two or more, the most recently changed first
     * @param samePassword whether all of them have a password and it is the same (compared in memory; neither the
     *                     password nor a hash of it is part of the report)
     */
    public record Duplicate(List<Member> entries, boolean samePassword) {

        public Duplicate {
            entries = List.copyOf(entries);
        }
    }

    /** An entry of a {@link Duplicate} group: what tells it apart from the others. */
    public record Member(UUID id, String title, String username, String url, Entry.Kind kind,
                         java.time.Instant updated) {
    }

    /**
     * An entry with a leaked, weak, reused or old password.
     *
     * @param generated  whether the password is derived from a token (its strength is then exact)
     * @param bits       the strength in bits, rounded down: exact for a generated password, estimated otherwise
     * @param weak       below {@link app.hatchlock.health.StrengthEstimate#WEAK_BELOW_BITS}
     * @param reuseGroup 0 if no other entry has the same password; otherwise the same number for all entries
     *                   that share it (1, 2, … in the order of the report)
     * @param reuseCount how many entries share it (1 if none)
     * @param breached   how often the password appears in the Pwned Passwords file; 0 if not, or not checked
     * @param setAt      when the password was set; null if not known (set before Hatchlock recorded it, imported,
     *                   or changed by an older version)
     * @param old        set more than {@link #OLD_AFTER} ago
     * @param breachedEarlier found by the user's last check with a Pwned Passwords file in this unlock, and not
     *                   changed since: for a report without the file, so that it says what the browser shows
     */
    public record Issue(UUID id, String title, String username, boolean generated, int bits, boolean weak,
                        int reuseGroup, int reuseCount, long breached, java.time.Instant setAt, boolean old,
                        boolean breachedEarlier) {
    }

    /**
     * A password set longer ago than this is listed as old: not a weakness by itself (regular changes are not
     * advised), but it predates the leaks of the last year and is worth a look, most of all on sites that
     * matter.
     */
    public static final java.time.Duration OLD_AFTER = java.time.Duration.ofDays(365);
}
