package app.hatchlock.vault;

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

/**
 * The duplicate rule of an import: an imported login is for an account the vault has already
 * if an existing entry has
 * <ul>
 *   <li>the same site and username ({@link AccountKey}: trimmed, case-insensitive), or</li>
 *   <li>the same username, and the host of the login's URL equals the entry's site or the host
 *       of its URL (case-insensitive, without a leading {@code www.}).</li>
 * </ul>
 * The second rule catches the same login under another name, e.g. an entry "GitHub" with the
 * URL https://github.com and an imported "github.com" whose URL is https://www.github.com/login.
 * Used for the preview ({@code ImportPlan}) and again in the import transaction
 * ({@link VaultService#importAll}), so both always agree.
 */
public final class ImportDuplicates {

    private final Set<AccountKey> accounts = new HashSet<>();
    /** host (site or URL host of an entry) and username */
    private final Set<AccountKey> hostAccounts = new HashSet<>();

    private ImportDuplicates() {
    }

    public static ImportDuplicates of(Collection<EntryDraft> existing) {
        ImportDuplicates duplicates = new ImportDuplicates();
        for (EntryDraft draft : existing) {
            duplicates.accounts.add(AccountKey.of(draft));
            duplicates.hostAccounts.add(AccountKey.of(Hosts.siteOf(draft.site()), draft.username()));
            String urlHost = Hosts.siteOf(draft.url());
            if (!urlHost.isEmpty()) {
                duplicates.hostAccounts.add(AccountKey.of(urlHost, draft.username()));
            }
        }
        return duplicates;
    }

    /** Whether an entry with these fields would be a duplicate of an existing one. */
    public boolean matches(EntryDraft imported) {
        if (accounts.contains(AccountKey.of(imported))) {
            return true;
        }
        String host = Hosts.siteOf(imported.url());
        return !host.isEmpty() && hostAccounts.contains(AccountKey.of(host, imported.username()));
    }
}
