package com.sam.key.importer;

import com.sam.key.vault.Entry;
import com.sam.key.vault.EntryDraft;
import com.sam.key.vault.ImportItem;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * What a CSV import would do to a vault, shared by the web API and the command line.
 * <p>
 * A login is a <b>duplicate</b> if the vault already has an entry with the same site and
 * username, compared case-insensitively. Only existing entries count; two equal rows of
 * the same file are both imported.
 */
public final class ImportPlan {

    /** How duplicates are treated. */
    public enum Duplicates {
        /** duplicates are not imported (default) */
        SKIP,
        /** duplicates are imported as additional entries */
        ADD;

        /**
         * @throws IllegalArgumentException for anything but "skip" and "add"
         */
        public static Duplicates parse(String value) {
            return switch (value) {
                case "skip" -> SKIP;
                case "add" -> ADD;
                default -> throw new IllegalArgumentException("Duplicates must be skip or add");
            };
        }
    }

    private final ImportResult result;
    private final boolean[] duplicate;
    private final int duplicates;

    private ImportPlan(ImportResult result, boolean[] duplicate, int duplicates) {
        this.result = result;
        this.duplicate = duplicate;
        this.duplicates = duplicates;
    }

    /**
     * @param result   the parsed export; still owned (and closed) by the caller
     * @param existing the entries already in the vault
     */
    public static ImportPlan of(ImportResult result, List<Entry> existing) {
        Set<String> keys = new HashSet<>();
        for (Entry entry : existing) {
            keys.add(key(entry.draft().site(), entry.draft().username()));
        }
        List<ImportedLogin> logins = result.logins();
        boolean[] duplicate = new boolean[logins.size()];
        int count = 0;
        for (int i = 0; i < logins.size(); i++) {
            ImportedLogin login = logins.get(i);
            duplicate[i] = keys.contains(key(login.site(), login.username()));
            if (duplicate[i]) {
                count++;
            }
        }
        return new ImportPlan(result, duplicate, count);
    }

    private static String key(String site, String username) {
        return site.strip().toLowerCase(Locale.ROOT) + '\0' + username.strip().toLowerCase(Locale.ROOT);
    }

    public String format() {
        return result.format();
    }

    /** Logins in the file (duplicates included, skipped rows not). */
    public int count() {
        return duplicate.length;
    }

    public int duplicates() {
        return duplicates;
    }

    /** Rows of the file that are not logins or have no password. */
    public int skipped() {
        return result.skipped();
    }

    public List<String> warnings() {
        return result.warnings();
    }

    public List<ImportedLogin> logins() {
        return result.logins();
    }

    public boolean isDuplicate(int index) {
        return duplicate[index];
    }

    /** Number of entries {@link #items} creates. */
    public int toImport(Duplicates mode) {
        return mode == Duplicates.ADD ? count() : count() - duplicates;
    }

    /**
     * The items to store, each with its own copy of the password. The caller closes every
     * item (also on failure).
     */
    public List<ImportItem> items(Duplicates mode) {
        List<ImportItem> items = new ArrayList<>();
        try {
            List<ImportedLogin> logins = result.logins();
            for (int i = 0; i < logins.size(); i++) {
                if (duplicate[i] && mode == Duplicates.SKIP) {
                    continue;
                }
                ImportedLogin login = logins.get(i);
                EntryDraft draft = new EntryDraft(login.site(), login.url(), login.username(), login.notes());
                items.add(new ImportItem(draft, Arrays.copyOf(login.password(), login.password().length)));
            }
            return items;
        } catch (RuntimeException e) {
            items.forEach(ImportItem::close);
            throw e;
        }
    }
}
