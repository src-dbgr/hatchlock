package app.hatchlock.importer;

import app.hatchlock.message.Notice;
import app.hatchlock.token.Token;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ImportDuplicates;
import app.hatchlock.vault.ImportItem;
import app.hatchlock.vault.ImportOutcome;
import app.hatchlock.vault.VaultService;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * What a CSV import would do to a vault: the preview that the web API and the command line
 * show, and the one way to carry it out ({@link #importInto}). Created by
 * {@link CsvImport#plan}; owns the parsed logins, so use it with try-with-resources:
 * {@link #close()} wipes every password.
 * <p>
 * A login is a <b>duplicate</b> if the vault already has an entry for the same account
 * ({@link ImportDuplicates}: same site and username, or same username and the host of its URL
 * is an existing entry's site or URL host). Only existing entries count; two equal rows of the
 * same file are both imported.
 */
public final class ImportPlan implements ImportPreview {

    private final ImportResult result;
    private final DuplicateMode mode;
    private final boolean[] duplicate;
    private final int duplicates;

    private ImportPlan(ImportResult result, DuplicateMode mode, boolean[] duplicate, int duplicates) {
        this.result = result;
        this.mode = mode;
        this.duplicate = duplicate;
        this.duplicates = duplicates;
    }

    /**
     * @param result   the parsed export; the plan takes ownership and closes it
     * @param existing the entries already in the vault
     */
    static ImportPlan of(ImportResult result, List<Entry> existing, DuplicateMode mode) {
        Objects.requireNonNull(mode, "mode");
        ImportDuplicates accounts = ImportDuplicates.of(existing.stream().map(Entry::draft).toList());
        List<ImportedLogin> logins = result.logins();
        boolean[] duplicate = new boolean[logins.size()];
        int count = 0;
        for (int i = 0; i < logins.size(); i++) {
            ImportedLogin login = logins.get(i);
            duplicate[i] = accounts.matches(new EntryDraft(login.site(), login.url(), login.username(), login.notes()));
            if (duplicate[i]) {
                count++;
            }
        }
        return new ImportPlan(result, mode, duplicate, count);
    }

    /** Detected format, e.g. {@code "Bitwarden"}. */
    public String format() {
        return result.format();
    }

    public DuplicateMode mode() {
        return mode;
    }

    /** Logins in the file (duplicates included, skipped rows not). */
    public int count() {
        return duplicate.length;
    }

    /** Logins for an account the vault has already. */
    public int duplicates() {
        return duplicates;
    }

    /** Rows of the file that are not logins, have no password or are archived. */
    public int skipped() {
        return result.skipped();
    }

    /** Per-line notes (skipped rows, truncated fields); never containing a value. */
    public List<Notice> warnings() {
        return result.warnings();
    }

    @Override
    public List<NotImported> notImported() {
        return result.notImported();
    }

    /** The logins, in file order; their passwords stay owned by the plan. */
    public List<ImportedLogin> logins() {
        return result.logins();
    }

    /** A login of the file as the preview shows it: always of the kind {@code login}. */
    @Override
    public Item item(int index) {
        ImportedLogin login = result.logins().get(index);
        return new Item("login", login.site(), login.username(), login.url());
    }

    @Override
    public boolean isDuplicate(int index) {
        return duplicate[index];
    }

    /** Number of entries {@link #importInto} creates (unless the vault changes meanwhile). */
    public int toImport() {
        return mode == DuplicateMode.ADD ? count() : count() - duplicates;
    }

    /**
     * Imports the logins into the vault: one {@link VaultService#importAll} call, i.e. one
     * transaction - all entries or none. The vault decides about duplicates again in that
     * transaction, so the report is exact even if the vault changed after the preview. Every
     * password copy made for the vault is wiped afterwards.
     *
     * @throws IllegalArgumentException naming the item (position and line) that the vault refused
     */
    public ImportReport importInto(VaultService vault) {
        List<ImportItem> items = new ArrayList<>(count());
        try {
            for (ImportedLogin login : result.logins()) {
                char[] password = Arrays.copyOf(login.password(), login.password().length);
                if (login.hasMore()) {
                    items.add(item(login.site(), login.url(), login.username(), login.notes(), password, login.token(),
                            login.totp() == null ? null : Arrays.copyOf(login.totp(), login.totp().length),
                            login.tags(), login.favorite(), login.reprompt(), login.line()));
                    continue;
                }
                EntryDraft draft = new EntryDraft(login.site(), login.url(), login.username(), login.notes());
                items.add(new ImportItem(draft, password, login.line(), login.token()));
            }
            ImportOutcome outcome = items.isEmpty() ? new ImportOutcome(List.of(), 0) : vault.importAll(items, mode);
            int generated = (int) outcome.imported().stream().filter(entry -> entry.kind() == Entry.Kind.GENERATED).count();
            return new ImportReport(outcome.imported().size(), outcome.duplicatesSkipped(), skipped(), warnings(), generated);
        } finally {
            items.forEach(ImportItem::close);
        }
    }

    /**
     * A login with what an {@link EntryDraft} does not hold as a full import item: the login with its tags and
     * flags, and its one-time code as a TOTP field. Takes ownership of {@code password} and {@code totp}.
     *
     * @param totp the one-time code, null if none
     */
    static ImportItem item(String site, String url, String username, String notes, char[] password, Token token,
                           char[] totp, List<String> tags, boolean favorite, boolean reprompt, int line) {
        EntryContent content = new EntryContent(EntryContent.LOGIN, site, username, url.isEmpty() ? List.of() : List.of(url),
                notes, tags, favorite, null, reprompt);
        List<FieldDraft> fields = totp == null ? List.of() : List.of(FieldDraft.totp(BitwardenJson.TOTP_LABEL, "", totp));
        return ImportItem.entry(content, password, token, List.of(), fields, line);
    }

    /** Wipes every password of the parsed file. */
    @Override
    public void close() {
        result.close();
    }
}
