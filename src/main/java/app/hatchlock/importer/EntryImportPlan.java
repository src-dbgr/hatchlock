package app.hatchlock.importer;

import app.hatchlock.message.Notice;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.ImportDuplicates;
import app.hatchlock.vault.ImportItem;
import app.hatchlock.vault.ImportOutcome;
import app.hatchlock.vault.VaultService;

import java.util.List;
import java.util.Objects;

/**
 * The preview and import of a JSON export with entries of every kind ({@link BitwardenJson}). Duplicates are
 * found by the rule of the CSV import ({@link ImportDuplicates}, on the title, the first website and the
 * username) and skipped or added as {@link DuplicateMode} says, decided again in the import's transaction.
 * Owns the items: {@link #close()} wipes their passwords and hidden values.
 */
public final class EntryImportPlan implements ImportPreview {

    private final EntryImportResult result;
    private final DuplicateMode mode;
    private final boolean[] duplicate;
    private final int duplicates;

    private EntryImportPlan(EntryImportResult result, DuplicateMode mode, boolean[] duplicate, int duplicates) {
        this.result = result;
        this.mode = mode;
        this.duplicate = duplicate;
        this.duplicates = duplicates;
    }

    /**
     * @param result   the parsed export; the plan takes ownership and closes it
     * @param existing the entries already in the vault
     */
    public static EntryImportPlan of(EntryImportResult result, List<Entry> existing, DuplicateMode mode) {
        Objects.requireNonNull(mode, "mode");
        ImportDuplicates accounts = ImportDuplicates.of(existing.stream().map(Entry::draft).toList());
        List<ImportItem> items = result.items();
        boolean[] duplicate = new boolean[items.size()];
        int count = 0;
        for (int i = 0; i < items.size(); i++) {
            duplicate[i] = accounts.matches(items.get(i).draft());
            if (duplicate[i]) {
                count++;
            }
        }
        return new EntryImportPlan(result, mode, duplicate, count);
    }

    @Override
    public String format() {
        return result.format();
    }

    @Override
    public DuplicateMode mode() {
        return mode;
    }

    @Override
    public int count() {
        return duplicate.length;
    }

    @Override
    public int duplicates() {
        return duplicates;
    }

    @Override
    public int skipped() {
        return result.skipped();
    }

    @Override
    public List<Notice> warnings() {
        return result.warnings();
    }

    @Override
    public List<NotImported> notImported() {
        return result.notImported();
    }

    /** The items, in file order; their secrets stay owned by the plan. */
    public List<ImportItem> items() {
        return result.items();
    }

    @Override
    public Item item(int index) {
        ImportItem item = result.items().get(index);
        return new Item(item.content().kind(), item.draft().site(), item.content().username(), item.draft().url());
    }

    @Override
    public boolean isDuplicate(int index) {
        return duplicate[index];
    }

    /**
     * Imports the items: one {@link VaultService#importAll} call, one transaction. The items stay owned by
     * the plan (the vault copies what it seals).
     */
    @Override
    public ImportReport importInto(VaultService vault) {
        List<ImportItem> items = result.items();
        ImportOutcome outcome = items.isEmpty() ? new ImportOutcome(List.of(), 0) : vault.importAll(items, mode);
        int generated = (int) outcome.imported().stream().filter(entry -> entry.kind() == Entry.Kind.GENERATED).count();
        return new ImportReport(outcome.imported().size(), outcome.duplicatesSkipped(), skipped(), warnings(), generated);
    }

    @Override
    public void close() {
        result.close();
    }
}
