package app.hatchlock.importer;

import app.hatchlock.message.Notice;
import app.hatchlock.vault.ImportItem;

import java.util.List;

/**
 * Outcome of reading an export with entries of every kind ({@link BitwardenJson}). Use with
 * try-with-resources: {@link #close()} wipes every password, previous password and hidden value.
 *
 * @param format   detected format, e.g. {@code "Bitwarden JSON"}
 * @param items    importable entries in file order
 * @param warnings notes naming the item by position and title (skipped items, values left out or changed);
 *                 never containing a value
 * @param skipped  number of items that are not imported
 * @param notImported what the file holds that is not taken over, per kind of data (never a value)
 */
public record EntryImportResult(String format, List<ImportItem> items, List<Notice> warnings, int skipped,
                                List<NotImported> notImported) implements AutoCloseable {

    public EntryImportResult {
        items = List.copyOf(items);
        warnings = List.copyOf(warnings);
        notImported = List.copyOf(notImported);
    }

    public EntryImportResult(String format, List<ImportItem> items, List<Notice> warnings, int skipped) {
        this(format, items, warnings, skipped, List.of());
    }

    @Override
    public void close() {
        items.forEach(ImportItem::close);
    }
}
