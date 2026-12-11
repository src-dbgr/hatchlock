package app.hatchlock.importer;

import app.hatchlock.message.Notice;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.VaultService;

import java.util.List;

/**
 * What an import would do to a vault, whatever the file: a CSV export ({@link ImportPlan}) or a JSON export
 * with entries of every kind ({@link EntryImportPlan}). The web API and the command line show it and carry it
 * out with {@link #importInto}. Owns the parsed values: {@link #close()} wipes them.
 */
public interface ImportPreview extends AutoCloseable {

    /** One entry of the preview, without any secret value. */
    record Item(String kind, String title, String username, String url) {
    }

    /** Detected format, e.g. {@code "Bitwarden"} or {@code "Bitwarden JSON"}. */
    String format();

    app.hatchlock.vault.DuplicateMode mode();

    /** Entries in the file (duplicates included, skipped ones not). */
    int count();

    /** Entries for an account the vault has already. */
    int duplicates();

    /** Rows or items of the file that are not imported. */
    int skipped();

    /** Notes on skipped rows and changed values; never containing a value. */
    List<Notice> warnings();

    /**
     * What the file holds that the import does not take over, per kind of data with the number of rows or items
     * that hold it (skipped item types, columns or values the vault does not keep); never containing a value.
     */
    List<NotImported> notImported();

    Item item(int index);

    boolean isDuplicate(int index);

    /** Number of entries {@link #importInto} creates (unless the vault changes meanwhile). */
    default int toImport() {
        return mode() == DuplicateMode.ADD ? count() : count() - duplicates();
    }

    /** Imports in one transaction ({@link VaultService#importAll}). */
    ImportReport importInto(VaultService vault);

    @Override
    void close();
}
