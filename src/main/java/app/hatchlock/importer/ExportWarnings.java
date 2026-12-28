package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryExport;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Warnings that every export writes the same way, whatever its format, and the bound of what a client is sent. */
public final class ExportWarnings {

    /** At most this many warnings are sent to a client (HTTP headers), then one {@link Code#EXPORT_MORE_WARNINGS}. */
    public static final int MAX_SENT = 20;
    /** At most this many characters of the labels of one warning about fields of a newer version. */
    static final int MAX_LABELS = 120;

    private ExportWarnings() {
    }

    /**
     * Adds one warning ({@link Code#EXPORT_FIELD_OF_NEWER_VERSION}) for an entry that has fields of a kind of a later
     * version: the export leaves out their values, which only that version can interpret. Names the entry, the number
     * of such fields and their labels (shortened).
     */
    public static void newerFields(Entry entry, EntryExport export, List<Notice> warnings) {
        int count = export.newer().size();
        if (count == 0) {
            return;
        }
        String title = BitwardenJson.shown(entry.draft().site(), 60);
        List<String> quoted = new ArrayList<>(count);
        export.newer().forEach(label -> quoted.add("\"" + BitwardenJson.shown(label, 60) + "\""));
        String labels = BitwardenJson.shown(String.join(", ", quoted), MAX_LABELS);
        String message = count == 1
                ? title + ": 1 field of a newer Hatchlock version is not exported (" + labels
                  + "). Open the vault with that version to export it."
                : title + ": " + count + " fields of a newer Hatchlock version are not exported (" + labels
                  + "). Open the vault with that version to export them.";
        warnings.add(Notice.of(Code.EXPORT_FIELD_OF_NEWER_VERSION, message,
                Map.of("title", title, "count", count, "labels", labels)));
    }

    /**
     * The warnings to send to a client: all of them if there are at most {@link #MAX_SENT}, else the first
     * {@link #MAX_SENT} and one {@link Code#EXPORT_MORE_WARNINGS} with the number left out and the total, so that
     * the headers of an export stay small whatever the vault holds.
     */
    public static List<Notice> capped(List<Notice> warnings) {
        if (warnings.size() <= MAX_SENT) {
            return List.copyOf(warnings);
        }
        int more = warnings.size() - MAX_SENT;
        List<Notice> sent = new ArrayList<>(warnings.subList(0, MAX_SENT));
        String text = (more == 1 ? "1 more warning" : more + " more warnings") + " (" + warnings.size()
                + " in all); the command line export (hatch export) shows them all.";
        sent.add(Notice.of(Code.EXPORT_MORE_WARNINGS, text,
                Map.of("count", more, "total", warnings.size())));
        return sent;
    }
}
