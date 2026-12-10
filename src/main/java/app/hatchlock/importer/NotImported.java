package app.hatchlock.importer;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * One kind of data of an import file that the import does not take over, and in how many rows (CSV) or items
 * (JSON) it is: the summary of the preview, e.g. {@code "Custom fields (column fields)", 5, "row"}. Only rows or
 * items that hold such a value count. {@code what} names the data and, for a CSV file, its column by the header
 * (a header name is not secret); it never contains a value of the file.
 *
 * @param what  what is not taken over
 * @param count rows or items affected, at least 1
 * @param unit  {@link #ROW} for a CSV file, {@link #ITEM} for a JSON file
 */
public record NotImported(String what, int count, String unit) {

    public static final String ROW = "row";
    public static final String ITEM = "item";

    public NotImported {
        Objects.requireNonNull(what, "what");
        Objects.requireNonNull(unit, "unit");
    }

    /** The summary as one line, e.g. {@code "Custom fields (column fields): 5 rows"}. */
    @Override
    public String toString() {
        return what + ": " + count + " " + unit + (count == 1 ? "" : "s");
    }

    /** Counts rows or items per kind of data, in the order the kinds first occur. */
    static final class Counter {
        private final Map<String, Integer> counts = new LinkedHashMap<>();

        /** One more row or item for each of {@code whats} (the caller passes each kind once per row or item). */
        void addAll(Collection<String> whats) {
            for (String what : whats) {
                add(what, 1);
            }
        }

        /** The counts of {@code other} added to these (its kinds after these kinds). */
        void addAll(Counter other) {
            other.counts.forEach((what, count) -> {
                declare(what);
                add(what, count);
            });
        }

        void add(String what) {
            add(what, 1);
        }

        void add(String what, int count) {
            if (count > 0) {
                counts.merge(what, count, Integer::sum);
            }
        }

        /** Fixes the place of a kind in the list without counting it (it is listed only once counted). */
        void declare(String what) {
            counts.putIfAbsent(what, 0);
        }

        /** The kinds counted at least once, in order. */
        List<NotImported> list(String unit) {
            List<NotImported> list = new ArrayList<>(counts.size());
            counts.forEach((what, count) -> {
                if (count > 0) {
                    list.add(new NotImported(what, count, unit));
                }
            });
            return List.copyOf(list);
        }
    }
}
