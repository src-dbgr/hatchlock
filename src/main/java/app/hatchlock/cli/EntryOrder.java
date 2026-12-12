package app.hatchlock.cli;

import app.hatchlock.vault.Entry;

import java.text.Collator;
import java.time.Instant;
import java.util.Comparator;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Function;

/**
 * The orders of {@code hatch list --sort}: by name (A-Z, Z-A), by creation and by last change
 * (oldest or newest first, a leading {@code -} for the newest). There is no "last used": recording
 * every copy would write the vault each time. Favourites first is not part of an order; the
 * caller puts them in front and sorts each group.
 */
enum EntryOrder {
    NAME("name"), NAME_DESC("-name"), CREATED("created"), CREATED_DESC("-created"), CHANGED("changed"), CHANGED_DESC("-changed");

    /** The values of {@code --sort}, for messages and the help. */
    static final String VALUES = "name|-name|created|-created|changed|-changed";

    private final String option;

    EntryOrder(String option) {
        this.option = option;
    }

    static Optional<EntryOrder> parse(String value) {
        for (EntryOrder order : values()) {
            if (order.option.equals(value)) {
                return Optional.of(order);
            }
        }
        return Optional.empty();
    }

    /** This order for the language {@code locale}; ties are broken by name, then by id, so the order is stable. */
    Comparator<Entry> comparator(Locale locale) {
        Comparator<String> names = names(locale);
        Comparator<Entry> byName = Comparator.<Entry, String>comparing(e -> e.draft().site(), names)
                .thenComparing(e -> e.draft().username(), names);
        Function<Entry, Instant> created = Entry::created;
        Function<Entry, Instant> changed = Entry::updated;
        Comparator<Entry> key = switch (this) {
            case NAME -> byName;
            case NAME_DESC -> byName.reversed();
            case CREATED -> Comparator.comparing(created);
            case CREATED_DESC -> Comparator.comparing(created).reversed();
            case CHANGED -> Comparator.comparing(changed);
            case CHANGED_DESC -> Comparator.comparing(changed).reversed();
        };
        return key.thenComparing(byName).thenComparing(Entry::id);
    }

    /**
     * Names as people sort them: by the collation of {@code locale} ("Ärzte" with the A, case
     * ignored), runs of digits by their value ("Bank 2" before "Bank 10"); the exact spelling
     * only breaks ties.
     */
    static Comparator<String> names(Locale locale) {
        Collator collator = Collator.getInstance(locale);
        collator.setStrength(Collator.SECONDARY);
        Comparator<String> natural = (a, b) -> {
            int i = 0;
            int j = 0;
            while (i < a.length() && j < b.length()) {
                int endA = runEnd(a, i);
                int endB = runEnd(b, j);
                String runA = a.substring(i, endA);
                String runB = b.substring(j, endB);
                int c = isDigit(a, i) && isDigit(b, j) ? compareNumbers(runA, runB) : collator.compare(runA, runB);
                if (c != 0) {
                    return c;
                }
                i = endA;
                j = endB;
            }
            return Integer.compare(a.length() - i, b.length() - j);
        };
        return natural.thenComparing(Comparator.naturalOrder());
    }

    private static boolean isDigit(String s, int i) {
        return Character.isDigit(s.charAt(i));
    }

    /** The end of the run of digits or of non-digits that starts at {@code start}. */
    private static int runEnd(String s, int start) {
        boolean digits = isDigit(s, start);
        int end = start;
        while (end < s.length() && isDigit(s, end) == digits) {
            end++;
        }
        return end;
    }

    /** Two runs of digits by their value, however long (leading zeros ignored, fewer first on a tie). */
    private static int compareNumbers(String a, String b) {
        String x = stripZeros(a);
        String y = stripZeros(b);
        if (x.length() != y.length()) {
            return Integer.compare(x.length(), y.length());
        }
        for (int k = 0; k < x.length(); k++) {
            int c = Integer.compare(Character.digit(x.charAt(k), 10), Character.digit(y.charAt(k), 10));
            if (c != 0) {
                return c;
            }
        }
        return Integer.compare(a.length(), b.length());
    }

    private static String stripZeros(String digits) {
        int k = 0;
        while (k < digits.length() - 1 && Character.digit(digits.charAt(k), 10) == 0) {
            k++;
        }
        return digits.substring(k);
    }
}
