package app.hatchlock.vault;

import java.util.function.LongSupplier;

/**
 * The heap check before moving an attachment through the app (docs/concepts/entry-model-2.md, 7.4;
 * DESIGN.md 10). Under the Epsilon GC nothing is ever freed, and moving a file costs about
 * {@link #COST_FACTOR} times its size (the rows from SQLite, the plaintext, the HTTP buffers). An
 * upload, a download or an import with attachments is refused if the used heap plus that cost would
 * pass {@link #LIMIT_PERCENT} % of the maximum heap: below the 85 % at which the web app stops.
 */
public final class HeapCheck {

    /** Share of the maximum heap that a transfer may not pass, in percent. */
    public static final int LIMIT_PERCENT = 80;
    /** Estimated cost of moving a file through the app, as a multiple of its size. */
    public static final int COST_FACTOR = 4;

    private static final LongSupplier USED = () -> {
        Runtime runtime = Runtime.getRuntime();
        return runtime.totalMemory() - runtime.freeMemory();
    };
    private static final LongSupplier MAX = () -> Runtime.getRuntime().maxMemory();

    private static volatile LongSupplier used = USED;
    private static volatile LongSupplier max = MAX;

    private HeapCheck() {
    }

    /**
     * Refuses a transfer of {@code bytes} bytes if the used heap plus {@link #COST_FACTOR} times that
     * would pass {@link #LIMIT_PERCENT} % of the maximum heap.
     *
     * @throws Refused if it would
     */
    public static void require(long bytes) {
        if (bytes < 0) {
            throw new IllegalArgumentException("bytes");
        }
        LongSupplier usedProbe = used;
        if (beyond(usedProbe, max, bytes) && usedProbe == USED) {
            // Under the Epsilon GC of the app this changes nothing (it never collects). A JVM with another
            // collector (tests, a development run) counts garbage as used until it collects: measure again.
            System.gc();
        }
        if (beyond(usedProbe, max, bytes)) {
            throw new Refused();
        }
    }

    private static boolean beyond(LongSupplier usedBytes, LongSupplier maxBytes, long bytes) {
        long maximum = maxBytes.getAsLong();
        long after = usedBytes.getAsLong() + COST_FACTOR * bytes;
        return maximum <= 0 || after < 0 || after > maximum / 5 * 4 + maximum % 5 * 4 / 5; // 80 %, in integers
    }

    /** How much of the maximum heap is used, in percent. */
    static int usedPercent() {
        long maximum = max.getAsLong();
        return maximum <= 0 ? 100 : (int) Math.min(100, used.getAsLong() / Math.max(1, maximum / 100));
    }

    /** Tests only: replaces the probes of used and maximum heap until {@link #resetForTest()}. */
    public static void setForTest(LongSupplier usedBytes, LongSupplier maxBytes) {
        used = usedBytes;
        max = maxBytes;
    }

    /** Tests only: the probes of the running JVM again. */
    public static void resetForTest() {
        used = USED;
        max = MAX;
    }

    /** The heap check refused a transfer; nothing was read or written. */
    public static final class Refused extends RuntimeException {

        Refused() {
            super("Hatchlock has too little free memory for this file right now (it would pass "
                    + LIMIT_PERCENT + " % of its memory). Nothing was changed. Restart Hatchlock and try"
                    + " again.");
        }
    }
}
