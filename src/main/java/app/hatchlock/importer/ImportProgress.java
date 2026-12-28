package app.hatchlock.importer;

import app.hatchlock.crypto.ForeignKdf;

/**
 * The progress of an import that takes long (a KeePass database: its key derivation may take ten seconds or more,
 * docs/concepts/kdbx-import.md 7.2), and its cancel flag. The reader reports the phase and the estimated time of
 * the key derivation; the web app and the command line show it; a cancel is seen by the reader at its next check
 * ({@link #check()}), which throws {@link ForeignKdf.Cancelled}. Thread-safe.
 */
public final class ImportProgress {

    /** What the import is doing. */
    public enum Phase {
        /** waiting until the import before it (a cancelled one finishing its key derivation) has ended */
        WAITING,
        /** reading the file's header */
        STARTING,
        /** deriving the key: {@link #estimateMillis()} says for about how long */
        KEY,
        /** decrypting and reading the entries */
        READING
    }

    private volatile boolean cancelled;
    private volatile Phase phase = Phase.STARTING;
    private volatile long estimateMillis;
    private volatile long phaseStart = System.nanoTime();
    private volatile Runnable listener = () -> { };

    /** A progress nobody watches and nobody cancels. */
    public static ImportProgress none() {
        return new ImportProgress();
    }

    /** Asks the import to stop: it stops at its next check and keeps nothing. */
    public void cancel() {
        cancelled = true;
    }

    public boolean cancelled() {
        return cancelled;
    }

    public Phase phase() {
        return phase;
    }

    /** The estimated time of the key derivation, in milliseconds (0 before it starts). */
    public long estimateMillis() {
        return estimateMillis;
    }

    /** Milliseconds since the current phase began. */
    public long elapsedMillis() {
        return (System.nanoTime() - phaseStart) / 1_000_000;
    }

    /** Called on every change of phase (the command line prints it). */
    public void onChange(Runnable listener) {
        this.listener = listener;
    }

    /** The import waits for its turn. */
    public void waiting() {
        phaseStart = System.nanoTime();
        phase = Phase.WAITING;
    }

    /** The import has begun. */
    public void started() {
        phaseStart = System.nanoTime();
        phase = Phase.STARTING;
    }

    void key(long estimate) {
        estimateMillis = estimate;
        phaseStart = System.nanoTime();
        phase = Phase.KEY;
        listener.run();
    }

    void reading() {
        phaseStart = System.nanoTime();
        phase = Phase.READING;
        listener.run();
    }

    /** @throws ForeignKdf.Cancelled if the import was cancelled */
    void check() {
        if (cancelled) {
            throw new ForeignKdf.Cancelled();
        }
    }
}
