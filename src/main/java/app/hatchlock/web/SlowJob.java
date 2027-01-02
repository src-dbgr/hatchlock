package app.hatchlock.web;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Something that reads a sync folder, as a join of a synced vault ({@link app.hatchlock.vault.SwitchableVault#join}), on a thread of its
 * own: its folder may never answer, and a request must not wait for that. Whoever has the job can ask for what became of it.
 */
final class SlowJob<T> {

    /** What it does. */
    interface Work<T> {
        T run() throws Exception;
    }

    private final CountDownLatch ended = new CountDownLatch(1);
    private final LongSupplier locks;
    /** Written before {@link #ended}. */
    private T result;
    private Throwable failure;
    /** When the user asked for it. */
    private final long locksBefore;

    private SlowJob(LongSupplier locks, long locksBefore) {
        this.locks = locks;
        this.locksBefore = locksBefore;
    }

    /**
     * @param name        of its thread
     * @param wipe        wipes its secrets; runs once, when it has ended or could not start
     * @param locks       how often the app was locked
     * @param locksBefore the same when the user asked for it
     */
    static <T> SlowJob<T> start(String name, Work<T> work, Runnable wipe, LongSupplier locks, long locksBefore) {
        SlowJob<T> job = new SlowJob<>(locks, locksBefore);
        boolean started = false;
        try {
            Thread.ofPlatform().daemon().name(name).start(() -> job.run(work, wipe));
            started = true;
        } finally {
            if (!started) {
                wipe.run();
            }
        }
        return job;
    }

    private void run(Work<T> work, Runnable wipe) {
        try {
            result = work.run();
        } catch (Throwable e) {
            failure = e;
        } finally {
            try {
                wipe.run();
            } finally {
                ended.countDown();
            }
        }
    }

    boolean isRunning() {
        return ended.getCount() > 0;
    }

    /** @param counts whether what it threw is a failure at all */
    boolean hasFailed(java.util.function.Predicate<Throwable> counts) {
        return !isRunning() && failure != null && counts.test(failure);
    }

    /** Whether the app was locked since the user asked: an outcome that names computers of the vault is not told any more. */
    boolean isLockedSince() {
        return locks.getAsLong() != locksBefore;
    }

    /**
     * What became of it, or null if it still runs after this time.
     *
     * @throws Exception what it threw, at every call; an {@link ExecutionException} for an {@link Error}
     */
    T outcome(Duration longest) throws Exception {
        try {
            if (!ended.await(longest.toMillis(), TimeUnit.MILLISECONDS)) {
                return null;
            }
        } catch (InterruptedException e) { // the server stops
            Thread.currentThread().interrupt();
            return null;
        }
        switch (failure) {
            case null -> {
                return result;
            }
            case Exception e -> throw e;
            default -> throw new ExecutionException(failure);
        }
    }
}
