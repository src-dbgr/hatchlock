package app.hatchlock.web;

import app.hatchlock.vault.SwitchableVault.Joined;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * One join of a synced vault ({@link app.hatchlock.vault.SwitchableVault#join}) on a thread of its own: its folder may never
 * answer, and a request must not wait for that. Whoever has the job can ask for what became of it.
 */
final class JoinJob {

    /** The join itself. */
    interface Join {
        Joined run() throws Exception;
    }

    private final CountDownLatch ended = new CountDownLatch(1);
    private final LongSupplier locks;
    /** Written before {@link #ended}. */
    private Joined joined;
    private Throwable failure;
    /** When the user asked for it. */
    private final long locksBefore;

    private JoinJob(LongSupplier locks, long locksBefore) {
        this.locks = locks;
        this.locksBefore = locksBefore;
    }

    /**
     * @param wipe  wipes the secrets of the join; runs once, when it has ended or could not start
     * @param locks       how often the app was locked
     * @param locksBefore the same when the user asked for the join
     */
    static JoinJob start(Join join, Runnable wipe, LongSupplier locks, long locksBefore) {
        JoinJob job = new JoinJob(locks, locksBefore);
        boolean started = false;
        try {
            Thread.ofPlatform().daemon().name("hatchlock-join").start(() -> job.run(join, wipe));
            started = true;
        } finally {
            if (!started) {
                wipe.run();
            }
        }
        return job;
    }

    private void run(Join join, Runnable wipe) {
        try {
            joined = join.run();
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

    /** Whether the app was locked since the user asked: an outcome that names computers of the vault is not told any more. */
    boolean isLockedSince() {
        return locks.getAsLong() != locksBefore;
    }

    /**
     * What became of it, or null if it still runs after this time.
     *
     * @throws Exception what the join threw, at every call; an {@link ExecutionException} for an {@link Error}
     */
    Joined outcome(Duration longest) throws Exception {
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
                return joined;
            }
            case Exception e -> throw e;
            default -> throw new ExecutionException(failure);
        }
    }
}
