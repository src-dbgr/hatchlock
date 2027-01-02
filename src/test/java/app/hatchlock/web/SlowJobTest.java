package app.hatchlock.web;

import app.hatchlock.vault.SwitchableVault.Joined;
import app.hatchlock.vault.WrongMasterException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Timeout(30)
class SlowJobTest {

    private static final Duration LONG = Duration.ofSeconds(20);
    private final AtomicInteger wiped = new AtomicInteger();
    private final AtomicLong locks = new AtomicLong();

    @Test
    void aFolderThatHangsKeepsNoRequestAndItsOutcomeIsToldLater() throws Exception {
        CountDownLatch folder = new CountDownLatch(1);
        Joined joined = new Joined("Mac", "2026-12-31T10:00:00Z", false);
        SlowJob<Joined> job = SlowJob.start("test", () -> {
            folder.await();
            return joined;
        }, wiped::incrementAndGet, locks::get, 0);
        assertNull(job.outcome(Duration.ofMillis(20)));
        assertTrue(job.isRunning());
        assertEquals(0, wiped.get(), "the join still needs them");
        folder.countDown();
        assertSame(joined, job.outcome(LONG));
        assertSame(joined, job.outcome(Duration.ZERO), "as often as someone asks");
        assertFalse(job.isRunning());
        assertEquals(1, wiped.get());
        assertFalse(job.isLockedSince());
        locks.incrementAndGet();
        assertTrue(job.isLockedSince());
    }

    @Test
    void whateverFailsIsToldAndTheSecretsAreWiped() {
        SlowJob<Joined> wrong = SlowJob.start("test", () -> {
            throw new WrongMasterException();
        }, wiped::incrementAndGet, locks::get, 0);
        assertThrows(WrongMasterException.class, () -> wrong.outcome(LONG));
        assertThrows(WrongMasterException.class, () -> wrong.outcome(LONG));
        SlowJob<Joined> full = SlowJob.start("test", () -> {
            throw new OutOfMemoryError("full");
        }, wiped::incrementAndGet, locks::get, 0);
        assertThrows(ExecutionException.class, () -> full.outcome(LONG));
        assertEquals(2, wiped.get());
    }

    /** The new vault is there already, and the lock waits for the monitor that the end of the join holds. */
    @Test
    void aLockWhileItEndsCounts() throws Exception {
        SlowJob<Joined> job = SlowJob.start("test", () -> {
            locks.incrementAndGet();
            return new Joined("Mac", null, false);
        }, wiped::incrementAndGet, locks::get, 0);
        job.outcome(LONG);
        assertTrue(job.isLockedSince());
    }
}
