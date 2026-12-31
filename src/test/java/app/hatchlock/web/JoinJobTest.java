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
class JoinJobTest {

    private static final Duration LONG = Duration.ofSeconds(20);
    private final AtomicInteger wiped = new AtomicInteger();
    private final AtomicLong locks = new AtomicLong();

    @Test
    void aFolderThatHangsKeepsNoRequestAndItsOutcomeIsToldLater() throws Exception {
        CountDownLatch folder = new CountDownLatch(1);
        Joined joined = new Joined("Mac", "2026-12-31T10:00:00Z", false);
        JoinJob job = JoinJob.start(() -> {
            folder.await();
            return joined;
        }, wiped::incrementAndGet, locks::get);
        assertNull(job.outcome(Duration.ofMillis(20)));
        assertTrue(job.isRunning());
        assertEquals(0, wiped.get(), "the join still needs them");
        folder.countDown();
        assertSame(joined, job.outcome(LONG));
        assertSame(joined, job.outcome(Duration.ZERO), "as often as someone asks");
        assertFalse(job.isRunning());
        assertEquals(1, wiped.get());
        assertFalse(job.isOver());
        locks.incrementAndGet();
        assertTrue(job.isOver());
    }

    @Test
    void whateverFailsIsToldAndTheSecretsAreWiped() {
        JoinJob wrong = JoinJob.start(() -> {
            throw new WrongMasterException();
        }, wiped::incrementAndGet, locks::get);
        assertThrows(WrongMasterException.class, () -> wrong.outcome(LONG));
        assertThrows(WrongMasterException.class, () -> wrong.outcome(LONG));
        JoinJob full = JoinJob.start(() -> {
            throw new OutOfMemoryError("full");
        }, wiped::incrementAndGet, locks::get);
        assertThrows(ExecutionException.class, () -> full.outcome(LONG));
        assertEquals(2, wiped.get());
    }
}
