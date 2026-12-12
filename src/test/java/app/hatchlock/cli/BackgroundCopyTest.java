package app.hatchlock.cli;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * How the app copies for the browser bridge ({@code copy}): the value goes onto the clipboard and is cleared after
 * 20 seconds on a background thread, unless the user copied something else meanwhile. A fake clipboard and a fake
 * wait, so nothing waits 20 seconds.
 */
class BackgroundCopyTest {

    /** A clipboard in memory; {@code replaceWith} is what the user copies during the wait. */
    private static final class FakeClipboard implements Clipboard {
        char[] content = new char[0];
        int clears;

        @Override
        public synchronized void write(char[] text) {
            content = text.clone();
        }

        @Override
        public synchronized char[] read() {
            return content.clone();
        }

        @Override
        public synchronized void clear() {
            clears++;
            Arrays.fill(content, '\0');
            content = new char[0];
        }

        synchronized String text() {
            return new String(content);
        }
    }

    /** Records the waits and lets the test decide when one is over. */
    private static final class FakeSleeper implements ClipboardCopy.Sleeper {
        final List<Duration> waits = new ArrayList<>();
        final CountDownLatch waiting = new CountDownLatch(1);
        final CountDownLatch over = new CountDownLatch(1);

        @Override
        public void sleep(Duration delay) throws InterruptedException {
            synchronized (waits) {
                waits.add(delay);
            }
            waiting.countDown();
            assertTrue(over.await(10, TimeUnit.SECONDS));
        }
    }

    @Test
    void theValueIsOnTheClipboardUntilTwentySecondsHavePassedAndThenCleared() throws Exception {
        FakeClipboard clipboard = new FakeClipboard();
        FakeSleeper sleeper = new FakeSleeper();
        char[] password = "correct horse".toCharArray();
        Thread clearer = BackgroundCopy.copy(clipboard, password, sleeper);
        assertEquals("correct horse", new String(password), "the caller's array is not modified");
        Arrays.fill(password, '\0');
        assertTrue(sleeper.waiting.await(10, TimeUnit.SECONDS));
        assertEquals(List.of(Duration.ofSeconds(20)), sleeper.waits, "cleared after 20 s");
        assertEquals("correct horse", clipboard.text(), "on the clipboard while the time runs");
        assertEquals(0, clipboard.clears);
        assertTrue(clearer.isDaemon(), "never keeps the app running");

        sleeper.over.countDown();
        clearer.join(10_000);
        assertFalse(clearer.isAlive());
        assertEquals("", clipboard.text());
        assertEquals(1, clipboard.clears);
    }

    @Test
    void somethingTheUserCopiedMeanwhileStays() throws Exception {
        FakeClipboard clipboard = new FakeClipboard();
        FakeSleeper sleeper = new FakeSleeper();
        Thread clearer = BackgroundCopy.copy(clipboard, "482913".toCharArray(), sleeper);
        assertTrue(sleeper.waiting.await(10, TimeUnit.SECONDS));
        clipboard.write("a note of the user".toCharArray());
        sleeper.over.countDown();
        clearer.join(10_000);
        assertEquals("a note of the user", clipboard.text());
        assertEquals(0, clipboard.clears);
    }

    @Test
    void aClipboardThatCannotBeWrittenFailsAtOnceStartsNoThreadAndIsClearedAsFarAsPossible() {
        int[] clears = {0};
        Clipboard broken = new Clipboard() {
            @Override
            public void write(char[] text) {
                throw new IllegalStateException("the clipboard tool did not finish");
            }

            @Override
            public char[] read() {
                return null;
            }

            @Override
            public void clear() {
                clears[0]++; // the tool may have taken the text before it hung
            }
        };
        assertThrows(IllegalStateException.class,
                () -> BackgroundCopy.copy(broken, "x".toCharArray(), d -> fail("no wait")));
        assertEquals(1, clears[0]);
    }

    @Test
    void clearAllEndsTheWaitAndClearsAtOnceALockOfTheApp() throws Exception {
        FakeClipboard clipboard = new FakeClipboard();
        CountDownLatch waiting = new CountDownLatch(1);
        Thread clearer = BackgroundCopy.copy(clipboard, "correct horse".toCharArray(), delay -> {
            waiting.countDown();
            Thread.sleep(delay); // the real wait of 20 s, ended by the interrupt
        });
        assertTrue(waiting.await(10, TimeUnit.SECONDS));
        assertEquals("correct horse", clipboard.text());
        BackgroundCopy.clearAll();
        clearer.join(10_000);
        assertFalse(clearer.isAlive(), "well before 20 s");
        assertEquals("", clipboard.text());
        assertEquals(1, clipboard.clears);
    }

    @Test
    void clearAllLeavesWhatTheUserCopiedMeanwhile() throws Exception {
        FakeClipboard clipboard = new FakeClipboard();
        CountDownLatch waiting = new CountDownLatch(1);
        Thread clearer = BackgroundCopy.copy(clipboard, "482913".toCharArray(), delay -> {
            waiting.countDown();
            Thread.sleep(delay);
        });
        assertTrue(waiting.await(10, TimeUnit.SECONDS));
        clipboard.write("a note".toCharArray());
        BackgroundCopy.clearAll();
        clearer.join(10_000);
        assertEquals("a note", clipboard.text());
        assertEquals(0, clipboard.clears);
    }
}
