package app.hatchlock.web;

import app.hatchlock.web.BrowserLauncher.Outcome;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** What the opener's end says about the browser, and that the private file is gone in every case. */
@DisabledOnOs(OS.WINDOWS)
class BrowserLauncherTest {

    private static final BrowserLauncher.Times SHORT = new BrowserLauncher.Times(500, 100, 300);

    private final AtomicReference<Path> page = new AtomicReference<>();

    private Outcome launch(boolean wait, String script) {
        // the redirect file is $0, as it is the last argument of the real openers
        return launch(wait, List.of("sh", "-c", script));
    }

    private Outcome launch(boolean wait, List<String> opener) {
        return BrowserLauncher.launch(() -> {
            page.set(BrowserLauncher.writePage("test"));
            return page.get();
        }, wait, file -> java.util.stream.Stream.concat(opener.stream(), java.util.stream.Stream.of(file.toString())).toList(), SHORT);
    }

    @Test
    void anOpenerThatEndsWellOpenedThePage() throws Exception {
        assertEquals(Outcome.OPENED, launch(true, "test -f \"$0\""));
        assertFalse(Files.exists(page.get()), "deleted before a start that exits returns");
        assertEquals(Outcome.OPENED, launch(false, "test -f \"$0\""));
        assertDeletedSoon();
    }

    /** xdg-open without a desktop environment stays until the browser ends, but an opener can also just hang. */
    @Test
    void anOpenerThatIsStillRunningIsUnknown() throws Exception {
        assertEquals(Outcome.UNKNOWN, launch(true, "exec sleep 3"));
        assertFalse(Files.exists(page.get()), "deleted before a start that exits returns");
        assertEquals(Outcome.UNKNOWN, launch(false, "exec sleep 3"));
        assertTrue(Files.exists(page.get()), "a slow browser still finds it");
        assertDeletedSoon();
    }

    @Test
    void anOpenerThatFailsOrIsMissingFailed() {
        for (boolean wait : new boolean[]{true, false}) {
            assertEquals(Outcome.FAILED, launch(wait, "exit 3"));
            assertFalse(Files.exists(page.get()), "nobody reads it: deleted at once");
            assertEquals(Outcome.FAILED, launch(wait, List.of("/nonexistent/opener")));
            assertFalse(Files.exists(page.get()));
        }
    }

    private void assertDeletedSoon() throws InterruptedException {
        for (int i = 0; i < 100 && Files.exists(page.get()); i++) {
            Thread.sleep(50);
        }
        assertFalse(Files.exists(page.get()), "deleted in the background");
    }
}
