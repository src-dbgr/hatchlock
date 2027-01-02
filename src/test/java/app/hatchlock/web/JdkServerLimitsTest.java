package app.hatchlock.web;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** What slow requests may take, together with a key derivation before it, has to end before the server cuts the connection. */
class JdkServerLimitsTest {

    private static final Duration KEY_DERIVATION = Duration.ofSeconds(3);

    @Test
    void aSlowRequestAnswersBeforeItsConnectionIsCut() {
        Duration cut = Duration.ofSeconds(Long.parseLong(JdkServerLimits.LIMITS.get("sun.net.httpserver.maxRspTime")));
        assertTrue(JdkServerLimits.SLOW_ANSWERS.plus(KEY_DERIVATION).compareTo(cut) < 0);
        assertTrue(app.hatchlock.vault.SyncWaits.folder().compareTo(cut) < 0);
        // the offer of a re-key: the re-entry, then tries that take as long
        for (long one = 100; one < 6000; one += 100) {
            long passed = one;
            while (app.hatchlock.vault.SyncWaits.isTimeForOneMore(passed, one)) {
                passed += one;
            }
            assertTrue(passed < cut.toMillis() - 1000, one + " ms each: " + passed);
        }
    }
}
