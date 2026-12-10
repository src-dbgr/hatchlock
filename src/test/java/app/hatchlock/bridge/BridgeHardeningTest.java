package app.hatchlock.bridge;

import app.hatchlock.vault.FieldDraft;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.util.List;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.INSTANCE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The daily cap that fails closed, sessions that end at the lock itself, answers that always fit a frame, pairings
 * that a daily write cannot bring back, and the rate limit of the requests in clear.
 */
class BridgeHardeningTest {

    @TempDir
    Path dir;

    private BridgeFixture fixture;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    private static final LocalDate TODAY = LocalDate.parse("2026-12-10");

    private int dayCount(String content) {
        String id = "0123456789abcdef0123456789abcdef";
        fixture.files.files.put(id + PairingStore.DAY_SUFFIX, content.getBytes(StandardCharsets.US_ASCII));
        return fixture.store.dayCount(id, TODAY);
    }

    @Test
    void aDayCountThatDoesNotParseCompletelyFailsClosed() {
        assertEquals(0, fixture.store.dayCount("0123456789abcdef0123456789abcdef", TODAY), "no count yet");
        assertEquals(7, dayCount("date=2026-12-10\ncount=7\n"));
        assertEquals(0, dayCount("date=2026-12-09\ncount=60\n"), "a well-formed count of another day");
        for (String broken : List.of("", "garbage", "date=\ncount=60\n", "count=60\n", "date=2026-12-10\n",
                "date=2026-12-10\ncount=7", "date=2026-12-10\ncount=7\nextra=1\n", "date=2026-13-45\ncount=1\n",
                "count=7\ndate=2026-12-10\n", "date=2026-12-10\ncount=-1\n")) {
            assertEquals(Integer.MAX_VALUE, dayCount(broken), () -> "fails closed: " + broken.replace("\n", "\\n"));
        }
    }

    @Test
    void anEmptyDayFileStopsSecretsUntilTheAppAllowsThem() {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        fixture.files.files.put(extension.pairingId + PairingStore.DAY_SUFFIX, new byte[0]); // a crash while writing
        assertEquals("CONFIRM_IN_APP", extension.secret(ref, "github.com", "password").error());
        assertTrue(fixture.service.uiState().confirmations().getFirst().daily());
    }

    @Test
    void aDayCountThatCannotBeWrittenPutsThePairingOverItsCapForTheDay() {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        fixture.files.failing.add(extension.pairingId + PairingStore.DAY_SUFFIX);
        assertEquals("password", extension.secret(ref, "github.com", "password").what(), "the count failed after it");
        fixture.advance(Duration.ofSeconds(1));
        assertEquals("CONFIRM_IN_APP", extension.secret(ref, "github.com", "password").error(),
                "not counted means over the cap, not under it");
        fixture.files.failing.clear();
        fixture.advance(Duration.ofDays(1));
        fixture.relock();
        extension.hello(INSTANCE);
        ref = extension.firstRef("github.com");
        assertEquals("password", extension.secret(ref, "github.com", "password").what(), "the next day");
    }

    @Test
    void theDayCountIsUpdatedUnderThePairingsLock() throws Exception {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        int before = fixture.files.locked.get();
        extension.secret(ref, "github.com", "password");
        assertTrue(fixture.files.locked.get() > before, "read, add and write under the lock of all instances");
        assertEquals(1, fixture.store.dayCount(extension.pairingId, TODAY));
    }

    @Test
    void aLockEndsTheSessionsAtOnceAndWipesTheirKeys() {
        TestExtension extension = fixture.paired(CHROME);
        assertTrue(fixture.service.sessionOpenForTest(extension.connection));
        byte[] key = fixture.service.sessionKeyForTest(extension.connection);
        fixture.vault.lockVault();
        fixture.service.sweep(); // what the app runs right after every request and once a second
        assertFalse(fixture.service.sessionOpenForTest(extension.connection));
        assertArrayEquals(new byte[32], key, "the session's copy of K_p is wiped");
        assertEquals("LOCKED", extension.candidates("https", "github.com", 443).error(), "told at the next request");
        assertEquals("NO_SESSION", extension.candidates("https", "github.com", 443).error());
    }

    @Test
    void aFullAnswerOfLongCandidatesStillFitsOneFrame() {
        String wide = "鍵".repeat(190);
        for (int i = 0; i < 60; i++) {
            fixture.login(wide + i, wide + i, "p" + i, false,
                    List.of("https://" + "a".repeat(50) + i + ".example.org"), List.<FieldDraft>of());
        }
        for (int i = 0; i < 60; i++) {
            fixture.login(wide + "x" + i, wide, "p" + i, false, List.of("https://sub" + i + ".example.org"),
                    List.<FieldDraft>of());
        }
        TestExtension extension = fixture.paired(CHROME);
        byte[] raw = extension.raw(extension.next(
                "{\"type\":\"candidates\",\"scheme\":\"https\",\"host\":\"example.org\",\"port\":443}"));
        assertTrue(raw.length <= BridgeService.MAX_MESSAGE, raw.length + " bytes");
        JsonNode answer = extension.read(raw).json();
        assertTrue(answer.path("truncated").asBoolean(), "says that it is not all");
        int listed = answer.path("candidates").size();
        assertTrue(listed > 0 && listed < 50, String.valueOf(listed));
        String ref = answer.path("candidates").path(listed - 1).path("ref").asText();
        assertNotNull(extension.secret(ref, "example.org", "username").secret(), "listed refs work");
    }

    @Test
    void aDailyWriteNeverBringsBackARemovedPairing() throws Exception {
        TestExtension extension = fixture.paired(CHROME);
        fixture.advance(Duration.ofDays(1)); // lastUsed is due again
        try (PairingStore.Loaded loaded = fixture.store.load(extension.pairingId)) {
            fixture.store.remove(extension.pairingId); // in another instance, between its read and its write
            fixture.store.touch(loaded, LocalDate.parse("2026-12-11"));
        }
        assertFalse(fixture.files.files.containsKey(extension.pairingId));
    }

    @Test
    void requestsInClearAreLimited() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        for (int i = 0; i < BridgeService.CLEAR_PER_SECOND; i++) {
            assertEquals("status", extension.clear("{\"type\":\"status\"}").path("type").asText());
        }
        assertEquals("RATE_LIMITED", extension.clear("{\"type\":\"status\"}").path("error").asText());
        fixture.advance(Duration.ofSeconds(1));
        assertEquals("status", extension.clear("{\"type\":\"status\"}").path("type").asText());
    }
}
