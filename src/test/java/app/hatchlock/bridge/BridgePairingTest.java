package app.hatchlock.bridge;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.FIREFOX;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Pairing (docs/concepts/browser-extension.md 4.1): one pending pairing, bound to the connection that began it, a
 * code shown only in the app, three attempts, two minutes, one {@code pair.begin} per 30 seconds, a cleaned label,
 * and the pairing written into the local folder (never the vault).
 */
class BridgePairingTest {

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

    private static JsonNode begin(TestExtension extension, String browser, String label) {
        return extension.clear("{\"type\":\"pair.begin\",\"browser\":\"" + browser + "\",\"label\":"
                + TestExtension.quote(label) + "}");
    }

    private static JsonNode confirm(TestExtension extension, String code) {
        return extension.clear("{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
    }

    private String code() {
        return String.valueOf(fixture.service.uiState().pairing().code());
    }

    private static String wrong(String code) {
        return code.equals("000000") ? "000001" : "000000";
    }

    @Test
    void theAppShowsThePendingPairingWithItsCodeAndTheCallerForAllVaults() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        JsonNode begun = begin(extension, "Chrome", "Work profile");
        assertEquals("pair.pending", begun.path("type").asText());
        assertFalse(begun.toString().matches(".*\\d{6}.*\"code.*"), "the code never goes to the browser");
        BridgeService.PendingView pending = fixture.service.uiState().pairing();
        assertEquals("Chrome", pending.browser());
        assertEquals("Work profile", pending.label());
        assertEquals(CHROME, pending.caller());
        String shown = String.valueOf(pending.code());
        assertTrue(shown.matches("\\d{6}"));
        assertFalse(begun.toString().contains(shown));
        JsonNode paired = confirm(extension, shown);
        assertEquals("paired", paired.path("type").asText());
        assertNull(fixture.service.uiState().pairing());
        assertEquals(1, fixture.service.pairings().size());
        BridgeService.PairingView view = fixture.service.pairings().getFirst();
        assertEquals("Work profile", view.label());
        assertEquals("2026-12-10", view.created());
        assertEquals("2026-12-10", view.lastUsed());
        assertTrue(fixture.files.files.containsKey(view.id()), "one file per pairing in the local folder");
    }

    @Test
    void threeWrongCodesEndThePendingPairing() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "x");
        String code = code();
        JsonNode first = confirm(extension, wrong(code));
        assertEquals("WRONG_CODE", TestExtension.error(first));
        assertEquals(2, first.path("attemptsLeft").asInt());
        assertEquals("WRONG_CODE", TestExtension.error(confirm(extension, wrong(code))));
        assertEquals("PAIRING_FAILED", TestExtension.error(confirm(extension, wrong(code))));
        assertEquals("NO_PENDING_PAIRING", TestExtension.error(confirm(extension, code)), "the right code is too late");
        assertNull(fixture.service.uiState().pairing());
        assertEquals(0, fixture.service.pairings().size());
    }

    @Test
    void aPendingPairingExpiresAfterTwoMinutes() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "x");
        String code = code();
        fixture.advance(Duration.ofMinutes(2));
        assertEquals("NO_PENDING_PAIRING", TestExtension.error(confirm(extension, code)));
        assertNull(fixture.service.uiState().pairing());
    }

    @Test
    void theCodeIsAcceptedOnlyOnTheConnectionThatBeganThePairing() {
        TestExtension first = new TestExtension(fixture.service, CHROME);
        TestExtension second = new TestExtension(fixture.service, FIREFOX);
        begin(first, "Chrome", "mine");
        String code = code();
        assertEquals("PAIRING_BUSY", TestExtension.error(begin(second, "Firefox", "other")), "one pending pairing");
        assertEquals("NO_PENDING_PAIRING", TestExtension.error(confirm(second, code)),
                "a second extension cannot complete it, even with the code");
        assertEquals("paired", confirm(first, code).path("type").asText());
    }

    @Test
    void closingTheConnectionCancelsItsPairing() {
        TestExtension first = new TestExtension(fixture.service, CHROME);
        begin(first, "Chrome", "mine");
        fixture.service.disconnect(first.connection);
        assertNull(fixture.service.uiState().pairing());
    }

    @Test
    void pairBeginIsLimitedToOneIn30Seconds() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "x");
        fixture.service.cancelPairing();
        assertEquals("RATE_LIMITED", TestExtension.error(begin(extension, "Chrome", "x")));
        fixture.advance(Duration.ofSeconds(30));
        assertEquals("pair.pending", begin(extension, "Chrome", "x").path("type").asText());
    }

    @Test
    void pairingNeedsAnUnlockedVault() {
        fixture.vault.lockVault();
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        assertEquals("LOCKED", TestExtension.error(begin(extension, "Chrome", "x")));
        fixture.unlock();
        begin(extension, "Chrome", "x");
        String code = code();
        fixture.vault.lockVault();
        assertEquals("NO_PENDING_PAIRING", TestExtension.error(confirm(extension, code)), "a lock ends it");
    }

    @Test
    void theAppOpensItsUiIfNoTabShowsTheCode() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "x");
        assertEquals(1, fixture.hooks.later.size());
        fixture.hooks.later.getFirst().run();
        assertEquals(1, fixture.hooks.opened, "no tab asked within 3 seconds");

        fixture.service.cancelPairing();
        fixture.advance(Duration.ofSeconds(31));
        begin(extension, "Chrome", "x");
        fixture.service.uiState(); // an open tab shows it
        fixture.hooks.later.get(1).run();
        assertEquals(1, fixture.hooks.opened);
    }

    @Test
    void theLabelIsCleanedAndTheBrowserMustBeKnown() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        assertEquals("BAD_REQUEST", TestExtension.error(begin(extension, "Netscape", "x")));
        begin(extension, "Chrome", "‮evil‬ \u0007Work​ profile " + "x".repeat(100));
        String label = code() == null ? null : fixture.service.uiState().pairing().label();
        assertEquals("evil Workprofile " + "x".repeat(23), label);
        assertEquals(40, label.codePointCount(0, label.length()));
    }

    @Test
    void labels() {
        assertEquals("Browser", Labels.clean(null));
        assertEquals("Browser", Labels.clean(" ‎\u0000 "));
        assertEquals("Ünïcödé 😀 profile", Labels.clean("Ünïcödé 😀 profile"));
        assertEquals("ab", Labels.clean("a b"));
        assertEquals("ab", Labels.clean("a\ud800b"), "an unpaired surrogate");
        assertEquals("😀".repeat(40), Labels.clean("😀".repeat(41)), "counted in characters");
        assertEquals("<b>x</b>", Labels.clean("<b>x</b>"), "kept as text; the UI never renders it as markup");
    }

    @Test
    void callers() {
        assertTrue(Caller.parse(CHROME).isPresent());
        assertTrue(Caller.parse(FIREFOX).isPresent());
        assertTrue(Caller.parse("gecko:{12345678-1234-1234-1234-123456789abc}").isPresent());
        assertTrue(Caller.parse("chromium:abcdefghijklmnopabcdefghijklmnoq").isEmpty(), "q is no letter of an id");
        assertTrue(Caller.parse("chromium:abc").isEmpty());
        assertTrue(Caller.parse("chrome-extension://abcdefghijklmnopabcdefghijklmnop/").isEmpty(), "not canonical");
        assertTrue(Caller.parse("gecko:a b@c").isEmpty());
        assertTrue(Caller.parse("gecko:" + "a".repeat(64) + "@" + "b".repeat(20)).isEmpty(), "too long");
        assertTrue(Caller.parse("gecko:x@y\n").isEmpty());
    }

    @Test
    void thePairingFileHoldsTheKeyOnlyAsBase64AndIsReadBack() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        extension.pair("Chrome", "Profile 1");
        byte[] file = fixture.files.files.get(extension.pairingId);
        String text = new String(file, StandardCharsets.US_ASCII);
        assertTrue(text.startsWith("proto=1\nid=" + extension.pairingId + "\nbrowser=Chrome\ncaller=" + CHROME + "\n"),
                text);
        assertFalse(BridgeFixture.contains(file, extension.pairingKey), "never the raw key");
        try (PairingStore.Loaded loaded = fixture.store.load(extension.pairingId)) {
            assertArrayEquals(extension.pairingKey, loaded.key());
            assertEquals("Profile 1", loaded.pairing().label());
        }
        fixture.files.files.put(extension.pairingId, text.replace("key=", "key=A").getBytes(StandardCharsets.US_ASCII));
        assertNull(fixture.store.load(extension.pairingId), "a malformed file is no pairing");
        assertNull(fixture.store.load("../" + extension.pairingId), "an id never names another file");
    }

    // ------------------------------------------------------------------ the code is a char[] and wiped

    private static boolean wiped(char[] code) {
        for (char c : code) {
            if (c != '\0') {
                return false;
            }
        }
        return true;
    }

    @Test
    void theCodeIsWipedWhenThePairingIsConfirmed() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "Work profile");
        char[] held = fixture.service.pendingCodeForTest();
        String typed = code();
        assertEquals(typed, String.valueOf(held));
        assertEquals("paired", confirm(extension, typed).path("type").asText());
        assertTrue(wiped(held), "after the confirmation");
        assertNull(fixture.service.pendingCodeForTest());
    }

    @Test
    void theCodeIsWipedAfterThreeWrongCodesACancelAndADisconnect() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "Work profile");
        char[] held = fixture.service.pendingCodeForTest();
        String wrong = wrong(code());
        confirm(extension, wrong);
        assertFalse(wiped(held), "a wrong code leaves the pairing open");
        confirm(extension, wrong);
        confirm(extension, wrong);
        assertTrue(wiped(held), "the third wrong code ends it");

        fixture.advance(Duration.ofSeconds(31));
        begin(extension, "Chrome", "Work profile");
        held = fixture.service.pendingCodeForTest();
        fixture.service.cancelPairing();
        assertTrue(wiped(held), "after Cancel in the app");

        fixture.advance(Duration.ofSeconds(31));
        begin(extension, "Chrome", "Work profile");
        held = fixture.service.pendingCodeForTest();
        fixture.service.disconnect(extension.connection);
        assertTrue(wiped(held), "after the connection closed");
    }

    @Test
    void theCodeIsWipedAtExpiryWithinASweepAndAtALock() {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "Work profile");
        char[] held = fixture.service.pendingCodeForTest();
        fixture.advance(Duration.ofMinutes(2));
        fixture.service.sweep();
        assertTrue(wiped(held), "expired: wiped by the sweep of every second");

        fixture.advance(Duration.ofSeconds(31));
        begin(extension, "Chrome", "Work profile");
        held = fixture.service.pendingCodeForTest();
        fixture.relock();
        fixture.service.sweep();
        assertTrue(wiped(held), "every lock ends the pending pairing");
    }

    @Test
    void theUiGetsACopyWrittenStraightIntoJsonAndWipedAfterwards() throws Exception {
        TestExtension extension = new TestExtension(fixture.service, CHROME);
        begin(extension, "Chrome", "Work profile");
        BridgeService.UiState state = fixture.service.uiState();
        char[] copy = state.pairing().code();
        assertNotSame(fixture.service.pendingCodeForTest(), copy, "the UI's own copy");
        String json = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(state.pairing());
        assertTrue(json.contains("\"code\":\"" + String.valueOf(copy) + "\""), json);
        state.wipe();
        assertTrue(wiped(copy));
        assertFalse(wiped(fixture.service.pendingCodeForTest()), "the pending pairing keeps its own");
    }
}
