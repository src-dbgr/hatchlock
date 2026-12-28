package app.hatchlock.bridge;

import app.hatchlock.vault.TestVaults;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The password check beside each candidate (DESIGN.md 9.18; docs/API.md "Browser bridge"): {@code health} carries
 * flags only, never for a login with the re-prompt flag or a password the bridge set since the user's check, and
 * {@code health.show} opens the app's check at a candidate without anything coming back.
 */
class BridgeHealthTest {

    private static final String WEAK = "Summer2024!";
    private static final String SHARED = "t7#Kq9!zR2@mW4$xLp";
    private static final String STRONG = "Vb8$qN3!xZ6@pL1#";
    private static final String LONELY = "Lk5#pW9!rT3@zQ7$";

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;
    private UUID weak;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        weak = fixture.login("Weak", "ann", WEAK, false, List.of("https://a.health.example"), List.of());
        fixture.login("Shared", "bob", SHARED, false, List.of("https://b.health.example"), List.of());
        fixture.login("Shared too", "bob", SHARED, false, List.of("https://other.example"), List.of());
        fixture.login("Strong", "cid", STRONG, false, List.of("https://c.health.example"), List.of());
        fixture.login("Protected", "dee", "password1", true, List.of("https://d.health.example"), List.of());
        fixture.login("Lonely", "eve", LONELY, false, List.of("https://e.health.example"), List.of());
        fixture.healthReady();
        extension = fixture.paired(CHROME);
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    private JsonNode candidate(TestExtension.Answer answer, String title) {
        for (JsonNode item : answer.json().path("candidates")) {
            if (item.path("title").asText().equals(title)) {
                return item;
            }
        }
        throw new AssertionError("no candidate " + title + " in " + answer.json());
    }

    private static List<String> flags(JsonNode item) {
        List<String> flags = new ArrayList<>();
        item.path("health").forEach(flag -> flags.add(flag.asText()));
        return flags;
    }

    private static String showRequest(String ref, String host) {
        return "{\"type\":\"health.show\",\"ref\":\"" + ref + "\",\"scheme\":\"https\",\"host\":\"" + host
                + "\",\"port\":443}";
    }

    private TestExtension.Answer show(String ref, String host) {
        return extension.request(showRequest(ref, host));
    }

    @Test
    void eachCandidateCarriesTheFlagsOfTheCheckAndNothingElse() {
        TestExtension.Answer answer = extension.candidates("https", "health.example", 443);
        assertNull(answer.error(), () -> String.valueOf(answer.json()));

        assertEquals(List.of("weak"), flags(candidate(answer, "Weak")));
        assertEquals(List.of("reused"), flags(candidate(answer, "Shared")), "shared with a login of another site");
        assertFalse(candidate(answer, "Strong").has("health"), "no finding: no field");
        JsonNode protectedItem = candidate(answer, "Protected");
        assertTrue(protectedItem.path("reprompt").asBoolean());
        assertFalse(protectedItem.has("health"), "a re-prompt login: its password's findings stay in the app");
        assertFalse(answer.json().has("healthUnavailable"));

        Set<String> allowed = Set.of("ref", "title", "username", "matchedHost", "match", "reprompt", "hasTotp", "health");
        for (JsonNode item : answer.json().path("candidates")) {
            Set<String> fields = new HashSet<>();
            item.fieldNames().forEachRemaining(fields::add);
            assertTrue(allowed.containsAll(fields), fields::toString);
            for (JsonNode flag : item.path("health")) {
                assertTrue(Set.of("weak", "reused", "old", "breached").contains(flag.asText()), flag::toString);
            }
        }
        String plaintext = answer.json().toString();
        for (String password : List.of(WEAK, SHARED, STRONG, "password1")) {
            assertFalse(plaintext.contains(password), "no password in the answer");
        }
        assertFalse(plaintext.matches(".*[0-9a-f]{16,}.*"), "no hash: " + plaintext);
    }

    @Test
    void theFlagsFollowAChangeOfThePassword() {
        assertEquals(List.of("weak"), flags(candidate(extension.candidates("https", "a.health.example", 443), "Weak")));
        fixture.vault.setStoredPassword(weak, STRONG.toCharArray());
        fixture.advance(Duration.ofSeconds(7));
        assertFalse(candidate(extension.candidates("https", "a.health.example", 443), "Weak").has("health"),
                "changed: nothing until the next pass, which a lookup never waits for");
        fixture.healthReady();
        fixture.advance(Duration.ofSeconds(7));
        TestExtension.Answer answer = extension.candidates("https", "health.example", 443);
        assertEquals(List.of("reused"), flags(candidate(answer, "Weak")), "now the same as Strong");
        assertEquals(List.of("reused"), flags(candidate(answer, "Strong")));
    }

    @Test
    void aPasswordSavedByTheBrowserTellsNothingAboutTheOthersUntilTheUsersCheck() throws Exception {
        assertTrue(fixture.service.setWriteScope(extension.pairingId, true));
        fixture.advance(Duration.ofSeconds(7));
        TestExtension.Answer proposal = extension.save("f.health.example", "guess", LONELY);
        assertNull(proposal.error(), () -> String.valueOf(proposal.json()));
        assertNull(extension.confirmWrite(proposal.json().path("token").asText(), "f.health.example").error());
        fixture.healthReady();
        fixture.advance(Duration.ofSeconds(7));
        TestExtension.Answer answer = extension.candidates("https", "health.example", 443);
        assertFalse(candidate(answer, "Lonely").has("health"), "the saved guess is no partner: no oracle");
        fixture.advance(Duration.ofSeconds(7));
        TestExtension.Answer saved = extension.candidates("https", "f.health.example", 443);
        assertFalse(saved.json().path("candidates").get(0).has("health"), "a password the browser set: no flags");

        fixture.vault.passwordHealth(); // the user's own check in the app
        fixture.advance(Duration.ofSeconds(7));
        assertEquals(List.of("reused"),
                flags(candidate(extension.candidates("https", "health.example", 443), "Lonely")));
    }

    @Test
    void anAnswerSaysWhenTheCheckCouldNotRun() {
        TestVaults.healthBudget(fixture.vault, 1);
        fixture.vault.setStoredPassword(weak, "password2".toCharArray());
        fixture.healthReady();
        fixture.advance(Duration.ofSeconds(7));
        TestExtension.Answer answer = extension.candidates("https", "a.health.example", 443);
        assertTrue(answer.json().path("healthUnavailable").asBoolean(), answer.json()::toString);
        assertFalse(candidate(answer, "Weak").has("health"));
    }

    @Test
    void healthShowOpensTheAppAtTheCheckOfThatLogin() {
        TestExtension.Answer list = extension.candidates("https", "a.health.example", 443);
        String ref = candidate(list, "Weak").path("ref").asText();
        int opened = fixture.hooks.opened;
        fixture.advance(Duration.ofSeconds(11)); // past the open of the pairing

        TestExtension.Answer answer = show(ref, "a.health.example");

        assertNull(answer.error(), () -> String.valueOf(answer.json()));
        assertEquals("{\"type\":\"ok\"}", answer.json().toString(), "nothing comes back");
        assertEquals(opened + 1, fixture.hooks.opened, "the app's window opens");
        BridgeService.HealthFocusView focus = fixture.service.uiState().healthFocus();
        assertNotNull(focus);
        assertEquals(weak.toString(), focus.entry());

        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.healthFocusShown("0000000000000000"));
        assertEquals(BridgeService.Decision.DONE, fixture.service.healthFocusShown(focus.id()));
        assertNull(fixture.service.uiState().healthFocus(), "shown once");
    }

    @Test
    void healthShowNeedsARefOfThisSessionAndPageWithFindings() {
        TestExtension.Answer list = extension.candidates("https", "health.example", 443);
        String ref = candidate(list, "Weak").path("ref").asText();
        fixture.advance(Duration.ofSeconds(11));

        assertEquals("NOT_FOUND", show(ref, "c.health.example").error(), "another page");
        assertEquals("NOT_FOUND", show("AAAAAAAAAAAAAAAAAAAAAA", "health.example").error());
        assertEquals("NOT_FOUND", show(candidate(list, "Protected").path("ref").asText(), "health.example").error(),
                "a re-prompt login: no findings listed, nothing to show");
        assertEquals("NOT_FOUND", show(candidate(list, "Strong").path("ref").asText(), "health.example").error(),
                "no findings");
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                + "\",\"scheme\":\"https\",\"host\":\"health.example\",\"port\":443,\"entry\":\"x\"}").error(),
                "nothing else");
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"health.show\",\"scheme\":\"https\","
                + "\"host\":\"health.example\",\"port\":443}").error());
        assertNull(fixture.service.uiState().healthFocus());

        fixture.vault.setBrowserAccess(false);
        assertEquals("NO_ACCESS", show(ref, "health.example").error());
        fixture.vault.setBrowserAccess(true);
    }

    @Test
    void healthShowIsThrottledWithOpenAndCountsAsALookup() {
        fixture.advance(Duration.ofSeconds(61)); // a new minute of lookups
        TestExtension.Answer list = extension.candidates("https", "a.health.example", 443); // lookup 1
        String ref = candidate(list, "Weak").path("ref").asText();
        int opened = fixture.hooks.opened;
        assertNull(show(ref, "a.health.example").error()); // lookup 2
        String first = fixture.service.uiState().healthFocus().id();
        assertEquals("RATE_LIMITED", show(ref, "a.health.example").error(), "within 10 s of the last open");
        assertEquals(first, fixture.service.uiState().healthFocus().id(), "and nothing set");
        assertEquals(opened + 1, fixture.hooks.opened);
        for (int i = 0; i < 8; i++) { // lookups 3 to 10
            assertNull(extension.candidates("https", "a.health.example", 443).error());
        }
        assertEquals("RATE_LIMITED", extension.candidates("https", "a.health.example", 443).error(),
                "health.show counted as a lookup");
    }

    @Test
    void theRequestEndsWithItsSessionAccessALockAndTime() {
        String ref = candidate(extension.candidates("https", "a.health.example", 443), "Weak").path("ref").asText();
        fixture.advance(Duration.ofSeconds(11));
        assertNull(show(ref, "a.health.example").error());
        fixture.vault.setBrowserAccess(false);
        assertNull(fixture.service.uiState().healthFocus(), "browser access turned off");
        fixture.vault.setBrowserAccess(true);

        fixture.advance(Duration.ofSeconds(11));
        assertNull(show(ref, "a.health.example").error());
        fixture.advance(BridgeService.HEALTH_FOCUS_TTL);
        assertNull(fixture.service.uiState().healthFocus(), "expired");

        assertNull(show(ref, "a.health.example").error());
        assertNotNull(fixture.service.uiState().healthFocus());
        fixture.service.disconnect(extension.connection);
        assertNull(fixture.service.uiState().healthFocus(), "its session ended");
    }

    @Test
    void aLockEndsTheRequest() {
        String ref = candidate(extension.candidates("https", "a.health.example", 443), "Weak").path("ref").asText();
        fixture.advance(Duration.ofSeconds(11));
        assertNull(show(ref, "a.health.example").error());
        fixture.relock();
        assertNull(fixture.service.uiState().healthFocus(), "a lock ends it");
    }
}
