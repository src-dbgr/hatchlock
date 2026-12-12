package app.hatchlock.bridge;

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
 * flags only, never for a login with the re-prompt flag, and {@code health.show} opens the app's check at a candidate
 * without anything coming back.
 */
class BridgeHealthTest {

    private static final String WEAK = "Summer2024!";
    private static final String SHARED = "t7#Kq9!zR2@mW4$xLp";
    private static final String STRONG = "Vb8$qN3!xZ6@pL1#";

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;
    private UUID weak;
    private UUID protectedWeak;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        weak = fixture.login("Weak", "ann", WEAK, false, List.of("https://a.health.example"), List.of());
        fixture.login("Shared", "bob", SHARED, false, List.of("https://b.health.example"), List.of());
        fixture.login("Shared too", "bob", SHARED, false, List.of("https://other.example"), List.of());
        fixture.login("Strong", "cid", STRONG, false, List.of("https://c.health.example"), List.of());
        protectedWeak = fixture.login("Protected", "dee", "password1", true, List.of("https://d.health.example"), List.of());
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
        for (String password : List.of(WEAK, SHARED, STRONG)) {
            assertFalse(plaintext.contains(password), "no password in the answer");
        }
        assertFalse(plaintext.matches(".*[0-9a-f]{16,}.*"), "no hash: " + plaintext);
    }

    @Test
    void theFlagsFollowAChangeOfThePassword() {
        assertEquals(List.of("weak"), flags(candidate(extension.candidates("https", "a.health.example", 443), "Weak")));
        fixture.vault.setStoredPassword(weak, STRONG.toCharArray());
        fixture.advance(Duration.ofSeconds(7));
        TestExtension.Answer answer = extension.candidates("https", "health.example", 443);
        assertEquals(List.of("reused"), flags(candidate(answer, "Weak")), "now the same as Strong");
        assertEquals(List.of("reused"), flags(candidate(answer, "Strong")));
    }

    @Test
    void healthShowOpensTheAppAtTheCheckOfThatLogin() {
        TestExtension.Answer list = extension.candidates("https", "a.health.example", 443);
        String ref = candidate(list, "Weak").path("ref").asText();
        int opened = fixture.hooks.opened;
        fixture.advance(Duration.ofSeconds(11)); // past the open of the pairing

        TestExtension.Answer answer = extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                + "\",\"scheme\":\"https\",\"host\":\"a.health.example\",\"port\":443}");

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
    void healthShowNeedsARefOfThisSessionAndPage() {
        TestExtension.Answer list = extension.candidates("https", "a.health.example", 443);
        String ref = candidate(list, "Weak").path("ref").asText();

        assertEquals("NOT_FOUND", extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                + "\",\"scheme\":\"https\",\"host\":\"c.health.example\",\"port\":443}").error(), "another page");
        assertEquals("NOT_FOUND", extension.request("{\"type\":\"health.show\",\"ref\":\"AAAAAAAAAAAAAAAAAAAAAA\","
                + "\"scheme\":\"https\",\"host\":\"a.health.example\",\"port\":443}").error());
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                + "\",\"scheme\":\"https\",\"host\":\"a.health.example\",\"port\":443,\"entry\":\"x\"}").error(),
                "nothing else");
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"health.show\",\"scheme\":\"https\","
                + "\"host\":\"a.health.example\",\"port\":443}").error());
        assertNull(fixture.service.uiState().healthFocus());

        fixture.vault.setBrowserAccess(false);
        assertEquals("NO_ACCESS", extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                + "\",\"scheme\":\"https\",\"host\":\"a.health.example\",\"port\":443}").error());
        fixture.vault.setBrowserAccess(true);
    }

    @Test
    void aLockForgetsTheRequestAndItExpires() {
        TestExtension.Answer list = extension.candidates("https", "d.health.example", 443);
        String ref = candidate(list, "Protected").path("ref").asText();
        // a re-prompt login has no flags, so the popup offers no link; the request itself releases nothing
        assertNull(extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                + "\",\"scheme\":\"https\",\"host\":\"d.health.example\",\"port\":443}").error());
        assertEquals(protectedWeak.toString(), fixture.service.uiState().healthFocus().entry());
        fixture.advance(BridgeService.HEALTH_FOCUS_TTL);
        assertNull(fixture.service.uiState().healthFocus(), "expired");

        assertNull(extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                + "\",\"scheme\":\"https\",\"host\":\"d.health.example\",\"port\":443}").error());
        fixture.relock();
        assertNull(fixture.service.uiState().healthFocus(), "a lock ends it");
    }

    @Test
    void healthShowIsNoLookupAndOpensTheAppAtMostOnceInTenSeconds() {
        TestExtension.Answer list = extension.candidates("https", "a.health.example", 443);
        String ref = candidate(list, "Weak").path("ref").asText();
        fixture.advance(Duration.ofSeconds(11));
        int opened = fixture.hooks.opened;
        for (int i = 0; i < 12; i++) { // more than the 10 lookups a minute
            assertNull(extension.request("{\"type\":\"health.show\",\"ref\":\"" + ref
                    + "\",\"scheme\":\"https\",\"host\":\"a.health.example\",\"port\":443}").error());
        }
        assertEquals(opened + 1, fixture.hooks.opened, "the window opens once; an open tab shows the latest");
    }
}
