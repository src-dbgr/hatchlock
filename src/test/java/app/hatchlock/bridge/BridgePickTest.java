package app.hatchlock.bridge;

import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.VaultReadOnlyException;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.FIREFOX;
import static org.junit.jupiter.api.Assertions.*;

/**
 * "Search in Hatchlock" (docs/concepts/browser-extension.md 5.6; docs/API.md "Choosing a login in the app"): a page
 * without a login asks the app for a picker; the user chooses one login there, and only that one is listed to that
 * session for that page, for a short time and one fill. Nothing of the vault crosses the bridge before the choice.
 */
class BridgePickTest {

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        extension = fixture.paired(CHROME);
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    private BridgeService.PickView picker() {
        return fixture.service.uiState().pick();
    }

    /** Opens a picker for {@code host}, shows it, and lets the second of "look before you click" pass. */
    /** Shows the open picker for a second; returns its id. */
    private String opened(BridgeService.PickView view) {
        fixture.advance(Duration.ofSeconds(2));
        return view.id();
    }

    private String opened(String host) {
        TestExtension.Answer answer = extension.pick(host);
        assertNull(answer.error(), () -> String.valueOf(answer.json()));
        assertEquals("pick.pending", answer.json().path("type").asText());
        BridgeService.PickView view = picker();
        assertNotNull(view);
        fixture.advance(Duration.ofSeconds(2));
        return view.id();
    }

    private JsonNode candidates(String host) {
        TestExtension.Answer answer = extension.candidates("https", host, 443);
        assertNull(answer.error(), () -> String.valueOf(answer.json()));
        return answer.json().path("candidates");
    }

    private String secret(String ref, String host, String what) {
        TestExtension.Answer answer = extension.secret(ref, host, what);
        return answer.error() != null ? answer.error() : new String(answer.secret(), StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ the picker

    @Test
    void aPickOpensTheAppAndShowsThePickerWithThePagesOrigin() {
        int opened = fixture.hooks.opened;
        TestExtension.Answer answer = extension.pick("https", "new.example", 8443);
        assertEquals("pick.pending", answer.json().path("type").asText());
        assertEquals("2026-12-10T10:02:31Z", answer.json().path("expires").asText(), "two minutes");
        assertEquals(2, answer.json().size(), "the answer says nothing of the vault");
        assertEquals(opened + 1, fixture.hooks.opened, "the app comes to the front");
        BridgeService.PickView view = picker();
        assertEquals("https://new.example:8443", view.origin());
        assertEquals("new.example", view.host());
        assertTrue(view.secure());
        assertNull(view.lookalike());
        assertEquals("Chrome", view.browser());
        assertEquals(0, candidates("new.example").size(), "nothing before the user chose");
    }

    @Test
    void theChosenLoginIsTheOneCandidateOfThatPageAndFillsOnce() {
        String id = opened("new.example");
        assertEquals(BridgeService.Decision.DONE, fixture.service.choosePick(id, fixture.github, false, false));
        assertNull(picker(), "the picker closes");
        JsonNode list = candidates("new.example");
        assertEquals(1, list.size(), "exactly the one login, never more");
        JsonNode chosen = list.get(0);
        assertEquals("picked", chosen.path("match").asText());
        assertEquals("GitHub", chosen.path("title").asText());
        assertEquals("new.example", chosen.path("matchedHost").asText());
        assertTrue(candidates("other.example").isEmpty(), "only for the page it was chosen for");

        String ref = chosen.path("ref").asText();
        assertEquals("octo", secret(ref, "new.example", "username"));
        assertEquals("github-password", secret(ref, "new.example", "password"));
        fixture.advance(Duration.ofSeconds(2));
        assertEquals("NOT_FOUND", secret(ref, "new.example", "password"), "one fill");
        assertEquals("NOT_FOUND", secret(ref, "other.example", "password"), "never on another page");
        assertTrue(fixture.service.uiState().notices().stream().anyMatch(n -> n.what().equals("password")),
                "the fill is a notice as any other");
        assertTrue(fixture.vault.details(fixture.github).urls().stream().noneMatch(u -> u.contains("new.example")),
                "no website added without the box");
    }

    @Test
    void theChoiceEndsAfterFiveMinutesAndWithTheSessionAndTheLock() {
        String id = opened("new.example");
        fixture.service.choosePick(id, fixture.github, false, false);
        fixture.advance(Duration.ofMinutes(5).plusSeconds(1));
        assertTrue(candidates("new.example").isEmpty(), "five minutes");

        fixture.advance(Duration.ofSeconds(11));
        fixture.service.choosePick(opened("new.example"), fixture.github, false, false);
        extension.hello(BridgeFixture.INSTANCE); // a new session
        assertTrue(candidates("new.example").isEmpty(), "bound to the session it was chosen for");

        fixture.advance(Duration.ofSeconds(11));
        fixture.service.choosePick(opened("new.example"), fixture.github, false, false);
        fixture.relock();
        extension.hello(BridgeFixture.INSTANCE);
        assertTrue(candidates("new.example").isEmpty(), "every lock ends it");
    }

    @Test
    void anotherBrowserNeverSeesTheChoice() {
        TestExtension other = fixture.paired(FIREFOX);
        fixture.service.choosePick(opened("new.example"), fixture.github, false, false);
        TestExtension.Answer answer = other.candidates("https", "new.example", 443);
        assertEquals(0, answer.json().path("candidates").size());
    }

    @Test
    void aCancelledOrExpiredPickerGivesNothing() {
        String id = opened("new.example");
        assertEquals(BridgeService.Decision.DONE, fixture.service.cancelPick(id));
        assertNull(picker());
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, fixture.github, false, false));
        assertTrue(candidates("new.example").isEmpty());

        fixture.advance(Duration.ofMinutes(1));
        id = opened("new.example");
        fixture.advance(Duration.ofMinutes(2));
        assertNull(picker(), "two minutes without a choice");
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, fixture.github, false, false));
        assertTrue(candidates("new.example").isEmpty());
        assertEquals(List.of("pickExpired", "pickCancelled"), fixture.service.activity().stream()
                .map(BridgeService.ActivityView::what).toList(), "both in Browser activity");
    }

    @Test
    void afterACancelOrATimeoutThePairingWaitsLongerUntilAChoice() {
        fixture.service.cancelPick(opened("new.example"));
        fixture.advance(Duration.ofSeconds(59));
        assertEquals("RATE_LIMITED", extension.pick("new.example").error(), "one minute after a cancel");
        fixture.advance(Duration.ofSeconds(1));
        String id = opened("new.example");
        fixture.advance(Duration.ofMinutes(2)); // expires
        assertNull(picker());
        fixture.advance(Duration.ofSeconds(119));
        assertEquals("RATE_LIMITED", extension.pick("new.example").error(), "two minutes after the second");
        fixture.advance(Duration.ofSeconds(2));
        id = opened("new.example");
        fixture.service.cancelPick(id);
        fixture.advance(Duration.ofSeconds(239));
        assertEquals("RATE_LIMITED", extension.pick("new.example").error(), "four after the third");
        fixture.advance(Duration.ofSeconds(1));
        assertEquals(BridgeService.Decision.DONE, fixture.service.choosePick(opened("new.example"), fixture.github,
                false, false));
        fixture.advance(Duration.ofSeconds(11));
        assertNull(extension.pick("other.example").error(), "a choice resets it: 10 seconds again");
    }

    @Test
    void theBackoffStopsAtSixteenMinutes() {
        long[] waits = {60, 120, 240, 480, 960, 960};
        for (long wait : waits) {
            fixture.service.cancelPick(opened("new.example"));
            fixture.advance(Duration.ofSeconds(wait - 1));
            assertEquals("RATE_LIMITED", extension.pick("new.example").error(), "waits " + wait + " s");
            fixture.advance(Duration.ofSeconds(1));
        }
    }

    @Test
    void noPickerWhenTheVaultHasNoBrowserAccess() {
        String id = opened("new.example");
        fixture.vault.setBrowserAccess(false);
        assertNull(picker(), "closed");
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, fixture.github, false, false));
        fixture.vault.setBrowserAccess(true);
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, fixture.github, false, false));
    }

    @Test
    void aPickCountsAsALookup() {
        for (int i = 0; i < BridgeService.LOOKUPS_PER_MINUTE; i++) {
            extension.candidates("https", "a" + i + ".example", 443);
        }
        assertEquals("RATE_LIMITED", extension.pick("new.example").error());
        assertNull(picker());
    }

    @Test
    void theChoiceWaitsUntilThePickerWasShownForASecond() {
        extension.pick("new.example");
        String id = picker().id();
        assertEquals(BridgeService.Decision.TOO_EARLY, fixture.service.choosePick(id, fixture.github, false, false));
        fixture.advance(Duration.ofSeconds(1));
        assertEquals(BridgeService.Decision.DONE, fixture.service.choosePick(id, fixture.github, false, false));
    }

    @Test
    void theSessionsEndClosesThePicker() {
        String id = opened("new.example");
        extension.hello(BridgeFixture.INSTANCE);
        assertNull(picker(), "nobody would receive the choice");
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, fixture.github, false, false));
    }

    // ------------------------------------------------------------------ limits

    @Test
    void onePickerAtATimeAndOneEveryTenSecondsPerPairing() {
        String id = opened("new.example");
        int opened = fixture.hooks.opened;
        TestExtension.Answer again = extension.pick("new.example");
        assertEquals("pick.pending", again.json().path("type").asText(), "the same picker");
        assertEquals(id, picker().id());
        assertEquals(opened, fixture.hooks.opened, "not opened again within 10 seconds");
        fixture.advance(Duration.ofSeconds(10));
        extension.pick("new.example");
        assertEquals(opened + 1, fixture.hooks.opened, "brought to the front once more");

        assertEquals("PICK_BUSY", extension.pick("other.example").error());
        TestExtension other = fixture.paired(FIREFOX);
        assertEquals("PICK_BUSY", other.pick("new.example").error(), "one for all browsers");

        fixture.service.choosePick(id, fixture.github, false, false);
        assertNull(other.pick("new.example").error(), "another pairing may");
        fixture.service.choosePick(opened(picker()), fixture.github, false, false);
        assertNull(extension.pick("new.example").error());
        fixture.service.choosePick(opened(picker()), fixture.github, false, false);
        fixture.advance(Duration.ofSeconds(7)); // 9 s after its last pick
        assertEquals("RATE_LIMITED", extension.pick("new.example").error(), "a pairing waits 10 seconds");
        fixture.advance(Duration.ofSeconds(1));
        assertNull(extension.pick("new.example").error());
    }

    @Test
    void noPickerForAPageThatImitatesASavedSite() {
        TestExtension.Answer answer = extension.pick("github.com.evil.example");
        assertEquals("LOOKALIKE", answer.error());
        assertEquals(2, answer.json().size(), "a bare refusal: the extension knows the site from candidates");
        assertNull(picker());
        assertEquals("pickRefused", fixture.service.activity().getFirst().what());
        fixture.advance(Duration.ofSeconds(9));
        assertEquals("RATE_LIMITED", extension.pick("new.example").error(), "a refused pick counts as well");
    }

    @Test
    void aPickCarriesTheOriginAndNothingElse() {
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"pick\",\"scheme\":\"https\",\"host\":"
                + "\"new.example\",\"port\":443,\"query\":\"bank\"}").error(), "no query ever");
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"pick\",\"host\":\"new.example\"}").error());
        assertNull(picker());
    }

    @Test
    void theUsualRulesApplyToTheChosenLogin() {
        fixture.service.choosePick(opened("new.example"), fixture.bank, false, false);
        String ref = candidates("new.example").get(0).path("ref").asText();
        assertEquals("REPROMPT", secret(ref, "new.example", "password"), "a protected login needs its re-entry");

        fixture.vault.setBrowserAccess(false);
        assertEquals("NO_ACCESS", extension.candidates("https", "new.example", 443).error());
    }

    @Test
    void onlyALoginOutOfTheTrashCanBeChosen() {
        UUID note = fixture.vault.createEntry(EntryContent.titled(EntryContent.NOTE, "A note"), List.of()).id();
        String id = opened("new.example");
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, note, false, false));
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, UUID.randomUUID(), false, false));
        fixture.vault.moveToTrash(fixture.shop);
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.choosePick(id, fixture.shop, false, false));
        assertEquals(BridgeService.Decision.DONE, fixture.service.choosePick(id, fixture.github, false, false));
        fixture.vault.moveToTrash(fixture.github);
        assertTrue(candidates("new.example").isEmpty(), "trashed after the choice: gone");
    }

    // ------------------------------------------------------------------ the website

    @Test
    void anotherSitesWebsiteIsAddedOnlyWithASecondExplicitYes() {
        String id = opened("new.example");
        BridgeService.PickSites sites = fixture.service.pickSites(id, fixture.shop);
        assertEquals(List.of("shop.example"), sites.sites(), "the login's saved sites, shown beside the page");
        assertFalse(sites.related());
        assertEquals(BridgeService.Decision.CONFIRM_OTHER_SITE, fixture.service.choosePick(id, fixture.shop, true,
                false));
        assertEquals(List.of("https://accounts.shop.example"), fixture.vault.details(fixture.shop).urls(),
                "nothing added");
        assertTrue(candidates("new.example").isEmpty(), "nothing granted");
        assertEquals(BridgeService.Decision.DONE, fixture.service.choosePick(id, fixture.shop, true, true));
        assertTrue(fixture.vault.details(fixture.shop).urls().contains("https://new.example"));
        JsonNode list = candidates("new.example");
        assertEquals(1, list.size());
        assertEquals("exact", list.get(0).path("match").asText(), "an ordinary exact match of the index now");
        List<String> activity = fixture.service.activity().stream().map(BridgeService.ActivityView::what).toList();
        assertEquals(List.of("websiteAdded", "picked"), activity);
        assertEquals(List.of("websiteAdded"), fixture.service.uiState().notices().stream()
                .map(BridgeService.NoticeView::what).toList(), "a changed login is a notice");
    }

    @Test
    void aWebsiteOfTheSameSiteNeedsNoSecondYes() {
        String id = opened("login.shop.example");
        assertTrue(fixture.service.pickSites(id, fixture.shop).related());
        assertEquals(BridgeService.Decision.DONE, fixture.service.choosePick(id, fixture.shop, true, false));
        assertTrue(fixture.vault.details(fixture.shop).urls().contains("https://login.shop.example"));
        assertNull(fixture.service.pickSites(id, fixture.shop), "the picker is closed");
    }

    @Test
    void aWebsiteThatIsThereAlreadyIsNotAddedTwice() {
        fixture.service.choosePick(opened("github.com"), fixture.github, true, false);
        assertEquals(List.of("https://github.com/login"), fixture.vault.details(fixture.github).urls().subList(0, 1));
        assertEquals(List.of("picked"), fixture.service.activity().stream().map(BridgeService.ActivityView::what)
                .toList().subList(0, 1));
    }

    @Test
    void aReadOnlyVaultRefusesTheWebsiteAndGrantsNothing() throws Exception {
        fixture.vault.lockVault();
        Path copy = java.nio.file.Files.copy(dir.resolve("vault.db"), java.nio.file.Files.createDirectories(
                dir.resolve("backups")).resolve("vault-20261206T101500Z.db"));
        try (app.hatchlock.vault.SqliteVault readOnly = new app.hatchlock.vault.SqliteVault(copy,
                new app.hatchlock.FastTestKdf(), new java.security.SecureRandom());
             app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(
                     BridgeFixture.MASTER.toCharArray())) {
            readOnly.unlockVault(master);
            BridgeService service = new BridgeService(readOnly, fixture.store, new java.security.SecureRandom(),
                    fixture.clock, () -> fixture.nanos, fixture.hooks);
            service.attach(BridgeFixture.INSTANCE);
            TestExtension other = new TestExtension(service, CHROME);
            other.pairingId = extension.pairingId;
            other.pairingKey = extension.pairingKey;
            assertNull(TestExtension.error(other.hello(BridgeFixture.INSTANCE)));
            assertNull(other.pick("new.example").error());
            String id = service.uiState().pick().id();
            fixture.advance(Duration.ofSeconds(2));
            assertThrows(VaultReadOnlyException.class, () -> service.choosePick(id, fixture.github, true, true));
            assertEquals(0, other.candidates("https", "new.example", 443).json().path("candidates").size());
            assertEquals(BridgeService.Decision.DONE, service.choosePick(id, fixture.github, false, false),
                    "without the website it may still be chosen");
            assertEquals(1, other.candidates("https", "new.example", 443).json().path("candidates").size());
        }
    }
}
