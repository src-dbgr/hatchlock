package app.hatchlock.bridge;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.INSTANCE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * {@code copy} (docs/API.md "Browser bridge", docs/concepts/browser-extension.md 5.3): the app copies a username, a
 * password or a one-time code to the system clipboard; the value never crosses the bridge. A password or a code
 * counts against the secret budgets exactly like a fill and needs a re-prompt grant; a username counts as a lookup.
 * Every copy is a notice and a line of Browser activity.
 */
class BridgeCopyTest {

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;
    private String github;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        extension = fixture.paired(CHROME);
        github = extension.firstRef("github.com");
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    private java.time.LocalDate today() {
        return java.time.LocalDate.ofInstant(fixture.clock.now, fixture.clock.getZone());
    }

    private void secondLater() {
        fixture.advance(Duration.ofSeconds(1));
    }

    /** No secret value in the sealed answer, and no secret frame. */
    private static void holdsNoValue(TestExtension.Answer answer, String... values) {
        assertNull(answer.secret(), "a JSON answer, never a secret frame");
        String text = answer.json().toString();
        for (String value : values) {
            assertFalse(text.contains(value), text);
        }
    }

    @Test
    void thePasswordGoesOntoTheAppsClipboardNeverIntoTheAnswer() {
        TestExtension.Answer answer = extension.copy(github, "github.com", "password");
        assertNull(answer.error());
        assertEquals("copied", answer.json().path("type").asText());
        assertEquals("password", answer.json().path("what").asText());
        assertFalse(answer.json().has("period"), "only a code has a period");
        holdsNoValue(answer, "github-password");
        assertEquals(List.of("github-password"), fixture.hooks.copied);
    }

    @Test
    void theUsernameGoesOntoTheAppsClipboard() {
        TestExtension.Answer answer = extension.copy(github, "github.com", "username");
        assertEquals("copied", answer.json().path("type").asText());
        assertEquals("username", answer.json().path("what").asText());
        holdsNoValue(answer, "octo");
        assertEquals(List.of("octo"), fixture.hooks.copied);
    }

    @Test
    void theCodeAnswersItsPeriodAndTheSecondsLeftNeverTheCode() {
        String shop = extension.firstRef("accounts.shop.example");
        long epoch = fixture.clock.now.getEpochSecond();
        TestExtension.Answer answer = extension.copy(shop, "accounts.shop.example", "totp");
        JsonNode json = answer.json();
        assertEquals("copied", json.path("type").asText());
        assertEquals("totp", json.path("what").asText());
        assertEquals(30, json.path("period").asInt());
        assertEquals(30 - epoch % 30, json.path("remaining").asLong());
        assertEquals(4, json.size(), "type, what, period, remaining: nothing else");
        assertEquals(1, fixture.hooks.copied.size());
        String code = fixture.hooks.copied.getFirst();
        assertTrue(code.matches("\\d{6}"));
        holdsNoValue(answer, code);
    }

    @Test
    void copyTotpIsTheEarlierFormOfACodeCopyAndStillAnswersOk() {
        String shop = extension.firstRef("accounts.shop.example");
        TestExtension.Answer answer = extension.copyTotp(shop, "accounts.shop.example");
        assertEquals("{\"type\":\"ok\"}", answer.json().toString());
        assertEquals(1, fixture.hooks.copied.size());
        assertEquals("copiedCode", fixture.service.activity().getFirst().what());
    }

    @Test
    void refusesWhatIsNotAValueOfTheLoginAndACodeOfALoginWithout() {
        assertEquals("BAD_REQUEST", extension.copy(github, "github.com", "notes").error());
        assertEquals("NO_TOTP", extension.copy(github, "github.com", "totp").error());
        assertEquals("NOT_FOUND", extension.copy("AAAAAAAAAAAAAAAAAAAAAA", "github.com", "password").error());
        assertEquals("NOT_FOUND", extension.copy(github, "gist.github.com", "password").error(),
                "a ref belongs to its origin");
        assertTrue(fixture.hooks.copied.isEmpty());
        assertTrue(fixture.service.activity().isEmpty());
    }

    @Test
    void withoutAClipboardTheAnswerIsUnavailableAndNothingIsCounted() {
        fixture.hooks.noClipboard = true;
        assertEquals("UNAVAILABLE", extension.copy(github, "github.com", "password").error());
        assertTrue(fixture.service.activity().isEmpty());
        fixture.hooks.noClipboard = false;
        assertEquals("copied", extension.copy(github, "github.com", "password").json().path("type").asText(),
                "not rate limited: the failed copy released nothing");
    }

    @Test
    void aPasswordCopyCountsAgainstTheSecretBudgetsLikeAFill() {
        assertEquals("copied", extension.copy(github, "github.com", "password").json().path("type").asText());
        assertEquals("RATE_LIMITED", extension.copy(github, "github.com", "password").error(), "one a second");
        assertEquals("RATE_LIMITED", extension.secret(github, "github.com", "password").error(),
                "the same budget as a fill");
        secondLater();
        for (int i = 1; i < BridgeService.SECRETS_PER_UNLOCK; i++) { // fills and copies, one budget
            if (i % 2 == 1) {
                assertEquals("password", extension.secret(github, "github.com", "password").what());
            } else {
                assertEquals("copied", extension.copy(github, "github.com", "password").json().path("type").asText());
            }
            secondLater();
        }
        assertEquals(BridgeService.SECRETS_PER_UNLOCK, fixture.hooks.activity, "within the budget: activity");
        assertEquals("CONFIRM_IN_APP", extension.copy(github, "github.com", "password").error());
        BridgeService.ConfirmationView confirmation = fixture.service.uiState().confirmations().getFirst();
        assertEquals("secret", confirmation.kind());
        assertEquals("password", confirmation.what());
        fixture.advance(Duration.ofSeconds(1));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(confirmation.id()));
        assertEquals("copied", extension.copy(github, "github.com", "password").json().path("type").asText(),
                "allowed once");
        secondLater();
        assertEquals("CONFIRM_IN_APP", extension.copy(github, "github.com", "password").error(), "and only once");
        assertEquals(BridgeService.SECRETS_PER_UNLOCK + 1, fixture.store.dayCount(extension.pairingId, today()),
                "the day count too");
    }

    @Test
    void aUsernameCopyCountsAsALookupNotAsASecret() {
        assertEquals("copied", extension.copy(github, "github.com", "password").json().path("type").asText());
        assertEquals("copied", extension.copy(github, "github.com", "username").json().path("type").asText(),
                "not within the second of the password: no secret");
        assertEquals(1, fixture.store.dayCount(extension.pairingId, today()), "one secret only");
        assertEquals(1, fixture.hooks.activity, "a lookup is no activity");
        // firstRef was one lookup, the username copy a second: 8 more in this minute
        for (int i = 0; i < BridgeService.LOOKUPS_PER_MINUTE - 2; i++) {
            assertEquals("copied", extension.copy(github, "github.com", "username").json().path("type").asText());
        }
        assertEquals("RATE_LIMITED", extension.copy(github, "github.com", "username").error());
        assertEquals("RATE_LIMITED", extension.candidates("https", "github.com", 443).error(), "the same budget");
    }

    @Test
    void aProtectedLoginNeedsAGrantForItsPasswordAndCodeButNotForItsUsername() {
        String bank = extension.firstRef("bank.example");
        assertEquals("copied", extension.copy(bank, "bank.example", "username").json().path("type").asText(),
                "listed anyway");
        assertEquals("REPROMPT", extension.copy(bank, "bank.example", "password").error());
        assertEquals("REPROMPT", extension.copy(bank, "bank.example", "totp").error());
        assertEquals(List.of("jane"), fixture.hooks.copied);
        BridgeService.ConfirmationView request = fixture.service.uiState().confirmations().getFirst();
        assertEquals("reprompt", request.kind());
        assertEquals(BridgeService.Decision.DONE, fixture.service.grantReprompt(request.id()));
        assertEquals("copied", extension.copy(bank, "bank.example", "password").json().path("type").asText());
        secondLater();
        assertEquals("copied", extension.copy(bank, "bank.example", "totp").json().path("type").asText(),
                "the code of the same grant, within the minute");
        secondLater();
        assertEquals("REPROMPT", extension.copy(bank, "bank.example", "password").error(), "used up");
        assertEquals("bank-password", fixture.hooks.copied.get(1));
    }

    @Test
    void noBrowserAccessCopiesNothing() {
        fixture.vault.setBrowserAccess(false);
        assertEquals("NO_ACCESS", extension.copy(github, "github.com", "password").error());
        assertEquals("NO_ACCESS", extension.copy(github, "github.com", "username").error());
        assertTrue(fixture.hooks.copied.isEmpty());
    }

    @Test
    void aLockedVaultEndsTheSessionAndCopiesNothing() {
        fixture.vault.lockVault();
        assertEquals("LOCKED", extension.copy(github, "github.com", "password").error());
        fixture.unlock();
        extension.hello(INSTANCE);
        assertEquals("NOT_FOUND", extension.copy(github, "github.com", "password").error(), "refs die with it");
        assertTrue(fixture.hooks.copied.isEmpty());
    }

    @Test
    void everyCopyIsANoticeAndALineOfBrowserActivity() {
        String shop = extension.firstRef("accounts.shop.example");
        extension.copy(github, "github.com", "username");
        extension.copy(github, "github.com", "password");
        secondLater();
        extension.copy(shop, "accounts.shop.example", "totp");
        BridgeService.UiState state = fixture.service.uiState();
        assertEquals(List.of("copiedUsername", "copiedPassword", "copiedCode"),
                state.notices().stream().map(BridgeService.NoticeView::what).toList());
        assertEquals(List.of("GitHub", "GitHub", "Shop"),
                state.notices().stream().map(BridgeService.NoticeView::entry).toList());
        assertEquals("accounts.shop.example", state.notices().get(2).host());
        assertEquals(List.of("copiedCode", "copiedPassword", "copiedUsername"),
                fixture.service.activity().stream().map(BridgeService.ActivityView::what).toList(), "newest first");
    }

    @Test
    void aSiteMatchNeedsThePopupsConfirmationForItsPasswordAndCodeButNotItsUsername() {
        String shop = extension.firstRef("shop.example"); // accounts.shop.example: a site match
        assertEquals("CONFIRM_SITE", extension.copy(shop, "shop.example", "password").error());
        assertEquals("CONFIRM_SITE", extension.copy(shop, "shop.example", "totp").error());
        assertEquals("CONFIRM_SITE", extension.copy(shop, "shop.example", "password", false).error());
        assertEquals("CONFIRM_SITE", extension.copyTotp(shop, "shop.example").error(), "the earlier form too");
        assertTrue(fixture.hooks.copied.isEmpty(), "nothing copied, nothing counted");
        assertTrue(fixture.service.activity().isEmpty());
        assertEquals("copied", extension.copy(shop, "shop.example", "username").json().path("type").asText(),
                "a username is listed anyway");
        assertEquals("copied", extension.copy(shop, "shop.example", "password", true).json().path("type").asText());
        assertEquals(List.of("joe", "shop-password"), fixture.hooks.copied);
        secondLater();
        assertNull(extension.copy(github, "github.com", "password", false).error(), "an exact match needs no flag");
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"copy\",\"ref\":\"" + shop
                + "\",\"scheme\":\"https\",\"host\":\"shop.example\",\"port\":443,\"what\":\"password\","
                + "\"confirmed\":\"yes\"}").error(), "a boolean only");
        assertEquals("BAD_REQUEST", extension.request("{\"type\":\"secret\",\"ref\":\"" + shop
                + "\",\"scheme\":\"https\",\"host\":\"shop.example\",\"port\":443,\"what\":\"password\","
                + "\"confirmed\":true}").error(), "only a copy carries it");
    }

    @Test
    void aClipboardToolThatFailsAfterItGotTheValueCountsTheReleaseFailClosed() {
        fixture.hooks.clipboardFails = true;
        assertEquals("UNAVAILABLE", extension.copy(github, "github.com", "password").error());
        assertEquals(1, fixture.store.dayCount(extension.pairingId, today()), "counted: it may be on the clipboard");
        assertEquals("copiedPassword", fixture.service.activity().getFirst().what(), "and shown");
        assertEquals("RATE_LIMITED", extension.copy(github, "github.com", "password").error());
    }

    @Test
    void aLockOrAVaultSwitchClearsWhatWasCopied() {
        fixture.vault.lockVault();
        fixture.service.sweep();
        assertEquals(0, fixture.hooks.clears, "nothing was copied");
        fixture.unlock();
        extension.hello(INSTANCE);
        github = extension.firstRef("github.com");
        extension.copy(github, "github.com", "password");
        fixture.vault.lockVault();
        fixture.service.sweep(); // within a second of the lock
        assertEquals(1, fixture.hooks.clears);
        fixture.unlock();
        extension.hello(INSTANCE);
        github = extension.firstRef("github.com");
        extension.copy(github, "github.com", "username");
        fixture.relock(); // a lock and an unlock (as a switch: another unlock serial)
        fixture.service.sweep();
        assertEquals(2, fixture.hooks.clears);
    }

    @Test
    void theSecretOfAFillStaysAFrame() {
        TestExtension.Answer answer = extension.secret(github, "github.com", "password");
        assertEquals("github-password", new String(answer.secret(), StandardCharsets.UTF_8));
        assertTrue(fixture.hooks.copied.isEmpty(), "a fill copies nothing");
        assertEquals("password", fixture.service.activity().getFirst().what());
    }
}
