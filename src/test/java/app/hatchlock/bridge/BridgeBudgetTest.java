package app.hatchlock.bridge;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.INSTANCE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The limits that hold even against a compromised extension (docs/concepts/browser-extension.md 5.2, 5.5): one
 * secret a second, 20 per unlock, 60 per pairing and day, 10 lookups a minute and 200 per unlock; lookups never
 * count as activity, secrets only within the budget; beyond a budget a click in the app, not before a second.
 */
class BridgeBudgetTest {

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;
    private String ref;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        extension = fixture.paired(CHROME);
        ref = extension.firstRef("github.com");
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    private TestExtension.Answer password() {
        return extension.secret(ref, "github.com", "password");
    }

    private void secondLater() {
        fixture.advance(Duration.ofSeconds(1));
    }

    @Test
    void atMostOneSecretASecondButUsernamesAreFree() {
        assertEquals("password", password().what());
        assertEquals("RATE_LIMITED", password().error());
        assertEquals("username", extension.secret(ref, "github.com", "username").what(), "not counted");
        secondLater();
        assertEquals("password", password().what());
    }

    @Test
    void twentySecretsPerUnlockThenEachOneNeedsAClickInTheApp() {
        for (int i = 0; i < BridgeService.SECRETS_PER_UNLOCK; i++) {
            assertEquals("password", password().what(), "secret " + (i + 1));
            secondLater();
        }
        assertEquals(BridgeService.SECRETS_PER_UNLOCK, fixture.hooks.activity, "within the budget: activity");
        assertEquals("CONFIRM_IN_APP", password().error());
        assertEquals("CONFIRM_IN_APP", password().error());
        BridgeService.UiState state = fixture.service.uiState();
        assertEquals(1, state.confirmations().size(), "the same request is asked once");
        BridgeService.ConfirmationView confirmation = state.confirmations().getFirst();
        assertEquals("secret", confirmation.kind());
        assertEquals("GitHub", confirmation.entry());
        assertEquals("github.com", confirmation.host());
        assertEquals("Work profile", confirmation.label());

        assertEquals(BridgeService.Decision.TOO_EARLY, fixture.service.allow(confirmation.id()),
                "not within a second of being shown");
        fixture.advance(Duration.ofMillis(1000));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(confirmation.id()));
        assertEquals("password", password().what(), "allowed once");
        assertEquals(BridgeService.SECRETS_PER_UNLOCK, fixture.hooks.activity, "beyond the budget: no activity");
        secondLater();
        assertEquals("CONFIRM_IN_APP", password().error(), "and only once");

        fixture.relock();
        extension.hello(INSTANCE);
        ref = extension.firstRef("github.com");
        assertEquals("password", password().what(), "every unlock starts a new budget");
        assertTrue(fixture.service.uiState().confirmations().isEmpty(), "a lock ends the open confirmations");
    }

    @Test
    void refusingDropsTheRequest() {
        for (int i = 0; i < BridgeService.SECRETS_PER_UNLOCK; i++) {
            password();
            secondLater();
        }
        assertEquals("CONFIRM_IN_APP", password().error());
        String id = fixture.service.uiState().confirmations().getFirst().id();
        assertEquals(BridgeService.Decision.DONE, fixture.service.refuse(id));
        assertTrue(fixture.service.uiState().confirmations().isEmpty());
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.allow(id));
    }

    @Test
    void sixtySecretsPerPairingAndDayAcrossUnlocks() {
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < BridgeService.SECRETS_PER_UNLOCK; i++) {
                assertEquals("password", password().what());
                secondLater();
            }
            fixture.relock();
            extension.hello(INSTANCE);
            ref = extension.firstRef("github.com");
        }
        String day = new String(fixture.files.files.get(extension.pairingId + ".day"), StandardCharsets.US_ASCII);
        assertEquals("date=2026-12-10\ncount=60\n", day);
        assertEquals("CONFIRM_IN_APP", password().error(), "a fresh unlock, but the day's cap is reached");
        assertTrue(fixture.service.uiState().confirmations().getFirst().daily());

        fixture.advance(Duration.ofDays(1));
        assertEquals("password", password().what(), "the next day");
    }

    @Test
    void aDayCountThatCannotBeReadAllowsNothingMore() {
        fixture.files.files.put(extension.pairingId + ".day", "date=2026-12-10\ncount=abc\n".getBytes(StandardCharsets.US_ASCII));
        assertEquals("CONFIRM_IN_APP", password().error());
    }

    @Test
    void lookupsAreLimitedPerMinuteAndPerUnlockAndNeverCountAsActivity() {
        // setUp made one lookup
        for (int i = 1; i < BridgeService.LOOKUPS_PER_MINUTE; i++) {
            assertNull(extension.candidates("https", "github.com", 443).error());
        }
        assertEquals("RATE_LIMITED", extension.candidates("https", "github.com", 443).error());
        assertEquals(0, fixture.hooks.activity, "lookups are never activity");
        int done = BridgeService.LOOKUPS_PER_MINUTE;
        while (done < BridgeService.LOOKUPS_PER_UNLOCK) {
            fixture.advance(Duration.ofMinutes(1));
            for (int i = 0; i < BridgeService.LOOKUPS_PER_MINUTE && done < BridgeService.LOOKUPS_PER_UNLOCK; i++, done++) {
                assertNull(extension.candidates("https", "github.com", 443).error());
            }
        }
        fixture.advance(Duration.ofMinutes(1));
        assertEquals("CONFIRM_IN_APP", extension.candidates("https", "github.com", 443).error());
        BridgeService.ConfirmationView confirmation = fixture.service.uiState().confirmations().getFirst();
        assertEquals("lookups", confirmation.kind());
        fixture.advance(Duration.ofSeconds(1));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(confirmation.id()));
        assertNull(extension.candidates("https", "github.com", 443).error(), "200 more lookups");
        assertEquals(0, fixture.hooks.activity);
    }

    @Test
    void lookupsThatNameALookalikeCountAgainstTheSameLimits() {
        // setUp made one lookup
        for (int i = 1; i < BridgeService.LOOKUPS_PER_MINUTE; i++) {
            TestExtension.Answer answer = extension.candidates("https", "g1thub.com", 443);
            assertNull(answer.error());
            assertEquals("github.com", answer.json().path("lookalike").path("host").asText());
        }
        assertEquals("RATE_LIMITED", extension.candidates("https", "g1thub.com", 443).error());
        int done = BridgeService.LOOKUPS_PER_MINUTE;
        while (done < BridgeService.LOOKUPS_PER_UNLOCK) {
            fixture.advance(Duration.ofMinutes(1));
            for (int i = 0; i < BridgeService.LOOKUPS_PER_MINUTE && done < BridgeService.LOOKUPS_PER_UNLOCK; i++, done++) {
                assertNull(extension.candidates("https", "github-login.example", 443).error());
            }
        }
        fixture.advance(Duration.ofMinutes(1));
        assertEquals("CONFIRM_IN_APP", extension.candidates("https", "g1thub.com", 443).error());
    }

    @Test
    void releasedSecretsAppearAsNoticesUntilSeenAlsoAcrossALock() {
        password();
        secondLater();
        String bankRef = extension.firstRef("accounts.shop.example");
        extension.copyTotp(bankRef, "accounts.shop.example");
        assertEquals(1, fixture.hooks.copied.size());
        assertTrue(fixture.hooks.copied.getFirst().matches("\\d{6}"), "the app copies the code itself");
        BridgeService.UiState state = fixture.service.uiState();
        assertEquals(2, state.notices().size());
        assertEquals("password", state.notices().getFirst().what());
        assertEquals("copiedCode", state.notices().get(1).what());
        assertEquals("Shop", state.notices().get(1).entry());

        fixture.vault.lockVault();
        assertTrue(fixture.service.uiState().notices().isEmpty(), "nothing of the vault shows while locked");
        fixture.unlock();
        assertEquals(2, fixture.service.uiState().notices().size(), "kept across the lock until seen");
        fixture.service.seen(java.util.List.of(state.notices().getFirst().id()));
        assertEquals(1, fixture.service.uiState().notices().size());
        fixture.service.seen(null);
        assertTrue(fixture.service.uiState().notices().isEmpty());
        assertEquals(2, fixture.service.activity().size(), "Browser activity keeps them");
        assertEquals("copiedCode", fixture.service.activity().getFirst().what(), "newest first");
    }
}
