package app.hatchlock.bridge;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.INSTANCE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Who may get what (docs/concepts/browser-extension.md 4.1, 5.4, 5.5): revocation across instances, "No browser
 * access", the locked vault, and the single-use re-prompt grant.
 */
class BridgeAccessTest {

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

    @Test
    void aRemovalInOneInstanceEndsTheSessionsOfAnother() throws Exception {
        Path other = Files.createDirectory(dir.resolve("other"));
        try (BridgeFixture second = new BridgeFixture(other, fixture.files)) { // another vault folder, same computer
            TestExtension first = fixture.paired(CHROME);
            TestExtension there = new TestExtension(second.service, CHROME);
            there.pairingId = first.pairingId;
            there.pairingKey = first.pairingKey;
            assertNull(TestExtension.error(there.hello(INSTANCE)), "one pairing serves every instance");
            assertNull(there.candidates("https", "github.com", 443).error());

            assertTrue(fixture.service.removePairing(first.pairingId));
            assertEquals("UNPAIRED", there.candidates("https", "github.com", 443).error(), "at its next request");
            assertEquals("NO_SESSION", there.candidates("https", "github.com", 443).error());
            assertEquals("UNPAIRED", TestExtension.error(there.hello(INSTANCE)));
            assertEquals("NO_SESSION", first.candidates("https", "github.com", 443).error(), "ended at once here");
        }
    }

    @Test
    void aPairingFileWithAnotherKeyEndsTheSession() {
        TestExtension extension = fixture.paired(CHROME);
        String file = new String(fixture.files.files.get(extension.pairingId), StandardCharsets.US_ASCII);
        int key = file.indexOf("key=") + 4;
        char c = file.charAt(key);
        String changed = file.substring(0, key) + (c == 'A' ? 'B' : 'A') + file.substring(key + 1);
        fixture.files.files.put(extension.pairingId, changed.getBytes(StandardCharsets.US_ASCII));
        assertEquals("UNPAIRED", extension.candidates("https", "github.com", 443).error());
    }

    @Test
    void aVaultWithoutBrowserAccessListsNothing() {
        TestExtension extension = fixture.paired(CHROME);
        fixture.vault.setBrowserAccess(false);
        assertEquals("NO_ACCESS", extension.candidates("https", "github.com", 443).error());
        assertEquals("NO_ACCESS", TestExtension.error(extension.hello(INSTANCE)));
        fixture.vault.setBrowserAccess(true);
        extension.hello(INSTANCE);
        assertNull(extension.candidates("https", "github.com", 443).error());
    }

    @Test
    void aLockEndsEverySessionAndALockedVaultAnswersLocked() {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        fixture.vault.lockVault();
        assertEquals("LOCKED", extension.secret(ref, "github.com", "password").error());
        assertEquals("LOCKED", TestExtension.error(extension.hello(INSTANCE)));
        fixture.unlock();
        assertEquals("NO_SESSION", extension.secret(ref, "github.com", "password").error(), "the session is gone");
        extension.hello(INSTANCE);
        assertEquals("NOT_FOUND", extension.secret(ref, "github.com", "password").error(), "refs die with it");
    }

    @Test
    void aSessionOfAnEarlierUnlockEndsWithOtherVault() {
        TestExtension extension = fixture.paired(CHROME);
        fixture.relock();
        assertEquals("OTHER_VAULT", extension.candidates("https", "github.com", 443).error());
    }

    @Test
    void aRepromptEntryNeedsAGrantInTheAppForOneFill() {
        TestExtension extension = fixture.paired(CHROME);
        TestExtension.Answer list = extension.candidates("https", "bank.example", 443);
        assertTrue(list.json().path("candidates").path(0).path("reprompt").asBoolean(), "listed with its flag");
        String ref = list.json().path("candidates").path(0).path("ref").asText();
        assertEquals("jane", new String(extension.secret(ref, "bank.example", "username").secret(),
                StandardCharsets.UTF_8), "the username needs no grant");
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error());
        assertEquals("REPROMPT", extension.copyTotp(ref, "bank.example").error());

        BridgeService.ConfirmationView request = fixture.service.uiState().confirmations().getFirst();
        assertEquals("reprompt", request.kind());
        assertEquals("Bank", request.entry());
        assertEquals("bank.example", request.host());
        assertEquals(BridgeService.Decision.NOT_FOUND, fixture.service.allow(request.id()),
                "\"Allow once\" is no re-entry");
        assertEquals(BridgeService.Decision.DONE, fixture.service.grantReprompt(request.id()));

        assertEquals("bank-password", new String(extension.secret(ref, "bank.example", "password").secret(),
                StandardCharsets.UTF_8));
        fixture.advance(Duration.ofSeconds(30));
        assertTrue(new String(extension.secret(ref, "bank.example", "totp").secret(), StandardCharsets.US_ASCII)
                .matches("\\d{6}"), "the code of the same fill, within the minute");
        fixture.advance(Duration.ofSeconds(2));
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error(), "used up by the fill");
    }

    @Test
    void aGrantIsForOnePairingAndOneOriginAndEndsWithALock() {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("bank.example");
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error());
        fixture.service.grantReprompt(fixture.service.uiState().confirmations().getFirst().id());
        fixture.relock();
        extension.hello(INSTANCE);
        ref = extension.firstRef("bank.example");
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error(), "ended by the lock");

        fixture.service.grantReprompt(fixture.service.uiState().confirmations().getFirst().id());
        fixture.advance(Duration.ofMinutes(2).plusSeconds(1));
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error(), "valid for two minutes");
    }

    @Test
    void theAppsOwnRepromptWindowGivesTheBrowserNothing() throws Exception {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("bank.example");
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(
                BridgeFixture.MASTER.toCharArray())) {
            fixture.vault.verifyReEntry(new app.hatchlock.vault.ReEntry.Master(master, null)); // an export, say
        }
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error());
    }
}
