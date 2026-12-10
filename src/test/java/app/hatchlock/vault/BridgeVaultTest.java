package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What the vault offers the browser bridge (docs/concepts/browser-extension.md 4.1, 5.4): the re-prompt rule that
 * ignores the app's window, codes as digits, the unlock number and the "browser access" setting.
 */
class BridgeVaultTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String RFC_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();
    private SqliteVault vault;
    private UUID flagged;
    private UUID plain;

    @BeforeEach
    void create() {
        vault = new SqliteVault(dir.resolve("vault.db"), kdf, RANDOM);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
        }
        flagged = vault.createStoredLogin(new EntryContent("login", "Bank", "jane", List.of("https://bank.example"), "",
                        List.of(), false, null, true), List.of(FieldDraft.totp("Code", "", RFC_KEY.toCharArray())),
                "bank-password".toCharArray()).id();
        plain = vault.createStoredLogin(new EntryContent("login", "Shop", "joe", List.of("https://shop.example"), "",
                List.of(), false, null), List.of(), "shop-password".toCharArray()).id();
    }

    @AfterEach
    void close() {
        vault.close();
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    @Test
    void theBridgeIgnoresTheAppsRepromptWindow() throws Exception {
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.verifyReEntry(new ReEntry.Master(master, null)); // an export, say: opens the app's window
        }
        assertTrue(vault.repromptOpenUntil().isPresent());
        assertEquals("bank-password", reveal(vault.password(flagged)), "the app's own view uses the window");
        assertThrows(ReEntryRequiredException.class, () -> vault.bridgePassword(flagged, false),
                "the bridge needs a grant of its own");
        assertThrows(ReEntryRequiredException.class, () -> vault.bridgeCode(flagged, false, Instant.ofEpochSecond(59)));
        assertEquals("bank-password", reveal(vault.bridgePassword(flagged, true)));
        assertEquals("shop-password", reveal(vault.bridgePassword(plain, false)), "entries without the flag");
    }

    @Test
    void codesAreDigitsWithLeadingZeros() {
        // RFC 6238, SHA-1, T = 59: 94287082 with 8 digits, 287082 with the default 6
        assertEquals("287082", reveal(vault.bridgeCode(flagged, true, Instant.ofEpochSecond(59))));
        assertThrows(NoSuchElementException.class, () -> vault.bridgeCode(plain, true, Instant.ofEpochSecond(59)));
        BridgeLogin login = vault.bridgeLogin(flagged);
        assertEquals(new BridgeLogin("Bank", "jane", true, true), login);
        assertFalse(vault.bridgeLogin(plain).hasTotp());
    }

    @Test
    void everyUnlockHasANumberOfItsOwn() throws Exception {
        long first = vault.unlockSerial();
        assertTrue(first > 0);
        vault.lockVault();
        assertEquals(0, vault.unlockSerial());
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        assertTrue(vault.unlockSerial() > first);
    }

    @Test
    void browserAccessIsAVaultSettingThatSurvivesALock() throws Exception {
        assertTrue(vault.browserAccess(), "on unless turned off");
        vault.setBrowserAccess(false);
        assertFalse(vault.browserAccess());
        vault.lockVault();
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        assertFalse(vault.browserAccess());
        vault.setBrowserAccess(true);
        assertTrue(vault.browserAccess());
    }
}
