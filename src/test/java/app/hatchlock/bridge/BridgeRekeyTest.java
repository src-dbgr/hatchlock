package app.hatchlock.bridge;

import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.RecoveryCodeOffer;
import app.hatchlock.vault.TestVaults;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.INSTANCE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * A re-key and the browser bridge (concept unlock-and-recovery 9.2, browser-extension 4.1): it ends every session
 * opened under the former key at once, as a lock does, and keeps the pairing; a new session gets the same password.
 */
class BridgeRekeyTest {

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
    void aReKeyEndsTheSessionsAndKeepsThePairing() throws Exception {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        byte[] before = extension.secret(ref, "github.com", "password").secret();

        try (Secret master = Secret.fromPassphrase(BridgeFixture.MASTER.toCharArray());
             Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
            ReEntry.Master reEntry = new ReEntry.Master(master, null);
            try (RecoveryCodeOffer offer = fixture.vault.offerRekey(reEntry, next, null, false)) {
                fixture.vault.rekey(reEntry, next, null, false, TestVaults.confirm(offer));
            }
        }
        fixture.service.sweep(); // what the app does after every request of its own
        assertNotNull(extension.candidates("https", "github.com", 443).error(), "the session of the former key is gone");
        assertEquals("NO_SESSION", extension.secret(ref, "github.com", "password").error());

        assertNull(TestExtension.error(extension.hello(INSTANCE)), "the pairing stays: a new session opens");
        String again = extension.firstRef("github.com");
        fixture.advance(java.time.Duration.ofSeconds(2)); // one secret a second
        TestExtension.Answer answer = extension.secret(again, "github.com", "password");
        assertNull(answer.error());
        assertArrayEquals(before, answer.secret(), "the same password");
    }
}
