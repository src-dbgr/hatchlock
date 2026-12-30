package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.RefusedException;
import app.hatchlock.PasswordManager;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static app.hatchlock.vault.SyncedDevices.RANDOM;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.id;
import static app.hatchlock.vault.SyncedDevices.master;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The keys of imported tokens in a merge (docs/sync-1.md 9.6). */
class MergeKeyringTest {

    @TempDir
    Path dir;

    private static Token foreign() {
        try (Secret master = master()) {
            return new PasswordManager(new FastTestKdf(), RANDOM).generate(master, PasswordPolicy.DEFAULT,
                    KdfParameters.MINIMUM, 1).getFirst().token();
        }
    }

    private static UUID imported(SqliteVault vault, String site, Token token) throws Exception {
        try (Secret master = master()) {
            return vault.importToken(draft(site, ""), token, new ReEntry.Master(master, null)).id();
        }
    }

    private static SqliteVault open(Path file, KeyDerivationFunction kdf) throws Exception {
        SqliteVault vault = SqliteVault.open(file, kdf, RANDOM);
        vault.unlockVault(master());
        return vault;
    }

    /** 90 keys here and 90 other ones in the copy, whose entries were all deleted here since. */
    @Test
    void onlyKeysThatTheResultNeedsCountAgainstTheLimit() throws Exception {
        Path live = dir.resolve("vault.db");
        Path copy = dir.resolve("copy.db");
        try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
            for (int i = 0; i < 90; i++) {
                imported(vault, "old " + i, foreign());
            }
        }
        Files.copy(live, copy);
        try (SqliteVault vault = open(live, new FastTestKdf())) {
            for (Entry entry : vault.entries()) {
                vault.delete(entry.id());
            }
            for (int i = 0; i < 90; i++) {
                imported(vault, "new " + i, foreign());
            }
            assertEquals(90, vault.keyringSizeForTest());
            vault.mergeCopy(copy);
            assertEquals(90, vault.keyringSizeForTest());
            assertEquals(90, vault.entries().size());
        }
    }

    /** The copy's key belongs to an entry that was deleted here: the two keys contradict each other all the same. */
    @Test
    void oneKeyIdWithTwoKeysRefusesTheMergeAlsoForADeletedEntry() throws Exception {
        Token token = foreign();
        KeyDerivationFunction other = (passphrase, salt, parameters) -> {
            Secret key = new FastTestKdf().deriveKey(passphrase, salt, parameters);
            if (Arrays.equals(salt, token.salt())) {
                key.bytes()[0] ^= 1;
            }
            return key;
        };
        Path live = dir.resolve("vault.db");
        Path copy = dir.resolve("copy.db");
        try (SqliteVault vault = SqliteVault.open(live, other, RANDOM)) {
            TestVaults.create(vault, master());
            imported(vault, "deleted.example", token);
        }
        Files.copy(live, copy);
        try (SqliteVault vault = open(live, new FastTestKdf())) {
            vault.delete(id(vault, "deleted.example"));
            assertEquals(0, vault.keyringSizeForTest());
            imported(vault, "kept.example", token);
            String before = NewerFormats.sha256(live);
            RefusedException refused = assertThrows(RefusedException.class, () -> vault.mergeCopy(copy));
            assertEquals("keyring-conflict", refused.data().get("problem"));
            assertEquals(before, NewerFormats.sha256(live));
        }
    }

    @Test
    void theKeysOfTwoDevicesAreBothTakenOver() throws Exception {
        SyncedDevices devices = new SyncedDevices(dir);
        try (SqliteVault mac = devices.first("mac", "a.example"); SqliteVault pc = devices.join("pc", "mac");
             SqliteVault tablet = devices.join("tablet", "mac")) {
            imported(mac, "mac.example", foreign());
            imported(pc, "pc.example", foreign());
            imported(tablet, "tablet.example", foreign());
            devices.publish(pc);
            devices.publish(tablet);
            assertTrue(mac.mergeSnapshots(devices.pullAll(mac)).changed());
            assertEquals(3, mac.keyringSizeForTest());
            for (String site : List.of("mac.example", "pc.example", "tablet.example")) {
                try (Password password = mac.password(id(mac, site))) {
                    assertTrue(password.length() > 0);
                }
            }
        }
    }
}
