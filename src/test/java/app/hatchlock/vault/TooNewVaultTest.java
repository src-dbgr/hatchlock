package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A vault of a newer format (written by a newer Hatchlock) is the state TOO_NEW, not an error
 * while opening it; nothing is ever written to its file (DESIGN.md, section 9.11).
 */
class TooNewVaultTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    @ParameterizedTest
    @ValueSource(ints = {6, 7})
    void opensAsTooNewAndNothingTouchesTheFile(int format) {
        Path file = NewerFormats.copy(format, dir.resolve("vault.db"));
        String before = NewerFormats.sha256(file);
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            assertEquals(VaultService.State.TOO_NEW, vault.state());
            assertEquals(format, vault.tooNewFormat());
            assertFalse(vault.requiresKeyFile());
            VaultTooNewException unlock = assertThrows(VaultTooNewException.class, () -> vault.unlockVault(master()));
            assertEquals(format, unlock.format());
            assertThrows(VaultTooNewException.class, () -> vault.create(master()), "never creates over it");
            assertThrows(IllegalStateException.class, vault::entries);
            assertThrows(IllegalStateException.class,
                    () -> vault.add(new EntryDraft("site", "", "", ""), PasswordPolicy.DEFAULT));
            vault.lockVault();
            assertEquals(VaultService.State.TOO_NEW, vault.state());
        }
        assertEquals(before, NewerFormats.sha256(file), "byte-identical");
        assertFalse(Files.exists(dir.resolve("vault.db-journal")), "no journal was created");
    }

    @Test
    void theMessageNamesTheVersionThatReadsAKnownFormat() {
        assertEquals(java.util.Optional.of("2.0"), VaultFormat.firstVersionFor(6));
        assertTrue(VaultFormat.tooNewMessage(6).contains("vault format 6"));
        assertTrue(VaultFormat.tooNewMessage(6).contains("Install Hatchlock 2.0 or newer"));
        assertTrue(VaultFormat.tooNewMessage(6).contains("Nothing was changed."));
        assertTrue(VaultFormat.firstVersionFor(7).isEmpty());
        assertTrue(VaultFormat.tooNewMessage(7).contains("Install the latest Hatchlock"));
        assertEquals(VaultRepository.SCHEMA_VERSION, VaultFormat.CURRENT);
        // the table only names formats newer than this build's own
        assertTrue(VaultFormat.FIRST_VERSION.keySet().stream().allMatch(f -> f > VaultFormat.CURRENT));
    }

    @Test
    void theVersionIsReadWithoutWritingAndOnlyFromDatabases() throws Exception {
        Path file = NewerFormats.copy(6, dir.resolve("vault.db"));
        assertEquals(OptionalInt.of(6), VaultRepository.readOnlyVersion(file));
        Path notADatabase = Files.writeString(dir.resolve("text.db"), "not a database, but long enough to have a header");
        assertEquals(OptionalInt.empty(), VaultRepository.readOnlyVersion(notADatabase));
        assertEquals(OptionalInt.empty(), VaultRepository.readOnlyVersion(dir.resolve("missing.db")));
        assertFalse(Files.exists(dir.resolve("missing.db")), "a missing file is not created");
    }

    @Test
    void aSwitchableVaultStartsOnATooNewVaultAndSwitchesAway() {
        Path file = NewerFormats.copy(6, dir.resolve("vault.db"));
        String before = NewerFormats.sha256(file);
        try (SwitchableVault vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), RANDOM)) {
            assertEquals(VaultService.State.TOO_NEW, vaults.state(), "no exception from the constructor");
            assertEquals(6, vaults.tooNewFormat());
            vaults.openNew("work");
            assertEquals(VaultService.State.UNINITIALIZED, vaults.state());
            assertEquals(0, vaults.tooNewFormat());
            vaults.create(master());
            vaults.open("vault");
            assertEquals(VaultService.State.TOO_NEW, vaults.state());
            assertEquals(List.of("vault", "work"), vaults.names());
        }
        assertEquals(before, NewerFormats.sha256(file));
    }

    @Test
    void preUpdateBackupsOfANewerVersionAreFoundByName() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        assertEquals(List.of(), VaultFormat.preUpdateBackups(directory, "vault"), "no backups folder yet");
        Path backups = Files.createDirectories(dir.resolve("backups"));
        Path first = Files.createFile(backups.resolve("vault-before-format-6-g12-0a1b2c3d.db"));
        Files.createFile(backups.resolve("vault-20261201T101500Z.db")); // an ordinary backup
        Files.createFile(backups.resolve("vaults-before-format-6-g1-00000000.db")); // another vault
        Files.createDirectory(backups.resolve("vault-before-format-6-folder.db"));
        assertEquals(List.of(first), VaultFormat.preUpdateBackups(directory, "vault"));
    }
}
