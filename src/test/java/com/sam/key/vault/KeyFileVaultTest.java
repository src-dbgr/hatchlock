package com.sam.key.vault;

import com.sam.key.FastTestKdf;
import com.sam.key.crypto.KeyFile;
import com.sam.key.crypto.Secret;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The optional key file: what it must guarantee, tested against the real SQLite vault.
 */
class KeyFileVaultTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault vault() {
        return new SqliteVault(file(), new FastTestKdf(), RANDOM);
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    private static Secret master(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private static String text(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    @Test
    void vaultWithKeyFileNeedsTheRightKeyFileAndMaster() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM); KeyFile other = KeyFile.generate(RANDOM)) {
            SqliteVault created = vault();
            created.create(master(), keyFile);
            assertTrue(created.requiresKeyFile());
            created.lock();

            SqliteVault reopened = vault();
            assertTrue(reopened.requiresKeyFile());
            assertThrows(KeyFileRequiredException.class, () -> reopened.unlock(master(), null));
            assertThrows(WrongKeyFileException.class, () -> reopened.unlock(master(), other));
            assertThrows(WrongMasterException.class, () -> reopened.unlock(master("another passphrase!"), keyFile));
            assertEquals(VaultService.State.LOCKED, reopened.state());
            reopened.unlock(master(), keyFile);
            assertEquals(VaultService.State.UNLOCKED, reopened.state());
        }
    }

    @Test
    void withoutTheKeyFileNoRecordCanBeVerifiedEvenWithTheRightMaster() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            vault.create(master(), keyFile);
            vault.add(new EntryDraft("github.com", "", "sam", ""), PasswordPolicy.DEFAULT);
            vault.lock();
        }
        // An attacker with the file and even the right master, but without the key file:
        VaultRepository.Metadata metadata = new VaultRepository(file()).loadMetadata().orElseThrow();
        try (Secret vaultKey = new FastTestKdf().deriveKey(master(), metadata.salt(), metadata.kdf())) {
            assertThrows(RecordCipher.InvalidRecordException.class,
                    () -> RecordCipher.open(vaultKey, SqliteVault.CHECK_AAD, metadata.checkRecord()),
                    "the check record is no oracle without the key file");
            VaultRepository.Snapshot snapshot = new VaultRepository(file()).loadSnapshot();
            assertThrows(RecordCipher.InvalidRecordException.class,
                    () -> RecordCipher.open(vaultKey, Manifest.AAD, snapshot.manifest()));
        }
    }

    @Test
    void turningTheKeyFileOnAndOffChangesNoPassword() throws Exception {
        UUID id;
        String password;
        SqliteVault vault = vault();
        vault.create(master());
        id = vault.add(new EntryDraft("github.com", "", "sam", ""), PasswordPolicy.DEFAULT).id();
        vault.rotate(id, PasswordPolicy.DEFAULT);
        password = text(vault.password(id));
        String previous = text(vault.previousPassword(id, 0));

        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            vault.enableKeyFile(keyFile);
            assertTrue(vault.requiresKeyFile());
            assertEquals(password, text(vault.password(id)), "same session");
            vault.lock();

            SqliteVault reopened = vault();
            assertThrows(KeyFileRequiredException.class, () -> reopened.unlock(master(), null));
            reopened.unlock(master(), keyFile);
            assertEquals(password, text(reopened.password(id)));
            assertEquals(previous, text(reopened.previousPassword(id, 0)));

            reopened.disableKeyFile();
            reopened.lock();
        }
        SqliteVault plain = vault();
        assertFalse(plain.requiresKeyFile());
        plain.unlock(master());
        assertEquals(password, text(plain.password(id)));
        assertEquals(1, plain.entries().size());
    }

    @Test
    void replacingTheKeyFileInvalidatesTheOldOne() throws Exception {
        try (KeyFile first = KeyFile.generate(RANDOM); KeyFile second = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            vault.create(master(), first);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            vault.enableKeyFile(second);
            vault.lock();

            SqliteVault reopened = vault();
            assertThrows(WrongKeyFileException.class, () -> reopened.unlock(master(), first));
            reopened.unlock(master(), second);
            assertEquals(1, reopened.entries().size());
        }
    }

    @Test
    void removingTheKeyFileMarkerInTheDatabaseIsNoDowngrade() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            vault.create(master(), keyFile);
            vault.lock();
        }
        sql("UPDATE vault SET key_file_id = NULL");
        SqliteVault tampered = vault();
        assertFalse(tampered.requiresKeyFile());
        assertThrows(WrongMasterException.class, () -> tampered.unlock(master()),
                "the records are still sealed under the key file");
    }

    @Test
    void disablingWithoutKeyFileIsRejectedAndLockWipesTheRecordKey() throws Exception {
        SqliteVault vault = vault();
        vault.create(master());
        assertThrows(IllegalStateException.class, vault::disableKeyFile);
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            vault.enableKeyFile(keyFile);
        }
        var secrets = vault.secretsForTest();
        assertEquals(3, secrets.size(), "master, vault key and record key");
        vault.lock();
        for (Secret secret : secrets) {
            assertThrows(IllegalStateException.class, secret::bytes);
        }
    }

    @Test
    void reencryptionIsAWriteForTheManifest() throws Exception {
        SqliteVault vault = vault();
        vault.create(master());
        vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        long before = vault.generationForTest();
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            vault.enableKeyFile(keyFile);
            assertEquals(before + 1, vault.generationForTest());
            vault.lock();
            SqliteVault reopened = vault();
            reopened.unlock(master(), keyFile);
            assertEquals(before + 1, reopened.generationForTest());
        }
    }

    @Test
    void version2VaultsAreMigrated() throws Exception {
        UUID id;
        String password;
        SqliteVault vault = vault();
        vault.create(master());
        id = vault.add(new EntryDraft("github.com", "", "", ""), PasswordPolicy.DEFAULT).id();
        password = text(vault.password(id));
        vault.lock();
        // turn the file back into the previous schema
        sql("ALTER TABLE vault DROP COLUMN key_file_id", "PRAGMA user_version = 2");

        SqliteVault migrated = vault();
        assertFalse(migrated.requiresKeyFile());
        migrated.unlock(master());
        assertEquals(password, text(migrated.password(id)));
        assertEquals(3, userVersion());
    }

    private void sql(String... statements) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement()) {
            for (String sql : statements) {
                statement.execute(sql);
            }
        }
    }

    private int userVersion() throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("PRAGMA user_version")) {
            return row.getInt(1);
        }
    }
}
