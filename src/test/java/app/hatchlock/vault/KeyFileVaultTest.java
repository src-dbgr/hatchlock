package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;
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
            created.lockVault();

            SqliteVault reopened = vault();
            assertTrue(reopened.requiresKeyFile());
            assertThrows(KeyFileRequiredException.class, () -> reopened.unlockVault(master(), null));
            assertThrows(WrongKeyFileException.class, () -> reopened.unlockVault(master(), other));
            assertThrows(WrongMasterException.class, () -> reopened.unlockVault(master("another passphrase!"), keyFile));
            assertEquals(VaultService.State.LOCKED, reopened.state());
            reopened.unlockVault(master(), keyFile);
            assertEquals(VaultService.State.UNLOCKED, reopened.state());
        }
    }

    @Test
    void withoutTheKeyFileTheDataKeyCannotBeOpenedEvenWithTheRightMaster() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            vault.create(master(), keyFile);
            vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT);
            vault.lockVault();
        }
        // An attacker with the file and even the right master, but without the key file:
        VaultRepository.Metadata metadata = new VaultRepository(file()).loadMetadata().orElseThrow();
        try (Secret kek = new FastTestKdf().deriveKey(master(), metadata.kekSalt(), metadata.kdf())) {
            assertThrows(RecordCipher.InvalidRecordException.class,
                    () -> RecordCipher.open(kek, SqliteVault.DATA_KEY_AAD, metadata.wrappedDataKey()),
                    "the wrapped data key is no oracle without the key file");
            VaultRepository.Snapshot snapshot = new VaultRepository(file()).loadSnapshot();
            assertThrows(RecordCipher.InvalidRecordException.class,
                    () -> RecordCipher.open(kek, Manifest.AAD, snapshot.manifest()));
        }
    }

    @Test
    void turningTheKeyFileOnAndOffChangesNoPassword() throws Exception {
        UUID id;
        String password;
        SqliteVault vault = vault();
        vault.create(master());
        id = vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT).id();
        vault.rotate(id, PasswordPolicy.DEFAULT);
        password = text(vault.password(id));
        String previous = text(vault.previousPassword(id, 0));

        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            vault.enableKeyFile(keyFile, master());
            assertTrue(vault.requiresKeyFile());
            assertEquals(password, text(vault.password(id)), "same session");
            vault.lockVault();

            SqliteVault reopened = vault();
            assertThrows(KeyFileRequiredException.class, () -> reopened.unlockVault(master(), null));
            reopened.unlockVault(master(), keyFile);
            assertEquals(password, text(reopened.password(id)));
            assertEquals(previous, text(reopened.previousPassword(id, 0)));

            reopened.disableKeyFile(master());
            reopened.lockVault();
        }
        SqliteVault plain = vault();
        assertFalse(plain.requiresKeyFile());
        plain.unlockVault(master());
        assertEquals(password, text(plain.password(id)));
        assertEquals(1, plain.entries().size());
    }

    @Test
    void keyFileChangesOnlyReWrapTheDataKey() throws Exception {
        SqliteVault vault = vault();
        vault.create(master());
        vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT);
        vault.addStored(new EntryDraft("shop.example", "", "", ""), "stored password".toCharArray());
        Map<String, byte[]> records = records();
        byte[] keyring = column("keyring_record");
        byte[] wrapped = column("wrapped_dk");
        byte[] kekSalt = column("kek_salt");

        try (KeyFile first = KeyFile.generate(RANDOM); KeyFile second = KeyFile.generate(RANDOM)) {
            vault.enableKeyFile(first, master());
            assertRecordsUnchanged(records, keyring);
            byte[] withFirst = column("wrapped_dk");
            assertFalse(Arrays.equals(wrapped, withFirst), "the data key is wrapped anew");
            assertArrayEquals(kekSalt, column("kek_salt"), "the master is unchanged");

            vault.enableKeyFile(second, master());
            assertRecordsUnchanged(records, keyring);
            assertFalse(Arrays.equals(withFirst, column("wrapped_dk")));

            vault.disableKeyFile(master());
            assertRecordsUnchanged(records, keyring);
            vault.lockVault();
        }
        SqliteVault reopened = vault();
        reopened.unlockVault(master());
        assertEquals(2, reopened.entries().size());
    }

    private void assertRecordsUnchanged(Map<String, byte[]> records, byte[] keyring) throws Exception {
        Map<String, byte[]> now = records();
        assertEquals(records.keySet(), now.keySet());
        records.forEach((id, record) -> assertArrayEquals(record, now.get(id), "record " + id + " not re-encrypted"));
        assertArrayEquals(keyring, column("keyring_record"));
    }

    @Test
    void replacingTheKeyFileInvalidatesTheOldOne() throws Exception {
        try (KeyFile first = KeyFile.generate(RANDOM); KeyFile second = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            vault.create(master(), first);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            vault.enableKeyFile(second, master());
            vault.lockVault();

            SqliteVault reopened = vault();
            assertThrows(WrongKeyFileException.class, () -> reopened.unlockVault(master(), first));
            reopened.unlockVault(master(), second);
            assertEquals(1, reopened.entries().size());
        }
    }

    @Test
    void removingTheKeyFileMarkerInTheDatabaseIsNoDowngrade() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            vault.create(master(), keyFile);
            vault.lockVault();
        }
        sql("UPDATE vault SET key_file_id = NULL");
        SqliteVault tampered = vault();
        assertFalse(tampered.requiresKeyFile());
        assertThrows(WrongMasterException.class, () -> tampered.unlockVault(master()),
                "the data key is still wrapped with the key file");
    }

    @Test
    void disablingWithoutKeyFileIsRejectedAndLockWipesTheKeys() throws Exception {
        SqliteVault vault = vault();
        vault.create(master());
        assertThrows(NoKeyFileException.class, () -> vault.disableKeyFile(master()));
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            vault.enableKeyFile(keyFile, master());
        }
        var secrets = vault.secretsForTest();
        assertEquals(3, secrets.size(), "key encryption key, data key and record key");
        vault.lockVault();
        for (Secret secret : secrets) {
            assertThrows(IllegalStateException.class, secret::bytes);
        }
    }

    @Test
    void keyFileChangeIsAWriteForTheManifest() throws Exception {
        SqliteVault vault = vault();
        vault.create(master());
        vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        long before = vault.generationForTest();
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            vault.enableKeyFile(keyFile, master());
            assertEquals(before + 1, vault.generationForTest());
            vault.lockVault();
            SqliteVault reopened = vault();
            reopened.unlockVault(master(), keyFile);
            assertEquals(before + 1, reopened.generationForTest());
        }
    }

    @Test
    void anOldWrappedDataKeyCannotBeSwappedBackIn() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            vault.create(master(), keyFile);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            byte[] oldWrapped = column("wrapped_dk");
            byte[] oldId = column("key_file_id");
            vault.disableKeyFile(master()); // e.g. because the key file was lost to an attacker... then turned off
            vault.lockVault();
            // the attacker restores the header of the time with the key file, keeping the rest
            try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
                 PreparedStatement update = connection.prepareStatement(
                         "UPDATE vault SET wrapped_dk = ?, key_file_id = ? WHERE id = 1")) {
                update.setBytes(1, oldWrapped);
                update.setBytes(2, oldId);
                update.executeUpdate();
            }
            SqliteVault reopened = vault();
            assertThrows(VaultCorruptedException.class, () -> reopened.unlockVault(master(), keyFile),
                    "the manifest covers the header");
            assertTrue(reopened.secretsForTest().isEmpty());
        }
    }

    @Test
    void keyFileChangesNeedTheCurrentMaster() throws Exception {
        SqliteVault vault = vault();
        vault.create(master());
        byte[] wrapped = column("wrapped_dk");
        try (KeyFile keyFile = KeyFile.generate(RANDOM); Secret wrong = master("not the master passphrase")) {
            assertThrows(WrongMasterException.class, () -> vault.enableKeyFile(keyFile, wrong));
            assertFalse(vault.requiresKeyFile());
            assertArrayEquals(wrapped, column("wrapped_dk"), "nothing written");
            assertThrows(NoKeyFileException.class, () -> vault.disableKeyFile(wrong), "checked before the master");

            vault.enableKeyFile(keyFile, master());
            byte[] withKeyFile = column("wrapped_dk");
            assertThrows(WrongMasterException.class, () -> vault.disableKeyFile(wrong));
            assertTrue(vault.requiresKeyFile());
            assertArrayEquals(withKeyFile, column("wrapped_dk"), "nothing written");
            vault.disableKeyFile(master());
            assertFalse(vault.requiresKeyFile());
        }
    }

    private Map<String, byte[]> records() throws Exception {
        Map<String, byte[]> records = new TreeMap<>();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement()) {
            for (String table : new String[] {"entries", "secrets"}) {
                try (ResultSet rows = statement.executeQuery("SELECT id, record FROM " + table)) {
                    while (rows.next()) {
                        records.put(table + "/" + rows.getString(1), rows.getBytes(2));
                    }
                }
            }
        }
        return records;
    }

    private byte[] column(String name) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT " + name + " FROM vault WHERE id = 1")) {
            assertTrue(row.next());
            return row.getBytes(1);
        }
    }

    private void sql(String... statements) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement()) {
            for (String sql : statements) {
                statement.execute(sql);
            }
        }
    }
}
