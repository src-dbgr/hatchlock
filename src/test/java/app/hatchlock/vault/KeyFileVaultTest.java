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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The optional key file of the master slot: what it must guarantee, tested against the real
 * SQLite vault. Every key file change writes a new master slot from a typed master (concept 3.1).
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

    /** Turns the key file on or replaces it: same master, the current key file as re-entry. */
    private static void enable(SqliteVault vault, KeyFile keyFile, KeyFile current) throws Exception {
        vault.setMaster(new ReEntry.Master(master(), current), master(), keyFile);
    }

    private static void disable(SqliteVault vault, KeyFile current) throws Exception {
        vault.setMaster(new ReEntry.Master(master(), current), master(), null);
    }

    @Test
    void vaultWithKeyFileNeedsTheRightKeyFileAndMaster() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM); KeyFile other = KeyFile.generate(RANDOM)) {
            SqliteVault created = vault();
            TestVaults.create(created, master(), keyFile);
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
    void withoutTheKeyFileTheMasterSlotCannotBeOpenedEvenWithTheRightMaster() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            TestVaults.create(vault, master(), keyFile);
            vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT);
            vault.lockVault();
        }
        // An attacker with the file and even the right master, but without the key file:
        Slot slot = masterSlot();
        SlotParams.Master params = (SlotParams.Master) slot.decodedParams().orElseThrow();
        try (Secret kek = new FastTestKdf().deriveKey(master(), params.kekSalt(), params.kdf())) {
            assertThrows(RecordCipher.InvalidRecordException.class, () -> RecordCipher.open(kek, slot.aad(), slot.wrapped()),
                    "the master slot is no oracle without the key file");
            byte[] manifestRecord = new VaultRepository(file()).manifestRecord().orElseThrow();
            assertThrows(RecordCipher.InvalidRecordException.class,
                    () -> RecordCipher.open(kek, Manifest.AAD, manifestRecord));
        }
    }

    @Test
    void turningTheKeyFileOnAndOffChangesNoPassword() throws Exception {
        UUID id;
        String password;
        SqliteVault vault = vault();
        TestVaults.create(vault, master());
        id = vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT).id();
        vault.rotate(id, PasswordPolicy.DEFAULT);
        password = text(vault.password(id));
        String previous = text(vault.previousPassword(id, 0));

        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            enable(vault, keyFile, null);
            assertTrue(vault.requiresKeyFile());
            assertEquals(password, text(vault.password(id)), "same session");
            vault.lockVault();

            SqliteVault reopened = vault();
            assertThrows(KeyFileRequiredException.class, () -> reopened.unlockVault(master(), null));
            reopened.unlockVault(master(), keyFile);
            assertEquals(password, text(reopened.password(id)));
            assertEquals(previous, text(reopened.previousPassword(id, 0)));

            assertThrows(KeyFileRequiredException.class, () -> disable(reopened, null),
                    "removing the key file needs it as re-entry");
            disable(reopened, keyFile);
            reopened.lockVault();
        }
        SqliteVault plain = vault();
        assertFalse(plain.requiresKeyFile());
        plain.unlockVault(master());
        assertEquals(password, text(plain.password(id)));
        assertEquals(1, plain.entries().size());
    }

    @Test
    void keyFileChangesOnlyWriteANewMasterSlot() throws Exception {
        SqliteVault vault = vault();
        TestVaults.create(vault, master());
        vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT);
        vault.addStored(new EntryDraft("shop.example", "", "", ""), "stored password".toCharArray());
        Map<String, byte[]> records = records();
        byte[] keyring = column("keyring_record");
        Slot original = masterSlot();

        try (KeyFile first = KeyFile.generate(RANDOM); KeyFile second = KeyFile.generate(RANDOM)) {
            enable(vault, first, null);
            assertRecordsUnchanged(records, keyring);
            Slot withFirst = masterSlot();
            assertFalse(Arrays.equals(original.id(), withFirst.id()), "a new slot");
            assertFalse(Arrays.equals(original.wrapped(), withFirst.wrapped()), "the data key is wrapped anew");
            SlotParams.Master before = (SlotParams.Master) original.decodedParams().orElseThrow();
            SlotParams.Master after = (SlotParams.Master) withFirst.decodedParams().orElseThrow();
            assertArrayEquals(before.kekSalt(), after.kekSalt(), "the master is unchanged, so is its salt");
            assertArrayEquals(first.id(), after.keyFileId());
            assertEquals(2, slots().size(), "the new master slot replaced the old one; the recovery slot stays");

            enable(vault, second, first);
            assertRecordsUnchanged(records, keyring);
            assertFalse(Arrays.equals(withFirst.wrapped(), masterSlot().wrapped()));

            disable(vault, second);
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
            TestVaults.create(vault, master(), first);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            assertThrows(WrongKeyFileException.class, () -> enable(vault, second, second), "the current key file is needed");
            enable(vault, second, first);
            vault.lockVault();

            SqliteVault reopened = vault();
            assertThrows(WrongKeyFileException.class, () -> reopened.unlockVault(master(), first));
            reopened.unlockVault(master(), second);
            assertEquals(1, reopened.entries().size());
        }
    }

    @Test
    void clearingTheKeyFileFlagInTheParametersIsNoDowngrade() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            TestVaults.create(vault, master(), keyFile);
            vault.lockVault();
        }
        Slot slot = masterSlot();
        SlotParams.Master params = (SlotParams.Master) slot.decodedParams().orElseThrow();
        byte[] withoutKeyFile = new SlotParams.Master(params.kekSalt(), params.kdf(), null).encode();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             PreparedStatement update = connection.prepareStatement("UPDATE slots SET params = ? WHERE kind = 1")) {
            update.setBytes(1, withoutKeyFile);
            update.executeUpdate();
        }
        SqliteVault tampered = vault();
        assertFalse(tampered.requiresKeyFile());
        assertThrows(WrongMasterException.class, () -> tampered.unlockVault(master()),
                "the aad covers the parameters, and the key file is mixed into the slot key");
    }

    @Test
    void removingAKeyFileThatIsNotThereIsRefusedAndLockWipesTheKeys() throws Exception {
        SqliteVault vault = vault();
        TestVaults.create(vault, master());
        assertThrows(SameMasterException.class, () -> disable(vault, null), "nothing would change");
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            enable(vault, keyFile, null);
        }
        var secrets = vault.secretsForTest();
        assertEquals(2, secrets.size(), "the data key and the record key: no key encryption key is kept");
        vault.lockVault();
        for (Secret secret : secrets) {
            assertThrows(IllegalStateException.class, secret::bytes);
        }
    }

    @Test
    void keyFileChangeIsAWriteForTheManifest() throws Exception {
        SqliteVault vault = vault();
        TestVaults.create(vault, master());
        vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        long before = vault.generationForTest();
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            enable(vault, keyFile, null);
            assertEquals(before + 1, vault.generationForTest());
            vault.lockVault();
            SqliteVault reopened = vault();
            reopened.unlockVault(master(), keyFile);
            assertEquals(before + 1, reopened.generationForTest());
        }
    }

    @Test
    void anOldMasterSlotCannotBeSwappedBackIn() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            TestVaults.create(vault, master(), keyFile);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            Slot old = masterSlot();
            disable(vault, keyFile); // e.g. because the key file was lost to an attacker... then turned off
            vault.lockVault();
            // the attacker restores the slot of the time with the key file, keeping the rest
            try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
                 Statement delete = connection.createStatement();
                 PreparedStatement insert = connection.prepareStatement(
                         "INSERT INTO slots (id, kind, params, wrapped, meta) VALUES (?, ?, ?, ?, ?)")) {
                delete.executeUpdate("DELETE FROM slots");
                insert.setBytes(1, old.id());
                insert.setInt(2, old.kind());
                insert.setBytes(3, old.params());
                insert.setBytes(4, old.wrapped());
                insert.setBytes(5, old.meta());
                insert.executeUpdate();
            }
            SqliteVault reopened = vault();
            assertThrows(VaultCorruptedException.class, () -> reopened.unlockVault(master(), keyFile),
                    "the manifest covers every slot");
            assertTrue(reopened.secretsForTest().isEmpty());
        }
    }

    @Test
    void keyFileChangesNeedTheCurrentMaster() throws Exception {
        SqliteVault vault = vault();
        TestVaults.create(vault, master());
        Slot slot = masterSlot();
        try (KeyFile keyFile = KeyFile.generate(RANDOM); Secret wrong = master("not the master passphrase")) {
            assertThrows(WrongMasterException.class,
                    () -> vault.setMaster(new ReEntry.Master(wrong, null), master(), keyFile));
            assertFalse(vault.requiresKeyFile());
            assertEquals(slot, masterSlot(), "nothing written");

            enable(vault, keyFile, null);
            Slot withKeyFile = masterSlot();
            assertThrows(WrongMasterException.class, () -> vault.setMaster(new ReEntry.Master(wrong, keyFile), master(), null));
            assertTrue(vault.requiresKeyFile());
            assertEquals(withKeyFile, masterSlot(), "nothing written");
            disable(vault, keyFile);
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

    private List<Slot> slots() throws Exception {
        List<Slot> slots = new ArrayList<>();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT id, kind, params, wrapped, meta FROM slots")) {
            while (rows.next()) {
                slots.add(new Slot(rows.getBytes(1), rows.getInt(2), rows.getBytes(3), rows.getBytes(4), rows.getBytes(5)));
            }
        }
        return slots;
    }

    private Slot masterSlot() throws Exception {
        List<Slot> slots = slots().stream().filter(slot -> slot.kind() == SlotKind.MASTER.code()).toList();
        assertEquals(1, slots.size());
        return slots.getFirst();
    }

    private byte[] column(String name) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT " + name + " FROM vault WHERE id = 1")) {
            assertTrue(row.next());
            return row.getBytes(1);
        }
    }
}
