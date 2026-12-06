package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ChangeMasterTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String OLD = "the old master passphrase";
    private static final String NEW = "the new master passphrase";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault vault() {
        return new SqliteVault(file(), kdf, RANDOM);
    }

    private static Secret master(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private static String text(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    /** Fills a vault with every kind of password and returns them by entry id (current, then previous). */
    private Map<UUID, List<String>> fill(SqliteVault vault) throws Exception {
        return fill(vault, null);
    }

    /** @param keyFile the vault's key file, needed for the master's re-entry of the token import */
    private Map<UUID, List<String>> fill(SqliteVault vault, KeyFile keyFile) throws Exception {
        Entry generated = vault.add(new EntryDraft("github.com", "", "alice", ""), PasswordPolicy.DEFAULT);
        vault.rotate(generated.id(), PasswordPolicy.DEFAULT);
        Entry stored = vault.addStored(new EntryDraft("shop.example", "", "", ""), "stored one".toCharArray());
        vault.setStoredPassword(stored.id(), "stored two".toCharArray());
        Entry imported;
        try (Secret master = master(OLD)) {
            Token token = new PasswordManager(kdf, RANDOM).generate(master, PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1)
                    .getFirst().token();
            imported = vault.importToken(new EntryDraft("cli.example", "", "", ""), token, new ReEntry.Master(master, keyFile));
        }
        return passwords(vault, List.of(generated.id(), stored.id(), imported.id()));
    }

    private static Map<UUID, List<String>> passwords(SqliteVault vault, List<UUID> ids) {
        Map<UUID, List<String>> passwords = new TreeMap<>();
        for (UUID id : ids) {
            Entry entry = vault.entries().stream().filter(e -> e.id().equals(id)).findFirst().orElseThrow();
            List<String> all = new java.util.ArrayList<>();
            all.add(text(vault.password(id)));
            for (int i = 0; i < entry.history().size(); i++) {
                all.add(text(vault.previousPassword(id, i)));
            }
            passwords.put(id, all);
        }
        return passwords;
    }

    @Test
    void newMasterOpensTheVaultTheOldOneNotAndNoPasswordChanges() throws Exception {
        SqliteVault vault = vault();
        try (Secret master = master(OLD)) {
            TestVaults.create(vault, master);
        }
        Map<UUID, List<String>> before = fill(vault);
        Map<String, byte[]> records = records();
        byte[] kekSalt = kekSalt();
        long generation = vault.generationForTest();

        try (Secret newMaster = master(NEW)) {
            vault.changeMaster(master(OLD), newMaster, null);
        }
        assertEquals(generation + 1, vault.generationForTest(), "one write");
        assertEquals(before, passwords(vault, List.copyOf(before.keySet())), "same session");
        assertFalse(Arrays.equals(kekSalt, kekSalt()), "a new salt");
        Map<String, byte[]> after = records();
        assertEquals(records.keySet(), after.keySet());
        records.forEach((id, record) -> assertArrayEquals(record, after.get(id), "no record is re-encrypted"));
        vault.lockVault();

        SqliteVault reopened = vault();
        try (Secret old = master(OLD)) {
            assertThrows(WrongMasterException.class, () -> reopened.unlockVault(old));
        }
        try (Secret newMaster = master(NEW)) {
            reopened.unlockVault(newMaster);
        }
        assertEquals(before, passwords(reopened, List.copyOf(before.keySet())));
    }

    @Test
    void withKeyFileTheKeyFileStaysRequiredAndMustBeGiven() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM); KeyFile other = KeyFile.generate(RANDOM)) {
            SqliteVault vault = vault();
            try (Secret master = master(OLD)) {
                TestVaults.create(vault, master, keyFile);
            }
            Map<UUID, List<String>> before = fill(vault, keyFile);
            // the same passphrase is refused before the key file is even asked for
            assertThrows(SameMasterException.class, () -> vault.changeMaster(master(OLD), master(OLD), null));
            try (Secret newMaster = master(NEW)) {
                assertThrows(KeyFileRequiredException.class, () -> vault.changeMaster(master(OLD), newMaster, null));
                assertThrows(WrongKeyFileException.class, () -> vault.changeMaster(master(OLD), newMaster, other));
                vault.changeMaster(master(OLD), newMaster, keyFile);
            }
            assertTrue(vault.requiresKeyFile());
            vault.lockVault();

            SqliteVault reopened = vault();
            try (Secret old = master(OLD); Secret newMaster = master(NEW)) {
                assertThrows(WrongMasterException.class, () -> reopened.unlockVault(old, keyFile));
                assertThrows(KeyFileRequiredException.class, () -> reopened.unlockVault(newMaster, null));
                reopened.unlockVault(newMaster, keyFile);
            }
            assertEquals(before, passwords(reopened, List.copyOf(before.keySet())));

            // the keyring still works and an import now verifies against the new master
            try (Secret old = master(OLD)) {
                Token token = new PasswordManager(kdf, RANDOM).generate(old, PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1)
                        .getFirst().token();
                assertThrows(WrongMasterException.class,
                        () -> reopened.importToken(new EntryDraft("x.example", "", "", ""), token, new ReEntry.Master(old, keyFile)));
            }
        }
    }

    @Test
    void aFailedChangeKeepsTheOldMaster() throws Exception {
        SqliteVault vault = vault();
        try (Secret master = master(OLD)) {
            TestVaults.create(vault, master);
        }
        vault.add(new EntryDraft("github.com", "", "", ""), PasswordPolicy.DEFAULT);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement ddl = connection.createStatement()) {
            ddl.execute("CREATE TRIGGER refuse BEFORE INSERT ON slots BEGIN SELECT RAISE(ABORT, 'refused'); END");
        }
        try (Secret newMaster = master(NEW)) {
            assertThrows(VaultStorageException.class, () -> vault.changeMaster(master(OLD), newMaster, null));
        }
        assertEquals(2, vault.secretsForTest().size(), "data key and record key, still held");
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement ddl = connection.createStatement()) {
            ddl.execute("DROP TRIGGER refuse"); // a trigger in a vault is refused by every write and unlock
        }
        vault.add(new EntryDraft("still.works", "", "", ""), PasswordPolicy.DEFAULT);
        vault.lockVault();
        SqliteVault reopened = vault();
        try (Secret old = master(OLD)) {
            reopened.unlockVault(old);
        }
        assertEquals(2, reopened.entries().size());
    }

    @Test
    void aWrongCurrentMasterChangesNothing() throws Exception {
        SqliteVault vault = vault();
        try (Secret master = master(OLD)) {
            TestVaults.create(vault, master);
        }
        fill(vault);
        byte[] kekSalt = kekSalt();
        byte[] wrapped = slotColumn("wrapped");
        long generation = vault.generationForTest();
        try (Secret wrong = master("not the current master"); Secret newMaster = master(NEW)) {
            assertThrows(WrongMasterException.class, () -> vault.changeMaster(wrong, newMaster, null));
        }
        assertEquals(generation, vault.generationForTest());
        assertArrayEquals(kekSalt, kekSalt());
        assertArrayEquals(wrapped, slotColumn("wrapped"));
        assertEquals(VaultService.State.UNLOCKED, vault.state(), "still unlocked, with its keys");
        vault.lockVault();
        try (Secret old = master(OLD)) {
            vault.unlockVault(old);
        }
    }

    @Test
    void theSameMasterIsRefusedBeforeAnyKeyDerivationAndChangesNothing() throws Exception {
        SqliteVault vault = vault();
        try (Secret master = master(OLD)) {
            TestVaults.create(vault, master);
        }
        byte[] kekSalt = kekSalt();
        byte[] wrapped = slotColumn("wrapped");
        long generation = vault.generationForTest();
        int calls = kdf.calls();
        // the same passphrase, also when the new one differs only in Unicode normalisation (NFD vs NFC)
        for (String[] pair : new String[][]{{OLD, OLD}, {"café master phrase", "café master phrase"},
                {"wrong but equal twice", "wrong but equal twice"}}) {
            try (Secret current = master(pair[0]); Secret newMaster = master(pair[1])) {
                SameMasterException e = assertThrows(SameMasterException.class,
                        () -> vault.changeMaster(current, newMaster, null));
                assertEquals("The new master passphrase is the same as the current one.", e.getMessage());
            }
        }
        assertEquals(calls, kdf.calls(), "no Argon2id run");
        assertEquals(generation, vault.generationForTest());
        assertArrayEquals(kekSalt, kekSalt());
        assertArrayEquals(wrapped, slotColumn("wrapped"));
        vault.lockVault();
        try (Secret old = master(OLD)) {
            vault.unlockVault(old);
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
            try (ResultSet row = statement.executeQuery("SELECT keyring_record FROM vault")) {
                records.put("keyring", row.getBytes(1));
            }
        }
        return records;
    }

    /** The kek salt of the master slot. */
    private byte[] kekSalt() throws Exception {
        return ((SlotParams.Master) SlotParams.decode(1, slotColumn("params")).orElseThrow()).kekSalt();
    }

    private byte[] slotColumn(String name) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT " + name + " FROM slots WHERE kind = 1")) {
            assertTrue(row.next());
            byte[] value = row.getBytes(1);
            assertFalse(row.next(), "one master slot");
            return value;
        }
    }

    private byte[] column(String name) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT " + name + " FROM vault WHERE id = 1")) {
            return row.getBytes(1);
        }
    }
}
