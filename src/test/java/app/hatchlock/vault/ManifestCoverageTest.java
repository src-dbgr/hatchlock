package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The manifest covers the secret records (stored passwords) and the keyring as well as the
 * entries: deleting, adding back, swapping or rolling back any of them is detected on unlock.
 */
class ManifestCoverageTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "correct horse battery staple";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault created() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    private static EntryDraft draft(String site) {
        return new EntryDraft(site, "", "", "");
    }

    private void assertUnlockFailsAsCorrupted() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
        assertEquals(VaultService.State.LOCKED, vault.state());
        assertTrue(vault.secretsForTest().isEmpty(), "all keys wiped");
    }

    @Test
    void deletedSecretRecordIsDetected() throws Exception {
        SqliteVault vault = created();
        vault.addStored(draft("a.example"), "password a".toCharArray());
        vault.lockVault();
        execute("DELETE FROM secrets");
        assertUnlockFailsAsCorrupted();
    }

    @Test
    void secretDroppedFromTheHistoryCannotBeAddedBack() throws Exception {
        SqliteVault vault = created();
        Entry entry = vault.addStored(draft("a.example"), "p0".toCharArray());
        Map<String, byte[]> original = secrets();
        for (int i = 1; i <= Entry.MAX_HISTORY + 1; i++) {
            vault.setStoredPassword(entry.id(), ("p" + i).toCharArray());
        }
        vault.lockVault();
        Map.Entry<String, byte[]> dropped = original.entrySet().iterator().next();
        assertFalse(secrets().containsKey(dropped.getKey()));
        try (Connection connection = database();
             PreparedStatement insert = connection.prepareStatement("INSERT INTO secrets (id, record) VALUES (?, ?)")) {
            insert.setString(1, dropped.getKey());
            insert.setBytes(2, dropped.getValue());
            insert.executeUpdate();
        }
        assertUnlockFailsAsCorrupted();
    }

    @Test
    void swappedSecretRecordsAreDetected() throws Exception {
        SqliteVault vault = created();
        vault.addStored(draft("a.example"), "password a".toCharArray());
        vault.addStored(draft("b.example"), "password b".toCharArray());
        vault.lockVault();
        Map<String, byte[]> secrets = secrets();
        String[] ids = secrets.keySet().toArray(String[]::new);
        setSecret(ids[0], secrets.get(ids[1]));
        setSecret(ids[1], secrets.get(ids[0]));
        assertUnlockFailsAsCorrupted();
    }

    @Test
    void rollbackOfTheKeyringIsDetected() throws Exception {
        SqliteVault vault = created();
        byte[] emptyKeyring = keyring();
        try (Secret master = master()) {
            Token token = new PasswordManager(kdf, RANDOM).generate(master, PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1)
                    .getFirst().token();
            vault.importToken(draft("cli.example"), token, new ReEntry.Master(master, null));
        }
        vault.lockVault();
        setKeyring(emptyKeyring);
        assertUnlockFailsAsCorrupted();
    }

    @Test
    void deletedKeyringIsDetected() throws Exception {
        created().lockVault();
        execute("UPDATE vault SET keyring_record = X''");
        assertUnlockFailsAsCorrupted();
    }

    @Test
    void manipulatedTokenSaltIsDetected() throws Exception {
        SqliteVault vault = created();
        vault.add(draft("a.example"), PasswordPolicy.DEFAULT);
        vault.lockVault();
        execute("UPDATE vault SET token_salt = randomblob(32)");
        assertUnlockFailsAsCorrupted();
    }

    private Connection database() throws Exception {
        return DriverManager.getConnection("jdbc:sqlite:" + file());
    }

    private void execute(String sql) throws Exception {
        try (Connection connection = database(); PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.executeUpdate();
        }
    }

    private Map<String, byte[]> secrets() throws Exception {
        Map<String, byte[]> secrets = new LinkedHashMap<>();
        try (Connection connection = database();
             PreparedStatement select = connection.prepareStatement("SELECT id, record FROM secrets ORDER BY rowid");
             ResultSet rows = select.executeQuery()) {
            while (rows.next()) {
                secrets.put(rows.getString(1), rows.getBytes(2));
            }
        }
        return secrets;
    }

    private void setSecret(String id, byte[] record) throws Exception {
        try (Connection connection = database();
             PreparedStatement update = connection.prepareStatement("UPDATE secrets SET record = ? WHERE id = ?")) {
            update.setBytes(1, record);
            update.setString(2, id);
            assertEquals(1, update.executeUpdate());
        }
    }

    private byte[] keyring() throws Exception {
        try (Connection connection = database();
             PreparedStatement select = connection.prepareStatement("SELECT keyring_record FROM vault");
             ResultSet row = select.executeQuery()) {
            return row.getBytes(1);
        }
    }

    private void setKeyring(byte[] keyring) throws Exception {
        try (Connection connection = database();
             PreparedStatement update = connection.prepareStatement("UPDATE vault SET keyring_record = ?")) {
            update.setBytes(1, keyring);
            assertEquals(1, update.executeUpdate());
        }
    }
}
