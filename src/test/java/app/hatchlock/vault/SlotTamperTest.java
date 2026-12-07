package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The tamper suite of DESIGN.md 9.7, extended to the slots and the state record of format 6:
 * someone who can edit the file (but has no slot secret) removes, inserts, swaps, rolls back or
 * edits slots, or puts back an old state record or an old wrapped data key. Every case is
 * refused at the next unlock, the vault stays locked and every key is wiped.
 */
class SlotTamperTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    /** A vault with an entry and, besides the master slot, a device slot (as a native app would add it). */
    private Path vault(Path file) throws Exception {
        try (SqliteVault vault = new SqliteVault(file, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            byte[] id = new byte[16];
            RANDOM.nextBytes(id);
            vault.addRawSlotForTest(id, SlotKind.DEVICE.code(), new SlotParams.Device(SlotParams.Device.IOS).encode(),
                    Format6VectorsTest.bytes("a device wrap", 161));
        }
        return file;
    }

    private static List<Slot> slots(Path file) throws Exception {
        List<Slot> slots = new ArrayList<>();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT id, kind, params, wrapped, meta FROM slots ORDER BY kind")) {
            while (rows.next()) {
                slots.add(new Slot(rows.getBytes(1), rows.getInt(2), rows.getBytes(3), rows.getBytes(4), rows.getBytes(5)));
            }
        }
        return slots;
    }

    private static void sql(Path file, String sql, Object... values) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             PreparedStatement statement = connection.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                statement.setObject(i + 1, values[i]);
            }
            statement.executeUpdate();
        }
    }

    private static void insert(Path file, Slot slot) throws Exception {
        sql(file, "INSERT INTO slots (id, kind, params, wrapped, meta) VALUES (?, ?, ?, ?, ?)", slot.id(), slot.kind(),
                slot.params(), slot.wrapped(), slot.meta());
    }

    private static byte[] column(Path file, String sql) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery(sql)) {
            return row.getBytes(1);
        }
    }

    /** The unlock fails with {@code expected}, the vault stays locked and holds no key. */
    private void assertRefused(Class<? extends Exception> expected) {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            assertThrows(expected, () -> vault.unlockVault(master));
        }
        assertEquals(VaultService.State.LOCKED, vault.state());
        assertTrue(vault.secretsForTest().isEmpty());
    }

    @Test
    void theUntamperedVaultOpens() throws Exception {
        vault(file());
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals(3, vault.slotsForTest().size());
            assertEquals(new SlotSummary(true, false, 0, true, 1, 0), vault.slots());
        }
    }

    @Test
    void aRemovedSlotIsDetected() throws Exception {
        vault(file());
        sql(file(), "DELETE FROM slots WHERE kind = 4");
        assertRefused(VaultCorruptedException.class);
    }

    @Test
    void anInsertedSlotIsDetected() throws Exception {
        vault(file());
        Slot device = slots(file()).get(2); // master, recovery, device
        byte[] id = new byte[16];
        RANDOM.nextBytes(id);
        insert(file(), new Slot(id, device.kind(), device.params(), device.wrapped(), device.meta()));
        assertRefused(VaultCorruptedException.class);
    }

    @Test
    void aSlotFromAnotherVaultIsDetected() throws Exception {
        vault(file());
        Path other = vault(dir.resolve("other.db")); // the same master passphrase
        Slot foreignMaster = slots(other).getFirst();
        sql(file(), "DELETE FROM slots WHERE kind = 1");
        insert(file(), foreignMaster);
        assertRefused(VaultCorruptedException.class); // it opens the other vault's data key, whose manifest does not fit

        vault(dir.resolve("third.db"));
        Path third = dir.resolve("fourth.db");
        vault(third);
        Slot foreignDevice = slots(third).get(2); // master, recovery, device
        Files.delete(file());
        vault(file());
        insert(file(), foreignDevice);
        assertRefused(VaultCorruptedException.class);
    }

    @Test
    void swappedWrapsAndMetasAreDetected() throws Exception {
        vault(file());
        List<Slot> slots = slots(file());
        Slot master = slots.get(0);
        Slot device = slots.get(2); // master, recovery, device
        // the device slot's meta under the master slot's id: its aad names the device's id
        sql(file(), "UPDATE slots SET meta = ? WHERE kind = 1", device.meta());
        assertRefused(VaultCorruptedException.class);
        sql(file(), "UPDATE slots SET meta = ? WHERE kind = 1", master.meta());
        // a wrap moved to another slot id: the aad names kind, id and parameters
        byte[] id = new byte[16];
        RANDOM.nextBytes(id);
        sql(file(), "UPDATE slots SET id = ? WHERE kind = 1", id);
        assertRefused(WrongMasterException.class);
        sql(file(), "UPDATE slots SET id = ? WHERE kind = 1", master.id());
        // the master slot's kind changed (a device slot is never opened with the master): format 7 refuses its
        // parameters, too long for a device slot, before any slot is read (docs/vault-format-7.md, 18.2 step 0)
        sql(file(), "UPDATE slots SET kind = 4 WHERE kind = 1");
        assertRefused(VaultCorruptedException.class);
    }

    @Test
    void editedParametersAreDetected() throws Exception {
        vault(file());
        Slot master = slots(file()).getFirst();
        SlotParams.Master params = (SlotParams.Master) master.decodedParams().orElseThrow();
        byte[] salt = params.kekSalt();
        salt[0] ^= 1;
        sql(file(), "UPDATE slots SET params = ? WHERE kind = 1", new SlotParams.Master(salt, params.kdf(), null).encode());
        assertRefused(WrongMasterException.class);
        // cheaper, but valid parameters: the aad still fails (and the manifest would)
        sql(file(), "UPDATE slots SET params = ? WHERE kind = 1",
                new SlotParams.Master(params.kekSalt(), KdfParameters.MINIMUM, null).encode());
        assertRefused(WrongMasterException.class);
        // below the floor: refused before any Argon2id run
        byte[] cheap = master.params();
        cheap[33] = 0;
        cheap[34] = 0;
        cheap[35] = 1;
        sql(file(), "UPDATE slots SET params = ? WHERE kind = 1", cheap);
        assertRefused(VaultCorruptedException.class);
        sql(file(), "UPDATE slots SET params = ? WHERE kind = 1", master.params());
        // the device slot's platform: covered by the manifest
        sql(file(), "UPDATE slots SET params = ? WHERE kind = 4", new SlotParams.Device(SlotParams.Device.MACOS).encode());
        assertRefused(VaultCorruptedException.class);
    }

    @Test
    void aRolledBackOrForeignStateRecordIsDetected() throws Exception {
        vault(file());
        byte[] old = column(file(), "SELECT state_record FROM vault");
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master()) {
            vault.unlockVault(master);
            vault.rewriteStateForTest(vault.stateForTest().recoveryCodeDue(java.time.Instant.parse("2027-01-01T00:00:00Z")));
        }
        sql(file(), "UPDATE vault SET state_record = ?", (Object) old);
        assertRefused(VaultCorruptedException.class);

        Path other = vault(dir.resolve("other.db"));
        sql(file(), "UPDATE vault SET state_record = ?", (Object) column(other, "SELECT state_record FROM vault"));
        assertRefused(VaultCorruptedException.class);
    }

    @Test
    void theTokenSaltAndParametersAreCovered() throws Exception {
        vault(file());
        byte[] salt = column(file(), "SELECT token_salt FROM vault");
        salt[0] ^= 1;
        sql(file(), "UPDATE vault SET token_salt = ?", (Object) salt);
        assertRefused(VaultCorruptedException.class);
    }

    @Test
    void anOldWrappedDataKeyPutBackIsNeverUsed() throws Exception {
        // a format 5 vault, updated to 7, then the master changed
        Path format5 = dir.resolve("vault.db");
        try (Secret master = master(); Secret dk = Version4Vaults.writeFormat5(format5, kdf, master, null,
                new byte[32], KdfParameters.DEFAULT, List.of(), RANDOM)) {
            assertNotNull(dk);
        }
        byte[] kekSalt = column(file(), "SELECT kek_salt FROM vault");
        byte[] wrapped = column(file(), "SELECT wrapped_dk FROM vault");
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master();
             Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
            vault.unlockVault(master);
            assertEquals(7, vault.format());
            vault.changeMaster(master, next, null);
        }
        // someone puts the old columns back, with the old master's wrap
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement ddl = connection.createStatement()) {
            ddl.executeUpdate("ALTER TABLE vault ADD COLUMN kek_salt BLOB");
            ddl.executeUpdate("ALTER TABLE vault ADD COLUMN wrapped_dk BLOB");
            ddl.executeUpdate("ALTER TABLE vault ADD COLUMN key_file_id BLOB");
        }
        sql(file(), "UPDATE vault SET kek_salt = ?, wrapped_dk = ?", kekSalt, wrapped);
        // format 7: a column that no vault has refuses the file before anything is read (section 3)
        assertRefused(VaultCorruptedException.class);
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
             Secret next = Secret.fromPassphrase("the new master passphrase".toCharArray())) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(next), "never opened with old columns");
        }
    }
}
