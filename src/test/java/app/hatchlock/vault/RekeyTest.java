package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.vault.Version4Vaults.V4Entry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Format 4 vaults written by the first migration kept DK = Argon2id(old master, old salt) with
 * the old salt in plain text, an offline oracle for the old master even with a key file. They
 * are re-keyed on the next unlock: a random DK, the old one moved into the keyring, every
 * password unchanged, in one transaction.
 */
class RekeyTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String OLD = "the master at migration time";
    private static final String NEW = "the master changed afterwards";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private static Secret master(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private static String text(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    private Token token(byte[] salt, KdfParameters parameters) {
        byte[] seed = new byte[Token.SEED_LENGTH];
        RANDOM.nextBytes(seed);
        return new Token(parameters, salt, seed, PasswordPolicy.DEFAULT);
    }

    private record Fixture(byte[] salt, Map<UUID, List<String>> expected) {
    }

    /** A vault as the old migration left it; {@code kekMaster} differs from OLD after a master change. */
    private Fixture oldMigratedVault(String kekMaster, KeyFile keyFile) throws Exception {
        byte[] salt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(salt);
        byte[] foreignSalt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(foreignSalt);
        KdfParameters parameters = KdfParameters.DEFAULT;
        Token own = token(salt, parameters);
        Token ownPrevious = token(salt, parameters);
        Token foreign = token(foreignSalt, KdfParameters.MINIMUM);
        List<V4Entry> entries = List.of(
                V4Entry.generated(new EntryDraft("github.com", "", "alice", ""), own, List.of(ownPrevious)),
                V4Entry.generated(new EntryDraft("cli.example", "", "", ""), foreign, List.of(ownPrevious)),
                V4Entry.stored(new EntryDraft("shop.example", "", "", ""), "stored now", List.of("stored before")));
        Map<UUID, List<String>> expected = new HashMap<>();
        PasswordManager manager = new PasswordManager(kdf, RANDOM);
        try (Secret dataKeyMaster = master(OLD); Secret currentMaster = master(kekMaster);
             Secret dataKey = Version4Vaults.write(file(), kdf, dataKeyMaster, currentMaster, keyFile, salt, parameters,
                     entries, RANDOM)) {
            for (V4Entry entry : entries) {
                List<String> passwords = new ArrayList<>();
                if (entry.stored() != null) {
                    passwords.add(entry.stored());
                    passwords.addAll(entry.storedHistory());
                } else {
                    List<Token> tokens = new ArrayList<>(List.of(entry.token()));
                    tokens.addAll(entry.history());
                    for (Token token : tokens) {
                        boolean isOwn = token.kdf().equals(parameters) && java.util.Arrays.equals(token.salt(), salt);
                        passwords.add(text(isOwn ? PasswordManager.passwordFromKey(dataKey, token)
                                : manager.derive(dataKeyMaster, token)));
                    }
                }
                expected.put(entry.id(), passwords);
            }
        }
        assertEquals(4, userVersion());
        return new Fixture(salt, expected);
    }

    private static Map<UUID, List<String>> passwords(VaultService vault) {
        Map<UUID, List<String>> passwords = new HashMap<>();
        for (Entry entry : vault.entries()) {
            List<String> all = new ArrayList<>();
            all.add(text(vault.password(entry.id())));
            for (int i = 0; i < entry.history().size(); i++) {
                all.add(text(vault.previousPassword(entry.id(), i)));
            }
            passwords.put(entry.id(), all);
        }
        return passwords;
    }

    @ParameterizedTest
    @CsvSource({"false, false", "true, false", "false, true", "true, true"})
    void anOldMigratedVaultIsReKeyedOnUnlockAndKeepsEveryPassword(boolean withKeyFile, boolean masterChanged) throws Exception {
        String current = masterChanged ? NEW : OLD;
        try (KeyFile keyFile = withKeyFile ? KeyFile.generate(RANDOM) : null) {
            Fixture fixture = oldMigratedVault(current, keyFile);
            assertOracleBefore(fixture.salt());

            SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
            try (Secret master = master(current)) {
                vault.unlockVault(master, keyFile);
            }
            assertEquals(7, userVersion(), "re-keyed to 5, then updated to 6 and 7");
            assertEquals(fixture.expected(), passwords(vault), "same session");
            Entry added = vault.add(new EntryDraft("new.example", "", "", ""), PasswordPolicy.DEFAULT);
            assertFalse(java.util.Arrays.equals(fixture.salt(), added.token().salt()), "new tokens get the new salt");
            String addedPassword = text(vault.password(added.id()));
            vault.lockVault();

            Oracles.assertNoOracle(file(), kdf, OLD, withKeyFile, fixture.salt());

            SqliteVault reopened = new SqliteVault(file(), kdf, RANDOM);
            try (Secret master = master(current)) {
                reopened.unlockVault(master, keyFile);
            }
            Map<UUID, List<String>> after = passwords(reopened);
            assertEquals(addedPassword, after.remove(added.id()).getFirst());
            assertEquals(fixture.expected(), after, "every current and previous password is unchanged");
        }
    }

    /** Sanity check of the fixture: the old salt in plain text really was an oracle. */
    private void assertOracleBefore(byte[] salt) throws Exception {
        try (Secret guess = master(OLD);
             Secret key = kdf.deriveKey(guess, salt, KdfParameters.DEFAULT);
             Secret recordKey = SqliteVault.recordKeyOf(key)) {
            assertDoesNotThrow(() -> RecordCipher.open(recordKey, Manifest.AAD, manifestRecord()));
        }
    }

    /**
     * The re-key adds the former data key to the keyring. A keyring that is full with keys
     * nobody needs any more must not make the vault impossible to open: those are dropped first.
     */
    @Test
    void aFullKeyringIsReKeyedAfterDroppingStaleKeys() throws Exception {
        byte[] salt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(salt);
        List<V4Entry> entries = new ArrayList<>();
        entries.add(V4Entry.generated(new EntryDraft("own.example", "", "", ""), token(salt, KdfParameters.DEFAULT), List.of()));
        for (int i = 0; i < Keyring.MAX_KEYS - 2; i++) {
            byte[] foreignSalt = new byte[Token.SALT_LENGTH];
            RANDOM.nextBytes(foreignSalt);
            entries.add(V4Entry.generated(new EntryDraft("site" + i, "", "", ""), token(foreignSalt, KdfParameters.MINIMUM),
                    List.of()));
        }
        String expected;
        try (Secret old = master(OLD); Secret dataKey = Version4Vaults.write(file(), kdf, old, old, null, salt,
                KdfParameters.DEFAULT, entries, 2, RANDOM)) {
            expected = text(PasswordManager.passwordFromKey(dataKey, entries.getFirst().token()));
        }
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM)) {
            vault.unlockVault(master(OLD)); // full keyring (MAX_KEYS keys) plus the former data key
            assertEquals(entries.size(), vault.entries().size());
            assertEquals(expected, text(vault.password(entries.getFirst().id())));
        }
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM)) {
            vault.unlockVault(master(OLD));
            assertEquals(expected, text(vault.password(entries.getFirst().id())), "re-keyed and still the same");
        }
    }

    @Test
    void aWrongMasterReKeysNothing() throws Exception {
        oldMigratedVault(OLD, null);
        byte[] before = Files.readAllBytes(file());
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret wrong = master("not the master at all")) {
            assertThrows(WrongMasterException.class, () -> vault.unlockVault(wrong));
        }
        assertEquals(4, userVersion());
        assertArrayEquals(before, Files.readAllBytes(file()));
    }

    @Test
    void theReKeyingIsOneTransaction() throws Exception {
        Fixture fixture = oldMigratedVault(OLD, null);
        byte[] manifest = manifestRecord();
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        vault.beforeMigrationCommitForTest(format -> {
            throw new VaultStorageException("simulated crash before the commit of format " + format);
        });
        try (Secret master = master(OLD)) {
            vault.unlockVault(master); // the update fails: the vault opens read-only with the re-keyed state in memory
        }
        assertEquals(VaultService.State.UNLOCKED, vault.state());
        assertEquals(ReadOnly.Reason.UPDATE_FAILED, vault.readOnly().orElseThrow().reason());
        assertEquals(fixture.expected(), passwords(vault), "readable");
        assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
        assertEquals(4, userVersion());
        assertArrayEquals(manifest, manifestRecord(), "nothing written");
        vault.lockVault();

        SqliteVault retried = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master(OLD)) {
            retried.unlockVault(master);
        }
        assertEquals(7, userVersion());
        assertTrue(retried.readOnly().isEmpty());
        assertEquals(fixture.expected(), passwords(retried));
    }

    @Test
    void aVersion4VaultWithARandomDataKeyIsReKeyedAsWell() throws Exception {
        // a vault created by the version that introduced format 4 (random DK): re-keying is harmless
        byte[] salt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(salt);
        Token own = token(salt, KdfParameters.DEFAULT);
        V4Entry entry = V4Entry.generated(new EntryDraft("a.example", "", "", ""), own, List.of());
        String password;
        try (Secret master = master(OLD); Secret dataKey = Version4Vaults.writeFormat5(file(), kdf, master, null, salt,
                KdfParameters.DEFAULT, List.of(entry), RANDOM)) {
            password = text(PasswordManager.passwordFromKey(dataKey, own));
        }
        sql("PRAGMA user_version = 4");

        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master(OLD)) {
            vault.unlockVault(master);
        }
        assertEquals(7, userVersion());
        assertEquals(password, text(vault.password(entry.id())));
        assertFalse(java.util.Arrays.equals(own.salt(), new VaultRepository(file()).loadMetadata()
                .orElseThrow().tokenSalt()));
    }

    private byte[] manifestRecord() throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT manifest_record FROM vault")) {
            return row.getBytes(1);
        }
    }

    private void sql(String statement) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement sql = connection.createStatement()) {
            sql.execute(statement);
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
