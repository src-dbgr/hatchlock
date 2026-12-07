package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.vault.LegacyVaults.LegacyEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Vaults of versions 2 and 3 are migrated to version 5 on the first unlock, and every password
 * stays exactly the same; the migrated vault gets a random data key, so no plain-text salt
 * leads to a key that verifies a record.
 */
class MigrationTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "correct horse battery staple";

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

    private Token token(byte[] salt, KdfParameters parameters, PasswordPolicy policy) {
        byte[] seed = new byte[Token.SEED_LENGTH];
        RANDOM.nextBytes(seed);
        return new Token(parameters, salt, seed, policy);
    }

    /** A legacy vault with vault tokens, a rotated entry and imported tokens of another salt. */
    private record Fixture(List<LegacyEntry> entries, Map<UUID, List<String>> expected) {
    }

    private Fixture legacyVault(int version, KeyFile keyFile) throws Exception {
        byte[] salt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(salt);
        byte[] foreignSalt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(foreignSalt);
        KdfParameters vaultParameters = KdfParameters.DEFAULT;
        Token current = token(salt, vaultParameters, PasswordPolicy.DEFAULT);
        Token previous = token(salt, vaultParameters, PasswordPolicy.DEFAULT);
        Token foreign = token(foreignSalt, KdfParameters.MINIMUM, PasswordPolicy.DEFAULT);
        Token foreignPrevious = token(foreignSalt, KdfParameters.MINIMUM, PasswordPolicy.DEFAULT);
        Token sameSaltOtherParameters = token(salt, KdfParameters.MINIMUM, PasswordPolicy.DEFAULT);
        List<LegacyEntry> entries = List.of(
                new LegacyEntry(UUID.randomUUID(), new EntryDraft("github.com", "", "alice", "notes"), current, List.of(previous)),
                new LegacyEntry(UUID.randomUUID(), new EntryDraft("cli.example", "", "", ""), foreign, List.of(foreignPrevious, previous)),
                new LegacyEntry(UUID.randomUUID(), new EntryDraft("odd.example", "", "", ""), sameSaltOtherParameters, List.of()));
        Map<UUID, List<String>> expected = new HashMap<>();
        PasswordManager manager = new PasswordManager(kdf, RANDOM);
        try (Secret master = master(MASTER);
             Secret vaultKey = LegacyVaults.write(file(), version, kdf, master, keyFile, salt, vaultParameters, entries, RANDOM)) {
            for (LegacyEntry entry : entries) {
                List<String> passwords = new ArrayList<>();
                for (Token token : concat(entry.token(), entry.history())) {
                    // what the old vault computed: VK for vault tokens, K from the master for the others
                    boolean own = Arrays.equals(token.salt(), salt) && token.kdf().equals(vaultParameters);
                    passwords.add(text(own ? PasswordManager.passwordFromKey(vaultKey, token) : manager.derive(master, token)));
                }
                expected.put(entry.id(), passwords);
            }
        }
        return new Fixture(entries, expected);
    }

    private static List<Token> concat(Token first, List<Token> rest) {
        List<Token> all = new ArrayList<>();
        all.add(first);
        all.addAll(rest);
        return all;
    }

    private static Map<UUID, List<String>> passwords(SqliteVault vault) {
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

    /** Too many salts for the keyring: refused with a clear message before the first Argon2id run for them. */
    @Test
    void tooManyForeignSaltsAreRefusedEarly() throws Exception {
        byte[] salt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(salt);
        List<LegacyEntry> entries = new ArrayList<>();
        for (int i = 0; i <= Keyring.MAX_IMPORTED_KEYS; i++) {
            byte[] foreignSalt = new byte[Token.SALT_LENGTH];
            RANDOM.nextBytes(foreignSalt);
            entries.add(new LegacyEntry(UUID.randomUUID(), new EntryDraft("site" + i, "", "", ""),
                    token(foreignSalt, KdfParameters.MINIMUM, PasswordPolicy.DEFAULT), List.of()));
        }
        try (Secret master = master(MASTER);
             Secret ignored = LegacyVaults.write(file(), 3, kdf, master, null, salt, KdfParameters.DEFAULT, entries, RANDOM)) {
            assertNotNull(ignored);
        }
        byte[] before = Files.readAllBytes(file());
        try (SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM); Secret master = master(MASTER)) {
            int calls = kdf.calls();
            IllegalStateException refused = assertThrows(IllegalStateException.class, () -> vault.unlockVault(master));
            assertTrue(refused.getMessage().contains("This vault has " + (Keyring.MAX_IMPORTED_KEYS + 1)), refused.getMessage());
            assertEquals(calls + 1, kdf.calls(), "only the vault key was derived");
        }
        assertArrayEquals(before, Files.readAllBytes(file()), "nothing written");
    }

    @ParameterizedTest
    @CsvSource({"2, false", "3, false", "3, true"})
    void migrationKeepsEveryPassword(int version, boolean withKeyFile) throws Exception {
        try (KeyFile keyFile = withKeyFile ? KeyFile.generate(RANDOM) : null) {
            Fixture fixture = legacyVault(version, keyFile);
            byte[] oldSalt = legacySalt();

            SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
            assertEquals(VaultService.State.LOCKED, vault.state());
            assertEquals(withKeyFile, vault.requiresKeyFile());
            assertEquals(version, userVersion(), "opening writes nothing");
            if (withKeyFile) {
                try (Secret master = master(MASTER)) {
                    assertThrows(KeyFileRequiredException.class, () -> vault.unlockVault(master, null));
                }
            }
            try (Secret wrong = master("a wrong master passphrase")) {
                assertThrows(WrongMasterException.class, () -> vault.unlockVault(wrong, keyFile));
            }
            assertEquals(version, userVersion(), "a failed unlock migrates nothing");

            try (Secret master = master(MASTER)) {
                vault.unlockVault(master, keyFile);
            }
            assertEquals(7, userVersion(), "migrated to 5, then updated to 6 and 7");
            assertEquals(fixture.expected(), passwords(vault), "every password, current and previous, is unchanged");
            assertEquals(2, vault.secretsForTest().size(), "no master copy, no KEK");
            assertFalse(columns().contains("check_record"), "the old check record is gone");
            VaultRepository.Metadata metadata = new VaultRepository(file()).loadMetadata().orElseThrow();
            assertFalse(Arrays.equals(oldSalt, metadata.tokenSalt()), "a new token salt: the old one is not stored in plain text");
            SlotParams.Master params = (SlotParams.Master) metadata.slots().getFirst().decodedParams().orElseThrow();
            assertFalse(Arrays.equals(oldSalt, params.kekSalt()), "a fresh KEK salt");
            assertEquals(withKeyFile, vault.requiresKeyFile());

            // new tokens use the new token salt and the new, random data key
            Entry added = vault.add(new EntryDraft("new.example", "", "", ""), PasswordPolicy.DEFAULT);
            assertFalse(Arrays.equals(oldSalt, added.token().salt()));
            String addedPassword = text(vault.password(added.id()));
            vault.lockVault();

            // the migrated vault works as a version 5 vault, without the master for imported tokens
            SqliteVault reopened = new SqliteVault(file(), kdf, RANDOM);
            try (Secret master = master(MASTER)) {
                if (withKeyFile) {
                    assertThrows(KeyFileRequiredException.class, () -> reopened.unlockVault(master, null));
                }
                reopened.unlockVault(master, keyFile);
            }
            Map<UUID, List<String>> after = passwords(reopened);
            assertEquals(addedPassword, after.remove(added.id()).getFirst());
            assertEquals(fixture.expected(), after);
        }
    }

    @Test
    void newTokensOfAMigratedVaultNeedTheVaultFile() throws Exception {
        Fixture fixture = legacyVault(3, null);
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master);
        }
        Entry added = vault.add(new EntryDraft("new.example", "", "", ""), PasswordPolicy.DEFAULT);
        try (Secret master = master(MASTER);
             Password outside = new PasswordManager(kdf, RANDOM).derive(master, added.token());
             Password inside = vault.password(added.id())) {
            assertFalse(inside.matches(outside.characters()), "DK is random, not Argon2id(master, salt): DESIGN.md 9.9");
        }
        assertEquals(fixture.entries().size() + 1, vault.entries().size());
    }

    @ParameterizedTest
    @CsvSource({"2, false", "3, false", "3, true"})
    void noPlainTextSaltOfAMigratedVaultIsAnOracleForTheMaster(int version, boolean withKeyFile) throws Exception {
        try (KeyFile keyFile = withKeyFile ? KeyFile.generate(RANDOM) : null) {
            legacyVault(version, keyFile);
            byte[] oldSalt = legacySalt();
            SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
            try (Secret master = master(MASTER)) {
                vault.unlockVault(master, keyFile);
            }
            vault.lockVault();
            Oracles.assertNoOracle(file(), kdf, MASTER, withKeyFile, oldSalt);
        }
    }

    @Test
    void aTamperedLegacyVaultIsNotMigrated() throws Exception {
        Fixture fixture = legacyVault(3, null);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             PreparedStatement delete = connection.prepareStatement("DELETE FROM entries WHERE id = ?")) {
            delete.setString(1, fixture.entries().getFirst().id().toString());
            assertEquals(1, delete.executeUpdate());
        }
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master(MASTER)) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
        assertEquals(VaultService.State.LOCKED, vault.state());
        assertTrue(vault.secretsForTest().isEmpty());
        assertEquals(3, userVersion());
    }

    @Test
    void theMigrationIsOneTransaction() throws Exception {
        Fixture fixture = legacyVault(3, null);
        byte[] before = Files.readAllBytes(file());
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        vault.beforeMigrationCommitForTest(format -> {
            throw new VaultStorageException("simulated crash before the commit of format " + format);
        });
        try (Secret master = master(MASTER)) {
            vault.unlockVault(master); // the migration fails: read-only, with the migrated state in memory only
        }
        assertEquals(VaultService.State.UNLOCKED, vault.state());
        assertEquals(ReadOnly.Reason.UPDATE_FAILED, vault.readOnly().orElseThrow().reason());
        assertEquals(fixture.expected(), passwords(vault), "every password readable");
        assertEquals(3, vault.format());
        assertEquals(3, userVersion());
        assertTrue(columns().contains("check_record"));
        assertFalse(new String(Files.readAllBytes(file()), UTF_8).contains("CREATE TABLE secrets"));
        assertEquals(before.length, Files.readAllBytes(file()).length);
    }

    private byte[] legacySalt() throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT salt FROM vault")) {
            return row.getBytes(1);
        }
    }

    private List<String> columns() throws Exception {
        List<String> columns = new ArrayList<>();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("PRAGMA table_info(vault)")) {
            while (rows.next()) {
                columns.add(rows.getString("name"));
            }
        }
        return columns;
    }

    private int userVersion() throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("PRAGMA user_version")) {
            return row.getInt(1);
        }
    }
}
