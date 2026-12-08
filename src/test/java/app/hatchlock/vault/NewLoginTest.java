package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A login created with everything at once (VaultService#createLogin, #createStoredLogin): content, tags,
 * favourite, expiry and fields in one transaction, the password time recorded, nothing written on a refusal.
 */
class NewLoginTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String RFC_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault created() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private SqliteVault reopened() throws Exception {
        SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, false);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        return vault;
    }

    private long count(String table) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery("SELECT COUNT(*) FROM " + table)) {
            return row.getLong(1);
        }
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    private static void assertRecent(Instant at) {
        assertNotNull(at, "the time the password was set");
        assertTrue(Duration.between(at, Instant.now()).abs().toMinutes() < 5, at.toString());
    }

    private static EntryField field(EntryDetails details, String label) {
        return details.fields().stream().filter(f -> f.label().equals(label)).findFirst().orElseThrow();
    }

    private static EntryContent login(String title) {
        return new EntryContent(EntryContent.LOGIN, title, " me@example.com ",
                List.of("https://example.com/login", " ", "https://m.example.com"), "a note", List.of(" work ", "bank"),
                true, "2030-01", false);
    }

    private static List<FieldDraft> fields() {
        return List.of(FieldDraft.text("Customer no.", "", "4711"),
                FieldDraft.hidden("PIN", "", "1234".toCharArray()),
                FieldDraft.totp("Code", "", RFC_KEY.toCharArray()),
                FieldDraft.date("Member since", "", "2021-05-03"));
    }

    @Test
    void aGeneratedLoginIsCreatedWithItsContentAndFieldsInOneStep() throws Exception {
        UUID id;
        String password;
        try (SqliteVault vault = created()) {
            Entry entry = vault.createLogin(login("  Example  "), fields(), PasswordPolicy.DEFAULT);
            id = entry.id();
            assertEquals(Entry.Kind.GENERATED, entry.kind());
            assertEquals("Example", entry.draft().site());
            assertEquals("https://example.com/login", entry.draft().url(), "the main website");
            assertEquals("me@example.com", entry.draft().username());
            assertRecent(vault.passwordSetForTest(id));
            assertEquals(2, count("secrets"), "the hidden value and the TOTP key; a generated password is no record");
            password = reveal(vault.password(id));
        }
        try (SqliteVault vault = reopened()) {
            EntryDetails details = vault.details(id);
            assertEquals("login", details.kind());
            assertEquals("Example", details.title());
            assertEquals(List.of("https://example.com/login", "https://m.example.com"), details.urls());
            assertEquals("a note", details.notes());
            assertEquals(List.of("work", "bank"), details.tags());
            assertTrue(details.favorite());
            assertEquals("2030-01", details.expires());
            assertFalse(details.reprompt());
            assertEquals(1, details.rev());
            assertEquals(List.of("Customer no.", "PIN", "Code", "Member since"),
                    details.fields().stream().map(EntryField::label).toList(), "in the order given");
            assertEquals("4711", field(details, "Customer no.").value());
            assertEquals("2021-05-03", field(details, "Member since").value());
            assertEquals("1234", reveal(vault.fieldValue(id, field(details, "PIN").id())));
            assertEquals("287082", vault.oneTimeCode(id, field(details, "Code").id(), Instant.ofEpochSecond(59)).code());
            assertEquals(password, reveal(vault.password(id)), "the same token derives the same password");
            assertRecent(vault.passwordSetForTest(id));
        }
    }

    @Test
    void aSavedLoginKeepsItsPasswordEncryptedNextToItsFields() throws Exception {
        UUID id;
        char[] password = "t7#Kq9!zR2@mW4$xLp".toCharArray();
        try (SqliteVault vault = created()) {
            Entry entry = vault.createStoredLogin(login("Shop").withReprompt(true), fields(), password);
            id = entry.id();
            assertEquals(Entry.Kind.STORED, entry.kind());
            assertRecent(vault.passwordSetForTest(id));
            assertEquals(3, count("secrets"), "password, hidden value and TOTP key");
            assertEquals("t7#Kq9!zR2@mW4$xLp", new String(password), "the caller's array is not wiped by the vault");
        }
        try (SqliteVault vault = reopened()) {
            EntryDetails details = vault.details(id);
            assertTrue(details.reprompt());
            assertTrue(details.hasPassword());
            assertEquals(4, details.fields().size());
            assertThrows(ReEntryRequiredException.class, () -> vault.password(id), "re-prompt holds from the start");
        }
    }

    @Test
    void aRefusedLoginOrFieldWritesNothing() throws Exception {
        try (SqliteVault vault = created()) {
            vault.add(new EntryDraft("Existing", "", "", ""), PasswordPolicy.DEFAULT);
            long generation = vault.generationForTest();
            long entries = count("entries");
            long secrets = count("secrets");
            List<FieldDraft> badTotp = List.of(FieldDraft.hidden("PIN", "", "1234".toCharArray()),
                    FieldDraft.totp("Code", "", "ABC".toCharArray()));
            assertThrows(IllegalArgumentException.class,
                    () -> vault.createStoredLogin(login("Shop"), badTotp, "secret".toCharArray()));
            assertThrows(IllegalArgumentException.class,
                    () -> vault.createLogin(login("Shop"), badTotp, PasswordPolicy.DEFAULT));
            assertThrows(IllegalArgumentException.class,
                    () -> vault.createLogin(login("Shop"), List.of(FieldDraft.date("When", "", "tomorrow")),
                            PasswordPolicy.DEFAULT));
            assertThrows(IllegalArgumentException.class,
                    () -> vault.createStoredLogin(login("Shop"), fields(), new char[0]), "an empty password");
            IllegalArgumentException noTitle = assertThrows(IllegalArgumentException.class,
                    () -> vault.createLogin(login("  "), List.of(), PasswordPolicy.DEFAULT));
            assertEquals("Site is required", noTitle.getMessage());
            assertThrows(IllegalArgumentException.class,
                    () -> vault.createLogin(new EntryContent("note", "Note", "", List.of(), "", List.of(), false, null),
                            List.of(), PasswordPolicy.DEFAULT), "only a login");
            assertThrows(IllegalArgumentException.class,
                    () -> vault.createLogin(new EntryContent("login", "Shop", "", List.of(), "", List.of(), false,
                            "31.12.2030"), List.of(), PasswordPolicy.DEFAULT), "an expiry the format refuses");
            assertEquals(generation, vault.generationForTest(), "nothing written");
            assertEquals(entries, count("entries"));
            assertEquals(secrets, count("secrets"), "no secret record of a refused field or password");
            assertEquals(1, vault.entries().size());
        }
    }

    @Test
    void aLockedVaultRefusesIt() {
        try (SqliteVault vault = created()) {
            vault.lockVault();
            assertThrows(IllegalStateException.class, () -> vault.createLogin(login("Shop"), List.of(), PasswordPolicy.DEFAULT));
            assertThrows(IllegalStateException.class,
                    () -> vault.createStoredLogin(login("Shop"), List.of(), "secret".toCharArray()));
        }
    }
}
