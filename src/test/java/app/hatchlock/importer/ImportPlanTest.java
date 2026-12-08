package app.hatchlock.importer;

import app.hatchlock.vault.TestVaults;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.EntryField;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultStorageException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The shared CSV flow: parse, plan with duplicates, import in one transaction. */
class ImportPlanTest {

    private static final String CSV = """
            name,url,username,password,note
            GitHub,https://github.com,Alice,gh-pw,
            Shop,https://shop.example,me,shop-pw,%s
            Shop,https://shop.example,me,shop-pw-2,
            """.formatted("😀".repeat(2000));

    @TempDir
    Path dir;

    private SqliteVault vault() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        vault.add(new EntryDraft("github.com", "", "x", ""), PasswordPolicy.DEFAULT);
        vault.add(new EntryDraft(" GITHUB ", "", "alice", ""), PasswordPolicy.DEFAULT);
        return vault;
    }

    @Test
    void previewThenImportSkipsDuplicatesAndNeverFailsOnALongField() {
        SqliteVault vault = vault();
        byte[] csv = CSV.getBytes(UTF_8);
        try (ImportPlan plan = CsvImport.plan(csv, vault.entries(), DuplicateMode.SKIP)) {
            assertEquals(3, plan.count());
            assertEquals(1, plan.duplicates());
            assertTrue(plan.isDuplicate(0));
            assertEquals(2, plan.toImport());
            assertEquals(1, plan.warnings().size(), "the emoji notes were shortened in the preview already");

            ImportReport report = plan.importInto(vault);
            assertEquals(2, report.imported());
            assertEquals(1, report.duplicatesSkipped());
        }
        assertEquals(4, vault.entries().size());
        Entry shop = vault.entries().stream().filter(e -> e.draft().site().equals("Shop")).findFirst().orElseThrow();
        try (Password password = vault.password(shop.id())) {
            assertTrue(password.matches("shop-pw".toCharArray()) || password.matches("shop-pw-2".toCharArray()));
        }
    }

    /** The same login under another name: same username and the URL host is the entry's site or URL host. */
    @Test
    void aLoginForTheHostOfAnEntryIsADuplicate() {
        SqliteVault vault = vault();
        vault.add(new EntryDraft("Work Git", "https://git.example.org/login", "alice", ""), PasswordPolicy.DEFAULT);
        String csv = """
                name,url,username,password
                GitHub login,https://www.GitHub.com/session,x,a
                git,https://git.example.org/,ALICE,b
                git,https://git.example.org/,other,c
                GitHub login,,x,d
                """;
        try (ImportPlan plan = CsvImport.plan(csv.getBytes(UTF_8), vault.entries(), DuplicateMode.SKIP)) {
            assertTrue(plan.isDuplicate(0), "the host is the site of github.com/x");
            assertTrue(plan.isDuplicate(1), "the host is the URL host of Work Git/alice");
            assertFalse(plan.isDuplicate(2), "another username");
            assertFalse(plan.isDuplicate(3), "no URL, another site");
            ImportReport report = plan.importInto(vault);
            assertEquals(2, report.imported(), "the vault applies the same rule");
            assertEquals(2, report.duplicatesSkipped());
        }
    }

    @Test
    void importIntoIsOneCallWithAddMode() {
        SqliteVault vault = vault();
        ImportReport report = CsvImport.importInto(vault, CSV.getBytes(UTF_8), DuplicateMode.ADD);
        assertEquals(3, report.imported());
        assertEquals(0, report.duplicatesSkipped());
        assertEquals(5, vault.entries().size());
    }

    @Test
    void aFailedImportWritesNothing() throws Exception {
        SqliteVault vault = vault();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + dir.resolve("vault.db"));
             Statement ddl = connection.createStatement()) {
            ddl.execute("CREATE TRIGGER refuse BEFORE INSERT ON secrets WHEN (SELECT COUNT(*) FROM secrets) >= 1 "
                    + "BEGIN SELECT RAISE(ABORT, 'refused'); END");
        }
        assertThrows(VaultStorageException.class,
                () -> CsvImport.importInto(vault, CSV.getBytes(UTF_8), DuplicateMode.ADD));
        assertEquals(2, vault.entries().size(), "no half import");
    }

    @Test
    void aOneTimeCodeOfTheCsvBecomesATotpFieldOfTheEntry() {
        SqliteVault vault = vault();
        String csv = "Title,URL,Username,Password,Notes,OTPAuth\n"
                + "totp.example (me),https://totp.example/,me,pw-with-code,note,otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"
                + "plain.example (me),https://plain.example/,me,pw-plain,,\n";
        try (ImportPlan plan = CsvImport.plan(csv.getBytes(UTF_8), vault.entries(), DuplicateMode.SKIP)) {
            assertEquals(List.of(), plan.warnings());
            assertEquals(2, plan.importInto(vault).imported());
        }
        Entry withCode = vault.entries().stream().filter(e -> e.draft().site().equals("totp.example (me)")).findFirst().orElseThrow();
        EntryDetails details = vault.details(withCode.id());
        assertEquals("login", details.kind());
        assertEquals("https://totp.example/", details.urls().getFirst());
        assertEquals("me", details.username());
        assertEquals("note", details.notes());
        assertEquals(1, details.fields().size());
        EntryField field = details.fields().getFirst();
        assertEquals("totp", field.kind());
        assertEquals("One-time code", field.label());
        assertEquals("287082", vault.oneTimeCode(withCode.id(), field.id(), Instant.ofEpochSecond(59)).code(), "RFC 6238 Appendix B");
        try (Password password = vault.password(withCode.id())) {
            assertArrayEquals("pw-with-code".toCharArray(), password.characters());
        }
        Entry plain = vault.entries().stream().filter(e -> e.draft().site().equals("plain.example (me)")).findFirst().orElseThrow();
        assertEquals(List.of(), vault.details(plain.id()).fields());
    }
}
