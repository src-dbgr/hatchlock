package com.sam.key.importer;

import com.sam.key.FastTestKdf;
import com.sam.key.crypto.Secret;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.vault.DuplicateMode;
import com.sam.key.vault.Entry;
import com.sam.key.vault.EntryDraft;
import com.sam.key.vault.SqliteVault;
import com.sam.key.vault.VaultStorageException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The shared CSV flow: parse, plan with duplicates, import in one transaction. */
class ImportPlanTest {

    private static final String CSV = """
            name,url,username,password,note
            GitHub,https://github.com,Sam,gh-pw,
            Shop,https://shop.example,me,shop-pw,%s
            Shop,https://shop.example,me,shop-pw-2,
            """.formatted("😀".repeat(2000));

    @TempDir
    Path dir;

    private SqliteVault vault() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            vault.create(master);
        }
        vault.add(new EntryDraft("github.com", "", "x", ""), PasswordPolicy.DEFAULT);
        vault.add(new EntryDraft(" GITHUB ", "", "sam", ""), PasswordPolicy.DEFAULT);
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
        vault.add(new EntryDraft("Work Git", "https://git.example.org/login", "sam", ""), PasswordPolicy.DEFAULT);
        String csv = """
                name,url,username,password
                GitHub login,https://www.GitHub.com/session,x,a
                git,https://git.example.org/,SAM,b
                git,https://git.example.org/,other,c
                GitHub login,,x,d
                """;
        try (ImportPlan plan = CsvImport.plan(csv.getBytes(UTF_8), vault.entries(), DuplicateMode.SKIP)) {
            assertTrue(plan.isDuplicate(0), "the host is the site of github.com/x");
            assertTrue(plan.isDuplicate(1), "the host is the URL host of Work Git/sam");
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
}
