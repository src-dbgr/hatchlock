package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What a re-key allocates (DESIGN.md 9.20). Under the Epsilon GC of the app nothing is freed, so a re-key of a large
 * vault must not hold its attachments in memory: the chunks are read, re-sealed into a reused array and written one at
 * a time. Measured with the thread's allocated bytes (as {@code ImportMemoryTest}) on a vault of 2,000 entries and the
 * full 32 MiB of attachments (32 files of 1 MiB, 2,112 chunks).
 */
class RekeyMemoryTest {

    private static final int MIB = 1 << 20;
    /**
     * The most a re-key of this vault may allocate (measured: 54 MiB): about one array per chunk as SQLite hands it
     * out (34 MiB), and about 4 KiB per entry and secret record (read, opened, sealed, hashed for the manifest).
     */
    static final long BUDGET = 72L * MIB;

    @TempDir
    Path dir;

    @Test
    void aReKeyOf2000EntriesAnd32MiBOfAttachmentsStaysWithinItsBudget() throws Exception {
        SecureRandom random = new SecureRandom();
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), random);
        try (Secret master = RekeyTest.master(RekeyTest.OLD)) {
            TestVaults.create(vault, master);
        }
        List<ImportItem> items = new ArrayList<>();
        for (int i = 0; i < 1_900; i++) {
            items.add(new ImportItem(new EntryDraft("site-" + i + ".example", "https://login.site-" + i + ".example/",
                    "user" + i, "a note of entry " + i), ("stored password " + i).toCharArray()));
        }
        vault.importAll(items);
        List<Entry> generated = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            generated.add(vault.add(new EntryDraft("generated-" + i + ".example", "", "", ""), PasswordPolicy.DEFAULT));
        }
        byte[] content = new byte[MIB];
        for (int i = 0; i < 32; i++) {
            random.nextBytes(content);
            vault.attach(generated.get(i).id(), "file-" + i + ".bin", content);
        }
        assertEquals(2_000, vault.entries().size());

        long start = HostIndexMemoryTest.allocated();
        RekeyTest.rekey(vault, RekeyTest.OLD, RekeyTest.NEW, null, null, false);
        long used = HostIndexMemoryTest.allocated() - start;
        System.out.printf("re-key of 2,000 entries and 32 MiB of attachments: %.1f MiB allocated%n", used / (double) MIB);
        assertTrue(used < BUDGET, "allocated " + used / MIB + " MiB");
        assertEquals(2_000, vault.rotation().orElseThrow().items().size());
    }
}
