package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the merge of a conflict copy allocates (Epsilon never frees it), against what it asks {@link HeapCheck} for: a
 * merge that was let through must not run out of memory half-way. Small and large entries, stored and generated passwords, one and every entry changed on
 * both sides (each becomes a pair), and a copy that brings attachments.
 */
class MergeMemoryTest {

    private static final int MIB = 1 << 20;

    @TempDir
    Path dir;

    @Test
    void aMergeAllocatesNoMoreThanItAsksFor() throws Exception {
        long[][] sizes = {{50, 0, 40, 50}, {500, 0, 40, 500}, {500, 0, 3_900, 500}, {2_000, 0, 200, 1}, {2_000, 0, 200, 2_000}, {500, 0, 3_900, 1},
                {40, 30, 40, 30}, {500, 16, 200, 16}};
        for (long[] size : sizes) {
            measure((int) size[0], (int) size[1], (int) size[2], (int) size[3], false);
        }
        measure(300, 0, 40, 300, true);
        measure(300, 0, 40, 1, true);
    }

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    private void measure(int entries, int mebibytes, int notes, int edited, boolean generated) throws Exception {
        Path folder = Files.createDirectories(dir.resolve(entries + "-" + mebibytes + "-" + notes + "-" + edited + generated));
        Path live = folder.resolve("vault.db");
        Path copy = folder.resolve("copy.db");
        SecureRandom random = new SecureRandom();
        try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), random)) {
            TestVaults.create(vault, master());
            if (generated) { // one record instead of two, but with a token to read
                for (ImportItem item : items(entries, "x".repeat(notes))) {
                    vault.add(item.draft(), PasswordPolicy.DEFAULT);
                }
            } else {
                vault.importAll(items(entries, "x".repeat(notes)));
            }
        }
        Files.copy(live, copy);
        try (SqliteVault other = SqliteVault.open(copy, new FastTestKdf(), random)) {
            other.unlockVault(master());
            edit(other, edited, "there" + "y".repeat(notes));
            byte[] content = new byte[MIB];
            for (int i = 0; i < mebibytes; i++) {
                random.nextBytes(content);
                other.attach(other.entries().get(i).id(), "file.bin", content);
            }
        }
        try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), random)) {
            vault.unlockVault(master());
            edit(vault, edited, "here" + "z".repeat(notes));
            VaultRepository.Records here = new VaultRepository(live, true).records();
            VaultRepository.Records there = new VaultRepository(copy, true).records();
            long written = Math.max(entries, 2L * edited); // each its vector, or the entry and its pair
            long asked = SqliteVault.mergeRecordCost(here.count() + there.count(), here.bytes() + there.bytes())
                    + SqliteVault.mergeWriteCost(written, written * (notes + 400))
                    + (long) (SqliteVault.MERGE_CHECK_COST + SqliteVault.MERGE_WRITE_COST) * mebibytes * MIB;
            long start = HostIndexMemoryTest.allocated();
            MergeOutcome outcome = vault.mergeCopy(copy);
            long used = HostIndexMemoryTest.allocated() - start;
            assertEquals(edited, outcome.copies().size(), "every edited entry is a pair");
            System.out.printf("merge of 2 x %d entries (%d bytes of notes, %d edited), %d MiB of attachments: %.1f MiB"
                    + " allocated, %.1f MiB asked for%n", entries, notes, edited, mebibytes, used / (double) MIB,
                    asked / (double) MIB);
            assertTrue(used <= asked, used / MIB + " MiB allocated, " + asked / MIB + " MiB asked for");
        }
    }

    private static List<ImportItem> items(int entries, String notes) {
        List<ImportItem> items = new ArrayList<>();
        for (int i = 0; i < entries; i++) {
            items.add(new ImportItem(new EntryDraft("site-" + i + ".example", "https://login.site-" + i + ".example/",
                    "user" + i, notes), ("stored password " + i).toCharArray()));
        }
        return items;
    }

    private static void edit(SqliteVault vault, int count, String notes) {
        for (Entry entry : vault.entries().subList(0, count)) {
            EntryDraft d = entry.draft();
            vault.update(entry.id(), new EntryDraft(d.site(), d.url(), d.username(), notes));
        }
    }
}
