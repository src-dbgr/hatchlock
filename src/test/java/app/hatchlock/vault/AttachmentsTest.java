package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Small attachments of format 7 (docs/vault-format-7.md, section 14; concept entry-model-2, 7): attach,
 * list, download and detach through the ordinary write path; the limits per file, entry and vault (the
 * trash included); the chunking; the reader rules of a download (each chunk opened with its associated
 * data, lengths, the digest in constant time) with a damaged attachment refused while the vault stays
 * usable; no orphan after detach or purge; the heap check.
 */
class AttachmentsTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final int MIB = 1_048_576;

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    @AfterEach
    void resetHeapCheck() {
        HeapCheck.resetForTest();
    }

    private Path file() {
        return dir.resolve("vault.db");
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    private SqliteVault created() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private SqliteVault unlocked() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            vault.unlockVault(master);
        } catch (WrongMasterException e) {
            throw new AssertionError(e);
        }
        return vault;
    }

    private static UUID login(SqliteVault vault, String site) {
        return vault.add(new EntryDraft(site, "", "", ""), PasswordPolicy.DEFAULT).id();
    }

    private static byte[] content(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private Map<String, byte[]> rows(String table) throws Exception {
        Map<String, byte[]> rows = new LinkedHashMap<>();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("SELECT id, record FROM " + table + " ORDER BY id")) {
            while (result.next()) {
                rows.put(result.getString(1), result.getBytes(2));
            }
        }
        return rows;
    }

    private void sql(String sql, Object... values) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             PreparedStatement statement = connection.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                statement.setObject(i + 1, values[i]);
            }
            statement.executeUpdate();
        }
    }

    // ---- attach, list, download, chunking

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 16_000, 16_001, 32_000, MIB})
    void aFileIsCutIntoChunksAndReadBackAsItWas(int size) throws Exception {
        byte[] file = content(size);
        UUID entry;
        AttachmentInfo info;
        try (SqliteVault vault = created()) {
            entry = login(vault, "a.example");
            long rev = vault.entryV2ForTest(entry).rev();
            info = vault.attach(entry, "  scan.pdf ", file);
            assertEquals("scan.pdf", info.name(), "trimmed");
            assertEquals(size, info.size());
            assertEquals(rev + 1, vault.entryV2ForTest(entry).rev());
            assertEquals(List.of(info), vault.attachments(entry));
            assertArrayEquals(file, vault.attachment(entry, info.id()));
        }
        int chunks = (size + 15_999) / 16_000;
        Map<String, byte[]> rows = rows("chunks");
        assertEquals(chunks, rows.size());
        for (int n = 0; n < chunks; n++) {
            byte[] record = rows.get(info.id() + ":" + String.format("%04x", n));
            assertNotNull(record, "chunk " + n);
            int expected = n < chunks - 1 ? 16_000 : size - 16_000 * n;
            assertEquals(RecordCipher.OVERHEAD + expected, record.length);
        }
        assertEquals(1, rows("attachments").size());
        try (SqliteVault vault = unlocked()) { // verified on unlock; the content after a new unlock
            assertEquals(List.of(info), vault.attachments(entry));
            assertArrayEquals(file, vault.attachment(entry, info.id()));
        }
    }

    @Test
    void aFileOfMoreThanOneMebibyteIsRefused() throws Exception {
        try (SqliteVault vault = created()) {
            UUID entry = login(vault, "a.example");
            long rev = vault.entryV2ForTest(entry).rev();
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> vault.attach(entry, "big.bin", new byte[MIB + 1]));
            assertTrue(refused.getMessage().contains("1 MiB"), refused.getMessage());
            assertEquals(rev, vault.entryV2ForTest(entry).rev());
            assertEquals(MIB, vault.attach(entry, "exact.bin", new byte[MIB]).size());
        }
        assertEquals(66, rows("chunks").size());
    }

    @Test
    void anEntryHasAtMostTenAttachments() throws Exception {
        try (SqliteVault vault = created()) {
            UUID entry = login(vault, "a.example");
            for (int i = 0; i < 10; i++) {
                vault.attach(entry, "file" + i + ".txt", new byte[] {(byte) i});
            }
            assertEquals(10, vault.attachments(entry).size());
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> vault.attach(entry, "file10.txt", new byte[1]));
            assertTrue(refused.getMessage().contains("10"), refused.getMessage());
            assertEquals(refused.getMessage(), assertThrows(IllegalArgumentException.class,
                    () -> vault.checkAttach(entry, 0)).getMessage(), "the check before the content says the same");
            assertEquals(List.of("file0.txt", "file1.txt", "file2.txt", "file3.txt", "file4.txt", "file5.txt",
                    "file6.txt", "file7.txt", "file8.txt", "file9.txt"),
                    vault.attachments(entry).stream().map(AttachmentInfo::name).toList(), "in the order added");
        }
        assertEquals(10, rows("attachments").size());
    }

    @Test
    void theAttachmentsOfAVaultTakeAtMost32MiBTheTrashIncluded() throws Exception {
        UUID entry;
        try (SqliteVault vault = created()) {
            entry = login(vault, "a.example");
        }
        // 31 MiB in headers of notes written with the keys (chunks of one byte: never read here), all in the trash
        List<UUID> notes = fill(31);
        try (SqliteVault vault = unlocked()) {
            notes.forEach(vault::moveToTrash);
            assertTrue(vault.entries().stream().noneMatch(e -> notes.contains(e.id())));
            byte[] last = new byte[MIB];
            last[0] = 1;
            assertDoesNotThrow(() -> vault.checkAttach(entry, MIB), "room for a declared 1 MiB");
            assertThrows(IllegalArgumentException.class, () -> vault.checkAttach(entry, MIB + 1L));
            assertEquals(MIB, vault.attach(entry, "last.bin", last).size(), "exactly 32 MiB");
            assertThrows(IllegalArgumentException.class, () -> vault.checkAttach(entry, 1), "the declared length counts");
            assertDoesNotThrow(() -> vault.checkAttach(entry, 0));
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> vault.attach(entry, "one.bin", new byte[1]));
            assertTrue(refused.getMessage().contains("32 MiB") && refused.getMessage().contains("trash"),
                    refused.getMessage());
            assertDoesNotThrow(() -> vault.attach(entry, "empty.bin", new byte[0]), "an empty file adds nothing");
            vault.delete(notes.getFirst()); // purged with its attachments: room again
            assertEquals(1, vault.attach(entry, "one.bin", new byte[1]).size());
        }
        try (SqliteVault vault = unlocked()) {
            assertEquals(3, vault.attachments(entry).size());
        }
    }

    /** Notes with {@code mebibytes} headers of 1 MiB (10 per note), written with the keys. */
    private List<UUID> fill(int mebibytes) {
        List<UUID> notes = new ArrayList<>();
        try (SqliteVault vault = unlocked()) {
            for (int from = 0; from < mebibytes; from += 10) {
                List<String> ids = new ArrayList<>();
                for (int i = from; i < Math.min(mebibytes, from + 10); i++) {
                    ids.add(UUID.randomUUID().toString());
                }
                UUID note = vault.insertRawEntryForTest(noteWith(ids), Map.of());
                List<SqliteVault.RawRow> rows = new ArrayList<>();
                for (String id : ids) {
                    rows.add(row("attachments", id, "attachment/" + note + "/" + id, header("f", MIB, 66, "ab".repeat(64))));
                    for (int n = 0; n < 66; n++) {
                        rows.add(row("chunks", AttachmentHeader.chunkId(id, n), "chunk/" + id + "/" + n + "/66", "x"));
                    }
                }
                vault.insertRawRowsForTest(rows);
                notes.add(note);
            }
        }
        return notes;
    }

    private static String header(String name, long size, int chunks, String digest) {
        return "{\"name\":\"" + name + "\",\"size\":" + size + ",\"chunks\":" + chunks + ",\"digest\":\"" + digest
                + "\",\"created\":\"2026-12-06T10:00:00Z\",\"ext\":{}}";
    }

    private static byte[] noteWith(List<String> attachments) {
        StringBuilder refs = new StringBuilder();
        for (String id : attachments) {
            refs.append(refs.isEmpty() ? "" : ",").append("{\"id\":\"").append(id).append("\"}");
        }
        return Format7VaultTest.entryJson("note", "Files", null, ",\"ext\":{},\"crit\":[]")
                .replace("\"attachments\":[]", "\"attachments\":[" + refs + "]").getBytes(UTF_8);
    }

    private static SqliteVault.RawRow row(String table, String id, String aad, String plaintext) {
        return new SqliteVault.RawRow(table, id, aad.getBytes(UTF_8), plaintext.getBytes(UTF_8));
    }

    // ---- names

    @Test
    void theWriterRulesOfTheNameApply() {
        try (SqliteVault vault = created()) {
            UUID entry = login(vault, "a.example");
            for (String name : List.of("", "   ", ".", "..", "a/b", "a\\b", "c:", "a\"b", "*", "?", "<", ">", "|",
                    "a\u0000b", "a\u0085b", "evil‮txt.exe", "zero​width", "x".repeat(256), "bad\uD800")) {
                assertThrows(IllegalArgumentException.class, () -> vault.attach(entry, name, new byte[1]), name);
            }
            assertEquals("x".repeat(255), vault.attach(entry, "x".repeat(255), new byte[1]).name());
            assertEquals("Ünïcødé 😀.txt", vault.attach(entry, "Ünïcødé 😀.txt", new byte[1]).name());
            vault.attach(entry, "same.txt", new byte[1]);
            IllegalArgumentException twice = assertThrows(IllegalArgumentException.class,
                    () -> vault.attach(entry, " same.txt", new byte[2]));
            assertTrue(twice.getMessage().contains("already"), twice.getMessage());
            assertEquals(3, vault.attachments(entry).size());
        }
    }

    @Test
    void aNameWithAFormatCharacterIsReadButOfferedForSavingWithout() {
        UUID entry;
        String id = UUID.randomUUID().toString();
        try (SqliteVault vault = created()) { // a writer with an older Unicode version, or a hostile one
            entry = vault.insertRawEntryForTest(noteWith(List.of(id)), Map.of());
            vault.insertRawRowsForTest(List.of(
                    row("attachments", id, "attachment/" + entry + "/" + id,
                            header("invoice‮fdp.exe​", 1, 1, sha512Hex(new byte[] {'x'}))),
                    row("chunks", id + ":0000", "chunk/" + id + "/0/1", "x")));
        }
        try (SqliteVault vault = unlocked()) {
            AttachmentInfo info = vault.attachments(entry).getFirst();
            assertEquals("invoice‮fdp.exe​", info.name());
            assertEquals("invoice_fdp.exe_", info.suggestedFileName());
            assertArrayEquals(new byte[] {'x'}, vault.attachment(entry, info.id()));
        }
        assertEquals("a_b_c", new AttachmentInfo(UUID.randomUUID(), "a\u0007b\u0085c", 0, java.time.Instant.EPOCH)
                .suggestedFileName());
    }

    private static String sha512Hex(byte[] bytes) {
        return java.util.HexFormat.of().formatHex(Manifest.sha512(bytes));
    }

    // ---- refused like other edits

    @Test
    void aTrashedOrReadOnlyEntryGetsNoAttachmentAndKeepsItsOwn() {
        try (SqliteVault vault = created()) {
            UUID entry = login(vault, "a.example");
            AttachmentInfo info = vault.attach(entry, "a.txt", new byte[] {1});
            vault.moveToTrash(entry);
            assertThrows(IllegalStateException.class, () -> vault.attach(entry, "b.txt", new byte[1]));
            assertThrows(IllegalStateException.class, () -> vault.checkAttach(entry, 1));
            assertThrows(IllegalStateException.class, () -> vault.detach(entry, info.id()));
            assertEquals(List.of(info), vault.attachments(entry), "listed in the trash");
            assertArrayEquals(new byte[] {1}, vault.attachment(entry, info.id()), "and read");
            vault.restore(entry);
            vault.detach(entry, info.id());

            UUID recipe = vault.insertRawEntryForTest(
                    Format7VaultTest.entryJson("recipe", "Bread", null, ",\"ext\":{},\"crit\":[]").getBytes(UTF_8),
                    Map.of());
            assertThrows(EntryReadOnlyException.class, () -> vault.attach(recipe, "b.txt", new byte[1]));
            assertThrows(EntryReadOnlyException.class, () -> vault.checkAttach(recipe, 1));
            assertThrows(NoSuchElementException.class, () -> vault.attach(UUID.randomUUID(), "b.txt", new byte[1]));
            assertThrows(NoSuchElementException.class, () -> vault.checkAttach(UUID.randomUUID(), 1));
            assertThrows(NoSuchElementException.class, () -> vault.attachment(entry, UUID.randomUUID()));
            assertThrows(NoSuchElementException.class, () -> vault.detach(entry, UUID.randomUUID()));
        }
    }

    @Test
    void anAttachmentOfAnotherEntryIsNotReachedThroughThisOne() {
        try (SqliteVault vault = created()) {
            UUID a = login(vault, "a.example");
            UUID b = login(vault, "b.example");
            AttachmentInfo info = vault.attach(a, "a.txt", new byte[] {1});
            assertThrows(NoSuchElementException.class, () -> vault.attachment(b, info.id()));
            assertThrows(NoSuchElementException.class, () -> vault.detach(b, info.id()));
        }
    }

    // ---- detach, delete, purge: no orphans

    @Test
    void detachRemovesTheHeaderAndItsChunksInTheSameTransaction() throws Exception {
        UUID entry;
        AttachmentInfo kept;
        try (SqliteVault vault = created()) {
            entry = login(vault, "a.example");
            AttachmentInfo gone = vault.attach(entry, "gone.bin", content(40_000));
            kept = vault.attach(entry, "kept.bin", content(16_001));
            long rev = vault.entryV2ForTest(entry).rev();
            long generation = vault.generationForTest();
            vault.detach(entry, gone.id());
            assertEquals(rev + 1, vault.entryV2ForTest(entry).rev());
            assertEquals(generation + 1, vault.generationForTest(), "one transaction");
            assertEquals(List.of(kept), vault.attachments(entry));
        }
        assertEquals(List.of(kept.id().toString()), new ArrayList<>(rows("attachments").keySet()));
        assertTrue(rows("chunks").keySet().stream().allMatch(id -> id.startsWith(kept.id().toString())));
        assertEquals(2, rows("chunks").size());
        try (SqliteVault vault = unlocked()) {
            assertEquals(List.of(kept), vault.attachments(entry));
        }
    }

    @Test
    void deleteForGoodAndThePurgeOfTheTrashLeaveNoAttachmentBehind() throws Exception {
        UUID kept;
        try (SqliteVault vault = created()) {
            UUID deleted = login(vault, "deleted.example");
            vault.attach(deleted, "a.bin", content(20_000));
            UUID trashed = login(vault, "trashed.example");
            vault.attach(trashed, "b.bin", content(1));
            vault.attach(trashed, "c.bin", content(0));
            kept = login(vault, "kept.example");
            vault.attach(kept, "d.bin", content(5));
            vault.delete(deleted);
            vault.moveToTrash(trashed);
            assertEquals(3, rows("attachments").size(), "a trashed entry keeps its attachments");
            vault.delete(trashed);
        }
        assertEquals(1, rows("attachments").size());
        assertEquals(1, rows("chunks").size());
        try (SqliteVault vault = unlocked()) {
            assertEquals(1, vault.attachments(kept).size());
        }
    }

    // ---- download: reader rules of 14.4; damage refuses that download only

    /** Two entries, each with an attachment of three chunks. */
    private record Two(UUID a, AttachmentInfo first, UUID b, AttachmentInfo second, byte[] secondContent) {
    }

    private Two two() {
        try (SqliteVault vault = created()) {
            UUID a = login(vault, "a.example");
            AttachmentInfo first = vault.attach(a, "first.bin", content(40_000));
            UUID b = login(vault, "b.example");
            byte[] secondContent = content(40_000);
            AttachmentInfo second = vault.attach(b, "second.bin", secondContent);
            return new Two(a, first, b, second, secondContent);
        }
    }

    /** The vault opens, the download of the first attachment is refused, everything else works. */
    private void assertDownloadRefused(Two two) {
        try (SqliteVault vault = unlocked()) {
            AttachmentDamagedException refused = assertThrows(AttachmentDamagedException.class,
                    () -> vault.attachment(two.a(), two.first().id()));
            assertTrue(refused.getMessage().contains("damaged"), refused.getMessage());
            assertEquals(VaultService.State.UNLOCKED, vault.state());
            assertEquals(2, vault.entries().size());
            assertArrayEquals(two.secondContent(), vault.attachment(two.b(), two.second().id()));
            vault.detach(two.a(), two.first().id()); // the damaged one can still be removed
            assertTrue(vault.attachments(two.a()).isEmpty());
        }
        try (SqliteVault vault = unlocked()) {
            assertEquals(1, vault.attachments(two.b()).size());
        }
    }

    private static String chunk(AttachmentInfo info, int n) {
        return info.id() + ":" + String.format("%04x", n);
    }

    @Test
    void aChangedChunkIsFoundOnDownloadNotOnUnlock() throws Exception {
        Two two = two();
        byte[] record = rows("chunks").get(chunk(two.first(), 1));
        record[50] ^= 1;
        sql("UPDATE chunks SET record = ? WHERE id = ?", record, chunk(two.first(), 1));
        assertDownloadRefused(two);
    }

    @Test
    void swappedChunksAreRefused() throws Exception {
        Two two = two();
        Map<String, byte[]> chunks = rows("chunks");
        sql("UPDATE chunks SET record = ? WHERE id = ?", chunks.get(chunk(two.first(), 1)), chunk(two.first(), 0));
        sql("UPDATE chunks SET record = ? WHERE id = ?", chunks.get(chunk(two.first(), 0)), chunk(two.first(), 1));
        assertDownloadRefused(two);
    }

    @Test
    void aChunkOfAnotherAttachmentIsRefused() throws Exception {
        Two two = two();
        sql("UPDATE chunks SET record = ? WHERE id = ?", rows("chunks").get(chunk(two.second(), 2)),
                chunk(two.first(), 2));
        assertDownloadRefused(two);
    }

    @Test
    void aMissingOrExtraChunkIsRefusedOnUnlock() throws Exception {
        Two two = two();
        Path original = java.nio.file.Files.copy(file(), dir.resolve("copy.db"));
        sql("DELETE FROM chunks WHERE id = ?", chunk(two.first(), 1));
        assertUnlockRefused();
        java.nio.file.Files.copy(original, file(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        sql("INSERT INTO chunks (id, record) VALUES (?, ?)", chunk(two.first(), 3),
                rows("chunks").get(chunk(two.first(), 2)));
        assertUnlockRefused();
    }

    @Test
    void aHeaderOfAnotherEntryIsRefusedOnUnlock() throws Exception {
        Two two = two();
        Map<String, byte[]> headers = rows("attachments");
        sql("UPDATE attachments SET record = ? WHERE id = ?", headers.get(two.second().id().toString()),
                two.first().id().toString());
        sql("UPDATE attachments SET record = ? WHERE id = ?", headers.get(two.first().id().toString()),
                two.second().id().toString());
        assertUnlockRefused();
    }

    private void assertUnlockRefused() {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
        assertEquals(VaultService.State.LOCKED, vault.state());
        vault.close();
    }

    /**
     * Written with the keys, as a buggy writer could: chunks that open but break a rule of 14.4. The vault
     * opens (chunk contents are not read on unlock); the download is refused before anything is returned.
     */
    @ParameterizedTest
    @ValueSource(strings = {"digest", "short-last", "short-middle", "long-last"})
    void aDownloadThatBreaksAReaderRuleIsRefused(String tamper) {
        UUID entry;
        String id = UUID.randomUUID().toString();
        try (SqliteVault vault = created()) {
            entry = vault.insertRawEntryForTest(noteWith(List.of(id)), Map.of());
            String x16000 = "x".repeat(16_000);
            List<SqliteVault.RawRow> rows = new ArrayList<>();
            switch (tamper) {
                case "digest" -> { // right lengths, sealed rightly, but another content
                    rows.add(row("attachments", id, "attachment/" + entry + "/" + id,
                            header("f", 2, 1, sha512Hex("xy".getBytes(UTF_8)))));
                    rows.add(row("chunks", id + ":0000", "chunk/" + id + "/0/1", "xz"));
                }
                case "short-last" -> {
                    rows.add(row("attachments", id, "attachment/" + entry + "/" + id,
                            header("f", 16_002, 2, sha512Hex((x16000 + "x").getBytes(UTF_8)))));
                    rows.add(row("chunks", id + ":0000", "chunk/" + id + "/0/2", x16000));
                    rows.add(row("chunks", id + ":0001", "chunk/" + id + "/1/2", "x"));
                }
                case "short-middle" -> {
                    String content = "x".repeat(15_999) + "xx";
                    rows.add(row("attachments", id, "attachment/" + entry + "/" + id,
                            header("f", 16_001, 2, sha512Hex(content.getBytes(UTF_8)))));
                    rows.add(row("chunks", id + ":0000", "chunk/" + id + "/0/2", "x".repeat(15_999)));
                    rows.add(row("chunks", id + ":0001", "chunk/" + id + "/1/2", "xx"));
                }
                default -> {
                    rows.add(row("attachments", id, "attachment/" + entry + "/" + id,
                            header("f", 1, 1, sha512Hex("x".getBytes(UTF_8)))));
                    rows.add(row("chunks", id + ":0000", "chunk/" + id + "/0/1", "xx"));
                }
            }
            vault.insertRawRowsForTest(rows);
        }
        try (SqliteVault vault = unlocked()) {
            UUID attachment = UUID.fromString(id);
            assertThrows(AttachmentDamagedException.class, () -> vault.attachment(entry, attachment));
            assertEquals(VaultService.State.UNLOCKED, vault.state());
        }
    }

    // ---- the heap check

    @Test
    void theHeapCheckRefusesATransferThatWouldPass80Percent() throws Exception {
        try (SqliteVault vault = created()) {
            UUID entry = login(vault, "a.example");
            AttachmentInfo small = vault.attach(entry, "small.bin", new byte[100]);
            long rev = vault.entryV2ForTest(entry).rev();
            // 10 MiB of heap, 4 used: 4 + 4 × 1 MiB = 8 MiB = exactly 80 % passes, one byte more does not
            HeapCheck.setForTest(() -> 4L * MIB, () -> 10L * MIB);
            assertEquals(MIB, vault.attach(entry, "exact.bin", new byte[MIB]).size());
            HeapCheck.setForTest(() -> 4L * MIB + 1, () -> 10L * MIB);
            HeapCheck.Refused refused = assertThrows(HeapCheck.Refused.class,
                    () -> vault.attach(entry, "big.bin", new byte[MIB]));
            assertTrue(refused.getMessage().contains("80 %"), refused.getMessage());
            assertEquals(rev + 1, vault.entryV2ForTest(entry).rev(), "nothing written");
            HeapCheck.setForTest(() -> 8L * MIB, () -> 10L * MIB);
            assertThrows(HeapCheck.Refused.class, () -> vault.attachment(entry, small.id()));
            HeapCheck.resetForTest();
            assertEquals(100, vault.attachment(entry, small.id()).length);
        }
        assertEquals(2, rows("attachments").size());
    }

    @Test
    void theContentGivenToAttachIsNotChangedAndADownloadIsAFreshArray() {
        try (SqliteVault vault = created()) {
            UUID entry = login(vault, "a.example");
            byte[] file = content(20_000);
            byte[] copy = file.clone();
            AttachmentInfo info = vault.attach(entry, "a.bin", file);
            assertArrayEquals(copy, file);
            byte[] first = vault.attachment(entry, info.id());
            Arrays.fill(first, (byte) 0); // the caller wipes it
            assertArrayEquals(copy, vault.attachment(entry, info.id()));
        }
    }
}
