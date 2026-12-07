package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The tamper suite of format 7 (docs/vault-format-7.md, 18.2), in the style of {@link SlotTamperTest}
 * and {@link ManifestCoverageTest}, for what format 7 adds: tombstones, attachment headers and chunks
 * removed, inserted, swapped or rolled back; values of the wrong storage class, duplicate ids and
 * oversized rows, refused in SQL before any record is read (step 0); a schema with anything more; and,
 * written with the keys (as a buggy writer could), every reference rule and the attachment limit of the
 * vault. Every case is refused at the next unlock, the vault stays locked and every key is wiped.
 */
class Format7TamperTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String DIGEST = "ab".repeat(64);

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();
    private UUID attached;
    private UUID purged;
    private byte[] purgedRow;

    private Path file() {
        return dir.resolve("vault.db");
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    /**
     * A vault with an entry with an attachment of two chunks, an entry with an empty and a one-byte
     * attachment, and two purged entries (tombstones); the row of the second as it was before its purge
     * is kept in {@link #purgedRow}.
     */
    private void vault() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            attached = vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT).id();
            vault.addAttachmentForTest(attached, "scan.pdf", new byte[16_001]);
            UUID small = vault.add(new EntryDraft("b.example", "", "", ""), PasswordPolicy.DEFAULT).id();
            vault.addAttachmentForTest(small, "empty.txt", new byte[0]);
            vault.addAttachmentForTest(small, "one.txt", new byte[] {42});
            vault.delete(vault.add(new EntryDraft("c.example", "", "", ""), PasswordPolicy.DEFAULT).id());
            purged = vault.add(new EntryDraft("d.example", "", "", ""), PasswordPolicy.DEFAULT).id();
            purgedRow = rows("entries").get(purged.toString());
            vault.delete(purged);
        }
    }

    private SqliteVault unlocked() throws Exception {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            vault.unlockVault(master);
        }
        return vault;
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

    private void script(String... statements) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement()) {
            for (String sql : statements) {
                statement.executeUpdate(sql);
            }
        }
    }

    /** The unlock fails as damaged, the vault stays locked and holds no key; returns the message. */
    private String assertRefused() {
        SqliteVault vault;
        try {
            vault = new SqliteVault(file(), kdf, RANDOM);
        } catch (VaultCorruptedException e) {
            return e.getMessage(); // the vault row is read (bounded) before the unlock, as in format 6
        }
        VaultCorruptedException refused;
        try (Secret master = master()) {
            refused = assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
        assertEquals(VaultService.State.LOCKED, vault.state());
        assertTrue(vault.secretsForTest().isEmpty());
        return refused.getMessage();
    }

    /** Refused in SQL before any record was read (step 0, or the schema). */
    private void assertRefusedBeforeReading(String what) {
        String message = assertRefused();
        assertTrue(message.contains("checked before reading") || message.contains("does not have")
                || message.contains("that no vault has") || message.contains("metadata"), what + ": " + message);
    }

    @Test
    void theUntamperedVaultOpens() throws Exception {
        vault();
        try (SqliteVault vault = unlocked()) {
            assertEquals(2, vault.entries().size());
            assertEquals(2, vault.tombstonesForTest().size());
            assertEquals(1, vault.entryV2ForTest(attached).attachments().size());
        }
        assertEquals(2, rows("tombstones").size());
        assertEquals(3, rows("attachments").size());
        assertEquals(3, rows("chunks").size(), "two of 16 001 bytes, none of an empty file, one of one byte");
    }

    // ---- removed, inserted, swapped, rolled back (the manifest)

    @ParameterizedTest
    @ValueSource(strings = {"tombstones", "attachments", "chunks"})
    void aRemovedRowIsDetected(String table) throws Exception {
        vault();
        sql("DELETE FROM " + table + " WHERE id = ?", rows(table).keySet().iterator().next());
        assertRefused();
    }

    @ParameterizedTest
    @ValueSource(strings = {"tombstones", "attachments"})
    void anInsertedRowIsDetected(String table) throws Exception {
        vault();
        sql("INSERT INTO " + table + " (id, record) VALUES (?, ?)", UUID.randomUUID().toString(),
                rows(table).values().iterator().next());
        assertRefused();
    }

    @Test
    void anInsertedOrRenamedChunkIsDetected() throws Exception {
        vault();
        String first = rows("chunks").keySet().stream().filter(id -> id.endsWith(":0001")).findFirst().orElseThrow();
        Path original = Files.copy(file(), dir.resolve("original.db"));
        sql("INSERT INTO chunks (id, record) VALUES (?, ?)", first.replace(":0001", ":0002"), rows("chunks").get(first));
        assertRefused();
        Files.copy(original, file(), StandardCopyOption.REPLACE_EXISTING);
        sql("UPDATE chunks SET id = ? WHERE id = ?", first.replace(":0001", ":0002"), first);
        assertRefused();
    }

    @ParameterizedTest
    @ValueSource(strings = {"tombstones", "attachments"})
    void swappedRecordsAreDetected(String table) throws Exception {
        vault();
        Map<String, byte[]> rows = rows(table);
        List<String> ids = new ArrayList<>(rows.keySet());
        sql("UPDATE " + table + " SET record = ? WHERE id = ?", rows.get(ids.get(1)), ids.get(0));
        sql("UPDATE " + table + " SET record = ? WHERE id = ?", rows.get(ids.get(0)), ids.get(1));
        assertRefused();
    }

    @Test
    void aPurgeRolledBackIsDetected() throws Exception {
        vault();
        sql("DELETE FROM tombstones WHERE id = ?", purged.toString());
        sql("INSERT INTO entries (id, record) VALUES (?, ?)", purged.toString(), purgedRow);
        assertRefused();
    }

    @Test
    void anAttachmentRemovedWithItsChunksIsDetected() throws Exception {
        vault();
        List<String> chunks = new ArrayList<>(rows("chunks").keySet());
        String header = rows("attachments").keySet().stream()
                .filter(id -> chunks.stream().filter(chunk -> chunk.startsWith(id)).count() == 2)
                .findFirst().orElseThrow();
        sql("DELETE FROM chunks WHERE id LIKE ?", header + ":%");
        sql("DELETE FROM attachments WHERE id = ?", header);
        assertRefused();
    }

    // ---- step 0: storage classes, duplicate ids, lengths (in SQL, before any record is read)

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE entries SET id = CAST(id AS BLOB)",
            "UPDATE tombstones SET record = CAST(record AS TEXT)",
            "UPDATE chunks SET id = CAST(id AS BLOB)",
            "UPDATE attachments SET record = 12345 WHERE rowid = (SELECT MIN(rowid) FROM attachments)",
            "UPDATE slots SET kind = 'one' WHERE kind = 1",
            "UPDATE slots SET id = hex(id) WHERE kind = 3",
            "UPDATE vault SET kdf_memory_kib = 1048576.5",
            "UPDATE vault SET token_salt = hex(token_salt)",
            "UPDATE vault SET keyring_record = CAST(keyring_record AS TEXT)",
            "UPDATE vault SET created = CAST(created AS BLOB)"})
    void aValueOfTheWrongStorageClassIsRefusedBeforeReading(String tamper) throws Exception {
        vault();
        script(tamper);
        assertRefusedBeforeReading(tamper);
    }

    @ParameterizedTest
    @ValueSource(strings = {"entries", "tombstones", "chunks"})
    void aDuplicateIdIsRefusedBeforeReading(String table) throws Exception {
        vault();
        // only a table without its primary key can hold an id twice: refused for the missing key already (section 3)
        script("ALTER TABLE " + table + " RENAME TO old_rows", "CREATE TABLE " + table + " (id TEXT, record BLOB NOT NULL)",
                "INSERT INTO " + table + " SELECT * FROM old_rows", "INSERT INTO " + table + " SELECT * FROM old_rows LIMIT 1",
                "DROP TABLE old_rows");
        String message = assertRefused();
        assertTrue(message.contains("primary key"), message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"vault", "slots", "entries", "secrets", "tombstones", "attachments", "chunks"})
    void aTableWithoutItsPrimaryKeyIsRefused(String table) throws Exception {
        vault();
        // the same columns and rows, but no primary key (CREATE TABLE ... AS copies no constraint)
        script("ALTER TABLE " + table + " RENAME TO old_rows", "CREATE TABLE " + table + " AS SELECT * FROM old_rows",
                "DROP TABLE old_rows");
        String message = assertRefused();
        assertTrue(message.contains("primary key"), table + ": " + message);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE entries SET record = zeroblob(16418) WHERE rowid = (SELECT MIN(rowid) FROM entries)",
            "UPDATE tombstones SET record = zeroblob(96) WHERE rowid = (SELECT MIN(rowid) FROM tombstones)",
            "UPDATE chunks SET record = zeroblob(16098) WHERE rowid = (SELECT MIN(rowid) FROM chunks)",
            "UPDATE attachments SET record = zeroblob(4000000) WHERE rowid = (SELECT MIN(rowid) FROM attachments)",
            "UPDATE tombstones SET id = id || 'x' WHERE rowid = (SELECT MIN(rowid) FROM tombstones)",
            "UPDATE chunks SET id = substr(id, 1, 40) WHERE rowid = (SELECT MIN(rowid) FROM chunks)",
            "UPDATE vault SET manifest_record = manifest_record || x'00'",
            "UPDATE vault SET state_record = zeroblob(16418)",
            "UPDATE vault SET token_salt = token_salt || x'00'",
            "UPDATE slots SET params = params || x'00' WHERE kind = 1",
            "UPDATE slots SET meta = zeroblob(20000) WHERE kind = 3",
            "UPDATE slots SET kind = 9, params = zeroblob(16321) WHERE kind = 3",
            "UPDATE slots SET params = x'02' || zeroblob(16320) WHERE kind = 3"})
    void anOversizedOrMisshapenRowIsRefusedBeforeAnyRecordIsRead(String tamper) throws Exception {
        vault();
        script(tamper);
        assertRefusedBeforeReading(tamper);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "ALTER TABLE chunks ADD COLUMN extra BLOB",
            "ALTER TABLE vault ADD COLUMN extra BLOB",
            "CREATE INDEX extra ON entries (record)",
            "CREATE TRIGGER extra AFTER INSERT ON entries BEGIN DELETE FROM secrets; END",
            "CREATE VIEW extra AS SELECT * FROM entries",
            "CREATE TABLE extra (id TEXT)",
            "DROP TABLE chunks"})
    void aSchemaWithAnythingMoreOrLessIsRefused(String tamper) throws Exception {
        vault();
        script(tamper);
        assertRefusedBeforeReading(tamper);
    }

    // ---- the reference rules, written with the keys (a buggy writer)

    private static String header(long size, int chunks) {
        return "{\"name\":\"f\",\"size\":" + size + ",\"chunks\":" + chunks + ",\"digest\":\"" + DIGEST
                + "\",\"created\":\"2026-12-06T10:00:00Z\",\"ext\":{}}";
    }

    /** A note entry that refers to these attachments. */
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

    @Test
    void aTombstoneWithTheIdOfAnEntryIsRefused() throws Exception {
        vault();
        try (SqliteVault vault = unlocked()) {
            vault.insertRawRowsForTest(List.of(row("tombstones", attached.toString(), "tombstone/" + attached,
                    "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4,\"ext\":{}}")));
        }
        assertTrue(assertRefused().contains("also a tombstone"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":0,\"ext\":{}}",
            "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4,\"ext\":{},\"crit\":[]}",
            "{\"deleted\":\"2027-01-08T09:00:00+01:00\",\"rev\":4,\"ext\":{}}",
            "{\"deleted\":\"2027-01-08T09:00:00Z\",\"rev\":4.0,\"ext\":{}}"})
    void anInvalidTombstoneIsRefused(String json) throws Exception {
        vault();
        String id = UUID.randomUUID().toString();
        try (SqliteVault vault = unlocked()) {
            vault.insertRawRowsForTest(List.of(row("tombstones", id, "tombstone/" + id, json)));
        }
        assertTrue(assertRefused().contains("tombstone"));
    }

    @Test
    void aHeaderOfNoEntryIsRefused() throws Exception {
        vault();
        String id = UUID.randomUUID().toString();
        try (SqliteVault vault = unlocked()) {
            vault.insertRawRowsForTest(List.of(row("attachments", id, "attachment/" + attached + "/" + id, header(0, 0))));
        }
        assertTrue(assertRefused().contains("belong to no entry"));
    }

    @Test
    void aHeaderSealedForAnotherEntryIsRefused() throws Exception {
        vault();
        String id = UUID.randomUUID().toString();
        try (SqliteVault vault = unlocked()) {
            vault.insertRawRowsForTest(List.of(row("attachments", id, "attachment/" + attached + "/" + id, header(0, 0))));
            vault.insertRawEntryForTest(noteWith(List.of(id)), Map.of()); // the note names it, its aad names another entry
        }
        assertTrue(assertRefused().contains("modified or is damaged"));
    }

    @Test
    void anAttachmentNamedTwiceIsRefused() throws Exception {
        vault();
        String id = UUID.randomUUID().toString();
        try (SqliteVault vault = unlocked()) {
            UUID first = vault.insertRawEntryForTest(noteWith(List.of(id)), Map.of());
            vault.insertRawRowsForTest(List.of(row("attachments", id, "attachment/" + first + "/" + id, header(0, 0))));
            vault.insertRawEntryForTest(noteWith(List.of(id)), Map.of());
        }
        String message = assertRefused(); // whichever entry comes first: shared, or opened with the other's aad
        assertTrue(message.contains("missing or shared attachment") || message.contains("modified or is damaged"), message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing", "extra", "orphan", "upper case"})
    void theChunkIdsOfAnAttachmentMustBeExact(String tamper) throws Exception {
        vault();
        String id = UUID.randomUUID().toString();
        try (SqliteVault vault = unlocked()) {
            UUID entry = vault.insertRawEntryForTest(noteWith(List.of(id)), Map.of());
            List<SqliteVault.RawRow> rows = new ArrayList<>();
            rows.add(row("attachments", id, "attachment/" + entry + "/" + id, header(16_001, 2)));
            rows.add(row("chunks", id + ":0000", "chunk/" + id + "/0/2", "x"));
            switch (tamper) {
                case "missing" -> {
                }
                case "extra" -> {
                    rows.add(row("chunks", id + ":0001", "chunk/" + id + "/1/2", "x"));
                    rows.add(row("chunks", id + ":0002", "chunk/" + id + "/2/2", "x"));
                }
                case "orphan" -> {
                    rows.add(row("chunks", id + ":0001", "chunk/" + id + "/1/2", "x"));
                    String other = UUID.randomUUID().toString();
                    rows.add(row("chunks", other + ":0000", "chunk/" + other + "/0/1", "x"));
                }
                default -> rows.add(row("chunks", id + ":000A", "chunk/" + id + "/10/2", "x"));
            }
            vault.insertRawRowsForTest(rows);
        }
        assertRefused();
    }

    @Test
    void theAttachmentsOfAVaultMayTakeAt32MiB() throws Exception {
        vault();
        // the vault has 16 002 bytes of attachments; 31 files of 1 MiB and one of 1 048 576 − 16 002 bytes fill 32 MiB
        List<Long> sizes = new ArrayList<>();
        for (int i = 0; i < 31; i++) {
            sizes.add(AttachmentHeader.MAX_SIZE);
        }
        sizes.add(AttachmentHeader.MAX_SIZE - 16_002);
        fill(sizes);
        Path original = Files.copy(file(), dir.resolve("full.db"));
        try (SqliteVault vault = unlocked()) {
            assertEquals(6, vault.entries().size(), "exactly 32 MiB is allowed");
        }
        Files.copy(original, file(), StandardCopyOption.REPLACE_EXISTING);
        try (SqliteVault vault = unlocked()) { // one byte more
            String id = UUID.randomUUID().toString();
            UUID entry = vault.insertRawEntryForTest(noteWith(List.of(id)), Map.of());
            vault.insertRawRowsForTest(List.of(row("attachments", id, "attachment/" + entry + "/" + id, header(1, 1)),
                    row("chunks", id + ":0000", "chunk/" + id + "/0/1", "x")));
        }
        assertTrue(assertRefused().contains("exceed"));
    }

    /** Adds headers of these sizes (10 per note) with chunk rows of one byte each. */
    private void fill(List<Long> sizes) throws Exception {
        try (SqliteVault vault = unlocked()) {
            for (int from = 0; from < sizes.size(); from += 10) {
                List<Long> group = sizes.subList(from, Math.min(sizes.size(), from + 10));
                List<String> ids = new ArrayList<>();
                group.forEach(size -> ids.add(UUID.randomUUID().toString()));
                UUID entry = vault.insertRawEntryForTest(noteWith(ids), Map.of());
                List<SqliteVault.RawRow> rows = new ArrayList<>();
                for (int i = 0; i < group.size(); i++) {
                    String id = ids.get(i);
                    int chunks = AttachmentHeader.chunksFor(group.get(i));
                    rows.add(row("attachments", id, "attachment/" + entry + "/" + id, header(group.get(i), chunks)));
                    for (int n = 0; n < chunks; n++) {
                        rows.add(row("chunks", AttachmentHeader.chunkId(id, n), "chunk/" + id + "/" + n + "/" + chunks, "x"));
                    }
                }
                vault.insertRawRowsForTest(rows);
            }
        }
    }
}
