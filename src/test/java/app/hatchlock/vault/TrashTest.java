package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The trash of format 7 (docs/vault-format-7.md, section 13): a trashed entry is kept but neither listed,
 * searched nor offered as a duplicate; it can be restored; an interactive unlock purges what was trashed
 * more than 30 days before, in one transaction, skipping read-only entries and entries at the largest
 * revision; a purge or a delete for good leaves no orphaned record, prunes the keyring and writes a
 * tombstone with {@code rev + 1}; a non-interactive unlock never purges.
 */
class TrashTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String LONG_AGO = "2020-01-01T00:00:00Z";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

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

    private SqliteVault unlocked(boolean interactive) throws Exception {
        SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, interactive);
        try (Secret master = master()) {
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

    /** A login with this token, trashed at {@code trashed} (null: not trashed). */
    private static String trashedLogin(String kind, String title, String token, String trashed) {
        return Format7VaultTest.entryJson(kind, title, token, ",\"ext\":{},\"crit\":[]")
                .replace("\"trashed\":null", "\"trashed\":" + (trashed == null ? "null" : "\"" + trashed + "\""));
    }

    @Test
    void aTrashedEntryIsKeptButNotListedSearchedOrOfferedAndCanBeRestored() throws Exception {
        UUID id;
        try (SqliteVault vault = created()) {
            Entry entry = vault.add(new EntryDraft("github.com", "", "octo", "a note"), PasswordPolicy.DEFAULT);
            id = entry.id();
            String password = new String(vault.password(id).characters());
            Entry trashed = vault.moveToTrash(id);
            EntryV2 v2 = vault.entryV2ForTest(id);
            assertNotNull(v2.trashed());
            assertEquals(2, v2.rev());
            assertEquals(v2.trashed(), v2.updated(), "updated = the instant of the move");
            assertEquals(trashed.updated(), v2.updated());
            assertEquals(List.of(), vault.entries(), "not listed");
            assertEquals(List.of(id), vault.trash().stream().map(Entry::id).toList());
            assertEquals(List.of(), vault.duplicatesOf("github.com", "octo"), "not offered as a duplicate");
            ImportOutcome outcome = vault.importAll(List.of(new ImportItem(new EntryDraft("github.com", "", "octo", ""),
                    "imported".toCharArray())), DuplicateMode.SKIP);
            assertEquals(1, outcome.imported().size(), "an import does not skip it as a duplicate");
            vault.delete(outcome.imported().getFirst().id());
            assertThrows(IllegalStateException.class, () -> vault.update(id, new EntryDraft("x", "", "", "")),
                    "restore it first");
            assertThrows(IllegalStateException.class, () -> vault.rotate(id, PasswordPolicy.DEFAULT));
            assertThrows(IllegalStateException.class, () -> vault.moveToTrash(id));
            assertEquals(password, new String(vault.password(id).characters()), "everything is kept");
        }
        try (SqliteVault vault = unlocked(true)) { // trashed just now: not purged
            assertEquals(List.of(), vault.entries());
            Entry restored = vault.restore(id);
            assertNull(vault.entryV2ForTest(id).trashed());
            assertEquals(3, vault.entryV2ForTest(id).rev());
            assertEquals(new EntryDraft("github.com", "", "octo", "a note"), restored.draft());
            assertEquals(List.of(id), vault.entries().stream().map(Entry::id).toList());
            assertThrows(IllegalStateException.class, () -> vault.restore(id));
        }
    }

    @Test
    void anInteractiveUnlockPurgesWhatWasTrashedMoreThan30DaysAgo() throws Exception {
        UUID old;
        UUID recent;
        UUID readOnly;
        UUID exhausted;
        UUID kept;
        try (SqliteVault vault = created()) {
            String token = TokenCodec.encode(vault.add(new EntryDraft("own.example", "", "", ""), PasswordPolicy.DEFAULT)
                    .token());
            kept = vault.entries().getFirst().id();
            old = vault.insertRawEntryForTest(trashedLogin("login", "Old", token, LONG_AGO).getBytes(UTF_8), Map.of());
            recent = vault.insertRawEntryForTest(trashedLogin("login", "Recent", token,
                    Instant.now().minus(29, ChronoUnit.DAYS).toString()).getBytes(UTF_8), Map.of());
            readOnly = vault.insertRawEntryForTest(trashedLogin("recipe", "Bread", token, LONG_AGO).getBytes(UTF_8), Map.of());
            exhausted = vault.insertRawEntryForTest(trashedLogin("login", "Exhausted", token, LONG_AGO)
                    .replace("\"rev\":1", "\"rev\":" + EntryV2Codec.MAX_REV).getBytes(UTF_8), Map.of());
            assertEquals(List.of(kept), vault.entries().stream().map(Entry::id).toList());
        }
        String hash = NewerFormats.sha256(file());
        try (SqliteVault vault = unlocked(false)) {
            assertEquals(4, vault.trash().size(), "a non-interactive unlock never purges");
        }
        assertEquals(hash, NewerFormats.sha256(file()), "and writes nothing");
        try (SqliteVault vault = unlocked(true)) {
            assertEquals(List.of(recent, readOnly, exhausted).stream().sorted().toList(),
                    vault.trash().stream().map(Entry::id).sorted().toList(), "the others stay in the trash");
            assertEquals(2, vault.tombstoneForTest(old.toString()).rev(), "rev + 1");
            assertThrows(java.util.NoSuchElementException.class, () -> vault.password(old));
            assertThrows(IllegalArgumentException.class, () -> vault.delete(exhausted),
                    "a tombstone could not hold rev + 1");
            assertThrows(EntryReadOnlyException.class, () -> vault.delete(readOnly));
        }
        try (SqliteVault vault = unlocked(true)) { // verified again from the file
            assertEquals(Set.of(old.toString()), vault.tombstonesForTest());
            assertEquals(List.of(kept), vault.entries().stream().map(Entry::id).toList());
        }
    }

    /** An entry with every kind of record: a field secret, a history secret, an attachment, an imported token. */
    @ParameterizedTest
    @ValueSource(strings = {"purge", "delete"})
    void aPurgeLeavesNoOrphanPrunesTheKeyringAndWritesATombstone(String how) throws Exception {
        UUID full;
        try (SqliteVault vault = created()) {
            Token foreign;
            try (Secret master = master()) {
                foreign = new PasswordManager(kdf, RANDOM).generate(master, PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1)
                        .getFirst().token();
                Entry imported = vault.importToken(new EntryDraft("cli.example", "", "", ""), foreign,
                        new ReEntry.Master(master, null));
                assertEquals(1, vault.keyringSizeForTest());
                UUID history = UUID.randomUUID();
                UUID field = UUID.randomUUID();
                String json = trashedLogin("login", "Full", TokenCodec.encode(foreign), "purge".equals(how) ? LONG_AGO : null)
                        .replace("\"history\":[]", "\"history\":[{\"token\":null,\"secret\":\"" + history + "\"}]")
                        .replace("\"fields\":[]", "\"fields\":[{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"hidden\","
                                + "\"label\":\"PIN\",\"role\":\"\",\"secret\":\"" + field + "\",\"hint\":\"\",\"ext\":{},"
                                + "\"crit\":[]}]");
                full = vault.insertRawEntryForTest(json.getBytes(UTF_8),
                        Map.of(history, "an old one".getBytes(UTF_8), field, "1234".getBytes(UTF_8)));
                vault.addAttachmentForTest(full, "scan.pdf", new byte[20_000]);
                vault.delete(imported.id()); // the full entry still needs the imported key
                assertEquals(1, vault.keyringSizeForTest());
            }
        }
        assertEquals(2, count("secrets"));
        assertEquals(1, count("attachments"));
        assertEquals(2, count("chunks"));
        try (SqliteVault vault = unlocked(true)) {
            if (how.equals("delete")) {
                vault.delete(full);
            }
            assertEquals(3, vault.tombstoneForTest(full.toString()).rev(), "inserted, attachment added, then rev + 1");
            assertEquals(0, vault.keyringSizeForTest(), "no token needs the imported key any more");
        }
        assertEquals(0, count("entries"));
        assertEquals(0, count("secrets"));
        assertEquals(0, count("attachments"));
        assertEquals(0, count("chunks"));
        assertEquals(2, count("tombstones"));
        try (SqliteVault vault = unlocked(true)) {
            assertEquals(0, vault.keyringSizeForTest());
            assertNotNull(vault.tombstoneForTest(full.toString()));
        }
    }
}
