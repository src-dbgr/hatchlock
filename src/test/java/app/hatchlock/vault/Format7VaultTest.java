package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Vaults of format 7 (docs/vault-format-7.md) through the public login API: new vaults have the seven
 * tables, every operation survives a new unlock, writes keep every value of an entry the API does not
 * know, entries this version must not change are listed but refused, deleting leaves a tombstone, and a
 * second writer is stopped by the manifest check of section 19.
 */
class Format7VaultTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";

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

    private SqliteVault reopened() throws Exception {
        SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
        try (Secret master = master()) {
            vault.unlockVault(master);
        }
        return vault;
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    /** An entry JSON version 2 with every key; {@code more} replaces keys (a JSON fragment, keys after "title"). */
    static String entryJson(String kind, String title, String token, String more) {
        return "{\"kind\":\"" + kind + "\",\"title\":\"" + title + "\",\"username\":\"\",\"urls\":[],\"token\":"
                + (token == null ? "null" : "\"" + token + "\"") + ",\"secret\":null,\"history\":[],\"notes\":\"\","
                + "\"fields\":[],\"attachments\":[],\"tags\":[],\"favorite\":false,\"expires\":null,\"reprompt\":false,"
                + "\"trashed\":null,\"rev\":1,\"created\":\"2026-12-06T10:00:00Z\",\"updated\":\"2026-12-06T10:00:00Z\""
                + more + "}";
    }

    @Test
    void aNewVaultHasTheSevenTablesOfFormat7() throws Exception {
        created().close();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement()) {
            try (ResultSet row = statement.executeQuery("PRAGMA user_version")) {
                assertEquals(7, row.getInt(1));
            }
            Set<String> tables = new TreeSet<>();
            try (ResultSet rows = statement.executeQuery("SELECT name FROM sqlite_master WHERE type = 'table'")) {
                while (rows.next()) {
                    tables.add(rows.getString(1));
                }
            }
            assertEquals(new TreeSet<>(List.of("vault", "slots", "entries", "secrets", "tombstones", "attachments", "chunks")),
                    tables);
            try (ResultSet row = statement.executeQuery("SELECT length(manifest_record) FROM vault")) {
                assertEquals(97 + 96, row.getInt(1));
            }
        }
        assertEquals(java.util.OptionalInt.of(VaultFormat.CURRENT), VaultRepository.headerVersion(file()));
        assertEquals(7, VaultFormat.CURRENT);
    }

    @Test
    void everyOperationSurvivesANewUnlock() throws Exception {
        UUID github;
        UUID shop;
        UUID gone;
        Map<UUID, List<String>> expected = new HashMap<>();
        try (SqliteVault vault = created()) {
            github = vault.add(new EntryDraft("github.com", "https://github.com/login", "octo", "a note"),
                    PasswordPolicy.DEFAULT).id();
            shop = vault.addStored(new EntryDraft("shop.example", "", "", ""), "first".toCharArray()).id();
            gone = vault.add(new EntryDraft("gone.example", "", "", ""), PasswordPolicy.DEFAULT).id();
            vault.rotate(github, PasswordPolicy.DEFAULT);
            vault.setStoredPassword(shop, "second".toCharArray());
            Entry before = vault.update(github, new EntryDraft("github.com", "https://github.com/login", "octocat", "a note"));
            assertEquals(3, vault.entryV2ForTest(github).rev(), "added, rotated, renamed");
            Entry same = vault.update(github, new EntryDraft("github.com", "https://github.com/login", "octocat", "a note"));
            assertEquals(3, vault.entryV2ForTest(github).rev(), "the same content keeps rev");
            assertEquals(before.updated(), same.updated(), "and updated");
            vault.delete(gone);
            assertEquals(Set.of(gone.toString()), vault.tombstonesForTest());
            expected.put(github, List.of(reveal(vault.password(github)), reveal(vault.previousPassword(github, 0))));
            expected.put(shop, List.of(reveal(vault.password(shop)), reveal(vault.previousPassword(shop, 0))));
            assertEquals("second", expected.get(shop).get(0));
            assertEquals("first", expected.get(shop).get(1));
        }
        try (SqliteVault vault = reopened()) {
            assertEquals(7, vault.format());
            assertEquals(Set.of(github, shop), Set.copyOf(vault.entries().stream().map(Entry::id).toList()));
            for (UUID id : List.of(github, shop)) {
                assertEquals(expected.get(id), List.of(reveal(vault.password(id)), reveal(vault.previousPassword(id, 0))));
            }
            Entry entry = vault.entries().stream().filter(e -> e.id().equals(github)).findFirst().orElseThrow();
            assertEquals(new EntryDraft("github.com", "https://github.com/login", "octocat", "a note"), entry.draft());
            EntryV2 v2 = vault.entryV2ForTest(github);
            assertEquals(EntryV2.LOGIN, v2.kind());
            assertEquals(List.of(new EntryV2.Url("https://github.com/login")), v2.urls());
            assertEquals(3, v2.rev());
            assertEquals(Set.of(gone.toString()), vault.tombstonesForTest());
            assertThrows(java.util.NoSuchElementException.class, () -> vault.password(gone));
        }
    }

    @Test
    void theLoginApiKeepsEverythingElseOfAnEntry() throws Exception {
        UUID id;
        try (SqliteVault vault = created()) {
            String token = TokenCodec.encode(vault.add(new EntryDraft("own.example", "", "", ""), PasswordPolicy.DEFAULT).token());
            String more = ",\"ext\":{\"zFuture\":{\"n\":1e2,\"m\":1.50,\"big\":123456789012345678901234567890}},\"crit\":[]";
            String json = entryJson("login", "Bank", token, more)
                    .replace("\"urls\":[]", "\"urls\":[{\"url\":\"https://bank.example\"},{\"url\":\"https://m.bank.example\","
                            + "\"ext\":{\"app\":true}}]")
                    .replace("\"fields\":[]", "\"fields\":[{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"text\","
                            + "\"label\":\"Customer no.\",\"role\":\"\",\"value\":\"A-1\",\"ext\":{},\"crit\":[]}]")
                    .replace("\"tags\":[]", "\"tags\":[\"money\"]").replace("\"favorite\":false", "\"favorite\":true");
            id = vault.insertRawEntryForTest(json.getBytes(UTF_8), Map.of());
            Entry view = vault.entries().stream().filter(e -> e.id().equals(id)).findFirst().orElseThrow();
            assertEquals(new EntryDraft("Bank", "https://bank.example", "", ""), view.draft(), "title as site, first URL");
            EntryV2 before = vault.entryV2ForTest(id);

            vault.update(id, new EntryDraft("Bank", "https://bank.example", "alice", "")); // only the username changes
            EntryV2 after = vault.entryV2ForTest(id);
            assertEquals("alice", after.username());
            assertEquals(before.urls(), after.urls());
            assertEquals(before.fields(), after.fields());
            assertEquals(before.tags(), after.tags());
            assertTrue(after.favorite());
            assertEquals(before.ext(), after.ext());
            assertEquals(2, after.rev());
            assertNotEquals(before.updated(), after.updated());
            String canonical = new String(EntryV2Codec.encode(after), UTF_8);
            assertTrue(canonical.contains("{\"n\":1e2,\"m\":1.50,\"big\":123456789012345678901234567890}"), canonical);

            vault.update(id, new EntryDraft("Bank", "https://www.bank.example", "alice", "")); // the main website
            assertEquals(List.of(new EntryV2.Url("https://www.bank.example"), before.urls().get(1)),
                    vault.entryV2ForTest(id).urls());
            // removing the URL would make the second website the main one without the user seeing it: refused
            List<EntryV2.Url> urls = vault.entryV2ForTest(id).urls();
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> vault.update(id, new EntryDraft("Bank", "", "alice", "")));
            assertTrue(refused.getMessage().contains("2 websites"), refused.getMessage());
            assertEquals(urls, vault.entryV2ForTest(id).urls(), "nothing changed");
            assertEquals(3, vault.entryV2ForTest(id).rev());
            vault.rotate(id, PasswordPolicy.DEFAULT);
            assertEquals(List.of(EntryV2.PasswordRef.token(token)), vault.entryV2ForTest(id).history());
            // the new password's time is recorded at the end (12.1); the key of a newer version stays as it was
            assertEquals(before.ext(), PasswordAge.without(vault.entryV2ForTest(id)).ext());
            assertEquals(List.of("zFuture", "passwordSet"), vault.entryV2ForTest(id).ext().keys());
            assertNotNull(PasswordAge.setAt(vault.entryV2ForTest(id)));
            assertEquals(4, vault.entryV2ForTest(id).rev());
        }
        try (SqliteVault vault = reopened()) {
            EntryV2 v2 = vault.entryV2ForTest(id);
            assertEquals(4, v2.rev());
            assertTrue(new String(EntryV2Codec.encode(v2), UTF_8).contains("\"big\":123456789012345678901234567890"));
            vault.delete(id);
            assertTrue(vault.tombstonesForTest().contains(id.toString()));
        }
        reopened().close();
    }

    @Test
    void entriesThisVersionMustNotChangeAreListedButRefused() throws Exception {
        UUID note;
        UUID recipe;
        UUID critical;
        String password;
        try (SqliteVault vault = created()) {
            Entry own = vault.add(new EntryDraft("own.example", "", "", ""), PasswordPolicy.DEFAULT);
            String token = TokenCodec.encode(own.token());
            password = reveal(vault.password(own.id()));
            note = vault.insertRawEntryForTest(entryJson("note", "Shopping list", null, ",\"ext\":{},\"crit\":[]")
                    .replace("\"notes\":\"\"", "\"notes\":\"milk\"").getBytes(UTF_8), Map.of());
            recipe = vault.insertRawEntryForTest(entryJson("recipe", "Bread", token, ",\"ext\":{},\"crit\":[]")
                    .getBytes(UTF_8), Map.of());
            critical = vault.insertRawEntryForTest(entryJson("login", "Newer", token,
                    ",\"ext\":{\"sharing\":{\"with\":[1]}},\"crit\":[\"sharing\"]").getBytes(UTF_8), Map.of());
        }
        try (SqliteVault vault = reopened()) {
            Map<UUID, Entry> byId = new HashMap<>();
            vault.entries().forEach(entry -> byId.put(entry.id(), entry));
            assertEquals("Shopping list", byId.get(note).draft().site());
            assertEquals("milk", byId.get(note).draft().notes());
            assertEquals("Bread", byId.get(recipe).draft().site());
            assertThrows(IllegalStateException.class, () -> vault.password(note), "a note has no password");
            assertEquals(password, reveal(vault.password(recipe)), "values of read-only entries can be copied");
            assertEquals(password, reveal(vault.password(critical)));
            for (UUID id : List.of(note, recipe, critical)) {
                EntryDraft draft = new EntryDraft("changed", "", "", "");
                assertThrows(EntryReadOnlyException.class, () -> vault.update(id, draft));
                assertThrows(EntryReadOnlyException.class, () -> vault.rotate(id, PasswordPolicy.DEFAULT));
                assertThrows(EntryReadOnlyException.class, () -> vault.setStoredPassword(id, "x".toCharArray()));
            }
            for (UUID id : List.of(recipe, critical)) { // unknown kind, unknown critical extension
                assertThrows(EntryReadOnlyException.class, () -> vault.delete(id));
            }
            assertTrue(vault.readOnly().isEmpty(), "the rest of the vault stays writable");
            vault.add(new EntryDraft("more.example", "", "", ""), PasswordPolicy.DEFAULT);
            assertEquals(1, vault.entryV2ForTest(critical).rev(), "never touched");
            vault.delete(note); // a known kind other than login can be deleted for good
            assertTrue(vault.entries().stream().noneMatch(entry -> entry.id().equals(note)));
        }
    }

    @Test
    void aSecondWriterIsStoppedByTheManifestCheck() throws Exception {
        try (SqliteVault first = created()) {
            first.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            SqliteVault second = reopened(); // a second instance on the same file (no lock file in tests)
            first.add(new EntryDraft("b.example", "", "", ""), PasswordPolicy.DEFAULT);
            String hash = NewerFormats.sha256(file());
            VaultStorageException refused = assertThrows(VaultStorageException.class,
                    () -> second.add(new EntryDraft("c.example", "", "", ""), PasswordPolicy.DEFAULT));
            assertTrue(refused.getMessage().contains("changed by another program"), refused.getMessage());
            assertEquals(hash, NewerFormats.sha256(file()), "nothing written");
            assertEquals(1, second.entries().size(), "its memory is as it was");
            second.lockVault();
            try (Secret master = master()) {
                second.unlockVault(master);
            }
            second.add(new EntryDraft("c.example", "", "", ""), PasswordPolicy.DEFAULT); // after a new unlock it writes
            assertThrows(VaultStorageException.class,
                    () -> first.add(new EntryDraft("d.example", "", "", ""), PasswordPolicy.DEFAULT), "and now the first is stale");
            second.close();
        }
        try (SqliteVault vault = reopened()) {
            assertEquals(List.of("a.example", "b.example", "c.example"),
                    vault.entries().stream().map(entry -> entry.draft().site()).toList());
        }
    }

    @Test
    void theOnlyUrlCanBeRemoved() throws Exception {
        try (SqliteVault vault = created()) {
            UUID id = vault.add(new EntryDraft("a.example", "https://a.example", "", ""), PasswordPolicy.DEFAULT).id();
            vault.update(id, new EntryDraft("a.example", "", "", ""));
            assertEquals(List.of(), vault.entryV2ForTest(id).urls());
        }
    }

    @Test
    void anEntryAboveTheBudgetOfNewDraftsCanStillBeChangedIfItDoesNotGrowPastTheByteLimit() throws Exception {
        try (SqliteVault vault = created()) {
            String token = TokenCodec.encode(vault.add(new EntryDraft("own.example", "", "", ""), PasswordPolicy.DEFAULT).token());
            // notes of control characters (6 bytes each): fields above 13 600 bytes, the entry at about 13 900
            String notes = "\u0001".repeat(2_266);
            UUID id = vault.insertRawEntryForTest(entryJson("login", "Large", token, ",\"ext\":{},\"crit\":[]")
                    .replace("\"notes\":\"\"", "\"notes\":\"" + "\\u0001".repeat(2_266) + "\"").getBytes(UTF_8), Map.of());
            EntryV2 before = vault.entryV2ForTest(id);
            assertEquals(notes, before.notes());
            assertTrue(EntryDraft.encodedLength("Large", "", "", notes) > EntryDraft.MAX_ENCODED_LENGTH);
            int count = EntryV2Codec.byteCount(before);
            assertTrue(count > 13_850 && count < 13_950, "about 13 900 bytes: " + count);

            vault.update(id, new EntryDraft("Large", "", "octo", notes)); // a username: still within 14 000
            assertEquals("octo", vault.entryV2ForTest(id).username());
            assertEquals(2, vault.entryV2ForTest(id).rev());

            String longer = "\u0001".repeat(EntryDraft.MAX_NOTES_LENGTH / 2);
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> vault.update(id, new EntryDraft("Large", "", "octo", notes + longer.substring(0, 30))));
            assertTrue(refused.getMessage().contains("too large"), refused.getMessage());
            vault.update(id, new EntryDraft("Large", "", "octo", notes.substring(10))); // shrinking is always allowed
            assertEquals(3, vault.entryV2ForTest(id).rev());
        }
    }

    @Test
    void aDraftThatPassesTheLoginApiAlwaysFitsTheByteLimitOfFormat7() throws Exception {
        // the largest rest of a login the API writes: a URL object, the largest rev, times of 9 digits, a trash time
        EntryV2 empty = new EntryV2(EntryV2.LOGIN, "", "", List.of(new EntryV2.Url("")), null, null, List.of(), "",
                List.of(), List.of(), List.of(), false, null, false, Instant.parse("2026-12-06T10:00:00.123456789Z"),
                EntryV2Codec.MAX_REV, Instant.parse("2026-12-06T10:00:00.123456789Z"),
                Instant.parse("2026-12-06T10:00:00.123456789Z"), JsonValue.Obj.EMPTY, List.of());
        assertEquals(371, EntryV2Codec.byteCount(empty), "the overhead named in EntryDraft");
        assertTrue(EntryDraft.MAX_ENCODED_LENGTH + EntryV2Codec.byteCount(empty) <= EntryV2Codec.MAX_BYTE_COUNT);
    }
}
