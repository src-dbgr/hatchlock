package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.importer.CsvExport;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * What format 7 adds to an export and to what the login API shows: the notes that the update moved into a
 * hidden field are shown on request and exported as notes; entries of other kinds and entries without a
 * password never fail the export; every field goes into the export, hidden values included.
 */
class ExportAndMovedNotesTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final Instant TIME = Instant.parse("2026-12-06T10:00:00Z");

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private SqliteVault unlocked() throws Exception {
        SqliteVault vault = SqliteVault.open(file(), kdf, RANDOM, true);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        return vault;
    }

    private static String csv(VaultService vault) {
        List<String> skipped = new ArrayList<>();
        byte[] bytes = CsvExport.build(vault, vault.entries(), skipped);
        assertEquals(List.of(), skipped);
        return new String(bytes, UTF_8);
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    @Test
    void notesMovedByTheUpdateAreShownOnRequestAndExportedAsNotes() throws Exception {
        Format6Vaults.Builder content = new Format6Vaults.Builder(RANDOM);
        String notes = "first line\n" + "\u0001".repeat(2_600); // too large to leave room: moved
        UUID moved = content.entry(Format6Vaults.json("router", "", "admin", notes, TokenCodec.encode(content.ownToken()),
                null, List.of(), TIME, TIME));
        UUID plain = content.entry(Format6Vaults.json("plain", "", "", "short notes", TokenCodec.encode(content.ownToken()),
                null, List.of(), TIME, TIME));
        Format6Vaults.write(file(), kdf, MASTER, content, RANDOM);
        try (SqliteVault vault = unlocked()) {
            assertEquals(List.of("router"), vault.formatUpdate().orElseThrow().movedNotes());
        }
        try (SqliteVault vault = unlocked()) { // known from the vault itself, not only right after the update
            Entry entry = vault.entries().stream().filter(e -> e.id().equals(moved)).findFirst().orElseThrow();
            assertEquals("", entry.draft().notes(), "never in the list");
            assertTrue(vault.hasMovedNotes(moved));
            assertFalse(vault.hasMovedNotes(plain));
            assertEquals(notes, reveal(vault.movedNotes(moved).orElseThrow()));
            assertTrue(vault.movedNotes(plain).isEmpty());

            String csv = csv(vault);
            assertTrue(csv.contains("\"router\",\"" + notes + "\",\"hatchlock-token: spm1:"), "exported as notes");
            assertFalse(csv.contains("Notes: "), "not as a field");
            assertTrue(csv.contains("\"plain\",\"short notes\","));

            // new notes typed since are kept apart; both are exported
            vault.update(moved, new EntryDraft("router", "", "admin", "typed later"));
            assertEquals(notes, reveal(vault.movedNotes(moved).orElseThrow()));
            assertTrue(csv(vault).contains("\"router\",\"typed later\n\n" + notes + "\","));
        }
    }

    @Test
    void aHiddenFieldNotesOfAVaultThatWasNotUpdatedIsAnOrdinaryField() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            String token = TokenCodec.encode(vault.add(new EntryDraft("own.example", "", "", ""), PasswordPolicy.DEFAULT)
                    .token());
            UUID secret = UUID.randomUUID();
            UUID id = vault.insertRawEntryForTest(Format7VaultTest.entryJson("login", "Router", token, ",\"ext\":{},\"crit\":[]")
                    .replace("\"fields\":[]", "\"fields\":[" + hidden("Notes", "", secret, "") + "]").getBytes(UTF_8),
                    Map.of(secret, "a value".getBytes(UTF_8)));
            assertFalse(vault.hasMovedNotes(id));
            assertTrue(csv(vault).contains("\nNotes: a value\","), csv(vault));
        }
    }

    private static String hidden(String label, String role, UUID secret, String hint) {
        return "{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"hidden\",\"label\":\"" + label + "\",\"role\":\"" + role
                + "\",\"secret\":\"" + secret + "\",\"hint\":\"" + hint + "\",\"ext\":{},\"crit\":[]}";
    }

    private static String text(String kind, String label, String role, String value) {
        return "{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"" + kind + "\",\"label\":\"" + label + "\",\"role\":\"" + role
                + "\",\"value\":\"" + value + "\",\"ext\":{},\"crit\":[]}";
    }

    /** One damaged value never fails a whole export: it is left out and named; the rest is exported. */
    @Test
    void aDamagedValueIsLeftOutAndNamedAndEverythingElseExported() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            vault.createEntry(EntryContent.titled("note", "Fine"), List.of(FieldDraft.hidden("PIN", "", "2468".toCharArray())));
            UUID bytes = UUID.randomUUID();
            UUID code = UUID.randomUUID();
            UUID text = UUID.randomUUID();
            UUID passkey = UUID.randomUUID();
            TestVaults.insertRawEntry(vault, "other", "Damaged", "[{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"hidden\","
                    + "\"label\":\"Bytes\",\"role\":\"\",\"secret\":\"" + bytes + "\",\"hint\":\"\",\"ext\":{},\"crit\":[]},"
                    + "{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"totp\",\"label\":\"Code\",\"role\":\"\",\"secret\":\""
                    + code + "\",\"ext\":{},\"crit\":[]},{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"passkey\","
                    + "\"label\":\"Key\",\"role\":\"\",\"secrets\":[\"" + passkey + "\"],\"ext\":{},\"crit\":[]},"
                    + "{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"hidden\",\"label\":\"Good\",\"role\":\"\",\"secret\":\""
                    + text + "\",\"hint\":\"\",\"ext\":{},\"crit\":[]}]", Map.of(
                    bytes, new byte[]{'a', (byte) 0xff}, code, new byte[]{(byte) 0xc3}, passkey, new byte[]{(byte) 0x80},
                    text, "still here".getBytes(UTF_8)));
            UUID secret = UUID.randomUUID();
            vault.insertRawEntryForTest(Format7VaultTest.entryJson("login", "Broken login", null, ",\"ext\":{},\"crit\":[]")
                    .replace("\"secret\":null", "\"secret\":\"" + secret + "\"").getBytes(UTF_8),
                    Map.of(secret, new byte[]{(byte) 0xfe}));
            vault.add(new EntryDraft("fine.example", "me", "", ""), PasswordPolicy.DEFAULT);

            List<String> skipped = new ArrayList<>();
            String csv = new String(CsvExport.build(vault, vault.entries(), skipped), UTF_8);
            assertEquals(List.of("Broken login: password", "Damaged: Bytes", "Damaged: Code", "Damaged: Key"), skipped.stream()
                    .sorted().toList());
            assertTrue(csv.contains("still here"), "the rest of the damaged entry");
            assertTrue(csv.contains("2468"));
            assertTrue(csv.contains("fine.example"));
            assertTrue(csv.contains("Broken login"), "the entry without its password");
            assertEquals(5, csv.split("\r\n").length, "the header and all four entries");
        }
    }

    @Test
    void entriesWithoutAPasswordAndOfEveryKindAreExportedWithAllTheirFields() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            Entry login = vault.add(new EntryDraft("github.com", "https://github.com", "octo", ""), PasswordPolicy.DEFAULT);
            String password = reveal(vault.password(login.id()));
            vault.insertRawEntryForTest(Format7VaultTest.entryJson("note", "Shopping list", null, ",\"ext\":{},\"crit\":[]")
                    .replace("\"notes\":\"\"", "\"notes\":\"milk\"").getBytes(UTF_8), Map.of());
            UUID number = UUID.randomUUID();
            UUID answer = UUID.randomUUID();
            String fields = String.join(",", text("text", "Holder", "card.holder", "Jane"),
                    hidden("Number", "card.number", number, "4242"), text("date", "Valid until", "card.expiry", "2029-03"),
                    text("text", "Address", "", "Street 1\\nTown"), hidden("Answer", "", answer, ""));
            vault.insertRawEntryForTest(Format7VaultTest.entryJson("card", "Card", null, ",\"ext\":{},\"crit\":[]")
                    .replace("\"fields\":[]", "\"fields\":[" + fields + "]").getBytes(UTF_8),
                    Map.of(number, "4242 4242 4242 4242".getBytes(UTF_8), answer, "a: b".getBytes(UTF_8)));
            vault.insertRawEntryForTest(Format7VaultTest.entryJson("recipe", "Bread", null, ",\"ext\":{},\"crit\":[]")
                    .replace("\"fields\":[]", "\"fields\":[" + text("dough", "Oven", "", "220 C") + "]").getBytes(UTF_8),
                    Map.of());

            String csv = csv(vault);
            assertEquals(5, csv.split("\r\n").length, "header and four rows: nothing failed\n" + csv);
            assertTrue(csv.contains("\"\",\"\",\"login\",\"github.com\",\"\",\"hatchlock-token: "
                    + TokenCodec.encode(login.token()) + "\",\"0\",\"https://github.com\",\"octo\",\"" + password + "\",\"\""));
            assertTrue(csv.contains("\"\",\"\",\"note\",\"Shopping list\",\"milk\",\"\",\"0\",\"\",\"\",\"\",\"\""), csv);
            assertTrue(csv.contains("\"\",\"\",\"login\",\"Card\",\"Address:\nStreet 1\nTown\n\nAnswer:\na: b\","
                    + "\"Holder: Jane\nNumber: 4242 4242 4242 4242\nValid until: 2029-03\",\"0\",\"\",\"\",\"\",\"\""), csv);
            assertTrue(csv.contains("\"\",\"\",\"login\",\"Bread\",\"\",\"Oven: 220 C\",\"0\",\"\",\"\",\"\",\"\""), csv);
        }
    }
}
