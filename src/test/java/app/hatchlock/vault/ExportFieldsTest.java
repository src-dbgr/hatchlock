package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.importer.BitwardenJsonExport;
import app.hatchlock.importer.CsvExport;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * What the entries of format 7 add to an export: entries of other kinds and entries without a password never
 * fail the export; every field goes into the export, hidden values included.
 */
class ExportFieldsTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private static String csv(VaultService vault) {
        return csv(vault, List.of());
    }

    /** The CSV export; {@code newer} the fields of later kinds it names ("title: label"), nothing is skipped. */
    private static String csv(VaultService vault, List<String> newer) {
        List<String> skipped = new ArrayList<>();
        List<Notice> warnings = new ArrayList<>();
        byte[] bytes = CsvExport.build(vault, vault.entries(), skipped, warnings);
        assertEquals(List.of(), skipped);
        assertEquals(newer, warnings.stream().map(w -> w.data().get("title") + ": " + w.data().get("labels")).toList());
        assertTrue(warnings.stream().allMatch(w -> w.code() == Code.EXPORT_FIELD_OF_NEWER_VERSION), warnings.toString());
        return new String(bytes, UTF_8);
    }

    private static String reveal(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    @Test
    void aHiddenFieldNotesIsAnOrdinaryField() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            String token = TokenCodec.encode(vault.add(new EntryDraft("own.example", "", "", ""), PasswordPolicy.DEFAULT)
                    .token());
            UUID secret = UUID.randomUUID();
            vault.insertRawEntryForTest(Format7VaultTest.entryJson("login", "Router", token, ",\"ext\":{},\"crit\":[]")
                    .replace("\"fields\":[]", "\"fields\":[" + hidden("Notes", "", secret, "") + "]").getBytes(UTF_8),
                    Map.of(secret, "a value".getBytes(UTF_8)));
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
            List<Notice> warnings = new ArrayList<>();
            String csv = new String(CsvExport.build(vault, vault.entries(), skipped, warnings), UTF_8);
            assertEquals(List.of("Broken login: password", "Damaged: Bytes", "Damaged: Code"), skipped.stream()
                    .sorted().toList());
            // the field of a later kind is not opened at all: named as such, not as damaged
            assertEquals(List.of(Map.of("title", "Damaged", "count", 1, "labels", "\"Key\"")),
                    warnings.stream().map(Notice::data).toList());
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

            String csv = csv(vault, List.of("Bread: \"Oven\""));
            assertEquals(5, csv.split("\r\n").length, "header and four rows: nothing failed\n" + csv);
            assertTrue(csv.contains("\"\",\"\",\"login\",\"github.com\",\"\",\"hatchlock-token: "
                    + TokenCodec.encode(login.token()) + "\",\"0\",\"https://github.com\",\"octo\",\"" + password + "\",\"\""));
            assertTrue(csv.contains("\"\",\"\",\"note\",\"Shopping list\",\"milk\",\"\",\"0\",\"\",\"\",\"\",\"\""), csv);
            assertTrue(csv.contains("\"\",\"\",\"login\",\"Card\",\"Address:\nStreet 1\nTown\n\nAnswer:\na: b\","
                    + "\"Holder: Jane\nNumber: 4242 4242 4242 4242\nValid until: 2029-03\",\"0\",\"\",\"\",\"\",\"\""), csv);
            // a field of a later kind: its value is not exported
            assertTrue(csv.contains("\"\",\"\",\"login\",\"Bread\",\"\",\"\",\"0\",\"\",\"\",\"\",\"\""), csv);
            assertFalse(csv.contains("220 C"), csv);
        }
    }

    /**
     * An entry of a later kind (username, password) with fields of later kinds whose value and secret records are
     * valid UTF-8, and a known hidden field; and an entry of a later kind with only a username.
     */
    private static void insertLaterEntry(SqliteVault vault) {
        UUID password = UUID.randomUUID();
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        UUID sealed = UUID.randomUUID();
        UUID pin = UUID.randomUUID();
        String fields = "[{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"passkey\",\"label\":\"Key\",\"role\":\"\","
                + "\"value\":\"LATER-VALUE\",\"secrets\":[\"" + first + "\",\"" + second + "\"],\"ext\":{},\"crit\":[]},"
                + "{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"sealed\",\"label\":\"Vault code\",\"role\":\"\","
                + "\"secret\":\"" + sealed + "\",\"ext\":{},\"crit\":[]}," + hidden("PIN", "", pin, "") + "]";
        vault.insertRawEntryForTest(Format7VaultTest.entryJson("recipe", "Later", null, ",\"ext\":{},\"crit\":[]")
                        .replace("\"username\":\"\"", "\"username\":\"chef\"")
                        .replace("\"secret\":null", "\"secret\":\"" + password + "\"")
                        .replace("\"fields\":[]", "\"fields\":" + fields).getBytes(UTF_8),
                Map.of(password, "later password".getBytes(UTF_8), first, "LATER-SECRET-1".getBytes(UTF_8),
                        second, "LATER-SECRET-2".getBytes(UTF_8), sealed, "LATER-SECRET-3".getBytes(UTF_8),
                        pin, "2468".getBytes(UTF_8)));
        // a later kind with a username and no password
        vault.insertRawEntryForTest(Format7VaultTest.entryJson("recipe", "Later account", null, ",\"ext\":{},\"crit\":[]")
                .replace("\"username\":\"\"", "\"username\":\"cook\"").getBytes(UTF_8), Map.of());
    }

    private static void assertNothingOfLaterFields(String export) {
        for (String value : List.of("LATER-VALUE", "LATER-SECRET-1", "LATER-SECRET-2", "LATER-SECRET-3")) {
            assertFalse(export.contains(value), value + " in\n" + export);
        }
    }

    private static void assertNamed(List<Notice> warnings) {
        List<Notice> newer = warnings.stream().filter(w -> w.code() == Code.EXPORT_FIELD_OF_NEWER_VERSION).toList();
        // one warning per entry, with the number and the labels of its fields of later kinds
        assertEquals(List.of(Map.of("title", "Later", "count", 2, "labels", "\"Key\", \"Vault code\"")),
                newer.stream().map(Notice::data).toList());
        assertEquals("Later: 2 fields of a newer Hatchlock version are not exported (\"Key\", \"Vault code\"). Open the"
                + " vault with that version to export them.", newer.getFirst().message());
    }

    /** CSV: neither value nor secrets of a field of a later kind; named in the warnings, not as damaged. */
    @Test
    void theCsvExportLeavesOutFieldsOfLaterKindsAndNamesThem() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            insertLaterEntry(vault);
            List<String> skipped = new ArrayList<>();
            List<Notice> warnings = new ArrayList<>();
            String csv = new String(CsvExport.build(vault, vault.entries(), skipped, warnings), UTF_8);
            assertNothingOfLaterFields(csv);
            assertNamed(warnings);
            assertEquals(List.of(), skipped);
            assertTrue(csv.contains("\"PIN: 2468\",\"0\",\"\",\"chef\",\"later password\""), csv);
            assertTrue(csv.contains("\"Later account\",\"\",\"\",\"0\",\"\",\"cook\""), csv);
        }
    }

    /**
     * The complete export, plain and as it is encrypted (with attachments): neither value nor secrets of a field of
     * a later kind, named in the warnings; an entry of a later kind keeps its username and password (a login).
     */
    @Test
    void theCompleteExportLeavesOutFieldsOfLaterKindsAndKeepsTheUsername() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            insertLaterEntry(vault);
            for (boolean encrypted : new boolean[]{false, true}) {
                List<String> skipped = new ArrayList<>();
                List<Notice> warnings = new ArrayList<>();
                byte[] bytes = BitwardenJsonExport.build(vault, vault.entries(), skipped, warnings, encrypted);
                String json = new String(bytes, UTF_8);
                assertNothingOfLaterFields(json);
                assertNamed(warnings);
                assertEquals(List.of(), skipped);
                JsonNode items = new ObjectMapper().readTree(bytes).get("items");
                JsonNode later = item(items, "Later");
                assertEquals(1, later.get("type").asInt(), "a login: Bitwarden's secure note has no username");
                assertEquals("chef", later.get("login").get("username").asText());
                assertEquals("later password", later.get("login").get("password").asText());
                assertTrue(json.contains("2468"), "the known hidden field");
                JsonNode account = item(items, "Later account");
                assertEquals(1, account.get("type").asInt());
                assertEquals("cook", account.get("login").get("username").asText());
                assertTrue(account.get("login").get("password").isNull());
            }
        }
    }

    private static JsonNode item(JsonNode items, String name) {
        for (JsonNode item : items) {
            if (item.get("name").asText().equals(name)) {
                return item;
            }
        }
        throw new AssertionError(name + " not in " + items);
    }
}
