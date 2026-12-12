package app.hatchlock.importer;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.EntryField;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Hatchlock → complete export (Bitwarden JSON) → import into a new vault gives the same entries: kinds,
 * titles, usernames, websites, notes, fields (kind, label, role, value, order), tags, favourites, expiry,
 * re-prompt, passwords and previous passwords; into the same vault the tokens come back as well.
 */
class CompleteExportRoundTripTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String KEY = "JBSWY3DPEHPK3PXP";

    @TempDir
    Path dir;

    private SqliteVault created(String name) {
        SqliteVault vault = new SqliteVault(dir.resolve(name), new FastTestKdf(), RANDOM);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static void reEnter(SqliteVault vault) throws Exception {
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.verifyReEntry(new ReEntry.Master(master, null));
        }
    }

    private static List<FieldDraft> fields(FieldDraft... fields) {
        return List.of(fields);
    }

    private static char[] c(String s) {
        return s.toCharArray();
    }

    /** Fills a vault with entries of every kind and every field kind. */
    private static void fill(SqliteVault vault) {
        Entry generated = vault.add(new EntryDraft("Generated", "https://gen.example", "gen-user", "gen notes"),
                PasswordPolicy.DEFAULT);
        EntryDetails g = vault.details(generated.id());
        vault.editEntry(generated.id(), new EntryContent("login", g.title(), g.username(),
                List.of("https://gen.example", "https://www.gen.example/login"), g.notes(), List.of("Work", "Mail"), true,
                "2027-01", false));
        vault.addField(generated.id(), FieldDraft.totp("Authenticator", "", c(KEY)));
        vault.addField(generated.id(), FieldDraft.hidden("Backup code", "", c("1111-2222")));
        vault.addField(generated.id(), FieldDraft.totp("Second factor", "", c("otpauth://totp/Second?secret=" + KEY + "&digits=8")));
        vault.addField(generated.id(), FieldDraft.date("Since", "", "2020-05-06"));
        vault.addField(generated.id(), FieldDraft.text("Comment", "", "line 1\nline \"2\" \\ ünïcödé 😀"));

        Entry stored = vault.addStored(new EntryDraft("Stored", "", "st", ""), c("first-password"));
        vault.setStoredPassword(stored.id(), c("second-password"));
        vault.setStoredPassword(stored.id(), c("third-password"));

        vault.createEntry(new EntryContent("note", "Plain note", "", List.of(), "Body\nof the note", List.of("Private"),
                false, null), List.of());
        vault.createEntry(new EntryContent("note", "Secret note", "", List.of("https://note.example"), "", List.of(),
                true, null), fields(FieldDraft.hidden("Note", "note.body", c("the secret body"))));
        vault.createEntry(new EntryContent("card", "Visa", "", List.of(), "card notes", List.of("Money"), false, "2029-03",
                true), fields(
                FieldDraft.text("Name on card", "card.holder", "Alice Example"),
                FieldDraft.hidden("Number", "card.number", c("4111 1111 1111 4242")),
                FieldDraft.date("Valid until", "card.expiry", "2029-03"),
                FieldDraft.hidden("CVC", "card.cvv", c("123")),
                FieldDraft.hidden("PIN", "card.pin", c("0000")),
                FieldDraft.text("Brand", "card.brand", ""),
                FieldDraft.text("Bank", "", "Example Bank")));
        vault.createEntry(new EntryContent("card", "Odd card", "", List.of(), "", List.of(), false, null), fields(
                FieldDraft.text("Custom first", "", "x"),
                FieldDraft.date("Expiry", "card.expiry", "2030-12-31"),
                FieldDraft.text("Cardholder", "card.holder", " padded ")));
        vault.createEntry(new EntryContent("identity", "Me", "", List.of(), "", List.of(), false, null), fields(
                FieldDraft.text("Full name", "id.name", "Alice B. Example"),
                FieldDraft.text("E-mail", "id.email", "alice@example.com"),
                FieldDraft.text("Phone", "id.phone", "+1 555 0100"),
                FieldDraft.text("Address", "id.address", "1 Main Street\n12345 Springfield"),
                FieldDraft.text("Company", "id.company", "Example Inc."),
                FieldDraft.date("Date of birth", "id.birthdate", "1990-02"),
                FieldDraft.hidden("ID document number", "id.document", c("X1234567")),
                FieldDraft.hidden("Tax id", "", c("T-99"))));
        vault.createEntry(new EntryContent("other", "Server", "", List.of("ssh://server.example"), "other notes",
                List.of("Infra"), false, null), fields(
                FieldDraft.totp("Code", "", c(KEY)),
                FieldDraft.hidden("Root password", "", c("r00t")),
                FieldDraft.text("", "", "")));
    }

    /** Everything a user sees of the entries of a vault, values opened, without ids and times. */
    private static TreeSet<String> snapshot(SqliteVault vault) {
        return snapshot(vault, vault.entries());
    }

    /** The same for some entries of a vault. */
    private static TreeSet<String> snapshot(SqliteVault vault, List<Entry> entries) {
        TreeSet<String> all = new TreeSet<>();
        for (Entry entry : entries) {
            EntryDetails d = vault.details(entry.id());
            StringBuilder s = new StringBuilder();
            s.append(d.kind()).append('|').append(d.title()).append('|').append(d.username()).append('|').append(d.urls())
                    .append('|').append(d.notes()).append('|').append(d.tags()).append('|').append(d.favorite())
                    .append('|').append(d.expires()).append('|').append(d.reprompt());
            if (d.hasPassword()) {
                try (Password password = vault.password(entry.id())) {
                    s.append("|pw=").append(password.characters());
                }
            }
            for (int i = 0; i < entry.history().size(); i++) {
                try (Password previous = vault.previousPassword(entry.id(), i)) {
                    s.append("|old=").append(previous.characters());
                }
            }
            for (EntryField field : d.fields()) {
                s.append("\n  ").append(field.kind()).append('|').append(field.label()).append('|').append(field.role())
                        .append('|').append(field.hint()).append('|');
                if (field.kind().equals("hidden") || field.kind().equals("totp")) {
                    try (Password value = vault.fieldValue(entry.id(), field.id())) {
                        s.append(value.characters());
                    }
                } else {
                    s.append(field.value());
                }
            }
            all.add(s.toString());
        }
        return all;
    }

    private static byte[] export(SqliteVault vault) throws Exception {
        reEnter(vault);
        List<String> skipped = new ArrayList<>();
        byte[] json = BitwardenJsonExport.build(vault, vault.entries(), skipped);
        assertEquals(List.of(), skipped);
        return json;
    }

    @Test
    void everyKindComesBackTheSameInANewVault() throws Exception {
        try (SqliteVault source = created("a.db"); SqliteVault target = created("b.db")) {
            fill(source);
            reEnter(source);
            TreeSet<String> before = snapshot(source);
            byte[] json = export(source);
            String text = new String(json, UTF_8);
            assertTrue(text.startsWith("{\"encrypted\":false,\"folders\":["), text);
            try (ImportPreview plan = ImportFile.plan(json, target.entries(), DuplicateMode.SKIP)) {
                assertEquals(BitwardenJson.HATCHLOCK_FORMAT, plan.format());
                assertEquals(List.of(), plan.warnings());
                assertEquals(List.of(new NotImported(BitwardenJson.DATES, 8, NotImported.ITEM)), plan.notImported(),
                        "only the times: every entry gets the time of the import");
                assertEquals(8, plan.count());
                assertEquals(8, plan.importInto(target).imported());
            }
            reEnter(target);
            assertEquals(String.join("\n", before), String.join("\n", snapshot(target)));
            // other vault, other key: the generated password came back as a saved one
            assertTrue(target.entries().stream().allMatch(e -> e.kind() == Entry.Kind.STORED));
            java.util.Arrays.fill(json, (byte) 0);
        }
    }

    /**
     * The export of selected entries (web: POST /api/export/selected, CLI: hatch export --select/--tag/--favorites)
     * is the complete export of just these entries: imported into a new vault, it gives exactly them, with every
     * field, one-time code, tag and previous password, and nothing of the others.
     */
    @Test
    void aSelectionComesBackAsExactlyThoseEntriesInANewVault() throws Exception {
        try (SqliteVault source = created("a.db"); SqliteVault target = created("b.db")) {
            fill(source);
            reEnter(source);
            List<String> chosen = List.of("Generated", "Stored", "Visa", "Server");
            List<Entry> selection = source.entries().stream().filter(e -> chosen.contains(e.draft().site())).toList();
            assertEquals(4, selection.size());
            TreeSet<String> expected = snapshot(source, selection);
            List<String> skipped = new ArrayList<>();
            byte[] json = BitwardenJsonExport.build(source, selection, skipped);
            assertEquals(List.of(), skipped);
            String text = new String(json, UTF_8);
            for (String other : List.of("Plain note", "Secret note", "the secret body", "Odd card", "Alice B. Example")) {
                assertFalse(text.contains(other), "not selected: " + other);
            }
            try (ImportPreview plan = ImportFile.plan(json, target.entries(), DuplicateMode.SKIP)) {
                assertEquals(BitwardenJson.HATCHLOCK_FORMAT, plan.format());
                assertEquals(List.of(), plan.warnings());
                assertEquals(4, plan.importInto(target).imported());
            }
            reEnter(target);
            assertEquals(String.join("\n", expected), String.join("\n", snapshot(target)));
            Entry stored = target.entries().stream().filter(e -> e.draft().site().equals("Stored")).findFirst().orElseThrow();
            assertEquals(2, stored.history().size(), "the previous passwords came along");
            java.util.Arrays.fill(json, (byte) 0);
        }
    }

    /** Values longer than Bitwarden's server takes, in several scripts. */
    private static void fillLong(SqliteVault vault) {
        Entry login = vault.addStored(new EntryDraft("Long", "https://long.example", "u", "ж".repeat(4000)), c("pw"));
        vault.addField(login.id(), FieldDraft.hidden("CJK", "", c("漢".repeat(4000))));
        vault.addField(login.id(), FieldDraft.text("Cyrillic", "", "д".repeat(1000)));
        vault.createEntry(new EntryContent("note", "Big secret note", "", List.of(), "", List.of(), false, null),
                fields(FieldDraft.hidden("Note", "note.body", c("漢".repeat(5333))))); // 15 999 bytes
        List<String> urls = new ArrayList<>();
        for (int i = 0; i < 6; i++) { // 11 400 characters of websites: below the entry's 14 000 bytes
            urls.add("https://site.example/" + i + "/" + "p".repeat(1900));
        }
        vault.createEntry(new EntryContent("other", "Emoji and websites", "", urls, "", List.of(), false, null),
                fields(FieldDraft.hidden("Emoji", "", c("😀".repeat(2048)))));
        List<FieldDraft> many = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            many.add(FieldDraft.text(i + "-" + "Ü".repeat(95), "", "v" + i));
        }
        vault.createEntry(new EntryContent("other", "Many labels", "", List.of(), "", List.of(), false, null), many);
    }

    /** Every value of the export fits what Bitwarden's server takes (its EncString length per property). */
    private static void assertImportableByBitwarden(byte[] json) throws Exception {
        com.fasterxml.jackson.databind.JsonNode root = new com.fasterxml.jackson.databind.ObjectMapper().readTree(json);
        for (com.fasterxml.jackson.databind.JsonNode item : root.get("items")) {
            String name = item.get("name").asText();
            fits(item.get("name"), BitwardenJsonExport.BW_NAME, name);
            fits(item.get("notes"), BitwardenJsonExport.BW_NOTES, name);
            for (com.fasterxml.jackson.databind.JsonNode field : item.get("fields")) {
                fits(field.get("name"), BitwardenJsonExport.BW_NAME, name);
                fits(field.get("value"), BitwardenJsonExport.BW_FIELD_VALUE, name);
            }
            com.fasterxml.jackson.databind.JsonNode login = item.get("login");
            if (login != null) {
                fits(login.get("username"), BitwardenJsonExport.BW_VALUE, name);
                fits(login.get("password"), BitwardenJsonExport.BW_PASSWORD, name);
                fits(login.get("totp"), BitwardenJsonExport.BW_TOTP, name);
            }
        }
    }

    private static void fits(com.fasterxml.jackson.databind.JsonNode value, int limit, String item) {
        if (value != null && value.isTextual()) {
            int bytes = value.asText().getBytes(UTF_8).length;
            assertTrue(BitwardenJsonExport.encryptedLength(bytes) <= limit, item + ": " + bytes + " bytes over " + limit);
        }
    }

    @Test
    void longValuesAreSplitForBitwardenAndComeBackJoined() throws Exception {
        try (SqliteVault source = created("a.db"); SqliteVault target = created("b.db")) {
            fillLong(source);
            TreeSet<String> before = snapshot(source);
            List<String> skipped = new ArrayList<>();
            List<app.hatchlock.message.Notice> warnings = new ArrayList<>();
            byte[] json = BitwardenJsonExport.build(source, source.entries(), skipped, warnings);
            assertEquals(List.of(), skipped);
            assertEquals(List.of(), warnings, "everything could be made importable");
            assertImportableByBitwarden(json);
            try (ImportPreview plan = ImportFile.plan(json, target.entries(), DuplicateMode.SKIP)) {
                assertEquals(List.of(), plan.warnings());
                assertEquals(4, plan.importInto(target).imported());
            }
            assertEquals(String.join("\n", before), String.join("\n", snapshot(target)));
        }
    }

    @Test
    void aPasswordBitwardenCannotTakeIsNamedAtTheExport() {
        try (SqliteVault vault = created("a.db")) {
            vault.addStored(new EntryDraft("Huge password", "", "", ""), c("漢".repeat(4096)));
            List<app.hatchlock.message.Notice> warnings = new ArrayList<>();
            BitwardenJsonExport.build(vault, vault.entries(), new ArrayList<>(), warnings);
            assertEquals(1, warnings.size(), warnings.toString());
            assertTrue(warnings.getFirst().message().startsWith("Huge password: the password is longer than Bitwarden imports"));
            assertFalse(warnings.getFirst().message().contains("漢"));
        }
    }

    @Test
    void aCompleteExportLargerThanFiveMebibytesIsImported() throws Exception {
        try (SqliteVault source = created("a.db"); SqliteVault target = created("b.db")) {
            fill(source);
            byte[] json = export(source);
            // the same file with 6 MiB of white space before its end, as a large vault's export would have entries
            byte[] large = new byte[json.length + (6 << 20)];
            int close = new String(json, UTF_8).lastIndexOf(']');
            System.arraycopy(json, 0, large, 0, close);
            java.util.Arrays.fill(large, close, close + (6 << 20), (byte) ' ');
            System.arraycopy(json, close, large, close + (6 << 20), json.length - close);
            try (ImportPreview plan = ImportFile.plan(large, target.entries(), DuplicateMode.SKIP)) {
                assertEquals(8, plan.count());
            }
            // a Bitwarden export of that size is refused: 5 MiB as for every other file
            String other = new String(large, UTF_8).replace("hatchlock-kind", "hatchlock-xxxx");
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> ImportFile.plan(other.getBytes(UTF_8), target.entries(), DuplicateMode.SKIP));
            assertTrue(e.getMessage().contains("larger than 5 MiB"), e.getMessage());
        }
    }

    @Test
    void inTheSameVaultTheTokensComeBack() throws Exception {
        try (SqliteVault vault = created("a.db")) {
            fill(vault);
            Entry generated = vault.entries().stream().filter(e -> e.draft().site().equals("Generated")).findFirst()
                    .orElseThrow();
            byte[] json = export(vault);
            vault.entries().forEach(e -> vault.delete(e.id()));
            try (ImportPreview plan = ImportFile.plan(json, vault.entries(), DuplicateMode.SKIP)) {
                assertEquals(1, plan.importInto(vault).generated());
            }
            Entry back = vault.entries().stream().filter(e -> e.draft().site().equals("Generated")).findFirst()
                    .orElseThrow();
            assertNotEquals(generated.id(), back.id(), "always a new id");
            assertEquals(generated.token(), back.token());
            // a second import of the same file: every entry is a duplicate
            try (ImportPreview plan = ImportFile.plan(json, vault.entries(), DuplicateMode.SKIP)) {
                assertEquals(8, plan.duplicates());
                assertEquals(0, plan.toImport());
                assertEquals(8, plan.importInto(vault).duplicatesSkipped());
            }
        }
    }

    @Test
    void aReEntryIsNeededForRepromptEntries() {
        try (SqliteVault vault = created("a.db")) {
            fill(vault);
            assertThrows(app.hatchlock.vault.ReEntryRequiredException.class,
                    () -> BitwardenJsonExport.build(vault, vault.entries(), new ArrayList<>()));
        }
    }

    @Test
    void theExportIsReadByTheParserAsBitwardenWouldSeeIt() throws Exception {
        try (SqliteVault vault = created("a.db")) {
            fill(vault);
            byte[] json = export(vault);
            com.fasterxml.jackson.databind.JsonNode root = new com.fasterxml.jackson.databind.ObjectMapper().readTree(json);
            assertFalse(root.get("encrypted").asBoolean());
            com.fasterxml.jackson.databind.JsonNode visa = null;
            for (com.fasterxml.jackson.databind.JsonNode item : root.get("items")) {
                if (item.get("name").asText().equals("Visa")) {
                    visa = item;
                }
            }
            assertNotNull(visa);
            assertEquals(3, visa.get("type").asInt());
            assertEquals(1, visa.get("reprompt").asInt());
            assertEquals("4111 1111 1111 4242", visa.get("card").get("number").asText());
            assertEquals("3", visa.get("card").get("expMonth").asText());
            assertEquals("2029", visa.get("card").get("expYear").asText());
            assertEquals("Alice Example", visa.get("card").get("cardholderName").asText());
            String folder = visa.get("folderId").asText();
            assertTrue(root.get("folders").toString().contains(folder));
            assertTrue(root.get("folders").toString().contains("\"Money\""));
            UUID.fromString(visa.get("id").asText());
        }
    }
}
