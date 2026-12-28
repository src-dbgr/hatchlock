package app.hatchlock.importer;

import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ImportItem;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.stream.IntStream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The Proton Pass JSON import: every item type of the hand-written export {@code protonpass/data.json} (in the
 * shape of Proton's open-source export code, no real data) mapped to its kind and fields, and what is not taken
 * over named in the summary and the warnings, never with a value.
 */
class ProtonPassJsonTest {

    private static String field(ImportItem item, int index) {
        FieldDraft field = item.fields().get(index);
        String value = field.secret() != null ? new String(field.secret()) : field.value();
        return field.kind() + "|" + field.label() + "|" + field.role() + "|" + value;
    }

    private static List<String> fields(ImportItem item) {
        return IntStream.range(0, item.fields().size()).mapToObj(i -> field(item, i)).toList();
    }

    @Test
    void everyItemTypeOfAProtonPassExport() throws Exception {
        try (EntryImportResult result = ProtonPassJson.parse(ProtonPassFixtures.json())) {
            assertEquals(ProtonPassJson.FORMAT, result.format());
            List<ImportItem> items = result.items();
            assertEquals(11, items.size());
            assertEquals(2, result.skipped(), "the trashed item and the unknown type");

            ImportItem mail = items.get(0);
            EntryContent c = mail.content();
            assertEquals(EntryContent.LOGIN, c.kind());
            assertEquals("Example Mail", c.title());
            assertEquals("alice", c.username(), "the username before the e-mail");
            assertEquals(List.of("https://mail.example.com/login", "https://example.com"), c.urls());
            assertEquals("Login notes", c.notes());
            assertEquals(List.of("Personal", "Work"), c.tags(), "vault and folder");
            assertTrue(c.favorite(), "pinned");
            assertArrayEquals("correct horse battery".toCharArray(), mail.password());
            assertEquals(List.of(
                    "text|E-mail||alice@example.com",
                    "totp|One-time code||otpauth://totp/Example%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=Example"
                            + "&algorithm=SHA1&digits=6&period=30",
                    "text|Customer no.||A-1234",
                    "hidden|Recovery PIN||9876",
                    "totp|Backup code||otpauth://totp/Backup?secret=KRSXG5CTMVRXEZLU&algorithm=SHA1&digits=6&period=30",
                    "date|Renew by||2027-03-01"), fields(mail));

            ImportItem forum = items.get(1);
            assertEquals("forum.example.org", forum.content().title(), "no name: the host");
            assertEquals("bob@example.org", forum.content().username(), "only an e-mail: the username");
            assertEquals(List.of("Personal"), forum.content().tags());
            assertFalse(forum.content().favorite());

            ImportItem noPassword = items.get(2);
            assertEquals(EntryContent.OTHER, noPassword.content().kind());
            assertNull(noPassword.password());
            assertEquals(List.of("https://shop.example"), noPassword.content().urls());
            assertEquals(List.of("text|Username||carol", "text|E-mail||carol@example.net"), fields(noPassword));

            ImportItem note = items.get(3);
            assertEquals(EntryContent.NOTE, note.content().kind());
            assertEquals("", note.content().notes(), "the text of a note is secret: its body");
            assertEquals(List.of("hidden|Note|note.body|Front door 1234\nGarage 5678"), fields(note));

            ImportItem alias = items.get(4);
            assertEquals(EntryContent.NOTE, alias.content().kind());
            assertEquals("for shops", alias.content().notes());
            assertEquals(List.of("text|Alias address||shops.test123@alias.example"), fields(alias));

            ImportItem card = items.get(5);
            assertEquals(EntryContent.CARD, card.content().kind());
            assertEquals(Boolean.TRUE, card.content().reprompt(), "an imported card asks for the master first");
            assertEquals(Boolean.FALSE, note.content().reprompt());
            assertNull(card.password());
            assertEquals(List.of(
                    "text|Cardholder|card.holder|Alice Example",
                    "hidden|Number|card.number|4111111111111111",
                    "date|Expiry|card.expiry|2029-03",
                    "hidden|Security code (CVV)|card.cvv|123",
                    "hidden|PIN|card.pin|4321",
                    "text|Brand|card.brand|Visa"), fields(card));

            ImportItem me = items.get(6);
            assertEquals(EntryContent.IDENTITY, me.content().kind());
            assertEquals(List.of(
                    "text|Full name|id.name|Alice Q. Example",
                    "text|First name||Alice",
                    "text|Last name||Example",
                    "text|E-mail|id.email|alice@example.com",
                    "text|Phone|id.phone|+1 555 0100",
                    "date|Date of birth|id.birthdate|1990-04-01",
                    "text|Nickname||Al",
                    "text|Address|id.address|1 Test Street\n12345 Testville\nExampleland",
                    "hidden|Passport number|id.document|X0000000",
                    "hidden|Social security number||000-00-0000",
                    "text|Company|id.company|Example Corp",
                    "text|Job title||Tester",
                    "hidden|Membership: Number||M-42"), fields(me));

            ImportItem ssh = items.get(7);
            assertEquals(EntryContent.OTHER, ssh.content().kind());
            assertEquals(List.of(
                    "hidden|Private key||-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEYNOTREAL\n-----END OPENSSH PRIVATE KEY-----",
                    "text|Public key||ssh-ed25519 AAAATESTKEYNOTREAL test@example",
                    "text|Host||git.example.com"), fields(ssh));

            ImportItem wifi = items.get(8);
            assertEquals(EntryContent.OTHER, wifi.content().kind());
            assertEquals(List.of("text|Network name (SSID)||TestNet", "hidden|Password||wifi-pass-1",
                    "text|Security||WPA2"), fields(wifi));

            ImportItem custom = items.get(9);
            assertEquals(EntryContent.OTHER, custom.content().kind());
            assertEquals(List.of("hidden|Service: Key||key-123", "date|Service: Expires||2028-12-31",
                    "text|Service: Scope||read"), fields(custom));

            ImportItem shop = items.get(10);
            assertEquals(List.of("Shared"), shop.content().tags(), "the second vault");
            assertEquals("dave", shop.content().username());

            assertEquals(List.of(
                    "Items in the Proton Pass trash: 1 item",
                    "Items of a type this version does not know: 1 item",
                    "Attachments (Proton Pass exports them as separate files, not imported): 1 item",
                    "Creation and change dates: 11 items",
                    "Website match rules: 1 item",
                    "Passkeys: 1 item",
                    "Alias settings (only the alias address is kept; the alias stays at Proton): 1 item"),
                    result.notImported().stream().map(NotImported::toString).toList());
            String warnings = String.join("\n", result.warnings().stream().map(Object::toString).toList());
            assertTrue(warnings.contains("Item 1 (Example Mail): passkey not imported"), warnings);
            assertEquals(java.util.Map.of("item", 11, "title", "Old account", "app", "protonPass"),
                    result.warnings().stream().filter(n -> n.code() == app.hatchlock.message.Code.ITEM_IN_TRASH)
                            .findFirst().orElseThrow().data(), "the code and the values the web app shows");
            assertTrue(warnings.contains("Item 11 (Old account): in the Proton Pass trash, skipped"), warnings);
            assertTrue(warnings.contains("Item 12 (Future thing): an item type this version does not know (hologram)"),
                    warnings);
            for (String secret : List.of("correct horse", "9876", "4111", "X0000000", "wifi-pass", "key-123", "pw-old")) {
                assertFalse(warnings.contains(secret), "a value in the warnings: " + secret);
            }
        }
    }

    @Test
    void anExportBefore118HasTheEmailInUsername() {
        String json = """
                {"version":"1.17.0","vaults":{"v":{"name":"Old","items":[{"state":1,"data":{"type":"login",
                "metadata":{"name":"Old login","note":""},"extraFields":[],
                "content":{"username":"eve@example.com","password":"pw","urls":["https://old.example"],"totpUri":""}}}]}}}
                """;
        try (EntryImportResult result = ProtonPassJson.parse(json.getBytes(UTF_8))) {
            ImportItem login = result.items().getFirst();
            assertEquals("eve@example.com", login.content().username());
            assertEquals(List.of("https://old.example"), login.content().urls());
        }
    }

    @Test
    void longNotesAndValuesAreKeptAsHiddenFields() {
        String longNote = "n".repeat(5000);
        String json = "{\"vaults\":{\"v\":{\"name\":\"V\",\"items\":[{\"state\":1,\"data\":{\"type\":\"note\","
                + "\"metadata\":{\"name\":\"Long\",\"note\":\"" + longNote + "\"},\"extraFields\":[{\"fieldName\":"
                + "\"Big\",\"type\":\"hidden\",\"data\":{\"content\":\"" + "h".repeat(5000) + "\"}}],\"content\":{}}}]}}}";
        try (EntryImportResult result = ProtonPassJson.parse(json.getBytes(UTF_8))) {
            ImportItem note = result.items().getFirst();
            assertEquals("", note.content().notes());
            assertEquals("hidden|Note|note.body|" + longNote, field(note, 0));
            assertEquals(4096, note.fields().get(1).secret().length);
            assertEquals("Big (2)", note.fields().get(2).label());
        }
    }

    @Test
    void aNoteLongerThanItsBodyIsSplitIntoHiddenFields() {
        String text = "x".repeat(20_000);
        String json = "{\"vaults\":{\"v\":{\"name\":\"V\",\"items\":[{\"state\":1,\"data\":{\"type\":\"note\","
                + "\"metadata\":{\"name\":\"Huge\",\"note\":\"" + text + "\"},\"extraFields\":[{\"fieldName\":"
                + "\"Extra\",\"type\":\"text\",\"data\":{\"content\":\"e\"}}],\"content\":{}}}]}}}";
        try (EntryImportResult result = ProtonPassJson.parse(json.getBytes(UTF_8))) {
            ImportItem note = result.items().getFirst();
            assertEquals("", note.content().notes());
            assertEquals(List.of("Notes", "Notes (2)", "Notes (3)", "Notes (4)", "Notes (5)", "Extra"),
                    note.fields().stream().map(FieldDraft::label).toList(), "the text first, nothing lost");
            assertEquals(text, note.fields().subList(0, 5).stream().map(f -> new String(f.secret()))
                    .collect(java.util.stream.Collectors.joining()));
        }
    }

    @Test
    void anInvalidOneTimeCodeIsLeftOutWithAWarning() {
        String json = """
                {"vaults":{"v":{"name":"V","items":[{"state":1,"data":{"type":"login","metadata":{"name":"X","note":""},
                "extraFields":[],"content":{"itemUsername":"u","password":"pw","totpUri":"not a code"}}}]}}}
                """;
        try (EntryImportResult result = ProtonPassJson.parse(json.getBytes(UTF_8))) {
            assertEquals(List.of(), result.items().getFirst().fields());
            assertEquals(List.of("One-time codes that are not valid: 1 item"),
                    result.notImported().stream().map(NotImported::toString).toList());
        }
    }

    @Test
    void jsonThatIsNoProtonPassExportIsRefused() {
        assertFalse(ProtonPassJson.isProtonPass("{\"items\":[]}".getBytes(UTF_8)));
        assertFalse(ProtonPassJson.isProtonPass("{\"vaults\":[]}".getBytes(UTF_8)), "vaults must be an object");
        assertThrows(IllegalArgumentException.class, () -> ProtonPassJson.parse("{\"items\":[]}".getBytes(UTF_8)));
        assertThrows(IllegalArgumentException.class,
                () -> ProtonPassJson.parse("{\"vaults\":{},\"vaults\":{}}".getBytes(UTF_8)), "duplicate keys");
        String deep = "{\"vaults\":{\"v\":{\"items\":[" + "[".repeat(20) + "]".repeat(20) + "]}}}";
        assertThrows(IllegalArgumentException.class, () -> ProtonPassJson.parse(deep.getBytes(UTF_8)));
    }

    @Test
    void itemsThatAreNotObjectsAreSkipped() {
        try (EntryImportResult result = ProtonPassJson.parse(
                "{\"vaults\":{\"v\":{\"name\":\"V\",\"items\":[1,\"x\"]}}}".getBytes(UTF_8))) {
            assertEquals(0, result.items().size());
            assertEquals(2, result.skipped());
        }
    }
}
