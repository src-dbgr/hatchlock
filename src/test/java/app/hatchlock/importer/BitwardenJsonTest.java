package app.hatchlock.importer;

import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ImportItem;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The Bitwarden JSON import: every item type of a hand-written export in Bitwarden's documented shape
 * (no real data), and malicious or broken files that are refused before any expensive work.
 */
class BitwardenJsonTest {

    static byte[] resource(String name) throws IOException {
        try (InputStream in = BitwardenJsonTest.class.getResourceAsStream("/bitwarden/" + name)) {
            return in.readAllBytes();
        }
    }

    private static String field(ImportItem item, int index) {
        FieldDraft field = item.fields().get(index);
        String value = field.secret() != null ? new String(field.secret()) : field.value();
        return field.kind() + "|" + field.label() + "|" + field.role() + "|" + value;
    }

    private static List<String> fields(ImportItem item) {
        return java.util.stream.IntStream.range(0, item.fields().size()).mapToObj(i -> field(item, i)).toList();
    }

    @Test
    void everyItemTypeOfABitwardenExport() throws Exception {
        try (EntryImportResult result = BitwardenJson.parse(resource("all-types.json"))) {
            assertEquals(BitwardenJson.FORMAT, result.format());
            List<ImportItem> items = result.items();
            assertEquals(8, items.size());
            assertEquals(2, result.skipped());

            ImportItem mail = items.get(0);
            EntryContent c = mail.content();
            assertEquals(EntryContent.LOGIN, c.kind());
            assertEquals("Example Mail", c.title());
            assertEquals("alice@example.com", c.username());
            assertEquals(List.of("https://mail.example.com/login", "https://example.com"), c.urls());
            assertEquals("Login notes", c.notes());
            assertEquals(List.of("Work"), c.tags());
            assertTrue(c.favorite());
            assertEquals(Boolean.TRUE, c.reprompt());
            assertArrayEquals("correct horse battery".toCharArray(), mail.password());
            assertEquals(List.of("old-pass-2", "old-pass-1"), mail.history().stream().map(String::new).toList());
            assertEquals(List.of(
                    "totp|One-time code||otpauth://totp/Example%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=Example"
                            + "&algorithm=SHA1&digits=6&period=30", // normalised (concept entry-model-2, 4.1)
                    "text|Customer no.||A-1234",
                    "hidden|Recovery PIN||9876",
                    "text|Newsletter||true",
                    "text|Login name||(linked to the username)"), fields(mail));

            ImportItem bare = items.get(1);
            assertTrue(field(bare, 0).startsWith("totp|One-time code||otpauth://totp/?secret=JBSWY3DPEHPK3PXP"),
                    field(bare, 0));

            ImportItem steam = items.get(2);
            assertEquals(List.of(), steam.fields(), "an invalid one-time code is left out");

            ImportItem noPassword = items.get(3);
            assertEquals(EntryContent.OTHER, noPassword.content().kind());
            assertNull(noPassword.password());
            assertEquals("", noPassword.content().username());
            assertEquals(List.of("https://shop.example"), noPassword.content().urls());
            assertEquals(List.of("text|Username||carol"), fields(noPassword));

            ImportItem wifi = items.get(4);
            assertEquals(EntryContent.NOTE, wifi.content().kind());
            assertEquals("Network: home\nKey: in the drawer", wifi.content().notes());
            assertEquals(List.of("Private family"), wifi.content().tags(), "a comma is not allowed in a tag");

            ImportItem visa = items.get(5);
            assertEquals(EntryContent.CARD, visa.content().kind());
            assertEquals(List.of(
                    "text|Cardholder|card.holder|Alice Example",
                    "hidden|Number|card.number|4111111111111111",
                    "date|Expiry|card.expiry|2029-03",
                    "hidden|Security code (CVV)|card.cvv|123",
                    "text|Brand|card.brand|Visa"), fields(visa));

            ImportItem me = items.get(6);
            assertEquals(EntryContent.IDENTITY, me.content().kind());
            assertEquals(List.of(
                    "text|Full name|id.name|Dr Alice Example",
                    "text|E-mail|id.email|alice@example.com",
                    "text|Phone|id.phone|+1 555 0100",
                    "text|Address|id.address|1 Main Street\n12345 Springfield\nUS",
                    "text|Company|id.company|Example Inc.",
                    "hidden|Passport number|id.document|X1234567",
                    "hidden|Social security number||000-00-0000",
                    "hidden|License number||L-1",
                    "text|Username||alice"), fields(me));

            ImportItem ssh = items.get(7);
            assertEquals(EntryContent.OTHER, ssh.content().kind());
            assertEquals(3, ssh.fields().size());
            assertEquals("hidden", ssh.fields().get(0).kind());
            assertEquals("Private key", ssh.fields().get(0).label());

            String warnings = String.join("\n", result.warnings());
            assertTrue(warnings.contains("Item 2 (Bare key and passkey): passkey not imported"), warnings);
            assertTrue(warnings.contains("Item 3 (Steam): the one-time code \"One-time code\" not imported"), warnings);
            assertTrue(warnings.contains("Item 4 (No password): a login without a password"), warnings);
            assertTrue(warnings.contains("Item 9 (From the future): an item type this version does not know (9), skipped"),
                    warnings);
            assertTrue(warnings.contains("Item 10 (Deleted): in the Bitwarden trash, skipped"), warnings);
            assertFalse(warnings.contains("correct horse") || warnings.contains("4111") || warnings.contains("JBSWY"),
                    "no value in a warning");
        }
    }

    @Test
    void anItemThatBreaksARuleOfTheVaultIsLeftOutWithAWarning() {
        String json = """
                {"encrypted":false,"items":[
                 {"type":2,"name":"big","notes":"x","fields":[%s]},
                 {"type":2,"name":"ok"}]}
                """.formatted(String.join(",", java.util.Collections.nCopies(30,
                "{\"name\":\"f\",\"value\":\"" + "y".repeat(900) + "\",\"type\":0}")));
        try (EntryImportResult result = BitwardenJson.parse(json.getBytes(UTF_8))) {
            assertEquals(1, result.items().size());
            assertEquals("ok", result.items().getFirst().content().title());
            assertEquals(1, result.skipped());
            assertTrue(result.warnings().getFirst().startsWith("Item 1 (big): not imported, the entry is too large"),
                    result.warnings().toString());
        }
    }

    @Test
    void longValuesAreSplitNotLost() {
        String notes = "n".repeat(9000);
        String hidden = "h".repeat(5000);
        String json = """
                {"encrypted":false,"items":[
                 {"type":3,"name":"card","notes":"%s","fields":[{"name":"long","value":"%s","type":1}]},
                 {"type":2,"name":"note","notes":"%s"}]}
                """.formatted(notes, hidden, notes);
        try (EntryImportResult result = BitwardenJson.parse(json.getBytes(UTF_8))) {
            ImportItem card = result.items().get(0);
            StringBuilder joined = new StringBuilder();
            StringBuilder long_ = new StringBuilder();
            for (FieldDraft field : card.fields()) {
                if (field.label().startsWith("Notes")) {
                    joined.append(field.secret());
                } else {
                    long_.append(field.secret());
                }
            }
            assertEquals(notes, joined.toString());
            assertEquals(hidden, long_.toString());
            ImportItem note = result.items().get(1);
            assertEquals("note.body", note.fields().getFirst().role());
            assertEquals(notes, new String(note.fields().getFirst().secret()));
            assertEquals("", note.content().notes());
        }
    }

    @Test
    void accountRestrictedEncryptedExportsAreRefusedClearly() {
        String json = "{\"encrypted\":true,\"encKeyValidation_DO_NOT_EDIT\":\"2.a|b|c\",\"folders\":[],\"items\":[]}";
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> BitwardenJson.parse(json.getBytes(UTF_8)));
        assertTrue(e.getMessage().contains("account restricted"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> ImportFile.typeOf(json.getBytes(UTF_8)));
    }

    @Test
    void maliciousFilesAreRefusedEarly() {
        String deep = "{\"items\":" + "[".repeat(10_000) + "]".repeat(10_000) + "}";
        IllegalArgumentException nested = assertThrows(IllegalArgumentException.class,
                () -> BitwardenJson.parse(deep.getBytes(UTF_8)));
        assertTrue(nested.getMessage().contains("nesting") || nested.getMessage().contains("nested"), nested.getMessage());

        byte[] huge = new byte[CsvReader.MAX_INPUT_BYTES + 1];
        java.util.Arrays.fill(huge, (byte) ' ');
        huge[0] = '{';
        assertThrows(IllegalArgumentException.class, () -> BitwardenJson.parse(huge));

        assertThrows(IllegalArgumentException.class,
                () -> BitwardenJson.parse("{\"items\":[],\"items\":[]}".getBytes(UTF_8)), "duplicate keys");
        assertThrows(IllegalArgumentException.class,
                () -> BitwardenJson.parse("{\"items\":[{\"type\":1".getBytes(UTF_8)), "truncated");
        assertThrows(IllegalArgumentException.class, () -> BitwardenJson.parse("{\"folders\":[]}".getBytes(UTF_8)));
        IllegalArgumentException invalid = assertThrows(IllegalArgumentException.class,
                () -> BitwardenJson.parse("{\"items\":[{\"type\":1,\"login\":{\"password\":\"secret-value\"}} x"
                        .getBytes(UTF_8)));
        assertFalse(invalid.getMessage().contains("secret-value"), invalid.getMessage());
    }

    @Test
    void recognisesFiles() throws Exception {
        assertEquals(ImportFile.Type.JSON, ImportFile.typeOf(resource("all-types.json")));
        assertEquals(ImportFile.Type.CSV, ImportFile.typeOf("name,url,username,password\n".getBytes(UTF_8)));
        assertEquals(ImportFile.Type.BITWARDEN_ENCRYPTED, ImportFile.typeOf(resource("bitwarden-clients-password-protected.json")));
        assertTrue(BitwardenJson.looksLikeJson("﻿ \n{".getBytes(UTF_8)));
    }
}
