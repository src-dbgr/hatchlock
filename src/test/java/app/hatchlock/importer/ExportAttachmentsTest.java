package app.hatchlock.importer;

import app.hatchlock.FastTestKdf;
import app.hatchlock.age.AgeFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.AttachmentInfo;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.ImportItem;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The attachments of the encrypted complete export and of a selection ({@link BitwardenJsonExport},
 * {@code hatchlock-attachments}) and their import ({@link ExportAttachments}): a round trip into a new vault gives the
 * same files (name, size, SHA-512, content); a damaged or edited one, one beyond a limit or the room of the vault, and
 * one of no item are left out and named; files without attachments read as before.
 */
class ExportAttachmentsTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MIB = 1024 * 1024;

    @TempDir
    Path dir;

    private SqliteVault created(String name) throws Exception {
        SqliteVault vault = new SqliteVault(dir.resolve(name), new FastTestKdf(), RANDOM);
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            vault.verifyReEntry(new ReEntry.Master(master, null)); // as the export does: opens re-prompt entries
        }
        return vault;
    }

    private static byte[] random(int size) {
        byte[] bytes = new byte[size];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static String sha512(byte[] content) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-512").digest(content));
    }

    /** A note, a login with three attachments (empty, one byte and one of 1 MiB) and a re-prompt card with one. */
    private static Map<String, byte[]> fill(SqliteVault vault) {
        Map<String, byte[]> files = new LinkedHashMap<>();
        vault.createEntry(new EntryContent(EntryContent.NOTE, "Plain note", "", List.of(), "no files", List.of(), false, null,
                false), List.of());
        Entry login = vault.addStored(new EntryDraft("Mail", "https://mail.example", "jane", ""), "pw-1".toCharArray());
        files.put("Mail/empty.txt", new byte[0]);
        files.put("Mail/one byte", new byte[]{42});
        files.put("Mail/Pass port é 😀.pdf", random(MIB));
        files.forEach((key, content) -> vault.attach(login.id(), key.substring(key.indexOf('/') + 1), content));
        var card = vault.createEntry(new EntryContent(EntryContent.CARD, "Visa", "", List.of(), "", List.of("bank"), false,
                null, true), List.of(FieldDraft.hidden("Number", "card.number", "4111111111111111".toCharArray())));
        byte[] scan = random(5000);
        files.put("Visa/scan.png", scan);
        vault.attach(card.id(), "scan.png", scan);
        return files;
    }

    /** Every attachment of the vault as "title/name" → content. */
    private static Map<String, byte[]> attachmentsOf(SqliteVault vault) {
        Map<String, byte[]> files = new LinkedHashMap<>();
        for (Entry entry : vault.entries()) {
            for (AttachmentInfo info : vault.attachments(entry.id())) {
                files.put(entry.draft().site() + "/" + info.name(), vault.attachment(entry.id(), info.id()));
            }
        }
        return files;
    }

    private static void assertSameFiles(Map<String, byte[]> expected, Map<String, byte[]> actual) throws Exception {
        assertEquals(new java.util.TreeSet<>(expected.keySet()), new java.util.TreeSet<>(actual.keySet()));
        for (String key : expected.keySet()) {
            assertArrayEquals(expected.get(key), actual.get(key), key);
            assertEquals(sha512(expected.get(key)), sha512(actual.get(key)), key);
        }
    }

    private static ImportReportAndWarnings importInto(SqliteVault vault, byte[] file) {
        try (ImportPreview plan = ImportFile.plan(file, vault.entries(), DuplicateMode.SKIP, vault.attachmentRoom())) {
            List<Notice> warnings = plan.warnings();
            List<NotImported> notImported = plan.notImported();
            // creation and change dates are never taken over (a new vault writes its own): not what is tested here
            notImported = notImported.stream().filter(n -> n.what() != BitwardenJson.DATES).toList();
            return new ImportReportAndWarnings(plan.importInto(vault), warnings, notImported);
        }
    }

    private record ImportReportAndWarnings(ImportReport report, List<Notice> warnings, List<NotImported> notImported) {
        List<String> problems() {
            return warnings.stream().filter(w -> w.code() == Code.ITEM_ATTACHMENT_LEFT_OUT)
                    .map(w -> (String) w.data().get("problem")).toList();
        }
    }

    @Test
    void theCompleteExportBringsBackEveryAttachmentIntoANewVault() throws Exception {
        try (SqliteVault source = created("source.db"); SqliteVault target = created("target.db")) {
            Map<String, byte[]> files = fill(source);
            List<String> skipped = new ArrayList<>();
            List<Notice> warnings = new ArrayList<>();
            byte[] json = BitwardenJsonExport.build(source, source.entries(), skipped, warnings, true);
            assertEquals(List.of(), skipped);
            assertEquals(List.of(), warnings);

            // through age, as the web app and the command line do it
            byte[] age;
            try (Secret passphrase = AgeFile.passphrase("an export passphrase".toCharArray())) {
                age = AgeFile.encrypt(json, passphrase, 10, RANDOM);
                byte[] decrypted = ImportFile.decrypt(age, passphrase);
                assertArrayEquals(json, decrypted);
            }
            ImportReportAndWarnings result = importInto(target, json);
            assertEquals(3, result.report().imported());
            assertEquals(List.of(), result.warnings(), "nothing left out");
            assertEquals(List.of(), result.notImported());
            assertSameFiles(files, attachmentsOf(target));
            // the order of an entry's attachments is kept
            Entry mail = target.entries().stream().filter(e -> e.draft().site().equals("Mail")).findFirst().orElseThrow();
            assertEquals(List.of("empty.txt", "one byte", "Pass port é 😀.pdf"),
                    target.attachments(mail.id()).stream().map(AttachmentInfo::name).toList());
        }
    }

    @Test
    void aSelectionCarriesTheAttachmentsOfItsEntriesOnly() throws Exception {
        try (SqliteVault source = created("source.db"); SqliteVault target = created("target.db")) {
            Map<String, byte[]> files = fill(source);
            List<Entry> visa = source.entries().stream().filter(e -> e.draft().site().equals("Visa")).toList();
            byte[] json = BitwardenJsonExport.build(source, visa, new ArrayList<>(), new ArrayList<>(), true);
            ImportReportAndWarnings result = importInto(target, json);
            assertEquals(1, result.report().imported());
            assertSameFiles(Map.of("Visa/scan.png", files.get("Visa/scan.png")), attachmentsOf(target));
            assertEquals(1, JSON.readTree(json).get(BitwardenJsonExport.ATTACHMENTS_KEY).size());
        }
    }

    @Test
    void theBitwardenPartStaysAsItWasAndThePlainExportHasNoAttachments() throws Exception {
        try (SqliteVault source = created("source.db")) {
            fill(source);
            byte[] plain = BitwardenJsonExport.build(source, source.entries(), new ArrayList<>(), new ArrayList<>());
            byte[] complete = BitwardenJsonExport.build(source, source.entries(), new ArrayList<>(), new ArrayList<>(), true);
            assertFalse(new String(plain, UTF_8).contains(BitwardenJsonExport.ATTACHMENTS_KEY));
            JsonNode a = JSON.readTree(plain);
            JsonNode b = JSON.readTree(complete);
            List<String> keys = new ArrayList<>();
            b.fieldNames().forEachRemaining(keys::add);
            assertEquals(List.of("encrypted", "folders", "items", BitwardenJsonExport.ATTACHMENTS_KEY), keys);
            ((ObjectNode) b).remove(BitwardenJsonExport.ATTACHMENTS_KEY);
            // the items are the same but for their ids and dates, which every build writes anew
            assertEquals(strip(a), strip(b));
            JsonNode first = JSON.readTree(complete).get(BitwardenJsonExport.ATTACHMENTS_KEY).get(0);
            assertEquals(List.of("item", "name", "size", "sha512", "data"), names(first));
            assertEquals(0, first.get("size").asInt());
            assertEquals("", first.get("data").asText());
        }
        // a vault without attachments: the encrypted export is the one of earlier versions, byte for byte
        try (SqliteVault none = created("none.db")) {
            none.addStored(new EntryDraft("Mail", "https://mail.example", "jane", ""), "pw".toCharArray());
            assertArrayEquals(BitwardenJsonExport.build(none, none.entries(), new ArrayList<>(), new ArrayList<>()),
                    BitwardenJsonExport.build(none, none.entries(), new ArrayList<>(), new ArrayList<>(), true));
        }
    }

    private static List<String> names(JsonNode node) {
        List<String> names = new ArrayList<>();
        node.fieldNames().forEachRemaining(names::add);
        return names;
    }

    private static JsonNode strip(JsonNode file) {
        JsonNode copy = file.deepCopy();
        copy.get("items").forEach(item -> {
            ((ObjectNode) item).remove(List.of("revisionDate", "creationDate"));
        });
        return copy;
    }

    @Test
    void anOldExportWithoutAttachmentsStillImports() throws Exception {
        try (SqliteVault target = created("target.db")) {
            byte[] old = """
                    {"encrypted":false,"folders":[],"items":[
                    {"passwordHistory":null,"id":"0b7e6a8a-1111-4000-8000-000000000001","organizationId":null,"folderId":null,
                    "type":1,"reprompt":0,"name":"Mail","notes":null,"favorite":false,"fields":[{"name":"hatchlock-kind",
                    "value":"login","type":0,"linkedId":null}],"login":{"fido2Credentials":[],"uris":[],"username":"jane",
                    "password":"pw-1","totp":null},"collectionIds":null}
                    ]}
                    """.getBytes(UTF_8);
            ImportReportAndWarnings result = importInto(target, old);
            assertEquals(1, result.report().imported());
            assertEquals(List.of(), result.warnings());
        }
    }

    /** The export of the filled vault as a tree, to edit. */
    private ObjectNode exported(SqliteVault source) throws Exception {
        return (ObjectNode) JSON.readTree(BitwardenJsonExport.build(source, source.entries(), new ArrayList<>(),
                new ArrayList<>(), true));
    }

    private static ObjectNode attachment(ObjectNode file, int index) {
        return (ObjectNode) file.get(BitwardenJsonExport.ATTACHMENTS_KEY).get(index);
    }

    @Test
    void aTamperedAttachmentIsLeftOutAndNamedItsEntryIsImported() throws Exception {
        try (SqliteVault source = created("source.db")) {
            Map<String, byte[]> files = fill(source);
            for (String change : List.of("content", "digest", "size", "base64", "padding", "escape", "missing", "type")) {
                ObjectNode file = exported(source);
                ObjectNode big = attachment(file, 2); // Mail/Pass port é 😀.pdf
                String data = big.get("data").asText();
                switch (change) {
                    case "content" -> { // one bit of the content, the digest as it was
                        byte[] content = Base64.getDecoder().decode(data);
                        content[1000] ^= 1;
                        big.put("data", Base64.getEncoder().encodeToString(content));
                    }
                    case "digest" -> big.put("sha512", sha512(new byte[]{1}));
                    case "size" -> big.put("size", MIB - 1);
                    case "base64" -> big.put("data", "*" + data.substring(1));
                    case "padding" -> attachment(file, 1).put("data", "Kg"); // one byte without its "=="
                    case "escape" -> attachment(file, 1).put("data", "K\u0067=="); // \\u escapes: never in base64
                    case "missing" -> big.remove("sha512");
                    default -> big.put("size", "1048576");
                }
                byte[] json = JSON.writeValueAsBytes(file);
                if (change.equals("escape")) {
                    // the whole value: the random 1 MiB file may end with the same four characters
                    json = new String(json, UTF_8).replace("\"Kg==\"", "\"K\\u0067==\"").getBytes(UTF_8);
                }
                try (SqliteVault target = created(change + ".db")) {
                    ImportReportAndWarnings result = importInto(target, json);
                    assertEquals(3, result.report().imported(), change);
                    assertEquals(List.of("damaged"), result.problems(), change + " " + result.warnings());
                    Notice warning = result.warnings().getFirst();
                    assertEquals("Mail", warning.data().get("title"), change);
                    assertEquals(List.of(new NotImported(ExportAttachments.DAMAGED, 1, NotImported.ITEM)),
                            result.notImported(), change);
                    Map<String, byte[]> expected = new LinkedHashMap<>(files);
                    expected.remove(change.equals("padding") || change.equals("escape") ? "Mail/one byte"
                            : "Mail/Pass port é 😀.pdf");
                    assertSameFiles(expected, attachmentsOf(target));
                }
            }
        }
    }

    @Test
    void attachmentsBeyondTheLimitsAreNamedInThePreview() throws Exception {
        try (SqliteVault source = created("source.db")) {
            Entry many = source.addStored(new EntryDraft("Many", "", "", ""), "pw".toCharArray());
            for (int i = 0; i < 10; i++) {
                source.attach(many.id(), "file " + i, random(1000));
            }
            ObjectNode file = exported(source);
            var list = (com.fasterxml.jackson.databind.node.ArrayNode) file.get(BitwardenJsonExport.ATTACHMENTS_KEY);
            // an eleventh, one larger than 1 MiB (with a matching digest), one of an id no item has
            byte[] eleventh = random(10);
            list.add(list.get(0).deepCopy()).get(10);
            ((ObjectNode) list.get(10)).put("name", "eleventh").put("size", 10).put("sha512", sha512(eleventh))
                    .put("data", Base64.getEncoder().encodeToString(eleventh));
            byte[] large = random(MIB + 1);
            ObjectNode tooLarge = list.get(0).deepCopy();
            tooLarge.put("name", "large").put("size", MIB + 1).put("sha512", sha512(large))
                    .put("data", Base64.getEncoder().encodeToString(large));
            list.insert(0, tooLarge);
            ObjectNode orphan = list.get(1).deepCopy();
            orphan.put("item", "0b7e6a8a-1111-4000-8000-0000000000ff");
            list.add(orphan);
            byte[] json = JSON.writeValueAsBytes(file);

            try (SqliteVault target = created("target.db")) {
                ImportReportAndWarnings result = importInto(target, json);
                assertEquals(1, result.report().imported());
                assertEquals(List.of("tooLarge", "beyond"), result.problems());
                assertTrue(result.warnings().stream().anyMatch(w -> w.code() == Code.ATTACHMENTS_WITHOUT_ITEM
                        && w.data().get("count").equals(1)), result.warnings().toString());
                assertEquals(List.of(new NotImported(OnePasswordJson.ATTACHMENT_TOO_LARGE, 1, NotImported.ITEM),
                        new NotImported(OnePasswordJson.ATTACHMENT_BEYOND, 1, NotImported.ITEM)), result.notImported());
                assertEquals(10, target.attachments(target.entries().getFirst().id()).size());
            }
            // a vault with little room left: what does not fit is left out, in file order
            try (SqliteVault target = created("full.db")) {
                byte[] mib = random(MIB);
                Entry filler = null;
                for (int i = 0; i < 32; i++) { // 31 MiB, then all but 5 500 bytes of the last
                    if (i % 10 == 0) {
                        filler = target.addStored(new EntryDraft("Filler " + i, "", "", ""), "pw".toCharArray());
                    }
                    target.attach(filler.id(), "fill " + i, i < 31 ? mib : java.util.Arrays.copyOf(mib, MIB - 5500));
                }
                long room = target.attachmentRoom();
                assertEquals(5500, room);
                ImportReportAndWarnings result = importInto(target, JSON.writeValueAsBytes(exported(source)));
                assertEquals(1, result.report().imported());
                int fits = (int) (room / 1000);
                assertEquals(java.util.Collections.nCopies(10 - fits, "vaultFull"), result.problems());
                Entry imported = target.entries().stream().filter(e -> e.draft().site().equals("Many")).findFirst().orElseThrow();
                assertEquals(fits, target.attachments(imported.id()).size());
            }
        }
    }

    @Test
    void theAttachmentsOfASkippedDuplicateAreNotReadAndTakeNoRoom() throws Exception {
        try (SqliteVault source = created("source.db")) {
            Map<String, byte[]> files = fill(source);
            byte[] json = BitwardenJsonExport.build(source, source.entries(), new ArrayList<>(), new ArrayList<>(), true);
            long room = source.attachmentRoom();
            try (ImportPreview plan = ImportFile.plan(json, source.entries(), DuplicateMode.SKIP, room)) {
                assertEquals(3, plan.duplicates());
                assertEquals(List.of(), plan.warnings());
                for (ImportItem item : ((EntryImportPlan) plan).items()) {
                    assertEquals(0, item.attachments().size(), "not read");
                }
            }
            // added as duplicates, they need room: a vault with none left gets the entries without them
            try (ImportPreview plan = ImportFile.plan(json, source.entries(), DuplicateMode.ADD, 0)) {
                assertEquals(files.size() - 1, plan.warnings().stream() // the empty file takes no room
                        .filter(w -> "vaultFull".equals(w.data().get("problem"))).count());
            }
        }
    }

    @Test
    void decodingIsStrict() throws Exception {
        byte[] content = {1, 2, 3, 4};
        byte[] digest = MessageDigest.getInstance("SHA-512").digest(content);
        assertArrayEquals(content, decode("AQIDBA==", 4, digest));
        assertNull(decode("AQIDBA=", 4, digest), "short");
        assertNull(decode("AQIDBB==", 4, digest), "unused bits");
        assertNull(decode("AQIDBA==", 5, digest), "size");
        assertNull(decode("AQID\\nA==", 4, digest), "a line break");
        assertNull(decode("AQ=DBA==", 4, digest), "padding inside");
        assertArrayEquals(new byte[0], decode("", 0, MessageDigest.getInstance("SHA-512").digest(new byte[0])));
        byte[] two = {(byte) 0xff, (byte) 0xfe};
        assertArrayEquals(two, decode("//4=", 2, MessageDigest.getInstance("SHA-512").digest(two)));
        assertNull(decode("//5=", 2, MessageDigest.getInstance("SHA-512").digest(two)), "unused bits of the last");
    }

    /** {@code base64} as the data of one attachment of {@code size} bytes, decoded by the stream reader; null if refused. */
    private static byte[] decode(String base64, long size, byte[] sha512) throws Exception {
        String json = "{\"items\":[],\"" + BitwardenJsonExport.ATTACHMENTS_KEY + "\":[{\"item\":\"x\",\"name\":\"n\","
                + "\"size\":" + size + ",\"sha512\":\"" + HexFormat.of().formatHex(sha512) + "\",\"data\":\"" + base64 + "\"}]}";
        byte[][] result = {null};
        ExportJsonStream.attachments(new java.io.ByteArrayInputStream(json.getBytes(UTF_8)), new ExportJsonStream.Visitor() {
            @Override
            public byte[] target(ExportJsonStream.Meta meta) {
                return new byte[(int) meta.size];
            }

            @Override
            public void attachment(ExportJsonStream.Meta meta, byte[] target, boolean decoded) {
                if (decoded) {
                    result[0] = target;
                }
            }
        });
        return result[0] == null || !MessageDigest.isEqual(MessageDigest.getInstance("SHA-512").digest(result[0]), sha512)
                ? null : result[0];
    }

    @Test
    void aSlashMayBeEscapedNothingElse() throws Exception {
        byte[] two = {(byte) 0xff, (byte) 0xfe};
        byte[] digest = MessageDigest.getInstance("SHA-512").digest(two);
        assertArrayEquals(two, decode("\\/\\/4=", 2, digest), "as a JSON writer may escape a slash");
        assertNull(decode("\\u002f/4=", 2, digest));
        assertNull(decode("\\n//4=", 2, digest));
    }

    @Test
    void theExportEncodesAsJavaDoes() {
        for (int size = 0; size < 10; size++) {
            byte[] content = random(size);
            try (BitwardenJsonExport.JsonBuffer out = new BitwardenJsonExport.JsonBuffer()) {
                out.base64(content);
                assertEquals(Base64.getEncoder().encodeToString(content), new String(out.toByteArray(), UTF_8));
                assertEquals(BitwardenJsonExport.base64Length(size), out.length());
            }
        }
    }
}
