package app.hatchlock.importer;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.vault.AttachmentInfo;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.ImportItem;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The 1PUX file: recognised by its content, its attachments within the limits of the vault (1 MiB, 10 per entry,
 * the room left in 32 MiB), names that leave the archive, zip bombs and an oversized {@code export.data}, and the
 * import into a vault with the duplicate check of the preview.
 */
class OnePasswordExportTest {

    @TempDir
    Path dir;

    private static EntryImportPlan plan(byte[] zip) {
        return plan(zip, ImportItem.MAX_VAULT_ATTACHMENT_BYTES);
    }

    private static EntryImportPlan plan(byte[] zip, long room) {
        return (EntryImportPlan) ImportFile.plan(zip, List.of(), DuplicateMode.SKIP, room);
    }

    private static Code code(Throwable e) {
        return ((Coded) e).code();
    }

    /** An item with a file field per document id. */
    private static String withFiles(String title, String... documents) {
        List<String> fields = new ArrayList<>();
        for (String document : documents) {
            String[] idAndName = document.split("/", 2);
            fields.add("{\"title\":\"\",\"id\":\"f\",\"value\":{\"file\":{\"fileName\":\"" + idAndName[1]
                    + "\",\"documentId\":\"" + idAndName[0] + "\",\"decryptedSize\":1}}}");
        }
        return "{\"categoryUuid\":\"003\",\"overview\":{\"title\":\"" + title + "\"},\"details\":{\"notesPlain\":\"n\","
                + "\"sections\":[{\"title\":\"\",\"name\":\"Section_a\",\"fields\":[" + String.join(",", fields) + "]}]}}";
    }

    // ------------------------------------------------------------------ the file

    @Test
    void aOnePuxFileIsRecognisedByItsContent() throws Exception {
        byte[] export = OnePasswordFixtures.export();
        assertEquals(ImportFile.Type.ONE_PASSWORD_1PUX, ImportFile.typeOf(export));
        assertFalse(ImportFile.typeOf(export).encrypted());
        byte[] proton = OnePasswordFixtures.zip(Map.of(ProtonPassExport.DATA_JSON, "{\"vaults\":{}}".getBytes(UTF_8)));
        assertEquals(ImportFile.Type.ZIP, ImportFile.typeOf(proton), "a Proton Pass export stays one");
    }

    @Test
    void attachmentsWithinTheLimitsOfAnEntry() throws Exception {
        Map<String, byte[]> files = new LinkedHashMap<>();
        List<String> documents = new ArrayList<>();
        for (int i = 1; i <= 12; i++) {
            String id = "doc" + i;
            files.put("files/" + id + "__file" + i + ".txt", ("content " + i).getBytes(UTF_8));
            documents.add(id + "/file" + i + ".txt");
        }
        files.put("files/docbig__big.bin", new byte[(int) ImportItem.MAX_ATTACHMENT_BYTES + 1]);
        files.put("files/same1__a.txt", "one".getBytes(UTF_8));
        files.put("files/same2__a.txt", "two".getBytes(UTF_8));
        files.put("files/bad__x.txt", "x".getBytes(UTF_8));
        files.put(OnePasswordExport.DATA, OnePasswordFixtures.oneVault(
                withFiles("Twelve", documents.toArray(String[]::new)),
                withFiles("Big and missing", "docbig/big.bin", "docnone/gone.txt"),
                withFiles("Same names", "same1/a.txt", "same2/a.txt", "bad/re:port?.txt")));
        try (EntryImportPlan plan = plan(OnePasswordFixtures.zip(files))) {
            ImportItem twelve = plan.items().getFirst();
            assertEquals(10, twelve.attachments().size(), "10 per entry");
            assertEquals("file10.txt", twelve.attachments().get(9).name());
            assertArrayEquals("content 10".getBytes(UTF_8), twelve.attachments().get(9).content());
            assertEquals(List.of(), plan.items().get(1).attachments());
            assertEquals(List.of("a.txt", "a (2).txt", "re_port_.txt"),
                    plan.items().get(2).attachments().stream().map(ImportItem.Attachment::name).toList(),
                    "names made valid and distinct");
            List<String> problems = plan.warnings().stream()
                    .filter(w -> w.code() == Code.ITEM_ATTACHMENT_LEFT_OUT).map(w -> (String) w.data().get("problem")).toList();
            assertEquals(List.of("beyond", "beyond", "tooLarge", "missing"), problems);
            assertEquals(List.of("Attachments beyond 10 per entry: 1 item", "Attachments larger than 1 MiB: 1 item",
                            "Attachments missing from the export file: 1 item"),
                    plan.notImported().stream().map(NotImported::toString).toList());
            plan.notImported().forEach(n -> assertEquals(Code.LOST_ATTACHMENT_FILES, n.what().code()));
            plan.items().forEach(ImportItem::check);
        }
    }

    @Test
    void aVeryLongExtensionStillGivesDistinctNames() throws Exception {
        String name = "a." + "x".repeat(252);
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("files/long1__" + name, "one".getBytes(UTF_8));
        files.put("files/long2__" + name, "two".getBytes(UTF_8));
        files.put("files/long3__" + name, "three".getBytes(UTF_8));
        files.put(OnePasswordExport.DATA, OnePasswordFixtures.oneVault(
                withFiles("Long", "long1/" + name, "long2/" + name, "long3/" + name)));
        try (EntryImportPlan plan = plan(OnePasswordFixtures.zip(files))) {
            List<String> names = plan.items().getFirst().attachments().stream().map(ImportItem.Attachment::name).toList();
            assertEquals(3, names.size());
            assertEquals(3, new java.util.HashSet<>(names).size(), names.toString());
            names.forEach(n -> assertTrue(n.length() <= 255, n));
            assertTrue(names.get(1).endsWith(" (2)"), "the extension does not fit beside the number: dropped");
            plan.items().forEach(ImportItem::check);
        }
    }

    @Test
    void attachmentsBeyondTheRoomOfTheVaultAreLeftOut() throws Exception {
        long room = OnePasswordFixtures.RECOVERY_CODES.length + 5L; // the first fits, the contract (12 bytes) not
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export(), room)) {
            assertEquals(1, plan.items().stream().mapToInt(item -> item.attachments().size()).sum());
            assertTrue(plan.notImported().stream().anyMatch(n -> n.what().code() == Code.LOST_ATTACHMENT_FILES
                    && n.what().data().equals(Map.of("problem", "vaultFull"))));
        }
        try (EntryImportPlan plan = plan(OnePasswordFixtures.export(), 0)) {
            assertEquals(0, plan.items().stream().mapToInt(item -> item.attachments().size()).sum());
            assertEquals(26, plan.count(), "the entries come over without their files");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"../evil.txt", "/etc/evil", "files/../../evil", "files/..\\..\\evil", "C:/evil", "\\evil"})
    void aNameThatLeavesTheArchiveRefusesIt(String name) throws Exception {
        Map<String, byte[]> files = OnePasswordFixtures.files(OnePasswordFixtures.json());
        files.put(name, "x".getBytes(UTF_8));
        byte[] zip = OnePasswordFixtures.zip(files);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> plan(zip));
        assertEquals(Code.ZIP_INVALID, code(e));
        assertEquals(Map.of("problem", "path"), ((Coded) e).data());
    }

    @Test
    void attachmentsAreReadOnlyFromFiles() throws Exception {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("docelsewhere__a.txt", "x".getBytes(UTF_8));
        files.put("files/sub/docdeep__a.txt", "x".getBytes(UTF_8));
        files.put(OnePasswordExport.DATA, OnePasswordFixtures.oneVault(
                withFiles("Elsewhere", "docelsewhere/a.txt", "docdeep/a.txt")));
        try (EntryImportPlan plan = plan(OnePasswordFixtures.zip(files))) {
            assertEquals(List.of(), plan.items().getFirst().attachments());
            assertEquals(List.of("Attachments missing from the export file: 1 item"),
                    plan.notImported().stream().map(NotImported::toString).toList());
        }
    }

    @Test
    void anOversizedExportDataIsRefusedByItsDeclaredSize() throws Exception {
        byte[] data = new byte[OnePasswordJson.MAX_JSON_BYTES + 1];
        Arrays.fill(data, (byte) ' ');
        data[0] = '{';
        data[data.length - 1] = '}';
        byte[] zip = OnePasswordFixtures.zip(Map.of(OnePasswordExport.DATA, data));
        assertTrue(zip.length < 1024 * 1024, "it deflates to little");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> plan(zip));
        assertEquals(Code.IMPORT_FILE_TOO_LARGE, code(e));
    }

    @Test
    void aZipBombStopsAtTheDeclaredSize() throws Exception {
        // export.data and an attachment that inflate to 8 MiB but whose central directory claims 1 KiB
        for (String name : List.of(OnePasswordExport.DATA, "files/docrecovery01__recovery-codes.txt")) {
            Map<String, byte[]> files = OnePasswordFixtures.files(OnePasswordFixtures.json());
            byte[] bomb = new byte[8 * 1024 * 1024];
            if (name.equals(OnePasswordExport.DATA)) {
                bomb[0] = '{';
            }
            files.put(name, bomb);
            byte[] zip = claimSize(OnePasswordFixtures.zip(files), name, 1024);
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> plan(zip), name);
            assertEquals(Code.ZIP_INVALID, code(e), name);
            assertEquals(Map.of("problem", "damaged"), ((Coded) e).data(), name);
        }
    }

    /** The archive with the uncompressed size of {@code name} in its central directory set to {@code size}. */
    private static byte[] claimSize(byte[] zip, String name, int size) {
        byte[] bytes = name.getBytes(UTF_8);
        for (int at = zip.length - bytes.length; at >= 46; at--) {
            int header = at - 46;
            if (Arrays.equals(zip, at, at + bytes.length, bytes, 0, bytes.length)
                    && (zip[header] & 0xff) == 0x50 && (zip[header + 1] & 0xff) == 0x4b
                    && zip[header + 2] == 1 && zip[header + 3] == 2) {
                byte[] patched = zip.clone();
                for (int i = 0; i < 4; i++) {
                    patched[header + 24 + i] = (byte) (size >>> 8 * i);
                }
                return patched;
            }
        }
        throw new AssertionError("no central header for " + name);
    }

    // ------------------------------------------------------------------ preview and import

    private SqliteVault vault() {
        SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        return vault;
    }

    private static EntryDetails titled(SqliteVault vault, String title) {
        return vault.entries().stream().map(entry -> vault.details(entry.id()))
                .filter(details -> details.title().equals(title)).findFirst().orElseThrow();
    }

    @Test
    void thePreviewMarksDuplicatesAndTheImportKeepsEverything() throws Exception {
        SqliteVault vault = vault();
        byte[] zip = OnePasswordFixtures.export();
        try (ImportPreview plan = ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP, vault.attachmentRoom())) {
            assertEquals(0, plan.duplicates());
            ImportReport report = plan.importInto(vault);
            assertEquals(26, report.imported());
            assertEquals(1, report.skipped());
        }
        EntryDetails mail = titled(vault, "Example Mail");
        List<AttachmentInfo> attachments = vault.attachments(mail.id());
        assertEquals(List.of("recovery-codes.txt"), attachments.stream().map(AttachmentInfo::name).toList());
        assertArrayEquals(OnePasswordFixtures.RECOVERY_CODES, vault.attachment(mail.id(), attachments.getFirst().id()));
        Entry login = vault.entries().stream().filter(entry -> entry.id().equals(mail.id())).findFirst().orElseThrow();
        assertEquals(5, login.history().size(), "the newest five previous passwords");
        assertEquals(List.of("Work", "archived", "legacy"), titled(vault, "Old portal").tags());
        EntryDetails contract = titled(vault, "Scanned contract");
        assertArrayEquals(OnePasswordFixtures.CONTRACT,
                vault.attachment(contract.id(), vault.attachments(contract.id()).getFirst().id()));
        assertEquals(ImportItem.MAX_VAULT_ATTACHMENT_BYTES - OnePasswordFixtures.RECOVERY_CODES.length
                - OnePasswordFixtures.CONTRACT.length, vault.attachmentRoom());

        try (ImportPreview again = ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP, vault.attachmentRoom())) {
            assertEquals(26, again.duplicates(), "the second import finds every entry in the vault");
            assertEquals(0, again.toImport());
        }
    }

    @Test
    void duplicatesTheImportSkipsUseNoRoomForTheirAttachments() throws Exception {
        SqliteVault vault = vault();
        byte[] zip = OnePasswordFixtures.export();
        try (ImportPreview plan = ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP, vault.attachmentRoom())) {
            plan.importInto(vault);
        }
        try (EntryImportPlan again = (EntryImportPlan) ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP, 0)) {
            assertEquals(26, again.duplicates());
            assertTrue(again.items().stream().allMatch(item -> item.attachments().isEmpty()), "never read");
            assertTrue(again.warnings().stream().noneMatch(w -> w.code() == Code.ITEM_ATTACHMENT_LEFT_OUT),
                    "a skipped duplicate reports no lack of room");
            assertTrue(again.notImported().stream().noneMatch(n -> n.what().code() == Code.LOST_ATTACHMENT_FILES));
        }
        long room = OnePasswordFixtures.RECOVERY_CODES.length;
        try (EntryImportPlan add = (EntryImportPlan) ImportFile.plan(zip, vault.entries(), DuplicateMode.ADD, room)) {
            assertEquals(1, add.items().stream().mapToInt(item -> item.attachments().size()).sum(),
                    "added again, duplicates need their room: the contract does not fit");
            assertTrue(add.notImported().stream().anyMatch(n -> n.what().data().equals(Map.of("problem", "vaultFull"))));
        }
    }

    @Test
    void aVaultThatFilledUpAfterThePreviewRefusesTheWholeImport() throws Exception {
        SqliteVault vault = vault();
        byte[] zip = OnePasswordFixtures.export();
        try (ImportPreview plan = ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP, vault.attachmentRoom())) {
            byte[] mib = new byte[(int) ImportItem.MAX_ATTACHMENT_BYTES];
            for (int e = 0; e < 4; e++) { // 32 MiB of attachments in the vault meanwhile
                java.util.UUID id = vault.addStored(new app.hatchlock.vault.EntryDraft("filler " + e, "", "", ""),
                        ("filler password " + e).toCharArray()).id();
                for (int i = 0; i < 8; i++) {
                    vault.attach(id, "f" + i, mib);
                }
            }
            assertEquals(0, vault.attachmentRoom());
            int before = vault.entries().size();
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> plan.importInto(vault));
            assertEquals(Code.ATTACHMENTS_FULL, code(e));
            assertEquals(before, vault.entries().size(), "nothing imported: one transaction");
        }
        try (ImportPreview plan = ImportFile.plan(zip, vault.entries(), DuplicateMode.SKIP, vault.attachmentRoom())) {
            assertEquals(26, plan.importInto(vault).imported(), "a new preview leaves the files out and imports");
        }
    }
}
