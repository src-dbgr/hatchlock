package app.hatchlock.importer;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * What an import of a realistic 5 MiB Bitwarden export costs in memory. Under the Epsilon GC of the app
 * nothing is freed, so every byte allocated while reading and importing stays: the thread's allocated bytes
 * (HotSpot's per-thread counter, the same under every collector) are what the import leaves on the heap.
 */
class ImportMemoryTest {

    /**
     * The manual measurement under the app's collector (DESIGN.md 9.10): run with the test classpath and
     * {@code -XX:+UnlockExperimentalVMOptions -XX:+UseEpsilonGC -Xmx3g}; prints the used heap after a preview and
     * after the import of 5 MiB (pretty-printed, then compact), each into a new vault.
     */
    public static void main(String[] args) throws Exception {
        java.nio.file.Path folder = java.nio.file.Files.createTempDirectory("hatchlock-import-memory");
        if (args.length > 0 && args[0].equals("attachments")) {
            // a vault with 32 MiB of attachments: its encrypted export, then preview and import into a new vault
            Runtime runtime = Runtime.getRuntime();
            long before = runtime.totalMemory() - runtime.freeMemory();
            AttachmentCosts costs = attachmentCosts(folder);
            long after = runtime.totalMemory() - runtime.freeMemory();
            System.out.printf(Locale.ROOT, "32 MiB of attachments, file %d MiB: export %d MiB, preview %d MiB, import %d MiB;"
                            + " heap used +%d MiB in all (with filling the vault)%n", costs.fileBytes() >> 20,
                    costs.exportBytes() >> 20, costs.previewBytes() >> 20, costs.importBytes() >> 20, (after - before) >> 20);
            return;
        }
        for (boolean compact : new boolean[]{false, true}) {
            byte[] file = bitwardenLogins(CsvReader.MAX_INPUT_BYTES - 4096, compact);
            try (SqliteVault vault = new SqliteVault(folder.resolve(compact + ".db"), new FastTestKdf(), new SecureRandom())) {
                try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
                    TestVaults.create(vault, master);
                }
                try (ImportPreview warmUp = ImportFile.plan(bitwardenLogins(20_000), vault.entries(), DuplicateMode.SKIP)) {
                    warmUp.count();
                }
                Runtime runtime = Runtime.getRuntime();
                long before = runtime.totalMemory() - runtime.freeMemory();
                int count;
                try (ImportPreview preview = ImportFile.plan(file, vault.entries(), DuplicateMode.SKIP)) {
                    count = preview.count();
                }
                long afterPreview = runtime.totalMemory() - runtime.freeMemory();
                try (ImportPreview plan = ImportFile.plan(file, vault.entries(), DuplicateMode.SKIP)) {
                    plan.importInto(vault);
                }
                long afterImport = runtime.totalMemory() - runtime.freeMemory();
                System.out.printf(Locale.ROOT, "%s, %d items: heap used +%d MiB after the preview, +%d MiB after the import%n",
                        compact ? "compact" : "pretty", count, (afterPreview - before) >> 20, (afterImport - before) >> 20);
            }
        }
    }

    // ------------------------------------------------------------------ a vault full of attachments

    private static final int MIB = 1024 * 1024;

    /** A vault with the 32 MiB of attachments a vault may hold: 32 files of 1 MiB on four logins. */
    static SqliteVault fullOfAttachments(Path file) throws Exception {
        SqliteVault vault = new SqliteVault(file, new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        byte[] content = new byte[MIB];
        app.hatchlock.vault.Entry entry = null;
        for (int i = 0; i < 32; i++) {
            if (i % 10 == 0) {
                entry = vault.addStored(new app.hatchlock.vault.EntryDraft("Files " + i, "https://files" + i + ".example",
                        "user", ""), ("pw-" + i).toCharArray());
            }
            new SecureRandom().nextBytes(content);
            vault.attach(entry.id(), "file " + i + ".bin", content);
        }
        assertEquals(0, vault.attachmentRoom());
        return vault;
    }

    /** What exporting, previewing and importing a full vault of attachments cost, measured on this thread. */
    record AttachmentCosts(long exportBytes, int fileBytes, long previewBytes, long importBytes, long parseBytes) {
    }

    /**
     * The complete encrypted export of a vault with 32 MiB of attachments, then its preview and its import into a new
     * vault as the web app does them (two requests: each decrypts the file and parses it).
     */
    static AttachmentCosts attachmentCosts(Path folder) throws Exception {
        try (SqliteVault source = fullOfAttachments(folder.resolve("source.db"));
             SqliteVault target = new SqliteVault(folder.resolve("target.db"), new FastTestKdf(), new SecureRandom());
             Secret passphrase = app.hatchlock.age.AgeFile.passphrase("an export passphrase".toCharArray())) {
            try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
                TestVaults.create(target, master);
            }
            // classes loaded once (the export, age, the attachment reader): not part of what each run costs
            byte[] warmUp = BitwardenJsonExport.build(source, source.entries().subList(0, 1), new java.util.ArrayList<>(),
                    new java.util.ArrayList<>(), false);
            try (ImportPreview plan = ImportFile.plan(warmUp, target.entries(), DuplicateMode.SKIP, 0)) {
                assertEquals(1, plan.count());
            }
            long start = allocated();
            byte[] json = BitwardenJsonExport.build(source, source.entries(), new java.util.ArrayList<>(),
                    new java.util.ArrayList<>(), true);
            byte[] file = app.hatchlock.age.AgeFile.encrypt(json, passphrase, 10, new SecureRandom());
            java.util.Arrays.fill(json, (byte) 0);
            long exportBytes = allocated() - start;

            start = allocated();
            byte[] content = ImportFile.decrypt(file, passphrase);
            long parseStart = allocated();
            try (ImportPreview preview = ImportFile.plan(content, target.entries(), DuplicateMode.SKIP,
                    target.attachmentRoom())) {
                assertEquals(List.of(), preview.warnings());
            }
            long parseBytes = allocated() - parseStart;
            java.util.Arrays.fill(content, (byte) 0);
            long previewBytes = allocated() - start;

            start = allocated();
            content = ImportFile.decrypt(file, passphrase);
            try (ImportPreview plan = ImportFile.plan(content, target.entries(), DuplicateMode.SKIP,
                    target.attachmentRoom())) {
                assertEquals(4, plan.importInto(target).imported());
            }
            java.util.Arrays.fill(content, (byte) 0);
            long importBytes = allocated() - start;
            assertEquals(0, target.attachmentRoom(), "every attachment came back");
            return new AttachmentCosts(exportBytes, file.length, previewBytes, importBytes, parseBytes);
        }
    }

    /**
     * What the export of a full vault of attachments, and its preview and import, may each cost (DESIGN.md 9.10):
     * measured on macOS 154, 75 and 198 MiB for the 32 MiB (2026-12), with room for about 15 % more elsewhere. One
     * more copy of the file (42 MiB) in the export or the preview passes its budget.
     */
    static final long ATTACHMENT_EXPORT_BUDGET = 184L << 20;
    static final long ATTACHMENT_PREVIEW_BUDGET = 112L << 20;
    static final long ATTACHMENT_IMPORT_BUDGET = 256L << 20;

    @Test
    void aVaultFullOfAttachmentsExportsAndImportsWithinItsBudget() throws Exception {
        AttachmentCosts costs = attachmentCosts(dir);
        System.out.printf(Locale.ROOT, "32 MiB of attachments: file %d MiB, export %d MiB, preview %d MiB (parse %d MiB),"
                        + " import %d MiB%n", costs.fileBytes() >> 20, costs.exportBytes() >> 20, costs.previewBytes() >> 20,
                costs.parseBytes() >> 20, costs.importBytes() >> 20);
        assertTrue(costs.fileBytes() < BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES, "the file imports");
        assertTrue(costs.exportBytes() < ATTACHMENT_EXPORT_BUDGET, "export " + (costs.exportBytes() >> 20) + " MiB");
        assertTrue(costs.previewBytes() < ATTACHMENT_PREVIEW_BUDGET, "preview " + (costs.previewBytes() >> 20) + " MiB");
        assertTrue(costs.importBytes() < ATTACHMENT_IMPORT_BUDGET, "import " + (costs.importBytes() >> 20) + " MiB");
        // the heap checks ask for at least what they guard: the export before it reads an attachment, the parse
        long attachments = 32L * MIB;
        assertTrue(attachments * BitwardenJsonExport.EXPORT_BYTES_PER_ATTACHMENT_BYTE >= costs.exportBytes());
        assertTrue((long) costs.fileBytes() * HeapCheck.COST_FACTOR >= costs.parseBytes(), "parse "
                + (costs.parseBytes() >> 20) + " MiB");
    }

    /**
     * What a preview and an import of 5 MiB together may cost (the measurement of 2026-12: see DESIGN.md 9.10). Linux
     * measures about 170 MiB, Windows about 15 % more; a cost that grows with the square of the file is far above.
     */
    static final long BUDGET = 224L << 20;

    @TempDir
    Path dir;

    /** A Bitwarden export of logins as Bitwarden writes it (pretty-printed), {@code bytes} long or a bit more. */
    static byte[] bitwardenLogins(int bytes) {
        return bitwardenLogins(bytes, false);
    }

    /** With {@code compact}, without white space: about 400 bytes per login, the most logins in 5 MiB. */
    static byte[] bitwardenLogins(int bytes, boolean compact) {
        StringBuilder json = new StringBuilder(bytes + 4096);
        json.append("{\n  \"encrypted\": false,\n  \"folders\": [\n    {\n      \"id\": \"0b7e6a8a-1111-4000-8000-00000000f001\",\n"
                + "      \"name\": \"Work\"\n    }\n  ],\n  \"items\": [\n");
        int i = 0;
        while (json.length() < bytes) {
            if (i > 0) {
                json.append(",\n");
            }
            String item = String.format(Locale.ROOT, """
                        {
                          "passwordHistory": null,
                          "revisionDate": "2026-03-01T10:00:00.000Z",
                          "creationDate": "2025-01-01T10:00:00.000Z",
                          "deletedDate": null,
                          "id": "0b7e6a8a-1111-4000-8000-%012d",
                          "organizationId": null,
                          "folderId": %s,
                          "type": 1,
                          "reprompt": 0,
                          "name": "site-%d.example.com",
                          "notes": null,
                          "favorite": false,
                          "login": {
                            "fido2Credentials": [],
                            "uris": [
                              {
                                "match": null,
                                "uri": "https://site-%d.example.com/login"
                              }
                            ],
                            "username": "user%d@example.com",
                            "password": "Pa55word-%08d-xyzzy",
                            "totp": null
                          },
                          "collectionIds": null
                        }""", i, i % 3 == 0 ? "\"0b7e6a8a-1111-4000-8000-00000000f001\"" : "null", i, i, i, i);
            json.append(compact ? item.replaceAll("\n *", "").replace("\": ", "\":") : item);
            i++;
        }
        json.append("\n  ]\n}\n");
        return json.toString().getBytes(UTF_8);
    }

    static long allocated() {
        return ((com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }

    /**
     * An allocation profile (JFR) of the stages or of the measured import, written to {@code PROFILE_OUT} if that
     * variable is set ({@code PROFILE_STAGE}: {@code parse}, {@code import}, or every stage); else nothing.
     */
    @Test
    void profile() throws Exception {
        String out = System.getenv("PROFILE_OUT");
        if (out == null) {
            return;
        }
        try (jdk.jfr.Recording recording = new jdk.jfr.Recording()) {
            recording.enable("jdk.ObjectAllocationSample").with("throttle", "5000/s").withStackTrace();
            recording.start();
            if ("parse".equals(System.getenv("PROFILE_STAGE"))) {
                BitwardenJson.parse(bitwardenLogins(CsvReader.MAX_INPUT_BYTES - 4096)).close();
            } else if ("import".equals(System.getenv("PROFILE_STAGE"))) {
                try {
                    aFiveMebibyteImportStaysFarBelowTheBudget();
                } catch (AssertionError e) {
                    System.out.println(e.getMessage()); // profiled anyway
                }
            } else {
                stages();
            }
            recording.stop();
            recording.dump(Path.of(out));
        }
    }

    /** The cost of each stage, printed (for {@link #profile}); not a test of its own. */
    void stages() throws Exception {
        byte[] file = bitwardenLogins(CsvReader.MAX_INPUT_BYTES - 4096);
        long a = allocated();
        try (SecretJson.Document d = SecretJson.parse(file)) {
            System.out.printf("tree %d MiB%n", (allocated() - a) >> 20);
        }
        a = allocated();
        EntryImportResult r = BitwardenJson.parse(file);
        System.out.printf("parse %d MiB, %d items%n", (allocated() - a) >> 20, r.items().size());
        a = allocated();
        for (var item : r.items()) {
            item.check();
        }
        System.out.printf("check %d MiB%n", (allocated() - a) >> 20);
        StringBuilder csv = new StringBuilder("name,url,username,password\n");
        for (int i = 0; i < r.items().size(); i++) {
            csv.append("site-").append(i).append(".example.com,https://site-").append(i).append(".example.com/login,user")
                    .append(i).append("@example.com,Pa55word-").append(i).append('\n');
        }
        try (SqliteVault vault = new SqliteVault(dir.resolve("c.db"), new FastTestKdf(), new SecureRandom())) {
            try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
                TestVaults.create(vault, master);
            }
            a = allocated();
            try (ImportPreview plan = ImportFile.plan(csv.toString().getBytes(UTF_8), vault.entries(), DuplicateMode.SKIP)) {
                long p = allocated();
                plan.importInto(vault);
                System.out.printf("csv plan %d MiB, csv import %d MiB%n", (p - a) >> 20, (allocated() - p) >> 20);
            }
        }
        try (SqliteVault vault = new SqliteVault(dir.resolve("d.db"), new FastTestKdf(), new SecureRandom())) {
            try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
                TestVaults.create(vault, master);
            }
            a = allocated();
            vault.importAll(r.items(), DuplicateMode.SKIP);
            System.out.printf("importAll full %d MiB%n", (allocated() - a) >> 20);
        }
        r.close();
    }

    @Test
    void aFiveMebibyteImportStaysFarBelowTheBudget() throws Exception {
        measure("pretty", bitwardenLogins(CsvReader.MAX_INPUT_BYTES - 4096, false));
        measure("compact", bitwardenLogins(CsvReader.MAX_INPUT_BYTES - 4096, true));
    }

    /** Preview and import (two parses, as the web app does them) of {@code file} into a new vault; asserts the budget. */
    private void measure(String name, byte[] file) throws Exception {
        try (SqliteVault vault = new SqliteVault(dir.resolve(name + ".db"), new FastTestKdf(), new SecureRandom())) {
            try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
                TestVaults.create(vault, master);
            }
            // classes loaded and initialised once (Jackson, the codecs): not part of what each import costs
            try (ImportPreview warmUp = ImportFile.plan(bitwardenLogins(20_000), vault.entries(), DuplicateMode.SKIP)) {
                assertTrue(warmUp.count() > 0);
            }
            long start = allocated();
            int count;
            try (ImportPreview preview = ImportFile.plan(file, vault.entries(), DuplicateMode.SKIP)) {
                count = preview.count();
            }
            long previewBytes = allocated() - start;
            long importStart = allocated();
            int imported;
            try (ImportPreview plan = ImportFile.plan(file, vault.entries(), DuplicateMode.SKIP)) {
                imported = plan.importInto(vault).imported();
            }
            long importBytes = allocated() - importStart;
            System.out.printf(Locale.ROOT, "%s: file %d bytes, %d items: preview %d MiB, import %d MiB%n", name,
                    file.length, count, previewBytes >> 20, importBytes >> 20);
            assertEquals(count, imported);
            assertTrue(previewBytes + importBytes < BUDGET, name + ": " + ((previewBytes + importBytes) >> 20) + " MiB");
            // the heap check before a parse asks for at least what a parse costs
            assertTrue((long) file.length * BitwardenJson.PARSE_BYTES_PER_BYTE >= previewBytes, name);
        }
    }
}
