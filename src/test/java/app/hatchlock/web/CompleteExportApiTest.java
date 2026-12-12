package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.importer.BitwardenEncryptedTest;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The complete export (Bitwarden JSON, plain and encrypted with age) and the import of JSON files over HTTP
 * (docs/API.md, "Export" and "Import"): Bitwarden JSON, password-protected Bitwarden exports, this app's own
 * export.
 */
class CompleteExportApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String M = "\u0001";
    private static final String EXPORT_PASSPHRASE = "an export passphrase";
    private static final String CARD_NUMBER = "4111 1111 1111 4242";
    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private final AtomicLong nanos = new AtomicLong();
    private final AtomicLong millis = new AtomicLong(1_700_000_000_000L);
    private SwitchableVault vaults;
    private WebServer server;
    private String base;
    private String token;

    @BeforeEach
    void start() throws Exception {
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), new SecureRandom());
        server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", null, () -> false, nanos::get, millis::get);
        server.exportWorkFactor(10);
        base = "http://127.0.0.1:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        HttpResponse<byte[]> offer = send("POST", "/api/slots/recovery/new", null, null);
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = new String(offer.body(), UTF_8).substring("spmr1:".length()).split("-");
        HttpResponse<byte[]> created = send("POST", "/api/vault", "application/octet-stream", frame("", MASTER,
                groups[Integer.parseInt(numbers[0]) - 1], groups[Integer.parseInt(numbers[1]) - 1]));
        assertEquals(204, created.statusCode());
    }

    @AfterEach
    void stop() {
        server.close();
        vaults.close();
    }

    private HttpResponse<byte[]> send(String method, String path, String contentType, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (contentType != null) {
            request.header("Content-Type", contentType);
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private HttpResponse<byte[]> raw(String path, byte[] body) throws Exception {
        return send("POST", path, "application/octet-stream", body);
    }

    private static byte[] frame(String... fields) {
        byte[][] bytes = new byte[fields.length][];
        for (int i = 0; i < fields.length; i++) {
            bytes[i] = fields[i].getBytes(UTF_8);
        }
        return SecretFrameTest.frame(bytes);
    }

    private static JsonNode read(HttpResponse<byte[]> response) throws Exception {
        return JSON.readTree(response.body());
    }

    private static String text(HttpResponse<byte[]> response) {
        return new String(response.body(), UTF_8);
    }

    private String createCard() throws Exception {
        return createCard("Visa");
    }

    private String createCard(String title) throws Exception {
        HttpResponse<byte[]> created = raw("/api/entries/kinds", frame(
                "{\"kind\":\"card\",\"title\":\"" + title + "\",\"urls\":[],\"notes\":\"n\",\"tags\":[\"bank\",\"cards\"],"
                        + "\"favorite\":true,\"expires\":\"2029-03\",\"fields\":[{\"kind\":\"text\",\"label\":\"Holder\","
                        + "\"role\":\"card.holder\",\"value\":\"Jane\"},{\"kind\":\"hidden\",\"label\":\"Number\","
                        + "\"role\":\"card.number\"}]}", CARD_NUMBER));
        assertEquals(201, created.statusCode(), text(created));
        return read(created).get("id").asText();
    }

    @Test
    void theCompleteExportComesBackThroughTheImport() throws Exception {
        String card = createCard();

        assertEquals(401, raw("/api/export/json", frame(M, "", MASTER + "x")).statusCode(), "the master first");
        HttpResponse<byte[]> plain = raw("/api/export/json", frame(M, "", MASTER));
        assertEquals(200, plain.statusCode(), text(plain));
        assertEquals("application/json; charset=utf-8", plain.headers().firstValue("Content-Type").orElseThrow());
        assertTrue(plain.headers().firstValue("Content-Disposition").orElseThrow().endsWith(".json\""));
        assertEquals("1", plain.headers().firstValue("X-Export-Entries").orElseThrow());
        JsonNode exported = JSON.readTree(plain.body());
        assertEquals(CARD_NUMBER, exported.get("items").get(0).get("card").get("number").asText());

        assertEquals(400, raw("/api/export/json-age", frame(M, "", MASTER, "short")).statusCode());
        HttpResponse<byte[]> encrypted = raw("/api/export/json-age", frame(M, "", MASTER, EXPORT_PASSPHRASE));
        assertEquals(200, encrypted.statusCode());
        assertTrue(encrypted.headers().firstValue("Content-Disposition").orElseThrow().endsWith(".json.age\""));
        String age = new String(encrypted.body(), ISO_8859_1);
        assertTrue(age.startsWith("age-encryption.org/v1\n"));
        assertFalse(age.contains(CARD_NUMBER));

        // a duplicate while the card is there; after deleting it, both files bring it back
        JsonNode preview = read(raw("/api/import/csv?mode=preview", plain.body()));
        assertEquals("Hatchlock (complete export)", preview.get("format").asText());
        assertEquals(1, preview.get("duplicates").asInt());
        assertEquals("card", preview.get("items").get(0).get("kind").asText());
        assertFalse(preview.toString().contains(CARD_NUMBER), "no hidden value in a preview");
        assertEquals(204, send("DELETE", "/api/entries/" + card, null, null).statusCode());

        HttpResponse<byte[]> fromAge = raw("/api/import/encrypted?mode=preview",
                SecretFrameTest.frame(EXPORT_PASSPHRASE.getBytes(UTF_8), encrypted.body()));
        assertEquals(200, fromAge.statusCode(), text(fromAge));
        assertEquals(0, read(fromAge).get("duplicates").asInt());

        HttpResponse<byte[]> imported = raw("/api/import/csv?mode=import", plain.body());
        assertEquals(200, imported.statusCode(), text(imported));
        assertEquals(1, read(imported).get("imported").asInt());
        JsonNode list = read(send("GET", "/api/entries", null, null));
        String id = list.get(0).get("id").asText();
        assertNotEquals(card, id);
        JsonNode details = read(send("GET", "/api/entries/" + id, null, null));
        assertEquals("card", details.get("kind").asText());
        assertEquals("[\"bank\",\"cards\"]", details.get("tags").toString());
        assertTrue(details.get("favorite").asBoolean());
        assertEquals("2029-03", details.get("expires").asText());
        assertEquals("4242", details.get("fields").get(1).get("hint").asText());
    }

    private HttpResponse<byte[]> upload(String entry, String name, byte[] content) throws Exception {
        return raw("/api/entries/" + entry + "/attachments", SecretFrameTest.frame(name.getBytes(UTF_8), content));
    }

    /** Bytes the request threads of the server ("http") allocated so far (HotSpot's per-thread counters). */
    private static long serverAllocated() {
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        long total = 0;
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.getName().equals("http")) {
                total += Math.max(0, threads.getThreadAllocatedBytes(thread.threadId()));
            }
        }
        return total;
    }

    /**
     * What the server's request threads allocate for the export of a vault with the full 32 MiB of attachments and for
     * its preview and import over HTTP (DESIGN.md 9.10): the age file is streamed into the response and the import body
     * into a temporary file, so neither costs its size. Measured on macOS 2026-12: export 39, preview 3, import 72 MiB.
     */
    static final long HTTP_EXPORT_BUDGET = 56L << 20;
    static final long HTTP_PREVIEW_BUDGET = 12L << 20;
    static final long HTTP_IMPORT_BUDGET = 100L << 20;

    @Test
    void aFullVaultOfAttachmentsGoesThroughHttpWithinItsBudget() throws Exception {
        java.util.List<String> entries = new java.util.ArrayList<>();
        byte[] mib = new byte[1024 * 1024];
        for (int i = 0; i < 32; i++) {
            if (i % 10 == 0) {
                entries.add(createCard("Card " + i));
            }
            new SecureRandom().nextBytes(mib);
            assertEquals(201, upload(entries.getLast(), "file " + i + ".bin", mib).statusCode());
        }
        // once, for the classes: not part of what a request costs
        assertEquals(200, raw("/api/export/selected", frame(M, "", MASTER, EXPORT_PASSPHRASE, entries.getFirst()))
                .statusCode());

        long start = serverAllocated();
        HttpResponse<byte[]> export = raw("/api/export/json-age", frame(M, "", MASTER, EXPORT_PASSPHRASE));
        long exportBytes = serverAllocated() - start;
        assertEquals(200, export.statusCode(), text(export));
        assertEquals(Long.toString(export.body().length), export.headers().firstValue("Content-Length").orElseThrow());
        for (String entry : entries) {
            assertEquals(204, send("DELETE", "/api/entries/" + entry, null, null).statusCode());
        }
        byte[] body = SecretFrameTest.frame(EXPORT_PASSPHRASE.getBytes(UTF_8), export.body());

        start = serverAllocated();
        HttpResponse<byte[]> preview = raw("/api/import/encrypted?mode=preview", body);
        long previewBytes = serverAllocated() - start;
        assertEquals(200, preview.statusCode(), text(preview));
        assertEquals("[]", read(preview).get("warningDetails").toString());

        start = serverAllocated();
        HttpResponse<byte[]> imported = raw("/api/import/encrypted?mode=import", body);
        long importBytes = serverAllocated() - start;
        assertEquals(200, imported.statusCode(), text(imported));
        assertEquals(4, read(imported).get("imported").asInt());
        int files = 0;
        for (JsonNode entry : read(send("GET", "/api/entries", null, null))) {
            files += read(send("GET", "/api/entries/" + entry.get("id").asText() + "/attachments", null, null)).size();
        }
        assertEquals(32, files);
        System.out.printf(java.util.Locale.ROOT, "over HTTP, 32 MiB of attachments (file %d MiB): export %d MiB, preview"
                        + " %d MiB, import %d MiB%n", export.body().length >> 20, exportBytes >> 20, previewBytes >> 20,
                importBytes >> 20);
        assertTrue(exportBytes < HTTP_EXPORT_BUDGET, "export " + (exportBytes >> 20) + " MiB");
        assertTrue(previewBytes < HTTP_PREVIEW_BUDGET, "preview " + (previewBytes >> 20) + " MiB");
        assertTrue(importBytes < HTTP_IMPORT_BUDGET, "import " + (importBytes >> 20) + " MiB");
    }

    /** The attachments of the entries with this title, name → content, downloaded. */
    private java.util.Map<String, byte[]> downloaded(String title) throws Exception {
        java.util.Map<String, byte[]> files = new java.util.TreeMap<>();
        for (JsonNode entry : read(send("GET", "/api/entries", null, null))) {
            if (!entry.get("site").asText().equals(title)) {
                continue;
            }
            String id = entry.get("id").asText();
            for (JsonNode info : read(send("GET", "/api/entries/" + id + "/attachments", null, null))) {
                HttpResponse<byte[]> content = send("POST", "/api/entries/" + id + "/attachments/"
                        + info.get("id").asText() + "/content", null, null);
                assertEquals(200, content.statusCode(), text(content));
                files.put(info.get("name").asText(), content.body());
            }
        }
        return files;
    }

    @Test
    void theEncryptedExportsCarryTheAttachmentsThePlainOneDoesNot() throws Exception {
        String visa = createCard("Visa");
        String amex = createCard("Amex");
        byte[] scan = new byte[300_000];
        new SecureRandom().nextBytes(scan);
        assertEquals(201, upload(visa, "scan é.png", scan).statusCode());
        assertEquals(201, upload(visa, "empty", new byte[0]).statusCode());
        assertEquals(201, upload(amex, "receipt.pdf", new byte[]{1, 2, 3}).statusCode());
        java.util.Map<String, byte[]> visaFiles = downloaded("Visa");
        assertEquals(2, visaFiles.size());

        HttpResponse<byte[]> plain = raw("/api/export/json", frame(M, "", MASTER));
        assertEquals(200, plain.statusCode());
        assertFalse(text(plain).contains("hatchlock-attachments"), "never in plain text");
        HttpResponse<byte[]> complete = raw("/api/export/json-age", frame(M, "", MASTER, EXPORT_PASSPHRASE));
        assertEquals(200, complete.statusCode(), text(complete));
        assertEquals("%5B%5D", complete.headers().firstValue("X-Export-Notices").orElseThrow());
        assertTrue(complete.body().length > scan.length * 4 / 3, "the attachments are in the file");
        HttpResponse<byte[]> selected = raw("/api/export/selected", frame(M, "", MASTER, EXPORT_PASSPHRASE, visa));
        assertEquals(200, selected.statusCode(), text(selected));

        // both entries deleted: the selection brings back Visa with its files
        assertEquals(204, send("DELETE", "/api/entries/" + visa, null, null).statusCode());
        assertEquals(204, send("DELETE", "/api/entries/" + amex, null, null).statusCode());
        HttpResponse<byte[]> preview = raw("/api/import/encrypted?mode=preview",
                SecretFrameTest.frame(EXPORT_PASSPHRASE.getBytes(UTF_8), selected.body()));
        assertEquals(200, preview.statusCode(), text(preview));
        assertEquals("[]", read(preview).get("warningDetails").toString());
        HttpResponse<byte[]> imported = raw("/api/import/encrypted?mode=import",
                SecretFrameTest.frame(EXPORT_PASSPHRASE.getBytes(UTF_8), selected.body()));
        assertEquals(200, imported.statusCode(), text(imported));
        assertEquals(1, read(imported).get("imported").asInt());
        java.util.Map<String, byte[]> back = downloaded("Visa");
        assertEquals(visaFiles.keySet(), back.keySet());
        visaFiles.forEach((name, content) -> assertArrayEquals(content, back.get(name), name));
        assertEquals(java.util.Map.of(), downloaded("Amex"));

        // the complete file: Visa is a duplicate now and skipped (its files not read), Amex comes back with its own
        HttpResponse<byte[]> all = raw("/api/import/encrypted?mode=import",
                SecretFrameTest.frame(EXPORT_PASSPHRASE.getBytes(UTF_8), complete.body()));
        assertEquals(200, all.statusCode(), text(all));
        assertEquals(1, read(all).get("imported").asInt());
        assertArrayEquals(new byte[]{1, 2, 3}, downloaded("Amex").get("receipt.pdf"));
        assertEquals(2, downloaded("Visa").size(), "the duplicate was skipped, not given its files twice");
    }

    @Test
    void aSelectionExportsOnlyTheChosenEntriesEncrypted() throws Exception {
        String visa = createCard("Visa");
        createCard("Mastercard");
        String amex = createCard("Amex");
        String ids = visa + "," + amex + "," + visa; // twice counts once

        HttpResponse<byte[]> none = raw("/api/export/selected", frame(M, "", MASTER, EXPORT_PASSPHRASE, ""));
        assertEquals(400, none.statusCode());
        assertEquals("NO_ENTRIES_SELECTED", read(none).get("reason").asText());
        assertEquals(400, raw("/api/export/selected", frame(M, "", MASTER, EXPORT_PASSPHRASE, "not-an-id")).statusCode());
        HttpResponse<byte[]> gone = raw("/api/export/selected",
                frame(M, "", MASTER, EXPORT_PASSPHRASE, visa + "," + java.util.UUID.randomUUID()));
        assertEquals(404, gone.statusCode());
        assertEquals("ENTRY_NOT_FOUND", read(gone).get("reason").asText());
        HttpResponse<byte[]> weak = raw("/api/export/selected", frame(M, "", MASTER + "x", "short", ids));
        assertEquals(400, weak.statusCode(), "the passphrase before the master");
        assertEquals("EXPORT_PASSPHRASE_TOO_SHORT", read(weak).get("reason").asText());
        assertEquals(401, raw("/api/export/selected", frame(M, "", MASTER + "x", EXPORT_PASSPHRASE, ids)).statusCode());
        assertEquals(400, raw("/api/export/selected", frame(M, "", MASTER, EXPORT_PASSPHRASE)).statusCode(), "five fields");

        HttpResponse<byte[]> encrypted = raw("/api/export/selected", frame(M, "", MASTER, EXPORT_PASSPHRASE, ids));
        assertEquals(200, encrypted.statusCode(), text(encrypted));
        assertEquals("application/octet-stream", encrypted.headers().firstValue("Content-Type").orElseThrow());
        assertTrue(encrypted.headers().firstValue("Content-Disposition").orElseThrow().endsWith("-selection.json.age\""));
        assertEquals("2", encrypted.headers().firstValue("X-Export-Entries").orElseThrow());
        assertEquals("%5B%5D", encrypted.headers().firstValue("X-Export-Notices").orElseThrow());
        String age = new String(encrypted.body(), ISO_8859_1);
        assertTrue(age.startsWith("age-encryption.org/v1\n"));
        assertFalse(age.contains(CARD_NUMBER));

        // the existing import reads it: exactly the two chosen entries, both duplicates while they are here
        HttpResponse<byte[]> preview = raw("/api/import/encrypted?mode=preview",
                SecretFrameTest.frame(EXPORT_PASSPHRASE.getBytes(UTF_8), encrypted.body()));
        assertEquals(200, preview.statusCode(), text(preview));
        JsonNode items = read(preview).get("items");
        assertEquals(2, items.size());
        assertEquals(java.util.Set.of("Visa", "Amex"), java.util.Set.of(items.get(0).get("site").asText(), items.get(1).get("site").asText()));
        assertEquals(2, read(preview).get("duplicates").asInt());
        assertEquals("Hatchlock (complete export)", read(preview).get("format").asText());

        // an entry in the trash is no longer in the list: refused, nothing exported
        assertEquals(204, send("DELETE", "/api/entries/" + amex, null, null).statusCode());
        assertEquals(404, raw("/api/export/selected", frame(M, "", MASTER, EXPORT_PASSPHRASE, ids)).statusCode());
    }

    @Test
    void thePreviewNamesWhatIsNotTakenOverWithoutAValue() throws Exception {
        String csv = "name;password;Security answer\nforum;pw-1;TOPSECRET\nshop;pw-2;\n";
        HttpResponse<byte[]> preview = raw("/api/import/csv?mode=preview", csv.getBytes(UTF_8));
        assertEquals(200, preview.statusCode(), text(preview));
        JsonNode notImported = read(preview).get("notImported");
        assertEquals("[{\"what\":\"Column \\\"Security answer\\\"\",\"count\":1,\"unit\":\"row\","
                + "\"reason\":\"LOST_COLUMN\",\"data\":{\"column\":\"Security answer\"}}]", notImported.toString());
        assertFalse(text(preview).contains("TOPSECRET"));

        HttpResponse<byte[]> clean = raw("/api/import/csv?mode=preview", "name,password\nforum,pw\n".getBytes(UTF_8));
        assertEquals("[]", read(clean).get("notImported").toString());
    }

    @Test
    void aPasswordProtectedBitwardenExportIsImported() throws Exception {
        byte[] file = BitwardenEncryptedTest.bytes(BitwardenEncryptedTest.pbkdf2Export("bitwarden export pw", 5000));
        HttpResponse<byte[]> plain = raw("/api/import/csv?mode=preview", file);
        assertEquals(400, plain.statusCode());
        assertTrue(text(plain).contains("password-protected"), text(plain));

        HttpResponse<byte[]> wrong = raw("/api/import/encrypted?mode=preview",
                SecretFrameTest.frame("wrong".getBytes(UTF_8), file));
        assertEquals(401, wrong.statusCode());
        assertEquals("WRONG_EXPORT_PASSPHRASE", read(wrong).get("reason").asText());

        HttpResponse<byte[]> preview = raw("/api/import/age?mode=preview",
                SecretFrameTest.frame("bitwarden export pw".getBytes(UTF_8), file));
        assertEquals(200, preview.statusCode(), text(preview));
        assertEquals("Bitwarden JSON", read(preview).get("format").asText());
        assertEquals("Encrypted login", read(preview).get("items").get(0).get("site").asText());
        HttpResponse<byte[]> imported = raw("/api/import/encrypted?mode=import",
                SecretFrameTest.frame("bitwarden export pw".getBytes(UTF_8), file));
        assertEquals(1, read(imported).get("imported").asInt());
    }

    @Test
    void anAccountRestrictedExportIsRefusedClearly() throws Exception {
        HttpResponse<byte[]> refused = raw("/api/import/csv?mode=preview",
                "{\"encrypted\":true,\"encKeyValidation_DO_NOT_EDIT\":\"2.x|y|z\",\"folders\":[],\"items\":[]}".getBytes(UTF_8));
        assertEquals(400, refused.statusCode());
        assertTrue(text(refused).contains("account restricted"), text(refused));
    }
}
