package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Attachments over HTTP (docs/API.md, "Attachments"), on a real vault (fast test KDF): the upload with its own
 * body limit while every other endpoint keeps 64 KiB; the download as opaque bytes with
 * {@code Content-Disposition: attachment} and {@code nosniff}, only after every check passed; the heap check.
 */
class AttachmentsApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final java.util.function.BooleanSupplier NO_BUDGET = () -> false;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MIB = 1_048_576;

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
        server = WebServer.start(vaults, new SecureRandom(), 60, "/web-test", null, NO_BUDGET, nanos::get, millis::get);
        base = "http://127.0.0.1:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        HttpResponse<byte[]> offer = send("POST", "/api/slots/recovery/new", null, null);
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = new String(offer.body(), UTF_8).substring("spmr1:".length()).split("-");
        HttpResponse<byte[]> created = send("POST", "/api/vault", "application/octet-stream", frame("", MASTER,
                groups[Integer.parseInt(numbers[0]) - 1], groups[Integer.parseInt(numbers[1]) - 1]));
        assertEquals(204, created.statusCode(), text(created));
    }

    @AfterEach
    void stop() {
        HeapCheck.resetForTest();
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

    private static String text(HttpResponse<byte[]> response) {
        return new String(response.body(), UTF_8);
    }

    private static JsonNode read(HttpResponse<byte[]> response) throws IOException {
        return JSON.readTree(response.body());
    }

    private static byte[] frame(String... fields) {
        byte[][] bytes = new byte[fields.length][];
        for (int i = 0; i < fields.length; i++) {
            bytes[i] = fields[i].getBytes(UTF_8);
        }
        return SecretFrameTest.frame(bytes);
    }

    private String note() throws Exception {
        HttpResponse<byte[]> created = send("POST", "/api/entries/kinds", "application/octet-stream", frame(
                "{\"kind\":\"note\",\"title\":\"Papers\",\"urls\":[],\"notes\":\"\",\"tags\":[],\"favorite\":false,"
                        + "\"expires\":null,\"fields\":[]}"));
        assertEquals(201, created.statusCode(), text(created));
        return read(created).get("id").asText();
    }

    private HttpResponse<byte[]> upload(String entry, String name, byte[] content) throws Exception {
        return send("POST", "/api/entries/" + entry + "/attachments", "application/octet-stream",
                SecretFrameTest.frame(name.getBytes(UTF_8), content));
    }

    private static byte[] content(int size) {
        byte[] bytes = new byte[size];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    @Test
    void uploadListDownloadAndDelete() throws Exception {
        String entry = note();
        byte[] file = content(MIB);
        HttpResponse<byte[]> uploaded = upload(entry, "Pass port é.pdf", file);
        assertEquals(201, uploaded.statusCode(), text(uploaded));
        JsonNode info = read(uploaded);
        assertEquals("Pass port é.pdf", info.get("name").asText());
        assertEquals(MIB, info.get("size").asLong());
        assertNull(info.get("digest"), "never the digest");
        String id = info.get("id").asText();

        HttpResponse<byte[]> list = send("GET", "/api/entries/" + entry + "/attachments", null, null);
        assertEquals(200, list.statusCode());
        assertEquals(1, read(list).size());
        assertEquals(id, read(list).get(0).get("id").asText());

        HttpResponse<byte[]> download = send("POST", "/api/entries/" + entry + "/attachments/" + id + "/content", null, null);
        assertEquals(200, download.statusCode(), text(download));
        assertArrayEquals(file, download.body());
        assertEquals("application/octet-stream", download.headers().firstValue("Content-Type").orElseThrow());
        assertEquals("attachment; filename=\"Pass port _.pdf\"; filename*=UTF-8''Pass%20port%20%C3%A9.pdf",
                download.headers().firstValue("Content-Disposition").orElseThrow());
        assertEquals("nosniff", download.headers().firstValue("X-Content-Type-Options").orElseThrow());
        assertEquals("no-store", download.headers().firstValue("Cache-Control").orElseThrow());
        assertEquals(405, send("GET", "/api/entries/" + entry + "/attachments/" + id + "/content", null, null)
                .statusCode(), "never on a GET");

        assertEquals(204, send("DELETE", "/api/entries/" + entry + "/attachments/" + id, null, null).statusCode());
        assertEquals(0, read(send("GET", "/api/entries/" + entry + "/attachments", null, null)).size());
        assertEquals(404, send("POST", "/api/entries/" + entry + "/attachments/" + id + "/content", null, null)
                .statusCode());
        assertEquals(404, send("DELETE", "/api/entries/" + entry + "/attachments/" + id, null, null).statusCode());
    }

    @Test
    void theUploadHasItsOwnLimitAndEveryOtherEndpointKeeps64KiB() throws Exception {
        String entry = note();
        HttpResponse<byte[]> tooLarge = upload(entry, "big.bin", new byte[MIB + 1]);
        assertEquals(400, tooLarge.statusCode(), "within the body limit, refused by the vault");
        assertTrue(text(tooLarge).contains("1 MiB"), text(tooLarge));
        HttpResponse<byte[]> beyond = send("POST", "/api/entries/" + entry + "/attachments", "application/octet-stream",
                new byte[ApiHandler.MAX_UPLOAD_BYTES + 1]);
        assertEquals(413, beyond.statusCode());
        assertEquals(415, send("POST", "/api/entries/" + entry + "/attachments", "application/json",
                SecretFrameTest.frame("a".getBytes(UTF_8), new byte[1])).statusCode());
        assertEquals(400, send("POST", "/api/entries/" + entry + "/attachments", "application/octet-stream",
                SecretFrameTest.frame("a".getBytes(UTF_8))).statusCode(), "a frame of two fields");

        assertEquals(201, upload(entry, "medium.bin", new byte[70_000]).statusCode());
        HttpResponse<byte[]> elsewhere = send("POST", "/api/entries/kinds", "application/octet-stream", frame(
                "{\"kind\":\"note\",\"title\":\"" + "x".repeat(70_000) + "\"}"));
        assertEquals(413, elsewhere.statusCode(), "the general limit is unchanged");
        assertEquals(413, send("PUT", "/api/entries/" + entry + "/content", "application/json",
                ("{\"kind\":\"note\",\"title\":\"" + "x".repeat(70_000) + "\"}").getBytes(UTF_8)).statusCode());
    }

    @Test
    void theRulesOfTheNameAndTheLimitsAnswer400() throws Exception {
        String entry = note();
        assertEquals(400, upload(entry, "", new byte[1]).statusCode());
        assertEquals(400, upload(entry, "a/b", new byte[1]).statusCode());
        assertEquals(400, upload(entry, "evil‮txt.exe", new byte[1]).statusCode());
        for (int i = 0; i < 10; i++) {
            assertEquals(201, upload(entry, "f" + i, new byte[0]).statusCode());
        }
        HttpResponse<byte[]> eleventh = upload(entry, "f10", new byte[0]);
        assertEquals(400, eleventh.statusCode());
        assertTrue(text(eleventh).contains("10 attachments"), text(eleventh));
        assertEquals(404, upload(java.util.UUID.randomUUID().toString(), "a", new byte[1]).statusCode());
    }

    /**
     * The checks that need no content refuse an upload before its body is read: the server then answers with
     * {@code Connection: close} (Http.endRequestBody: the unread body is not drained). A refusal that needs the
     * content (a duplicate name) comes after the body was read, on a connection that stays open.
     */
    @Test
    void anUploadRefusedByItsEntryOrItsLengthIsNotRead() throws Exception {
        String entry = note();
        for (int i = 0; i < 10; i++) {
            assertEquals(201, upload(entry, "f" + i, new byte[0]).statusCode());
        }
        HttpResponse<byte[]> eleventh = upload(entry, "f10", new byte[MIB]);
        assertEquals(400, eleventh.statusCode());
        assertTrue(text(eleventh).contains("10 attachments"), text(eleventh));
        assertEquals("close", eleventh.headers().firstValue("Connection").orElse(""), "the 1 MiB body was not read");

        HttpResponse<byte[]> missing = upload(java.util.UUID.randomUUID().toString(), "a", new byte[MIB]);
        assertEquals(404, missing.statusCode());
        assertEquals("close", missing.headers().firstValue("Connection").orElse(""));

        String fresh = note();
        assertEquals(201, upload(fresh, "same", new byte[1]).statusCode());
        HttpResponse<byte[]> duplicate = upload(fresh, "same", new byte[1000]);
        assertEquals(400, duplicate.statusCode());
        assertTrue(duplicate.headers().firstValue("Connection").isEmpty(), "read, then refused by the full checks");
    }

    @Test
    void aDamagedAttachmentAnswers422AndNothingOfIt() throws Exception {
        String entry = note();
        String id = read(upload(entry, "a.bin", content(40_000))).get("id").asText();
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + dir.resolve("vault.db"));
             PreparedStatement select = connection.prepareStatement("SELECT record FROM chunks WHERE id = ?");
             ResultSet row = query(select, id + ":0002");
             PreparedStatement update = connection.prepareStatement("UPDATE chunks SET record = ? WHERE id = ?")) {
            assertTrue(row.next());
            byte[] record = row.getBytes(1);
            record[record.length - 1] ^= 1;
            update.setBytes(1, record);
            update.setString(2, id + ":0002");
            assertEquals(1, update.executeUpdate());
        }
        HttpResponse<byte[]> download = send("POST", "/api/entries/" + entry + "/attachments/" + id + "/content", null, null);
        assertEquals(422, download.statusCode());
        assertEquals("ATTACHMENT_DAMAGED", read(download).get("reason").asText());
        assertEquals("application/json; charset=utf-8", download.headers().firstValue("Content-Type").orElseThrow());
        assertTrue(download.headers().firstValue("Content-Disposition").isEmpty());
        assertEquals(200, send("GET", "/api/entries", null, null).statusCode(), "the vault stays usable");
    }

    @Test
    void theHeapCheckRefusesTransfersWithMemoryLow() throws Exception {
        String entry = note();
        String id = read(upload(entry, "a.bin", new byte[1000])).get("id").asText();
        HeapCheck.setForTest(() -> 79, () -> 100);
        HttpResponse<byte[]> refused = upload(entry, "b.bin", new byte[1000]);
        assertEquals(409, refused.statusCode());
        assertEquals("MEMORY_LOW", read(refused).get("reason").asText());
        HttpResponse<byte[]> download = send("POST", "/api/entries/" + entry + "/attachments/" + id + "/content", null, null);
        assertEquals(409, download.statusCode());
        assertEquals("MEMORY_LOW", read(download).get("reason").asText());
        HeapCheck.resetForTest();
        assertEquals(1, read(send("GET", "/api/entries/" + entry + "/attachments", null, null)).size());
    }

    @Test
    void withoutTheTokenNothingIsReadOrAnswered() throws Exception {
        String entry = note();
        HttpResponse<byte[]> anonymous = client.send(HttpRequest.newBuilder(URI.create(base + "/api/entries/" + entry
                        + "/attachments")).header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(SecretFrameTest.frame("a".getBytes(UTF_8), new byte[1])))
                .build(), HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(403, anonymous.statusCode());
        HttpResponse<byte[]> otherOrigin = client.send(HttpRequest.newBuilder(URI.create(base + "/api/entries/" + entry
                        + "/attachments")).header("Authorization", "Bearer " + token).header("Origin", "http://evil.example")
                .GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(403, otherOrigin.statusCode());
        send("POST", "/api/lock", null, null);
        assertEquals(423, send("GET", "/api/entries/" + entry + "/attachments", null, null).statusCode());
    }

    @Test
    void theNameForSavingCarriesNoFormatCharacterAndIsEncodedAsRfc6266Says() {
        assertEquals("attachment; filename=\"a_b.txt\"; filename*=UTF-8''a_b.txt", ApiHandler.contentDisposition("a_b.txt"));
        assertEquals("attachment; filename=\"__x;'\"; filename*=UTF-8''%22%5Cx%3B%27", ApiHandler.contentDisposition("\"\\x;'"));
        assertEquals("attachment; filename=\"_.txt\"; filename*=UTF-8''%F0%9F%98%80.txt", ApiHandler.contentDisposition("😀.txt"));
    }

    private static ResultSet query(PreparedStatement statement, String id) throws java.sql.SQLException {
        statement.setString(1, id);
        return statement.executeQuery();
    }
}
