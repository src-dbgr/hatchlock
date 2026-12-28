package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.message.Code;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Every message the web app shows from the server comes with a code of {@link Code} and the values it names
 * (docs/API.md, "Message codes"), next to the English text: errors of each kind of endpoint, the warnings and
 * the "not taken over" lines of an import, the warnings of a complete export, the read-only reason.
 */
class MessageCodesApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String M = "\u0001";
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
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
    }

    @AfterEach
    void stop() {
        server.close();
        vaults.close();
    }

    private void create() throws Exception {
        HttpResponse<byte[]> offer = send("POST", "/api/slots/recovery/new", null, null);
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = new String(offer.body(), UTF_8).substring("spmr1:".length()).split("-");
        HttpResponse<byte[]> created = raw("/api/vault", frame("", MASTER,
                groups[Integer.parseInt(numbers[0]) - 1], groups[Integer.parseInt(numbers[1]) - 1]));
        assertEquals(204, created.statusCode(), text(created));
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

    private HttpResponse<byte[]> json(String method, String path, String body) throws Exception {
        return send(method, path, "application/json", body.getBytes(UTF_8));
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

    /** An error with its status, a code of {@link Code}, and the English message; returns the body. */
    private static JsonNode error(HttpResponse<byte[]> response, int status, Code code) throws Exception {
        assertEquals(status, response.statusCode(), text(response));
        JsonNode body = read(response);
        assertEquals(code.name(), body.path("reason").asText(), text(response));
        assertFalse(body.path("error").asText().isBlank(), "the English message stays: " + text(response));
        return body;
    }

    private String createCard() throws Exception {
        HttpResponse<byte[]> created = raw("/api/entries/kinds", frame("{\"kind\":\"card\",\"title\":\"Visa\",\"urls\":[],"
                + "\"notes\":\"\",\"tags\":[],\"fields\":[]}"));
        assertEquals(201, created.statusCode(), text(created));
        return read(created).get("id").asText();
    }

    @Test
    void theStateErrorsHaveCodes() throws Exception {
        error(send("GET", "/api/entries", null, null), 409, Code.NO_VAULT);
        create();
        error(send("GET", "/api/nothing-here", null, null), 404, Code.NOT_FOUND);
        error(send("POST", "/api/vault", "application/octet-stream", frame("", MASTER, "a", "b")), 409,
                Code.VAULT_ALREADY_CREATED);
        error(send("POST", "/api/entries/kinds", "application/json", "{}".getBytes(UTF_8)), 415,
                Code.UNSUPPORTED_MEDIA_TYPE);
        error(raw("/api/entries/kinds", new byte[] {1, 2}), 400, Code.MALFORMED_REQUEST);
        error(send("GET", "/api/entries/" + java.util.UUID.randomUUID(), null, null), 404, Code.ENTRY_NOT_FOUND);
        assertEquals(204, send("POST", "/api/lock", null, null).statusCode());
        error(send("GET", "/api/entries", null, null), 423, Code.VAULT_LOCKED);
    }

    @Test
    void validationErrorsNameTheirValues() throws Exception {
        create();
        JsonNode weak = error(json("POST", "/api/policy", "{\"length\":8,\"classes\":\"l\"}"), 400, Code.POLICY_TOO_WEAK);
        assertTrue(weak.path("bits").isInt(), weak.toString());
        JsonNode length = error(json("POST", "/api/policy", "{\"length\":2000,\"classes\":\"luds\"}"), 400, Code.POLICY_LENGTH);
        assertEquals(2000, length.path("length").asInt());
        assertTrue(length.path("max").asInt() < 2000);
        error(json("POST", "/api/policy", "{\"length\":20}"), 400, Code.VALUE_REQUIRED);
        assertEquals("characterClasses", read(json("POST", "/api/policy", "{\"length\":20}")).path("what").asText());

        JsonNode title = error(raw("/api/entries/kinds", frame("{\"kind\":\"card\",\"title\":\" \",\"fields\":[]}")), 400,
                Code.TEXT_LENGTH);
        assertEquals("title", title.path("what").asText());
        assertEquals(1, title.path("min").asInt());
        JsonNode kind = error(raw("/api/entries/kinds", frame("{\"kind\":\"spaceship\",\"title\":\"x\",\"fields\":[]}")), 400,
                Code.UNKNOWN_KIND);
        assertEquals("spaceship", kind.path("kind").asText());

        String card = createCard();
        JsonNode otp = error(raw("/api/entries/" + card + "/fields", frame("{\"kind\":\"totp\",\"label\":\"Code\"}", "ABC")), 400,
                Code.OTP_KEY_LENGTH);
        assertEquals(3, otp.path("length").asInt());
        assertTrue(otp.path("min").isInt() && otp.path("max").isInt(), otp.toString());
        JsonNode hotp = error(raw("/api/entries/" + card + "/fields", frame("{\"kind\":\"totp\",\"label\":\"Code\"}",
                "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")), 400, Code.OTP_HOTP);
        assertEquals(Code.OTP_HOTP.name(), hotp.path("reason").asText());

        JsonNode tag = error(json("POST", "/api/tags/rename", "{\"from\":\"work\",\"to\":\"" + "x".repeat(60) + "\"}"), 400,
                Code.TAG_TOO_LONG);
        assertEquals(50, tag.path("max").asInt());
        assertEquals("newName", read(json("POST", "/api/tags/rename", "{\"from\":\"work\",\"to\":\" \"}")).path("what").asText());
    }

    @Test
    void theExportPassphraseAndTheReEntryHaveCodes() throws Exception {
        create();
        JsonNode missing = error(raw("/api/export/age", frame(M, "", MASTER, "")), 400, Code.VALUE_REQUIRED);
        assertEquals("exportPassphrase", missing.path("what").asText());
        JsonNode shortOne = error(raw("/api/export/age", frame(M, "", MASTER, "short")), 400, Code.EXPORT_PASSPHRASE_TOO_SHORT);
        assertTrue(shortOne.path("min").asInt() > 5);
        error(raw("/api/export/json", frame(M, "", MASTER + "x")), 401, Code.WRONG_MASTER);
        error(raw("/api/export/json", frame("\u0002", "", MASTER)), 400, Code.MALFORMED_REQUEST); // no assertion
        error(raw("/api/export/json", frame("\u0003", "", MASTER)), 400, Code.MALFORMED_REQUEST); // no such kind
        JsonNode master = error(raw("/api/export/json", frame(M, "", "")), 400, Code.VALUE_REQUIRED);
        assertEquals("master", master.path("what").asText());
    }

    @Test
    void theRecoveryCodeErrorsNameTheGroups() throws Exception {
        HttpResponse<byte[]> offer = send("POST", "/api/slots/recovery/new", null, null);
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = new String(offer.body(), UTF_8).substring("spmr1:".length()).split("-");
        String first = groups[Integer.parseInt(numbers[0]) - 1];
        String wrongSecond = groups[Integer.parseInt(numbers[1]) - 1].equals("00000") ? "11111" : "00000";
        JsonNode confirmation = error(raw("/api/vault", frame("", MASTER, first, wrongSecond)), 400,
                Code.RECOVERY_CODE_CONFIRMATION);
        assertEquals("[" + numbers[1] + "]", confirmation.path("groups").toString());
        JsonNode both = error(raw("/api/vault", frame("", MASTER, wrongSecond, wrongSecond)), 400,
                Code.RECOVERY_CODE_CONFIRMATION);
        assertEquals(2, both.path("groups").size(), both.toString());

        HttpResponse<byte[]> created = raw("/api/vault", frame("", MASTER, first, groups[Integer.parseInt(numbers[1]) - 1]));
        assertEquals(204, created.statusCode(), text(created));
        assertEquals(204, send("POST", "/api/lock", null, null).statusCode());
        JsonNode length = error(raw("/api/recover/start", frame("ABC")), 400, Code.RECOVERY_CODE_TYPO);
        assertEquals("LENGTH", length.path("problem").asText());
        assertEquals(3, length.path("length").asInt());
        JsonNode letter = error(raw("/api/recover/start", frame("00000-U")), 400, Code.RECOVERY_CODE_TYPO);
        assertEquals("CHARACTER", letter.path("problem").asText());
        assertEquals(2, letter.path("group").asInt());
        assertTrue(letter.path("letterU").asBoolean(), letter.toString());
        String typo = String.join("-", groups).replaceFirst("^.", groups[0].charAt(0) == '1' ? "2" : "1");
        JsonNode checksum = error(raw("/api/recover/start", frame(typo)), 400, Code.RECOVERY_CODE_TYPO);
        assertEquals("CHECKSUM", checksum.path("problem").asText());
    }

    @Test
    void theImportPreviewHasCodesForItsWarningsAndWhatItLeavesOut() throws Exception {
        create();
        String csv = "name,url,username,password,Security answer\nforum,https://f.example,me,pw-1,secret\nnone,,me,,\n";
        HttpResponse<byte[]> preview = raw("/api/import/csv?mode=preview", csv.getBytes(UTF_8));
        assertEquals(200, preview.statusCode(), text(preview));
        JsonNode body = read(preview);
        assertEquals("Line 3: skipped, no password", body.path("warnings").get(0).asText());
        JsonNode warning = body.path("warningDetails").get(0);
        assertEquals("ROW_NO_PASSWORD", warning.path("reason").asText());
        assertEquals(3, warning.path("data").path("line").asInt());
        assertEquals("Line 3: skipped, no password", warning.path("message").asText());
        List<String> lost = new ArrayList<>();
        body.path("notImported").forEach(n -> lost.add(n.path("reason").asText() + " " + n.path("data")));
        assertTrue(lost.contains("LOST_NO_PASSWORD {}"), lost.toString());
        assertTrue(lost.contains("LOST_COLUMN {\"column\":\"Security answer\"}"), lost.toString());
        assertFalse(text(preview).contains("secret"), "never a value of the file");

        error(raw("/api/import/csv?mode=preview", new byte[0]), 400, Code.CSV_EMPTY);
        JsonNode quote = error(raw("/api/import/csv?mode=preview", "name,password\n\"open,pw\n".getBytes(UTF_8)), 400,
                Code.CSV_INVALID);
        assertEquals("openQuote", quote.path("problem").asText());
        assertEquals(2, quote.path("line").asInt());
        error(raw("/api/import/csv?mode=preview", "a,b\n1,2\n".getBytes(UTF_8)), 400, Code.CSV_UNKNOWN_FORMAT);
        JsonNode jsonError = error(raw("/api/import/csv?mode=preview", "{\"items\":[],\"items\":[]}".getBytes(UTF_8)), 400,
                Code.JSON_INVALID);
        assertEquals("duplicateKey", jsonError.path("problem").asText());
        error(raw("/api/import/csv", csv.getBytes(UTF_8)), 400, Code.MALFORMED_REQUEST);
    }

    @Test
    void theJsonImportWarnsWithTheItem() throws Exception {
        create();
        String json = "{\"encrypted\":false,\"items\":[{\"type\":1,\"name\":\"Mail\",\"deletedDate\":\"2024-01-01T00:00:00Z\","
                + "\"login\":{\"username\":\"u\",\"password\":\"p\"}},{\"type\":99,\"name\":\"Odd\"}]}";
        HttpResponse<byte[]> preview = raw("/api/import/csv?mode=preview", json.getBytes(UTF_8));
        assertEquals(200, preview.statusCode(), text(preview));
        JsonNode details = read(preview).path("warningDetails");
        assertEquals("ITEM_IN_TRASH", details.get(0).path("reason").asText());
        assertEquals(1, details.get(0).path("data").path("item").asInt());
        assertEquals("Mail", details.get(0).path("data").path("title").asText());
        assertEquals(2, details.get(0).path("data").size());
        assertEquals("ITEM_UNKNOWN_TYPE", details.get(1).path("reason").asText());
        assertEquals(99, details.get(1).path("data").path("type").asInt());
    }

    @Test
    void theCompleteExportSendsItsWarningsWithCodes() throws Exception {
        create();
        HttpResponse<byte[]> created = raw("/api/entries/stored", frame("{\"site\":\"Long\",\"url\":\"\",\"username\":\"\","
                + "\"notes\":\"\"}", "漢".repeat(4096)));
        assertEquals(201, created.statusCode(), text(created));
        HttpResponse<byte[]> plain = raw("/api/export/json", frame(M, "", MASTER));
        assertEquals(200, plain.statusCode(), text(plain));
        JsonNode warnings = JSON.readTree(URLDecoder.decode(plain.headers().firstValue("X-Export-Warnings").orElseThrow(), UTF_8));
        JsonNode notices = JSON.readTree(URLDecoder.decode(plain.headers().firstValue("X-Export-Notices").orElseThrow(), UTF_8));
        assertEquals(1, warnings.size());
        assertEquals("EXPORT_VALUE_TOO_LONG", notices.get(0).path("reason").asText());
        assertEquals("password", notices.get(0).path("data").path("what").asText());
        assertEquals("Long", notices.get(0).path("data").path("title").asText());
        assertEquals(warnings.get(0).asText(), notices.get(0).path("message").asText());
    }

    @Test
    void thePasswordHealthNamesTheProblemOfTheFile() throws Exception {
        create();
        JsonNode missing = error(json("POST", "/api/health", "{\"breachFile\":\"" + dir.resolve("none.txt").toString()
                .replace("\\", "\\\\") + "\"}"), 400, Code.BREACH_FILE_INVALID);
        assertEquals("notAFile", missing.path("problem").asText());
        Path ntlm = Files.writeString(dir.resolve("pwned-passwords-ntlm-ordered-by-hash-v8.txt"), "0".repeat(32) + ":1\n");
        JsonNode wrong = error(json("POST", "/api/health", "{\"breachFile\":\"" + ntlm.toString().replace("\\", "\\\\")
                + "\"}"), 400, Code.BREACH_FILE_INVALID);
        assertEquals("ntlm", wrong.path("problem").asText());
        JsonNode required = error(json("POST", "/api/health", "{\"breachFile\":\" \"}"), 400, Code.VALUE_REQUIRED);
        assertEquals("breachFile", required.path("what").asText());
    }

    @Test
    void everyAgeReasonIsACode() {
        List<String> codes = Arrays.stream(Code.values()).map(Code::name).toList();
        for (app.hatchlock.age.AgeException.Reason reason : app.hatchlock.age.AgeException.Reason.values()) {
            assertTrue(codes.contains(reason.name()), reason.name());
        }
    }
}
