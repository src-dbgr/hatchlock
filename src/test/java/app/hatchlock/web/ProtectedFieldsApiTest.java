package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.TestVaults;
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
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Hidden and TOTP values over HTTP beyond the ordinary case (docs/API.md, "Entry kinds and fields"): the re-prompt
 * flag with {@code POST /api/reprompt}; values of entries in the trash, of entries written by a newer version and
 * damaged TOTP values answer as documented, never {@code 500}; fields of a later kind without their value.
 */
class ProtectedFieldsApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private static final java.util.function.BooleanSupplier NO_BUDGET = () -> false;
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

    private UUID card;
    private UUID login;
    private UUID number;
    private UUID code;
    private UUID trashed;
    private UUID trashedCode;
    private UUID scan;
    private UUID later;
    private UUID laterCode;
    private UUID laterField;
    private UUID damaged;
    private UUID badDigits;
    private UUID tooLong;
    private UUID notText;

    @BeforeEach
    void start() throws Exception {
        FastTestKdf kdf = new FastTestKdf();
        try (SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), kdf, new SecureRandom());
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            EntryDetails created = vault.createEntry(new EntryContent("card", "Visa", "", List.of(), "", List.of(), false,
                    null, true), List.of(FieldDraft.hidden("Number", "card.number", "4111111111114242".toCharArray()),
                    FieldDraft.totp("Code", "", KEY.toCharArray())));
            card = created.id();
            number = created.fields().getFirst().id();
            code = created.fields().get(1).id();
            scan = vault.attach(card, "scan.txt", "scan 4111".getBytes(UTF_8)).id();
            login = vault.add(new app.hatchlock.vault.EntryDraft("bank.example", "jane", "", ""),
                    app.hatchlock.password.PasswordPolicy.DEFAULT).id();
            vault.rotate(login, app.hatchlock.password.PasswordPolicy.DEFAULT);
            vault.editEntry(login, EntryContent.of(vault.details(login)).withReprompt(true));

            EntryDetails old = vault.createEntry(EntryContent.titled("other", "Old"), List.of(FieldDraft.totp("Code", "",
                    KEY.toCharArray())));
            trashed = old.id();
            trashedCode = old.fields().getFirst().id();
            vault.moveToTrash(trashed);

            laterCode = UUID.randomUUID();
            laterField = UUID.randomUUID();
            UUID laterSecret = UUID.randomUUID();
            UUID passkeySecret = UUID.randomUUID();
            later = TestVaults.insertRawEntry(vault, "recipe", "Later", "[{\"id\":\"" + laterCode + "\",\"kind\":\"totp\","
                    + "\"label\":\"Code\",\"role\":\"\",\"secret\":\"" + laterSecret + "\",\"ext\":{},\"crit\":[]},{\"id\":\""
                    + laterField + "\",\"kind\":\"passkey\",\"label\":\"Key\",\"role\":\"\",\"value\":\"public part\",\"secret\":\""
                    + passkeySecret + "\",\"ext\":{},\"crit\":[]}]", Map.of(
                    laterSecret, ("otpauth://totp/?secret=" + KEY).getBytes(UTF_8), passkeySecret, "private".getBytes(UTF_8)));

            badDigits = UUID.randomUUID();
            tooLong = UUID.randomUUID();
            notText = UUID.randomUUID();
            UUID s1 = UUID.randomUUID();
            UUID s2 = UUID.randomUUID();
            UUID s3 = UUID.randomUUID();
            damaged = TestVaults.insertRawEntry(vault, "other", "Damaged", "[" + totp(badDigits, "Digits", s1) + ","
                    + totp(tooLong, "Long", s2) + "," + totp(notText, "Bytes", s3) + "]", Map.of(
                    s1, ("otpauth://totp/?secret=" + KEY + "&digits=10").getBytes(UTF_8),
                    s2, ("otpauth://totp/?secret=" + KEY + "&x=" + "a".repeat(2100)).getBytes(UTF_8),
                    s3, new byte[]{'o', 't', 'p', (byte) 0xff, (byte) 0xfe}));
        }
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", kdf, new SecureRandom());
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vaults.unlockVault(master);
        }
        server = WebServer.start(vaults, new SecureRandom(), 60, "/web-test", null, NO_BUDGET, nanos::get, millis::get);
        base = "http://127.0.0.1:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
    }

    private static String totp(UUID id, String label, UUID secret) {
        return "{\"id\":\"" + id + "\",\"kind\":\"totp\",\"label\":\"" + label + "\",\"role\":\"\",\"secret\":\"" + secret
                + "\",\"ext\":{},\"crit\":[]}";
    }

    @AfterEach
    void stop() {
        server.close();
        vaults.close();
    }

    private HttpResponse<String> send(String method, String path, String contentType, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (contentType != null) {
            request.header("Content-Type", contentType);
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> value(UUID entry, UUID field) throws Exception {
        return send("POST", "/api/entries/" + entry + "/fields/" + field + "/value", null, null);
    }

    private HttpResponse<String> code(UUID entry, UUID field) throws Exception {
        return send("GET", "/api/entries/" + entry + "/fields/" + field + "/code", null, null);
    }

    private HttpResponse<String> content(UUID entry, String json) throws Exception {
        return send("PUT", "/api/entries/" + entry + "/content", "application/json", json.getBytes(UTF_8));
    }

    private HttpResponse<String> reEntry(String master) throws Exception {
        return send("POST", "/api/reprompt", "application/octet-stream",
                SecretFrameTest.frame(new byte[]{1}, new byte[0], master.getBytes(UTF_8)));
    }

    private static JsonNode read(HttpResponse<String> response) throws IOException {
        return JSON.readTree(response.body());
    }

    private static void assertReEntryRequired(HttpResponse<String> response) throws IOException {
        assertEquals(400, response.statusCode(), response.body());
        assertEquals("RE_ENTRY_REQUIRED", read(response).get("reason").asText());
        assertFalse(response.body().contains("4111111111114242"), response.body());
    }

    @Test
    void aReEntryOpensTheEntriesWithTheRePromptFlag() throws Exception {
        assertTrue(read(send("GET", "/api/entries/" + card, null, null)).get("reprompt").asBoolean());
        assertReEntryRequired(value(card, number));
        assertReEntryRequired(value(card, code));
        assertReEntryRequired(code(card, code));
        assertReEntryRequired(send("POST", "/api/entries/" + login + "/password", null, null));
        assertReEntryRequired(send("POST", "/api/entries/" + login + "/password?history=0", null, null));
        assertReEntryRequired(content(card, "{\"kind\":\"card\",\"title\":\"Visa\",\"reprompt\":false}"));
        assertReEntryRequired(content(card, "{\"kind\":\"other\",\"title\":\"Visa\"}"));
        assertReEntryRequired(send("POST", "/api/entries/" + card + "/attachments/" + scan + "/content", null, null));
        HttpResponse<String> renamed = content(card, "{\"kind\":\"card\",\"title\":\"Visa gold\"}");
        assertEquals(200, renamed.statusCode(), renamed.body());
        assertTrue(read(renamed).get("reprompt").asBoolean(), "absent: kept");

        HttpResponse<String> wrong = reEntry("not the master passphrase");
        assertEquals(401, wrong.statusCode());
        assertEquals("WRONG_MASTER", read(wrong).get("reason").asText());
        assertReEntryRequired(value(card, number));

        HttpResponse<String> opened = reEntry(MASTER);
        assertEquals(200, opened.statusCode(), opened.body());
        assertEquals(java.time.Instant.parse(read(opened).get("openUntil").asText()).getEpochSecond(),
                vaults.repromptOpenUntil().orElseThrow().getEpochSecond());
        assertEquals("4111111111114242", value(card, number).body());
        assertEquals(200, code(card, code).statusCode());
        assertEquals("scan 4111", send("POST", "/api/entries/" + card + "/attachments/" + scan + "/content", null, null).body());
        assertEquals(32, send("POST", "/api/entries/" + login + "/password", null, null).body().length());
        assertEquals(200, send("POST", "/api/entries/" + login + "/password?history=0", null, null).statusCode());
        HttpResponse<String> cleared = content(card, "{\"kind\":\"card\",\"title\":\"Visa\",\"reprompt\":false}");
        assertEquals(200, cleared.statusCode(), cleared.body());
        assertFalse(read(cleared).get("reprompt").asBoolean());
        HttpResponse<String> set = content(card, "{\"kind\":\"card\",\"title\":\"Visa\",\"reprompt\":true}");
        assertTrue(read(set).get("reprompt").asBoolean());

        send("POST", "/api/lock", null, null);
        assertEquals(423, reEntry(MASTER).statusCode());
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vaults.unlockVault(master);
        }
        assertReEntryRequired(value(card, number)); // the lock ended the window
    }

    @Test
    void anExportOpensTheFlaggedEntriesAndLeavesOutOnlyADamagedValue() throws Exception {
        HttpResponse<String> export = send("POST", "/api/export/csv", "application/octet-stream",
                SecretFrameTest.frame(new byte[]{1}, new byte[0], MASTER.getBytes(UTF_8)));
        assertEquals(200, export.statusCode(), export.body());
        assertTrue(export.body().contains("4111111111114242"), "the export's re-entry opens them");
        // the damaged TOTP value that is no text is left out and named; everything else is exported
        String skipped = export.headers().firstValue("X-Export-Skipped").orElseThrow();
        assertEquals(List.of("Damaged: Bytes"), List.of(JSON.readValue(java.net.URLDecoder.decode(skipped, UTF_8),
                String[].class)));
        assertTrue(export.body().contains("digits=10"), "the other values of the damaged entry");
        assertEquals("4", export.headers().firstValue("X-Export-Entries").orElseThrow());
    }

    @Test
    void aNewEntryMayAskForTheFlagWithoutAReEntry() throws Exception {
        HttpResponse<String> created = send("POST", "/api/entries/kinds", "application/octet-stream", SecretFrameTest.frame(
                ("{\"kind\":\"note\",\"title\":\"Diary\",\"reprompt\":true,\"fields\":[{\"kind\":\"hidden\",\"label\":"
                        + "\"Body\",\"role\":\"note.body\"}]}").getBytes(UTF_8), "dear diary".getBytes(UTF_8)));
        assertEquals(201, created.statusCode(), created.body());
        assertTrue(read(created).get("reprompt").asBoolean());
        assertReEntryRequired(value(UUID.fromString(read(created).get("id").asText()),
                UUID.fromString(read(created).get("fields").get(0).get("id").asText())));
    }

    @Test
    void valuesOfEntriesInTheTrashAndOfEntriesOfANewerVersionCanBeRead() throws Exception {
        // the trash keeps everything and a read-only entry is shown and copied (section 12, rule 3)
        assertEquals(200, code(trashed, trashedCode).statusCode());
        assertTrue(value(trashed, trashedCode).body().startsWith("otpauth://totp/"));
        assertEquals(200, code(later, laterCode).statusCode());
        assertEquals(200, value(later, laterCode).statusCode());

        JsonNode details = read(send("GET", "/api/entries/" + later, null, null));
        assertTrue(details.get("readOnly").asBoolean());
        JsonNode passkey = details.get("fields").get(1);
        assertFalse(passkey.get("known").asBoolean());
        assertTrue(passkey.get("value").isNull(), "a field of a later kind is shown without its value");
        assertFalse(details.toString().contains("public part"), details.toString());
        assertEquals(400, value(later, laterField).statusCode(), "nor opened on request");
        assertEquals(400, code(later, laterField).statusCode());
        // but nothing of the entry is changed
        assertEquals(409, content(later, "{\"kind\":\"other\",\"title\":\"x\"}").statusCode());
        assertEquals(409, send("DELETE", "/api/entries/" + later + "/fields/" + laterField, null, null).statusCode());
        assertEquals(409, send("POST", "/api/entries/" + later + "/trash", null, null).statusCode(), "nor moved to the trash");
        assertEquals(409, send("POST", "/api/entries/" + later + "/restore", null, null).statusCode());
        assertEquals(409, send("POST", "/api/entries/" + trashed + "/trash", null, null).statusCode(), "in the trash already");
    }

    @Test
    void aDamagedOneTimeCodeIsAnErrorForItsFieldOnly() throws Exception {
        for (UUID field : List.of(badDigits, tooLong, notText)) {
            HttpResponse<String> response = code(damaged, field);
            assertEquals(409, response.statusCode(), response.body());
            assertFalse(response.body().contains(KEY), response.body());
        }
        assertEquals(200, value(damaged, badDigits).statusCode(), "the stored URI can still be shown");
        assertEquals(409, value(damaged, tooLong).statusCode());
        assertEquals(409, value(damaged, notText).statusCode());
        assertEquals(200, send("GET", "/api/entries", null, null).statusCode(), "the vault stays usable");
        assertEquals(200, code(trashed, trashedCode).statusCode());
    }
}
