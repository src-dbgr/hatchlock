package app.hatchlock.web;

import app.hatchlock.vault.TestVaults;

import com.fasterxml.jackson.databind.JsonNode;
import app.hatchlock.vault.VaultService.State;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class WebServerTest {
    /**
     * The real memory budget probe reads the heap of the test JVM, which other suites (1 GiB
     * Argon2id runs) leave full until the next collection; a server stopped by it would answer
     * 503. Only the budget test itself uses a probe, its own.
     */
    private static final java.util.function.BooleanSupplier NO_BUDGET = () -> false;


    private static final String MASTER = "a long master passphrase";

    private final HttpClient client = HttpClient.newHttpClient();
    private InMemoryVault vault;
    private WebServer server;
    private String base;
    private String token;

    @BeforeEach
    void start() throws IOException {
        vault = new InMemoryVault();
        server = WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, NO_BUDGET);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + "#token=".length());
    }

    /** a real vault directory, if the test uses one ({@link #startRealVault}) */
    private app.hatchlock.vault.SwitchableVault realVaults;

    @AfterEach
    void stop() {
        server.close();
        if (realVaults != null) {
            realVaults.close();
        }
    }

    // ---- static files and headers ----

    @Test
    void servesTheFrontendWithStrictSecurityHeaders() throws Exception {
        HttpResponse<String> response = get("/", false);
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains("<title>test</title>"));
        var headers = response.headers();
        assertEquals("text/html; charset=utf-8", headers.firstValue("Content-Type").orElseThrow());
        assertTrue(headers.firstValue("Content-Security-Policy").orElseThrow().startsWith("default-src 'none'"));
        assertEquals("no-store", headers.firstValue("Cache-Control").orElseThrow());
        assertEquals("nosniff", headers.firstValue("X-Content-Type-Options").orElseThrow());
        assertEquals("no-referrer", headers.firstValue("Referrer-Policy").orElseThrow());
        assertTrue(headers.firstValue("Access-Control-Allow-Origin").isEmpty(), "never any CORS header");
        assertEquals(200, get("/app.js", false).statusCode());
    }

    @Test
    void pathTricksAndUnknownFilesAreNotServed() throws Exception {
        for (String path : new String[]{"/../pom.xml", "/%2e%2e/pom.xml", "/web-test/index.html", "/.hidden.js",
                "/app.exe", "/missing.js", "/app/hatchlock/Main.class"}) {
            assertEquals(404, rawRequest("GET " + path + " HTTP/1.1\r\nHost: localhost:" + server.port() + "\r\n\r\n"), path);
        }
    }

    // ---- request guard over real HTTP ----

    @Test
    void apiRequiresTheSessionToken() throws Exception {
        assertEquals(403, get("/api/state", false).statusCode());
        HttpResponse<String> wrong = client.send(HttpRequest.newBuilder(URI.create(base + "/api/state"))
                .header("Authorization", "Bearer " + "A".repeat(43)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(403, wrong.statusCode());
        assertEquals(200, get("/api/state", true).statusCode());
    }

    @Test
    void theVersionIsNamedByTheStateWithTheTokenAndByTheChallenge() throws Exception {
        String version = app.hatchlock.Version.current().orElseThrow(); // the build filters version.properties
        assertTrue(version.matches("\\d+\\.\\d+\\.\\d+.*"), version);
        assertEquals(version, json(get("/api/state", true)).get("version").asText());
        HttpResponse<String> rejected = get("/api/state", false);
        assertEquals(403, rejected.statusCode());
        assertFalse(rejected.body().contains(version), rejected.body());
        HttpResponse<String> instance = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/api/instance"))
                .header("X-Spm-Nonce", "n".repeat(43)).POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, instance.statusCode());
        // the challenge names the version (concept 6.4: any local user may learn it, as the vault name)
        assertEquals(version, json(instance).get("version").asText());
    }

    @Test
    void foreignHostOriginAndPreflightAreRejected() throws Exception {
        String auth = "Authorization: Bearer " + token + "\r\n";
        int port = server.port();
        assertEquals(403, rawRequest("GET /api/state HTTP/1.1\r\nHost: evil.example:" + port + "\r\n" + auth + "\r\n"), "DNS rebinding");
        assertEquals(403, rawRequest("GET / HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\n\r\n"), "only the exact host");
        assertEquals(403, rawRequest("GET /api/state HTTP/1.1\r\nHost: localhost:" + port + "\r\nOrigin: https://evil.example\r\n" + auth + "\r\n"));
        assertEquals(403, rawRequest("OPTIONS /api/state HTTP/1.1\r\nHost: localhost:" + port + "\r\nOrigin: https://evil.example\r\n\r\n"));
        assertEquals(200, rawRequest("GET /api/state HTTP/1.1\r\nHost: localhost:" + port + "\r\nOrigin: http://localhost:" + port + "\r\n" + auth + "\r\n"));
    }

    // ---- API behaviour ----

    @Test
    void fullLifeCycle() throws Exception {
        assertEquals("UNINITIALIZED", json(get("/api/state", true)).get("state").asText());
        assertEquals(409, get("/api/entries", true).statusCode(), "no vault yet is not 'locked'");
        assertEquals(409, unlock("/api/unlock", null, MASTER).statusCode());
        assertEquals(400, unlock("/api/vault", null, "too short").statusCode());

        assertEquals(204, unlock("/api/vault", null, MASTER).statusCode());
        assertEquals(409, unlock("/api/vault", null, MASTER).statusCode());
        assertEquals("UNLOCKED", json(get("/api/state", true)).get("state").asText());

        HttpResponse<String> created = postJson("/api/entries",
                "{\"site\":\"github.com\",\"url\":\"https://github.com/login\",\"username\":\"alice\",\"notes\":\"\",\"policy\":{\"length\":24,\"classes\":\"lud\"}}");
        assertEquals(201, created.statusCode());
        JsonNode entry = json(created);
        String id = entry.get("id").asText();
        assertEquals("github.com", entry.get("site").asText());
        assertEquals("lud", entry.get("policy").get("classes").asText());
        assertTrue(entry.get("token").asText().startsWith("spm1:"));
        assertFalse(created.body().contains("password\""), "an entry never contains a password");
        assertFalse(entry.has("movedNotes"), "no notes moved by an update of the format any more");

        HttpResponse<String> password = postRaw("/api/entries/" + id + "/password", "");
        assertEquals(200, password.statusCode());
        assertEquals("text/plain; charset=utf-8", password.headers().firstValue("Content-Type").orElseThrow());
        assertTrue(password.body().matches("[a-zA-Z0-9]{24}"), password.body());

        JsonNode rotated = json(postJson("/api/entries/" + id + "/rotate", "{\"policy\":{\"length\":32,\"classes\":\"luds\"}}"));
        assertEquals(1, rotated.get("historyCount").asInt());
        assertEquals(password.body(), postRaw("/api/entries/" + id + "/password?history=0", "").body());
        HttpResponse<String> noHistory = postRaw("/api/entries/" + id + "/password?history=3", "");
        assertEquals(404, noHistory.statusCode());
        assertTrue(noHistory.body().contains("No such previous password"));
        assertEquals(400, postRaw("/api/entries/" + id + "/password?history=x", "").statusCode());

        JsonNode updated = json(send("PUT", "/api/entries/" + id, "{\"site\":\"GitHub\",\"url\":\"\",\"username\":\"alice\",\"notes\":\"work\"}"));
        assertEquals("GitHub", updated.get("site").asText());
        assertEquals(1, json(get("/api/entries", true)).size());

        assertEquals(204, postRaw("/api/lock", "").statusCode());
        assertEquals(423, get("/api/entries", true).statusCode());
        assertEquals(423, postRaw("/api/entries/" + id + "/password", "").statusCode());
        assertEquals(401, unlock("/api/unlock", null, MASTER + "x").statusCode());
        assertEquals(204, unlock("/api/unlock", null, MASTER).statusCode());

        assertEquals(204, send("DELETE", "/api/entries/" + id, null).statusCode());
        assertEquals(404, postRaw("/api/entries/" + id + "/password", "").statusCode());
        assertEquals(404, postRaw("/api/entries/not-a-uuid/password", "").statusCode());
    }

    @Test
    void importValidatesTheToken() throws Exception {
        unlock("/api/vault", null, MASTER);
        assertEquals(400, postJson("/api/entries/import", "{\"site\":\"x\",\"url\":\"\",\"username\":\"\",\"notes\":\"\",\"token\":\"spm1:broken\"}").statusCode());
        String validToken = json(postJson("/api/entries", "{\"site\":\"a\",\"url\":\"\",\"username\":\"\",\"notes\":\"\",\"policy\":{\"length\":20,\"classes\":\"luds\"}}"))
                .get("token").asText();
        assertEquals(201, postJson("/api/entries/import", "{\"site\":\"b\",\"url\":\"\",\"username\":\"\",\"notes\":\"\",\"token\":\"" + validToken + "\"}").statusCode());
    }

    @Test
    void invalidInputIsRejectedWithA400() throws Exception {
        unlock("/api/vault", null, MASTER);
        assertEquals(400, postJson("/api/entries", "{\"site\":\"\",\"policy\":{\"length\":20,\"classes\":\"luds\"}}").statusCode(), "site required");
        assertEquals(400, postJson("/api/entries", "{\"site\":\"x\",\"policy\":{\"length\":4,\"classes\":\"luds\"}}").statusCode(), "too short");
        assertEquals(400, postJson("/api/entries", "{\"site\":\"x\",\"policy\":{\"length\":20,\"classes\":\"q\"}}").statusCode(), "unknown class");
        HttpResponse<String> literalNull = postJson("/api/entries", "null");
        assertEquals(400, literalNull.statusCode(), "the JSON literal null");
        assertTrue(literalNull.body().contains("Invalid request body"), literalNull.body());
        assertEquals(400, postJson("/api/entries", "{\"site\":\"x\",\"evil\":1,\"policy\":{\"length\":20,\"classes\":\"l\"}}").statusCode(), "unknown field");
        assertEquals(400, postJson("/api/entries", "not json").statusCode());
        assertEquals(413, postJson("/api/entries", "{\"site\":\"" + "x".repeat(70_000) + "\"}").statusCode());
        assertEquals(400, postRaw("/api/unlock", new byte[]{0, 0, (byte) 0xC3}).statusCode(), "invalid UTF-8");
        assertEquals(404, get("/api/nope", true).statusCode());
    }

    @Test
    void anAnswerBeforeTheWholeBodyClosesTheConnection() throws Exception {
        unlock("/api/vault", null, MASTER);
        byte[] oversize = frame(FIELDS, "x".repeat(70_000));
        try (Socket socket = new Socket("127.0.0.1", server.port())) {
            socket.setSoTimeout(5_000);
            OutputStream out = socket.getOutputStream();
            out.write(("POST /api/entries/stored HTTP/1.1\r\nHost: localhost:" + server.port()
                    + "\r\nAuthorization: Bearer " + token + "\r\nContent-Type: application/octet-stream\r\n"
                    + "Content-Length: " + oversize.length + "\r\n\r\n").getBytes(US_ASCII));
            out.write(oversize);
            out.flush();
            // the server closes the connection after the answer, so this read ends
            String response = new String(socket.getInputStream().readAllBytes(), US_ASCII);
            assertTrue(response.startsWith("HTTP/1.1 413"), response);
            assertTrue(response.toLowerCase(java.util.Locale.ROOT).contains("\r\nconnection: close\r\n"), response);
        }
        // the next request goes over a fresh connection
        assertEquals(200, get("/api/state", true).statusCode());

        // over a keep-alive client: never "Connection reset" for the requests after an early answer
        for (int i = 0; i < 20; i++) {
            HttpResponse<String> tooLarge = postRaw("/api/entries/stored", oversize);
            assertEquals(413, tooLarge.statusCode());
            assertEquals("close", tooLarge.headers().firstValue("Connection").orElse(""));
            HttpResponse<String> wrongType = postJson("/api/entries/stored", FIELDS);
            assertEquals(415, wrongType.statusCode());
            assertEquals("close", wrongType.headers().firstValue("Connection").orElse(""));
            assertEquals(200, get("/api/entries", true).statusCode());
        }
        assertTrue(get("/api/entries", true).headers().firstValue("Connection").isEmpty(),
                "a request whose body was read keeps the connection");
        assertTrue(postJson("/api/entries", "{\"site\":\"a\",\"url\":\"\",\"username\":\"\",\"notes\":\"\","
                + "\"policy\":{\"length\":20,\"classes\":\"luds\"}}").headers().firstValue("Connection").isEmpty());
    }

    @Test
    void wrongContentTypeIsRejected() throws Exception {
        HttpResponse<String> jsonPassphrase = client.send(HttpRequest.newBuilder(URI.create(base + "/api/vault"))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(MASTER)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(415, jsonPassphrase.statusCode());
        assertEquals(State.UNINITIALIZED, vault.state());

        unlock("/api/vault", null, MASTER);
        HttpResponse<String> textEntry = client.send(HttpRequest.newBuilder(URI.create(base + "/api/entries"))
                .header("Authorization", "Bearer " + token).header("Content-Type", "text/plain")
                .POST(HttpRequest.BodyPublishers.ofString("{\"site\":\"x\",\"policy\":{\"length\":20,\"classes\":\"l\"}}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(415, textEntry.statusCode());
    }

    @Test
    void aSlowClientDoesNotBlockTheApp() throws Exception {
        try (Socket slow = new Socket("127.0.0.1", server.port())) {
            // request line, but the headers never end (slowloris)
            slow.getOutputStream().write("GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n".getBytes(US_ASCII));
            slow.getOutputStream().flush();
            HttpResponse<String> state = client.sendAsync(HttpRequest.newBuilder(URI.create(base + "/api/state"))
                    .header("Authorization", "Bearer " + token).build(), HttpResponse.BodyHandlers.ofString())
                    .get(3, TimeUnit.SECONDS);
            assertEquals(200, state.statusCode());
        }
    }

    @Test
    void keyFileProtectedVaultOverHttp() throws Exception {
        HttpResponse<String> generated = postRaw("/api/keyfile/new", "");
        assertEquals(200, generated.statusCode());
        String keyText = generated.body().strip();
        assertTrue(keyText.startsWith("spmk1:") && keyText.length() == 54, keyText);
        assertNotEquals(keyText, postRaw("/api/keyfile/new", "").body().strip(), "random every time");

        assertFalse(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        assertEquals(204, unlock("/api/vault", keyText, MASTER).statusCode());
        assertTrue(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        assertFalse(json(get("/api/state", true)).get("keyFile").get("preloaded").asBoolean());
        postRaw("/api/lock", "");

        HttpResponse<String> missing = unlock("/api/unlock", null, MASTER);
        assertEquals(400, missing.statusCode());
        assertEquals("KEY_FILE_REQUIRED", json(missing).get("reason").asText());
        String otherKey = postRaw("/api/keyfile/new", "").body();
        HttpResponse<String> wrongKey = unlock("/api/unlock", otherKey, MASTER);
        assertEquals(401, wrongKey.statusCode());
        assertEquals("WRONG_KEY_FILE", json(wrongKey).get("reason").asText());
        HttpResponse<String> wrongMaster = unlock("/api/unlock", keyText, MASTER + "x");
        assertEquals(401, wrongMaster.statusCode());
        assertEquals("WRONG_MASTER", json(wrongMaster).get("reason").asText());
        assertEquals(400, unlock("/api/unlock", "spmk1:broken", MASTER).statusCode());
        assertEquals(204, unlock("/api/unlock", keyText, MASTER).statusCode());

        // removing the key file: a new master slot without it; the re-entry brings the current key file
        assertReason(putMaster(keyText, MASTER + "x", NONE, "", MASTER), 401, "WRONG_MASTER");
        assertTrue(json(get("/api/state", true)).get("keyFile").get("required").asBoolean(), "unchanged");
        assertReason(putMaster("", MASTER, NONE, "", MASTER), 400, "KEY_FILE_REQUIRED");
        assertEquals(204, putMaster(keyText, MASTER, NONE, "", MASTER).statusCode());
        assertFalse(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        assertReason(putMaster("", MASTER, NONE, "", MASTER), 400, "SAME_MASTER");
        assertEquals(415, send("PUT", "/api/vault/master", "{}").statusCode());
        assertEquals(404, send("PUT", "/api/vault/keyfile", "{}").statusCode(), "replaced by PUT /api/vault/master");
        assertEquals(404, send("DELETE", "/api/vault/keyfile", "{}").statusCode());
        assertEquals(400, putRaw("/api/vault/master", frame(keyText)).statusCode(), "malformed");
        // turning it on: same master, the new key file
        assertReason(putMaster("", MASTER + "x", FILE, keyText, MASTER), 401, "WRONG_MASTER");
        assertFalse(json(get("/api/state", true)).get("keyFile").get("required").asBoolean(), "unchanged");
        assertEquals(204, putMaster("", MASTER, FILE, keyText, MASTER).statusCode());
        assertTrue(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        assertEquals(400, putMaster(keyText, MASTER, FILE, "not a key file", MASTER).statusCode());
        assertEquals(400, putMaster(keyText, MASTER, FILE, "", MASTER).statusCode(), "choice 1 without a key file");
        assertEquals(400, putMaster(keyText, MASTER, NONE, keyText, MASTER).statusCode(), "choice 0 with a key file");
        assertEquals(400, putMaster(keyText, MASTER, PRELOADED, "", MASTER).statusCode(), "not started with --keyfile");
        assertEquals(400, putMaster(keyText, MASTER, "\u0003", "", MASTER).statusCode(), "unknown choice");

        postRaw("/api/lock", "");
        assertEquals(423, putMaster(keyText, MASTER, NONE, "", MASTER).statusCode());
    }

    /** Kind 1 of a re-entry: the master passphrase (with the key file text before it). */
    private static final String M = "\u0001";
    /** Key file choices of a master slot spec: none, the one in the frame, the one given at start. */
    private static final String NONE = "\u0000";
    private static final String FILE = "\u0001";
    private static final String PRELOADED = "\u0002";

    /** PUT /api/vault/master: re-entry (master, its key file text) and the master slot spec (choice, key file text, new master). */
    private HttpResponse<String> putMaster(String keyText, String master, String choice, String newKeyText, String newMaster)
            throws Exception {
        return putRaw("/api/vault/master", frame(M, keyText, master, choice, newKeyText, newMaster));
    }

    @Test
    void preloadedKeyFileIsUsedWhenTheRequestHasNone(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path keyPath = dir.resolve("vault.key");
        try (app.hatchlock.crypto.KeyFile keyFile = app.hatchlock.crypto.KeyFile.generate(new SecureRandom())) {
            keyFile.write(keyPath);
        }
        server.close();
        server = WebServer.start(vault, new SecureRandom(), 600, "/web-test", keyPath, NO_BUDGET);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);

        assertTrue(json(get("/api/state", true)).get("keyFile").get("preloaded").asBoolean());
        assertEquals(204, unlock("/api/vault", null, MASTER).statusCode());
        assertTrue(vault.requiresKeyFile());
        postRaw("/api/lock", "");
        assertEquals(204, unlock("/api/unlock", null, MASTER).statusCode());
    }

    @Test
    void severalVaultsOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        server.close();
        try (app.hatchlock.vault.SwitchableVault vaults = new app.hatchlock.vault.SwitchableVault(
                new app.hatchlock.vault.VaultDirectory(dir), "vault", new app.hatchlock.FastTestKdf(), new SecureRandom())) {
            server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", null, NO_BUDGET);
            base = "http://localhost:" + server.port();
            token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);

            assertEquals("vault", json(get("/api/state", true)).get("vault").get("name").asText());
            assertEquals(204, unlock("/api/vault", null, MASTER).statusCode());

            assertEquals(204, postJson("/api/vaults", "{\"name\":\"work\"}").statusCode());
            JsonNode state = json(get("/api/state", true));
            assertEquals("work", state.get("vault").get("name").asText());
            assertEquals("UNINITIALIZED", state.get("state").asText());
            assertEquals(204, unlock("/api/vault", null, "a different master phrase").statusCode());

            JsonNode list = json(get("/api/vaults", true));
            assertEquals("work", list.get("current").asText());
            assertEquals(2, list.get("vaults").size());
            assertEquals(dir.toAbsolutePath().normalize().toString(), list.get("directory").asText());

            assertEquals(204, postJson("/api/vaults/open", "{\"name\":\"vault\"}").statusCode());
            assertEquals("LOCKED", json(get("/api/state", true)).get("state").asText());
            assertEquals(401, unlock("/api/unlock", null, "a different master phrase").statusCode());

            HttpResponse<String> missing = postJson("/api/vaults/open", "{\"name\":\"missing\"}");
            assertEquals(404, missing.statusCode());
            assertEquals("NO_SUCH_VAULT", json(missing).get("reason").asText());
            HttpResponse<String> exists = postJson("/api/vaults", "{\"name\":\"work\"}");
            assertEquals(409, exists.statusCode());
            assertEquals("VAULT_EXISTS", json(exists).get("reason").asText());
            assertEquals(400, postJson("/api/vaults/open", "{\"name\":\"../etc\"}").statusCode());

            try (app.hatchlock.vault.SqliteVault elsewhere = app.hatchlock.vault.SqliteVault.open(
                    dir.resolve("work.db"), new app.hatchlock.FastTestKdf(), new SecureRandom())) {
                assertNotNull(elsewhere);
                HttpResponse<String> inUse = postJson("/api/vaults/open", "{\"name\":\"work\"}");
                assertEquals(409, inUse.statusCode());
                assertEquals("VAULT_IN_USE", json(inUse).get("reason").asText());
                assertEquals("vault", json(get("/api/state", true)).get("vault").get("name").asText());
            }
            server.close();
        }
    }

    // ---- stored passwords, CSV import, master, vault management (real vault) ----

    /** Restarts the server on a real SwitchableVault/SqliteVault in {@code dir} (fast test KDF). */
    private app.hatchlock.vault.SwitchableVault startRealVault(Path dir, Path preloadedKeyFile) throws IOException {
        server.close();
        realVaults = new app.hatchlock.vault.SwitchableVault(new app.hatchlock.vault.VaultDirectory(dir), "vault",
                new app.hatchlock.FastTestKdf(), new SecureRandom());
        server = WebServer.start(realVaults, new SecureRandom(), 600, "/web-test", preloadedKeyFile, NO_BUDGET);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        return realVaults;
    }

    private static final String FIELDS = "{\"site\":\"shop.example\",\"url\":\"https://shop.example\",\"username\":\"alice\",\"notes\":\"\"}";

    /** A vault of format 7 with the generated entry github.com and the stored entry shop.example. */
    private static void realVault(Path file) {
        try (app.hatchlock.vault.SqliteVault vault = app.hatchlock.vault.SqliteVault.open(file, new app.hatchlock.FastTestKdf(),
                new SecureRandom(), true);
             app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            vault.add(new app.hatchlock.vault.EntryDraft("github.com", "", "octo", ""),
                    app.hatchlock.password.PasswordPolicy.DEFAULT);
            vault.addStored(new app.hatchlock.vault.EntryDraft("shop.example", "", "", ""), "stored password".toCharArray());
        }
    }

    @Test
    void aReadOnlyVaultCanBeReadAndExportedButNotChanged(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("posix"));
        Path folder = dir.resolve("stick"); // a folder that cannot be written: the vault opens read-only
        Path file = folder.resolve("vault.db");
        realVault(file);
        String before = app.hatchlock.vault.NewerFormats.sha256(file);
        java.nio.file.Files.setPosixFilePermissions(folder, java.nio.file.attribute.PosixFilePermissions.fromString("r-x------"));
        org.junit.jupiter.api.Assumptions.assumeFalse(java.nio.file.Files.isWritable(folder), "not running as root");
        try {
            readOnlyVaultOverHttp(folder, file, before);
        } finally {
            java.nio.file.Files.setPosixFilePermissions(folder, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
        }
    }

    private void readOnlyVaultOverHttp(Path folder, Path file, String before) throws Exception {
        startRealVault(folder, null);
        server.exportWorkFactor(10);
        JsonNode readOnly = json(get("/api/state", true)).get("readOnly");
        assertEquals("NOT_WRITABLE", readOnly.get("reason").asText(), "known before the unlock");
        assertEquals("{\"what\":\"folder\"}", readOnly.get("data").toString(), "the values of the message (docs/API.md)");
        assertFalse(readOnly.has("mayUpdate"));
        assertEquals(204, unlock("/api/unlock", null, MASTER).statusCode());
        JsonNode entries = json(get("/api/entries", true));
        assertEquals(2, entries.size());
        String id = entries.get(1).get("id").asText();
        assertEquals("stored password", postRaw("/api/entries/" + id + "/password", "").body());
        assertEquals(200, postForBytes("/api/export/age", frame(M, "", MASTER, EXPORT_PASSPHRASE)).statusCode());
        for (HttpResponse<String> refused : List.of(
                postJson("/api/entries", "{\"site\":\"x\",\"policy\":{\"length\":20,\"classes\":\"l\"}}"),
                postRaw("/api/entries/stored", frame(FIELDS, "pw")),
                send("DELETE", "/api/entries/" + id, ""),
                postRaw("/api/entries/" + id + "/trash", ""),
                postRaw("/api/entries/" + id + "/restore", ""),
                postJson("/api/entries/" + id + "/rotate", "{\"policy\":{\"length\":20,\"classes\":\"l\"}}"),
                putMaster("", MASTER, NONE, "", "a brand new master passphrase"))) {
            assertEquals(409, refused.statusCode(), refused.body());
            assertEquals("VAULT_READ_ONLY", json(refused).get("reason").asText());
            assertEquals("NOT_WRITABLE", json(refused).get("readOnly").asText(), "the reason, for the app's own text");
            assertEquals("folder", json(refused).get("what").asText());
            assertTrue(json(refused).get("error").asText().contains("read-only"));
        }
        server.close();
        realVaults.close();
        assertEquals(before, app.hatchlock.vault.NewerFormats.sha256(file), "byte-identical");
    }

    @Test
    void theBackupsOfTheVaultAreListedAndMovedToTheTrash(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        realVault(dir.resolve("vault.db"));
        startRealVault(dir, null);
        assertEquals(204, unlock("/api/unlock", null, MASTER).statusCode());
        assertEquals(404, postRaw("/api/vault/update", frame(M, "", MASTER, dir.resolve("elsewhere").toString())).statusCode(),
                "the retry of an update of the format is gone");
        // the copies that open with the master of their time, and moving them to the trash
        Path backup = Path.of(json(postJson("/api/vaults/backup", "{\"name\":\"vault\"}")).get("file").asText());
        Path second = Path.of(json(postJson("/api/vaults/backup", "{\"name\":\"vault\"}")).get("file").asText());
        JsonNode copies = json(get("/api/vault/backups", true)).get("files");
        assertEquals(2, copies.size(), copies.toString());
        assertTrue(copies.toString().contains(backup.getFileName().toString()));
        HttpResponse<String> notACopy = postJson("/api/vault/backups/trash", jsonFiles(dir.resolve("vault.db").toString()));
        assertEquals(400, notACopy.statusCode(), "only listed copies");
        assertEquals("NOT_A_COPY", json(notACopy).get("reason").asText());
        assertEquals(dir.resolve("vault.db").toString(), json(notACopy).get("file").asText());
        HttpResponse<String> none = postJson("/api/vault/backups/trash", "{\"files\":[]}");
        assertEquals(400, none.statusCode());
        assertEquals("VALUE_REQUIRED", json(none).get("reason").asText());
        HttpResponse<String> trashed = postJson("/api/vault/backups/trash", jsonFiles(second.toString()));
        assertEquals(200, trashed.statusCode(), trashed.body());
        assertFalse(Files.exists(second));
        assertTrue(Files.exists(Path.of(json(trashed).get("trashed").get(0).asText())));
        assertEquals(1, json(get("/api/vault/backups", true)).get("files").size());
        postRaw("/api/lock", "");
        assertEquals(423, get("/api/vault/backups", true).statusCode());
    }

    private static String jsonFiles(String file) throws Exception {
        return "{\"files\":[" + new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(file) + "]}";
    }

    @Test
    void aVaultOfANewerFormatIsAStateAndStaysByteIdentical(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path file = app.hatchlock.vault.NewerFormats.copy(8, dir.resolve("vault.db"));
        String before = app.hatchlock.vault.NewerFormats.sha256(file);
        startRealVault(dir, null); // the server starts: no exception from the vault

        JsonNode state = json(get("/api/state", true));
        assertEquals("TOO_NEW", state.get("state").asText());
        assertEquals(8, state.get("tooNew").get("format").asInt());
        assertTrue(state.get("tooNew").get("requiredVersion").isNull(), "a format this build does not know");
        assertTrue(state.get("tooNew").get("message").asText().contains("Nothing was changed."));
        assertFalse(state.get("tooNew").has("backups"));

        for (HttpResponse<String> refused : List.of(unlock("/api/unlock", null, MASTER), unlock("/api/vault", null, MASTER),
                get("/api/entries", true), postJson("/api/entries", "{\"site\":\"x\",\"policy\":{\"length\":20,\"classes\":\"l\"}}"))) {
            assertEquals(409, refused.statusCode(), refused.body());
            assertEquals("VAULT_TOO_NEW", json(refused).get("reason").asText());
        }
        Files.writeString(dir.resolve("vault 2.db"), "a sync conflict copy");
        JsonNode copies = json(get("/api/vaults", true)).get("conflictCopies");
        assertEquals(1, copies.size());
        assertEquals("vault 2.db", copies.get(0).get("file").asText());
        assertEquals("vault", copies.get(0).get("vault").asText());
        postJson("/api/vaults", "{\"name\":\"work\"}"); // the other vaults stay usable
        assertEquals("UNINITIALIZED", json(get("/api/state", true)).get("state").asText());
        assertTrue(json(get("/api/state", true)).get("tooNew").isNull());
        postJson("/api/vaults/open", "{\"name\":\"vault\"}");
        assertEquals("TOO_NEW", json(get("/api/state", true)).get("state").asText());

        // the file operations of the vault menu move or copy it; its bytes stay the same
        Path other = app.hatchlock.vault.NewerFormats.copy(9, dir.resolve("other.db"));
        String otherBefore = app.hatchlock.vault.NewerFormats.sha256(other);
        assertEquals(200, postJson("/api/vaults/delete", "{\"name\":\"other\"}").statusCode());
        try (var trash = Files.list(dir.resolve(".trash"))) {
            Path trashed = trash.filter(f -> f.getFileName().toString().startsWith("other-")).findFirst().orElseThrow();
            assertEquals(otherBefore, app.hatchlock.vault.NewerFormats.sha256(trashed));
        }
        HttpResponse<String> backup = postJson("/api/vaults/backup", "{\"name\":\"vault\"}");
        assertEquals(200, backup.statusCode(), backup.body());
        assertEquals(8, app.hatchlock.vault.NewerFormats.format(Path.of(json(backup).get("file").asText())));
        assertEquals(204, postJson("/api/vaults/rename", "{\"from\":\"vault\",\"to\":\"newer\"}").statusCode());
        assertEquals("TOO_NEW", json(get("/api/state", true)).get("state").asText());
        assertEquals("newer", json(get("/api/state", true)).get("vault").get("name").asText());
        server.close();
        realVaults.close();
        assertEquals(before, app.hatchlock.vault.NewerFormats.sha256(dir.resolve("newer.db")), "renamed, unchanged");
    }

    @Test
    void storedPasswordsOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        startRealVault(dir, null);
        assertEquals(409, postRaw("/api/entries/stored", frame(FIELDS, "x")).statusCode(), "no vault yet");
        unlock("/api/vault", null, MASTER);

        HttpResponse<String> created = postRaw("/api/entries/stored", frame(FIELDS, "first Pässword \"1\""));
        assertEquals(201, created.statusCode(), created.body());
        JsonNode entry = json(created);
        String id = entry.get("id").asText();
        assertEquals("STORED", entry.get("kind").asText());
        assertTrue(entry.get("token").isNull());
        assertTrue(entry.get("policy").isNull());
        assertTrue(entry.get("entropyBits").isNull());
        assertEquals(0, entry.get("historyCount").asInt());
        assertFalse(created.body().contains("first P"), "never a password in JSON");

        HttpResponse<String> list = get("/api/entries", true);
        assertEquals(200, list.statusCode(), "listing a STORED entry works");
        assertEquals("STORED", json(list).get(0).get("kind").asText());
        assertFalse(list.body().contains("first P"));
        assertEquals("first Pässword \"1\"", postRaw("/api/entries/" + id + "/password", "").body());

        HttpResponse<String> replaced = putRaw("/api/entries/" + id + "/password", "second password".getBytes(UTF_8));
        assertEquals(200, replaced.statusCode(), replaced.body());
        assertEquals(1, json(replaced).get("historyCount").asInt());
        assertEquals("STORED", json(replaced).get("kind").asText());
        assertFalse(replaced.body().contains("second password"));
        assertEquals("second password", postRaw("/api/entries/" + id + "/password", "").body());
        assertEquals("first Pässword \"1\"", postRaw("/api/entries/" + id + "/password?history=0", "").body());

        assertEquals(400, putRaw("/api/entries/" + id + "/password", new byte[0]).statusCode(), "empty");
        assertEquals(400, putRaw("/api/entries/" + id + "/password", new byte[]{'a', (byte) 0xC3}).statusCode(), "invalid UTF-8");
        assertEquals(400, putRaw("/api/entries/" + id + "/password", "x".repeat(4097).getBytes(UTF_8)).statusCode(), "too long");
        assertEquals(404, putRaw("/api/entries/" + UUID_ZERO + "/password", "x".getBytes(UTF_8)).statusCode());
        assertEquals(415, send("PUT", "/api/entries/" + id + "/password", "\"x\"").statusCode());

        JsonNode generated = json(postJson("/api/entries", "{\"site\":\"gen\",\"url\":\"\",\"username\":\"\",\"notes\":\"\",\"policy\":{\"length\":20,\"classes\":\"luds\"}}"));
        HttpResponse<String> conflict = putRaw("/api/entries/" + generated.get("id").asText() + "/password", "x".getBytes(UTF_8));
        assertEquals(409, conflict.statusCode(), "GENERATED entries are rotated");

        JsonNode rotated = json(postJson("/api/entries/" + id + "/rotate", "{\"policy\":{\"length\":20,\"classes\":\"luds\"}}"));
        assertEquals("GENERATED", rotated.get("kind").asText());
        assertEquals(2, rotated.get("historyCount").asInt(), "history over both kinds");
        assertEquals("second password", postRaw("/api/entries/" + id + "/password?history=0", "").body());

        assertEquals(400, postRaw("/api/entries/stored", frame(FIELDS, "")).statusCode(), "empty password");
        assertEquals(400, postRaw("/api/entries/stored", frame(FIELDS)).statusCode(), "one field missing");
        assertEquals(400, postRaw("/api/entries/stored", frame(FIELDS, "a", "b")).statusCode(), "one field too many");
        assertEquals(400, postRaw("/api/entries/stored", new byte[]{0, 0, 0, 9, '{'}).statusCode(), "truncated");
        assertEquals(400, postRaw("/api/entries/stored", frame("{\"site\":\"x\",\"evil\":1}", "a")).statusCode(), "unknown field");
        assertEquals(400, postRaw("/api/entries/stored", frame("{\"site\":\"\"}", "a")).statusCode(), "site required");
        assertEquals(400, postRaw("/api/entries/stored", frame("not json", "a")).statusCode());
        assertEquals(413, postRaw("/api/entries/stored", frame(FIELDS, "x".repeat(70_000))).statusCode(), "64 KiB limit");
        assertEquals(415, postJson("/api/entries/stored", FIELDS).statusCode());

        postRaw("/api/lock", "");
        assertEquals(423, postRaw("/api/entries/stored", frame(FIELDS, "a")).statusCode());
        assertEquals(423, putRaw("/api/entries/" + id + "/password", "x".getBytes(UTF_8)).statusCode());
    }

    private static final String UUID_ZERO = "00000000-0000-0000-0000-000000000000";

    private static final String BITWARDEN_CSV = """
            folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
            ,,login,github,,,0,https://github.com,ALICE,csv-secret-one,
            ,,login,Bank,"line 1
            line 2",,0,https://bank.example,jane,csv-secret-two,JBSWY3DPEHPK3PXP
            ,,note,A note,,,0,,,,
            """;

    @Test
    void csvImportOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        startRealVault(dir, null);
        unlock("/api/vault", null, MASTER);
        postRaw("/api/entries/stored", frame("{\"site\":\"GitHub\",\"url\":\"\",\"username\":\"alice\",\"notes\":\"\"}", "existing"));

        HttpResponse<String> preview = postRaw("/api/import/csv?mode=preview", BITWARDEN_CSV.getBytes(UTF_8));
        assertEquals(200, preview.statusCode(), preview.body());
        JsonNode p = json(preview);
        assertEquals("Bitwarden", p.get("format").asText());
        assertEquals(2, p.get("count").asInt());
        assertEquals(1, p.get("duplicates").asInt(), "same site and username, case-insensitive");
        assertEquals(1, p.get("skipped").asInt());
        assertEquals(1, p.get("warnings").size(), p.get("warnings").toString()); // the note; the one-time code is taken over
        assertEquals("github", p.get("items").get(0).get("site").asText());
        assertEquals("ALICE", p.get("items").get(0).get("username").asText());
        assertEquals("https://github.com", p.get("items").get(0).get("url").asText());
        assertTrue(p.get("items").get(0).get("duplicate").asBoolean());
        assertFalse(p.get("items").get(1).get("duplicate").asBoolean());
        assertEquals(5, p.get("items").get(0).size(), "site, username, url, duplicate, kind - nothing else");
        assertEquals("login", p.get("items").get(0).get("kind").asText());
        assertNoSecret(preview, "csv-secret", "JBSWY3DP", "line 1");
        assertEquals(1, json(get("/api/entries", true)).size(), "a preview stores nothing");

        HttpResponse<String> imported = postRaw("/api/import/csv?mode=import", BITWARDEN_CSV.getBytes(UTF_8));
        assertEquals(200, imported.statusCode(), imported.body());
        JsonNode i = json(imported);
        assertEquals(1, i.get("imported").asInt());
        assertEquals(1, i.get("duplicatesSkipped").asInt());
        assertEquals(1, i.get("skipped").asInt());
        assertNoSecret(imported, "csv-secret", "JBSWY3DP");
        JsonNode entries = json(get("/api/entries", true));
        assertEquals(2, entries.size());
        JsonNode bank = entries.get(0);
        assertEquals("Bank", bank.get("site").asText());
        assertEquals("STORED", bank.get("kind").asText());
        assertEquals("line 1\nline 2", bank.get("notes").asText());
        assertEquals("csv-secret-two", postRaw("/api/entries/" + bank.get("id").asText() + "/password", "").body());

        JsonNode added = json(postRaw("/api/import/csv?duplicates=add&mode=import", BITWARDEN_CSV.getBytes(UTF_8)));
        assertEquals(2, added.get("imported").asInt());
        assertEquals(0, added.get("duplicatesSkipped").asInt());
        assertEquals(4, json(get("/api/entries", true)).size());
        JsonNode skipAll = json(postRaw("/api/import/csv?mode=import&duplicates=skip", BITWARDEN_CSV.getBytes(UTF_8)));
        assertEquals(0, skipAll.get("imported").asInt(), "everything is a duplicate now");
        assertEquals(2, skipAll.get("duplicatesSkipped").asInt());

        // larger than the general 64 KiB limit, below 5 MiB
        StringBuilder big = new StringBuilder("name,url,username,password\n");
        for (int n = 0; big.length() < 100_000; n++) {
            big.append("site").append(n).append(",https://s").append(n).append(".example,user,pw-").append(n).append('\n');
        }
        HttpResponse<String> bigPreview = postRaw("/api/import/csv?mode=preview", big.toString().getBytes(UTF_8));
        assertEquals(200, bigPreview.statusCode(), bigPreview.body());
        assertEquals("Chrome/Edge/Brave", json(bigPreview).get("format").asText());
        assertNoSecret(bigPreview, "pw-");

        assertEquals(400, postRaw("/api/import/csv?mode=preview", new byte[5 * 1024 * 1024 + 1]).statusCode(), "5 MiB for CSV");
        assertEquals(413, postRaw("/api/import/csv?mode=preview",
                new byte[app.hatchlock.importer.BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES + 1]).statusCode());
        HttpResponse<String> unknown = postRaw("/api/import/csv?mode=preview", "a,b\nsecret-value,2\n".getBytes(UTF_8));
        assertEquals(400, unknown.statusCode());
        assertNoSecret(unknown, "secret-value");
        HttpResponse<String> broken = postRaw("/api/import/csv?mode=preview", "name,password\n\"open,secret-x\n".getBytes(UTF_8));
        assertEquals(400, broken.statusCode());
        assertNoSecret(broken, "secret-x");
        assertEquals(400, postRaw("/api/import/csv?mode=preview", new byte[0]).statusCode(), "empty");
        assertEquals(400, postRaw("/api/import/csv?mode=preview", new byte[]{'n', (byte) 0xC3}).statusCode(), "invalid UTF-8");
        for (String query : new String[]{"", "?mode=bogus", "?mode=preview&duplicates=maybe", "?mode=preview&x=1",
                "?mode=preview&mode=import", "?duplicates=add"}) {
            assertEquals(400, postRaw("/api/import/csv" + query, BITWARDEN_CSV.getBytes(UTF_8)).statusCode(), query);
        }
        assertEquals(415, send("POST", "/api/import/csv?mode=preview", "{}").statusCode());
        assertEquals(4, json(get("/api/entries", true)).size(), "no failed request stored anything");

        postRaw("/api/lock", "");
        assertEquals(423, postRaw("/api/import/csv?mode=preview", BITWARDEN_CSV.getBytes(UTF_8)).statusCode());
    }

    private static final String EXPORT_PASSPHRASE = "an export passphrase";

    private HttpResponse<byte[]> postForBytes(String path, byte[] body) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private static byte[] frameOf(byte[]... fields) {
        return SecretFrameTest.frame(fields);
    }

    @Test
    void exportAndImportOfAnEncryptedFileOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        startRealVault(dir, null);
        server.exportWorkFactor(10);
        unlock("/api/vault", null, MASTER);
        JsonNode generated = json(postJson("/api/entries",
                "{\"site\":\"github.com\",\"url\":\"\",\"username\":\"alice\",\"notes\":\"\",\"policy\":{\"length\":20,\"classes\":\"lud\"}}"));
        String generatedPassword = postRaw("/api/entries/" + generated.get("id").asText() + "/password", "").body();
        postRaw("/api/entries/stored", frame(FIELDS, "stored-secret"));

        // the master is checked first, and the export passphrase needs 12 characters
        HttpResponse<String> wrongMaster = postRaw("/api/export/age", frame(M, "", MASTER + "x", EXPORT_PASSPHRASE));
        assertEquals(401, wrongMaster.statusCode());
        assertEquals("WRONG_MASTER", json(wrongMaster).get("reason").asText());
        assertEquals(400, postRaw("/api/export/age", frame(M, "", MASTER, "short")).statusCode());
        assertEquals(400, postRaw("/api/export/age", frame(M, "", MASTER, "")).statusCode());
        assertEquals(400, postRaw("/api/export/age", frame(M, "", MASTER)).statusCode(), "malformed frame");

        HttpResponse<byte[]> export = postForBytes("/api/export/age", frame(M, "", MASTER, EXPORT_PASSPHRASE));
        assertEquals(200, export.statusCode());
        assertEquals("application/octet-stream", export.headers().firstValue("Content-Type").orElseThrow());
        assertEquals("no-store", export.headers().firstValue("Cache-Control").orElseThrow());
        assertEquals("2", export.headers().firstValue("X-Export-Entries").orElseThrow());
        assertTrue(export.headers().firstValue("Content-Disposition").orElseThrow()
                .matches("attachment; filename=\"hatchlock-vault-\\d{4}-\\d{2}-\\d{2}\\.csv\\.age\""));
        byte[] file = export.body();
        String text = new String(file, java.nio.charset.StandardCharsets.ISO_8859_1);
        assertTrue(text.startsWith("age-encryption.org/v1\n-> scrypt "));
        assertFalse(text.contains("stored-secret") || text.contains(generatedPassword), "encrypted");

        // import: wrong passphrase, not an age file, damaged
        HttpResponse<String> wrong = postRaw("/api/import/age?mode=preview", frameOf("wrong".getBytes(UTF_8), file));
        assertEquals(401, wrong.statusCode());
        assertEquals("WRONG_EXPORT_PASSPHRASE", json(wrong).get("reason").asText());
        HttpResponse<String> notAge = postRaw("/api/import/age?mode=preview",
                frameOf(EXPORT_PASSPHRASE.getBytes(UTF_8), BITWARDEN_CSV.getBytes(UTF_8)));
        assertEquals(400, notAge.statusCode());
        assertEquals("NOT_AN_AGE_FILE", json(notAge).get("reason").asText());
        byte[] damaged = file.clone();
        damaged[damaged.length - 1] ^= 1;
        HttpResponse<String> broken = postRaw("/api/import/age?mode=preview", frameOf(EXPORT_PASSPHRASE.getBytes(UTF_8), damaged));
        assertEquals("AGE_DAMAGED", json(broken).get("reason").asText());
        assertEquals(400, postRaw("/api/import/age?mode=preview", frameOf(new byte[0], file)).statusCode());

        // preview and import into the same vault after deleting the generated entry
        assertEquals(204, send("DELETE", "/api/entries/" + generated.get("id").asText(), "").statusCode());
        HttpResponse<String> preview = postRaw("/api/import/age?mode=preview", frameOf(EXPORT_PASSPHRASE.getBytes(UTF_8), file));
        assertEquals(200, preview.statusCode(), preview.body());
        assertEquals("Bitwarden", json(preview).get("format").asText());
        assertEquals(2, json(preview).get("count").asInt());
        assertEquals(1, json(preview).get("duplicates").asInt());
        assertNoSecret(preview, "stored-secret", generatedPassword);
        HttpResponse<String> imported = postRaw("/api/import/age?mode=import", frameOf(EXPORT_PASSPHRASE.getBytes(UTF_8), file));
        assertEquals(200, imported.statusCode(), imported.body());
        assertEquals(1, json(imported).get("imported").asInt());
        assertEquals(1, json(imported).get("generated").asInt());
        JsonNode restored = json(get("/api/entries", true)).get(0);
        assertEquals("github.com", restored.get("site").asText());
        assertEquals("GENERATED", restored.get("kind").asText());
        assertEquals(generated.get("token").asText(), restored.get("token").asText());
        assertEquals(generatedPassword, postRaw("/api/entries/" + restored.get("id").asText() + "/password", "").body());

        // unencrypted export: the master is required as well
        assertEquals(401, postRaw("/api/export/csv", frame(M, "", MASTER + "x")).statusCode());
        assertEquals(400, postRaw("/api/export/csv", frame(MASTER)).statusCode(), "the master alone is no re-entry");
        assertEquals(400, postRaw("/api/export/csv", frame("\u0002", "", MASTER)).statusCode(), "only kind 1 (master) here");
        HttpResponse<String> csv = postRaw("/api/export/csv", frame(M, "", MASTER));
        assertEquals(200, csv.statusCode());
        assertEquals("text/csv; charset=utf-8", csv.headers().firstValue("Content-Type").orElseThrow());
        assertTrue(csv.headers().firstValue("Content-Disposition").orElseThrow().endsWith(".csv\""));
        assertTrue(csv.body().startsWith(app.hatchlock.importer.CsvExport.HEADER + "\r\n"));
        assertTrue(csv.body().contains("stored-secret") && csv.body().contains(generatedPassword));

        postRaw("/api/lock", "");
        assertEquals(423, postRaw("/api/export/age", frame(MASTER, EXPORT_PASSPHRASE)).statusCode());
        assertEquals(423, postRaw("/api/export/csv", frame(MASTER)).statusCode());
        assertEquals(423, postRaw("/api/import/age?mode=preview", frameOf(EXPORT_PASSPHRASE.getBytes(UTF_8), file)).statusCode());
    }

    @Test
    void importWithMasterOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        startRealVault(dir, null);
        unlock("/api/vault", null, MASTER);
        // a token made outside the vault (other salt), e.g. with hatch token
        app.hatchlock.PasswordManager manager = new app.hatchlock.PasswordManager(new app.hatchlock.FastTestKdf(), new SecureRandom());
        String foreignToken;
        String expected;
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray());
             app.hatchlock.PasswordManager.GeneratedPassword generated = manager.generate(master,
                     new app.hatchlock.password.PasswordPolicy(20, java.util.EnumSet.allOf(app.hatchlock.password.CharacterClass.class)),
                     app.hatchlock.crypto.KdfParameters.MINIMUM, 1).getFirst()) {
            foreignToken = app.hatchlock.token.TokenCodec.encode(generated.token());
            expected = new String(generated.password().characters());
        }
        String body = "{\"site\":\"legacy.example\",\"url\":\"\",\"username\":\"\",\"notes\":\"\",\"token\":\"" + foreignToken + "\"}";

        HttpResponse<String> required = postJson("/api/entries/import", body);
        assertEquals(400, required.statusCode());
        assertEquals("MASTER_REQUIRED", json(required).get("reason").asText());

        HttpResponse<String> wrong = postRaw("/api/entries/import-with-master", frame(body, M, "", MASTER + "x"));
        assertEquals(401, wrong.statusCode());
        assertEquals("WRONG_MASTER", json(wrong).get("reason").asText());
        assertEquals(400, postRaw("/api/entries/import-with-master", frame(body, M, "", "")).statusCode(), "master required");
        assertEquals(400, postRaw("/api/entries/import-with-master", frame(body)).statusCode(), "malformed");
        assertEquals(400, postRaw("/api/entries/import-with-master",
                frame(body.replace(foreignToken, "spm1:broken"), M, "", MASTER)).statusCode(), "invalid token");
        assertEquals(415, postJson("/api/entries/import-with-master", body).statusCode());
        assertEquals(0, json(get("/api/entries", true)).size());

        HttpResponse<String> imported = postRaw("/api/entries/import-with-master", frame(body, M, "", MASTER));
        assertEquals(201, imported.statusCode(), imported.body());
        assertEquals("GENERATED", json(imported).get("kind").asText());
        assertNoSecret(imported, MASTER);
        assertEquals(expected, postRaw("/api/entries/" + json(imported).get("id").asText() + "/password", "").body());
        assertEquals(201, postJson("/api/entries/import", body.replace("legacy.example", "again")).statusCode(),
                "the key is in the keyring now");

        postRaw("/api/lock", "");
        assertEquals(423, postRaw("/api/entries/import-with-master", frame(body, M, "", MASTER)).statusCode());
    }

    @Test
    void changeMasterOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        startRealVault(dir, null);
        unlock("/api/vault", null, MASTER);
        String id = json(postRaw("/api/entries/stored", frame(FIELDS, "kept password"))).get("id").asText();
        String newMaster = "a brand new master passphrase";

        HttpResponse<String> wrong = putMaster("", MASTER + "x", NONE, "", newMaster);
        assertEquals(401, wrong.statusCode());
        assertEquals("WRONG_MASTER", json(wrong).get("reason").asText());
        assertEquals("UNLOCKED", json(get("/api/state", true)).get("state").asText(), "a wrong master does not lock");
        assertEquals(400, putMaster("", MASTER, NONE, "", "too short").statusCode());
        assertEquals(400, putMaster("", MASTER, NONE, "", "").statusCode());
        assertEquals(400, putRaw("/api/vault/master", frame(M, "", MASTER, NONE, "")).statusCode(), "malformed");
        assertEquals(400, putMaster("spmk1:broken", MASTER, NONE, "", newMaster).statusCode());
        assertEquals(415, send("PUT", "/api/vault/master", "{}").statusCode());
        assertEquals(404, postRaw("/api/vault/master", frame("", MASTER, newMaster)).statusCode(), "POST was replaced by PUT");
        HttpResponse<String> same = putMaster("", MASTER, NONE, "", MASTER);
        assertReason(same, 400, "SAME_MASTER");
        assertEquals("The new master passphrase is the same as the current one.", json(same).get("error").asText());
        assertNoSecret(same, MASTER);

        assertEquals(204, putMaster("", MASTER, NONE, "", newMaster).statusCode());
        assertEquals("UNLOCKED", json(get("/api/state", true)).get("state").asText());
        postRaw("/api/lock", "");
        assertEquals(423, putMaster("", newMaster, NONE, "", MASTER).statusCode());
        assertEquals(401, unlock("/api/unlock", null, MASTER).statusCode(), "the old master no longer opens it");
        assertEquals(204, unlock("/api/unlock", null, newMaster).statusCode());
        assertEquals("kept password", postRaw("/api/entries/" + id + "/password", "").body(), "no password changes");
    }

    @Test
    void changeMasterOfAKeyFileVaultOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        startRealVault(dir, null);
        String keyText = postRaw("/api/keyfile/new", "").body().strip();
        unlock("/api/vault", keyText, MASTER);
        String newMaster = "a brand new master passphrase";

        HttpResponse<String> missing = putMaster("", MASTER, FILE, keyText, newMaster);
        assertEquals(400, missing.statusCode());
        assertEquals("KEY_FILE_REQUIRED", json(missing).get("reason").asText());
        HttpResponse<String> otherKey = putMaster(postRaw("/api/keyfile/new", "").body(), MASTER, FILE, keyText, newMaster);
        assertEquals(401, otherKey.statusCode());
        assertEquals("WRONG_KEY_FILE", json(otherKey).get("reason").asText());

        // the key file is kept only because the spec names it: an empty field never drops it silently
        assertEquals(204, putMaster(keyText, MASTER, FILE, keyText, newMaster).statusCode());
        postRaw("/api/lock", "");
        assertEquals(204, unlock("/api/unlock", keyText, newMaster).statusCode());
        assertTrue(json(get("/api/state", true)).get("keyFile").get("required").asBoolean(), "the key file stays");
        // a new master and, explicitly, no key file any more
        assertEquals(204, putMaster(keyText, newMaster, NONE, "", MASTER).statusCode());
        assertFalse(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        postRaw("/api/lock", "");
        assertEquals(204, unlock("/api/unlock", null, MASTER).statusCode());
    }

    @Test
    void changeMasterUsesThePreloadedKeyFile(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path keyPath = dir.resolve("vault.key");
        try (app.hatchlock.crypto.KeyFile keyFile = app.hatchlock.crypto.KeyFile.generate(new SecureRandom())) {
            keyFile.write(keyPath);
        }
        startRealVault(dir.resolve("vaults"), keyPath);
        unlock("/api/vault", null, MASTER);
        assertTrue(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        assertEquals(204, putMaster("", MASTER, PRELOADED, "", "a brand new master passphrase").statusCode());
        postRaw("/api/lock", "");
        assertEquals(204, unlock("/api/unlock", null, "a brand new master passphrase").statusCode());
        assertTrue(json(get("/api/state", true)).get("keyFile").get("required").asBoolean(), "still the key file of the start");
    }

    @Test
    void vaultManagementOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        startRealVault(dir, null);
        unlock("/api/vault", null, MASTER);
        postJson("/api/vaults", "{\"name\":\"work\"}");
        unlock("/api/vault", null, MASTER);
        postJson("/api/vaults/open", "{\"name\":\"vault\"}");

        // backup
        HttpResponse<String> backup = postJson("/api/vaults/backup", "{\"name\":\"work\"}");
        assertEquals(200, backup.statusCode(), backup.body());
        Path file = Path.of(json(backup).get("file").asText());
        assertEquals(dir.toAbsolutePath().normalize().resolve("backups"), file.getParent());
        assertTrue(file.getFileName().toString().matches("work-\\d{8}T\\d{6}Z(-\\d+)?\\.db"), file.toString());
        assertTrue(Files.isRegularFile(file));
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.getParent())));
        }
        assertEquals(200, postJson("/api/vaults/backup", "{\"name\":\"vault\"}").statusCode(), "the current vault too");
        assertEquals(200, postJson("/api/vaults/backup", "{\"name\":\"vault\"}").statusCode(), "twice in a second");
        assertReason(postJson("/api/vaults/backup", "{\"name\":\"missing\"}"), 404, "NO_SUCH_VAULT");
        assertEquals(400, postJson("/api/vaults/backup", "{\"name\":\"../etc\"}").statusCode());
        assertEquals(400, postJson("/api/vaults/backup", "{\"name\":\"work\",\"to\":\"/tmp\"}").statusCode(), "strict JSON");

        // rename
        assertEquals(204, postJson("/api/vaults/rename", "{\"from\":\"work\",\"to\":\"job\"}").statusCode());
        assertEquals(java.util.List.of("job", "vault"), json(get("/api/vaults", true)).get("vaults").findValuesAsText("name"));
        assertReason(postJson("/api/vaults/rename", "{\"from\":\"work\",\"to\":\"x\"}"), 404, "NO_SUCH_VAULT");
        assertReason(postJson("/api/vaults/rename", "{\"from\":\"job\",\"to\":\"vault\"}"), 409, "VAULT_EXISTS");
        assertEquals(400, postJson("/api/vaults/rename", "{\"from\":\"job\",\"to\":\"Bad Name\"}").statusCode());
        assertEquals(400, postJson("/api/vaults/rename", "{\"from\":\"job\",\"to\":\"job\"}").statusCode());

        unlock("/api/unlock", null, MASTER);
        assertEquals(204, postJson("/api/vaults/rename", "{\"from\":\"vault\",\"to\":\"main\"}").statusCode());
        JsonNode state = json(get("/api/state", true));
        assertEquals("main", state.get("vault").get("name").asText(), "stays the current vault");
        assertEquals("LOCKED", state.get("state").asText(), "renaming the current vault locks it");
        assertTrue(Files.exists(dir.resolve("main.db")));
        assertFalse(Files.exists(dir.resolve("vault.db")));

        // delete
        assertReason(postJson("/api/vaults/delete", "{\"name\":\"main\"}"), 409, "CURRENT_VAULT");
        assertReason(postJson("/api/vaults/delete", "{\"name\":\"missing\"}"), 404, "NO_SUCH_VAULT");
        HttpResponse<String> deleted = postJson("/api/vaults/delete", "{\"name\":\"job\"}");
        assertEquals(200, deleted.statusCode(), deleted.body());
        Path trashed = Path.of(json(deleted).get("trashedTo").asText());
        assertEquals(dir.toAbsolutePath().normalize().resolve(".trash"), trashed.getParent());
        assertTrue(Files.isRegularFile(trashed));
        assertFalse(Files.exists(dir.resolve("job.db")));

        // a vault open in another instance
        try (app.hatchlock.vault.SqliteVault elsewhere = app.hatchlock.vault.SqliteVault.open(
                dir.resolve("other.db"), new app.hatchlock.FastTestKdf(), new SecureRandom())) {
            TestVaults.create(elsewhere, app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray()));
            assertReason(postJson("/api/vaults/delete", "{\"name\":\"other\"}"), 409, "VAULT_IN_USE");
            assertReason(postJson("/api/vaults/rename", "{\"from\":\"other\",\"to\":\"free\"}"), 409, "VAULT_IN_USE");
        }
        assertEquals(204, postJson("/api/vaults/rename", "{\"from\":\"other\",\"to\":\"free\"}").statusCode());

        // an interrupted transaction: the file must not move without its journal
        Files.writeString(dir.resolve("free.db-journal"), "hot");
        HttpResponse<String> unfinished = postJson("/api/vaults/rename", "{\"from\":\"free\",\"to\":\"other\"}");
        assertReason(unfinished, 409, "UNFINISHED_TRANSACTION");
        assertTrue(json(unfinished).get("error").asText().contains("Open and unlock it once"), unfinished.body());
        assertReason(postJson("/api/vaults/delete", "{\"name\":\"free\"}"), 409, "UNFINISHED_TRANSACTION");
        Files.delete(dir.resolve("free.db-journal"));

        // another instance is creating a vault with this name right now
        try (app.hatchlock.vault.SqliteVault creating = app.hatchlock.vault.SqliteVault.open(
                dir.resolve("fresh.db"), new app.hatchlock.FastTestKdf(), new SecureRandom())) {
            assertNotNull(creating);
            assertReason(postJson("/api/vaults", "{\"name\":\"fresh\"}"), 409, "VAULT_IN_USE");
            assertEquals("main", json(get("/api/state", true)).get("vault").get("name").asText(), "unchanged");
        }
        assertReason(postJson("/api/vaults", "{\"name\":\"main\"}"), 409, "VAULT_EXISTS");
    }

    @Test
    void vaultManagementIsUnavailableForASingleVault() throws Exception {
        assertEquals(404, postJson("/api/vaults/rename", "{\"from\":\"a\",\"to\":\"b\"}").statusCode());
        assertEquals(404, postJson("/api/vaults/delete", "{\"name\":\"a\"}").statusCode());
        assertEquals(404, postJson("/api/vaults/backup", "{\"name\":\"a\"}").statusCode());
    }

    private static void assertReason(HttpResponse<String> response, int status, String reason) throws IOException {
        assertEquals(status, response.statusCode(), response.body());
        assertEquals(reason, json(response).get("reason").asText());
    }

    private static void assertNoSecret(HttpResponse<String> response, String... secrets) {
        for (String secret : secrets) {
            assertFalse(response.body().contains(secret), "response contains \"" + secret + "\": " + response.body());
        }
    }

    /** The two groups an offered recovery code asks for (X-Recovery-Groups), read from the code in the body. */
    private static String[] confirmGroups(HttpResponse<String> offer) {
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = offer.body().substring("spmr1:".length()).split("-");
        return new String[] {groups[Integer.parseInt(numbers[0]) - 1], groups[Integer.parseInt(numbers[1]) - 1]};
    }

    private static byte[] frame(String... fields) {
        byte[][] bytes = new byte[fields.length][];
        for (int i = 0; i < fields.length; i++) {
            bytes[i] = fields[i].getBytes(UTF_8);
        }
        return SecretFrameTest.frame(bytes);
    }

    private HttpResponse<String> putRaw(String path, byte[] body) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/octet-stream")
                .PUT(HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void vaultSelectionIsUnavailableForASingleVault() throws Exception {
        assertEquals(404, get("/api/vaults", true).statusCode());
        assertEquals("vault", json(get("/api/state", true)).get("vault").get("name").asText());
    }

    @Test
    void policyStrength() throws Exception {
        JsonNode strength = json(postJson("/api/policy", "{\"length\":32,\"classes\":\"luds\"}"));
        assertEquals(207.7, strength.get("entropyBits").asDouble());
        assertEquals(103.9, strength.get("groverBits").asDouble());
        assertTrue(strength.get("recommended").asBoolean());
        assertFalse(json(postJson("/api/policy", "{\"length\":16,\"classes\":\"luds\"}")).get("recommended").asBoolean());
        assertEquals(400, postJson("/api/policy", "{\"length\":8,\"classes\":\"d\"}").statusCode());
    }

    @Test
    void quitLocksAndStopsTheServer() throws Exception {
        unlock("/api/vault", null, MASTER);
        assertEquals(204, postRaw("/api/quit", "").statusCode());
        assertDoesNotThrow(() -> CompletableFuture.runAsync(() -> {
            try {
                server.awaitStop();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }).get(5, TimeUnit.SECONDS), "server stops after quit");
        assertEquals(State.LOCKED, vault.state());
    }

    @Test
    void pingCountsAsActivity() throws Exception {
        AtomicLong clock = new AtomicLong();
        restart(WebServer.start(vault, new SecureRandom(), 2, "/web-test", null, () -> false, clock::get));
        assertEquals(403, client.send(HttpRequest.newBuilder(URI.create(base + "/api/ping"))
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString()).statusCode());
        unlock("/api/vault", null, MASTER);
        for (int i = 0; i < 4; i++) { // twice the idle time in all
            clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(1_000));
            assertEquals(204, ping().statusCode());
            clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(1_000));
            server.lockIfIdle();
            assertEquals(State.UNLOCKED, vault.state(), "pings keep it unlocked");
        }
        clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(1_100));
        server.lockIfIdle();
        assertEquals(State.LOCKED, vault.state(), "locks once the pings stop");
        assertEquals(204, ping().statusCode(), "also when locked");
    }

    private HttpResponse<String> ping() throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + "/api/ping")).header("Authorization", "Bearer " + token)
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void memoryBudgetLocksTheVaultAndStopsTheServer() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean exceeded = new java.util.concurrent.atomic.AtomicBoolean();
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, exceeded::get));
        unlock("/api/vault", null, MASTER);
        assertEquals(200, get("/api/entries", true).statusCode());

        exceeded.set(true);
        HttpResponse<String> refused = get("/api/entries", true);
        assertEquals(503, refused.statusCode(), "no operation starts beyond the budget");
        assertEquals(State.LOCKED, vault.state());
        assertDoesNotThrow(() -> CompletableFuture.runAsync(() -> {
            try {
                server.awaitStop();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }).get(5, TimeUnit.SECONDS), "the server stops");
    }

    /** Replaces the server of {@link #start()} by another one. */
    private void restart(WebServer replacement) {
        server.close();
        server = replacement;
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
    }

    @Test
    void locksAfterTheIdleTime() throws Exception {
        AtomicLong clock = new AtomicLong();
        restart(WebServer.start(vault, new SecureRandom(), 1, "/web-test", null, () -> false, clock::get));
        unlock("/api/vault", null, MASTER);
        clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(1_000));
        server.lockIfIdle();
        assertEquals(State.UNLOCKED, vault.state(), "not beyond the idle time yet");
        clock.addAndGet(1);
        server.lockIfIdle();
        assertEquals(State.LOCKED, vault.state());
    }

    @Test
    void theDefaultIdleLockIsFiveMinutes() {
        assertEquals(300, WebServer.DEFAULT_IDLE_LOCK_SECONDS);
    }

    /**
     * Lock on wake: a jump of the wall clock beyond {@link WebServer#TIME_JUMP_MILLIS} between two
     * observations (sleep, a stopped process, a clock change), forwards or back, locks the vault;
     * a smaller gap does not.
     */
    @Test
    void aJumpOfTheWallClockLocks() throws Exception {
        AtomicLong nanos = new AtomicLong();
        AtomicLong millis = new AtomicLong(1_700_000_000_000L);
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> false, nanos::get, millis::get));
        unlock("/api/vault", null, MASTER);
        millis.addAndGet(WebServer.TIME_JUMP_MILLIS);
        server.lockIfClockJumped();
        assertEquals(State.UNLOCKED, vault.state(), "not beyond the threshold");
        millis.addAndGet(WebServer.TIME_JUMP_MILLIS + 1);
        server.lockIfClockJumped();
        assertEquals(State.LOCKED, vault.state(), "slept: the monotonic clock did not move at all");

        unlock("/api/unlock", null, MASTER);
        assertEquals(State.UNLOCKED, vault.state());
        server.lockIfClockJumped();
        assertEquals(State.UNLOCKED, vault.state(), "a jump is seen once: the unlock after it stays");
        millis.addAndGet(-(WebServer.TIME_JUMP_MILLIS + 1));
        server.lockIfClockJumped();
        assertEquals(State.LOCKED, vault.state(), "the clock was set back");
    }

    /** The observer never waits for the vault: a long operation holding it does not delay it. */
    @Test
    void theClockObserverNeverWaitsForTheVault() throws Exception {
        AtomicLong millis = new AtomicLong(1_700_000_000_000L);
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> false, System::nanoTime, millis::get));
        unlock("/api/vault", null, MASTER);
        java.util.concurrent.CountDownLatch held = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        Thread longOperation = Thread.ofPlatform().start(() -> {
            synchronized (vault) { // as a long unlock holds the vault
                held.countDown();
                try {
                    release.await();
                } catch (InterruptedException ignored) {
                    // released
                }
            }
        });
        held.await();
        millis.addAndGet(WebServer.TIME_JUMP_MILLIS + 1);
        assertTrue(CompletableFuture.supplyAsync(server::observeClock).get(2, TimeUnit.SECONDS), "seen without waiting");
        release.countDown();
        longOperation.join();
        server.lockIfJumped();
        assertEquals(State.LOCKED, vault.state(), "and locked once the vault is free");
        unlock("/api/unlock", null, MASTER);
        server.lockIfJumped();
        assertEquals(State.UNLOCKED, vault.state(), "each jump locks once");
    }

    /** A tick that waited for the vault during an unlock does not lock the vault just unlocked. */
    @Test
    void anIdleCheckThatWaitedForAnUnlockLooksAgain() throws Exception {
        AtomicLong nanos = new AtomicLong();
        restart(WebServer.start(vault, new SecureRandom(), 60, "/web-test", null, () -> false, nanos::get));
        unlock("/api/vault", null, MASTER);
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(61));
        CompletableFuture<Void> tick;
        synchronized (vault) { // a long unlock holds the vault; its request counted as activity
            tick = CompletableFuture.runAsync(server::lockIfIdle);
            Thread.sleep(200); // the tick found the idle time passed and waits in state()
            server.recordActivity();
        }
        tick.get(5, TimeUnit.SECONDS);
        assertEquals(State.UNLOCKED, vault.state());
    }

    /** The tab asks for the state when it comes back: that must not restart the idle time. */
    @Test
    void askingForTheStateIsNoActivity() throws Exception {
        AtomicLong nanos = new AtomicLong();
        restart(WebServer.start(vault, new SecureRandom(), 60, "/web-test", null, () -> false, nanos::get));
        unlock("/api/vault", null, MASTER);
        for (int i = 0; i < 3; i++) {
            nanos.addAndGet(TimeUnit.SECONDS.toNanos(25));
            assertEquals(200, get("/api/state", true).statusCode());
        }
        server.lockIfIdle();
        assertEquals(State.LOCKED, vault.state(), "75 s without activity, three state requests");
    }

    /** A page loads its lists again when another computer changed something: that computer must not keep this vault unlocked. */
    @Test
    void loadingTheListsAgainIsNoActivity() throws Exception {
        AtomicLong nanos = new AtomicLong();
        restart(WebServer.start(vault, new SecureRandom(), 60, "/web-test", null, () -> false, nanos::get));
        unlock("/api/vault", null, MASTER);
        for (int i = 0; i < 2; i++) {
            nanos.addAndGet(TimeUnit.SECONDS.toNanos(25));
            assertEquals(200, get("/api/entries", true).statusCode());
        }
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(25));
        server.lockIfIdle();
        assertEquals(State.LOCKED, vault.state());
    }

    /** The first request after waking must not overtake the next tick: it is refused and the vault locks. */
    @Test
    void theFirstRequestAfterWakingFindsTheVaultLocked() throws Exception {
        AtomicLong nanos = new AtomicLong();
        AtomicLong millis = new AtomicLong(1_700_000_000_000L);
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> false, nanos::get, millis::get));
        unlock("/api/vault", null, MASTER);
        assertEquals(200, get("/api/entries", true).statusCode());

        millis.addAndGet(TimeUnit.HOURS.toMillis(8)); // a night with the lid closed
        nanos.addAndGet(TimeUnit.MILLISECONDS.toNanos(20)); // the monotonic clock paused
        assertEquals(423, get("/api/entries", true).statusCode());
        assertEquals(State.LOCKED, vault.state());
        JsonNode state = Http.JSON.readTree(get("/api/state", true).body());
        assertEquals("LOCKED", state.path("state").asText(), "what the tab sees when it becomes visible again");
    }

    /**
     * Idle time counts on the wall clock too, so time asleep counts even when the sleep was
     * observed in steps below the jump threshold; setting the clock back does not extend it.
     */
    @Test
    void idleTimeCountsOnTheWallClock() throws Exception {
        AtomicLong nanos = new AtomicLong();
        AtomicLong millis = new AtomicLong(1_700_000_000_000L);
        restart(WebServer.start(vault, new SecureRandom(), 60, "/web-test", null, () -> false, nanos::get, millis::get));
        unlock("/api/vault", null, MASTER);
        for (int i = 0; i < 6; i++) {
            millis.addAndGet(10_000);
            server.lockIfClockJumped();
            server.lockIfIdle();
        }
        assertEquals(State.UNLOCKED, vault.state(), "exactly the idle time");
        millis.addAndGet(1);
        server.lockIfIdle();
        assertEquals(State.LOCKED, vault.state(), "the monotonic clock never moved");

        unlock("/api/unlock", null, MASTER);
        millis.addAndGet(-TimeUnit.MINUTES.toMillis(10));
        server.lockIfClockJumped();
        assertEquals(State.LOCKED, vault.state(), "set back by ten minutes: a jump");
        unlock("/api/unlock", null, MASTER);
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(61));
        server.lockIfIdle();
        assertEquals(State.LOCKED, vault.state(), "the monotonic clock still counts when the wall clock lags");
    }

    /** A request after the idle time (before the next tick) does not count as activity that keeps the vault open. */
    @Test
    void aRequestAfterTheIdleTimeDoesNotReopenTheVault() throws Exception {
        AtomicLong nanos = new AtomicLong();
        restart(WebServer.start(vault, new SecureRandom(), 60, "/web-test", null, () -> false, nanos::get));
        unlock("/api/vault", null, MASTER);
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(61));
        assertEquals(423, get("/api/entries", true).statusCode(), "the tick has not run yet");
        assertEquals(State.LOCKED, vault.state());
    }

    /**
     * Sets {@link WebServer#TIME_JUMP_MILLIS}: while another thread runs an Argon2id with the
     * work of a default unlock (1 GiB × 2 passes, here as 256 MiB × 8 passes, so that the test
     * JVM's shared heap is not filled for the tests after it), the maintenance task keeps
     * observing the wall clock about once a second. The largest gap must stay far below the
     * threshold.
     */
    @Test
    void aLongArgon2idRunIsNoJump() throws Exception {
        AtomicLong largestGap = new AtomicLong();
        AtomicLong last = new AtomicLong(System.currentTimeMillis());
        java.util.function.LongSupplier recording = () -> {
            long now = System.currentTimeMillis();
            largestGap.accumulateAndGet(now - last.getAndSet(now), Math::max);
            return now;
        };
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> false, System::nanoTime, recording));
        unlock("/api/vault", null, MASTER);
        last.set(System.currentTimeMillis());
        largestGap.set(0);

        app.hatchlock.crypto.KdfParameters kdf = app.hatchlock.crypto.KdfParameters.DEFAULT;
        org.bouncycastle.crypto.generators.Argon2BytesGenerator argon2 = new org.bouncycastle.crypto.generators.Argon2BytesGenerator();
        argon2.init(new org.bouncycastle.crypto.params.Argon2Parameters.Builder(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_id)
                .withVersion(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(new byte[16]).withMemoryAsKB(kdf.memoryKiB() / 4).withIterations(kdf.iterations() * 4)
                .withParallelism(kdf.parallelism()).build());
        long started = System.nanoTime();
        CompletableFuture<Void> run = CompletableFuture.runAsync(() -> argon2.generateBytes(MASTER.getBytes(UTF_8), new byte[32]));
        run.get(5, TimeUnit.MINUTES);
        long seconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - started);
        Thread.sleep(1_500); // one more tick after the run

        assertEquals(State.UNLOCKED, vault.state());
        assertTrue(largestGap.get() < WebServer.TIME_JUMP_MILLIS / 5,
                "largest gap " + largestGap.get() + " ms during a " + seconds + " s run");
    }

    // ---- unauthenticated traffic ----

    /**
     * A local process flooding the server with wrong tokens must neither drive it into its
     * memory budget nor block the app: beyond the burst, rejected requests get a bodiless 429
     * without any work, and the user's requests still work. The heap is still checked after
     * each of them.
     */
    @Test
    void aFloodOfWrongTokensIsDroppedCheaply() throws Exception {
        AtomicLong clock = new AtomicLong(); // frozen: the bucket never refills
        AtomicInteger budgetChecks = new AtomicInteger();
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> {
            if (Thread.currentThread().getName().equals("http")) { // not the scheduler's check once a second
                budgetChecks.incrementAndGet();
            }
            return false;
        }, clock::get));
        unlock("/api/vault", null, MASTER);
        int checksBefore = budgetChecks.get();

        int answered = 0;
        int limited = 0;
        String wrong = "Authorization: Bearer " + "A".repeat(43) + "\r\n";
        for (int i = 0; i < 300; i++) {
            // no body: an unread one would make the server's close a TCP reset, which may eat the answer
            int status = rawRequest("GET /api/entries HTTP/1.1\r\nHost: localhost:" + server.port() + "\r\n"
                    + wrong + "\r\n");
            if (status == 403) {
                answered++;
            } else {
                assertEquals(429, status);
                limited++;
            }
        }
        assertEquals(WebServer.UNAUTHENTICATED_BURST, answered);
        assertEquals(300 - WebServer.UNAUTHENTICATED_BURST, limited);
        // the check runs after the answer has been sent: the last ones may still be under way
        assertTrue(reaches(budgetChecks, checksBefore + 300), "every rejected request checks the heap");
        assertFalse(server.isShuttingDown());
        assertEquals(200, get("/api/entries", true).statusCode(), "the token holder is never limited");
        assertEquals(State.UNLOCKED, vault.state());
        assertEquals(200, get("/", false).statusCode(), "static files have a bucket of their own");
        assertEquals(200, instanceChallenge("n".repeat(43)).statusCode(), "so has the instance challenge");

        clock.addAndGet(TimeUnit.SECONDS.toNanos(1));
        assertEquals(403, rawRequest("GET /api/entries HTTP/1.1\r\nHost: localhost:" + server.port() + "\r\n"
                + wrong + "\r\n"), "the bucket refills");
    }

    /** A flood of static requests is limited as well, but by its own bucket. */
    @Test
    void staticFilesAreRateLimitedSeparately() throws Exception {
        AtomicLong clock = new AtomicLong();
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> false, clock::get));
        for (int i = 0; i < WebServer.UNAUTHENTICATED_BURST; i++) {
            assertEquals(200, get("/", false).statusCode());
        }
        assertEquals(429, get("/", false).statusCode());
        assertEquals(429, instanceChallenge("n".repeat(43)).statusCode());
        assertEquals(403, get("/api/entries", false).statusCode(), "rejected requests still get their answer");
        assertEquals(200, get("/api/state", true).statusCode());
    }

    /**
     * The heap is checked once a second even without any request reaching the app: wrong
     * tokens and connections the JDK server closes by itself allocate memory as well.
     */
    @Test
    void theMemoryBudgetIsCheckedWithoutRequests() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean exceeded = new java.util.concurrent.atomic.AtomicBoolean();
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, exceeded::get));
        unlock("/api/vault", null, MASTER);
        exceeded.set(true);
        server.runMaintenance(server::stopIfMemoryBudgetExceeded); // what the scheduler runs every second
        // the scheduler may run the same check at this moment and win it: then this call returns
        // at once, while the scheduler is still locking the vault, so wait for the winner
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while ((vault.state() != State.LOCKED || !server.isShuttingDown()) && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals(State.LOCKED, vault.state());
        assertTrue(server.isShuttingDown());
    }

    /** Worker threads and the scheduler check at the same time: one of them stops the server and says so. */
    @Test
    void theMemoryBudgetIsReportedOnce() throws Exception {
        int checkers = 4;
        java.util.concurrent.CyclicBarrier together = new java.util.concurrent.CyclicBarrier(checkers);
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> {
            if (!Thread.currentThread().getName().startsWith("checker")) {
                return false; // the scheduler's own check
            }
            try {
                together.await(5, TimeUnit.SECONDS); // all of them find the budget exceeded at once
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            return true;
        }));
        java.io.PrintStream originalErr = System.err;
        java.io.ByteArrayOutputStream err = new java.io.ByteArrayOutputStream();
        System.setErr(new java.io.PrintStream(err, true, UTF_8));
        try {
            List<Thread> threads = new java.util.ArrayList<>();
            for (int i = 0; i < checkers; i++) {
                threads.add(Thread.ofPlatform().name("checker-" + i).start(server::stopIfMemoryBudgetExceeded));
            }
            for (Thread thread : threads) {
                thread.join(5_000);
            }
        } finally {
            System.setErr(originalErr);
        }
        assertEquals(1, err.toString(UTF_8).split("Memory budget reached", -1).length - 1, err.toString(UTF_8));
        assertTrue(server.isShuttingDown());
    }

    @Test
    void aFailingMaintenanceTaskKeepsRunningAndAnErrorStopsTheServer() throws Exception {
        unlock("/api/vault", null, MASTER);
        server.runMaintenance(() -> {
            throw new IllegalStateException("test");
        });
        assertFalse(server.isShuttingDown(), "an exception is logged, the task runs again");
        assertEquals(State.UNLOCKED, vault.state());

        server.runMaintenance(() -> {
            throw new OutOfMemoryError("test");
        });
        assertEquals(State.LOCKED, vault.state(), "an error never leaves the vault open");
        assertTrue(server.isShuttingDown());
        assertDoesNotThrow(() -> CompletableFuture.runAsync(() -> {
            try {
                server.awaitStop();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }).get(5, TimeUnit.SECONDS), "the server stops");
    }

    private HttpResponse<String> instanceChallenge(String nonce) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/api/instance"))
                .header("X-Spm-Nonce", nonce).POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    /**
     * Requests beyond the rate are answered with 429 and the connection closed, so the JDK
     * server forgets them: a connection dropped without an answer stayed counted against its
     * connection limit, and once it was full the server refused everything, token or not.
     */
    @Test
    void requestsBeyondTheRateNeverWedgeTheServer() throws Exception {
        AtomicLong clock = new AtomicLong(); // frozen: the bucket never refills
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> false, clock::get));
        int limited = 0;
        for (int i = 0; i < 250; i++) {
            int status = rawRequest("GET /api/entries HTTP/1.1\r\nHost: localhost:" + server.port() + "\r\n\r\n");
            assertTrue(status == 403 || status == 429, "status " + status);
            if (status == 429) {
                limited++;
            }
        }
        assertEquals(250 - WebServer.UNAUTHENTICATED_BURST, limited);
        HttpResponse<String> state = client.sendAsync(HttpRequest.newBuilder(URI.create(base + "/api/state"))
                .header("Authorization", "Bearer " + token).build(), HttpResponse.BodyHandlers.ofString())
                .get(5, TimeUnit.SECONDS);
        assertEquals(200, state.statusCode(), "the token holder still gets through");
    }

    /** What other websites load from the app's port cannot use up the budget of the app's own page load. */
    @Test
    void requestsFromOtherPagesNeverBlockAPageLoad() throws Exception {
        AtomicLong clock = new AtomicLong(); // frozen: the buckets never refill
        restart(WebServer.start(vault, new SecureRandom(), 600, "/web-test", null, () -> false, clock::get));
        String get = "GET / HTTP/1.1\r\nHost: localhost:" + server.port() + "\r\n";
        for (String site : List.of("cross-site", "same-site")) { // same-site: another port of localhost
            for (String kind : List.of("Sec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\n",
                    "Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n")) {
                for (int i = 0; i < WebServer.UNAUTHENTICATED_BURST; i++) {
                    rawRequest(get + "Sec-Fetch-Site: " + site + "\r\n" + kind + "\r\n");
                }
            }
        }
        assertEquals(429, rawRequest(get + "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\n\r\n"));
        assertEquals(200, rawRequest(get + "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: no-cors\r\n\r\n"));
        assertEquals(200, rawRequest(get + "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\n"
                + "Sec-Fetch-Dest: document\r\n\r\n"), "the launcher's private page opens the app like this");
    }

    /** However many requests wait for a long operation, the app still proves itself, and one lock waits its turn. */
    @Test
    void aLongOperationNeverBlocksThePageProof() throws Exception {
        unlock("/api/vault", null, MASTER);
        List<CompletableFuture<HttpResponse<String>>> states = new java.util.ArrayList<>();
        CompletableFuture<HttpResponse<String>> lock;
        synchronized (vault) { // as a long operation holds the vault
            for (int i = 0; i < WebServer.VAULT_REQUESTS; i++) {
                states.add(sendWithToken("GET", "/api/state"));
            }
            assertTimeoutPreemptively(java.time.Duration.ofSeconds(8), () -> {
                while (sendWithToken("GET", "/api/state").completeOnTimeout(null, 200, TimeUnit.MILLISECONDS).get() == null) {
                    // one of the first has not arrived yet, so this one took its place
                }
            }, "refused at once when all places are taken");
            lock = sendWithToken("POST", "/api/lock");
            assertThrows(java.util.concurrent.TimeoutException.class, () -> lock.get(500, TimeUnit.MILLISECONDS), "waits");
            assertEquals(429, sendWithToken("POST", "/api/lock").get(3, TimeUnit.SECONDS).statusCode(), "one is enough");
            HttpResponse<String> proof = client.sendAsync(HttpRequest.newBuilder(URI.create(base + "/api/proof"))
                    .header(WebServer.PROOF_NONCE_HEADER, "n".repeat(43)).build(), HttpResponse.BodyHandlers.ofString())
                    .get(3, TimeUnit.SECONDS);
            assertEquals(200, proof.statusCode());
        }
        assertEquals(204, lock.get(5, TimeUnit.SECONDS).statusCode());
        assertEquals(State.LOCKED, vault.state());
        for (CompletableFuture<HttpResponse<String>> state : states) {
            state.handle((answer, failure) -> null).get(5, TimeUnit.SECONDS);
        }
        assertEquals(200, sendWithToken("GET", "/api/state").get(5, TimeUnit.SECONDS).statusCode(), "the places are free again");
    }

    /** Second starts during a long operation are answered at once too, so they take no worker thread away. */
    @Test
    void aLongOperationNeverBlocksASecondStart(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        app.hatchlock.vault.SwitchableVault vaults = startRealVault(dir, null);
        synchronized (vaults) { // as a long operation holds the vaults
            for (int i = 0; i < WebServer.THREADS + 1; i++) {
                HttpResponse<String> answer = client.sendAsync(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + server.port() + "/api/instance")).header("X-Spm-Nonce", "n".repeat(43))
                        .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString())
                        .get(3, TimeUnit.SECONDS);
                assertEquals("vault", json(answer).path("vault").asText());
            }
        }
    }

    private CompletableFuture<HttpResponse<String>> sendWithToken(String method, String path) {
        return client.sendAsync(HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token)
                .method(method, HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
    }

    /** A rejected request's body is never read, so slow senders cannot pin the worker threads. */
    @Test
    void slowBodiesOfRejectedRequestsDoNotBlockTheApp() throws Exception {
        List<Socket> slow = new java.util.ArrayList<>();
        try {
            for (int i = 0; i < WebServer.THREADS * 2; i++) {
                Socket socket = new Socket("127.0.0.1", server.port());
                slow.add(socket);
                socket.getOutputStream().write(("POST /api/entries HTTP/1.1\r\nHost: localhost:" + server.port()
                        + "\r\nAuthorization: Bearer wrong\r\nContent-Length: 1000000\r\n\r\n").getBytes(US_ASCII));
                socket.getOutputStream().flush(); // and the body never comes
            }
            for (Socket socket : slow) {
                socket.setSoTimeout(3_000);
                String head = new String(socket.getInputStream().readNBytes(12), US_ASCII);
                assertTrue(head.startsWith("HTTP/1.1 403"), head);
            }
            HttpResponse<String> state = client.sendAsync(HttpRequest.newBuilder(URI.create(base + "/api/state"))
                    .header("Authorization", "Bearer " + token).build(), HttpResponse.BodyHandlers.ofString())
                    .get(3, TimeUnit.SECONDS);
            assertEquals(200, state.statusCode());
        } finally {
            for (Socket socket : slow) {
                socket.close();
            }
        }
    }

    @Test
    void instanceChallengeProvesTheTokenWithoutRevealingIt() throws Exception {
        String nonce = "n".repeat(43);
        HttpResponse<String> proof = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/api/instance"))
                .header("X-Spm-Nonce", nonce).POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, proof.statusCode(), "no session token needed");
        assertEquals(SessionToken.proofV2(token, nonce, "127.0.0.1:" + server.port()), json(proof).path("proof").asText(),
                "challenge v2, bound to the listener");
        assertEquals("vault", json(proof).path("vault").asText(), "names the open vault: a second start needs no token");
        assertFalse(proof.body().contains(token));
        assertNotEquals(SessionToken.proofV2(token, "m".repeat(43), "127.0.0.1:" + server.port()),
                json(proof).path("proof").asText());
        assertEquals(400, client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/api/instance"))
                .header("X-Spm-Nonce", "short").POST(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(405, rawRequest("GET /api/instance HTTP/1.1\r\nHost: 127.0.0.1:" + server.port() + "\r\n\r\n"));
        assertEquals(403, rawRequest("POST /api/instance HTTP/1.1\r\nHost: evil.example\r\nX-Spm-Nonce: " + nonce
                + "\r\nContent-Length: 0\r\n\r\n"), "Host is still checked");
    }

    @Test
    void launcherRedirectFileIsPrivate() throws Exception {
        Path file = BrowserLauncher.writeRedirect(server.launchUrl());
        try {
            assertTrue(Files.readString(file).contains(server.launchUrl()));
            if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
            }
        } finally {
            Files.deleteIfExists(file);
        }
    }

    // ---- passphrase suggestion ----

    @Test
    void suggestsAPassphraseInEveryVaultStateButOnlyWithTheToken() throws Exception {
        assertEquals(State.UNINITIALIZED, vault.state());
        assertSuggestion(postRaw("/api/passphrase", ""), 6, "77.5");

        HttpResponse<String> anonymous = client.send(HttpRequest.newBuilder(URI.create(base + "/api/passphrase"))
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(403, anonymous.statusCode());
        assertTrue(anonymous.headers().firstValue("X-Passphrase-Bits").isEmpty());

        assertEquals(204, unlock("/api/vault", null, MASTER).statusCode());
        assertSuggestion(postRaw("/api/passphrase?words=10", ""), 10, "129.2");
        postRaw("/api/lock", "");
        assertEquals(State.LOCKED, vault.state());
        assertSuggestion(postRaw("/api/passphrase?words=5", ""), 5, "64.6");
        assertEquals(State.LOCKED, vault.state(), "nothing unlocked");
    }

    @Test
    void passphraseSuggestionsAreRandomAndCheckTheirQuery() throws Exception {
        String first = postRaw("/api/passphrase", "").body();
        assertNotEquals(first, postRaw("/api/passphrase", "").body(), "random every time");
        for (String query : new String[]{"words=4", "words=11", "words=", "words=six", "words=6&words=7", "count=6", "words=06",
                "words=006"}) {
            HttpResponse<String> response = postRaw("/api/passphrase?" + query, "");
            assertEquals(400, response.statusCode(), query);
            assertTrue(response.headers().firstValue("X-Passphrase-Bits").isEmpty(), query);
        }
        assertEquals(404, get("/api/passphrase", true).statusCode(), "POST only, so nothing caches or prefetches it");
    }

    private static void assertSuggestion(HttpResponse<String> response, int words, String bits) {
        assertEquals(200, response.statusCode());
        assertEquals("text/plain; charset=utf-8", response.headers().firstValue("Content-Type").orElseThrow());
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElseThrow());
        assertEquals(String.valueOf(words), response.headers().firstValue("X-Passphrase-Words").orElseThrow());
        assertEquals(bits, response.headers().firstValue("X-Passphrase-Bits").orElseThrow());
        String passphrase = response.body();
        assertTrue(passphrase.matches("[a-z]+(-[a-z]+)+"), passphrase);
        int parts = passphrase.split("-").length; // a few words contain a hyphen themselves (t-shirt)
        assertTrue(parts >= words && parts <= 2 * words, passphrase);
    }

    // ---- helpers ----

    private HttpResponse<String> get(String path, boolean withToken) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path));
        if (withToken) {
            request.header("Authorization", "Bearer " + token);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Sends the unlock frame of docs/API.md: 2-byte key file length, key file text, passphrase. */
    /**
     * POST /api/unlock with the unlock frame, or for POST /api/vault the way the app creates a vault: a
     * recovery code from POST /api/slots/recovery/new, then the frame with its two groups typed back.
     */
    private HttpResponse<String> unlock(String path, String keyText, String passphrase) throws Exception {
        if (path.equals("/api/vault")) {
            HttpResponse<String> offer = postRaw("/api/slots/recovery/new", new byte[0]);
            String[] groups = offer.statusCode() == 200 ? confirmGroups(offer) : new String[] {"00000", "00000"};
            return postRaw("/api/vault", frame(keyText == null ? "" : keyText, passphrase, groups[0], groups[1]));
        }
        byte[] key = keyText == null ? new byte[0] : keyText.getBytes(US_ASCII);
        byte[] pass = passphrase.getBytes(UTF_8);
        byte[] frame = new byte[2 + key.length + pass.length];
        frame[0] = (byte) (key.length >>> 8);
        frame[1] = (byte) key.length;
        System.arraycopy(key, 0, frame, 2, key.length);
        System.arraycopy(pass, 0, frame, 2 + key.length, pass.length);
        return postRaw(path, frame);
    }

    private HttpResponse<String> postRaw(String path, String body) throws Exception {
        return postRaw(path, body.getBytes(UTF_8));
    }

    private HttpResponse<String> postRaw(String path, byte[] body) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> postJson(String path, String body) throws Exception {
        return send("POST", path, body);
    }

    private HttpResponse<String> send(String method, String path, String body) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body))
                .build(), HttpResponse.BodyHandlers.ofString());
    }

    private static JsonNode json(HttpResponse<String> response) throws IOException {
        return Http.JSON.readTree(response.body());
    }

    /** Sends a hand-written request (to control Host/Origin) and returns the status code. */
    /** Waits up to 5 s for the counter to reach {@code target}. */
    private static boolean reaches(AtomicInteger counter, int target) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (counter.get() < target && System.nanoTime() - deadline < 0) {
            Thread.sleep(10);
        }
        return counter.get() >= target;
    }

    private int rawRequest(String request) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", server.port())) {
            OutputStream out = socket.getOutputStream();
            out.write(request.getBytes(US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            byte[] head = new byte[12];
            int read = in.readNBytes(head, 0, head.length);
            return Integer.parseInt(new String(head, 0, read, US_ASCII).substring(9, 12));
        }
    }
}
