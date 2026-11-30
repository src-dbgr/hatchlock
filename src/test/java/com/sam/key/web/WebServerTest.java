package com.sam.key.web;

import com.fasterxml.jackson.databind.JsonNode;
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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class WebServerTest {

    private static final String MASTER = "a long master passphrase";

    private final HttpClient client = HttpClient.newHttpClient();
    private InMemoryVault vault;
    private WebServer server;
    private String base;
    private String token;

    @BeforeEach
    void start() throws IOException {
        vault = new InMemoryVault();
        server = WebServer.start(vault, new SecureRandom(), 600, "/web-test");
        base = "http://127.0.0.1:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + "#token=".length());
    }

    @AfterEach
    void stop() {
        server.close();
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
                "/app.exe", "/missing.js", "/com/sam/key/Main.class"}) {
            assertEquals(404, rawRequest("GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + server.port() + "\r\n\r\n"), path);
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
    void foreignHostOriginAndPreflightAreRejected() throws Exception {
        String auth = "Authorization: Bearer " + token + "\r\n";
        int port = server.port();
        assertEquals(403, rawRequest("GET /api/state HTTP/1.1\r\nHost: evil.example:" + port + "\r\n" + auth + "\r\n"), "DNS rebinding");
        assertEquals(403, rawRequest("GET / HTTP/1.1\r\nHost: localhost:" + port + "\r\n\r\n"), "only the exact host");
        assertEquals(403, rawRequest("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: https://evil.example\r\n" + auth + "\r\n"));
        assertEquals(403, rawRequest("OPTIONS /api/state HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: https://evil.example\r\n\r\n"));
        assertEquals(200, rawRequest("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: http://127.0.0.1:" + port + "\r\n" + auth + "\r\n"));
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
                "{\"site\":\"github.com\",\"url\":\"https://github.com/login\",\"username\":\"sam\",\"notes\":\"\",\"policy\":{\"length\":24,\"classes\":\"lud\"}}");
        assertEquals(201, created.statusCode());
        JsonNode entry = json(created);
        String id = entry.get("id").asText();
        assertEquals("github.com", entry.get("site").asText());
        assertEquals("lud", entry.get("policy").get("classes").asText());
        assertTrue(entry.get("token").asText().startsWith("spm1:"));
        assertFalse(created.body().contains("password\""), "an entry never contains a password");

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

        JsonNode updated = json(send("PUT", "/api/entries/" + id, "{\"site\":\"GitHub\",\"url\":\"\",\"username\":\"sam\",\"notes\":\"work\"}"));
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
        assertEquals(400, postJson("/api/entries", "{\"site\":\"x\",\"evil\":1,\"policy\":{\"length\":20,\"classes\":\"l\"}}").statusCode(), "unknown field");
        assertEquals(400, postJson("/api/entries", "not json").statusCode());
        assertEquals(413, postJson("/api/entries", "{\"site\":\"" + "x".repeat(70_000) + "\"}").statusCode());
        assertEquals(400, postRaw("/api/unlock", new byte[]{0, 0, (byte) 0xC3}).statusCode(), "invalid UTF-8");
        assertEquals(404, get("/api/nope", true).statusCode());
    }

    @Test
    void wrongContentTypeIsRejected() throws Exception {
        HttpResponse<String> jsonPassphrase = client.send(HttpRequest.newBuilder(URI.create(base + "/api/vault"))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(MASTER)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(415, jsonPassphrase.statusCode());
        assertEquals(com.sam.key.vault.VaultService.State.UNINITIALIZED, vault.state());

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

        assertEquals(204, send("DELETE", "/api/vault/keyfile", null).statusCode());
        assertFalse(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        assertEquals(409, send("DELETE", "/api/vault/keyfile", null).statusCode(), "nothing to remove");
        assertEquals(204, putKeyFile(keyText).statusCode());
        assertTrue(json(get("/api/state", true)).get("keyFile").get("required").asBoolean());
        assertEquals(400, putKeyFile("not a key file").statusCode());

        postRaw("/api/lock", "");
        assertEquals(423, putKeyFile(keyText).statusCode());
    }

    @Test
    void preloadedKeyFileIsUsedWhenTheRequestHasNone(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path keyPath = dir.resolve("vault.key");
        try (com.sam.key.crypto.KeyFile keyFile = com.sam.key.crypto.KeyFile.generate(new SecureRandom())) {
            keyFile.write(keyPath);
        }
        server.close();
        server = WebServer.start(vault, new SecureRandom(), 600, "/web-test", keyPath);
        base = "http://127.0.0.1:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);

        assertTrue(json(get("/api/state", true)).get("keyFile").get("preloaded").asBoolean());
        assertEquals(204, unlock("/api/vault", null, MASTER).statusCode());
        assertTrue(vault.requiresKeyFile());
        postRaw("/api/lock", "");
        assertEquals(204, unlock("/api/unlock", null, MASTER).statusCode());
    }

    private HttpResponse<String> putKeyFile(String text) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + "/api/vault/keyfile"))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/octet-stream")
                .PUT(HttpRequest.BodyPublishers.ofString(text)).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void severalVaultsOverHttp(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        server.close();
        try (com.sam.key.vault.SwitchableVault vaults = new com.sam.key.vault.SwitchableVault(
                new com.sam.key.vault.VaultDirectory(dir), "vault", new com.sam.key.FastTestKdf(), new SecureRandom())) {
            server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test");
            base = "http://127.0.0.1:" + server.port();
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

            try (com.sam.key.vault.SqliteVault elsewhere = com.sam.key.vault.SqliteVault.open(
                    dir.resolve("work.db"), new com.sam.key.FastTestKdf(), new SecureRandom())) {
                assertNotNull(elsewhere);
                HttpResponse<String> inUse = postJson("/api/vaults/open", "{\"name\":\"work\"}");
                assertEquals(409, inUse.statusCode());
                assertEquals("VAULT_IN_USE", json(inUse).get("reason").asText());
                assertEquals("vault", json(get("/api/state", true)).get("vault").get("name").asText());
            }
            server.close();
        }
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
        assertEquals(com.sam.key.vault.VaultService.State.LOCKED, vault.state());
    }

    @Test
    void locksAfterTheIdleTime() throws Exception {
        server.close();
        server = WebServer.start(vault, new SecureRandom(), 1, "/web-test");
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        base = "http://127.0.0.1:" + server.port();
        unlock("/api/vault", null, MASTER);
        assertEquals(com.sam.key.vault.VaultService.State.UNLOCKED, vault.state());
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (vault.state() == com.sam.key.vault.VaultService.State.UNLOCKED && System.nanoTime() < deadline) {
            Thread.sleep(100);
        }
        assertEquals(com.sam.key.vault.VaultService.State.LOCKED, vault.state());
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

    // ---- helpers ----

    private HttpResponse<String> get(String path, boolean withToken) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path));
        if (withToken) {
            request.header("Authorization", "Bearer " + token);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Sends the unlock frame of docs/API.md: 2-byte key file length, key file text, passphrase. */
    private HttpResponse<String> unlock(String path, String keyText, String passphrase) throws Exception {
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
