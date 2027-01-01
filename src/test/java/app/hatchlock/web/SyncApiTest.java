package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Setting up, looking at, running and stopping the folder sync over the API (concept folder-sync 8.1, 8.3, 9.1). */
@Timeout(120)
class SyncApiTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;
    private Path cloud;
    private Path vaults;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault app;

    @BeforeEach
    void start() throws Exception {
        cloud = Files.createDirectory(dir.resolve("cloud"));
        vaults = Files.createDirectory(dir.resolve("vaults"));
        app = new SwitchableVault(new VaultDirectory(vaults), "vault", new FastTestKdf(), RANDOM);
        TestVaults.create(app, master());
        server = WebServer.start(app, RANDOM, 600, (Path) null);
    }

    @AfterEach
    void stop() {
        server.close();
        app.close();
    }

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    private HttpResponse<String> send(String method, String path, Object body) throws Exception {
        String url = server.launchUrl();
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + path))
                .header("Authorization", "Bearer " + url.substring(url.indexOf("#token=") + 7));
        if (body != null) {
            request.header("Content-Type", "application/json");
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body))).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> setUp(String folder, String exchange, String label) throws Exception {
        Map<String, String> body = new java.util.HashMap<>(); // a null is a missing value
        body.put("folder", folder);
        body.put("exchange", exchange);
        body.put("label", label);
        return send("POST", "/api/sync", body);
    }

    private static JsonNode json(HttpResponse<String> response) throws Exception {
        assertEquals(200, response.statusCode(), response.body());
        return JSON.readTree(response.body());
    }

    private static void refused(int status, String reason, String field, String value, HttpResponse<String> response)
            throws Exception {
        assertEquals(status, response.statusCode(), response.body());
        JsonNode body = JSON.readTree(response.body());
        assertEquals(reason, body.path("reason").asText(), response.body());
        if (field != null) {
            assertEquals(value, body.path(field).asText(), response.body());
        }
    }

    private JsonNode sync() throws Exception {
        return json(send("GET", "/api/state", null)).get("sync");
    }

    private void until(String what, Predicate<JsonNode> condition) throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        JsonNode sync = sync();
        while (!condition.test(sync)) {
            assertTrue(System.nanoTime() < end, what + ": " + sync);
            Thread.sleep(20);
            sync = sync();
        }
    }

    private String leave(boolean tellOthers) throws Exception {
        return json(send("POST", "/api/sync/leave", Map.of("tellOthers", tellOthers))).get("result").asText();
    }

    @Test
    void twoComputersSyncUntilOneStops() throws Exception {
        assertTrue(json(send("GET", "/api/sync", null)).get("folder").isNull());
        refused(409, "SYNC_OFF", null, null, send("POST", "/api/sync/now", null));

        assertEquals(204, setUp(" " + cloud + " ", "family", " Mac ").statusCode());
        assertFalse(sync().isNull(), "the page can follow it from the answer on");
        until("synced", s -> s.path("state").asText().equals("SYNCED"));
        JsonNode details = json(send("GET", "/api/sync", null));
        assertEquals(cloud.toRealPath().toString(), details.get("folder").asText());
        assertEquals("family", details.get("exchange").asText());
        assertEquals("Mac", details.get("label").asText());
        assertTrue(details.get("vaultCopiedBy").isNull());

        Path pcs = Files.createDirectory(dir.resolve("pc"));
        Files.copy(vaults.resolve("vault.db"), pcs.resolve("vault.db"));
        try (SqliteVault pc = SqliteVault.open(pcs.resolve("vault.db"), new FastTestKdf(), RANDOM)) {
            pc.unlockVault(master());
            TestVaults.sync(pc, cloud, "family", "PC");
            pc.add(new EntryDraft("new.example", "", "user", ""), PasswordPolicy.DEFAULT);
            TestVaults.syncCycle(pc);

            assertEquals(204, send("POST", "/api/sync/now", null).statusCode());
            until("the other's entry", s -> app.entries().size() == 1);
            JsonNode devices = json(send("GET", "/api/sync", null)).get("devices");
            assertEquals(List.of("Mac", "PC"), devices.findValuesAsText("label"));
            assertEquals(List.of("true", "false"), devices.findValuesAsText("self"));
            JsonNode shown = json(send("GET", "/api/sync", null));
            assertTrue(shown.get("devices").get(0).get("heard").isNull() && shown.get("devices").get(0).get("file").isNull());
            assertFalse(java.time.Instant.parse(shown.get("devices").get(1).get("heard").asText()).isAfter(java.time.Instant.now()));
            until("its end", s -> s.path("state").asText().equals("SYNCED"));
            shown = json(send("GET", "/api/sync", null));
            assertEquals("TAKEN_IN", shown.get("devices").get(1).get("file").asText());
            assertFalse(shown.get("otherKey").asBoolean());
            JsonNode brought = shown.get("brought").get(0);
            assertEquals("PC", brought.get("from").get(0).get("label").asText());
            assertEquals(1, brought.get("added").asInt());
            assertEquals(0, brought.get("settings").size());

            app.add(new EntryDraft("last.example", "", "user", ""), PasswordPolicy.DEFAULT);
            assertEquals(400, send("POST", "/api/sync/leave", Map.of()).statusCode(), "no default");
            assertFalse(sync().isNull());
            assertEquals("LEFT", leave(true));
            assertTrue(sync().isNull());
            assertTrue(json(send("GET", "/api/sync", null)).get("folder").isNull());
            assertEquals("LEFT", leave(true), "nothing left to do");

            TestVaults.syncCycle(pc);
            assertEquals(2, pc.entries().size(), "the last edit got out");
            assertEquals(List.of("PC"), TestVaults.syncDevices(pc));
        }
    }

    @Test
    void aFileWithAnUnknownKeyPausesUntilTheUserIgnoresIt() throws Exception {
        refused(409, "SYNC_OFF", null, null, send("POST", "/api/sync/ignore", Map.of("id", "x")));
        assertEquals(204, setUp(cloud.toString(), "family", "Mac").statusCode());
        until("synced", s -> s.path("state").asText().equals("SYNCED"));
        assertEquals(0, json(send("GET", "/api/sync", null)).get("pausing").size());
        Path own;
        try (java.util.stream.Stream<Path> files = Files.list(cloud.resolve("family"))) {
            own = files.filter(f -> f.toString().endsWith(".hlsync")).findFirst().orElseThrow();
        }
        Files.write(own.resolveSibling("other.hlsync"), TestVaults.unknown(Files.readAllBytes(own), 1, 0));
        assertEquals(204, send("POST", "/api/sync/now", null).statusCode());
        until("paused", s -> s.path("problem").asText().equals("OTHER_KEY"));
        JsonNode one = json(send("GET", "/api/sync", null)).get("pausing").get(0);
        assertEquals("other.hlsync", one.get("file").asText());
        assertTrue(one.get("device").isNull());
        assertEquals(400, send("POST", "/api/sync/ignore", Map.of()).statusCode());
        assertEquals("GONE", json(send("POST", "/api/sync/ignore", Map.of("id", "0".repeat(32)))).get("result").asText());
        assertEquals("DONE", json(send("POST", "/api/sync/ignore", Map.of("id", one.get("id").asText()))).get("result").asText());
        until("synced again", s -> s.path("state").asText().equals("SYNCED"));
        assertEquals(0, json(send("GET", "/api/sync", null)).get("pausing").size());
    }

    @Test
    void aFolderThatIsGoneIsLeftWithoutTelling() throws Exception {
        assertEquals(204, setUp(cloud.toString(), "family", "Mac").statusCode());
        until("synced", s -> s.path("state").asText().equals("SYNCED"));
        Files.move(cloud, dir.resolve("gone"));
        assertEquals(204, send("POST", "/api/sync/now", null).statusCode());
        until("paused", s -> s.path("problem").asText().equals("NO_FOLDER"));
        assertEquals("FAILED", leave(true));
        assertEquals("NO_FOLDER", sync().get("problem").asText());
        assertEquals("LEFT", leave(false));
        assertTrue(sync().isNull());
    }

    @Test
    void theFolderOfAnotherVaultIsNotTaken() throws Exception {
        assertEquals(204, setUp(cloud.toString(), "family", "Mac").statusCode());
        until("synced", s -> s.path("state").asText().equals("SYNCED"));
        app.openNew("other");
        TestVaults.create(app, master());
        refused(409, "SYNC_SETUP_REFUSED", "problem", "EXCHANGE_TAKEN", setUp(cloud.toString(), "family", "Mac"));
        Files.writeString(cloud.resolve("file"), "in the way");
        refused(409, "SYNC_SETUP_REFUSED", "problem", "EXCHANGE", setUp(cloud.toString(), "file", "Mac"));
        assertEquals(204, setUp(cloud.toString(), "other", "Mac").statusCode());
    }

    @Test
    void whatCannotBeSetUpSaysWhy() throws Exception {
        refused(400, "VALUE_REQUIRED", "what", "folder", setUp(null, "family", "Mac"));
        refused(400, "VALUE_REQUIRED", "what", "folder", setUp("  ", "family", "Mac"));
        refused(400, "VALUE_REQUIRED", "what", "exchange", setUp(cloud.toString(), null, "Mac"));
        refused(400, "VAULT_NAME_INVALID", "name", "../up", setUp(cloud.toString(), "../up", "Mac"));
        for (String host : List.of("\\\\host\\share", "//host/share", "\\/host/share", "/\\host/share", " //host/share")) {
            refused(400, "SYNC_FOLDER_INVALID", "problem", "network", setUp(host, "family", "Mac"));
        }
        refused(400, "SYNC_FOLDER_INVALID", "problem", "relative", setUp("cloud", "family", "Mac"));
        refused(400, "SYNC_FOLDER_INVALID", "problem", "path", setUp("/a\0b", "family", "Mac"));
        refused(409, "SYNC_SETUP_REFUSED", "problem", "LABEL", setUp(cloud.toString(), "family", null));
        refused(409, "SYNC_SETUP_REFUSED", "problem", "LABEL", setUp(cloud.toString(), "family", " "));
        refused(409, "SYNC_SETUP_REFUSED", "problem", "FOLDER", setUp(dir.resolve("none").toString(), "family", "Mac"));
        refused(409, "SYNC_SETUP_REFUSED", "problem", "VAULT_IN_FOLDER", setUp(dir.toString(), "family", "Mac"));
        assertTrue(sync().isNull());
        assertTrue(json(send("GET", "/api/sync", null)).get("folder").isNull());
    }

    @Test
    void aLockedVaultTellsAndDoesNothing() throws Exception {
        app.lockVault();
        refused(423, "VAULT_LOCKED", null, null, send("GET", "/api/sync", null));
        refused(423, "VAULT_LOCKED", null, null, setUp(cloud.toString(), "family", "Mac"));
        refused(423, "VAULT_LOCKED", null, null, send("POST", "/api/sync/now", null));
        refused(423, "VAULT_LOCKED", null, null, send("POST", "/api/sync/leave", Map.of("tellOthers", false)));
        assertFalse(Files.exists(cloud.resolve("family")));
    }
}
