package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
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
import java.util.concurrent.Callable;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A computer that joined the sync, over the API: announced until the user has seen it (concept folder-sync 5.8, 9.3). */
@Timeout(120)
class NewDevicesApiTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;
    private Path cloud;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault app;
    private SqliteVault pc;

    @BeforeEach
    void twoComputers() throws Exception {
        cloud = Files.createDirectory(dir.resolve("cloud"));
        Path vaults = Files.createDirectory(dir.resolve("vaults"));
        app = new SwitchableVault(new VaultDirectory(vaults), "vault", new FastTestKdf(), RANDOM);
        TestVaults.create(app, secret(MASTER));
        server = WebServer.start(app, RANDOM, 600, (Path) null);
        Path pcs = Files.createDirectory(dir.resolve("pc"));
        app.setUpSync(cloud, "family", "Mac");
        until("synced", () -> state().path("sync").path("state").asText().equals("SYNCED"));
        Files.copy(vaults.resolve("vault.db"), pcs.resolve("vault.db"));
        pc = SqliteVault.open(pcs.resolve("vault.db"), new FastTestKdf(), RANDOM);
        pc.unlockVault(secret(MASTER));
        TestVaults.sync(pc, cloud, "family", "PC");
        TestVaults.syncCycle(pc);
    }

    @AfterEach
    void stop() {
        pc.close();
        server.close();
        app.close();
    }

    private static Secret secret(String text) {
        return Secret.fromPassphrase(text.toCharArray());
    }

    private HttpResponse<String> send(String method, String path, String json) throws Exception {
        String url = server.launchUrl();
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + path))
                .header("Authorization", "Bearer " + url.substring(url.indexOf("#token=") + 7));
        if (json != null) {
            request.header("Content-Type", "application/json");
        }
        return client.send(request.method(method, json == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(json)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static JsonNode json(HttpResponse<String> response) throws Exception {
        assertEquals(200, response.statusCode(), response.body());
        return JSON.readTree(response.body());
    }

    private static void refused(int status, String reason, HttpResponse<String> response) throws Exception {
        assertEquals(status, response.statusCode(), response.body());
        JsonNode body = JSON.readTree(response.body());
        assertEquals(reason, body.path("reason").asText(), response.body());
    }

    private static void done(HttpResponse<String> response) {
        assertEquals(204, response.statusCode(), response.body());
    }

    private JsonNode state() throws Exception {
        return json(send("GET", "/api/state", null));
    }

    private JsonNode found() throws Exception {
        return json(send("GET", "/api/sync/new-devices", null));
    }

    private HttpResponse<String> seen(String json) throws Exception {
        return send("POST", "/api/sync/new-devices/seen", json);
    }

    private static void until(String what, Callable<Boolean> condition) throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        while (!condition.call()) {
            assertTrue(System.nanoTime() < end, what);
            Thread.sleep(20);
        }
    }

    @Test
    void itIsAnnouncedUntilTheUserHasSeenIt() throws Exception {
        assertEquals(0, found().size());
        long before = state().get("slotNews").asLong();
        done(send("POST", "/api/sync/now", null));
        until("the PC", () -> state().get("slotNews").asLong() != before);
        JsonNode devices = found();
        assertEquals(1, devices.size(), devices::toString);
        assertEquals("PC", devices.get(0).get("label").asText());
        assertTrue(devices.get(0).get("added").asText().startsWith("20"));
        String id = devices.get(0).get("id").asText();

        for (String bad : new String[] {"{}", "{\"ids\":null}", "{\"ids\":[null]}", "{\"ids\":\"" + id + "\"}", "["}) {
            assertEquals(400, seen(bad).statusCode(), bad);
        }
        done(seen("{\"ids\":[]}"));
        done(seen("{\"ids\":[\"00000000\"]}"));
        assertEquals(devices, found());

        long shown = state().get("slotNews").asLong();
        done(seen("{\"ids\":[\"" + id + "\"]}"));
        assertNotEquals(shown, state().get("slotNews").asLong());
        assertEquals(0, found().size());
        app.lockVault();
        app.unlockVault(secret(MASTER), null);
        assertEquals(0, found().size());
    }

    @Test
    void aLockedVaultAndOneWithoutSyncTellNothing() throws Exception {
        app.lockVault();
        refused(423, "VAULT_LOCKED", send("GET", "/api/sync/new-devices", null));
        refused(423, "VAULT_LOCKED", seen("{\"ids\":[]}"));
        app.unlockVault(secret(MASTER), null);
        app.leaveSync(false);
        refused(409, "SYNC_OFF", send("GET", "/api/sync/new-devices", null));
        refused(409, "SYNC_OFF", seen("{\"ids\":[]}"));
    }
}
