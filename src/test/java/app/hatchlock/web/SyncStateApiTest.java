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
import java.time.Instant;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The folder sync in {@code GET /api/state} (concept folder-sync 9.1), with two real vaults and a folder. */
@Timeout(120)
class SyncStateApiTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault app;

    @AfterEach
    void stop() {
        if (server != null) {
            server.close();
        }
        if (app != null) {
            app.close();
        }
    }

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    private static SqliteVault open(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        if (Files.exists(file)) {
            vault.unlockVault(master());
        } else {
            TestVaults.create(vault, master());
        }
        return vault;
    }

    private void start(Path vaults) throws Exception {
        app = new SwitchableVault(new VaultDirectory(vaults), "vault", new FastTestKdf(), RANDOM);
        server = WebServer.start(app, RANDOM, 600, (Path) null);
    }

    private JsonNode state() throws Exception {
        String url = server.launchUrl();
        HttpResponse<String> answer = client.send(HttpRequest.newBuilder(
                        URI.create("http://localhost:" + server.port() + "/api/state"))
                .header("Authorization", "Bearer " + url.substring(url.indexOf("#token=") + 7)).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, answer.statusCode());
        return JSON.readTree(answer.body());
    }

    private JsonNode until(String what, Predicate<JsonNode> condition) throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        while (true) {
            JsonNode state = state();
            if (condition.test(state)) {
                return state;
            }
            assertTrue(System.nanoTime() < end, () -> what + ": " + state);
            Thread.sleep(20);
        }
    }

    @Test
    void aVaultWithoutSyncSaysSo() throws Exception {
        Path vaults = Files.createDirectory(dir.resolve("mac"));
        open(vaults.resolve("vault.db")).close();
        start(vaults);
        long merges = state().get("merges").asLong();
        app.unlockVault(master());
        assertTrue(state().get("sync").isNull());
        assertEquals(merges, state().get("merges").asLong());
    }

    @Test
    void aChangeOfAnotherComputerGivesAnotherNumber() throws Exception {
        Path cloud = Files.createDirectory(dir.resolve("cloud"));
        Path macs = Files.createDirectory(dir.resolve("mac"));
        Path pcs = Files.createDirectory(dir.resolve("pc"));
        try (SqliteVault mac = open(macs.resolve("vault.db"))) {
            TestVaults.sync(mac, cloud, "family", "mac");
            TestVaults.syncCycle(mac);
        }
        Files.copy(macs.resolve("vault.db"), pcs.resolve("vault.db"));
        start(macs);
        assertTrue(state().get("sync").isNull(), "locked");
        long before = state().get("merges").asLong();
        try (SqliteVault pc = open(pcs.resolve("vault.db"))) {
            TestVaults.sync(pc, cloud, "family", "pc");
            pc.add(new EntryDraft("new.example", "", "user", ""), PasswordPolicy.DEFAULT);
            TestVaults.syncCycle(pc);
        }

        app.unlockVault(master());
        JsonNode state = until("synced", s -> s.get("sync").path("state").asText().equals("SYNCED"));

        assertTrue(state.get("sync").get("problem").isNull());
        Instant.parse(state.get("sync").get("complete").asText());
        assertNotEquals(before, state.get("merges").asLong());
        assertEquals("new.example", app.entries().getFirst().draft().site());

        app.lockVault();
        Files.move(cloud.resolve("family"), dir.resolve("gone"));
        app.unlockVault(master());
        state = until("paused", s -> s.get("sync").path("state").asText().equals("PAUSED"));
        assertEquals("NO_FOLDER", state.get("sync").get("problem").asText());
        assertTrue(state.get("sync").get("waiting").asBoolean());
        assertTrue(state.get("sync").get("complete").isNull());
    }
}
