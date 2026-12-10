package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.bridge.BridgeService;
import app.hatchlock.bridge.Caller;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.TestVaults;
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
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The "Browsers" part of the HTTP API (docs/API.md, "Browsers"): what the UI learns of the bridge in
 * {@code GET /api/state}, the pairings list, removing pairings, the per-vault setting and the confirmations.
 * The pairings live in the local state folder of the test home.
 */
class BrowsersApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CHROME = "chromium:abcdefghijklmnopabcdefghijklmnop";

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault vaults;
    private String base;
    private String token;

    @BeforeEach
    void start() throws Exception {
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vaults, master);
        }
        server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", null, () -> false);
        base = "http://127.0.0.1:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        server.bridge().attach("0123456789abcdef");
    }

    @AfterEach
    void stop() throws Exception {
        if (server != null) {
            server.bridge().removeAllPairings();
            server.close();
        }
        if (vaults != null) {
            vaults.close();
        }
    }

    private HttpResponse<String> send(String method, String path, String json) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (json != null) {
            request.header("Content-Type", "application/json");
        }
        return client.send(request.method(method, json == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(json)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode bridgeState() throws Exception {
        return JSON.readTree(send("GET", "/api/state", null).body()).path("bridge");
    }

    private JsonNode message(BridgeService.Connection connection, String json) throws Exception {
        return JSON.readTree(server.bridge().handle(connection, json.getBytes(UTF_8)));
    }

    /** Pairs a browser through the bridge with the code the UI shows; returns the pairing id. */
    private String pair(String label) throws Exception {
        BridgeService.Connection connection = server.bridge().connect(new Caller(CHROME));
        assertEquals("pair.pending", message(connection, "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\""
                + label + "\"}").path("type").asText());
        String code = bridgeState().path("pairing").path("code").asText();
        JsonNode paired = message(connection, "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
        assertEquals("paired", paired.path("type").asText());
        return paired.path("pairingId").asText();
    }

    @Test
    void theStateShowsTheBridgeAndAPendingPairingWithItsCode() throws Exception {
        JsonNode bridge = bridgeState();
        assertTrue(bridge.path("available").asBoolean());
        assertEquals(0, bridge.path("sessions").asInt());
        assertTrue(bridge.path("pairing").isNull());
        assertTrue(bridge.path("browserAccess").asBoolean());

        BridgeService.Connection connection = server.bridge().connect(new Caller(CHROME));
        message(connection, "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Home\"}");
        JsonNode pairing = bridgeState().path("pairing");
        assertEquals("Chrome", pairing.path("browser").asText());
        assertEquals("Home", pairing.path("label").asText());
        assertEquals(CHROME, pairing.path("caller").asText());
        assertTrue(pairing.path("code").asText().matches("\\d{6}"));

        assertEquals(204, send("POST", "/api/browsers/pairing/cancel", null).statusCode());
        assertTrue(bridgeState().path("pairing").isNull());

        vaults.lockVault();
        assertTrue(bridgeState().path("browserAccess").isNull(), "nothing of the vault while locked");
    }

    @Test
    void pairingsAreListedAndRemoved() throws Exception {
        String id = pair("Laptop");
        HttpResponse<String> list = send("GET", "/api/browsers", null);
        assertEquals(200, list.statusCode());
        JsonNode browsers = JSON.readTree(list.body());
        assertEquals(1, browsers.path("pairings").size());
        JsonNode pairing = browsers.path("pairings").path(0);
        assertEquals(id, pairing.path("id").asText());
        assertEquals("Laptop", pairing.path("label").asText());
        assertEquals(CHROME, pairing.path("caller").asText());
        assertTrue(pairing.path("lastUsed").asText().matches("\\d{4}-\\d{2}-\\d{2}"), "to the day");
        assertFalse(list.body().contains("key"), "never the key");
        Path file = PairingFolderPath.of(id);
        assertTrue(Files.exists(file), "a file in the local state folder");

        assertEquals(204, send("DELETE", "/api/browsers/pairings/" + id, null).statusCode());
        assertFalse(Files.exists(file));
        assertEquals(404, send("DELETE", "/api/browsers/pairings/" + id, null).statusCode());
        assertEquals(0, JSON.readTree(send("GET", "/api/browsers", null).body()).path("pairings").size());
    }

    @Test
    void removeAllRemovesEveryPairing() throws Exception {
        pair("One");
        assertEquals(1, JSON.readTree(send("POST", "/api/browsers/pairings/remove-all", null).body()).path("removed").asInt());
    }

    @Test
    void theVaultSettingTurnsBrowserAccessOff() throws Exception {
        HttpResponse<String> off = send("PUT", "/api/settings/browser-access", "{\"enabled\":false}");
        assertEquals(200, off.statusCode());
        assertFalse(JSON.readTree(off.body()).path("browserAccess").asBoolean());
        assertFalse(JSON.readTree(send("GET", "/api/settings", null).body()).path("browserAccess").asBoolean());
        assertFalse(JSON.readTree(send("GET", "/api/browsers", null).body()).path("browserAccess").asBoolean());
        assertEquals(400, send("PUT", "/api/settings/browser-access", "{}").statusCode());
    }

    @Test
    void unknownConfirmationsAndALockedVaultAreRefused() throws Exception {
        assertEquals(404, send("POST", "/api/browsers/confirmations/0123456789abcdef/allow", null).statusCode());
        assertEquals(404, send("POST", "/api/browsers/confirmations/0123456789abcdef/refuse", null).statusCode());
        assertEquals(404, send("POST", "/api/browsers/confirmations/0123456789abcdef/reprompt", null).statusCode());
        assertEquals(404, send("POST", "/api/browsers/confirmations/0123456789abcdef/remove-pairing", null).statusCode());
        assertEquals(204, send("POST", "/api/browsers/notices/seen", "{\"ids\":null}").statusCode());
        vaults.lockVault();
        assertEquals(423, send("GET", "/api/browsers", null).statusCode());
        assertEquals(423, send("POST", "/api/browsers/notices/seen", "{\"ids\":null}").statusCode());
    }

    /** Where the pairing files of the test home are. */
    private static final class PairingFolderPath {
        static Path of(String id) {
            return app.hatchlock.vault.LocalState.forCurrentUser().below(PairingFolder.FOLDER).path().resolve(id);
        }
    }
}
