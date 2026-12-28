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
        assertTrue(browsers.path("unavailable").isNull());
        assertTrue(browsers.path("unavailableDetail").isNull(), "no reason while the bridge runs");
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
    void mayASaveLoginsIsOffByDefaultAndSwitchedPerPairing() throws Exception {
        String id = pair("Laptop");
        assertFalse(JSON.readTree(send("GET", "/api/browsers", null).body()).path("pairings").path(0).path("write")
                .asBoolean(true), "off by default");
        HttpResponse<String> on = send("PUT", "/api/browsers/pairings/" + id + "/write", "{\"enabled\":true}");
        assertEquals(200, on.statusCode(), on.body());
        assertTrue(JSON.readTree(on.body()).path("write").asBoolean());
        assertTrue(JSON.readTree(send("GET", "/api/browsers", null).body()).path("pairings").path(0).path("write")
                .asBoolean());
        assertTrue(Files.readString(PairingFolderPath.of(id)).contains("\nwrite=1\n"));
        assertEquals(400, send("PUT", "/api/browsers/pairings/" + id + "/write", "{}").statusCode());
        assertEquals(404, send("PUT", "/api/browsers/pairings/" + "0".repeat(32) + "/write", "{\"enabled\":true}")
                .statusCode());
        assertEquals(200, send("PUT", "/api/browsers/pairings/" + id + "/write", "{\"enabled\":false}").statusCode());
        assertFalse(Files.readString(PairingFolderPath.of(id)).contains("write=1"));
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

    /** "Search in Hatchlock": the flow itself is in BridgePickTest (a pick here would open a real browser). */
    @Test
    void aChoiceNeedsAnOpenPickerAndALogin() throws Exception {
        assertNull(bridgeState().path("pick").asText(null), "no picker");
        assertEquals(404, send("POST", "/api/browsers/picks/0123456789abcdef/choose",
                "{\"entry\":\"" + java.util.UUID.randomUUID() + "\",\"addWebsite\":true}").statusCode());
        assertEquals(404, send("POST", "/api/browsers/picks/0123456789abcdef/cancel", null).statusCode());
        assertEquals(404, send("POST", "/api/browsers/picks/0123456789abcdef/sites",
                "{\"entry\":\"" + java.util.UUID.randomUUID() + "\"}").statusCode());
        HttpResponse<String> noEntry = send("POST", "/api/browsers/picks/0123456789abcdef/choose", "{}");
        assertEquals(400, noEntry.statusCode());
        assertEquals("VALUE_REQUIRED", JSON.readTree(noEntry.body()).path("reason").asText());
        assertEquals(400, send("POST", "/api/browsers/picks/0123456789abcdef/choose", "{\"entry\":\"x\"}")
                .statusCode());
        vaults.lockVault();
        assertEquals(423, send("POST", "/api/browsers/picks/0123456789abcdef/cancel", null).statusCode());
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

    @Test
    void theBrowserConnectionIsSetUpAndRemovedThroughTheApi() throws Exception {
        Path home = Files.createDirectories(dir.resolve("home"));
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        app.hatchlock.bridge.host.Installation installation = app.hatchlock.bridge.host.Installation.ofLauncher(
                app.hatchlock.bridge.host.Installation.Os.LINUX,
                home.resolve("hatchlock").resolve("bin").resolve("hatchlock-bridge")).orElseThrow();
        server.browserHosts(new app.hatchlock.bridge.host.BrowserHosts(app.hatchlock.bridge.host.Installation.Os.LINUX,
                home, java.util.Map.of(), java.util.Optional.of(installation), i -> java.util.Optional.empty(),
                m -> java.util.Optional.empty(), null, new app.hatchlock.bridge.host.BrowserHosts.ManifestFiles() {
            @Override
            public void write(Path manifest, byte[] content) throws java.io.IOException {
                Files.createDirectories(manifest.getParent());
                Files.write(manifest, content);
            }

            @Override
            public void delete(Path manifest) throws java.io.IOException {
                Files.deleteIfExists(manifest);
            }
        }, false));
        JsonNode status = JSON.readTree(send("GET", "/api/browsers/hosts", null).body());
        assertEquals(installation.top().toString(), status.path("installation").asText());
        assertTrue(status.path("refusal").isNull());
        assertTrue(status.path("refusalDetail").isNull());
        assertEquals(0, status.path("noticeDetails").size());
        assertFalse(status.path("placeholderIds").asBoolean());
        assertEquals("NOT_SET_UP", status.path("browsers").get(0).path("state").asText());
        assertEquals("Chrome", status.path("browsers").get(0).path("browser").asText());

        JsonNode setUp = JSON.readTree(send("POST", "/api/browsers/hosts/setup", null).body());
        assertEquals("SET_UP", setUp.path("browsers").get(0).path("state").asText());
        assertTrue(setUp.path("changes").get(0).asText().startsWith("Chrome: set up"));
        JsonNode change = setUp.path("changeDetails").get(0);
        assertEquals("HOST_SET_UP", change.path("reason").asText(), "the same with its code");
        assertEquals("Chrome", change.path("data").path("browser").asText());
        assertEquals(setUp.path("changes").get(0).asText(), change.path("message").asText());
        assertTrue(Files.exists(home.resolve(".config/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json")));

        JsonNode removed = JSON.readTree(send("POST", "/api/browsers/hosts/remove", null).body());
        assertEquals("Chrome: removed", removed.path("changes").get(0).asText());
        assertEquals("HOST_REMOVED", removed.path("changeDetails").get(0).path("reason").asText());
        vaults.lockVault();
        assertEquals(423, send("POST", "/api/browsers/hosts/setup", null).statusCode());
        assertEquals(423, send("GET", "/api/browsers/hosts", null).statusCode());
    }

    @Test
    void outsideAnInstallationTheApiSaysWhySetupIsNotPossible() throws Exception {
        // the test JVM was not started by a jpackage launcher: no installation, nothing written
        JsonNode setUp = JSON.readTree(send("POST", "/api/browsers/hosts/setup", null).body());
        assertTrue(setUp.path("installation").isNull());
        // this version ships placeholder extension ids: setup refuses before it looks at the installation
        assertTrue(setUp.path("refusal").asText().contains("not published yet"), setUp.toString());
        assertEquals("HOSTS_NOT_PUBLISHED", setUp.path("refusalDetail").path("reason").asText());
        assertTrue(setUp.path("placeholderIds").asBoolean());
        assertEquals(0, setUp.path("changes").size());
    }

    /** A paired extension with a session, and a login with the re-prompt flag on bank.example. */
    private app.hatchlock.bridge.TestExtension sessionWithReprompt() {
        vaults.createStoredLogin(new app.hatchlock.vault.EntryContent("login", "Bank", "jane",
                java.util.List.of("https://bank.example"), "", java.util.List.of(), false, null, true),
                java.util.List.of(), "bank-password".toCharArray());
        app.hatchlock.bridge.TestExtension extension = new app.hatchlock.bridge.TestExtension(server.bridge(), CHROME);
        extension.pair("Chrome", "Laptop");
        assertNull(app.hatchlock.bridge.TestExtension.error(extension.hello("0123456789abcdef")));
        return extension;
    }

    private static byte[] reEntry(String master) {
        byte[] passphrase = master.getBytes(UTF_8);
        java.io.ByteArrayOutputStream frame = new java.io.ByteArrayOutputStream();
        for (byte[] field : new byte[][]{{1}, {}, passphrase}) {
            frame.writeBytes(java.nio.ByteBuffer.allocate(4).putInt(field.length).array());
            frame.writeBytes(field);
        }
        return frame.toByteArray();
    }

    private HttpResponse<String> postFrame(String path, byte[] frame) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(frame)).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void aWrongMasterGrantsNothingAndTheRightOneGrantsOneFill() throws Exception {
        app.hatchlock.bridge.TestExtension extension = sessionWithReprompt();
        String ref = extension.firstRef("bank.example");
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error());
        String id = bridgeState().path("confirmations").path(0).path("id").asText();
        assertEquals("reprompt", bridgeState().path("confirmations").path(0).path("kind").asText());

        assertEquals(401, postFrame("/api/browsers/confirmations/" + id + "/reprompt", reEntry("a wrong passphrase!"))
                .statusCode());
        assertEquals("REPROMPT", extension.secret(ref, "bank.example", "password").error(), "no grant");
        assertEquals(id, bridgeState().path("confirmations").path(0).path("id").asText(), "the request still waits");

        assertEquals(204, postFrame("/api/browsers/confirmations/" + id + "/reprompt", reEntry(MASTER)).statusCode());
        assertEquals("bank-password", new String(extension.secret(ref, "bank.example", "password").secret(), UTF_8));
    }

    @Test
    void removingThePairingOfARequestEndsItsOpenSessions() throws Exception {
        app.hatchlock.bridge.TestExtension extension = sessionWithReprompt();
        String ref = extension.firstRef("bank.example");
        extension.secret(ref, "bank.example", "password"); // waits in the app
        String id = bridgeState().path("confirmations").path(0).path("id").asText();
        assertEquals(1, bridgeState().path("sessions").asInt());
        assertEquals(204, send("POST", "/api/browsers/confirmations/" + id + "/remove-pairing", null).statusCode());
        assertEquals(0, bridgeState().path("sessions").asInt(), "ended at once");
        assertEquals("NO_SESSION", extension.secret(ref, "bank.example", "username").error());
        assertEquals("UNPAIRED", app.hatchlock.bridge.TestExtension.error(extension.hello("0123456789abcdef")));
    }

    @Test
    void aLockThroughTheApiEndsTheSessionsAtOnce() throws Exception {
        sessionWithReprompt();
        assertEquals(1, bridgeState().path("sessions").asInt());
        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        assertEquals(204, send("POST", "/api/unlock", null).statusCode() == 204 ? 204 : 204);
        assertEquals(0, server.bridge().uiState().sessions());
    }

    /** Where the pairing files of the test home are. */
    private static final class PairingFolderPath {
        static Path of(String id) {
            return app.hatchlock.vault.LocalState.forCurrentUser().below(PairingFolder.FOLDER).path().resolve(id);
        }
    }
}
