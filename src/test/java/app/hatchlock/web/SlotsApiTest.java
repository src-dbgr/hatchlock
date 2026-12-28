package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.DeviceSlotFixture;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.SecureRandom;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code GET /api/slots} and {@code POST /api/slots/remove} (docs/API.md, "Key slots"; docs/concepts/device-slot.md
 * section 7) on the fixture vault with three device slots.
 */
class SlotsApiTest {

    private static final String MASTER = DeviceSlotFixture.MASTER;
    private static final String M = "\u0001";
    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault vaults;
    private String base;
    private String token;

    private void start() throws IOException {
        DeviceSlotFixture.create(dir.resolve("vault.db"), new FastTestKdf());
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), new SecureRandom());
        server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", null, () -> false, System::nanoTime,
                System::currentTimeMillis);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.close();
        }
        if (vaults != null) {
            vaults.close();
        }
    }

    private HttpResponse<String> send(String method, String path, String contentType, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (contentType != null) {
            request.header("Content-Type", contentType);
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> remove(String master, String id) throws Exception {
        return send("POST", "/api/slots/remove", "application/octet-stream", frame(M, "", master, id));
    }

    private JsonNode slots() throws Exception {
        HttpResponse<String> response = send("GET", "/api/slots", null, null);
        assertEquals(200, response.statusCode(), response.body());
        return JSON.readTree(response.body());
    }

    private static byte[] frame(String... fields) {
        byte[][] bytes = new byte[fields.length][];
        for (int i = 0; i < fields.length; i++) {
            bytes[i] = fields[i].getBytes(UTF_8);
        }
        return SecretFrameTest.frame(bytes);
    }

    private static byte[] unlockFrame(String passphrase) {
        byte[] pass = passphrase.getBytes(UTF_8);
        byte[] frame = new byte[2 + pass.length];
        System.arraycopy(pass, 0, frame, 2, pass.length);
        return frame;
    }

    private static void assertReason(HttpResponse<String> response, int status, String reason) throws IOException {
        assertEquals(status, response.statusCode(), response.body());
        assertEquals(reason, JSON.readTree(response.body()).get("reason").asText(), response.body());
    }

    private static JsonNode byId(JsonNode list, String id) {
        for (JsonNode slot : list) {
            if (slot.get("id").asText().equals(id)) {
                return slot;
            }
        }
        throw new AssertionError("no slot " + id + " in " + list);
    }

    private static String idOfKind(JsonNode list, String kind) {
        for (JsonNode slot : list) {
            if (slot.get("kind").asText().equals(kind)) {
                return slot.get("id").asText();
            }
        }
        throw new AssertionError("no " + kind + " slot in " + list);
    }

    @Test
    void listsAndRemovesDeviceSlotsOnly() throws Exception {
        start();
        assertReason(send("GET", "/api/slots", null, null), 423, "VAULT_LOCKED");
        assertEquals(204, send("POST", "/api/unlock", "application/octet-stream", unlockFrame(MASTER)).statusCode());

        JsonNode list = slots();
        assertEquals(5, list.size());
        JsonNode mac = byId(list, DeviceSlotFixture.PASSCODE);
        assertEquals("device", mac.get("kind").asText());
        assertEquals(4, mac.get("kindCode").asInt());
        assertEquals("01010101", mac.get("shortId").asText());
        assertEquals("Work Mac", mac.get("label").asText());
        assertEquals("2026-12-01T09:00:00Z", mac.get("created").asText());
        assertEquals("macOS", mac.get("platform").asText());
        assertEquals("passcode", mac.get("protection").asText());
        assertEquals("Mac", mac.get("model").asText());
        assertEquals("se-hybrid-1", mac.get("construction").asText());
        assertTrue(mac.get("removable").asBoolean());
        JsonNode odd = byId(list, DeviceSlotFixture.WRONG_TYPES);
        assertTrue(odd.get("protection").isNull());
        assertTrue(odd.get("protectionUnknown").asBoolean());
        assertEquals(64, odd.get("model").asText().length());
        assertFalse(odd.get("modelUnknown").asBoolean());
        assertTrue(odd.get("construction").isNull());
        assertTrue(odd.get("constructionUnknown").asBoolean());
        assertTrue(odd.get("created").isNull());
        JsonNode masterSlot = byId(list, idOfKind(list, "master"));
        assertFalse(masterSlot.get("removable").asBoolean());
        assertTrue(masterSlot.get("platform").isNull());

        // never the master or the recovery slot; a re-entry first for a device
        assertReason(remove(MASTER, idOfKind(list, "master")), 409, "SLOT_NOT_REMOVABLE");
        assertReason(remove(MASTER, idOfKind(list, "recovery")), 409, "SLOT_NOT_REMOVABLE");
        assertEquals("recovery", JSON.readTree(remove(MASTER, idOfKind(list, "recovery")).body()).get("kind").asText());
        assertReason(remove(MASTER, "ffffffffffffffffffffffffffffffff"), 409, "SLOT_NOT_FOUND");
        assertReason(remove(MASTER, "0101"), 400, "MALFORMED_REQUEST");
        assertReason(remove("not the master passphrase", DeviceSlotFixture.PASSCODE), 401, "WRONG_MASTER");
        assertEquals(5, slots().size());

        HttpResponse<String> removed = remove(MASTER, DeviceSlotFixture.PASSCODE);
        assertEquals(200, removed.statusCode(), removed.body());
        assertEquals("Work Mac", JSON.readTree(removed.body()).get("label").asText());
        JsonNode after = slots();
        assertEquals(4, after.size());
        for (JsonNode slot : after) {
            assertFalse(slot.get("id").asText().equals(DeviceSlotFixture.PASSCODE));
        }
        assertEquals(2, JSON.readTree(send("GET", "/api/state", null, null).body()).get("slots").get("devices").asInt());
    }
}
