package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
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
import static org.junit.jupiter.api.Assertions.*;

/**
 * The re-key in the API (docs/API.md, "Re-key and rotation"): the offer with every check, the re-key with the confirmed
 * groups, the state's rotation count, the list, the check-off and the forget step. On a real vault (fast test KDF).
 */
class RekeyApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW_MASTER = "the new master passphrase";
    private static final String M = "\u0001";
    private static final String NO_KEY_FILE = "\u0000";
    private static final String NO = "\u0000";
    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault vaults;
    private String base;
    private String token;
    /** Every key derivation waits for it; null for none. */
    private volatile java.util.concurrent.CountDownLatch slow;

    private void start() throws IOException {
        FastTestKdf fast = new FastTestKdf();
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", (passphrase, salt, parameters) -> {
            java.util.concurrent.CountDownLatch wait = slow;
            if (wait != null) {
                try {
                    wait.await();
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }
            return fast.deriveKey(passphrase, salt, parameters);
        }, new SecureRandom());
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

    private HttpResponse<String> post(String path, byte[] frame) throws Exception {
        return send("POST", path, "application/octet-stream", frame);
    }

    private HttpResponse<String> get(String path) throws Exception {
        return send("GET", path, null, null);
    }

    private static byte[] frame(String... fields) {
        byte[][] bytes = new byte[fields.length][];
        for (int i = 0; i < fields.length; i++) {
            bytes[i] = fields[i].getBytes(UTF_8);
        }
        return SecretFrameTest.frame(bytes);
    }

    private static String[] groups(HttpResponse<String> offer) {
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] all = offer.body().substring("spmr1:".length()).split("-");
        return new String[] {all[Integer.parseInt(numbers[0]) - 1], all[Integer.parseInt(numbers[1]) - 1]};
    }

    private static void assertReason(HttpResponse<String> response, int status, String reason) throws IOException {
        assertEquals(status, response.statusCode(), response.body());
        assertEquals(reason, JSON.readTree(response.body()).get("reason").asText(), response.body());
    }

    private void create() throws Exception {
        HttpResponse<String> offer = send("POST", "/api/slots/recovery/new", null, null);
        String[] groups = groups(offer);
        assertEquals(204, post("/api/vault", frame("", MASTER, groups[0], groups[1])).statusCode());
    }

    private String addEntry(String site) throws Exception {
        HttpResponse<String> created = send("POST", "/api/entries", "application/json",
                ("{\"site\":\"" + site + "\",\"policy\":{\"length\":20,\"classes\":\"lud\"}}").getBytes(UTF_8));
        assertEquals(201, created.statusCode(), created.body());
        return JSON.readTree(created.body()).get("id").asText();
    }

    private String password(String id) throws Exception {
        HttpResponse<String> response = post("/api/entries/" + id + "/password", null);
        assertEquals(200, response.statusCode(), response.body());
        return response.body();
    }

    /** A large vault takes longer than the server lets a request last: the answer comes in time, and the outcome when it is there, also after a lock. */
    @Test
    void aSlowReKeyIsAskedFor() throws Exception {
        start();
        create();
        String[] groups = groups(post("/api/vault/rekey/new", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO)));
        server.joinAnswers(java.time.Duration.ofMillis(200));
        java.util.concurrent.CountDownLatch goesOn = new java.util.concurrent.CountDownLatch(1);
        slow = goesOn;
        HttpResponse<String> first = post("/api/vault/rekey", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO, groups[0], groups[1]));
        assertEquals(202, first.statusCode(), first.body());
        String job = "/api/vault/rekey/" + JSON.readTree(first.body()).get("job").asText();
        assertEquals("RUNNING", JSON.readTree(get(job).body()).get("result").asText(), "without waiting for the vault");
        assertEquals(404, get("/api/vault/rekey/" + "0".repeat(32)).statusCode());
        HttpResponse<String> again = post("/api/vault/rekey", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO, groups[0], groups[1]));
        assertEquals(first.body(), again.body(), "a browser repeats it by itself: still one re-key");
        goesOn.countDown();
        vaults.lockVault(); // waits for it
        JsonNode done = JSON.readTree(get(job).body());
        assertEquals(2, done.get("recoverySequence").asInt(), done.toString());
        vaults.unlockVault(app.hatchlock.crypto.Secret.fromPassphrase(NEW_MASTER.toCharArray()));
    }

    /** The error of a slow one is told like that of a quick one. */
    @Test
    void aSlowReKeyThatFailsSaysWhy() throws Exception {
        start();
        create();
        String[] groups = groups(post("/api/vault/rekey/new", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO)));
        server.joinAnswers(java.time.Duration.ofMillis(200));
        java.util.concurrent.CountDownLatch goesOn = new java.util.concurrent.CountDownLatch(1);
        slow = goesOn;
        HttpResponse<String> first = post("/api/vault/rekey", frame(M, "", "a wrong master passphrase", NO_KEY_FILE, "", NEW_MASTER, NO, groups[0], groups[1]));
        assertEquals(202, first.statusCode(), first.body());
        goesOn.countDown();
        vaults.lockVault();
        assertReason(get("/api/vault/rekey/" + JSON.readTree(first.body()).get("job").asText()), 401, "WRONG_MASTER");
    }

    @Test
    void reKeyThenWorkThroughTheListAndForget() throws Exception {
        start();
        create();
        String a = addEntry("a.example");
        String b = addEntry("b.example");
        String passwordA = password(a);
        assertTrue(JSON.readTree(get("/api/state").body()).get("rotation").isNull(), "no re-key yet");
        assertReason(get("/api/rotation"), 409, "NO_ROTATION");

        // the checks of the offer: re-entry, a new master, its strength
        assertReason(post("/api/vault/rekey/new", frame(M, "", "wrong master passphrase", NO_KEY_FILE, "", NEW_MASTER, NO)),
                401, "WRONG_MASTER");
        assertReason(post("/api/vault/rekey/new", frame(M, "", MASTER, NO_KEY_FILE, "", MASTER, NO)), 400, "SAME_MASTER");
        assertEquals(400, post("/api/vault/rekey/new", frame(M, "", MASTER, NO_KEY_FILE, "", "short", NO)).statusCode());
        assertReason(post("/api/vault/rekey", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO, "00000", "00000")),
                409, "RECOVERY_CODE_EXPIRED");

        HttpResponse<String> offer = post("/api/vault/rekey/new", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO));
        assertEquals(200, offer.statusCode(), offer.body());
        assertEquals("2", offer.headers().firstValue("X-Recovery-Sequence").orElseThrow());
        String[] groups = groups(offer);
        assertReason(post("/api/vault/rekey", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO, groups[1], groups[0])),
                400, "RECOVERY_CODE_CONFIRMATION");
        HttpResponse<String> rekeyed = post("/api/vault/rekey",
                frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO, groups[0], groups[1]));
        assertEquals(200, rekeyed.statusCode(), rekeyed.body());
        JsonNode outcome = JSON.readTree(rekeyed.body());
        assertEquals(2, outcome.get("open").asInt());
        assertEquals(2, outcome.get("recoverySequence").asInt());
        assertEquals(passwordA, password(a), "the same password right after the re-key");

        JsonNode state = JSON.readTree(get("/api/state").body());
        assertEquals(2, state.get("rotation").get("open").asInt());
        assertEquals(outcome.get("since").asText(), state.get("rotation").get("since").asText());
        JsonNode list = JSON.readTree(get("/api/rotation").body());
        assertEquals(2, list.get("items").size());
        assertEquals("a.example", list.get("items").get(0).get("title").asText());
        assertTrue(list.get("items").get(0).get("generated").asBoolean());
        assertFalse(list.toString().contains(passwordA), "the list carries no secret");

        assertReason(post("/api/rotation/forget", frame(M, "", NEW_MASTER)), 409, "ROTATION_OPEN");
        assertEquals(204, post("/api/rotation/" + a + "/done", null).statusCode());
        assertEquals(204, post("/api/rotation/" + b + "/done", null).statusCode());
        assertEquals(404, post("/api/rotation/00000000-0000-4000-8000-000000000000/done", null).statusCode());
        assertEquals(0, JSON.readTree(get("/api/state").body()).get("rotation").get("open").asInt());
        assertReason(post("/api/rotation/forget", frame(M, "", MASTER)), 401, "WRONG_MASTER");
        HttpResponse<String> forgot = post("/api/rotation/forget", frame(M, "", NEW_MASTER));
        assertEquals(200, forgot.statusCode(), forgot.body());
        assertEquals(2, JSON.readTree(forgot.body()).get("stillOld").asInt());
        assertTrue(JSON.readTree(get("/api/state").body()).get("rotation").isNull());

        assertEquals(204, post("/api/lock", null).statusCode());
        HttpResponse<String> old = post("/api/unlock", unlockFrame(MASTER));
        assertReason(old, 401, "WRONG_MASTER");
        assertEquals(204, post("/api/unlock", unlockFrame(NEW_MASTER)).statusCode());
        assertEquals(passwordA, password(a));
    }

    private static byte[] unlockFrame(String passphrase) {
        byte[] pass = passphrase.getBytes(UTF_8);
        byte[] frame = new byte[2 + pass.length];
        System.arraycopy(pass, 0, frame, 2, pass.length);
        return frame;
    }

    @Test
    void theConsentByteIsOneOrZero() throws Exception {
        start();
        create();
        assertReason(post("/api/vault/rekey/new", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, "\u0002")), 400,
                "MALFORMED_REQUEST");
        assertEquals(200, post("/api/vault/rekey/new", frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, "\u0001"))
                .statusCode(), "consent without passkeys is harmless");
    }
}
