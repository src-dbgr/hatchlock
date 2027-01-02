package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Another computer's re-key over the API (concept folder-sync 7.2, 7.3): the mac re-keyed the vault that this app has open. */
@Timeout(120)
class SyncRekeyApiTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String MACS = "the new one of the mac";
    private static final String OWN = "the new one of this one";

    /** Runs something before the key of a passphrase is derived. */
    private static final class HookedKdf implements KeyDerivationFunction {
        private final FastTestKdf fast = new FastTestKdf();
        private volatile String of;
        private volatile Runnable before;

        @Override
        public Secret deriveKey(Secret passphrase, byte[] salt, KdfParameters parameters) {
            Runnable once = before;
            if (once != null && new String(passphrase.bytes(), StandardCharsets.UTF_8).equals(of)) {
                before = null;
                once.run();
            }
            return fast.deriveKey(passphrase, salt, parameters);
        }

        void before(String passphrase, Runnable run) {
            of = passphrase;
            before = run;
        }
    }

    private final HookedKdf kdf = new HookedKdf();

    @TempDir
    Path dir;
    private Path cloud;
    private Path vaults;
    private SqliteVault mac;

    private final HttpClient client = HttpClient.newHttpClient();
    private WebServer server;
    private SwitchableVault app;

    private static Secret secret(String text) {
        return Secret.fromPassphrase(text.toCharArray());
    }

    @BeforeEach
    void twoComputers() throws Exception {
        cloud = Files.createDirectory(dir.resolve("cloud"));
        vaults = Files.createDirectory(dir.resolve("vaults"));
        Path file = Files.createDirectory(dir.resolve("mac")).resolve("vault.db");
        mac = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        TestVaults.create(mac, secret(MASTER));
        mac.add(new EntryDraft("old.example", "", "user", ""), PasswordPolicy.DEFAULT);
        TestVaults.sync(mac, cloud, "family", "Mac");
        TestVaults.syncCycle(mac);
        Files.copy(file, vaults.resolve("vault.db"));
    }

    @AfterEach
    void stop() {
        mac.close();
        if (server != null) {
            server.close();
            app.close();
        }
    }

    /** @param ownRekey whether this computer re-keyed the vault as well, before the app opened it */
    private void start(boolean ownRekey) throws Exception {
        try (SqliteVault here = SqliteVault.open(vaults.resolve("vault.db"), new FastTestKdf(), RANDOM)) {
            here.unlockVault(secret(MASTER));
            TestVaults.sync(here, cloud, "family", "PC");
            TestVaults.syncCycle(here);
            TestVaults.syncCycle(mac);
            TestVaults.syncCycle(here);
            here.add(new EntryDraft("here.example", "", "user", ""), PasswordPolicy.DEFAULT);
            if (ownRekey) {
                TestVaults.rekey(here, MASTER, OWN);
                TestVaults.syncCycle(here);
            }
        }
        TestVaults.rekey(mac, MASTER, MACS);
        TestVaults.publish(mac);
        app = new SwitchableVault(new VaultDirectory(vaults), "vault", kdf, RANDOM);
        app.unlockVault(secret(ownRekey ? OWN : MASTER));
        server = WebServer.start(app, RANDOM, 600, (Path) null);
        until("OTHER_KEY");
    }

    private HttpResponse<String> get(String path) throws Exception {
        return client.send(request(path).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest.Builder request(String path) {
        String url = server.launchUrl();
        return HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + path))
                .header("Authorization", "Bearer " + url.substring(url.indexOf("#token=") + 7));
    }

    private HttpResponse<String> frame(String path, String... fields) throws Exception {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        for (String field : fields) {
            byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
            frame.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            frame.writeBytes(bytes);
        }
        return client.send(request("/api/sync/rekey/" + path).header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(frame.toByteArray())).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> preview(String file, String master) throws Exception {
        return frame("preview", file, "", "", master);
    }

    private HttpResponse<String> take(String own, String id, String master) throws Exception {
        return frame("take", "\u0001", "", own, id, "", master);
    }

    private HttpResponse<String> keep(String own, String id, String master) throws Exception {
        return frame("keep", "\u0001", "", own, id, "", master);
    }

    private static JsonNode json(HttpResponse<String> response) throws Exception {
        assertEquals(200, response.statusCode(), response.body());
        return JSON.readTree(response.body());
    }

    private static JsonNode refused(int status, String reason, String problem, HttpResponse<String> response) throws Exception {
        assertEquals(status, response.statusCode(), response.body());
        JsonNode body = JSON.readTree(response.body());
        assertEquals(reason, body.path("reason").asText(), response.body());
        if (problem != null) {
            assertEquals(problem, body.path("problem").asText(), response.body());
        }
        return body;
    }

    private JsonNode found(String master) throws Exception {
        JsonNode answer = json(preview("", master));
        assertEquals("FOUND", answer.get("result").asText());
        assertEquals(answer, json(get("/api/sync/rekey/" + answer.get("job").asText())));
        return answer.get("found");
    }

    /** @param problem null for synced */
    private void until(String problem) throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        while (true) {
            JsonNode sync = json(get("/api/state")).get("sync");
            if (problem == null ? sync.path("state").asText().equals("SYNCED") : sync.path("problem").asText().equals(problem)) {
                return;
            }
            assertTrue(System.nanoTime() < end, problem + ": " + sync);
            Thread.sleep(20);
        }
    }

    private void lock() {
        app.announceLock();
        app.lockVault();
    }

    @Test
    void lookedAtAndTakenOver() throws Exception {
        start(false);
        JsonNode found = found(MACS);
        assertEquals("Mac", found.get("device").asText());
        assertEquals(1, found.get("added").asInt());
        assertEquals(0, found.get("copies").asInt());
        assertFalse(found.get("concurrent").asBoolean() || found.get("givenUp").asBoolean() || found.get("formerUnknown").asBoolean());
        assertEquals("master", found.get("slots").get(0).get("kind").asText());
        assertEquals(2, found.get("recoveryCode").get("sequence").asInt());
        String id = found.get("id").asText();
        refused(409, "SYNC_REKEY_REFUSED", "ANOTHER_SNAPSHOT", keep(MASTER, id, MACS)); // it re-keyed nothing itself

        assertFalse(refused(401, "WRONG_MASTER", null, take("no such passphrase", id, MACS)).has("of"));
        assertEquals("rekey", refused(401, "WRONG_MASTER", null, take(MASTER, id, "no such passphrase")).get("of").asText());
        JsonNode taken = json(take(MASTER, id, MACS));
        assertEquals("TAKEN", taken.get("result").asText());
        assertEquals(1, taken.get("taken").get("added").size());
        assertEquals(2, taken.get("taken").get("droppedSlots").size());
        assertTrue(taken.get("taken").get("rotationList").asBoolean());
        assertEquals("UNLOCKED", json(get("/api/state")).get("state").asText());
        until(null);
        refused(409, "SYNC_REKEY_REFUSED", "GONE", keep(MACS, id, MACS));
        TestVaults.syncCycle(mac);
        assertEquals(2, mac.entries().size());
        lock();
        assertThrows(app.hatchlock.vault.WrongMasterException.class, () -> app.unlockVault(secret(MASTER)));
        app.unlockVault(secret(MACS));
    }

    @Test
    void theOwnOneIsKept() throws Exception {
        start(true);
        JsonNode found = found(MACS);
        assertTrue(found.get("concurrent").asBoolean());
        assertFalse(refused(401, "WRONG_MASTER", null, keep(MACS, found.get("id").asText(), MACS)).has("of"));
        JsonNode kept = json(keep(OWN, found.get("id").asText(), MACS));
        assertEquals("KEPT", kept.get("result").asText());
        until(null);
        lock();
        assertEquals("KEPT", json(get("/api/sync/rekey/" + kept.get("job").asText())).get("result").asText(), "which names nothing");
        app.unlockVault(secret(OWN));
        assertEquals(2, app.entries().size());
        refused(409, "SYNC_SETUP_REFUSED", "NO_SNAPSHOT", preview("", MACS));
        JsonNode again = json(preview(found.get("file").asText(), MACS)).get("found");
        assertTrue(again.get("givenUp").asBoolean());
        lock();
        app.unlockVault(secret(OWN));
        refused(409, "SYNC_REKEY_REFUSED", "GONE", take(OWN, again.get("id").asText(), MACS));
        String id = json(preview(found.get("file").asText(), MACS)).get("found").get("id").asText();
        assertEquals("TAKEN", json(take(OWN, id, MACS)).get("result").asText());
    }

    /** A browser sends a request once more by itself if its connection was cut: it is done once, and both get the same answer. */
    @Test
    void theSameDecisionTwiceIsOne() throws Exception {
        start(false);
        String id = found(MACS).get("id").asText();
        refused(401, "WRONG_MASTER", null, take("a wrong master passphrase", id, MACS)); // not begun: it says nothing of the next
        JsonNode taken = json(take(MASTER, id, MACS));
        assertEquals("TAKEN", taken.get("result").asText());
        assertEquals(taken, json(take(MASTER, id, MACS)));
        refused(409, "SYNC_REKEY_REFUSED", "GONE", keep(MACS, id, MACS));
    }

    @Test
    void whatIsRefused() throws Exception {
        start(false);
        refused(401, "WRONG_MASTER", null, preview("", "no such passphrase"));
        refused(400, "VALUE_REQUIRED", null, preview("", ""));
        refused(409, "SYNC_REKEY_REFUSED", "GONE", take(MASTER, "", MACS));
        refused(409, "SYNC_REKEY_REFUSED", "GONE", keep(MASTER, "0".repeat(32), MACS));
        JsonNode older = json(preview("", MACS));
        String first = older.get("found").get("id").asText();
        String second = found(MACS).get("id").asText();
        refused(409, "SYNC_REKEY_REFUSED", "GONE", take(MASTER, first, MACS));
        assertEquals(404, get("/api/sync/rekey/" + older.get("job").asText()).statusCode(), "another tab asked since");
        mac.add(new EntryDraft("later.example", "", "user", ""), PasswordPolicy.DEFAULT);
        TestVaults.publish(mac);
        refused(409, "SYNC_REKEY_REFUSED", "ANOTHER_SNAPSHOT", take(MASTER, second, MACS));
        lock();
        app.unlockVault(secret(MASTER));
        refused(409, "SYNC_REKEY_REFUSED", "GONE", take(MASTER, second, MACS));
        assertEquals(404, get("/api/sync/rekey/" + "0".repeat(32)).statusCode());
        app.leaveSync(false);
        refused(409, "SYNC_OFF", null, preview("", MACS));
        lock();
        refused(423, "VAULT_LOCKED", null, preview("", MACS));
    }

    @Test
    void theFormerPassphraseIsNoReKey() throws Exception {
        TestVaults.rekey(mac, MASTER, "one in between");
        TestVaults.changeMaster(mac, "one in between", MASTER);
        TestVaults.publish(mac);
        try (SqliteVault here = SqliteVault.open(vaults.resolve("vault.db"), new FastTestKdf(), RANDOM)) {
            here.unlockVault(secret(MASTER));
            TestVaults.sync(here, cloud, "family", "PC");
        }
        app = new SwitchableVault(new VaultDirectory(vaults), "vault", kdf, RANDOM);
        app.unlockVault(secret(MASTER));
        server = WebServer.start(app, RANDOM, 600, (Path) null);
        JsonNode body = refused(409, "SYNC_REKEY_REFUSED", "FORMER_MASTER", preview("", MASTER));
        assertTrue(body.has("partly") && body.get("file").isNull());
    }

    private interface Action {
        void run() throws Exception;
    }

    /** Starts a request whose key derivation hangs, does something, lets it go on; the path to ask what came of it. */
    private String meanwhile(String passphrase, java.util.concurrent.Callable<HttpResponse<String>> request, Action action) throws Exception {
        CountDownLatch goOn = new CountDownLatch(1);
        kdf.before(passphrase, () -> {
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        });
        server.joinAnswers(Duration.ofMillis(300));
        try {
            HttpResponse<String> answer = request.call();
            assertEquals(202, answer.statusCode(), answer.body());
            String path = "/api/sync/rekey/" + JSON.readTree(answer.body()).get("job").asText();
            assertEquals("RUNNING", json(get(path)).get("result").asText());
            refused(409, "SYNC_REKEY_RUNNING", null, preview("", MACS));
            action.run();
            return path;
        } finally {
            goOn.countDown();
        }
    }

    private HttpResponse<String> ended(String path) throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        HttpResponse<String> answer = get(path);
        while (answer.body().contains("RUNNING")) {
            assertTrue(System.nanoTime() < end);
            Thread.sleep(20);
            answer = get(path);
        }
        return answer;
    }

    @Test
    void aSlowOneGoesOn() throws Exception {
        start(false);
        HttpResponse<String> answer = ended(meanwhile(MACS, () -> preview("", MACS), () -> { }));
        String id = json(answer).get("found").get("id").asText();
        server.joinAnswers(Duration.ofSeconds(15));
        assertEquals("TAKEN", json(take(MASTER, id, MACS)).get("result").asText());
    }

    /** The take began before the lock: it must not go on in the session that the user opened after it. */
    @Test
    void aLockAndAnUnlockEndIt() throws Exception {
        start(false);
        String id = found(MACS).get("id").asText();
        String path = meanwhile(MACS, () -> take(MASTER, id, MACS), () -> {
            lock();
            app.unlockVault(secret(MASTER));
        });
        refused(409, "VAULT_STATE", null, ended(path));
        lock();
        app.unlockVault(secret(MASTER)); // which opens it still
        assertEquals(VaultService.State.UNLOCKED, app.state());
    }

    @Test
    void anotherVaultIsToldNothing() throws Exception {
        start(false);
        JsonNode answer = json(preview("", MACS));
        String path = "/api/sync/rekey/" + answer.get("job").asText();
        app.openNew("other");
        TestVaults.create(app, secret(MASTER));
        refused(409, "VAULT_STATE", null, get(path));
        refused(409, "SYNC_OFF", null, take(MASTER, answer.get("found").get("id").asText(), MACS));
    }

    /** The write has begun, so the lock, which waits for it, does not prevent it: nobody is told that it ended. */
    @Test
    void aLockDuringTheWrite() throws Exception {
        start(false);
        String id = found(MACS).get("id").asText();
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        TestVaults.onTakeOver(app, "verified", () -> {
            writing.countDown();
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        });
        server.joinAnswers(Duration.ofMillis(300));
        java.util.concurrent.FutureTask<HttpResponse<String>> take = new java.util.concurrent.FutureTask<>(() -> take(MASTER, id, MACS));
        Thread.ofPlatform().daemon().start(take);
        String path;
        try {
            writing.await();
            app.announceLock();
            HttpResponse<String> answer = take.get();
            assertEquals(202, answer.statusCode(), answer.body());
            path = "/api/sync/rekey/" + JSON.readTree(answer.body()).get("job").asText();
            assertEquals("RUNNING", json(get(path)).get("result").asText());
        } finally {
            goOn.countDown();
        }
        JsonNode ended = json(ended(path));
        assertEquals("TAKEN", ended.get("result").asText());
        assertTrue(ended.get("taken").isNull());
        app.lockVault();
        app.unlockVault(secret(MACS));
    }

    @Test
    void whenThisComputerCannotGoOnWithIt() throws Exception {
        start(false);
        String id = found(MACS).get("id").asText();
        TestVaults.failAfterTakeOver(app);
        JsonNode answer = json(take(MASTER, id, MACS));
        assertEquals("TAKEN", answer.get("result").asText());
        assertTrue(answer.get("taken").isNull());
        assertEquals(VaultService.State.LOCKED, app.state());
        app.unlockVault(secret(MACS));
    }

    /** Nothing of it is told after a lock, but that another passphrase opens the vault now. */
    @Test
    void aLockRightAfterIt() throws Exception {
        start(false);
        String job = json(take(MASTER, found(MACS).get("id").asText(), MACS)).get("job").asText();
        lock();
        JsonNode answer = json(get("/api/sync/rekey/" + job));
        assertEquals("TAKEN", answer.get("result").asText());
        assertTrue(answer.get("taken").isNull());
        app.openNew("other");
        assertEquals(answer, json(get("/api/sync/rekey/" + job)), "also where the user went to another vault");
    }

    @Test
    void askingForItKeepsNoVaultOpen() {
        assertTrue(ApiHandler.passive("GET", "/api/sync/rekey/" + "0".repeat(32)));
        assertFalse(ApiHandler.passive("POST", "/api/sync/rekey/preview"));
    }
}
