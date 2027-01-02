package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.RecoveryCodeOffer;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.SyncOverview;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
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
import java.util.Map;
import java.util.HashMap;
import java.nio.file.attribute.FileTime;
import java.nio.file.NoSuchFileException;
import java.nio.file.DirectoryStream;
import java.security.SecureRandom;
import java.util.concurrent.Callable;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The unlock methods of another computer over the API: listed, taken over, or the own one kept (concept folder-sync 5.8). */
@Timeout(120)
class SyncSlotsApiTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";
    private static final String NEW = "a new master passphrase";
    private static final String RE_ENTRY = "\u0001";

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

    private HttpResponse<String> send(String method, String path, String... fields) throws Exception {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        for (String field : fields) {
            byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
            frame.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            frame.writeBytes(bytes);
        }
        return send(method, path, fields.length > 0, frame.toByteArray());
    }

    /** Without a key file; not a secret frame. */
    private HttpResponse<String> unlock(String master) throws Exception {
        return send("POST", "/api/unlock", true, ("\0\0" + master).getBytes(StandardCharsets.UTF_8));
    }

    private HttpResponse<String> send(String method, String path, boolean secret, byte[] body) throws Exception {
        String url = server.launchUrl();
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + path))
                .header("Authorization", "Bearer " + url.substring(url.indexOf("#token=") + 7));
        if (secret) {
            request.header("Content-Type", "application/octet-stream");
        }
        return client.send(request.method(method, HttpRequest.BodyPublishers.ofByteArray(body)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static JsonNode json(HttpResponse<String> response) throws Exception {
        assertEquals(200, response.statusCode(), response.body());
        return JSON.readTree(response.body());
    }

    private static void refused(int status, String reason, String problem, HttpResponse<String> response) throws Exception {
        assertEquals(status, response.statusCode(), response.body());
        JsonNode body = JSON.readTree(response.body());
        assertEquals(reason, body.path("reason").asText(), response.body());
        if (problem != null) {
            assertEquals(problem, body.path("problem").asText(), response.body());
        }
    }

    private static void done(HttpResponse<String> response) {
        assertEquals(204, response.statusCode(), response.body());
    }

    private JsonNode state() throws Exception {
        return json(send("GET", "/api/state"));
    }

    private JsonNode waiting() throws Exception {
        return json(send("GET", "/api/sync/slots"));
    }

    private static void until(String what, Callable<Boolean> condition) throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        while (!condition.call()) {
            assertTrue(System.nanoTime() < end, what);
            Thread.sleep(20);
        }
    }

    /** What the PC did reaches the app, which the page learns from the number in the state; gives the only change. */
    private JsonNode arrives() throws Exception {
        long before = state().get("slotNews").asLong();
        TestVaults.syncCycle(pc);
        done(send("POST", "/api/sync/now"));
        until("the change", () -> state().get("slotNews").asLong() != before);
        JsonNode changes = waiting();
        assertEquals(1, changes.size(), changes::toString);
        return changes.get(0);
    }

    private static void newRecoveryCode(SqliteVault vault) throws Exception {
        try (RecoveryCodeOffer offer = vault.offerRecoveryCode(new ReEntry.Master(secret(MASTER), null))) {
            vault.commitRecoveryCode(TestVaults.confirm(offer));
        }
    }

    @Test
    void aNewMasterIsTakenOverByTypingIt() throws Exception {
        assertEquals(0, waiting().size());
        pc.setMaster(new ReEntry.Master(secret(MASTER), null), secret(NEW), null);
        JsonNode change = arrives();
        String token = change.get("token").asText();
        assertEquals("master", change.at("/slot/kind").asText());
        assertEquals("PC", change.at("/from/0/label").asText());
        assertTrue(change.at("/from/0/at").asText().startsWith("20"));
        assertTrue(change.get("added").asBoolean() && change.get("possible").asBoolean());
        assertFalse(change.get("conflict").asBoolean() || change.get("needsKeyFile").asBoolean()
                || change.get("dropsKeyFile").asBoolean());

        refused(401, "WRONG_MASTER", null, send("POST", "/api/sync/slots/master", token, "", MASTER));
        assertEquals(400, send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, token).statusCode(), "it must be typed");
        assertEquals(1, waiting().size());
        long before = state().get("slotNews").asLong();
        done(send("POST", "/api/sync/slots/master", token, "", NEW));
        assertNotEquals(before, state().get("slotNews").asLong());
        assertEquals(0, waiting().size());
        refused(409, "SLOT_CHANGE_REFUSED", "GONE", send("POST", "/api/sync/slots/master", token, "", NEW));
        app.lockVault();
        refused(401, "WRONG_MASTER", null, unlock(MASTER));
        done(unlock(NEW));
        assertTrue(state().get("masterAtUnlock").isNull());
    }

    @Test
    void theLockScreenHearsOfANewMaster() throws Exception {
        assertTrue(state().get("waitingMaster").isNull());
        pc.setMaster(new ReEntry.Master(secret(MASTER), null), secret(NEW), null);
        arrives();
        assertTrue(state().get("waitingMaster").isNull(), "only while locked");
        app.lockVault();
        assertFalse(state().at("/waitingMaster/keyFile").asBoolean(true));
        done(unlock(NEW));
        assertEquals("TAKEN_OVER", state().get("masterAtUnlock").asText());
        assertEquals(0, waiting().size());
        app.lockVault();
        assertTrue(state().get("waitingMaster").isNull());
        assertTrue(state().get("masterAtUnlock").isNull());
    }

    @Test
    void aRecoveryCodeNeedsAReEntry() throws Exception {
        newRecoveryCode(pc);
        String token = arrives().get("token").asText();
        refused(401, "WRONG_MASTER", null, send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", NEW, token));
        refused(409, "SLOT_CHANGE_REFUSED", "NOT_POSSIBLE", send("POST", "/api/sync/slots/keep", RE_ENTRY, "", MASTER, token));
        refused(409, "SLOT_CHANGE_REFUSED", "GONE",
                send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, "0".repeat(64)));
        refused(400, "MALFORMED_REQUEST", null, send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, "x"));
        assertEquals(400, send("POST", "/api/sync/slots/master", token, "", MASTER).statusCode(), "not a master passphrase");
        assertEquals(1, waiting().size());
        done(send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, token));
        assertEquals(0, waiting().size());
        assertEquals(2, state().at("/recoveryCode/sequence").asInt());
    }

    @Test
    void aCodeMadeHereMeanwhileIsNotReplaced() throws Exception {
        newRecoveryCode(pc);
        String token = arrives().get("token").asText();
        try (RecoveryCodeOffer offer = app.offerRecoveryCode(new ReEntry.Master(secret(MASTER), null))) {
            app.commitRecoveryCode(TestVaults.confirm(offer));
        }
        String own = state().at("/recoveryCode/created").asText();
        refused(409, "SLOT_CHANGE_REFUSED", "GONE", send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, token));
        assertEquals(own, state().at("/recoveryCode/created").asText());
        assertTrue(waiting().get(0).get("conflict").asBoolean());
    }

    @Test
    void inAConflictTheOwnOneCanStay() throws Exception {
        try (RecoveryCodeOffer offer = app.offerRecoveryCode(new ReEntry.Master(secret(MASTER), null))) {
            app.commitRecoveryCode(TestVaults.confirm(offer));
        }
        String own = state().at("/recoveryCode/created").asText();
        newRecoveryCode(pc);
        JsonNode change = arrives();
        assertTrue(change.get("conflict").asBoolean());
        done(send("POST", "/api/sync/slots/keep", RE_ENTRY, "", MASTER, change.get("token").asText()));
        assertEquals(0, waiting().size());
        assertEquals(own, state().at("/recoveryCode/created").asText());
    }

    @Test
    void aLockedVaultAndOneWithoutSyncTellAndDoNothing() throws Exception {
        String token = "0".repeat(64);
        app.lockVault();
        refused(423, "VAULT_LOCKED", null, send("GET", "/api/sync/slots"));
        refused(423, "VAULT_LOCKED", null, send("POST", "/api/sync/slots/master", token, "", NEW));
        refused(423, "VAULT_LOCKED", null, send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, token));
        refused(423, "VAULT_LOCKED", null, send("POST", "/api/sync/slots/keep", RE_ENTRY, "", MASTER, token));
        app.unlockVault(secret(MASTER), null);
        app.leaveSync(false);
        refused(409, "SYNC_OFF", null, send("GET", "/api/sync/slots"));
        refused(409, "SYNC_OFF", null, send("POST", "/api/sync/slots/master", token, "", NEW));
        refused(409, "SYNC_OFF", null, send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, token));
        refused(409, "SYNC_OFF", null, send("POST", "/api/sync/slots/keep", RE_ENTRY, "", MASTER, token));
    }

    @Test
    void inAConflictOfMastersEitherCanStay() throws Exception {
        String mine = "the passphrase of the mac";
        app.setMaster(new ReEntry.Master(secret(MASTER), null), secret(mine), null);
        pc.setMaster(new ReEntry.Master(secret(MASTER), null), secret(NEW), null);
        JsonNode change = arrives();
        assertTrue(change.get("conflict").asBoolean());
        refused(401, "WRONG_MASTER", null, send("POST", "/api/sync/slots/keep", RE_ENTRY, "", NEW, change.get("token").asText()));
        done(send("POST", "/api/sync/slots/keep", RE_ENTRY, "", mine, change.get("token").asText()));
        assertEquals(0, waiting().size());
        app.lockVault();
        refused(401, "WRONG_MASTER", null, unlock(NEW));
        done(unlock(mine));
        pc.setMaster(new ReEntry.Master(secret(NEW), null), secret("another one of the pc"), null);
        change = arrives();
        assertTrue(change.get("conflict").asBoolean());
        done(send("POST", "/api/sync/slots/master", change.get("token").asText(), "", "another one of the pc"));
        app.lockVault();
        refused(401, "WRONG_MASTER", null, unlock(mine));
        done(unlock("another one of the pc"));
    }

    @Test
    void theKeyFileOfTheNewMasterIsAskedForAndADroppedOneIsSaid() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM); KeyFile other = KeyFile.generate(RANDOM)) {
            pc.setMaster(new ReEntry.Master(secret(MASTER), null), secret(NEW), keyFile);
            JsonNode change = arrives();
            String token = change.get("token").asText();
            assertTrue(change.get("needsKeyFile").asBoolean());
            assertFalse(change.get("dropsKeyFile").asBoolean());
            refused(400, "KEY_FILE_REQUIRED", null, send("POST", "/api/sync/slots/master", token, "", NEW));
            refused(401, "WRONG_KEY_FILE", null, send("POST", "/api/sync/slots/master", token, text(other), NEW));
            assertFalse(app.requiresKeyFile());
            done(send("POST", "/api/sync/slots/master", token, text(keyFile), NEW));
            assertTrue(app.requiresKeyFile());

            pc.setMaster(new ReEntry.Master(secret(NEW), keyFile), secret("without a key file"), null);
            change = arrives();
            assertTrue(change.get("dropsKeyFile").asBoolean());
            assertTrue(app.requiresKeyFile(), "not before the user said so");
        }
    }

    private static String text(KeyFile keyFile) {
        return new String(keyFile.encode(), StandardCharsets.US_ASCII);
    }

    private String pcId() throws Exception {
        JsonNode devices = json(send("GET", "/api/sync")).get("devices");
        for (JsonNode device : devices) {
            if (device.get("label").asText().equals("PC")) {
                return device.get("id").asText();
            }
        }
        return null;
    }

    @Test
    void anotherComputerIsRemovedAndHearsOfIt() throws Exception {
        done(send("POST", "/api/sync/now"));
        until("the PC is known", () -> pcId() != null);
        String id = pcId();
        until("synced", () -> state().path("sync").path("state").asText().equals("SYNCED"));
        refused(401, "WRONG_MASTER", null, send("POST", "/api/sync/devices/remove", RE_ENTRY, "", "not this one", id, ""));
        refused(400, "MALFORMED_REQUEST", null, send("POST", "/api/sync/devices/remove", RE_ENTRY, "", MASTER, "PC", ""));
        refused(400, "MALFORMED_REQUEST", null, send("POST", "/api/sync/devices/remove", RE_ENTRY, "", MASTER, id, "yes"));
        refused(409, "SYNC_DEVICE_REFUSED", "GONE", send("POST", "/api/sync/devices/remove", RE_ENTRY, "", MASTER, "00000000", ""));
        assertEquals(id, pcId());
        Map<Path, FileTime> before = published();
        done(send("POST", "/api/sync/devices/remove", RE_ENTRY, "", MASTER, id, ""));
        assertEquals(null, pcId());
        done(send("POST", "/api/sync/now"));
        // the PC reads only after that: Windows replaces no file that is being read, and the app tries again after a minute
        until("the app tells the others", () -> !published().equals(before));
        until("the PC hears of it", () -> {
            try {
                TestVaults.syncCycle(pc);
                return false;
            } catch (IllegalStateException | AssertionError | app.hatchlock.sync.SyncSetupException e) {
                return true;
            }
        });
    }

    /** The snapshots in the folder and when each was written, without opening one. */
    private Map<Path, FileTime> published() throws Exception {
        Map<Path, FileTime> files = new HashMap<>();
        try (DirectoryStream<Path> found = Files.newDirectoryStream(cloud.resolve("family"), "*.hlsync")) {
            for (Path file : found) {
                files.put(file, Files.getLastModifiedTime(file));
            }
        } catch (NoSuchFileException e) { // replaced just now
            return published();
        }
        return files;
    }

    @Test
    void aComputerWhoseFileCannotBeTakenInIsRemovedOnlyIfTheUserInsists() throws Exception {
        done(send("POST", "/api/sync/now"));
        until("the PC is known", () -> pcId() != null);
        String id = pcId();
        Path file = cloud.resolve("family").resolve(id + ".hlsync");
        byte[] content = Files.readAllBytes(file);
        content[content.length - 1] ^= 1;
        TestVaults.syncCycle(pc);
        Files.write(file, java.util.Arrays.copyOf(content, content.length - 1));
        done(send("POST", "/api/sync/now"));
        until("refused", () -> {
            HttpResponse<String> answer = send("POST", "/api/sync/devices/remove", RE_ENTRY, "", MASTER, id, "");
            return answer.statusCode() == 409 && answer.body().contains("NOT_SYNCED") && app.syncOverview().state()
                    == SyncOverview.State.SYNCED;
        });
        assertEquals(id, pcId());
        done(send("POST", "/api/lock"));
        assertEquals(2, unlock(MASTER).statusCode() / 100);
        until("synced again", () -> state().path("sync").path("state").asText().equals("SYNCED"));
        refused(409, "SYNC_DEVICE_REFUSED", "NOT_SYNCED", send("POST", "/api/sync/devices/remove", RE_ENTRY, "", MASTER, id, ""));
        done(send("POST", "/api/sync/devices/remove", RE_ENTRY, "", MASTER, id, "anyway"));
        assertEquals(null, pcId());
    }

    @Test
    void aComputerThatWasRemovedDecidesNothing() throws Exception {
        newRecoveryCode(pc);
        String token = arrives().get("token").asText();
        TestVaults.removeFromSync(pc, json(send("GET", "/api/sync")).at("/devices/0/id").asText());
        TestVaults.syncCycle(pc);
        done(send("POST", "/api/sync/now"));
        until("removed", () -> state().at("/sync/problem").asText().equals("REMOVED"));
        refused(409, "SLOT_CHANGE_REFUSED", "REMOVED", send("POST", "/api/sync/slots/confirm", RE_ENTRY, "", MASTER, token));
    }

}
