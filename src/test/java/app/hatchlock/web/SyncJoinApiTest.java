package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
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
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Joining a synced vault over the API (concept folder-sync 8.2): another computer filled the folder. */
@Timeout(120)
class SyncJoinApiTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Runs something before a key is derived, on the thread of whoever derives it. */
    private static final class HookedKdf implements KeyDerivationFunction {
        private final FastTestKdf fast = new FastTestKdf();
        private volatile Runnable before = () -> {
        };

        @Override
        public Secret deriveKey(Secret passphrase, byte[] salt, KdfParameters parameters) {
            Runnable once = before;
            before = () -> {
            };
            once.run();
            return fast.deriveKey(passphrase, salt, parameters);
        }
    }

    private final HookedKdf kdf = new HookedKdf();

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
        app = new SwitchableVault(new VaultDirectory(vaults), "vault", kdf, RANDOM);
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

    private HttpResponse<String> join(String name, String folder, String file, String epoch, String label, String master)
            throws Exception {
        return join(name, folder, file, epoch, label, "", master);
    }

    private HttpResponse<String> join(String name, String folder, String file, String epoch, String label, String keyFile,
                                      String master) throws Exception {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        for (String field : new String[] {name, folder, file, epoch, label, keyFile, master}) {
            byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
            frame.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            frame.writeBytes(bytes);
        }
        String url = server.launchUrl();
        return client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + "/api/sync/join"))
                .header("Authorization", "Bearer " + url.substring(url.indexOf("#token=") + 7))
                .header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(frame.toByteArray())).build(), HttpResponse.BodyHandlers.ofString());
    }

    /** The other computer's vault, whose snapshot is in the folder; gives the vault's folder. */
    private String macPublishes() throws Exception {
        return macPublishes(null);
    }

    private String macPublishes(KeyFile keyFile) throws Exception {
        Path file = Files.createDirectory(dir.resolve("mac")).resolve("vault.db");
        try (SqliteVault mac = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            TestVaults.create(mac, master(), keyFile);
            mac.add(new EntryDraft("mac.example", "", "user", ""), PasswordPolicy.DEFAULT);
            TestVaults.sync(mac, cloud, "family", "Mac");
            TestVaults.syncCycle(mac);
        }
        return cloud.resolve("family").toString();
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

    private static final String MASTER = "a long master passphrase";

    @Test
    void aSyncedVaultIsAddedAndOpened() throws Exception {
        String folder = macPublishes();
        app.lockVault(); // it needs no open vault
        assertEquals("NONE", json(send("GET", "/api/sync/join", null)).get("result").asText());
        JsonNode joined = json(join("family", folder, "", "", " PC ", MASTER));
        assertEquals("JOINED", joined.get("result").asText());
        assertEquals("Mac", joined.get("device").asText());
        assertFalse(joined.get("removed").asBoolean());
        assertEquals(joined, json(send("GET", "/api/sync/join", null)));
        JsonNode state = json(send("GET", "/api/state", null));
        assertEquals("UNLOCKED", state.get("state").asText());
        assertEquals("family", state.get("vault").get("name").asText());
        assertFalse(sync().isNull());
        assertEquals("mac.example", app.entries().getFirst().draft().site());
        assertEquals("PC", json(send("GET", "/api/sync", null)).get("label").asText());
        refused(409, "VAULT_EXISTS", null, null, join("family", folder, "", "", "PC", MASTER));
    }

    @Test
    void whatCannotBeJoinedSaysWhyAndLeavesNothing() throws Exception {
        String folder = macPublishes();
        refused(401, "WRONG_MASTER", null, null, join("family", folder, "", "", "PC", "another long passphrase"));
        refused(401, "WRONG_MASTER", null, null, send("GET", "/api/sync/join", null));
        refused(400, "VALUE_REQUIRED", "what", "master", join("family", folder, "", "", "PC", ""));
        refused(400, "VALUE_REQUIRED", "what", "folder", join("family", "", "", "", "PC", MASTER));
        refused(400, "SYNC_FOLDER_INVALID", "problem", "network", join("family", "//host/share/family", "", "", "PC", MASTER));
        refused(400, "VAULT_NAME_INVALID", null, null, join("", folder, "", "", "PC", MASTER));
        refused(409, "SYNC_SETUP_REFUSED", "problem", "LABEL", join("family", folder, "", "", "", MASTER));
        String empty = Files.createDirectory(cloud.resolve("empty")).toString();
        HttpResponse<String> none = join("family", empty, "", "", "PC", MASTER);
        refused(409, "SYNC_SETUP_REFUSED", "problem", "NO_SNAPSHOT", none);
        assertFalse(none.body().contains("empty"), "no paths");
        assertFalse(Files.exists(vaults.resolve("family.db")));
        assertEquals("vault", app.currentName());
    }

    @Test
    void theUserChoosesIfAFileCannotBeRead() throws Exception {
        String folder = macPublishes();
        Path real;
        try (Stream<Path> files = Files.list(Path.of(folder))) {
            real = files.filter(file -> file.toString().endsWith(".hlsync")).findFirst().orElseThrow();
        }
        byte[] content = Files.readAllBytes(real);
        Files.write(Path.of(folder, "0badf00d.hlsync"), java.util.Arrays.copyOf(content, 40));
        HttpResponse<String> answer = join("family", folder, "", "", "PC", MASTER);
        refused(409, "SYNC_JOIN_CHOICE", "tooMany", "false", answer);
        JsonNode body = JSON.readTree(answer.body());
        assertEquals("0badf00d.hlsync", body.get("unread").get(0).asText());
        JsonNode choice = body.get("choices").get(0);
        assertEquals("Mac", choice.get("device").asText());
        assertEquals("master", choice.get("slots").get(0).get("kind").asText());
        assertTrue(choice.get("recoveryCode").get("exists").asBoolean());
        assertFalse(Files.exists(vaults.resolve("family.db")));
        assertEquals("JOINED", json(join("family", folder, choice.get("file").asText(), choice.get("epoch").asText(), "PC",
                MASTER)).get("result").asText());
    }

    /** Starts a join whose key derivation hangs, does something, lets it go on, and gives what came of it. */
    private HttpResponse<String> meanwhile(Action action) throws Exception {
        String folder = macPublishes();
        CountDownLatch goOn = new CountDownLatch(1);
        kdf.before = () -> {
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        };
        server.joinAnswers(Duration.ofMillis(300));
        try {
            HttpResponse<String> answer = join("family", folder, "", "", "PC", MASTER);
            assertEquals(202, answer.statusCode(), answer.body());
            assertEquals("RUNNING", JSON.readTree(answer.body()).get("result").asText());
            assertEquals("RUNNING", json(send("GET", "/api/sync/join", null)).get("result").asText());
            refused(409, "SYNC_JOINING", null, null, join("second", folder, "", "", "PC", MASTER));
            action.run();
        } finally {
            goOn.countDown();
        }
        HttpResponse<String> answer = send("GET", "/api/sync/join", null);
        long end = System.nanoTime() + 60_000_000_000L;
        while (answer.body().contains("RUNNING")) {
            assertTrue(System.nanoTime() < end);
            Thread.sleep(20);
            answer = send("GET", "/api/sync/join", null);
        }
        return answer;
    }

    private interface Action {
        void run() throws Exception;
    }

    @Test
    void aSlowJoinGoesOnAndIsToldUntilTheNextLock() throws Exception {
        assertEquals("JOINED", json(meanwhile(() -> { })).get("result").asText());
        assertEquals("family", app.currentName());
        app.announceLock();
        app.lockVault();
        assertEquals("NONE", json(send("GET", "/api/sync/join", null)).get("result").asText());
    }

    @Test
    void askingForItKeepsNoVaultOpen() {
        assertTrue(ApiHandler.passive("GET", "/api/sync/join"));
        assertFalse(ApiHandler.passive("POST", "/api/sync/join"));
    }

    @Test
    void whatAPageLoadsAfterAMergeKeepsNoVaultOpen() {
        for (String path : new String[] {"/api/entries", "/api/trash", "/api/sync/slots", "/api/sync/new-devices"}) {
            assertTrue(ApiHandler.passive("GET", path), path);
            assertFalse(ApiHandler.passive("POST", path), path);
        }
        assertFalse(ApiHandler.passive("GET", "/api/sync"));
        assertFalse(ApiHandler.passive("GET", "/api/entries/0/attachments"));
    }

    /** After a lock: until then the join may still have files open. */
    private void untilItHasEnded() throws Exception {
        long end = System.nanoTime() + 60_000_000_000L;
        while (send("GET", "/api/sync/join", null).statusCode() == 200) {
            assertTrue(System.nanoTime() < end);
            Thread.sleep(20);
        }
    }

    @Test
    void aLockEndsIt() throws Exception {
        meanwhile(() -> {
            assertEquals(204, send("POST", "/api/lock", null).statusCode());
            assertEquals("NONE", json(send("GET", "/api/sync/join", null)).get("result").asText(),
                    "at once, also while its folder does not answer: it opens nothing any more");
            refused(409, "SYNC_JOINING", null, null, join("second", dir.resolve("nowhere").resolve("family").toString(), "", "", "PC", MASTER));
        });
        untilItHasEnded();
        refused(409, "VAULT_STATE", null, null, send("GET", "/api/sync/join", null));
        assertEquals("vault", app.currentName());
        assertFalse(Files.exists(vaults.resolve("family.db")));
    }

    /** What is typed for that vault must not end up in the joined one, which others read. */
    @Test
    void aVaultThatTheUserWentToMeanwhileStaysOpen() throws Exception {
        refused(409, "VAULT_STATE", null, null, meanwhile(() -> {
            app.openNew("work");
            TestVaults.create(app, master());
        }));
        assertEquals("work", app.currentName());
        app.add(new EntryDraft("work.example", "", "user", ""), PasswordPolicy.DEFAULT);
        assertFalse(Files.exists(vaults.resolve("family.db")));
    }

    @Test
    void noChoiceIsToldAfterALock() throws Exception {
        String folder = macPublishes();
        Files.write(Path.of(folder, "0badf00d.hlsync"), new byte[40]);
        kdf.before = () -> {
            app.announceLock();
            app.lockVault();
        };
        refused(409, "VAULT_STATE", null, null, join("family", folder, "", "", "PC", MASTER));
    }

    /** A lock before the request gave up waiting: "it goes on" would be wrong. */
    @Test
    void aRequestThatWaitsHearsOfTheLock() throws Exception {
        String folder = macPublishes();
        CountDownLatch goOn = new CountDownLatch(1);
        kdf.before = () -> {
            app.announceLock();
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        };
        server.joinAnswers(Duration.ofMillis(300));
        try {
            refused(409, "VAULT_STATE", null, null, join("family", folder, "", "", "PC", MASTER));
        } finally {
            goOn.countDown();
        }
        untilItHasEnded();
    }

    /** The request waits for the vault behind an unlock, and the lock comes after it. */
    @Test
    void aLockThatComesWhileTheRequestStillWaitsCounts() throws Exception {
        String folder = macPublishes();
        app.lockVault();
        CountDownLatch deriving = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        kdf.before = () -> {
            deriving.countDown();
            try {
                goOn.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        };
        Thread unlock = Thread.ofPlatform().start(() -> {
            try {
                app.unlockVault(master());
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
        deriving.await();
        java.util.concurrent.FutureTask<HttpResponse<String>> join = new java.util.concurrent.FutureTask<>(
                () -> join("family", folder, "", "", "PC", MASTER));
        Thread.ofPlatform().daemon().start(join);
        Thread.sleep(500); // it waits for the vault by now; if not, the test proves less, but does not fail
        app.announceLock();
        goOn.countDown();
        unlock.join();
        app.lockVault();
        refused(409, "VAULT_STATE", null, null, join.get());
        assertFalse(Files.exists(vaults.resolve("family.db")));
    }

    @Test
    void aSwitchThatFailsEndsNothing() throws Exception {
        try (SqliteVault busy = SqliteVault.open(vaults.resolve("busy.db"), new FastTestKdf(), RANDOM)) {
            TestVaults.create(busy, master());
            assertEquals("JOINED", json(meanwhile(() ->
                    refused(409, "VAULT_IN_USE", null, null, send("POST", "/api/vaults/open", java.util.Map.of("name", "busy")))))
                    .get("result").asText());
        }
    }

    @Test
    void anUnlockMeanwhileKeepsThatVault() throws Exception {
        app.lockVault();
        refused(409, "VAULT_STATE", null, null, meanwhile(() -> app.unlockVault(master())));
        assertEquals("vault", app.currentName());
        assertEquals("UNLOCKED", app.state().name());
    }

    @Test
    void anInternalErrorIsNoAnswerAboutTheOpenVault() throws Exception {
        String folder = macPublishes();
        app.lockVault();
        for (Throwable thrown : new Throwable[] {new OutOfMemoryError("full"), new IllegalStateException("unforeseen"),
                new java.util.NoSuchElementException("unforeseen")}) {
            kdf.before = () -> {
                if (thrown instanceof Error error) {
                    throw error;
                }
                throw (RuntimeException) thrown;
            };
            refused(500, "INTERNAL_ERROR", null, null, join("family", folder, "", "", "PC", MASTER));
        }
        assertEquals("JOINED", json(join("family", folder, "", "", "PC", MASTER)).get("result").asText());
    }

    @Test
    void aVaultWithAKeyFileNeedsIt() throws Exception {
        try (KeyFile right = KeyFile.generate(RANDOM); KeyFile wrong = KeyFile.generate(RANDOM)) {
            String text = new String(right.encode(), StandardCharsets.UTF_8);
            String folder = macPublishes(right);
            refused(400, "KEY_FILE_REQUIRED", null, null, join("family", folder, "", "", "PC", MASTER));
            refused(401, "WRONG_KEY_FILE", null, null, join("family", folder, "", "", "PC",
                    new String(wrong.encode(), StandardCharsets.UTF_8), MASTER));
            assertEquals("JOINED", json(join("family", folder, "", "", "PC", text, MASTER)).get("result").asText());
        }
    }
}
