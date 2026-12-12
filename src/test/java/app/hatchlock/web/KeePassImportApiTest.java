package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.importer.KdbxTestFiles;
import app.hatchlock.vault.SwitchableVault;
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
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicLong;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The import of a KeePass database over HTTP (docs/API.md, "KeePass database"): a job that the browser starts, asks
 * for its progress, fetches once or cancels; the errors of the synchronous import come back from the job.
 */
class KeePassImportApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private final AtomicLong nanos = new AtomicLong();
    private final AtomicLong millis = new AtomicLong(1_700_000_000_000L);
    private SwitchableVault vaults;
    private WebServer server;
    private String base;
    private String token;

    @BeforeEach
    void start() throws Exception {
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), new SecureRandom());
        server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", null, () -> false, nanos::get, millis::get);
        base = "http://127.0.0.1:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        HttpResponse<byte[]> offer = send("POST", "/api/slots/recovery/new", null);
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = new String(offer.body(), UTF_8).substring("spmr1:".length()).split("-");
        HttpResponse<byte[]> created = send("POST", "/api/vault", SecretFrameTest.frame("".getBytes(UTF_8),
                MASTER.getBytes(UTF_8), groups[Integer.parseInt(numbers[0]) - 1].getBytes(UTF_8),
                groups[Integer.parseInt(numbers[1]) - 1].getBytes(UTF_8)));
        assertEquals(204, created.statusCode());
    }

    @AfterEach
    void stop() {
        server.close();
        vaults.close();
    }

    private HttpResponse<byte[]> send(String method, String path, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (body != null) {
            request.header("Content-Type", "application/octet-stream");
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private static JsonNode read(HttpResponse<byte[]> response) throws Exception {
        return JSON.readTree(response.body());
    }

    private String startJob(String mode, String password, byte[] keyFile, byte[] file) throws Exception {
        HttpResponse<byte[]> started = send("POST", "/api/import/keepass?mode=" + mode,
                SecretFrameTest.frame(password.getBytes(UTF_8), keyFile == null ? new byte[0] : keyFile, file));
        assertEquals(202, started.statusCode(), new String(started.body(), UTF_8));
        return read(started).get("job").asText();
    }

    /** Polls until the job ends; its last answer. */
    private HttpResponse<byte[]> finish(String job) throws Exception {
        for (int i = 0; i < 600; i++) {
            HttpResponse<byte[]> polled = send("GET", "/api/import/jobs/" + job, null);
            if (polled.statusCode() != 200 || !read(polled).get("state").asText().equals("running")) {
                return polled;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("the job did not end");
    }

    @Test
    void previewThenImportAsJobs() throws Exception {
        byte[] file = KdbxTestFiles.database("kp", null, 10, false);
        HttpResponse<byte[]> preview = finish(startJob("preview", "kp", null, file));
        assertEquals(200, preview.statusCode());
        JsonNode result = read(preview).get("result");
        assertEquals("done", read(preview).get("state").asText());
        assertEquals("KeePass (KDBX 4)", result.get("format").asText());
        assertEquals(2, result.get("count").asInt());
        assertEquals(1, result.get("skipped").asInt());
        assertFalse(preview.toString().contains("kdbx-password"));
        assertFalse(new String(preview.body(), UTF_8).contains("kdbx-password"), "no password in a preview");
        assertTrue(new String(preview.body(), UTF_8).contains("LOST_IN_TRASH"));
        String job = read(send("POST", "/api/import/keepass?mode=preview",
                SecretFrameTest.frame("kp".getBytes(UTF_8), new byte[0], file))).get("job").asText();
        finish(job);
        assertEquals(404, send("GET", "/api/import/jobs/" + job, null).statusCode(), "fetched once");

        HttpResponse<byte[]> imported = finish(startJob("import", "kp", null, file));
        assertEquals(200, imported.statusCode());
        assertEquals(2, read(imported).get("result").get("imported").asInt());
        JsonNode entries = read(send("GET", "/api/entries", null));
        assertEquals(2, entries.size());
    }

    @Test
    void aWrongPasswordIsTheErrorOfTheJob() throws Exception {
        byte[] file = KdbxTestFiles.database("kp", null, 10, false);
        HttpResponse<byte[]> wrong = finish(startJob("preview", "wrong", null, file));
        assertEquals(401, wrong.statusCode());
        assertEquals("KDBX_WRONG_KEY", read(wrong).get("reason").asText());

        HttpResponse<byte[]> noKeePass = send("POST", "/api/import/keepass?mode=preview",
                SecretFrameTest.frame("kp".getBytes(UTF_8), new byte[0], "name,password\n".getBytes(UTF_8)));
        assertEquals(400, noKeePass.statusCode());
        assertEquals("KDBX_INVALID", read(noKeePass).get("reason").asText());

        byte[] keyFile = new byte[32];
        byte[] withKey = KdbxTestFiles.database(null, keyFile, 10, false);
        HttpResponse<byte[]> opened = finish(startJob("preview", "", keyFile, withKey));
        assertEquals(200, opened.statusCode(), new String(opened.body(), UTF_8));
    }

    @Test
    void aCancelledJobIsGoneAndImportsNothing() throws Exception {
        byte[] file = KdbxTestFiles.database("kp", null, 650_000_000L, true);
        String job = startJob("import", "kp", null, file);
        JsonNode running = null;
        for (int i = 0; i < 200 && (running == null || !running.get("phase").asText().equals("key")); i++) {
            running = read(send("GET", "/api/import/jobs/" + job, null));
            Thread.sleep(10);
        }
        assertEquals("running", running.get("state").asText());
        assertEquals("key", running.get("phase").asText());
        assertTrue(running.get("estimateMillis").asLong() > 0);
        assertEquals(204, send("POST", "/api/import/jobs/" + job + "/cancel", null).statusCode());
        assertEquals(404, send("GET", "/api/import/jobs/" + job, null).statusCode());
        assertEquals(0, read(send("GET", "/api/entries", null)).size());
    }

    @Test
    void aSecondTabGetsConflictWhileAJobRuns() throws Exception {
        String job = startJob("preview", "kp", null, KdbxTestFiles.database("kp", null, 650_000_000L, true));
        HttpResponse<byte[]> second = send("POST", "/api/import/keepass?mode=preview",
                SecretFrameTest.frame("kp".getBytes(UTF_8), new byte[0], KdbxTestFiles.database("kp", null, 10, false)));
        assertEquals(409, second.statusCode());
        assertEquals("IMPORT_RUNNING", read(second).get("reason").asText());
        assertEquals(204, send("POST", "/api/import/jobs/" + job + "/cancel", null).statusCode());
        HttpResponse<byte[]> after = finish(startJob("preview", "kp", null, KdbxTestFiles.database("kp", null, 10, false)));
        assertEquals(200, after.statusCode(), "a new job once the first was cancelled");
    }

    @Test
    void cancelAndStartAgainNeverQueuesKeyDerivations() throws Exception {
        byte[] slow = KdbxTestFiles.slowArgon2(256, 16); // a few seconds of Argon2d that cannot be stopped
        int before = app.hatchlock.crypto.ForeignKdf.kdbxArgon2Runs();
        String first = startJob("preview", "kp", null, slow);
        for (int i = 0; i < 200 && read(send("GET", "/api/import/jobs/" + first, null)).get("phase").asText()
                .matches("waiting|starting"); i++) {
            Thread.sleep(10);
        }
        assertEquals(204, send("POST", "/api/import/jobs/" + first + "/cancel", null).statusCode());
        String job = null;
        for (int i = 0; i < 3; i++) {
            job = startJob("preview", "kp", null, slow);
            assertEquals("waiting", read(send("GET", "/api/import/jobs/" + job, null)).get("phase").asText(),
                    "behind the run that cannot be stopped");
            assertEquals(204, send("POST", "/api/import/jobs/" + job + "/cancel", null).statusCode());
        }
        // the last job waits too, then opens the small file once the one run has ended
        HttpResponse<byte[]> last = finish(startJob("preview", "kp", null, KdbxTestFiles.database("kp", null, 10, false)));
        assertEquals(200, last.statusCode());
        assertEquals(before + 1, app.hatchlock.crypto.ForeignKdf.kdbxArgon2Runs(), "only the first run ever started");
    }

    @Test
    void aJobEndsWithItsSession() throws Exception {
        String job = startJob("import", "kp", null, KdbxTestFiles.database("kp", null, 650_000_000L, true));
        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        assertEquals(404, send("GET", "/api/import/jobs/" + job, null).statusCode(), "the lock cancelled it");
        HttpResponse<byte[]> unlocked = send("POST", "/api/unlock",
                KdbxTestFiles.concat(new byte[]{0, 0}, MASTER.getBytes(UTF_8)));
        assertEquals(204, unlocked.statusCode());
        assertEquals(404, send("GET", "/api/import/jobs/" + job, null).statusCode(), "dropped with the old session");
        assertEquals(0, read(send("GET", "/api/entries", null)).size());
    }

    @Test
    void anImportThatRanAcrossALockIsReportedAfterTheUnlock() throws Exception {
        String job = startJob("import", "kp", null, KdbxTestFiles.database("kp", null, 10, false));
        for (int i = 0; i < 600 && read(send("GET", "/api/entries", null)).size() < 2; i++) {
            Thread.sleep(10); // the transaction has committed, its outcome is not fetched yet
        }
        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        assertEquals(423, send("GET", "/api/import/jobs/" + job, null).statusCode());
        assertEquals(204, send("POST", "/api/unlock", KdbxTestFiles.concat(new byte[]{0, 0}, MASTER.getBytes(UTF_8)))
                .statusCode());
        HttpResponse<byte[]> outcome = send("GET", "/api/import/jobs/" + job, null);
        assertEquals(200, outcome.statusCode(), "not lost with the session: no second import by mistake");
        assertEquals(2, read(outcome).get("result").get("imported").asInt());
        String body = new String(outcome.body(), UTF_8);
        assertFalse(body.contains("Gone") || body.contains("KeePass") || body.contains("kp@example.com"),
                "after the lock only counts and codes remain: " + body);
        assertEquals("ITEM_IN_TRASH", read(outcome).get("result").get("warningDetails").get(0).get("reason").asText());
        assertEquals(0, read(outcome).get("result").get("warnings").size());
    }
}
