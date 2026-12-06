package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.NewerFormats;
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
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The recovery code in the API (docs/API.md): a new vault gets its code before it is created, the
 * mandatory step ({@code RECOVERY_CODE_REQUIRED}), "Forgot your master passphrase?" with the
 * restricted state {@code RECOVERING}, which refuses every other endpoint, and a new code from the
 * Security dialog with a re-entry. On a real vault (fast test KDF).
 */
class RecoveryCodeApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW_MASTER = "the new master passphrase";
    private static final String M = "\u0001"; // kind byte of a master re-entry
    private static final String NO_KEY_FILE = "\u0000";
    private static final java.util.function.BooleanSupplier NO_BUDGET = () -> false;
    private static final ObjectMapper JSON = new ObjectMapper();

    /** Every endpoint of the API besides the state, with a body where one is needed (the content does not matter). */
    private static final List<String[]> ENDPOINTS = List.of(
            new String[] {"POST", "/api/vault"}, new String[] {"POST", "/api/unlock"},
            new String[] {"POST", "/api/slots/recovery/new"}, new String[] {"POST", "/api/slots/recovery"},
            new String[] {"POST", "/api/recover/start"}, new String[] {"POST", "/api/recover/finish"},
            new String[] {"GET", "/api/entries"}, new String[] {"POST", "/api/entries"}, new String[] {"POST", "/api/entries/import"},
            new String[] {"POST", "/api/entries/import-with-master"}, new String[] {"POST", "/api/entries/stored"},
            new String[] {"POST", "/api/import/csv?mode=preview"}, new String[] {"POST", "/api/import/age?mode=preview"},
            new String[] {"POST", "/api/export/age"}, new String[] {"POST", "/api/export/csv"},
            new String[] {"PUT", "/api/vault/master"}, new String[] {"POST", "/api/vault/update"},
            new String[] {"GET", "/api/vault/backups"}, new String[] {"POST", "/api/vault/backups/trash"},
            new String[] {"POST", "/api/policy"}, new String[] {"POST", "/api/keyfile/new"},
            new String[] {"GET", "/api/vaults"}, new String[] {"POST", "/api/vaults/open"}, new String[] {"POST", "/api/vaults"},
            new String[] {"POST", "/api/vaults/rename"}, new String[] {"POST", "/api/vaults/delete"},
            new String[] {"POST", "/api/vaults/backup"},
            new String[] {"PUT", "/api/entries/00000000-0000-4000-8000-000000000000"},
            new String[] {"DELETE", "/api/entries/00000000-0000-4000-8000-000000000000"},
            new String[] {"POST", "/api/entries/00000000-0000-4000-8000-000000000000/rotate"},
            new String[] {"POST", "/api/entries/00000000-0000-4000-8000-000000000000/password"},
            new String[] {"PUT", "/api/entries/00000000-0000-4000-8000-000000000000/password"},
            new String[] {"POST", "/api/ping"}, new String[] {"POST", "/api/passphrase"}, new String[] {"POST", "/api/lock"});

    /** Allowed in both restricted states: reading the state, a suggestion, the keep-alive and lock (which cancels). */
    private static final Set<String> ALWAYS = Set.of("POST /api/ping", "POST /api/passphrase", "POST /api/lock");

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    /** The server's clocks (monotonic, wall): they move only when a test moves them. */
    private static final int IDLE_SECONDS = 600;
    private final java.util.concurrent.atomic.AtomicLong nanos = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong millis = new java.util.concurrent.atomic.AtomicLong(1_700_000_000_000L);
    private WebServer server;
    private SwitchableVault vaults;
    private String base;
    private String token;

    private void start() throws IOException {
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), new SecureRandom());
        server = WebServer.start(vaults, new SecureRandom(), IDLE_SECONDS, "/web-test", null, NO_BUDGET, nanos::get, millis::get);
        base = "http://127.0.0.1:" + server.port();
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

    private HttpResponse<String> postEmpty(String path) throws Exception {
        return send("POST", path, null, null);
    }

    private JsonNode state() throws Exception {
        return JSON.readTree(send("GET", "/api/state", null, null).body());
    }

    private static JsonNode json(HttpResponse<String> response) throws IOException {
        return JSON.readTree(response.body());
    }

    private static void assertReason(HttpResponse<String> response, int status, String reason) throws IOException {
        assertEquals(status, response.statusCode(), response.body());
        assertEquals(reason, json(response).get("reason").asText(), response.body());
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

    /** The groups an offer asks for, from its headers and the code in its body. */
    private static String[] groups(HttpResponse<String> offer) {
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] all = offer.body().substring("spmr1:".length()).split("-");
        return new String[] {all[Integer.parseInt(numbers[0]) - 1], all[Integer.parseInt(numbers[1]) - 1]};
    }

    /** Creates the vault as the app does; returns its recovery code. */
    private String create() throws Exception {
        HttpResponse<String> offer = postEmpty("/api/slots/recovery/new");
        assertEquals(200, offer.statusCode(), offer.body());
        String[] groups = groups(offer);
        assertEquals(204, post("/api/vault", frame("", MASTER, groups[0], groups[1])).statusCode());
        return offer.body();
    }

    private HttpResponse<String> call(String method, String path) throws Exception {
        String contentType = path.startsWith("/api/vault/backups/trash") || path.startsWith("/api/vaults")
                || path.equals("/api/policy") || method.equals("PUT") && !path.endsWith("/password") && !path.endsWith("/master")
                || path.equals("/api/entries") || path.equals("/api/entries/import") || path.endsWith("/rotate")
                ? "application/json" : "application/octet-stream";
        boolean noBody = method.equals("GET") || method.equals("DELETE") || path.endsWith("/password") && method.equals("POST")
                || path.equals("/api/ping") || path.equals("/api/passphrase") || path.equals("/api/lock")
                || path.equals("/api/keyfile/new");
        byte[] body = contentType.equals("application/json") ? "{}".getBytes(UTF_8) : frame("x");
        return send(method, path, noBody ? null : contentType, noBody ? null : body);
    }

    @Test
    void aNewVaultGetsItsRecoveryCodeBeforeItIsCreated() throws Exception {
        start();
        assertReason(post("/api/vault", frame("", MASTER, "00000", "00000")), 409, "RECOVERY_CODE_EXPIRED");
        HttpResponse<String> offer = postEmpty("/api/slots/recovery/new");
        assertEquals(200, offer.statusCode());
        assertTrue(offer.headers().firstValue("Content-Type").orElseThrow().startsWith("text/plain"));
        assertEquals("no-store", offer.headers().firstValue("Cache-Control").orElseThrow());
        assertEquals("1", offer.headers().firstValue("X-Recovery-Sequence").orElseThrow());
        assertTrue(offer.body().matches("spmr1:([0-9A-HJKMNP-TV-Z]{5}-){10}[0-9A-HJKMNP-TV-Z]{5}"), offer.body());
        String[] groups = groups(offer);
        assertReason(post("/api/vault", frame("", MASTER, groups[1], groups[0])), 400, "RECOVERY_CODE_CONFIRMATION");
        assertEquals("UNINITIALIZED", state().get("state").asText());
        assertEquals(400, post("/api/vault", frame("", "too short", groups[0], groups[1])).statusCode());
        assertEquals(204, post("/api/vault", frame("", MASTER, groups[0].toLowerCase(), groups[1])).statusCode());
        JsonNode state = state();
        assertEquals("UNLOCKED", state.get("state").asText());
        assertTrue(state.get("slots").get("recovery").asBoolean());
        assertTrue(state.get("recoveryCode").get("exists").asBoolean());
        assertEquals(1, state.get("recoveryCode").get("sequence").asInt());
        assertFalse(state.get("recoveryCode").get("created").isNull());
        assertFalse(state.toString().contains(offer.body().substring(6, 11)), "the state never contains the code");
        assertEquals(400, postEmpty("/api/slots/recovery/new").statusCode(), "a new code needs a re-entry from now on");
    }

    /** Unlocks a vault updated from format 5 by this unlock: it is {M}, the recovery code is due. */
    private void updatedAndUnlocked() throws Exception {
        NewerFormats.format5(dir.resolve("vault.db"), new FastTestKdf(), MASTER);
        start();
        assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode());
    }

    @Test
    void theMandatoryStepComesBeforeEverythingElse() throws Exception {
        updatedAndUnlocked();
        JsonNode state = state();
        assertEquals("RECOVERY_CODE_REQUIRED", state.get("state").asText());
        assertFalse(state.get("recoveryCode").get("exists").asBoolean());
        assertFalse(state.get("recoveryCode").get("requiredSince").isNull());
        assertEquals(6, state.get("format").asInt());
        for (String[] endpoint : ENDPOINTS) {
            String route = endpoint[0] + " " + endpoint[1].split("\\?")[0];
            if (ALWAYS.contains(route) || route.startsWith("POST /api/slots/recovery")) {
                continue;
            }
            assertReason(call(endpoint[0], endpoint[1]), 423, "RECOVERY_CODE_REQUIRED");
        }
        assertEquals("RECOVERY_CODE_REQUIRED", state().get("state").asText(), "nothing changed");
        assertEquals(200, postEmpty("/api/passphrase").statusCode());

        HttpResponse<String> offer = postEmpty("/api/slots/recovery/new"); // no re-entry: it follows the unlock
        assertEquals(200, offer.statusCode(), offer.body());
        assertReason(post("/api/slots/recovery", frame("00000", "00000")), 400, "RECOVERY_CODE_CONFIRMATION");
        String[] groups = groups(offer);
        assertEquals(204, post("/api/slots/recovery", frame(groups[0], groups[1])).statusCode());
        state = state();
        assertEquals("UNLOCKED", state.get("state").asText());
        assertEquals(1, state.get("recoveryCode").get("sequence").asInt());
        assertEquals(200, send("GET", "/api/entries", null, null).statusCode());
        assertEquals(400, postEmpty("/api/slots/recovery/new").statusCode(), "from now on a new code needs a re-entry");
    }

    @Test
    void cancellingTheMandatoryStepKeepsTheVaultLocked() throws Exception {
        updatedAndUnlocked();
        HttpResponse<String> offer = postEmpty("/api/slots/recovery/new");
        assertEquals(204, postEmpty("/api/lock").statusCode());
        assertEquals("LOCKED", state().get("state").asText());
        assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode());
        assertEquals("RECOVERY_CODE_REQUIRED", state().get("state").asText(), "at every unlock until it has one");
        String[] groups = groups(offer);
        assertReason(post("/api/slots/recovery", frame(groups[0], groups[1])), 409, "RECOVERY_CODE_EXPIRED");
    }

    @Test
    void aFailedCommitOfTheMandatoryCodeOpensTheVaultReadOnly() throws Exception {
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        updatedAndUnlocked();
        HttpResponse<String> offer = postEmpty("/api/slots/recovery/new");
        Files.setPosixFilePermissions(dir.resolve("vault.db"), PosixFilePermissions.fromString("r--------"));
        try {
            String[] groups = groups(offer);
            HttpResponse<String> failed = post("/api/slots/recovery", frame(groups[0], groups[1]));
            assertReason(failed, 500, "RECOVERY_CODE_NOT_SAVED");
            assertTrue(json(failed).get("error").asText().contains("opens nothing"));
            JsonNode state = state();
            assertEquals("UNLOCKED", state.get("state").asText(), "never kept locked");
            assertEquals("RECOVERY_CODE_NOT_SAVED", state.get("readOnly").get("reason").asText());
            assertEquals(200, send("GET", "/api/entries", null, null).statusCode());
        } finally {
            Files.setPosixFilePermissions(dir.resolve("vault.db"), PosixFilePermissions.fromString("rw-------"));
        }
    }

    @Test
    void aReadOnlyVaultWithoutCodeOpensReadOnlyWithoutTheGate() throws Exception {
        NewerFormats.format5(dir.resolve("vault.db"), new FastTestKdf(), MASTER);
        start();
        assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode()); // updated: {M}
        assertEquals(204, postEmpty("/api/lock").statusCode());
        stop();
        assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("r-x------"));
        try {
            start();
            assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode());
            JsonNode state = state();
            assertEquals("UNLOCKED", state.get("state").asText());
            assertEquals("NOT_WRITABLE", state.get("readOnly").get("reason").asText());
            assertFalse(state.get("slots").get("recovery").asBoolean());
            assertEquals(200, send("GET", "/api/entries", null, null).statusCode());
        } finally {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        }
    }

    @Test
    void forgotTheMasterRecoversInARestrictedStateThatRefusesEverythingElse() throws Exception {
        start();
        String code = create();
        assertEquals(201, send("POST", "/api/entries", "application/json",
                "{\"site\":\"a.example\",\"policy\":{\"length\":20,\"classes\":\"l\"}}".getBytes(UTF_8)).statusCode());
        assertEquals(204, postEmpty("/api/lock").statusCode());

        char[] typo = code.toCharArray();
        typo[30] = typo[30] == 'X' ? 'Y' : 'X';
        HttpResponse<String> typoResponse = post("/api/recover/start", frame(new String(typo)));
        assertReason(typoResponse, 400, "RECOVERY_CODE_TYPO");
        assertEquals(5, json(typoResponse).get("group").asInt());
        HttpResponse<String> wrong;
        try (SwitchableVault other = new SwitchableVault(new VaultDirectory(dir.resolve("other")), "vault", new FastTestKdf(),
                new SecureRandom()); app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray())) {
            wrong = post("/api/recover/start", frame(app.hatchlock.vault.TestVaults.create(other, master)));
        }
        assertReason(wrong, 401, "WRONG_RECOVERY_CODE");
        assertEquals("LOCKED", state().get("state").asText());

        HttpResponse<String> offer = post("/api/recover/start", frame(code));
        assertEquals(200, offer.statusCode(), offer.body());
        assertEquals("2", offer.headers().firstValue("X-Recovery-Sequence").orElseThrow());
        assertNotEquals(code, offer.body());
        JsonNode state = state();
        assertEquals("RECOVERING", state.get("state").asText());
        assertTrue(state.get("recoveryCode").isNull());
        for (String[] endpoint : ENDPOINTS) {
            String route = endpoint[0] + " " + endpoint[1].split("\\?")[0];
            if (ALWAYS.contains(route) || route.equals("POST /api/recover/finish")) {
                continue;
            }
            assertReason(call(endpoint[0], endpoint[1]), 423, "RECOVERING");
            assertEquals("RECOVERING", state().get("state").asText(), route);
        }
        assertEquals(200, postEmpty("/api/passphrase").statusCode(), "a suggestion for the new master");

        String[] groups = groups(offer);
        assertReason(post("/api/recover/finish", frame(NO_KEY_FILE, "", NEW_MASTER, groups[1], groups[0])), 400,
                "RECOVERY_CODE_CONFIRMATION");
        assertEquals(400, post("/api/recover/finish", frame(NO_KEY_FILE, "", "too short", groups[0], groups[1])).statusCode());
        assertEquals("RECOVERING", state().get("state").asText());
        assertEquals(204, post("/api/recover/finish", frame(NO_KEY_FILE, "", NEW_MASTER, groups[0], groups[1])).statusCode());
        state = state();
        assertEquals("UNLOCKED", state.get("state").asText());
        assertEquals(2, state.get("recoveryCode").get("sequence").asInt());
        assertEquals(1, JSON.readTree(send("GET", "/api/entries", null, null).body()).size(), "the same vault");
        assertEquals(200, send("GET", "/api/vault/backups", null, null).statusCode(), "the old-copies offer");

        assertEquals(204, postEmpty("/api/lock").statusCode());
        assertReason(post("/api/unlock", unlockFrame(MASTER)), 401, "WRONG_MASTER");
        assertReason(post("/api/recover/start", frame(code)), 401, "WRONG_RECOVERY_CODE");
        assertEquals(204, post("/api/unlock", unlockFrame(NEW_MASTER)).statusCode());
        assertEquals(409, post("/api/recover/start", frame(offer.body())).statusCode(), "only from the locked vault");
    }

    @Test
    void anAbandonedRecoveryLeavesTheOldCodeValid() throws Exception {
        start();
        String code = create();
        assertEquals(204, postEmpty("/api/lock").statusCode());
        assertEquals(200, post("/api/recover/start", frame(code)).statusCode());
        assertEquals(204, postEmpty("/api/lock").statusCode()); // Cancel
        assertEquals("LOCKED", state().get("state").asText());
        assertEquals(200, post("/api/recover/start", frame(code)).statusCode(), "the old code still works");
        assertEquals(204, postEmpty("/api/lock").statusCode());
        assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode(), "and so does the master");
    }

    @Test
    void aNewCodeFromTheSecurityDialogNeedsAReEntry() throws Exception {
        start();
        String code = create();
        assertReason(post("/api/slots/recovery/new", frame(M, "", "not the master passphrase")), 401, "WRONG_MASTER");
        assertEquals(400, postEmpty("/api/slots/recovery/new").statusCode(), "no re-entry");
        HttpResponse<String> offer = post("/api/slots/recovery/new", frame(M, "", MASTER));
        assertEquals(200, offer.statusCode(), offer.body());
        assertEquals("2", offer.headers().firstValue("X-Recovery-Sequence").orElseThrow());
        assertEquals(1, state().get("recoveryCode").get("sequence").asInt(), "not yet");
        String[] groups = groups(offer);
        assertEquals(204, post("/api/slots/recovery", frame(groups[0], groups[1])).statusCode());
        assertEquals(2, state().get("recoveryCode").get("sequence").asInt());
        assertEquals(204, postEmpty("/api/lock").statusCode());
        assertReason(post("/api/recover/start", frame(code)), 401, "WRONG_RECOVERY_CODE");
        assertEquals(200, post("/api/recover/start", frame(offer.body())).statusCode());
    }

    /** Idle beyond the idle lock: both clocks move on, then the periodic check runs. */
    private void idle() {
        nanos.addAndGet(java.util.concurrent.TimeUnit.SECONDS.toNanos(IDLE_SECONDS + 1));
        millis.addAndGet(java.util.concurrent.TimeUnit.SECONDS.toMillis(IDLE_SECONDS + 1));
        server.lockIfIdle();
    }

    /** The computer slept: only the wall clock moved. */
    private void slept() {
        millis.addAndGet(WebServer.TIME_JUMP_MILLIS + 1);
        server.lockIfClockJumped();
    }

    @Test
    void theIdleLockAndTheLockOnWakeEndTheRecoverFlow() throws Exception {
        start();
        String code = create();
        assertEquals(204, postEmpty("/api/lock").statusCode());
        for (Runnable lock : List.<Runnable>of(this::idle, this::slept)) {
            HttpResponse<String> offer = post("/api/recover/start", frame(code));
            assertEquals(200, offer.statusCode());
            assertEquals("RECOVERING", state().get("state").asText());
            lock.run();
            assertEquals("LOCKED", state().get("state").asText(), "the keys and the offered code are wiped");
            String[] groups = groups(offer);
            assertEquals(423, post("/api/recover/finish", frame(NO_KEY_FILE, "", NEW_MASTER, groups[0], groups[1])).statusCode(),
                    "nobody at the tab can finish it afterwards");
        }
        assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode(), "nothing changed");
        assertEquals(204, postEmpty("/api/lock").statusCode());
        assertEquals(200, post("/api/recover/start", frame(code)).statusCode(), "the old code still works");
    }

    @Test
    void theIdleLockAndTheLockOnWakeLockTheMandatoryStep() throws Exception {
        NewerFormats.format5(dir.resolve("vault.db"), new FastTestKdf(), MASTER);
        start();
        for (Runnable lock : List.<Runnable>of(this::idle, this::slept)) {
            assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode());
            HttpResponse<String> offer = postEmpty("/api/slots/recovery/new");
            assertEquals("RECOVERY_CODE_REQUIRED", state().get("state").asText());
            lock.run();
            assertEquals("LOCKED", state().get("state").asText());
            String[] groups = groups(offer);
            assertEquals(423, post("/api/slots/recovery", frame(groups[0], groups[1])).statusCode());
        }
        // a ping (the user is active in the tab) keeps it open while the code is written down
        assertEquals(204, post("/api/unlock", unlockFrame(MASTER)).statusCode());
        long almost = IDLE_SECONDS - 1;
        nanos.addAndGet(java.util.concurrent.TimeUnit.SECONDS.toNanos(almost)); // the monotonic clock: no jump
        assertEquals(204, postEmpty("/api/ping").statusCode());
        nanos.addAndGet(java.util.concurrent.TimeUnit.SECONDS.toNanos(almost));
        server.lockIfIdle();
        assertEquals("RECOVERY_CODE_REQUIRED", state().get("state").asText());
    }

    @Test
    void theIdleLockDiscardsTheCodeOfferedForANewVault() throws Exception {
        start();
        HttpResponse<String> offer = postEmpty("/api/slots/recovery/new");
        idle();
        String[] groups = groups(offer);
        assertReason(post("/api/vault", frame("", MASTER, groups[0], groups[1])), 409, "RECOVERY_CODE_EXPIRED");
        assertEquals("UNINITIALIZED", state().get("state").asText());
    }

    @Test
    void theStateNamesTheRestrictedStatesAndNeverTheCode() throws Exception {
        start();
        List<String> seen = new ArrayList<>();
        seen.add(state().get("state").asText());
        String code = create();
        seen.add(state().get("state").asText());
        postEmpty("/api/lock");
        seen.add(state().get("state").asText());
        HttpResponse<String> offer = post("/api/recover/start", frame(code));
        JsonNode recovering = state();
        seen.add(recovering.get("state").asText());
        assertFalse(recovering.toString().contains(offer.body().substring(6, 17)), "the new code is only in the offer");
        assertEquals(List.of("UNINITIALIZED", "UNLOCKED", "LOCKED", "RECOVERING"), seen);
    }
}
