package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.health.BreachListTest;
import app.hatchlock.message.Code;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Optional;
import java.util.TreeMap;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The leak check of a new master or export passphrase (DESIGN.md 6.2, docs/API.md "Leak check of a new
 * passphrase"): with {@code X-Breach-File} a passphrase found in the Pwned Passwords file is refused before
 * anything is done; a file that cannot be used does not block, the answer says the check was skipped and why.
 */
class PassphraseLeaksApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String LEAKED = "correct horse battery staple";
    private static final String NEW_MASTER = "another long master passphrase";
    private static final String M = "\u0001";
    private static final String NO_KEY_FILE = "\u0000";
    private static final String NO = "\u0000";
    private static final ObjectMapper JSON = new ObjectMapper();
    /** A header value sent as it is, not percent-encoded. */
    private static final String RAW = "raw:";

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private SwitchableVault vaults;
    private WebServer server;
    private String base;
    private String token;
    private Path breaches;

    @BeforeEach
    void start() throws Exception {
        vaults = new SwitchableVault(new VaultDirectory(dir.resolve("vaults")), "vault", new FastTestKdf(), new SecureRandom());
        server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", null, () -> false, System::nanoTime,
                System::currentTimeMillis);
        server.exportWorkFactor(10);
        server.breachFiles(store());
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        TreeMap<String, Long> known = new TreeMap<>();
        known.put(BreachListTest.sha1(LEAKED), 3_645_804L);
        Path folder = Files.createDirectories(dir.resolve("Zürich downloads"));
        breaches = BreachListTest.breachFile(folder, 2000, "\r\n", known);
    }

    /** The remembered file of this test only; a new one is what the next start of the app has. */
    private BreachFileStore store() {
        return new BreachFileStore(() -> new InstanceDirectory(dir, java.util.List.of("settings"),
                PrivateFiles.forCurrentUser()));
    }

    private JsonNode json(String method, String path, String body, int status) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json").method(method, body == null
                        ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(status, response.statusCode(), response.body());
        return response.body().isEmpty() ? null : JSON.readTree(response.body());
    }

    private String check(Path file) throws Exception {
        return JSON.writeValueAsString(java.util.Map.of("breachFile", file.toString()));
    }

    @Test
    void theFileOfTheLastCheckIsInEveryStateUntilItIsForgotten() throws Exception {
        assertTrue(json("GET", "/api/state", null, 200).get("breachFile").isNull());
        assertEquals(204, create(MASTER, null).statusCode());
        json("POST", "/api/health", check(dir.resolve("missing.txt")), 400);
        assertTrue(json("GET", "/api/state", null, 200).get("breachFile").isNull(), "only a file that worked");
        assertTrue(json("GET", "/api/health", null, 200).get("breachFile").isNull());

        JsonNode report = json("POST", "/api/health", check(breaches), 200);
        assertEquals(breaches.toString(), report.get("breachFile").asText());
        assertEquals("saved", report.get("breachFileRemembered").asText());
        assertEquals(204, post("POST", "/api/lock", null, null).statusCode());
        assertEquals(breaches.toString(), json("GET", "/api/state", null, 200).get("breachFile").asText(), "locked too");
        json("DELETE", "/api/health/breach-file", null, 423);
        server.breachFiles(store()); // the next start
        assertEquals(breaches.toString(), json("GET", "/api/state", null, 200).get("breachFile").asText());

        try (var master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray())) {
            vaults.unlockVault(master, null);
        }
        json("DELETE", "/api/health/breach-file", null, 204);
        assertTrue(json("GET", "/api/state", null, 200).get("breachFile").isNull());
        assertNull(store().path());
    }

    @Test
    void aFailureToForgetIsAnAnswerOfItsOwn() throws Exception {
        assertEquals(204, create(MASTER, null).statusCode());
        server.breachFiles(new BreachFileStore(() -> {
            throw new java.io.IOException("not private");
        }));
        assertEquals("untilStop", json("POST", "/api/health", check(breaches), 200).get("breachFileRemembered").asText());
        assertEquals("SETTING_NOT_CHANGED", json("DELETE", "/api/health/breach-file", null, 500).get("reason").asText());
        assertEquals(breaches.toString(), json("GET", "/api/state", null, 200).get("breachFile").asText());
    }

    @AfterEach
    void stop() {
        server.close();
        vaults.close();
    }

    private HttpResponse<byte[]> post(String method, String path, String breachFile, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path))
                .header("Authorization", "Bearer " + token);
        if (body != null) {
            request.header("Content-Type", "application/octet-stream");
        }
        if (breachFile != null) {
            request.header("X-Breach-File", breachFile.startsWith(RAW) ? breachFile.substring(RAW.length())
                    : URLEncoder.encode(breachFile, UTF_8).replace("+", "%20"));
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private static byte[] frame(String... fields) {
        byte[][] bytes = new byte[fields.length][];
        for (int i = 0; i < fields.length; i++) {
            bytes[i] = fields[i].getBytes(UTF_8);
        }
        return SecretFrameTest.frame(bytes);
    }

    private static String text(HttpResponse<byte[]> response) {
        return new String(response.body(), UTF_8);
    }

    /** POST /api/vault with the groups of a fresh offer. */
    private HttpResponse<byte[]> create(String master, String breachFile) throws Exception {
        HttpResponse<byte[]> offer = post("POST", "/api/slots/recovery/new", null, null);
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = new String(offer.body(), UTF_8).substring("spmr1:".length()).split("-");
        return post("POST", "/api/vault", breachFile, frame("", master,
                groups[Integer.parseInt(numbers[0]) - 1], groups[Integer.parseInt(numbers[1]) - 1]));
    }

    private static void assertLeaked(HttpResponse<byte[]> response) throws Exception {
        assertLeaked(response, "");
    }

    private static void assertLeaked(HttpResponse<byte[]> response, String why) throws Exception {
        assertEquals(400, response.statusCode(), why + " " + text(response));
        JsonNode body = JSON.readTree(response.body());
        assertEquals(Code.PASSPHRASE_BREACHED.name(), body.path("reason").asText(), text(response));
        assertEquals(3_645_804L, body.path("count").asLong(), text(response));
        assertTrue(body.path("error").asText().contains("3645804 times"), text(response));
    }

    private String state() throws Exception {
        return JSON.readTree(post("GET", "/api/state", null, null).body()).path("state").asText();
    }

    private static Optional<String> check(HttpResponse<byte[]> response) {
        return response.headers().firstValue("X-Breach-Check");
    }

    @Test
    void aLeakedMasterPassphraseIsRefusedBeforeTheVaultIsCreated() throws Exception {
        assertLeaked(create(LEAKED, breaches.toString()));
        assertEquals("UNINITIALIZED", state());
        HttpResponse<byte[]> created = create(MASTER, breaches.toString());
        assertEquals(204, created.statusCode(), text(created));
        assertEquals(Optional.of("checked"), check(created), "a path with a space and an umlaut, percent-encoded");
        assertEquals(Optional.empty(), created.headers().firstValue("X-Breach-Check-Problem"));
    }

    /** Two groups of an offered code, as typed. */
    private static String[] groups(HttpResponse<byte[]> offer) {
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] groups = new String(offer.body(), UTF_8).substring("spmr1:".length()).split("-");
        return new String[] {groups[Integer.parseInt(numbers[0]) - 1], groups[Integer.parseInt(numbers[1]) - 1]};
    }

    @Test
    void theOfferedCodeStaysValidAfterALeakedMaster() throws Exception {
        String[] groups = groups(post("POST", "/api/slots/recovery/new", null, null));
        assertLeaked(post("POST", "/api/vault", breaches.toString(), frame("", LEAKED, groups[0], groups[1])));
        HttpResponse<byte[]> created = post("POST", "/api/vault", breaches.toString(), frame("", MASTER, groups[0], groups[1]));
        assertEquals(204, created.statusCode(), text(created));
        assertEquals("UNLOCKED", state());
    }

    @Test
    void theRecoverFlowRefusesALeakedMasterAndGoesOn() throws Exception {
        HttpResponse<byte[]> first = post("POST", "/api/slots/recovery/new", null, null);
        String code = text(first);
        String[] initial = groups(first);
        assertEquals(204, post("POST", "/api/vault", null, frame("", MASTER, initial[0], initial[1])).statusCode());
        assertEquals(204, post("POST", "/api/lock", null, null).statusCode());
        HttpResponse<byte[]> offer = post("POST", "/api/recover/start", null, frame(code));
        assertEquals(200, offer.statusCode(), text(offer));
        String[] groups = groups(offer);
        assertLeaked(post("POST", "/api/recover/finish", breaches.toString(), frame(NO_KEY_FILE, "", LEAKED, groups[0], groups[1])));
        assertEquals("RECOVERING", state());
        HttpResponse<byte[]> finished = post("POST", "/api/recover/finish", breaches.toString(),
                frame(NO_KEY_FILE, "", NEW_MASTER, groups[0], groups[1]));
        assertEquals(204, finished.statusCode(), text(finished));
        assertEquals(Optional.of("checked"), check(finished));
        assertEquals("UNLOCKED", state());
    }

    @Test
    void theHeaderIsPercentDecoded() throws Exception {
        Path plus = Files.copy(breaches, dir.resolve("pwned+passwords.txt"));
        assertLeaked(create(LEAKED, RAW + plus), "a literal + is the character itself");
        HttpResponse<byte[]> malformed = create(LEAKED, RAW + "/data/%zz.txt");
        assertEquals(204, malformed.statusCode(), text(malformed));
        assertEquals(Optional.of("skipped"), check(malformed));
        assertEquals(Optional.of("path"), malformed.headers().firstValue("X-Breach-Check-Problem"));
    }

    @Test
    void networkPathsAndUnreadableFilesAreSkipped() throws Exception {
        HttpResponse<byte[]> network = create(LEAKED, "//fileserver/share/pwnedpasswords.txt");
        assertEquals(204, network.statusCode(), text(network));
        assertEquals(Optional.of("path"), network.headers().firstValue("X-Breach-Check-Problem"));
        org.junit.jupiter.api.Assumptions.assumeTrue(breaches.getFileSystem().supportedFileAttributeViews().contains("posix"));
        Path locked = Files.copy(breaches, dir.resolve("locked.txt"));
        Files.setPosixFilePermissions(locked, java.util.Set.of());
        org.junit.jupiter.api.Assumptions.assumeFalse(Files.isReadable(locked), "not when run as root");
        HttpResponse<byte[]> changed = post("PUT", "/api/vault/master", locked.toString(),
                frame(M, "", LEAKED, NO_KEY_FILE, "", NEW_MASTER));
        assertEquals(204, changed.statusCode(), text(changed));
        assertEquals(Optional.of("unreadable"), changed.headers().firstValue("X-Breach-Check-Problem"));
    }

    @Test
    void aReKeyToTheSameMasterIsSameMasterFirst() throws Exception {
        assertEquals(204, create(LEAKED, null).statusCode());
        HttpResponse<byte[]> same = post("POST", "/api/vault/rekey/new", breaches.toString(),
                frame(M, "", LEAKED, NO_KEY_FILE, "", LEAKED, NO));
        assertEquals(400, same.statusCode(), text(same));
        assertEquals("SAME_MASTER", JSON.readTree(same.body()).path("reason").asText(), text(same));
    }

    @Test
    void withoutAFileNothingIsCheckedOrRefused() throws Exception {
        HttpResponse<byte[]> created = create(LEAKED, null);
        assertEquals(204, created.statusCode(), text(created));
        assertEquals(Optional.empty(), check(created));
        assertEquals("UNLOCKED", state());
    }

    @Test
    void aFileThatCannotBeUsedIsSkippedWithItsReason() throws Exception {
        HttpResponse<byte[]> created = create(LEAKED, dir.resolve("gone.txt").toString());
        assertEquals(204, created.statusCode(), text(created));
        assertEquals(Optional.of("skipped"), check(created));
        assertEquals(Optional.of("notAFile"), created.headers().firstValue("X-Breach-Check-Problem"));

        Path notes = Files.writeString(dir.resolve("notes.txt"), "hello\n");
        HttpResponse<byte[]> changed = post("PUT", "/api/vault/master", notes.toString(),
                frame(M, "", LEAKED, NO_KEY_FILE, "", NEW_MASTER));
        assertEquals(204, changed.statusCode(), text(changed));
        assertEquals(Optional.of("skipped"), check(changed));
        assertEquals(Optional.of("format"), changed.headers().firstValue("X-Breach-Check-Problem"));
    }

    @Test
    void changingTheMasterRefusesALeakedOne() throws Exception {
        assertEquals(204, create(MASTER, null).statusCode());
        assertLeaked(post("PUT", "/api/vault/master", breaches.toString(), frame(M, "", MASTER, NO_KEY_FILE, "", LEAKED)));
        HttpResponse<byte[]> changed = post("PUT", "/api/vault/master", breaches.toString(),
                frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER));
        assertEquals(204, changed.statusCode(), text(changed));
        assertEquals(Optional.of("checked"), check(changed));
    }

    @Test
    void addingAKeyFileKeepsTheMasterAndChecksNothing() throws Exception {
        assertEquals(204, create(LEAKED, null).statusCode());
        String keyFile = text(post("POST", "/api/keyfile/new", null, null));
        HttpResponse<byte[]> changed = post("PUT", "/api/vault/master", breaches.toString(),
                frame(M, "", LEAKED, "\u0001", keyFile, LEAKED));
        assertEquals(204, changed.statusCode(), text(changed));
        assertEquals(Optional.empty(), check(changed), "the master did not change");
    }

    @Test
    void aReKeyRefusesALeakedMasterInBothSteps() throws Exception {
        assertEquals(204, create(MASTER, null).statusCode());
        assertLeaked(post("POST", "/api/vault/rekey/new", breaches.toString(),
                frame(M, "", MASTER, NO_KEY_FILE, "", LEAKED, NO)));
        assertLeaked(post("POST", "/api/vault/rekey", breaches.toString(),
                frame(M, "", MASTER, NO_KEY_FILE, "", LEAKED, NO, "a", "b")));
        HttpResponse<byte[]> offer = post("POST", "/api/vault/rekey/new", breaches.toString(),
                frame(M, "", MASTER, NO_KEY_FILE, "", NEW_MASTER, NO));
        assertEquals(200, offer.statusCode(), text(offer));
        assertEquals(Optional.of("checked"), check(offer));
    }

    @Test
    void anEncryptedExportRefusesALeakedPassphrase() throws Exception {
        assertEquals(204, create(MASTER, null).statusCode());
        for (String path : new String[] {"/api/export/age", "/api/export/json-age"}) {
            assertLeaked(post("POST", path, breaches.toString(), frame(M, "", MASTER, LEAKED)));
            HttpResponse<byte[]> export = post("POST", path, breaches.toString(), frame(M, "", MASTER, NEW_MASTER));
            assertEquals(200, export.statusCode(), text(export));
            assertEquals(Optional.of("checked"), check(export), path);
        }
        HttpResponse<byte[]> card = post("POST", "/api/entries/kinds", null, frame("{\"kind\":\"card\",\"title\":\"Visa\","
                + "\"urls\":[],\"notes\":\"\",\"tags\":[],\"fields\":[]}"));
        assertEquals(201, card.statusCode(), text(card));
        String id = JSON.readTree(card.body()).get("id").asText();
        assertLeaked(post("POST", "/api/export/selected", breaches.toString(), frame(M, "", MASTER, LEAKED, id)));
    }
}
