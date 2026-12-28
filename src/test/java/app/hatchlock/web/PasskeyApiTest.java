package app.hatchlock.web;

import app.hatchlock.FastTestKdf;
import app.hatchlock.TestAuthenticator;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;

import static app.hatchlock.TestAuthenticator.UP;
import static app.hatchlock.TestAuthenticator.UV;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The passkey endpoints of docs/API.md with a passkey in software ({@link TestAuthenticator}), on a real vault. */
class PasskeyApiTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW_MASTER = "the new master passphrase";
    private static final byte[] M = {1};
    private static final byte[] P = {2};
    private static final byte[] NONE = {};
    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path dir;

    private final HttpClient client = HttpClient.newHttpClient();
    private final TestAuthenticator laptop = new TestAuthenticator(1);
    private final TestAuthenticator yubikey = new TestAuthenticator(2);
    private WebServer server;
    private SwitchableVault vaults;
    private String base;
    private String token;
    private String recoveryCode;

    @BeforeEach
    void start() throws Exception {
        vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), new SecureRandom());
        server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", null, () -> false, System::nanoTime,
                System::currentTimeMillis);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        HttpResponse<String> offer = send("POST", "/api/slots/recovery/new", null);
        recoveryCode = offer.body();
        byte[][] groups = groups(offer);
        assertEquals(204, post("/api/vault", NONE, utf8(MASTER), groups[0], groups[1]).statusCode());
    }

    @AfterEach
    void stop() {
        server.close();
        vaults.close();
    }

    private HttpResponse<String> send(String method, String path, byte[] body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + token);
        if (body != null) {
            request.header("Content-Type", "application/octet-stream");
        }
        return client.send(request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, byte[]... fields) throws Exception {
        return send("POST", path, SecretFrameTest.frame(fields));
    }

    private static byte[] utf8(String text) {
        return text.getBytes(UTF_8);
    }

    private static byte[] unbase64(JsonNode node) {
        return Base64.getUrlDecoder().decode(node.asText());
    }

    private static byte[][] groups(HttpResponse<String> offer) {
        String[] numbers = offer.headers().firstValue("X-Recovery-Groups").orElseThrow().split(",");
        String[] all = offer.body().substring("spmr1:".length()).split("-");
        return new byte[][] {utf8(all[Integer.parseInt(numbers[0]) - 1]), utf8(all[Integer.parseInt(numbers[1]) - 1])};
    }

    private static JsonNode ok(HttpResponse<String> response, int status) throws IOException {
        assertEquals(status, response.statusCode(), response.body());
        return JSON.readTree(response.body());
    }

    private static JsonNode refused(HttpResponse<String> response, int status, String reason) throws IOException {
        assertEquals(status, response.statusCode(), response.body());
        JsonNode body = JSON.readTree(response.body());
        assertEquals(reason, body.get("reason").asText(), response.body());
        return body;
    }

    private JsonNode options() throws Exception {
        return ok(send("POST", "/api/passkey/options", null), 200);
    }

    /** The two assertion fields: a frame of its own, then the PRF output. */
    private byte[][] assertion(TestAuthenticator key, byte[] challenge, byte[] salt, int flags) {
        return new byte[][] {SecretFrameTest.frame(key.credentialId, TestAuthenticator.authenticatorData("localhost", flags),
                TestAuthenticator.clientData("webauthn.get", challenge, base)), key.prf(salt, (flags & UV) != 0)};
    }

    /** What the browser sends after a ceremony with the passkey of the vault. */
    private byte[][] answer(TestAuthenticator key, int flags) throws Exception {
        JsonNode options = options();
        for (JsonNode credential : options.get("credentials")) {
            if (java.util.Arrays.equals(unbase64(credential.get("id")), key.credentialId)) {
                return assertion(key, unbase64(options.get("challenge")), unbase64(credential.get("prfSalt")), flags);
            }
        }
        throw new AssertionError("not offered: " + options);
    }

    private byte[][] answer(TestAuthenticator key) throws Exception {
        return answer(key, UP | UV);
    }

    private JsonNode add(TestAuthenticator key, String name) throws Exception {
        JsonNode offer = ok(post("/api/slots/passkey/options", M, NONE, utf8(MASTER), utf8(name)), 200);
        byte[][] made = assertion(key, unbase64(offer.get("challenge")), unbase64(offer.get("prfSalt")), UP | UV);
        return ok(post("/api/slots/passkey", made[0], made[1], utf8("[\"internal\",\"hybrid\",\"<b>\"]")), 201);
    }

    private JsonNode state() throws Exception {
        return ok(send("GET", "/api/state", null), 200);
    }

    @Test
    void addUnlockTestAndRemove() throws Exception {
        refused(send("POST", "/api/passkey/options", null), 409, "NO_PASSKEY");
        JsonNode offer = ok(post("/api/slots/passkey/options", M, NONE, utf8(MASTER), utf8("Laptop")), 200);
        assertEquals("localhost", offer.get("rpId").asText());
        assertEquals(32, unbase64(offer.get("challenge")).length);
        assertEquals(16, unbase64(offer.get("userId")).length);
        assertEquals(32, unbase64(offer.get("prfSalt")).length);
        assertEquals(0, offer.get("existing").size());

        JsonNode added = add(laptop, "Laptop");
        assertEquals("Laptop", added.get("label").asText());
        assertEquals("passkey", added.get("kind").asText());
        assertTrue(added.get("removable").asBoolean());
        assertEquals("[\"internal\",\"hybrid\"]", options().get("credentials").get(0).get("transports").toString());
        assertEquals("Laptop", ok(post("/api/slots/passkey/test", answer(laptop)), 200).get("label").asText());

        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        assertEquals(1, state().get("slots").get("passkeys").asInt());
        assertEquals("[]", options().get("credentials").get(0).get("transports").toString());
        refused(post("/api/slots/passkey/test", answer(laptop)), 423, "VAULT_LOCKED");
        assertEquals(204, post("/api/unlock/passkey", answer(laptop)).statusCode());
        assertEquals("UNLOCKED", state().get("state").asText());

        byte[][] confirm = answer(laptop);
        assertEquals("Laptop", ok(post("/api/slots/remove", P, confirm[0], confirm[1], utf8(added.get("id").asText())), 200)
                .get("label").asText());
        assertEquals(0, state().get("slots").get("passkeys").asInt());
    }

    @Test
    void anUnlockWithoutUserVerificationOrWithAnOldChallengeIsRefused() throws Exception {
        add(laptop, "");
        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        assertEquals("userVerification", refused(post("/api/unlock/passkey", answer(laptop, UP)), 400, "PASSKEY_CHECK_FAILED")
                .get("what").asText());
        byte[][] once = answer(laptop);
        assertEquals(204, post("/api/unlock/passkey", once).statusCode());
        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        assertEquals("challenge", refused(post("/api/unlock/passkey", once), 400, "PASSKEY_CHECK_FAILED").get("what").asText());

        byte[][] wrong = answer(laptop);
        wrong[1][0] ^= 1;
        refused(post("/api/unlock/passkey", wrong), 401, "WRONG_PASSKEY");
        byte[][] none = answer(laptop);
        refused(post("/api/unlock/passkey", none[0], NONE), 400, "PASSKEY_NO_PRF");
        refused(post("/api/unlock/passkey", none[0]), 400, "MALFORMED_REQUEST");
        assertEquals("LOCKED", state().get("state").asText());
    }

    @Test
    void addingIsBoundToItsOwnChallengeAndReEntry() throws Exception {
        refused(post("/api/slots/passkey/options", M, NONE, utf8("not the master"), NONE), 401, "WRONG_MASTER");
        refused(post("/api/slots/passkey/options", M, NONE, utf8(MASTER), utf8("a\nb")), 400, "PASSKEY_NAME_INVALID");
        add(laptop, "");
        JsonNode offer = ok(post("/api/slots/passkey/options", M, NONE, utf8(MASTER), NONE), 200);
        assertArrayEquals(laptop.credentialId, unbase64(offer.get("existing").get(0)));
        byte[] salt = unbase64(offer.get("prfSalt"));
        // the challenge of an unlock or a re-entry adds nothing
        byte[][] foreign = assertion(yubikey, unbase64(options().get("challenge")), salt, UP | UV);
        refused(post("/api/slots/passkey", foreign[0], foreign[1], NONE), 400, "PASSKEY_CHECK_FAILED");
        byte[][] unverified = assertion(yubikey, unbase64(offer.get("challenge")), salt, UP);
        refused(post("/api/slots/passkey", unverified[0], unverified[1], NONE), 400, "PASSKEY_CHECK_FAILED");
        assertEquals(1, state().get("slots").get("passkeys").asInt());
    }

    @Test
    void theMasterIsRemovedAndSetAgainWithAPasskey() throws Exception {
        add(laptop, "Laptop");
        refused(post("/api/vault/master/remove", M, NONE, utf8(MASTER)), 409, "PASSKEY_PROOF_REQUIRED");
        byte[][] confirm = answer(laptop);
        assertEquals(204, post("/api/vault/master/remove", P, confirm[0], confirm[1]).statusCode());
        assertEquals("{\"master\":false,\"keyFile\":false,\"passkeys\":1,\"recovery\":true,\"devices\":0,\"unknown\":0}",
                state().get("slots").toString());
        refused(post("/api/export/json", M, NONE, utf8(MASTER)), 409, "NO_MASTER");
        confirm = answer(laptop);
        assertEquals(200, post("/api/export/json", P, confirm[0], confirm[1]).statusCode());

        confirm = answer(laptop);
        assertEquals(204, send("PUT", "/api/vault/master", SecretFrameTest.frame(P, confirm[0], confirm[1], new byte[] {0}, NONE,
                utf8(NEW_MASTER))).statusCode());
        assertTrue(state().get("slots").get("master").asBoolean());
        assertEquals(200, post("/api/export/json", M, NONE, utf8(NEW_MASTER)).statusCode());
    }

    @Test
    void aTokenImportTakesOnlyTheMaster() throws Exception {
        add(laptop, "");
        byte[][] confirm = answer(laptop);
        String token = app.hatchlock.token.TokenCodec.encode(new app.hatchlock.token.Token(
                app.hatchlock.crypto.KdfParameters.DEFAULT, new byte[32], new byte[32], app.hatchlock.password.PasswordPolicy.DEFAULT));
        refused(post("/api/entries/import-with-master", utf8("{\"site\":\"a.example\",\"token\":\"" + token + "\"}"), P,
                confirm[0], confirm[1]), 400, "MASTER_RE_ENTRY_ONLY");
    }

    @Test
    void theRecoverFlowMayKeepTheVaultWithoutAMaster() throws Exception {
        add(laptop, "Laptop");
        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        HttpResponse<String> next = post("/api/recover/start", utf8(recoveryCode));
        assertEquals(200, next.statusCode(), next.body());
        byte[][] groups = groups(next);
        refused(post("/api/recover/finish", new byte[] {3}, NONE, NONE, groups[0], groups[1]), 409, "PASSKEY_PROOF_REQUIRED");
        assertEquals(200, post("/api/slots/passkey/test", answer(laptop)).statusCode());
        refused(post("/api/slots/remove", P, NONE, NONE, NONE), 423, "RECOVERING");
        refused(post("/api/recover/finish", new byte[] {3}, NONE, utf8(NEW_MASTER), groups[0], groups[1]), 400, "MALFORMED_REQUEST");
        assertEquals(204, post("/api/recover/finish", new byte[] {3}, NONE, NONE, groups[0], groups[1]).statusCode());
        JsonNode state = state();
        assertEquals("UNLOCKED", state.get("state").asText());
        assertEquals(false, state.get("slots").get("master").asBoolean());
    }

    private JsonNode offer(String name) throws Exception {
        return ok(post("/api/slots/passkey/options", M, NONE, utf8(MASTER), utf8(name)), 200);
    }

    private HttpResponse<String> commit(TestAuthenticator key, JsonNode offer) throws Exception {
        byte[][] made = assertion(key, unbase64(offer.get("challenge")), unbase64(offer.get("prfSalt")), UP | UV);
        return post("/api/slots/passkey", made[0], made[1], NONE);
    }

    private void unlockWithMaster() throws Exception {
        byte[] body = new byte[2 + MASTER.length()];
        System.arraycopy(utf8(MASTER), 0, body, 2, MASTER.length());
        assertEquals(204, send("POST", "/api/unlock", body).statusCode());
    }

    @Test
    void aSupersededOfferNeverWritesASlot() throws Exception {
        JsonNode first = offer("first tab");
        JsonNode second = offer("second tab");
        refused(commit(laptop, first), 409, "PASSKEY_EXPIRED");
        assertEquals(0, state().get("slots").get("passkeys").asInt());
        // the current offer is still good, and what it writes opens the vault
        ok(commit(laptop, second), 201);
        assertEquals("second tab", ok(post("/api/slots/passkey/test", answer(laptop)), 200).get("label").asText());
    }

    @Test
    void anOfferOfAnEarlierUnlockNeverWritesASlot() throws Exception {
        JsonNode before = offer("before the lock");
        assertEquals(204, send("POST", "/api/lock", null).statusCode());
        unlockWithMaster();
        offer("after the lock");
        refused(commit(laptop, before), 409, "PASSKEY_EXPIRED");
        assertEquals(0, state().get("slots").get("passkeys").asInt());
    }

    @Test
    void anOfferOfAnotherVaultNeverWritesASlot() throws Exception {
        JsonNode foreign = offer("of the first vault");
        HttpRequest.Builder other = HttpRequest.newBuilder(URI.create(base + "/api/vaults")).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json");
        assertEquals(204, client.send(other.POST(HttpRequest.BodyPublishers.ofString("{\"name\":\"other\"}")).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode());
        HttpResponse<String> code = send("POST", "/api/slots/recovery/new", null);
        byte[][] groups = groups(code);
        assertEquals(204, post("/api/vault", NONE, utf8(MASTER), groups[0], groups[1]).statusCode());
        offer("of the other vault");
        refused(commit(laptop, foreign), 409, "PASSKEY_EXPIRED");
        assertEquals(0, state().get("slots").get("passkeys").asInt());
    }

    @Test
    void theKeyFileGivenAtStartMustBeTheVaultsToo() throws Exception {
        add(laptop, "");
        String key = send("POST", "/api/keyfile/new", null).body();
        assertEquals(204, send("PUT", "/api/vault/master", SecretFrameTest.frame(M, NONE, utf8(MASTER), new byte[] {1}, utf8(key),
                utf8(MASTER))).statusCode());
        server.close();
        Path wrong = dir.resolve("wrong.key");
        try (app.hatchlock.crypto.KeyFile other = app.hatchlock.crypto.KeyFile.generate(new SecureRandom())) {
            other.write(wrong);
        }
        server = WebServer.start(vaults, new SecureRandom(), 600, "/web-test", wrong, () -> false, System::nanoTime,
                System::currentTimeMillis);
        base = "http://localhost:" + server.port();
        token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        assertEquals(204, post("/api/unlock/passkey", answer(laptop)).statusCode());
        byte[][] confirm = answer(laptop);
        refused(send("PUT", "/api/vault/master", SecretFrameTest.frame(P, confirm[0], confirm[1], new byte[] {2}, NONE,
                utf8(NEW_MASTER))), 401, "WRONG_KEY_FILE");
        confirm = answer(laptop);
        refused(post("/api/vault/rekey/new", P, confirm[0], confirm[1], new byte[] {2}, NONE, utf8(NEW_MASTER), new byte[] {1}),
                401, "WRONG_KEY_FILE");
        confirm = answer(laptop);
        assertEquals(204, send("PUT", "/api/vault/master", SecretFrameTest.frame(P, confirm[0], confirm[1], new byte[] {1},
                utf8(key), utf8(NEW_MASTER))).statusCode());
    }

    @Test
    void cancellingDropsTheOfferOfThatChallenge() throws Exception {
        JsonNode offer = offer("given up");
        for (String challenge : new String[] {"not base64!", "AAAA", offer.get("challenge").asText()}) {
            assertEquals(204, client.send(HttpRequest.newBuilder(URI.create(base + "/api/slots/passkey/cancel"))
                    .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"challenge\":\"" + challenge + "\"}")).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());
        }
        refused(commit(laptop, offer), 400, "PASSKEY_CHECK_FAILED");
        assertEquals(0, state().get("slots").get("passkeys").asInt());
    }
}
