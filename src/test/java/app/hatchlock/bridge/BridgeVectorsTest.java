package app.hatchlock.bridge;

import app.hatchlock.crypto.Utf8;
import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.Cipher;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Known-answer vectors of the browser bridge ({@code src/test/resources/vectors/bridge-vectors.json}, format in
 * {@code bridge-vectors.md} beside it): the session keys and the hello MAC, the GCM nonces, sealed messages in both
 * directions, the secret frame, the pairing key as the {@code paired} answer carries it, a whole exchange from
 * {@code pair.begin} to {@code unpair}, the same over the relay's one native port with two instances, the relay's
 * refusals, and messages that must be rejected. The extension's repository holds the
 * same file ({@code test/vectors/bridge-vectors.json}) and checks its implementation against every vector.
 * <p>
 * {@link #generate} writes the file from this implementation with fixed inputs; the first test fails if the file
 * differs from what the implementation produces now. To write it anew (only for a deliberate protocol change,
 * together with the extension): {@code -Dhatchlock.writeBridgeVectors=<path>}, then copy it into the extension and
 * update the SHA-256 in both copies of {@code bridge-vectors.md}.
 */
class BridgeVectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String RESOURCE = "/vectors/bridge-vectors.json";
    private static final String README = "/vectors/bridge-vectors.md";
    static final String INSTANCE = BridgeFixture.INSTANCE;
    static final String CHROME = BridgeFixture.CHROME;
    static final String SESSION_ENDED = "{\"type\":\"error\",\"error\":\"SESSION_ENDED\"}";
    static final String NO_SESSION = "{\"type\":\"error\",\"error\":\"NO_SESSION\"}";
    /** The step after which the session-end vectors break in: the first sealed exchange ({@code candidates}). */
    static final int AFTER_CANDIDATES = 3;
    /** The step after which the hello vectors break in: {@code pair.confirm}. */
    static final int AFTER_CONFIRM = 1;

    @TempDir
    Path dir;
    private int fixtures;

    // ------------------------------------------------------------------ the file

    @Test
    void theFileIsWhatTheImplementationProduces() throws Exception {
        String generated = text(generate());
        String target = System.getProperty("hatchlock.writeBridgeVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), generated, UTF_8);
        }
        assertEquals(generated, resource(RESOURCE),
                "bridge-vectors.json drifted from the implementation (see the class comment to write it anew)");
    }

    @Test
    void theReadmeNamesTheHashOfTheFile() throws Exception {
        byte[] file = resource(RESOURCE).getBytes(UTF_8);
        String sha = HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(file));
        assertTrue(resource(README).contains("SHA-256: `" + sha + "`"),
                "bridge-vectors.md names the SHA-256 of the file, " + sha + ", so both repositories hold the same one");
    }

    // ------------------------------------------------------------------ checks against the file

    @Test
    void sessionKeysAndHelloMac() throws Exception {
        JsonNode keys = vectors().get("keys");
        assertEquals(3, keys.size());
        for (JsonNode v : keys) {
            byte[] kp = unhex(v, "pairingKey");
            byte[] ne = unhex(v, "extensionNonce");
            byte[] na = unhex(v, "appNonce");
            String instance = v.get("instance").asText();
            String caller = v.get("caller").asText();
            String pairingId = v.get("pairingId").asText();
            byte[] mac = new byte[SessionKeys.MAC_BYTES];
            byte[] kenc = SessionKeys.derive(kp, ne, na, instance, caller, pairingId, mac);
            byte[] kh = TestExtension.hkdf(kp, TestExtension.concat(ne, na),
                    SessionKeys.info("hatchlock/bridge/v1/hello", instance, caller));
            try {
                String name = v.get("name").asText();
                assertEquals(v.get("salt").asText(), HEX.formatHex(TestExtension.concat(ne, na)), name);
                assertEquals(v.get("helloInfo").asText(),
                        HEX.formatHex(SessionKeys.info("hatchlock/bridge/v1/hello", instance, caller)), name);
                assertEquals(v.get("sessionInfo").asText(),
                        HEX.formatHex(SessionKeys.info("hatchlock/bridge/v1/session", instance, caller)), name);
                assertEquals(v.get("transcript").asText(),
                        HEX.formatHex(SessionKeys.transcript(instance, caller, pairingId, ne, na)), name);
                assertArrayEquals(unhex(v, "sessionKey"), kenc, name);
                assertArrayEquals(unhex(v, "helloKey"), kh, name);
                assertArrayEquals(unhex(v, "mac"), mac, name);
                assertArrayEquals(mac, TestExtension.hmac(kh, SessionKeys.transcript(instance, caller, pairingId, ne, na)),
                        name + ": the MAC is HMAC-SHA-256 under K_h");
            } finally {
                wipe(kp, ne, na, mac, kenc, kh);
            }
        }
    }

    @Test
    void nonces() throws Exception {
        JsonNode all = vectors();
        for (JsonNode v : all.get("nonces")) {
            byte[] nonce = new byte[SessionCipher.NONCE_BYTES];
            SessionCipher.nonce((byte) v.get("direction").asInt(), v.get("sequence").asLong(), nonce);
            assertEquals(v.get("nonce").asText(), HEX.formatHex(nonce), v.toString());
        }
        int app = 0;
        for (JsonNode v : all.get("invalidNonces")) {
            assertTrue(checkedBy(v, "app"), v.toString());
            app++;
            byte direction = (byte) v.get("direction").asInt();
            long sequence = v.get("sequence").asLong();
            assertThrows(IllegalArgumentException.class, () -> SessionCipher.nonce(direction, sequence,
                    new byte[SessionCipher.NONCE_BYTES]), v.toString());
            // every path through the nonce refuses it, before any encryption
            try (SessionCipher cipher = new SessionCipher(range(7))) {
                assertThrows(IllegalArgumentException.class, () -> cipher.seal(direction, sequence, new byte[3]),
                        v.toString());
                assertThrows(IllegalArgumentException.class, () -> cipher.open(direction, sequence,
                        new byte[SessionCipher.TAG_BYTES + 3]), v.toString());
                assertArrayEquals(new byte[3], cipher.open(SessionCipher.TO_APP, 1,
                        cipher.seal(SessionCipher.TO_APP, 1, new byte[3])), "the cipher still works after a refusal");
            }
        }
        assertEquals(6, app);
    }

    @Test
    void sealedMessagesInBothDirections() throws Exception {
        JsonNode sealed = vectors().get("sealed");
        assertTrue(sealed.size() >= 6);
        for (JsonNode v : sealed) {
            String name = v.get("name").asText();
            byte[] key = unhex(v, "key");
            byte direction = (byte) v.get("direction").asInt();
            long sequence = v.get("sequence").asLong();
            byte[] plaintext = unhex(v, "plaintext");
            byte[] expected = unhex(v, "sealed");
            try (SessionCipher cipher = new SessionCipher(key)) {
                assertArrayEquals(expected, cipher.seal(direction, sequence, plaintext), name);
                byte[] opened = cipher.open(direction, sequence, expected);
                assertArrayEquals(plaintext, opened, name);
                wipe(opened);
                byte[] nonce = new byte[SessionCipher.NONCE_BYTES];
                SessionCipher.nonce(direction, sequence, nonce);
                assertEquals(v.get("nonce").asText(), HEX.formatHex(nonce), name);
                assertArrayEquals(expected, TestExtension.gcm(Cipher.ENCRYPT_MODE, key, nonce, plaintext),
                        name + ": plain AES-256-GCM, no associated data");
                assertEquals(v.get("envelope").asText(), new String(BridgeService.envelope(sequence, expected), US_ASCII),
                        name);
            } finally {
                wipe(key, plaintext);
            }
        }
    }

    @Test
    void rejectedMessagesDoNotOpen() throws Exception {
        JsonNode rejected = vectors().get("rejected");
        assertTrue(rejected.size() >= 8);
        for (JsonNode v : rejected) {
            byte[] key = unhex(v, "key");
            try (SessionCipher cipher = new SessionCipher(key)) {
                assertThrows(InvalidCipherTextException.class, () -> cipher.open((byte) v.get("direction").asInt(),
                        v.get("sequence").asLong(), unhex(v, "sealed")), v.get("name").asText());
            } finally {
                wipe(key);
            }
        }
    }

    @Test
    void secretFrames() throws Exception {
        JsonNode frames = vectors().get("frames");
        assertTrue(frames.size() >= 5);
        for (JsonNode v : frames) {
            byte[] value = unhex(v, "value");
            char[] chars = Utf8.decode(value);
            byte[] frame = BridgeService.secretFrame(v.get("what").asText(), chars);
            try {
                assertEquals(v.get("frame").asText(), HEX.formatHex(frame), v.get("name").asText());
            } finally {
                Arrays.fill(chars, '\0');
                wipe(value, frame);
            }
        }
        // the app never parses a frame: malformedFrames are for the extension
        assertTrue(vectors().get("malformedFrames").size() >= 6);
    }

    @Test
    void pairingKeysAsThePairedAnswerCarriesThem() throws Exception {
        JsonNode all = vectors();
        for (JsonNode v : all.get("pairingKeys")) {
            byte[] decoded = Base64.getDecoder().decode(v.get("key").asText());
            try {
                assertArrayEquals(unhex(v, "bytes"), decoded, v.get("name").asText());
                assertEquals(PairingStore.KEY_BYTES, decoded.length);
                assertEquals(v.get("key").asText(), Base64.getEncoder().encodeToString(decoded), "padded, standard alphabet");
            } finally {
                wipe(decoded);
            }
        }
        // the app never reads K_p from the wire: invalidPairingKeys are for the extension
        assertTrue(all.get("invalidPairingKeys").size() >= 5);
        JsonNode paired = JSON.readTree(all.get("transcript").get("steps").get(1).get("answer").asText());
        assertEquals(all.get("pairingKeys").get(0).get("key").asText(), paired.get("key").asText(),
                "the first pairing key is the transcript's");
    }

    /** Replays the whole exchange against the app: every answer must be the file's, byte for byte. */
    @Test
    void theTranscriptReplaysAgainstTheApp() throws Exception {
        JsonNode steps = vectors().get("transcript").get("steps");
        assertEquals(List.of("pair.begin", "pair.confirm", "hello", "candidates", "secret", "secret (unknown ref)",
                "unpair"), names(steps));
        try (Replay replay = new Replay()) {
            for (JsonNode step : steps) {
                String answer = replay.send(appRandom(step), step.get("request").asText());
                assertEquals(step.get("answer").asText(), answer, step.get("name").asText());
            }
        }
    }

    /** Each message the app receives in place of the next request ends the session; the next request finds none. */
    @Test
    void theAppEndsTheSessionForEveryBrokenMessage() throws Exception {
        JsonNode all = vectors();
        JsonNode steps = all.get("transcript").get("steps");
        int checked = 0;
        for (JsonNode v : all.get("sessionEnds")) {
            if (!v.get("receiver").asText().equals("app")) {
                continue;
            }
            checked++;
            int after = v.get("afterStep").asInt();
            try (Replay replay = new Replay()) {
                for (int i = 0; i <= after; i++) {
                    replay.send(appRandom(steps.get(i)), steps.get(i).get("request").asText());
                }
                assertEquals(v.get("answer").asText(), replay.send(List.of(), v.get("message").asText()),
                        v.get("name").asText());
                assertEquals(v.get("next").asText(), replay.send(List.of(), steps.get(after + 1).get("request").asText()),
                        v.get("name").asText() + ": the next request");
            }
        }
        assertTrue(checked >= 10);
    }

    /** The extension's vectors: none of them is a message the extension may accept (checked by the extension). */
    @Test
    void everyBrokenAnswerFailsTheExtensionsRules() throws Exception {
        JsonNode all = vectors();
        JsonNode transcript = all.get("transcript");
        byte[] kenc = unhex(transcript, "sessionKey");
        int checked = 0;
        try (SessionCipher cipher = new SessionCipher(kenc)) {
            for (JsonNode v : all.get("sessionEnds")) {
                if (!v.get("receiver").asText().equals("extension")) {
                    continue;
                }
                checked++;
                if (v.get("afterStep").asInt() == AFTER_CONFIRM) {
                    assertFalse(helloAccepted(transcript, v.get("message").asText()), v.get("name").asText());
                } else {
                    long expected = transcript.get("steps").get(v.get("afterStep").asInt() + 1).get("sequence").asLong();
                    assertFalse(sealedAccepted(cipher, expected, v.get("message").asText()), v.get("name").asText());
                }
            }
        } finally {
            wipe(kenc);
        }
        assertTrue(checked >= 12);
    }

    // ------------------------------------------------------------------ generate

    /** The whole file, from this implementation and fixed inputs. */
    ObjectNode generate() throws Exception {
        ObjectNode root = JSON.createObjectNode();
        root.put("about", "Known-answer vectors of the Hatchlock browser bridge (docs/API.md \"Browser bridge\"), "
                + "written by the app's BridgeVectorsTest from its implementation and checked by the app and the "
                + "browser extension. The format is described in bridge-vectors.md beside this file.");
        root.put("version", 7);
        List<KeyInput> inputs = keyInputs();
        ArrayNode keys = root.putArray("keys");
        List<byte[]> sessionKeys = new ArrayList<>();
        for (KeyInput in : inputs) {
            ObjectNode v = keyVector(in);
            keys.add(v);
            sessionKeys.add(HEX.parseHex(v.get("sessionKey").asText()));
        }
        nonces(root);
        sealed(root, sessionKeys.get(0), sessionKeys.get(1));
        frames(root);
        ObjectNode transcript = transcript();
        pairingKeys(root, HEX.parseHex(transcript.get("pairingKey").asText()));
        root.set("transcript", transcript);
        sessionEnds(root, transcript, sessionKeys.get(1));
        root.set("relay", relayExchange());
        relayRefusals(root);
        requestFrames(root);
        root.set("writes", writes());
        root.set("picks", picks());
        root.set("copies", copies());
        root.set("health", health());
        root.set("forms", forms());
        for (byte[] key : sessionKeys) {
            wipe(key);
        }
        return root;
    }

    record KeyInput(String name, byte[] kp, byte[] ne, byte[] na, String instance, String caller, String pairingId) {
    }

    static List<KeyInput> keyInputs() {
        return List.of(
                new KeyInput("API.md example (Chromium)", range(0), range(32), range(64), INSTANCE, CHROME,
                        "00112233445566778899aabbccddeeff"),
                new KeyInput("Firefox, e-mail-like add-on id", bytes("keys/2/pairing key", 32),
                        bytes("keys/2/extension nonce", 32), bytes("keys/2/app nonce", 32), "fedcba9876543210",
                        "gecko:hatchlock@example.org", HEX.formatHex(bytes("keys/2/pairing id", 16))),
                new KeyInput("Firefox, GUID add-on id", bytes("keys/3/pairing key", 32),
                        bytes("keys/3/extension nonce", 32), bytes("keys/3/app nonce", 32), "a1b2c3d4e5f60718",
                        "gecko:{01234567-89ab-cdef-0123-456789abcdef}", HEX.formatHex(bytes("keys/3/pairing id", 16))));
    }

    static ObjectNode keyVector(KeyInput in) {
        byte[] mac = new byte[SessionKeys.MAC_BYTES];
        byte[] kenc = SessionKeys.derive(in.kp(), in.ne(), in.na(), in.instance(), in.caller(), in.pairingId(), mac);
        // K_h never leaves SessionKeys; this is RFC 5869 on JCE's HMAC (TestExtension), which the MAC confirms
        byte[] kh = TestExtension.hkdf(in.kp(), TestExtension.concat(in.ne(), in.na()),
                SessionKeys.info("hatchlock/bridge/v1/hello", in.instance(), in.caller()));
        assertArrayEquals(mac, TestExtension.hmac(kh, SessionKeys.transcript(in.instance(), in.caller(), in.pairingId(),
                in.ne(), in.na())));
        ObjectNode v = JSON.createObjectNode();
        v.put("name", in.name());
        v.put("pairingKey", HEX.formatHex(in.kp()));
        v.put("extensionNonce", HEX.formatHex(in.ne()));
        v.put("appNonce", HEX.formatHex(in.na()));
        v.put("instance", in.instance());
        v.put("caller", in.caller());
        v.put("pairingId", in.pairingId());
        v.put("salt", HEX.formatHex(TestExtension.concat(in.ne(), in.na())));
        v.put("helloInfo", HEX.formatHex(SessionKeys.info("hatchlock/bridge/v1/hello", in.instance(), in.caller())));
        v.put("sessionInfo", HEX.formatHex(SessionKeys.info("hatchlock/bridge/v1/session", in.instance(), in.caller())));
        v.put("transcript", HEX.formatHex(SessionKeys.transcript(in.instance(), in.caller(), in.pairingId(), in.ne(),
                in.na())));
        v.put("helloKey", HEX.formatHex(kh));
        v.put("sessionKey", HEX.formatHex(kenc));
        v.put("mac", HEX.formatHex(mac));
        wipe(mac, kenc, kh);
        return v;
    }

    static void nonces(ObjectNode root) {
        ArrayNode nonces = root.putArray("nonces");
        long[][] valid = {{1, 1}, {2, 1}, {1, 255}, {2, 256}, {1, 0x0102030405L}, {2, SessionCipher.MAX_SEQUENCE}};
        for (long[] n : valid) {
            byte[] nonce = new byte[SessionCipher.NONCE_BYTES];
            SessionCipher.nonce((byte) n[0], n[1], nonce);
            ObjectNode v = nonces.addObject();
            v.put("direction", n[0]);
            v.put("sequence", n[1]);
            v.put("nonce", HEX.formatHex(nonce));
        }
        ArrayNode invalid = root.putArray("invalidNonces");
        Object[][] bad = {
                {"sequence 0", 1, 0L, true},
                {"sequence past the last", 2, SessionCipher.MAX_SEQUENCE + 1, true},
                {"negative sequence", 1, -1L, true},
                {"direction 0", 0, 1L, true},
                {"direction 3", 3, 1L, true},
                {"direction 0xff", 0xff, 1L, true}};
        for (Object[] b : bad) {
            ObjectNode v = invalid.addObject();
            v.put("name", (String) b[0]);
            v.put("direction", (Integer) b[1]);
            v.put("sequence", (Long) b[2]);
            ArrayNode by = v.putArray("checkedBy");
            if ((Boolean) b[3]) {
                by.add("app");
                assertThrows(IllegalArgumentException.class, () -> SessionCipher.nonce((byte) (int) (Integer) b[1],
                        (Long) b[2], new byte[SessionCipher.NONCE_BYTES]));
            }
            by.add("extension");
        }
    }

    static void sealed(ObjectNode root, byte[] key, byte[] otherKey) throws Exception {
        ArrayNode sealed = root.putArray("sealed");
        byte[] frame = frame("password", "correct horse battery staple");
        Object[][] messages = {
                {"candidates request", SessionCipher.TO_APP, 1L,
                        ascii("{\"type\":\"candidates\",\"scheme\":\"https\",\"host\":\"example.com\",\"port\":443}")},
                {"candidates answer", SessionCipher.TO_EXTENSION, 1L,
                        ascii("{\"type\":\"candidates\",\"vault\":\"Personal\",\"candidates\":[]}")},
                {"secret request", SessionCipher.TO_APP, 2L, ascii("{\"type\":\"secret\",\"ref\":\"AAECAwQFBgcICQoLDA0ODw\","
                        + "\"scheme\":\"https\",\"host\":\"example.com\",\"port\":443,\"what\":\"password\"}")},
                {"secret frame answer", SessionCipher.TO_EXTENSION, 2L, frame},
                {"sequence 256", SessionCipher.TO_APP, 256L, ascii("{\"type\":\"unpair\"}")},
                {"last sequence", SessionCipher.TO_EXTENSION, SessionCipher.MAX_SEQUENCE, ascii("{\"type\":\"ok\"}")}};
        List<byte[]> outputs = new ArrayList<>();
        try (SessionCipher cipher = new SessionCipher(key)) {
            for (Object[] m : messages) {
                byte direction = (Byte) m[1];
                long sequence = (Long) m[2];
                byte[] plaintext = (byte[]) m[3];
                byte[] nonce = new byte[SessionCipher.NONCE_BYTES];
                SessionCipher.nonce(direction, sequence, nonce);
                byte[] out = cipher.seal(direction, sequence, plaintext);
                outputs.add(out);
                ObjectNode v = sealed.addObject();
                v.put("name", (String) m[0]);
                v.put("key", HEX.formatHex(key));
                v.put("direction", direction);
                v.put("sequence", sequence);
                v.put("nonce", HEX.formatHex(nonce));
                v.put("plaintext", HEX.formatHex(plaintext));
                if (plaintext[0] == '{') {
                    v.put("text", new String(plaintext, US_ASCII));
                }
                v.put("sealed", HEX.formatHex(out));
                v.put("envelope", new String(BridgeService.envelope(sequence, out), US_ASCII));
            }
        }
        // the cipher refuses each of these: a broken tag or ciphertext, another nonce, a cut or longer message
        ArrayNode rejected = root.putArray("rejected");
        byte[] request = outputs.get(0); // to the app, 1
        byte[] answer = outputs.get(3); // to the extension, 2
        reject(rejected, "tag altered", key, SessionCipher.TO_APP, 1, flip(request, request.length - 1, 0x01));
        reject(rejected, "ciphertext altered", key, SessionCipher.TO_EXTENSION, 2, flip(answer, 0, 0x80));
        reject(rejected, "wrong sequence (replayed or reordered)", key, SessionCipher.TO_APP, 2, request);
        reject(rejected, "wrong direction (reflected)", key, SessionCipher.TO_EXTENSION, 1, request);
        reject(rejected, "truncated by one byte", key, SessionCipher.TO_EXTENSION, 2,
                Arrays.copyOf(answer, answer.length - 1));
        reject(rejected, "shorter than a tag", key, SessionCipher.TO_APP, 1, Arrays.copyOf(request, 15));
        reject(rejected, "empty", key, SessionCipher.TO_APP, 1, new byte[0]);
        reject(rejected, "the tag alone", key, SessionCipher.TO_EXTENSION, 2,
                Arrays.copyOfRange(answer, answer.length - SessionCipher.TAG_BYTES, answer.length));
        reject(rejected, "one byte appended", key, SessionCipher.TO_EXTENSION, 2, Arrays.copyOf(answer, answer.length + 1));
        reject(rejected, "another session's key", otherKey, SessionCipher.TO_APP, 1, request);
        wipe(frame);
    }

    private static void reject(ArrayNode rejected, String name, byte[] key, byte direction, long sequence, byte[] sealed)
            throws Exception {
        try (SessionCipher cipher = new SessionCipher(key)) {
            assertThrows(InvalidCipherTextException.class, () -> cipher.open(direction, sequence, sealed), name);
        }
        ObjectNode v = rejected.addObject();
        v.put("name", name);
        v.put("key", HEX.formatHex(key));
        v.put("direction", direction);
        v.put("sequence", sequence);
        v.put("sealed", HEX.formatHex(sealed));
    }

    static void frames(ObjectNode root) {
        ArrayNode frames = root.putArray("frames");
        String[][] values = {
                {"password", "password", "correct horse battery staple"},
                {"username", "username", "octo"},
                {"one-time code", "totp", "287082"},
                {"non-ASCII password (2, 3 and 4 bytes of UTF-8)", "password", "päss wörd €𝄞"},
                {"empty value", "username", ""}};
        for (String[] f : values) {
            byte[] value = f[2].getBytes(UTF_8); // test data, not a secret
            char[] chars = Utf8.decode(value);
            byte[] frame = BridgeService.secretFrame(f[1], chars);
            ObjectNode v = frames.addObject();
            v.put("name", f[0]);
            v.put("what", f[1]);
            v.put("value", HEX.formatHex(value));
            v.put("frame", HEX.formatHex(frame));
            Arrays.fill(chars, '\0');
            wipe(value, frame);
        }
        ArrayNode malformed = root.putArray("malformedFrames");
        malformed(malformed, "first byte not 0x00", "01" + "00000008" + hexAscii("password") + "00000001" + "78");
        malformed(malformed, "shorter than the smallest frame", "00" + "00000001" + "70" + "000000");
        malformed(malformed, "empty what", "00" + "00000000" + "00000001" + "78");
        malformed(malformed, "what longer than 16 bytes", "00" + "00000011" + hexAscii("passwordpassword1") + "00000001"
                + "78");
        malformed(malformed, "what not printable ASCII", "00" + "00000009" + hexAscii("pass word") + "00000001" + "78");
        malformed(malformed, "value length past the end", "00" + "00000008" + hexAscii("password") + "00000005"
                + "78787878");
        malformed(malformed, "bytes after the value", "00" + "00000008" + hexAscii("password") + "00000001" + "7878");
        malformed(malformed, "length with the top bit set", "00" + "80000008" + hexAscii("password") + "00000001" + "78");
    }

    private static void malformed(ArrayNode malformed, String name, String frame) {
        ObjectNode v = malformed.addObject();
        v.put("name", name);
        v.put("frame", frame);
    }

    static void pairingKeys(ObjectNode root, byte[] transcriptKey) {
        ArrayNode keys = root.putArray("pairingKeys");
        byte[] ones = new byte[32];
        Arrays.fill(ones, (byte) 0xff);
        byte[] plus = new byte[32];
        for (int i = 0; i < plus.length; i++) {
            plus[i] = (byte) (i % 3 == 0 ? 0xfb : i % 3 == 1 ? 0xef : 0xbe); // "++++"
        }
        Object[][] valid = {{"the transcript's K_p", transcriptKey}, {"all 0xff (\"/\")", ones}, {"\"+\" in the text", plus}};
        for (Object[] k : valid) {
            byte[] key = (byte[]) k[1];
            ObjectNode v = keys.addObject();
            v.put("name", (String) k[0]);
            v.put("key", Base64.getEncoder().encodeToString(key));
            v.put("bytes", HEX.formatHex(key));
        }
        String padded = Base64.getEncoder().encodeToString(plus);
        ArrayNode invalid = root.putArray("invalidPairingKeys");
        Object[][] bad = {
                {"31 bytes", Base64.getEncoder().encodeToString(Arrays.copyOf(transcriptKey, 31))},
                {"33 bytes", Base64.getEncoder().encodeToString(Arrays.copyOf(transcriptKey, 33))},
                {"no padding", padded.substring(0, padded.length() - 1)},
                {"URL-safe alphabet", Base64.getUrlEncoder().encodeToString(plus)},
                {"a line break inside", padded.substring(0, 20) + "\n" + padded.substring(20)},
                {"empty", ""}};
        for (Object[] b : bad) {
            ObjectNode v = invalid.addObject();
            v.put("name", (String) b[0]);
            v.put("key", (String) b[1]);
        }
        wipe(ones, plus);
    }

    /** pair.begin to unpair against a fixture vault whose random bytes are scripted. */
    ObjectNode transcript() throws Exception {
        byte[] codeBytes = {0x12, 0x34, 0x56, 0x78};
        byte[] pairingIdBytes = bytes("transcript/pairing id", 16);
        byte[] kp = bytes("transcript/pairing key", 32);
        byte[] ne = bytes("transcript/extension nonce", 32);
        byte[] na = bytes("transcript/app nonce", 32);
        byte[] refBytes = bytes("transcript/ref", 16);
        String pairingId = HEX.formatHex(pairingIdBytes);
        ObjectNode transcript = JSON.createObjectNode();
        transcript.put("instance", INSTANCE);
        transcript.put("caller", CHROME);
        transcript.put("pairingId", pairingId);
        transcript.put("pairingKey", HEX.formatHex(kp));
        transcript.put("extensionNonce", HEX.formatHex(ne));
        transcript.put("appNonce", HEX.formatHex(na));
        byte[] mac = new byte[SessionKeys.MAC_BYTES];
        byte[] kenc = SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, pairingId, mac);
        transcript.put("sessionKey", HEX.formatHex(kenc));
        ArrayNode steps = transcript.putArray("steps");
        try (Replay replay = new Replay(); SessionCipher extension = new SessionCipher(kenc)) {
            clear(steps, replay, "pair.begin", List.of(codeBytes),
                    "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Chrome\"}");
            String code = String.valueOf(replay.fixture.service.uiState().pairing().code());
            clear(steps, replay, "pair.confirm", List.of(pairingIdBytes, kp),
                    "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
            ObjectNode hello = clear(steps, replay, "hello", List.of(na), "{\"type\":\"hello\",\"pairingId\":\""
                    + pairingId + "\",\"instance\":\"" + INSTANCE + "\",\"nonce\":\""
                    + Base64.getEncoder().encodeToString(ne) + "\"}");
            hello.put("extensionRandom", HEX.formatHex(ne));
            assertEquals(Base64.getEncoder().encodeToString(mac),
                    JSON.readTree(hello.get("answer").asText()).get("mac").asText());
            String page = "\"scheme\":\"https\",\"host\":\"github.com\",\"port\":443";
            byte[] candidates = sealedStep(steps, replay, extension, "candidates", List.of(refBytes), 1,
                    "{\"type\":\"candidates\"," + page + "}");
            String ref = JSON.readTree(candidates).get("candidates").get(0).get("ref").asText();
            wipe(candidates);
            wipe(sealedStep(steps, replay, extension, "secret", List.of(), 2,
                    "{\"type\":\"secret\",\"ref\":\"" + ref + "\"," + page + ",\"what\":\"password\"}"));
            wipe(sealedStep(steps, replay, extension, "secret (unknown ref)", List.of(), 3,
                    "{\"type\":\"secret\",\"ref\":\"AAAAAAAAAAAAAAAAAAAAAA\"," + page + ",\"what\":\"password\"}"));
            wipe(sealedStep(steps, replay, extension, "unpair", List.of(), 4, "{\"type\":\"unpair\"}"));
        } finally {
            wipe(codeBytes, pairingIdBytes, kp, ne, na, refBytes, mac, kenc);
        }
        return transcript;
    }

    private static ObjectNode clear(ArrayNode steps, Replay replay, String name, List<byte[]> appRandom, String request) {
        ObjectNode step = steps.addObject();
        step.put("name", name);
        ArrayNode random = step.putArray("appRandom");
        for (byte[] bytes : appRandom) {
            random.add(HEX.formatHex(bytes));
        }
        step.put("request", request);
        step.put("answer", replay.send(appRandom, request));
        return step;
    }

    /** A sealed request and the app's answer; returns the answer's plaintext (an owned array). */
    private static byte[] sealedStep(ArrayNode steps, Replay replay, SessionCipher extension, String name,
                                     List<byte[]> appRandom, long sequence, String plaintext) throws Exception {
        byte[] request = BridgeService.envelope(sequence, extension.seal(SessionCipher.TO_APP, sequence, ascii(plaintext)));
        ObjectNode step = clear(steps, replay, name, appRandom, new String(request, US_ASCII));
        step.put("sequence", sequence);
        step.put("requestPlaintext", plaintext);
        JsonNode answer = JSON.readTree(step.get("answer").asText());
        assertEquals(sequence, answer.get("s").asLong(), name + ": both directions count alike here");
        byte[] opened = extension.open(SessionCipher.TO_EXTENSION, sequence, Base64.getDecoder().decode(answer.get("c").asText()));
        step.put("answerPlaintext", HEX.formatHex(opened));
        if (opened[0] == '{') {
            step.put("answerText", new String(opened, UTF_8));
        }
        return opened;
    }

    // ------------------------------------------------------------------ writes (concept 9)

    /** The request frame of {@code save}: 0x00, length and JSON head, length and value (UTF-8). */
    static void requestFrames(ObjectNode root) {
        ArrayNode frames = root.putArray("requestFrames");
        String[][] cases = {
                {"save, ASCII", "{\"type\":\"save\",\"scheme\":\"https\",\"host\":\"new.example\",\"port\":443,"
                        + "\"username\":\"ann\"}", "secret-1"},
                {"save, UTF-8 password and username", "{\"type\":\"save\",\"scheme\":\"https\",\"host\":"
                        + "\"xn--bcher-kva.example\",\"port\":443,\"username\":\"änn\"}", "pässwörd€😀"},
        };
        for (String[] c : cases) {
            ObjectNode v = frames.addObject();
            v.put("name", c[0]);
            v.put("head", c[1]);
            v.put("value", HEX.formatHex(c[2].getBytes(UTF_8)));
            v.put("frame", HEX.formatHex(TestExtension.requestFrame(c[1], c[2].getBytes(UTF_8))));
        }
    }

    /**
     * A second connection that saves and generates: the scope refused, then granted in the app (step field
     * {@code appAction}), a stored login created, a login updated, a proposal cancelled, values and a lookalike
     * refused. The new password of {@code generate} comes from the vault's own random source, so that exchange is
     * not part of the vectors beyond its proposal; its answer is a secret frame as in {@code frames}.
     */
    ObjectNode writes() throws Exception {
        byte[] codeBytes = {0x0a, 0x0b, 0x0c, 0x0d};
        byte[] pairingIdBytes = bytes("writes/pairing id", 16);
        byte[] kp = bytes("writes/pairing key", 32);
        byte[] ne = bytes("writes/extension nonce", 32);
        byte[] na = bytes("writes/app nonce", 32);
        String pairingId = HEX.formatHex(pairingIdBytes);
        ObjectNode writes = JSON.createObjectNode();
        writes.put("instance", INSTANCE);
        writes.put("caller", CHROME);
        writes.put("pairingId", pairingId);
        writes.put("pairingKey", HEX.formatHex(kp));
        writes.put("extensionNonce", HEX.formatHex(ne));
        writes.put("appNonce", HEX.formatHex(na));
        byte[] mac = new byte[SessionKeys.MAC_BYTES];
        byte[] kenc = SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, pairingId, mac);
        writes.put("sessionKey", HEX.formatHex(kenc));
        ArrayNode steps = writes.putArray("steps");
        try (Replay replay = new Replay(); SessionCipher extension = new SessionCipher(kenc)) {
            clear(steps, replay, "pair.begin", List.of(codeBytes),
                    "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Chrome\"}");
            String code = String.valueOf(replay.fixture.service.uiState().pairing().code());
            clear(steps, replay, "pair.confirm", List.of(pairingIdBytes, kp),
                    "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
            replay.fixture.advance(java.time.Duration.ofSeconds(31));
            clear(steps, replay, "hello", List.of(na), "{\"type\":\"hello\",\"pairingId\":\""
                    + pairingId + "\",\"instance\":\"" + INSTANCE + "\",\"nonce\":\""
                    + Base64.getEncoder().encodeToString(ne) + "\"}").put("extensionRandom", HEX.formatHex(ne));
            String page = "\"scheme\":\"https\",\"host\":\"new.example\",\"port\":443";
            String github = "\"scheme\":\"https\",\"host\":\"github.com\",\"port\":443";
            long s = 0;
            byte[] saveNew = TestExtension.requestFrame("{\"type\":\"save\"," + page + ",\"username\":\"ann\"}",
                    "secret-1".getBytes(UTF_8));
            writeStep(steps, replay, extension, "save (no write scope)", List.of(bytes("writes/confirmation", 8)),
                    ++s, saveNew, null);
            replay.fixture.service.setWriteScope(pairingId, true);
            String token = token(writeStep(steps, replay, extension, "save (new login)",
                    List.of(bytes("writes/token 1", 16)), ++s, saveNew, "grantWrite"));
            writeStep(steps, replay, extension, "write.confirm (created)", List.of(bytes("writes/notice 1", 8)), ++s,
                    ascii("{\"type\":\"write.confirm\",\"token\":\"" + token + "\"," + page + "}"), null);
            replay.fixture.advance(java.time.Duration.ofSeconds(3));
            token = token(writeStep(steps, replay, extension, "save (update)", List.of(bytes("writes/token 2", 16)),
                    ++s, TestExtension.requestFrame("{\"type\":\"save\"," + github + ",\"username\":\"octo\"}",
                            "new-github-password".getBytes(UTF_8)), "advance3s"));
            writeStep(steps, replay, extension, "write.confirm (updated)", List.of(bytes("writes/notice 2", 8)), ++s,
                    ascii("{\"type\":\"write.confirm\",\"token\":\"" + token + "\"," + github + "}"), null);
            // the same password again: the browser learns "updated" all the same (no equality oracle)
            String shop = "\"scheme\":\"https\",\"host\":\"accounts.shop.example\",\"port\":443";
            replay.fixture.advance(java.time.Duration.ofSeconds(3));
            token = token(writeStep(steps, replay, extension, "save (same password)",
                    List.of(bytes("writes/token same", 16)), ++s, TestExtension.requestFrame("{\"type\":\"save\","
                            + shop + ",\"username\":\"joe\"}", "shop-password".getBytes(UTF_8)), "advance3s"));
            writeStep(steps, replay, extension, "write.confirm (same password, answered updated)",
                    List.of(bytes("writes/notice same", 8)), ++s,
                    ascii("{\"type\":\"write.confirm\",\"token\":\"" + token + "\"," + shop + "}"), null);
            String signup = "\"scheme\":\"https\",\"host\":\"signup.example\",\"port\":443";
            token = token(writeStep(steps, replay, extension, "generate (proposal)",
                    List.of(bytes("writes/token 3", 16)), ++s, ascii("{\"type\":\"generate\"," + signup
                            + ",\"username\":\"ann\",\"length\":20,\"classes\":\"ld\"}"), null));
            writeStep(steps, replay, extension, "write.cancel", List.of(), ++s,
                    ascii("{\"type\":\"write.cancel\",\"token\":\"" + token + "\"}"), null);
            writeStep(steps, replay, extension, "write.confirm (cancelled)", List.of(), ++s,
                    ascii("{\"type\":\"write.confirm\",\"token\":\"" + token + "\"," + signup + "}"), null);
            writeStep(steps, replay, extension, "save (placeholder in the username)", List.of(), ++s,
                    TestExtension.requestFrame("{\"type\":\"save\"," + page + ",\"username\":\"{REF:P@I:0}\"}",
                            "x".getBytes(UTF_8)), null);
            writeStep(steps, replay, extension, "save (lookalike)", List.of(), ++s,
                    TestExtension.requestFrame("{\"type\":\"save\",\"scheme\":\"https\",\"host\":"
                            + "\"github.com.evil.example\",\"port\":443,\"username\":\"octo\"}",
                            "x".getBytes(UTF_8)), null);
        } finally {
            wipe(codeBytes, pairingIdBytes, kp, ne, na, mac, kenc);
        }
        return writes;
    }

    private static String token(byte[] answer) throws IOException {
        try {
            return JSON.readTree(answer).get("token").asText();
        } finally {
            wipe(answer);
        }
    }

    /** A sealed write step; {@code requestPlaintext} is hex (a save is a binary frame); returns the answer's plaintext. */
    private static byte[] writeStep(ArrayNode steps, Replay replay, SessionCipher extension, String name,
                                    List<byte[]> appRandom, long sequence, byte[] plaintext, String appAction)
            throws Exception {
        byte[] request = BridgeService.envelope(sequence, extension.seal(SessionCipher.TO_APP, sequence, plaintext));
        ObjectNode step = steps.addObject();
        step.put("name", name);
        if (appAction != null) {
            step.put("appAction", appAction);
        }
        ArrayNode random = step.putArray("appRandom");
        for (byte[] b : appRandom) {
            random.add(HEX.formatHex(b));
        }
        step.put("request", new String(request, US_ASCII));
        step.put("answer", replay.send(appRandom, new String(request, US_ASCII)));
        step.put("sequence", sequence);
        step.put("requestPlaintext", HEX.formatHex(plaintext));
        JsonNode answer = JSON.readTree(step.get("answer").asText());
        byte[] opened = extension.open(SessionCipher.TO_EXTENSION, sequence,
                Base64.getDecoder().decode(answer.get("c").asText()));
        step.put("answerPlaintext", HEX.formatHex(opened));
        if (opened.length > 0 && opened[0] == '{') {
            step.put("answerText", new String(opened, UTF_8)); // not for a secret frame
        }
        return opened;
    }

    /** The writes exchange replays against the app, with the app's actions between its steps. */
    @Test
    void theWritesExchangeReplaysAgainstTheApp() throws Exception {
        JsonNode writes = vectors().get("writes");
        assertEquals(List.of("pair.begin", "pair.confirm", "hello", "save (no write scope)", "save (new login)",
                "write.confirm (created)", "save (update)", "write.confirm (updated)", "save (same password)",
                "write.confirm (same password, answered updated)", "generate (proposal)",
                "write.cancel", "write.confirm (cancelled)", "save (placeholder in the username)", "save (lookalike)"),
                names(writes.get("steps")));
        try (Replay replay = new Replay()) {
            int i = 0;
            for (JsonNode step : writes.get("steps")) {
                if (i++ == 2) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(31));
                }
                String action = step.path("appAction").asText("");
                if (action.equals("grantWrite")) {
                    replay.fixture.service.setWriteScope(writes.get("pairingId").asText(), true);
                } else if (action.equals("advance3s")) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(3));
                }
                assertEquals(step.get("answer").asText(), replay.send(appRandom(step), step.get("request").asText()),
                        step.get("name").asText());
            }
            assertEquals("new-github-password", new String(replay.fixture.vault.password(replay.fixture.github)
                    .characters()));
        }
    }

    // ------------------------------------------------------------------ "Search in Hatchlock" (concept 5.6)

    /** The user's choice in the app's picker, as the step field {@code appAction} {@code choose} names it. */
    private static void choose(Replay replay) {
        BridgeService.PickView view = replay.fixture.service.uiState().pick(); // the picker is shown
        replay.fixture.advance(java.time.Duration.ofSeconds(2));
        assertEquals(BridgeService.Decision.DONE,
                replay.fixture.service.choosePick(view.id(), replay.fixture.github, false, false));
    }

    /**
     * A third connection that asks for a picker: no candidates, {@code pick}, the user chooses GitHub in the app
     * ({@code appAction}), the one candidate {@code picked}, its password once and not twice, a second picker too
     * soon, a field beyond the origin, and a page that imitates a saved site.
     */
    ObjectNode picks() throws Exception {
        byte[] codeBytes = {0x01, 0x02, 0x03, 0x04};
        byte[] pairingIdBytes = bytes("picks/pairing id", 16);
        byte[] kp = bytes("picks/pairing key", 32);
        byte[] ne = bytes("picks/extension nonce", 32);
        byte[] na = bytes("picks/app nonce", 32);
        String pairingId = HEX.formatHex(pairingIdBytes);
        ObjectNode picks = JSON.createObjectNode();
        picks.put("instance", INSTANCE);
        picks.put("caller", CHROME);
        picks.put("pairingId", pairingId);
        picks.put("pairingKey", HEX.formatHex(kp));
        picks.put("extensionNonce", HEX.formatHex(ne));
        picks.put("appNonce", HEX.formatHex(na));
        byte[] mac = new byte[SessionKeys.MAC_BYTES];
        byte[] kenc = SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, pairingId, mac);
        picks.put("sessionKey", HEX.formatHex(kenc));
        ArrayNode steps = picks.putArray("steps");
        try (Replay replay = new Replay(); SessionCipher extension = new SessionCipher(kenc)) {
            clear(steps, replay, "pair.begin", List.of(codeBytes),
                    "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Chrome\"}");
            String code = String.valueOf(replay.fixture.service.uiState().pairing().code());
            clear(steps, replay, "pair.confirm", List.of(pairingIdBytes, kp),
                    "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
            replay.fixture.advance(java.time.Duration.ofSeconds(31));
            clear(steps, replay, "hello", List.of(na), "{\"type\":\"hello\",\"pairingId\":\""
                    + pairingId + "\",\"instance\":\"" + INSTANCE + "\",\"nonce\":\""
                    + Base64.getEncoder().encodeToString(ne) + "\"}").put("extensionRandom", HEX.formatHex(ne));
            String page = "\"scheme\":\"https\",\"host\":\"new.example\",\"port\":443";
            long s = 0;
            writeStep(steps, replay, extension, "candidates (none)", List.of(), ++s,
                    ascii("{\"type\":\"candidates\"," + page + "}"), null);
            writeStep(steps, replay, extension, "pick", List.of(bytes("picks/picker", 8)), ++s,
                    ascii("{\"type\":\"pick\"," + page + "}"), null);
            choose(replay);
            byte[] list = writeStep(steps, replay, extension, "candidates (picked)",
                    List.of(bytes("picks/ref", 16)), ++s, ascii("{\"type\":\"candidates\"," + page + "}"), "choose");
            String ref = JSON.readTree(list).get("candidates").get(0).get("ref").asText();
            wipe(list);
            String secret = "{\"type\":\"secret\",\"ref\":\"" + ref + "\"," + page + ",\"what\":\"password\"}";
            wipe(writeStep(steps, replay, extension, "secret (picked)", List.of(bytes("picks/notice", 8)), ++s,
                    ascii(secret), null));
            writeStep(steps, replay, extension, "secret (picked, a second time)", List.of(), ++s, ascii(secret),
                    null);
            writeStep(steps, replay, extension, "pick (within 10 seconds)", List.of(), ++s,
                    ascii("{\"type\":\"pick\",\"scheme\":\"https\",\"host\":\"other.example\",\"port\":443}"),
                    null);
            writeStep(steps, replay, extension, "pick (a field beyond the origin)", List.of(), ++s,
                    ascii("{\"type\":\"pick\"," + page + ",\"query\":\"bank\"}"), null);
            replay.fixture.advance(java.time.Duration.ofSeconds(10));
            writeStep(steps, replay, extension, "pick (lookalike)", List.of(), ++s,
                    ascii("{\"type\":\"pick\",\"scheme\":\"https\",\"host\":\"github.com.evil.example\","
                            + "\"port\":443}"), "advance10s");
        } finally {
            wipe(codeBytes, pairingIdBytes, kp, ne, na, mac, kenc);
        }
        return picks;
    }

    /** The picks exchange replays against the app, with the user's choice in the app between its steps. */
    @Test
    void thePicksExchangeReplaysAgainstTheApp() throws Exception {
        JsonNode picks = vectors().get("picks");
        assertEquals(List.of("pair.begin", "pair.confirm", "hello", "candidates (none)", "pick",
                "candidates (picked)", "secret (picked)", "secret (picked, a second time)",
                "pick (within 10 seconds)", "pick (a field beyond the origin)", "pick (lookalike)"),
                names(picks.get("steps")));
        try (Replay replay = new Replay()) {
            int i = 0;
            for (JsonNode step : picks.get("steps")) {
                if (i++ == 2) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(31));
                }
                String action = step.path("appAction").asText("");
                if (action.equals("choose")) {
                    choose(replay);
                } else if (action.equals("advance10s")) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(10));
                }
                assertEquals(step.get("answer").asText(), replay.send(appRandom(step), step.get("request").asText()),
                        step.get("name").asText());
            }
        }
    }

    // ------------------------------------------------------------------ copies (concept 5.3)

    /**
     * A third connection that has the app copy a username, a password and a one-time code to its clipboard: the
     * answers name what was copied and, for a code, its period and the seconds left, never a value; then the
     * refusals (no code, an unknown {@code what}, a protected login) and the earlier {@code copyTotp}.
     */
    ObjectNode copies() throws Exception {
        byte[] codeBytes = {0x01, 0x02, 0x03, 0x04};
        byte[] pairingIdBytes = bytes("copies/pairing id", 16);
        byte[] kp = bytes("copies/pairing key", 32);
        byte[] ne = bytes("copies/extension nonce", 32);
        byte[] na = bytes("copies/app nonce", 32);
        String pairingId = HEX.formatHex(pairingIdBytes);
        ObjectNode copies = JSON.createObjectNode();
        copies.put("instance", INSTANCE);
        copies.put("caller", CHROME);
        copies.put("pairingId", pairingId);
        copies.put("pairingKey", HEX.formatHex(kp));
        copies.put("extensionNonce", HEX.formatHex(ne));
        copies.put("appNonce", HEX.formatHex(na));
        byte[] mac = new byte[SessionKeys.MAC_BYTES];
        byte[] kenc = SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, pairingId, mac);
        copies.put("sessionKey", HEX.formatHex(kenc));
        ArrayNode steps = copies.putArray("steps");
        try (Replay replay = new Replay(); SessionCipher extension = new SessionCipher(kenc)) {
            clear(steps, replay, "pair.begin", List.of(codeBytes),
                    "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Chrome\"}");
            String code = String.valueOf(replay.fixture.service.uiState().pairing().code());
            clear(steps, replay, "pair.confirm", List.of(pairingIdBytes, kp),
                    "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
            replay.fixture.advance(java.time.Duration.ofSeconds(31));
            clear(steps, replay, "hello", List.of(na), "{\"type\":\"hello\",\"pairingId\":\""
                    + pairingId + "\",\"instance\":\"" + INSTANCE + "\",\"nonce\":\""
                    + Base64.getEncoder().encodeToString(ne) + "\"}").put("extensionRandom", HEX.formatHex(ne));
            long s = 0;
            String github = "\"scheme\":\"https\",\"host\":\"github.com\",\"port\":443";
            String ref = firstRef(sealedStep(steps, replay, extension, "candidates (github.com)",
                    List.of(bytes("copies/ref github", 16)), ++s, "{\"type\":\"candidates\"," + github + "}"));
            wipe(sealedStep(steps, replay, extension, "copy (username)", List.of(), ++s,
                    copyRequest(ref, github, "username")));
            wipe(sealedStep(steps, replay, extension, "copy (password)", List.of(), ++s,
                    copyRequest(ref, github, "password")));
            wipe(sealedStep(steps, replay, extension, "copy (a code of a login without one)", List.of(), ++s,
                    copyRequest(ref, github, "totp")));
            wipe(sealedStep(steps, replay, extension, "copy (unknown what)", List.of(), ++s,
                    copyRequest(ref, github, "notes")));
            String shop = "\"scheme\":\"https\",\"host\":\"accounts.shop.example\",\"port\":443";
            ref = firstRef(sealedStep(steps, replay, extension, "candidates (accounts.shop.example)",
                    List.of(bytes("copies/ref shop", 16)), ++s, "{\"type\":\"candidates\"," + shop + "}"));
            replay.fixture.advance(java.time.Duration.ofSeconds(2));
            wipe(sealedStep(steps, replay, extension, "copy (one-time code)", List.of(), ++s,
                    copyRequest(ref, shop, "totp")));
            ((ObjectNode) steps.get(steps.size() - 1)).put("appAction", "advance2s");
            replay.fixture.advance(java.time.Duration.ofSeconds(2));
            wipe(sealedStep(steps, replay, extension, "copyTotp (the earlier form)", List.of(), ++s,
                    "{\"type\":\"copyTotp\",\"ref\":\"" + ref + "\"," + shop + "}"));
            ((ObjectNode) steps.get(steps.size() - 1)).put("appAction", "advance2s");
            String bank = "\"scheme\":\"https\",\"host\":\"bank.example\",\"port\":443";
            ref = firstRef(sealedStep(steps, replay, extension, "candidates (bank.example)",
                    List.of(bytes("copies/ref bank", 16)), ++s, "{\"type\":\"candidates\"," + bank + "}"));
            wipe(sealedStep(steps, replay, extension, "copy (username of a protected login)", List.of(), ++s,
                    copyRequest(ref, bank, "username")));
            wipe(sealedStep(steps, replay, extension, "copy (password of a protected login)", List.of(), ++s,
                    copyRequest(ref, bank, "password")));
            assertEquals(List.of("octo", "github-password", replay.fixture.hooks.copied.get(2),
                    replay.fixture.hooks.copied.get(3), "jane"), replay.fixture.hooks.copied);
        } finally {
            wipe(codeBytes, pairingIdBytes, kp, ne, na, mac, kenc);
        }
        return copies;
    }

    // ------------------------------------------------------------------ the password check (DESIGN.md 9.18)

    /**
     * The logins the health connection adds to the fixture before its first step: two that share a weak password,
     * and a protected one with another weak password, all for {@code forum.example}.
     */
    static void healthLogins(BridgeFixture fixture) {
        fixture.login("Forum", "kim", "Summer2024!", false, List.of("https://forum.example"), List.of());
        fixture.login("Forum (old account)", "kim.old", "Summer2024!", false, List.of("https://forum.example/old"),
                List.of());
        fixture.login("Forum admin", "root", "password1", true, List.of("https://forum.example/admin"), List.of());
    }

    /**
     * A fifth connection whose {@code candidates} carry the password check's flags ({@code health}; none for the
     * protected login), then {@code health.show} for one of them (answered {@code ok}, the app opens its check),
     * with a field beyond the ref and origin ({@code BAD_REQUEST}) and with a ref it never gave
     * ({@code NOT_FOUND}).
     */
    ObjectNode health() throws Exception {
        byte[] codeBytes = {0x01, 0x02, 0x03, 0x04};
        byte[] pairingIdBytes = bytes("health/pairing id", 16);
        byte[] kp = bytes("health/pairing key", 32);
        byte[] ne = bytes("health/extension nonce", 32);
        byte[] na = bytes("health/app nonce", 32);
        String pairingId = HEX.formatHex(pairingIdBytes);
        ObjectNode health = JSON.createObjectNode();
        health.put("instance", INSTANCE);
        health.put("caller", CHROME);
        health.put("pairingId", pairingId);
        health.put("pairingKey", HEX.formatHex(kp));
        health.put("extensionNonce", HEX.formatHex(ne));
        health.put("appNonce", HEX.formatHex(na));
        byte[] mac = new byte[SessionKeys.MAC_BYTES];
        byte[] kenc = SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, pairingId, mac);
        health.put("sessionKey", HEX.formatHex(kenc));
        ArrayNode steps = health.putArray("steps");
        try (Replay replay = new Replay(); SessionCipher extension = new SessionCipher(kenc)) {
            healthLogins(replay.fixture);
            replay.fixture.healthReady();
            clear(steps, replay, "pair.begin", List.of(codeBytes),
                    "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Chrome\"}");
            String code = String.valueOf(replay.fixture.service.uiState().pairing().code());
            clear(steps, replay, "pair.confirm", List.of(pairingIdBytes, kp),
                    "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
            replay.fixture.advance(java.time.Duration.ofSeconds(31));
            clear(steps, replay, "hello", List.of(na), "{\"type\":\"hello\",\"pairingId\":\""
                    + pairingId + "\",\"instance\":\"" + INSTANCE + "\",\"nonce\":\""
                    + Base64.getEncoder().encodeToString(ne) + "\"}").put("extensionRandom", HEX.formatHex(ne));
            long s = 0;
            String forum = "\"scheme\":\"https\",\"host\":\"forum.example\",\"port\":443";
            byte[] list = sealedStep(steps, replay, extension, "candidates (forum.example)",
                    List.of(bytes("health/ref 1", 16), bytes("health/ref 2", 16), bytes("health/ref 3", 16)), ++s,
                    "{\"type\":\"candidates\"," + forum + "}");
            String ref = null;
            try {
                for (JsonNode item : JSON.readTree(list).get("candidates")) {
                    if (item.get("title").asText().equals("Forum")) {
                        ref = item.get("ref").asText();
                    }
                }
            } finally {
                wipe(list);
            }
            assertNotNull(ref);
            sealedStep(steps, replay, extension, "health.show", List.of(bytes("health/focus", 8)), ++s,
                    "{\"type\":\"health.show\",\"ref\":\"" + ref + "\"," + forum + "}");
            sealedStep(steps, replay, extension, "health.show (a field beyond the ref and origin)", List.of(), ++s,
                    "{\"type\":\"health.show\",\"ref\":\"" + ref + "\"," + forum + ",\"entry\":\"Forum\"}");
            sealedStep(steps, replay, extension, "health.show (a ref the app never gave)", List.of(), ++s,
                    "{\"type\":\"health.show\",\"ref\":\"AAAAAAAAAAAAAAAAAAAAAA\"," + forum + "}");
        } finally {
            wipe(codeBytes, pairingIdBytes, kp, ne, na, mac, kenc);
        }
        return health;
    }

    // ------------------------------------------------------------------ cards and identities (concept 5.7)

    /**
     * The cards and the identity the forms connection adds to the fixture before its first step: a card, a protected
     * card, and an identity with an address and a document number.
     */
    static void formEntries(BridgeFixture fixture) {
        fixture.card("Visa private", "Ann Example", "4111 1111 1111 1111", "2029-03", "123", "9876", "Visa", false);
        fixture.card("Corporate", "Ann Example", "5555 4444 3333 2222", "2030-01", "999", null, "Mastercard", true);
        fixture.identity("Home", false, "id.name", "Ann Example", "id.email", "ann@example.org",
                "id.address", "Hauptstrasse 1\n8001 Zürich\nSchweiz", "id.document", "X1234567");
    }

    /**
     * A sixth connection for a payment and an address form: {@code items} lists the cards and the identity with
     * display data only; {@code values} gives the parts asked for of a card and of the identity as secret frames whose
     * value is a list of parts; a PIN is never a part ({@code BAD_REQUEST}); a protected card needs the master in the
     * app ({@code REPROMPT}); no card for an {@code http} page ({@code NOT_SECURE}).
     */
    ObjectNode forms() throws Exception {
        byte[] codeBytes = {0x01, 0x02, 0x03, 0x04};
        byte[] pairingIdBytes = bytes("forms/pairing id", 16);
        byte[] kp = bytes("forms/pairing key", 32);
        byte[] ne = bytes("forms/extension nonce", 32);
        byte[] na = bytes("forms/app nonce", 32);
        String pairingId = HEX.formatHex(pairingIdBytes);
        ObjectNode forms = JSON.createObjectNode();
        forms.put("instance", INSTANCE);
        forms.put("caller", CHROME);
        forms.put("pairingId", pairingId);
        forms.put("pairingKey", HEX.formatHex(kp));
        forms.put("extensionNonce", HEX.formatHex(ne));
        forms.put("appNonce", HEX.formatHex(na));
        byte[] mac = new byte[SessionKeys.MAC_BYTES];
        byte[] kenc = SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, pairingId, mac);
        forms.put("sessionKey", HEX.formatHex(kenc));
        ArrayNode steps = forms.putArray("steps");
        try (Replay replay = new Replay(); SessionCipher extension = new SessionCipher(kenc)) {
            formEntries(replay.fixture);
            clear(steps, replay, "pair.begin", List.of(codeBytes),
                    "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Chrome\"}");
            String code = String.valueOf(replay.fixture.service.uiState().pairing().code());
            clear(steps, replay, "pair.confirm", List.of(pairingIdBytes, kp),
                    "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
            replay.fixture.advance(java.time.Duration.ofSeconds(31));
            clear(steps, replay, "hello", List.of(na), "{\"type\":\"hello\",\"pairingId\":\""
                    + pairingId + "\",\"instance\":\"" + INSTANCE + "\",\"nonce\":\""
                    + Base64.getEncoder().encodeToString(ne) + "\"}").put("extensionRandom", HEX.formatHex(ne));
            long s = 0;
            String shop = "\"scheme\":\"https\",\"host\":\"shop.example\",\"port\":443";
            byte[] list = sealedStep(steps, replay, extension, "items (shop.example)",
                    List.of(bytes("forms/ref corporate", 16), bytes("forms/ref visa", 16), bytes("forms/ref home", 16)),
                    ++s, "{\"type\":\"items\"," + shop + ",\"kinds\":[\"card\",\"identity\"]}");
            String corporate;
            String visa;
            String home;
            try {
                JsonNode items = JSON.readTree(list);
                corporate = items.get("cards").get(0).get("ref").asText();
                visa = items.get("cards").get(1).get("ref").asText();
                home = items.get("identities").get(0).get("ref").asText();
            } finally {
                wipe(list);
            }
            String cardValues = "{\"type\":\"values\",\"ref\":\"" + visa + "\"," + shop
                    + ",\"parts\":[\"cc-number\",\"cc-exp-month\",\"cc-exp-year\",\"cc-csc\"]}";
            wipe(sealedStep(steps, replay, extension, "values (card, before the click in the app)", List.of(), ++s,
                    cardValues));
            allowInApp(replay.fixture);
            wipe(sealedStep(steps, replay, extension, "values (card: number, expiry, security code)", List.of(), ++s,
                    cardValues));
            ((ObjectNode) steps.get(steps.size() - 1)).put("appAction", "allow");
            String identityValues = "{\"type\":\"values\",\"ref\":\"" + home + "\"," + shop
                    + ",\"parts\":[\"given-name\",\"family-name\",\"postal-code\",\"address-level2\"]}";
            wipe(sealedStep(steps, replay, extension, "values (identity, before the pairing may fill identities)",
                    List.of(), ++s, identityValues));
            allowInApp(replay.fixture);
            wipe(sealedStep(steps, replay, extension, "values (identity: name and postal code)", List.of(), ++s,
                    identityValues));
            ((ObjectNode) steps.get(steps.size() - 1)).put("appAction", "allow");
            wipe(sealedStep(steps, replay, extension, "values (a PIN is never a part)", List.of(), ++s,
                    "{\"type\":\"values\",\"ref\":\"" + visa + "\"," + shop + ",\"parts\":[\"cc-pin\"]}"));
            wipe(sealedStep(steps, replay, extension, "values (a protected card)", List.of(), ++s,
                    "{\"type\":\"values\",\"ref\":\"" + corporate + "\"," + shop + ",\"parts\":[\"cc-number\"]}"));
            wipe(sealedStep(steps, replay, extension, "items (a card for an http page)", List.of(), ++s,
                    "{\"type\":\"items\",\"scheme\":\"http\",\"host\":\"shop.example\",\"port\":80,"
                            + "\"kinds\":[\"card\"]}"));
        } finally {
            wipe(codeBytes, pairingIdBytes, kp, ne, na, mac, kenc);
        }
        return forms;
    }

    /**
     * The user's click in the app on the request waiting there (the card's "Allow once", "Allow filling identities"),
     * after it was shown for 2 seconds (also past the one secret a second).
     */
    static void allowInApp(BridgeFixture fixture) {
        BridgeService.ConfirmationView request = fixture.service.uiState().confirmations().getFirst();
        fixture.advance(java.time.Duration.ofSeconds(2));
        assertEquals(BridgeService.Decision.DONE, fixture.service.allow(request.id()));
    }

    /** The forms exchange replays against the app: display data in the list, exactly the parts asked for. */
    @Test
    void theFormsExchangeReplaysAgainstTheApp() throws Exception {
        JsonNode forms = vectors().get("forms");
        assertEquals(List.of("pair.begin", "pair.confirm", "hello", "items (shop.example)",
                "values (card, before the click in the app)", "values (card: number, expiry, security code)",
                "values (identity, before the pairing may fill identities)", "values (identity: name and postal code)",
                "values (a PIN is never a part)", "values (a protected card)", "items (a card for an http page)"),
                names(forms.get("steps")));
        try (Replay replay = new Replay()) {
            formEntries(replay.fixture);
            int i = 0;
            for (JsonNode step : forms.get("steps")) {
                if (i++ == 2) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(31));
                }
                if (step.path("appAction").asText("").equals("allow")) {
                    allowInApp(replay.fixture);
                }
                assertEquals(step.get("answer").asText(), replay.send(appRandom(step), step.get("request").asText()),
                        step.get("name").asText());
            }
        }
        String list = forms.get("steps").get(3).get("answerText").asText();
        for (String value : List.of("4111", "123", "9876", "Ann", "Hauptstrasse", "X1234567", "2029")) {
            assertFalse(list.contains(value), value);
        }
        assertTrue(forms.get("steps").get(4).get("answerText").asText().contains("CONFIRM_IN_APP"));
        assertTrue(forms.get("steps").get(6).get("answerText").asText().contains("NO_IDENTITIES"));
        byte[] card = HEX.parseHex(forms.get("steps").get(5).get("answerPlaintext").asText());
        assertEquals(0, card[0]);
        String text = new String(card, UTF_8);
        assertTrue(text.contains("4111111111111111") && text.contains("123"));
        assertFalse(text.contains("9876") || text.contains("Ann"), "the PIN and the holder were not asked for");
        byte[] identity = HEX.parseHex(forms.get("steps").get(7).get("answerPlaintext").asText());
        String person = new String(identity, UTF_8);
        assertTrue(person.contains("8001") && person.contains("Zürich"));
        assertFalse(person.contains("Hauptstrasse") || person.contains("X1234567") || person.contains("ann@"));
    }

    /** The health exchange replays against the app: flags only, and the app opens its check at that login. */
    @Test
    void theHealthExchangeReplaysAgainstTheApp() throws Exception {
        JsonNode health = vectors().get("health");
        assertEquals(List.of("pair.begin", "pair.confirm", "hello", "candidates (forum.example)", "health.show",
                "health.show (a field beyond the ref and origin)", "health.show (a ref the app never gave)"),
                names(health.get("steps")));
        try (Replay replay = new Replay()) {
            healthLogins(replay.fixture);
            replay.fixture.healthReady();
            int i = 0;
            for (JsonNode step : health.get("steps")) {
                if (i++ == 2) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(31));
                }
                assertEquals(step.get("answer").asText(), replay.send(appRandom(step), step.get("request").asText()),
                        step.get("name").asText());
                String text = step.path("answerText").asText("");
                for (String value : List.of("Summer2024!", "password1")) {
                    assertFalse(text.contains(value), step.get("name").asText());
                }
            }
            JsonNode list = JSON.readTree(health.get("steps").get(3).get("answerText").asText());
            for (JsonNode item : list.get("candidates")) {
                String expected = item.get("reprompt").asBoolean() ? "[]" : "[\"weak\",\"reused\"]";
                assertEquals(expected, item.path("health").isMissingNode() ? "[]" : item.get("health").toString(),
                        item.get("title").asText());
            }
            assertNotNull(replay.fixture.service.uiState().healthFocus(), "the app shows its check");
        }
    }

    private static String copyRequest(String ref, String page, String what) {
        return "{\"type\":\"copy\",\"ref\":\"" + ref + "\"," + page + ",\"what\":\"" + what + "\"}";
    }

    private static String firstRef(byte[] candidates) throws IOException {
        try {
            return JSON.readTree(candidates).get("candidates").get(0).get("ref").asText();
        } finally {
            wipe(candidates);
        }
    }

    /** The copies exchange replays against the app, and the app copied each value, none of them in an answer. */
    @Test
    void theCopiesExchangeReplaysAgainstTheApp() throws Exception {
        JsonNode copies = vectors().get("copies");
        assertEquals(List.of("pair.begin", "pair.confirm", "hello", "candidates (github.com)", "copy (username)",
                "copy (password)", "copy (a code of a login without one)", "copy (unknown what)",
                "candidates (accounts.shop.example)", "copy (one-time code)", "copyTotp (the earlier form)",
                "candidates (bank.example)", "copy (username of a protected login)",
                "copy (password of a protected login)"), names(copies.get("steps")));
        try (Replay replay = new Replay()) {
            int i = 0;
            for (JsonNode step : copies.get("steps")) {
                if (i++ == 2) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(31));
                }
                if (step.path("appAction").asText("").equals("advance2s")) {
                    replay.fixture.advance(java.time.Duration.ofSeconds(2));
                }
                String answer = replay.send(appRandom(step), step.get("request").asText());
                assertEquals(step.get("answer").asText(), answer, step.get("name").asText());
                String text = step.path("answerText").asText("");
                for (String value : List.of("github-password", "bank-password")) {
                    assertFalse(text.contains(value), step.get("name").asText());
                }
            }
            List<String> copied = replay.fixture.hooks.copied;
            assertEquals(5, copied.size());
            assertEquals(List.of("octo", "github-password"), copied.subList(0, 2));
            assertEquals("jane", copied.get(4));
            assertTrue(copied.get(2).matches("\\d{6}"));
            for (JsonNode step : copies.get("steps")) {
                if (step.get("name").asText().startsWith("copy")) {
                    assertFalse(step.path("answerText").asText("").contains(copied.get(2)), "never the code");
                }
            }
        }
    }

    /** Messages that end the session, for the app (after the first sealed exchange) and for the extension. */
    void sessionEnds(ObjectNode root, ObjectNode transcript, byte[] otherKey) throws Exception {
        JsonNode steps = transcript.get("steps");
        byte[] kenc = unhex(transcript, "sessionKey");
        ArrayNode ends = root.putArray("sessionEnds");
        JsonNode next = steps.get(AFTER_CANDIDATES + 1); // the secret request, sequence 2
        byte[] request = ascii(next.get("requestPlaintext").asText());
        byte[] frame = HEX.parseHex(next.get("answerPlaintext").asText());
        try (SessionCipher cipher = new SessionCipher(kenc)) {
            byte[] good = seal(kenc, SessionCipher.TO_APP, 2, request);
            String b64 = Base64.getEncoder().encodeToString(good);
            List<String[]> toApp = List.of(
                    new String[]{"replayed (the previous request again)", steps.get(AFTER_CANDIDATES).get("request").asText()},
                    new String[]{"skipped (sequence 3 instead of 2)", envelope(3, seal(kenc, SessionCipher.TO_APP, 3, request))},
                    new String[]{"sequence 0", "{\"s\":0,\"c\":\"" + b64 + "\"}"},
                    new String[]{"tag altered", envelope(2, flip(good, good.length - 1, 0x01))},
                    new String[]{"ciphertext altered", envelope(2, flip(good, 0, 0x80))},
                    new String[]{"wrong direction (sealed as the app's)", envelope(2,
                            seal(kenc, SessionCipher.TO_EXTENSION, 2, request))},
                    new String[]{"truncated by one byte", envelope(2, Arrays.copyOf(good, good.length - 1))},
                    new String[]{"shorter than a tag", envelope(2, Arrays.copyOf(good, 15))},
                    new String[]{"another session's key", envelope(2, seal(otherKey, SessionCipher.TO_APP, 2, request))},
                    new String[]{"an extra member", "{\"s\":2,\"c\":\"" + b64 + "\",\"x\":0}"},
                    new String[]{"sequence as a string", "{\"s\":\"2\",\"c\":\"" + b64 + "\"}"},
                    new String[]{"sequence as a fraction", "{\"s\":2.0,\"c\":\"" + b64 + "\"}"},
                    new String[]{"not base64", "{\"s\":2,\"c\":\"%%%%\"}"});
            for (String[] m : toApp) {
                try (Replay replay = new Replay()) {
                    for (int i = 0; i <= AFTER_CANDIDATES; i++) {
                        replay.send(appRandom(steps.get(i)), steps.get(i).get("request").asText());
                    }
                    String answer = replay.send(List.of(), m[1]);
                    String after = replay.send(List.of(), next.get("request").asText());
                    assertEquals(SESSION_ENDED, answer, m[0]);
                    assertEquals(NO_SESSION, after, m[0]);
                    ObjectNode v = ends.addObject();
                    v.put("name", m[0]);
                    v.put("receiver", "app");
                    v.put("afterStep", AFTER_CANDIDATES);
                    v.put("message", m[1]);
                    v.put("answer", answer);
                    v.put("next", after);
                }
            }
            // the extension sent the secret request (sequence 2); these come back instead of the frame
            byte[] answer = seal(kenc, SessionCipher.TO_EXTENSION, 2, frame);
            String answer64 = Base64.getEncoder().encodeToString(answer);
            assertEquals(next.get("answer").asText(), envelope(2, answer));
            List<String[]> toExtension = List.of(
                    new String[]{"replayed (the previous answer again)", steps.get(AFTER_CANDIDATES).get("answer").asText()},
                    new String[]{"skipped (sequence 3 instead of 2)",
                            envelope(3, seal(kenc, SessionCipher.TO_EXTENSION, 3, frame))},
                    new String[]{"sequence 0", "{\"s\":0,\"c\":\"" + answer64 + "\"}"},
                    new String[]{"tag altered", envelope(2, flip(answer, answer.length - 1, 0x01))},
                    new String[]{"ciphertext altered", envelope(2, flip(answer, 0, 0x80))},
                    new String[]{"wrong direction (sealed as the extension's)",
                            envelope(2, seal(kenc, SessionCipher.TO_APP, 2, frame))},
                    new String[]{"reflected (the extension's own request)", next.get("request").asText()},
                    new String[]{"truncated by one byte", envelope(2, Arrays.copyOf(answer, answer.length - 1))},
                    new String[]{"shorter than a tag", envelope(2, Arrays.copyOf(answer, 15))},
                    new String[]{"another session's key", envelope(2, seal(otherKey, SessionCipher.TO_EXTENSION, 2, frame))},
                    new String[]{"an extra member", "{\"s\":2,\"c\":\"" + answer64 + "\",\"x\":0}"},
                    new String[]{"sequence as a string", "{\"s\":\"2\",\"c\":\"" + answer64 + "\"}"},
                    new String[]{"not base64", "{\"s\":2,\"c\":\"%%%%\"}"});
            for (String[] m : toExtension) {
                assertFalse(sealedAccepted(cipher, 2, m[1]), m[0]);
                ObjectNode v = ends.addObject();
                v.put("name", m[0]);
                v.put("receiver", "extension");
                v.put("afterStep", AFTER_CANDIDATES);
                v.put("message", m[1]);
                v.put("expect", "SESSION_ENDED");
            }
            wipe(good, answer);
        } finally {
            wipe(kenc, request, frame);
        }
        // the hello answer, after pair.confirm: a MAC that does not verify is "not your Hatchlock"
        JsonNode hello = JSON.readTree(steps.get(AFTER_CONFIRM + 1).get("answer").asText());
        byte[] mac = Base64.getDecoder().decode(hello.get("mac").asText());
        byte[] kp = unhex(transcript, "pairingKey");
        byte[] ne = unhex(transcript, "extensionNonce");
        byte[] na = unhex(transcript, "appNonce");
        byte[] otherMac = new byte[SessionKeys.MAC_BYTES];
        wipe(SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, "ffffffffffffffffffffffffffffffff", otherMac));
        String nonce = hello.get("nonce").asText();
        String[][] helloEnds = {
                {"MAC altered", helloAnswer(nonce, flip(mac, 31, 0x01)), "ROGUE"},
                {"MAC of another pairing", helloAnswer(nonce, otherMac), "ROGUE"},
                {"another app nonce", helloAnswer(Base64.getEncoder().encodeToString(bytes("transcript/other nonce", 32)),
                        mac), "ROGUE"},
                {"MAC cut to 31 bytes", helloAnswer(nonce, Arrays.copyOf(mac, 31)), "ROGUE"},
                {"app nonce of 31 bytes", helloAnswer(Base64.getEncoder().encodeToString(Arrays.copyOf(na, 31)), mac),
                        "PROTOCOL"},
                {"no MAC", "{\"type\":\"hello\",\"nonce\":\"" + nonce + "\"}", "PROTOCOL"}};
        for (String[] h : helloEnds) {
            assertFalse(helloAccepted(transcript, h[1]), h[0]);
            ObjectNode v = ends.addObject();
            v.put("name", h[0]);
            v.put("receiver", "extension");
            v.put("afterStep", AFTER_CONFIRM);
            v.put("message", h[1]);
            v.put("expect", h[2]);
        }
        wipe(mac, kp, ne, na, otherMac);
    }

    private static String helloAnswer(String nonce, byte[] mac) {
        return "{\"type\":\"hello\",\"nonce\":\"" + nonce + "\",\"mac\":\"" + Base64.getEncoder().encodeToString(mac) + "\"}";
    }

    // ------------------------------------------------------------------ the extension's rules, for the checks above

    /** Whether the extension may accept {@code message} as the answer with sequence {@code expected} (API.md). */
    static boolean sealedAccepted(SessionCipher cipher, long expected, String message) throws IOException {
        JsonNode m = JSON.readTree(message);
        if (m.has("type") || m.size() != 2 || !m.path("s").isIntegralNumber() || m.path("s").asLong() != expected
                || !m.path("c").isTextual()) {
            return false;
        }
        byte[] c;
        try {
            c = Base64.getDecoder().decode(m.get("c").asText());
        } catch (IllegalArgumentException e) {
            return false;
        }
        try {
            wipe(cipher.open(SessionCipher.TO_EXTENSION, expected, c));
            return true;
        } catch (InvalidCipherTextException e) {
            return false;
        }
    }

    /** Whether the hello answer proves the pairing key for the transcript's inputs. */
    static boolean helloAccepted(JsonNode transcript, String message) throws IOException {
        JsonNode m = JSON.readTree(message);
        if (!m.path("nonce").isTextual() || !m.path("mac").isTextual()) {
            return false;
        }
        byte[] na = Base64.getDecoder().decode(m.get("nonce").asText());
        byte[] mac = Base64.getDecoder().decode(m.get("mac").asText());
        if (na.length != SessionKeys.NONCE_BYTES) {
            return false;
        }
        byte[] kp = unhex(transcript, "pairingKey");
        byte[] ne = unhex(transcript, "extensionNonce");
        byte[] expected = new byte[SessionKeys.MAC_BYTES];
        wipe(SessionKeys.derive(kp, ne, na, INSTANCE, CHROME, transcript.get("pairingId").asText(), expected));
        boolean equal = MessageDigest.isEqual(expected, mac);
        wipe(kp, ne, expected);
        return equal;
    }

    // ------------------------------------------------------------------ the relay: two instances, one port

    static final String INSTANCE_B = "fedcba9876543210";
    private static final String PROTO = ",\"proto\":2";

    /** The exchange over the relay replays against the relay and two instances: every message byte for byte. */
    @Test
    @org.junit.jupiter.api.Timeout(60)
    void theRelayExchangeReplaysAgainstTheRelayAndTwoInstances() throws Exception {
        JsonNode relay = vectors().get("relay");
        assertEquals(List.of("status", "attach A", "pair.begin (A)", "pair.confirm (A)", "hello (A)", "attach B",
                "hello (B)", "candidates (A)", "candidates (B)", "secret (B)", "detach B", "secret (A)"),
                names(relay.get("steps")));
        try (TwoInstances env = new TwoInstances()) {
            for (JsonNode step : relay.get("steps")) {
                String answer = env.send(step.get("instance").isNull() ? null : step.get("instance").asText(),
                        appRandom(step), step.get("send").asText());
                assertEquals(step.get("receive").asText(), answer, step.get("name").asText());
            }
        }
        for (JsonNode v : vectors().get("relayRefusals")) {
            try (TwoInstances env = new TwoInstances()) {
                assertEquals(v.get("receive").asText(), env.send(null, List.of(), v.get("send").asText()),
                        v.get("name").asText());
            }
        }
    }

    /** Every sealed message of one instance opens under that instance's key only, and names that instance. */
    @Test
    void eachSealedMessageOverTheRelayBelongsToItsInstanceOnly() throws Exception {
        JsonNode relay = vectors().get("relay");
        JsonNode instances = relay.get("instances");
        int sealed = 0;
        for (JsonNode step : relay.get("steps")) {
            if (!step.has("sequence")) {
                continue;
            }
            sealed++;
            String own = step.get("instance").asText();
            JsonNode sent = JSON.readTree(step.get("send").asText());
            JsonNode received = JSON.readTree(step.get("receive").asText());
            assertEquals(own, sent.get("instance").asText());
            assertEquals(own, received.get("instance").asText());
            long s = step.get("sequence").asLong();
            for (JsonNode instance : instances) {
                byte[] key = unhex(instance, "sessionKey");
                boolean mine = instance.get("instance").asText().equals(own);
                try (SessionCipher cipher = new SessionCipher(key)) {
                    assertEquals(mine, opens(cipher, SessionCipher.TO_APP, s, sent.get("message")), step.get("name").asText());
                }
                try (SessionCipher cipher = new SessionCipher(key)) {
                    assertEquals(mine, opens(cipher, SessionCipher.TO_EXTENSION, s, received.get("message")),
                            step.get("name").asText());
                } finally {
                    wipe(key);
                }
            }
        }
        assertEquals(4, sealed);
    }

    private static boolean opens(SessionCipher cipher, byte direction, long sequence, JsonNode envelope) {
        try {
            wipe(cipher.open(direction, sequence, Base64.getDecoder().decode(envelope.get("c").asText())));
            return true;
        } catch (InvalidCipherTextException | RuntimeException e) {
            return false;
        }
    }

    /** Pairing, two sessions, lookups and secrets on two instances through one relay, from fixed inputs. */
    ObjectNode relayExchange() throws Exception {
        byte[] codeBytes = {0x21, 0x43, 0x65, 0x07};
        byte[] pairingIdBytes = bytes("relay/pairing id", 16);
        byte[] kp = bytes("relay/pairing key", 32);
        byte[] neA = bytes("relay/extension nonce A", 32);
        byte[] naA = bytes("relay/app nonce A", 32);
        byte[] neB = bytes("relay/extension nonce B", 32);
        byte[] naB = bytes("relay/app nonce B", 32);
        byte[] refA = bytes("relay/ref A", 16);
        byte[] refB = bytes("relay/ref B", 16);
        String pairingId = HEX.formatHex(pairingIdBytes);
        byte[] macA = new byte[SessionKeys.MAC_BYTES];
        byte[] macB = new byte[SessionKeys.MAC_BYTES];
        byte[] kencA = SessionKeys.derive(kp, neA, naA, INSTANCE, CHROME, pairingId, macA);
        byte[] kencB = SessionKeys.derive(kp, neB, naB, INSTANCE_B, CHROME, pairingId, macB);
        ObjectNode relay = JSON.createObjectNode();
        relay.put("proto", 2);
        relay.put("caller", CHROME);
        relay.put("pairingId", pairingId);
        relay.put("pairingKey", HEX.formatHex(kp));
        ArrayNode instances = relay.putArray("instances");
        instances.addObject().put("instance", INSTANCE).put("extensionNonce", HEX.formatHex(neA))
                .put("appNonce", HEX.formatHex(naA)).put("sessionKey", HEX.formatHex(kencA));
        instances.addObject().put("instance", INSTANCE_B).put("extensionNonce", HEX.formatHex(neB))
                .put("appNonce", HEX.formatHex(naB)).put("sessionKey", HEX.formatHex(kencB));
        ArrayNode steps = relay.putArray("steps");
        String page = "\"scheme\":\"https\",\"host\":\"github.com\",\"port\":443";
        try (TwoInstances env = new TwoInstances(); SessionCipher a = new SessionCipher(kencA);
             SessionCipher b = new SessionCipher(kencB)) {
            relayStep(steps, env, "status", null, List.of(), "{\"type\":\"status\"" + PROTO + "}");
            relayStep(steps, env, "attach A", null, List.of(), attachRequest("attach", INSTANCE));
            relayStep(steps, env, "pair.begin (A)", INSTANCE, List.of(codeBytes),
                    to(INSTANCE, "{\"type\":\"pair.begin\",\"browser\":\"Chrome\",\"label\":\"Chrome\"}"));
            String code = String.valueOf(env.a.fixture.service.uiState().pairing().code());
            relayStep(steps, env, "pair.confirm (A)", INSTANCE, List.of(pairingIdBytes, kp),
                    to(INSTANCE, "{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}"));
            relayStep(steps, env, "hello (A)", INSTANCE, List.of(naA), to(INSTANCE, helloRequest(pairingId, INSTANCE, neA)));
            relayStep(steps, env, "attach B", null, List.of(), attachRequest("attach", INSTANCE_B));
            relayStep(steps, env, "hello (B)", INSTANCE_B, List.of(naB), to(INSTANCE_B, helloRequest(pairingId, INSTANCE_B, neB)));
            byte[] candidatesA = relaySealed(steps, env, a, "candidates (A)", INSTANCE, List.of(refA), 1,
                    "{\"type\":\"candidates\"," + page + "}");
            String ref = JSON.readTree(candidatesA).get("candidates").get(0).get("ref").asText();
            wipe(candidatesA);
            byte[] candidatesB = relaySealed(steps, env, b, "candidates (B)", INSTANCE_B, List.of(refB), 1,
                    "{\"type\":\"candidates\"," + page + "}");
            String refOfB = JSON.readTree(candidatesB).get("candidates").get(0).get("ref").asText();
            wipe(candidatesB);
            wipe(relaySealed(steps, env, b, "secret (B)", INSTANCE_B, List.of(), 2,
                    "{\"type\":\"secret\",\"ref\":\"" + refOfB + "\"," + page + ",\"what\":\"password\"}"));
            relayStep(steps, env, "detach B", null, List.of(), attachRequest("detach", INSTANCE_B));
            wipe(relaySealed(steps, env, a, "secret (A)", INSTANCE, List.of(), 2,
                    "{\"type\":\"secret\",\"ref\":\"" + ref + "\"," + page + ",\"what\":\"password\"}"));
        } finally {
            wipe(codeBytes, pairingIdBytes, kp, neA, naA, neB, naB, refA, refB, macA, macB, kencA, kencB);
        }
        return relay;
    }

    /** Requests the relay refuses, and its answers. */
    void relayRefusals(ObjectNode root) throws Exception {
        ArrayNode refusals = root.putArray("relayRefusals");
        String[][] cases = {
                {"no proto (the first protocol)", "{\"type\":\"status\"}"},
                {"proto 1", "{\"type\":\"status\",\"proto\":1}"},
                {"proto 3", "{\"type\":\"status\",\"proto\":3}"},
                {"attach without proto", "{\"type\":\"attach\",\"instance\":\"" + INSTANCE + "\"}"},
                {"an unknown request", "{\"type\":\"hello\"" + PROTO + "}"},
                {"not JSON", "status"},
                {"an instance handle in upper case", attachRequest("attach", INSTANCE.toUpperCase(java.util.Locale.ROOT))},
                {"a message to an instance that is not attached", to(INSTANCE, "{\"type\":\"status\"}")},
                {"detach of an instance that is not attached", attachRequest("detach", INSTANCE_B)},
                {"an envelope without a valid address", "{\"instance\":\"" + INSTANCE.toUpperCase(java.util.Locale.ROOT)
                        + "\",\"message\":{}}"},
                {"an envelope with a member after the message", "{\"instance\":\"" + INSTANCE
                        + "\",\"message\":{},\"x\":1}"},
        };
        for (String[] c : cases) {
            try (TwoInstances env = new TwoInstances()) {
                refusals.addObject().put("name", c[0]).put("send", c[1]).put("receive", env.send(null, List.of(), c[1]));
            }
        }
    }

    private static String attachRequest(String type, String instance) {
        return "{\"type\":\"" + type + "\"" + PROTO + ",\"instance\":\"" + instance + "\"}";
    }

    private static String helloRequest(String pairingId, String instance, byte[] ne) {
        return "{\"type\":\"hello\",\"pairingId\":\"" + pairingId + "\",\"instance\":\"" + instance
                + "\",\"nonce\":\"" + Base64.getEncoder().encodeToString(ne) + "\"}";
    }

    /** {@code {"instance":"<I>","message":<m>}}, as the extension sends it. */
    static String to(String instance, String message) {
        return "{\"instance\":\"" + instance + "\",\"message\":" + message + "}";
    }

    private static ObjectNode relayStep(ArrayNode steps, TwoInstances env, String name, String instance,
                                        List<byte[]> appRandom, String send) throws IOException {
        ObjectNode step = steps.addObject();
        step.put("name", name);
        if (instance == null) {
            step.putNull("instance");
        } else {
            step.put("instance", instance);
        }
        ArrayNode random = step.putArray("appRandom");
        for (byte[] bytes : appRandom) {
            random.add(HEX.formatHex(bytes));
        }
        step.put("send", send);
        step.put("receive", env.send(instance, appRandom, send));
        return step;
    }

    private static byte[] relaySealed(ArrayNode steps, TwoInstances env, SessionCipher extension, String name,
                                      String instance, List<byte[]> appRandom, long sequence, String plaintext)
            throws Exception {
        String request = new String(BridgeService.envelope(sequence, extension.seal(SessionCipher.TO_APP, sequence,
                ascii(plaintext))), US_ASCII);
        ObjectNode step = relayStep(steps, env, name, instance, appRandom, to(instance, request));
        step.put("sequence", sequence);
        step.put("requestPlaintext", plaintext);
        JsonNode answer = JSON.readTree(step.get("receive").asText());
        assertEquals(instance, answer.get("instance").asText(), name + ": the answer names its instance");
        byte[] opened = extension.open(SessionCipher.TO_EXTENSION, sequence,
                Base64.getDecoder().decode(answer.get("message").get("c").asText()));
        step.put("answerPlaintext", HEX.formatHex(opened));
        return opened;
    }

    /**
     * Two instances with fixture vaults behind Unix sockets, each served as BridgeEndpoint serves its socket, one
     * pairing store between them as on one computer, and the relay on pipes in front of them.
     */
    final class TwoInstances implements AutoCloseable {
        final ServedInstance a;
        final ServedInstance b;
        private final java.io.OutputStream browserOut;
        private final InputStream browserIn;
        private final Thread relay;
        private final java.nio.channels.Pipe.SinkChannel relaySink;

        TwoInstances() throws IOException {
            BridgeFixture.MemoryStore files = new BridgeFixture.MemoryStore();
            a = new ServedInstance(files, INSTANCE);
            b = new ServedInstance(files, INSTANCE_B);
            java.nio.channels.Pipe toRelay = java.nio.channels.Pipe.open();
            java.nio.channels.Pipe fromRelay = java.nio.channels.Pipe.open();
            browserOut = java.nio.channels.Channels.newOutputStream(toRelay.sink());
            browserIn = java.nio.channels.Channels.newInputStream(fromRelay.source());
            relaySink = fromRelay.sink();
            List<app.hatchlock.web.BridgeDirectory.Live> live = List.of(
                    new app.hatchlock.web.BridgeDirectory.Live(INSTANCE, a.socket),
                    new app.hatchlock.web.BridgeDirectory.Live(INSTANCE_B, b.socket));
            app.hatchlock.bridge.relay.Relay.Instances instances = new app.hatchlock.bridge.relay.Relay.Instances() {
                @Override
                public List<app.hatchlock.web.BridgeDirectory.Live> live() {
                    return live;
                }

                @Override
                public java.util.Optional<java.nio.channels.SocketChannel> connect(
                        app.hatchlock.web.BridgeDirectory.Live which) {
                    try {
                        return java.util.Optional.of(java.nio.channels.SocketChannel.open(
                                java.net.UnixDomainSocketAddress.of(which.socket())));
                    } catch (IOException e) {
                        return java.util.Optional.empty();
                    }
                }
            };
            app.hatchlock.bridge.relay.Relay.StartStamp stamp = new app.hatchlock.bridge.relay.Relay.StartStamp() {
                @Override
                public boolean recent() {
                    return false;
                }

                @Override
                public void record() {
                }
            };
            app.hatchlock.bridge.relay.Relay r = new app.hatchlock.bridge.relay.Relay(
                    java.nio.channels.Channels.newInputStream(toRelay.source()),
                    java.nio.channels.Channels.newOutputStream(relaySink), java.nio.ByteOrder.nativeOrder(),
                    new Caller(CHROME), instances,
                    () -> app.hatchlock.bridge.relay.DetachedStart.Outcome.NOT_INSTALLED, stamp, System::nanoTime);
            relay = Thread.ofPlatform().daemon().start(r::run);
        }

        /** One message over the native port and the one message that answers it, as text. */
        String send(String instance, List<byte[]> appRandom, String message) throws IOException {
            ScriptedRandom random = instance == null ? null : instance.equals(INSTANCE) ? a.random : b.random;
            for (byte[] r : appRandom) {
                random.add(r);
            }
            byte[] bytes = message.getBytes(UTF_8);
            ByteBuffer framed = ByteBuffer.allocate(4 + bytes.length).order(java.nio.ByteOrder.nativeOrder());
            browserOut.write(framed.putInt(bytes.length).put(bytes).array());
            browserOut.flush();
            byte[] length = browserIn.readNBytes(4);
            byte[] answer = browserIn.readNBytes(ByteBuffer.wrap(length).order(java.nio.ByteOrder.nativeOrder()).getInt());
            assertTrue(a.random.done() && b.random.done(), "the instances drew every scripted byte");
            return new String(answer, UTF_8);
        }

        @Override
        public void close() throws IOException {
            browserOut.close();
            try {
                relay.join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            relaySink.close();
            a.close();
            b.close();
        }
    }

    /** One fixture instance behind a Unix socket: the connect frame names the caller, then frame for frame. */
    final class ServedInstance implements AutoCloseable {
        final ScriptedRandom random = new ScriptedRandom();
        final BridgeFixture fixture;
        final Path socket;
        private final java.nio.channels.ServerSocketChannel server;

        ServedInstance(BridgeFixture.MemoryStore files, String handle) throws IOException {
            Path folder = Files.createDirectories(dir.resolve("fixture" + fixtures++));
            fixture = new BridgeFixture(folder, files, random);
            fixture.service.attach(handle);
            socket = Files.createTempDirectory("hv").resolve("b.s");
            server = java.nio.channels.ServerSocketChannel.open(java.net.StandardProtocolFamily.UNIX);
            server.bind(java.net.UnixDomainSocketAddress.of(socket));
            Thread.ofPlatform().daemon().start(() -> {
                while (server.isOpen()) {
                    try {
                        java.nio.channels.SocketChannel c = server.accept();
                        Thread.ofPlatform().daemon().start(() -> serve(c));
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        private void serve(java.nio.channels.SocketChannel c) {
            BridgeService.Connection connection = null;
            try (c) {
                JsonNode connect = JSON.readTree(readFrame(c));
                connection = fixture.service.connect(new Caller(connect.get("caller").asText()));
                while (true) {
                    byte[] frame = readFrame(c);
                    if (frame == null) {
                        return;
                    }
                    byte[] answer = fixture.service.handle(connection, frame);
                    try {
                        ByteBuffer out = ByteBuffer.allocate(4 + answer.length).putInt(answer.length).put(answer).flip();
                        while (out.hasRemaining()) {
                            c.write(out);
                        }
                    } finally {
                        wipe(answer, frame);
                    }
                }
            } catch (IOException e) {
                // closed
            } finally {
                if (connection != null) {
                    fixture.service.disconnect(connection);
                }
            }
        }

        private static byte[] readFrame(java.nio.channels.SocketChannel c) throws IOException {
            ByteBuffer header = ByteBuffer.allocate(4);
            while (header.hasRemaining()) {
                if (c.read(header) < 0) {
                    return null;
                }
            }
            ByteBuffer body = ByteBuffer.allocate(header.getInt(0));
            while (body.hasRemaining()) {
                if (c.read(body) < 0) {
                    return null;
                }
            }
            return body.array();
        }

        @Override
        public void close() throws IOException {
            server.close();
            Files.deleteIfExists(socket);
            Files.deleteIfExists(socket.getParent());
            fixture.close();
        }
    }

    // ------------------------------------------------------------------ the app with scripted random bytes

    /** Random bytes from a script while it lasts, then real ones (the app also draws ids no answer shows). */
    static final class ScriptedRandom extends SecureRandom {
        private final ArrayDeque<byte[]> script = new ArrayDeque<>();

        void add(byte[] bytes) {
            script.add(bytes.clone());
        }

        boolean done() {
            return script.isEmpty();
        }

        @Override
        public void nextBytes(byte[] bytes) {
            byte[] next = script == null ? null : script.pollFirst();
            if (next == null) {
                super.nextBytes(bytes);
                return;
            }
            assertEquals(next.length, bytes.length, "the app drew as many bytes as the script holds");
            System.arraycopy(next, 0, bytes, 0, bytes.length);
            Arrays.fill(next, (byte) 0);
        }
    }

    final class Replay implements AutoCloseable {
        final ScriptedRandom random = new ScriptedRandom();
        final BridgeFixture fixture;
        final BridgeService.Connection connection;

        Replay() throws IOException {
            Path folder = Files.createDirectories(dir.resolve("fixture" + fixtures++));
            fixture = new BridgeFixture(folder, new BridgeFixture.MemoryStore(), random);
            connection = fixture.service.connect(new Caller(CHROME));
        }

        /** Sends one message; returns the app's answer as text. */
        String send(List<byte[]> appRandom, String message) {
            appRandom.forEach(random::add);
            byte[] answer = fixture.service.handle(connection, message.getBytes(UTF_8));
            assertTrue(random.done(), "the app drew every scripted byte");
            try {
                return new String(answer, UTF_8);
            } finally {
                wipe(answer);
            }
        }

        @Override
        public void close() throws IOException {
            fixture.close();
        }
    }

    // ------------------------------------------------------------------ helpers

    private static JsonNode vectors() throws IOException {
        return JSON.readTree(resource(RESOURCE));
    }

    private static String resource(String name) throws IOException {
        try (InputStream in = BridgeVectorsTest.class.getResourceAsStream(name)) {
            assertNotNull(in, "src/test/resources" + name);
            return new String(in.readAllBytes(), UTF_8);
        }
    }

    /** Two-space indentation and "\n" on every system, so that the file is the same everywhere. */
    static String text(JsonNode node) throws IOException {
        DefaultIndenter lf = new DefaultIndenter("  ", "\n");
        DefaultPrettyPrinter printer = new DefaultPrettyPrinter().withObjectIndenter(lf);
        printer.indentArraysWith(lf);
        return JSON.writer(printer).writeValueAsString(node) + "\n";
    }

    private static List<String> names(JsonNode steps) {
        List<String> names = new ArrayList<>();
        steps.forEach(s -> names.add(s.get("name").asText()));
        return names;
    }

    private static List<byte[]> appRandom(JsonNode step) {
        List<byte[]> out = new ArrayList<>();
        step.get("appRandom").forEach(r -> out.add(HEX.parseHex(r.asText())));
        return out;
    }

    private static boolean checkedBy(JsonNode v, String side) {
        for (JsonNode s : v.get("checkedBy")) {
            if (s.asText().equals(side)) {
                return true;
            }
        }
        return false;
    }

    private static byte[] unhex(JsonNode v, String field) {
        return HEX.parseHex(v.get(field).asText());
    }

    private static String envelope(long sequence, byte[] ciphertext) {
        return new String(BridgeService.envelope(sequence, ciphertext), US_ASCII);
    }

    private static byte[] ascii(String text) {
        return text.getBytes(US_ASCII);
    }

    private static String hexAscii(String text) {
        return HEX.formatHex(ascii(text));
    }

    private static byte[] frame(String what, String value) {
        char[] chars = value.toCharArray();
        try {
            return BridgeService.secretFrame(what, chars);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    /** One message under {@code key} (a cipher of its own: Bouncy Castle refuses a nonce twice on one cipher). */
    private static byte[] seal(byte[] key, byte direction, long sequence, byte[] plaintext) {
        try (SessionCipher cipher = new SessionCipher(key)) {
            return cipher.seal(direction, sequence, plaintext);
        }
    }

    private static byte[] flip(byte[] bytes, int index, int bit) {
        byte[] copy = bytes.clone();
        copy[index] ^= (byte) bit;
        return copy;
    }

    static byte[] range(int from) {
        byte[] bytes = new byte[32];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) (from + i);
        }
        return bytes;
    }

    /** Fixed test bytes: SHA-256 of "hatchlock bridge vectors/<label>/<counter>", chained. */
    static byte[] bytes(String label, int length) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] out = new byte[length];
            int at = 0;
            for (int counter = 0; at < length; counter++) {
                byte[] block = sha.digest(("hatchlock bridge vectors/" + label + "/" + counter).getBytes(US_ASCII));
                int n = Math.min(block.length, length - at);
                System.arraycopy(block, 0, out, at, n);
                at += n;
            }
            return out;
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static void wipe(byte[]... arrays) {
        for (byte[] a : arrays) {
            if (a != null) {
                Arrays.fill(a, (byte) 0);
            }
        }
    }
}
