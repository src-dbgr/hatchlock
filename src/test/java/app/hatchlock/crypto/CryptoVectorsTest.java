package app.hatchlock.crypto;

import app.hatchlock.PasswordManager;
import app.hatchlock.age.AgeException;
import app.hatchlock.age.AgeFile;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordEncoder;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Language-neutral known-answer vectors of the primitives below the vault format
 * ({@code src/test/resources/vectors/crypto-vectors.json}; schema in the README next to it): Argon2id with the
 * program's associated data (test parameters and the real defaults) and the parameter bounds, HKDF with
 * HMAC-SHA-512 and HMAC-SHA-256, scrypt, tokens and the passwords derived from them (from a master passphrase and
 * from a vault's data key), the token text and its refusals, and passphrase-encrypted age files (the export).
 * <p>
 * This test recomputes every output from the inputs in the file with the production code; the file was written
 * by {@link #write} (run with {@code -Dhatchlock.writeCryptoVectors=<file>}) and is recomputed independently by
 * {@code src/test/resources/vectors/check_crypto_vectors.py}. Every random value is an input of the file: the
 * age encryptions draw theirs from a {@link SecureRandom} that hands out the listed bytes, through the public
 * {@code SecureRandom} parameter of {@link AgeFile}; no production code was changed for these vectors.
 * <p>
 * The Argon2id vector of the default parameters (1 GiB) is checked by {@link Argon2idDefaultVectorTest}, which
 * surefire runs in a JVM of its own (pom.xml); writing the file computes it here.
 * <p>
 * The constructions are released and must never change, so the file is not written anew.
 */
class CryptoVectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
    private static final String RESOURCE = "/vectors/crypto-vectors.json";

    // ------------------------------------------------------------------ deterministic inputs

    /** Deterministic test bytes: SHA-512 of "label/counter" chained, as in the other vector files. */
    static byte[] bytes(String label, int length) {
        ByteBuffer out = ByteBuffer.allocate(length + 64);
        for (int counter = 0; out.position() < length; counter++) {
            out.put(sha512(("crypto-vectors/" + label + "/" + counter).getBytes(UTF_8)));
        }
        return Arrays.copyOf(out.array(), length);
    }

    /** Generated content: block i = SHA-512(seed || uint32 i), concatenated and truncated (vault-format-7.md 21). */
    static byte[] generated(String seed, int length) {
        byte[] seedBytes = seed.getBytes(US_ASCII);
        ByteBuffer out = ByteBuffer.allocate(length + 64);
        for (int i = 0; out.position() < length; i++) {
            out.put(sha512(ByteBuffer.allocate(seedBytes.length + 4).put(seedBytes).putInt(i).array()));
        }
        return Arrays.copyOf(out.array(), length);
    }

    private static byte[] sha512(byte[] data) {
        return digest("SHA-512", data);
    }

    private static byte[] sha256(byte[] data) {
        return digest("SHA-256", data);
    }

    private static byte[] digest(String algorithm, byte[] data) {
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String hex(byte[] value) {
        return HEX.formatHex(value);
    }

    private static byte[] unhex(JsonNode node) {
        return HEX.parseHex(node.asText());
    }

    private static KdfParameters kdf(JsonNode node) {
        return new KdfParameters(node.get("m").asInt(), node.get("t").asInt(), node.get("p").asInt());
    }

    private static ObjectNode withKdf(ObjectNode node, KdfParameters kdf) {
        return node.put("m", kdf.memoryKiB()).put("t", kdf.iterations()).put("p", kdf.parallelism());
    }

    /** A random source that hands out exactly the given bytes, in order, and fails when they run out. */
    static final class ListedRandom extends SecureRandom {
        private final Deque<Byte> listed = new ArrayDeque<>();

        ListedRandom(byte[]... parts) {
            for (byte[] part : parts) {
                for (byte b : part) {
                    listed.add(b);
                }
            }
        }

        @Override
        public void nextBytes(byte[] out) {
            for (int i = 0; i < out.length; i++) {
                Byte next = listed.poll();
                if (next == null) {
                    throw new IllegalStateException("more random bytes drawn than listed");
                }
                out[i] = next;
            }
        }

        boolean exhausted() {
            return listed.isEmpty();
        }
    }

    // ------------------------------------------------------------------ the constructions, through production code

    /**
     * Argon2id with a pool of its own, so that the 1 GiB of the default parameters is not kept by the shared pool
     * of the test JVM once this test is done.
     */
    private static byte[] argon2id(Secret input, byte[] salt, KdfParameters kdf) {
        try (Secret output = new Argon2idKdf(new KdfMemory()).deriveKey(input, salt, kdf)) {
            return output.bytes().clone();
        }
    }

    /**
     * Vectors of more memory than this are checked by {@link Argon2idDefaultVectorTest} in a JVM of its own: 1 GiB
     * of Argon2id in the shared test JVM would leave garbage that the heap checks of later key derivations count.
     */
    static final int SHARED_JVM_MAX_MEMORY_KIB = 256 * 1024;

    private static byte[] argon2idOfPassphrase(String passphrase, byte[] salt, KdfParameters kdf) {
        try (Secret input = Secret.fromPassphrase(passphrase.toCharArray())) {
            return argon2id(input, salt, kdf);
        }
    }

    private static byte[] nfcUtf8(String passphrase) {
        try (Secret input = Secret.fromPassphrase(passphrase.toCharArray())) {
            return input.bytes().clone();
        }
    }

    private static Hkdf hkdf(String hash) {
        return switch (hash) {
            case "sha512" -> Hkdf.sha512();
            case "sha256" -> Hkdf.sha256();
            default -> throw new AssertionError(hash);
        };
    }

    /** Counts the bytes the encoder takes from the HKDF stream. */
    private static final class CountingSource implements ByteSource {
        private final ByteSource source;
        int consumed = 0;

        CountingSource(ByteSource source) {
            this.source = source;
        }

        @Override
        public int nextByte() {
            consumed++;
            return source.nextByte();
        }
    }

    private record Derived(String password, int bytesConsumed) {
    }

    /** The password of a token through {@link PasswordManager#passwordFromKey}, and the bytes its encoding used. */
    private static Derived derive(byte[] key, Token token) {
        String password;
        try (Secret k = Secret.wrap(key.clone()); Password p = PasswordManager.passwordFromKey(k, token)) {
            password = new String(p.characters());
        }
        // the same stream again, counted: PasswordEncoder is what passwordFromKey uses
        byte[] info = info(token);
        try (Hkdf.ExpandStream stream = Hkdf.sha512().expandStream(key, info)) {
            CountingSource counting = new CountingSource(stream);
            try (Password p = PasswordEncoder.encode(counting, token.policy())) {
                assertEquals(password, new String(p.characters()));
            }
            return new Derived(password, counting.consumed);
        }
    }

    private static byte[] info(Token token) {
        byte[] label = "seed-perm-pw-mgr/v1/password\0".getBytes(US_ASCII);
        byte[] body = TokenCodec.body(token);
        return ByteBuffer.allocate(label.length + body.length).put(label).put(body).array();
    }

    /** Candidates the encoder draws, counted by a plain restatement of DESIGN.md 2.3 (only to pick telling seeds). */
    private static int candidates(byte[] key, Token token) {
        char[] alphabet = token.policy().alphabet();
        int limit = 256 - (256 % alphabet.length);
        try (Hkdf.ExpandStream stream = Hkdf.sha512().expandStream(key, info(token))) {
            for (int count = 1; ; count++) {
                char[] candidate = new char[token.policy().length()];
                for (int i = 0; i < candidate.length; i++) {
                    int b;
                    do {
                        b = stream.nextByte();
                    } while (b >= limit);
                    candidate[i] = alphabet[b % alphabet.length];
                }
                if (token.policy().isSatisfiedBy(candidate)) {
                    return count;
                }
            }
        }
    }

    private static Set<CharacterClass> classes(int bits) {
        Set<CharacterClass> classes = EnumSet.noneOf(CharacterClass.class);
        for (CharacterClass c : CharacterClass.values()) {
            if ((bits & c.bit()) != 0) {
                classes.add(c);
            }
        }
        return classes;
    }

    private static int bits(Set<CharacterClass> classes) {
        int bits = 0;
        for (CharacterClass c : classes) {
            bits |= c.bit();
        }
        return bits;
    }

    private static byte[] ageEncrypt(byte[] plaintext, byte[] passphraseUtf8, int logN, byte[] fileKey, byte[] salt,
                                     byte[] nonce) {
        ListedRandom random = new ListedRandom(fileKey, salt, nonce);
        try (Secret passphrase = AgeFile.passphraseFromUtf8(passphraseUtf8.clone())) {
            byte[] file = AgeFile.encrypt(plaintext, passphrase, logN, random);
            assertTrue(random.exhausted(), "the encryption draws file key, salt and nonce, 48 bytes");
            return file;
        }
    }

    /** The same file through the streaming {@link AgeFile.Encryptor}, written in pieces of 1000 bytes. */
    private static byte[] ageEncryptStreaming(byte[] plaintext, byte[] passphraseUtf8, int logN, byte[] fileKey,
                                              byte[] salt, byte[] nonce) throws Exception {
        ListedRandom random = new ListedRandom(fileKey, salt, nonce);
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        try (Secret passphrase = AgeFile.passphraseFromUtf8(passphraseUtf8.clone());
             AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, logN, random)) {
            long expectedLength = encryptor.fileLength(plaintext.length);
            try (OutputStream out = encryptor.open(sink)) {
                for (int i = 0; i < plaintext.length; i += 1000) {
                    out.write(plaintext, i, Math.min(1000, plaintext.length - i));
                }
            }
            assertEquals(expectedLength, sink.size());
        }
        return sink.toByteArray();
    }

    private static byte[] ageDecrypt(byte[] file, byte[] passphraseUtf8) throws AgeException {
        try (Secret passphrase = AgeFile.passphraseFromUtf8(passphraseUtf8.clone())) {
            return AgeFile.decrypt(file, passphrase, 16 * 1024 * 1024);
        }
    }

    // ------------------------------------------------------------------ check

    static JsonNode vectors() throws Exception {
        try (InputStream in = CryptoVectorsTest.class.getResourceAsStream(RESOURCE)) {
            assertNotNull(in, "src/test/resources" + RESOURCE);
            return new ObjectMapper().readTree(in);
        }
    }

    @Test
    void everyVectorMatches() throws Exception {
        String target = System.getProperty("hatchlock.writeCryptoVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), MAPPER.writeValueAsString(write()) + "\n", UTF_8);
        }
        JsonNode all = vectors();
        int checked = 0;

        for (JsonNode v : all.get("argon2id")) {
            if (v.get("m").asInt() > SHARED_JVM_MAX_MEMORY_KIB) {
                continue; // Argon2idDefaultVectorTest, in a fork of its own
            }
            assertEquals("seed-perm-pw-mgr/v1/argon2id", new String(Argon2idKdf.ASSOCIATED_DATA, US_ASCII));
            assertEquals(v.get("x").asText(), new String(Argon2idKdf.ASSOCIATED_DATA, US_ASCII));
            byte[] input = unhex(v.get("input"));
            if (v.has("passphrase")) {
                assertArrayEquals(input, nfcUtf8(v.get("passphrase").asText()), "P = UTF-8(NFC(passphrase))");
            }
            try (Secret in = Secret.wrap(input)) {
                assertEquals(v.get("output").asText(), hex(argon2id(in, unhex(v.get("salt")), kdf(v))), v.get("name").asText());
            }
            checked++;
        }
        for (JsonNode v : all.get("argon2idParametersInvalid")) {
            assertThrows(IllegalArgumentException.class, () -> kdf(v), v.get("name").asText());
            checked++;
        }

        for (JsonNode v : all.get("hkdf")) {
            Hkdf hkdf = hkdf(v.get("hash").asText());
            byte[] prk = hkdf.extract(unhex(v.get("salt")), unhex(v.get("ikm")));
            assertEquals(v.get("prk").asText(), hex(prk), v.get("name").asText());
            byte[] okm = hkdf.expand(prk, unhex(v.get("info")), v.get("length").asInt());
            if (v.has("okm")) {
                assertEquals(v.get("okm").asText(), hex(okm), v.get("name").asText());
            } else {
                assertEquals(v.get("okmSha512").asText(), hex(sha512(okm)), v.get("name").asText());
            }
            checked++;
        }
        for (JsonNode v : all.get("hkdfInvalid")) {
            Hkdf hkdf = hkdf(v.get("hash").asText());
            assertThrows(IllegalArgumentException.class,
                    () -> hkdf.expand(unhex(v.get("prk")), unhex(v.get("info")), v.get("length").asInt()), v.get("name").asText());
            checked++;
        }

        for (JsonNode v : all.get("scrypt")) {
            byte[] out = Scrypt.derive(unhex(v.get("passphrase")), unhex(v.get("salt")), v.get("logN").asInt(),
                    v.get("length").asInt());
            assertEquals(8, v.get("r").asInt());
            assertEquals(1, v.get("p").asInt());
            assertEquals(v.get("output").asText(), hex(out), v.get("name").asText());
            checked++;
        }

        for (JsonNode v : all.get("tokens")) {
            String name = v.get("name").asText();
            KdfParameters kdf = kdf(v);
            Token token = new Token(kdf, unhex(v.get("salt")), unhex(v.get("seed")),
                    new PasswordPolicy(v.get("length").asInt(), classes(v.get("classes").asInt())));
            assertEquals(v.get("alphabet").asText(), new String(token.policy().alphabet()), name);
            assertEquals(v.get("body").asText(), hex(TokenCodec.body(token)), name);
            assertEquals(v.get("text").asText(), TokenCodec.encode(token), name);
            assertEquals(token, TokenCodec.decode(v.get("text").asText()), name);
            assertEquals(v.get("info").asText(), hex(info(token)), name);
            byte[] key = unhex(v.get("key"));
            if (v.get("keySource").asText().equals("master")) {
                assertArrayEquals(key, argon2idOfPassphrase(v.get("master").asText(), token.salt(), kdf), name);
                try (Secret master = Secret.fromPassphrase(v.get("master").asText().toCharArray());
                     Password p = new PasswordManager(new Argon2idKdf(new KdfMemory()), new ListedRandom()).derive(master, token)) {
                    assertEquals(v.get("password").asText(), new String(p.characters()), name + " (PasswordManager.derive)");
                }
            } else {
                assertEquals("dataKey", v.get("keySource").asText());
                assertEquals(64, key.length);
            }
            Derived derived = derive(key, token);
            assertEquals(v.get("password").asText(), derived.password(), name);
            assertEquals(v.get("bytesConsumed").asInt(), derived.bytesConsumed(), name);
            assertEquals(v.get("candidates").asInt(), candidates(key, token), name);
            checked++;
        }
        for (JsonNode v : all.get("tokenTexts")) {
            assertEquals(v.get("canonical").asText(), TokenCodec.encode(TokenCodec.decode(v.get("text").asText())),
                    v.get("name").asText());
            checked++;
        }
        for (JsonNode v : all.get("tokensInvalid")) {
            InvalidTokenException e = assertThrows(InvalidTokenException.class,
                    () -> TokenCodec.decode(v.get("text").asText()), v.get("name").asText());
            assertEquals(v.get("problem").asText(), e.data().get("problem"), v.get("name").asText());
            checked++;
        }

        for (JsonNode v : all.get("age")) {
            String name = v.get("name").asText();
            byte[] passphrase = unhex(v.get("passphraseUtf8"));
            assertArrayEquals(passphrase, v.get("passphrase").asText().getBytes(UTF_8), name + ": exactly as typed, not normalised");
            byte[] plaintext = v.has("plaintext") ? unhex(v.get("plaintext"))
                    : generated(v.get("plaintextGenerated").get("seed").asText(), v.get("plaintextGenerated").get("length").asInt());
            int logN = v.get("logN").asInt();
            byte[] labelledSalt = ByteBuffer.allocate(28 + 16).put("age-encryption.org/v1/scrypt".getBytes(US_ASCII))
                    .put(unhex(v.get("salt"))).array();
            assertEquals(v.get("wrapKey").asText(), hex(Scrypt.derive(passphrase, labelledSalt, logN, 32)), name);
            byte[] file = ageEncrypt(plaintext, passphrase, logN, unhex(v.get("fileKey")), unhex(v.get("salt")),
                    unhex(v.get("nonce")));
            byte[] streamed = ageEncryptStreaming(plaintext, passphrase, logN, unhex(v.get("fileKey")),
                    unhex(v.get("salt")), unhex(v.get("nonce")));
            assertArrayEquals(file, streamed, name + ": streaming and in-memory encryption agree");
            assertEquals(v.get("fileLength").asInt(), file.length, name);
            assertEquals(v.get("fileSha256").asText(), hex(sha256(file)), name);
            if (v.has("file")) {
                assertEquals(v.get("file").asText(), hex(file), name);
            }
            assertTrue(new String(file, US_ASCII).startsWith(v.get("header").asText()), name);
            assertArrayEquals(plaintext, ageDecrypt(file, passphrase), name);
            checked++;
        }
        for (JsonNode v : all.get("ageInvalid")) {
            AgeException e = assertThrows(AgeException.class,
                    () -> ageDecrypt(unhex(v.get("file")), unhex(v.get("passphraseUtf8"))), v.get("name").asText());
            assertEquals(v.get("reason").asText(), e.reason().name(), v.get("name").asText());
            checked++;
        }
        assertTrue(checked > 60, "vectors checked: " + checked);
    }

    // ------------------------------------------------------------------ how the file was written

    static ObjectNode write() throws Exception {
        ObjectNode root = JSON.objectNode();
        root.put("about", "Known-answer vectors of the primitives below the vault format: Argon2id, HKDF, scrypt, tokens"
                + " and their passwords, and passphrase-encrypted age files (docs/vault-format-7.md sections 2, 17, 21;"
                + " DESIGN.md 2.3). Schema: README.md next to this file. Written by CryptoVectorsTest (Java),"
                + " recomputed by check_crypto_vectors.py (Python).");

        // --- Argon2id
        ArrayNode argon = root.putArray("argon2id");
        record A(String name, String passphrase, byte[] raw, KdfParameters kdf) {
        }
        A[] argonInputs = {
                new A("minimum parameters (64 MiB, t 3, p 4), ASCII", "correct horse battery staple", null, KdfParameters.MINIMUM),
                new A("one lane", "correct horse battery staple", null, new KdfParameters(65536, 3, 1)),
                new A("t 1 at the cost floor (192 MiB, p 2)", "correct horse battery staple", null, new KdfParameters(196608, 1, 2)),
                new A("16 lanes, 4 passes", "correct horse battery staple", null, new KdfParameters(65536, 4, 16)),
                new A("NFD input, normalised to NFC before UTF-8", "Café über Αθήνα 🔑", null, KdfParameters.MINIMUM),
                new A("raw 32-byte input (a recovery secret)", null, bytes("argon2id/raw", 32), KdfParameters.MINIMUM),
                new A("default parameters (1 GiB, t 2, p 4)", "correct horse battery staple", null, KdfParameters.DEFAULT),
        };
        for (int i = 0; i < argonInputs.length; i++) {
            A a = argonInputs[i];
            byte[] salt = bytes("argon2id/salt/" + i, 32);
            byte[] input = a.passphrase() != null ? nfcUtf8(a.passphrase()) : a.raw();
            ObjectNode v = argon.addObject().put("name", a.name());
            if (a.passphrase() != null) {
                v.put("passphrase", a.passphrase());
            }
            v.put("input", hex(input)).put("salt", hex(salt)).put("x", "seed-perm-pw-mgr/v1/argon2id");
            withKdf(v, a.kdf());
            try (Secret in = Secret.wrap(input.clone())) {
                v.put("output", hex(argon2id(in, salt, a.kdf())));
            }
        }
        ArrayNode argonInvalid = root.putArray("argon2idParametersInvalid");
        int[][] invalid = {{65535, 3, 4}, {2097153, 1, 4}, {65536, 0, 4}, {65536, 17, 4}, {65536, 3, 0}, {65536, 3, 17},
                {65536, 2, 4}, {2097152, 5, 4}};
        String[] invalidNames = {"memory below 64 MiB", "memory above 2 GiB", "no pass", "17 passes", "no lane",
                "17 lanes", "m * t below 196 608", "m * t above 8 388 608"};
        for (int i = 0; i < invalid.length; i++) {
            argonInvalid.addObject().put("name", invalidNames[i]).put("m", invalid[i][0]).put("t", invalid[i][1]).put("p", invalid[i][2]);
        }

        // --- HKDF
        ArrayNode hkdf = root.putArray("hkdf");
        record H(String name, String hash, byte[] salt, byte[] ikm, byte[] info, int length, boolean full) {
        }
        H[] hkdfInputs = {
                new H("RFC 5869 A.1 (SHA-256, basic)", "sha256", HEX.parseHex("000102030405060708090a0b0c"),
                        HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), HEX.parseHex("f0f1f2f3f4f5f6f7f8f9"), 42, true),
                new H("RFC 5869 A.3 (SHA-256, empty salt and info)", "sha256", new byte[0],
                        HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), new byte[0], 42, true),
                new H("SHA-512, one byte", "sha512", bytes("hkdf/salt/1", 32), bytes("hkdf/ikm/1", 32), "x".getBytes(US_ASCII), 1, true),
                new H("SHA-512, one block", "sha512", bytes("hkdf/salt/2", 16), bytes("hkdf/ikm/2", 64),
                        "seed-perm-pw-mgr/v1/vault/slot/device".getBytes(US_ASCII), 64, true),
                new H("SHA-512, one block and one byte", "sha512", bytes("hkdf/salt/3", 64), bytes("hkdf/ikm/3", 32), bytes("hkdf/info/3", 40), 65, true),
                new H("SHA-512, empty salt (64 zero bytes) and empty info", "sha512", new byte[0], bytes("hkdf/ikm/4", 32), new byte[0], 128, true),
                new H("SHA-512, salt longer than the block (hashed by HMAC)", "sha512", bytes("hkdf/salt/5", 200), bytes("hkdf/ikm/5", 16), bytes("hkdf/info/5", 7), 100, true),
                new H("SHA-512, the record limit: 255 blocks", "sha512", bytes("hkdf/salt/6", 32), bytes("hkdf/ikm/6", 64),
                        "seed-perm-pw-mgr/v1/vault/keystream".getBytes(US_ASCII), 255 * 64, false),
                new H("SHA-256, 255 blocks (the most)", "sha256", bytes("hkdf/salt/7", 32), bytes("hkdf/ikm/7", 32), "payload".getBytes(US_ASCII), 255 * 32, false),
        };
        for (H h : hkdfInputs) {
            Hkdf f = hkdf(h.hash());
            byte[] prk = f.extract(h.salt(), h.ikm());
            byte[] okm = f.expand(prk, h.info(), h.length());
            ObjectNode v = hkdf.addObject().put("name", h.name()).put("hash", h.hash()).put("salt", hex(h.salt()))
                    .put("ikm", hex(h.ikm())).put("info", hex(h.info())).put("length", h.length()).put("prk", hex(prk));
            if (h.full()) {
                v.put("okm", hex(okm));
            } else {
                v.put("okmSha512", hex(sha512(okm)));
            }
        }
        ArrayNode hkdfInvalid = root.putArray("hkdfInvalid");
        hkdfInvalid.addObject().put("name", "SHA-512, 256 blocks' worth (16 321 bytes)").put("hash", "sha512")
                .put("prk", hex(bytes("hkdf/invalid/1", 64))).put("info", "").put("length", 255 * 64 + 1);
        hkdfInvalid.addObject().put("name", "SHA-256, 8 161 bytes").put("hash", "sha256")
                .put("prk", hex(bytes("hkdf/invalid/2", 32))).put("info", "").put("length", 255 * 32 + 1);

        // --- scrypt (r = 8, p = 1, as the age export uses it)
        ArrayNode scrypt = root.putArray("scrypt");
        record S(String name, byte[] passphrase, byte[] salt, int logN, int length) {
        }
        S[] scryptInputs = {
                new S("RFC 7914 section 12, third vector (N 16384, r 8, p 1)", "pleaseletmein".getBytes(US_ASCII),
                        "SodiumChloride".getBytes(US_ASCII), 14, 64),
                new S("the smallest work factor accepted (2^10), age's labelled salt", "export passphrase 1".getBytes(UTF_8),
                        ByteBuffer.allocate(44).put("age-encryption.org/v1/scrypt".getBytes(US_ASCII)).put(bytes("scrypt/salt/1", 16)).array(), 10, 32),
                new S("2^12, non-ASCII passphrase", "paß wörter 🔒".getBytes(UTF_8), bytes("scrypt/salt/2", 16), 12, 48),
        };
        for (S s : scryptInputs) {
            scrypt.addObject().put("name", s.name()).put("passphrase", hex(s.passphrase())).put("salt", hex(s.salt()))
                    .put("logN", s.logN()).put("r", 8).put("p", 1).put("length", s.length())
                    .put("output", hex(Scrypt.derive(s.passphrase(), s.salt(), s.logN(), s.length())));
        }

        // --- tokens and passwords
        ArrayNode tokens = root.putArray("tokens");
        String master = "correct horse battery staple";
        byte[] tokenSalt = bytes("token/salt", 32);
        byte[] masterKey = argon2idOfPassphrase(master, tokenSalt, KdfParameters.MINIMUM);
        byte[] dataKey = bytes("token/data-key", 64);
        byte[] vaultSalt = bytes("token/vault-salt", 32);
        int luds = 0b1111;
        addToken(tokens, "master passphrase, default policy (32, all classes)", "master", master, masterKey,
                KdfParameters.MINIMUM, tokenSalt, bytes("token/seed/1", 32), 32, luds);
        addToken(tokens, "master passphrase, same salt, another seed (one Argon2id run per batch)", "master", master, masterKey,
                KdfParameters.MINIMUM, tokenSalt, bytes("token/seed/2", 32), 32, luds);
        addToken(tokens, "vault's own token: key = DK, default vault parameters", "dataKey", null, dataKey,
                KdfParameters.DEFAULT, vaultSalt, bytes("token/seed/3", 32), 32, luds);
        addToken(tokens, "digits only, 20 (byte rejection: 250 of 256 used)", "dataKey", null, dataKey,
                KdfParameters.DEFAULT, vaultSalt, seedWith(dataKey, KdfParameters.DEFAULT, vaultSalt, 20, 0b0100, false), 20, 0b0100);
        addToken(tokens, "symbols only, 14 (28 characters)", "dataKey", null, dataKey,
                KdfParameters.DEFAULT, vaultSalt, bytes("token/seed/5", 32), 14, 0b1000);
        addToken(tokens, "lower and digits, 128 (the longest)", "dataKey", null, dataKey,
                KdfParameters.DEFAULT, vaultSalt, bytes("token/seed/6", 32), 128, 0b0101);
        addToken(tokens, "all classes, 11 (the shortest of 64 bits); a candidate is discarded", "dataKey", null, dataKey,
                KdfParameters.DEFAULT, vaultSalt, seedWith(dataKey, KdfParameters.DEFAULT, vaultSalt, 11, luds, true), 11, luds);
        addToken(tokens, "lower and upper, 16, imported parameters (keyring key)", "dataKey", null, bytes("token/keyring-key", 64),
                new KdfParameters(262144, 3, 2), bytes("token/import-salt", 32), bytes("token/seed/8", 32), 16, 0b0011);

        ArrayNode texts = root.putArray("tokenTexts");
        String canonical = tokens.get(0).get("text").asText();
        String body = canonical.substring(5);
        texts.addObject().put("name", "line breaks and spaces anywhere are ignored")
                .put("text", "  spm1:" + body.substring(0, 40) + "\n" + body.substring(40, 80) + " \t" + body.substring(80) + "\r\n")
                .put("canonical", canonical);
        texts.addObject().put("name", "a break inside the prefix").put("text", "sp m1:" + body).put("canonical", canonical);

        ArrayNode tokensInvalid = root.putArray("tokensInvalid");
        byte[] raw = java.util.Base64.getUrlDecoder().decode(body);
        tokensInvalid.addObject().put("name", "no prefix").put("text", body).put("problem", "prefix");
        tokensInvalid.addObject().put("name", "upper-case prefix").put("text", "SPM1:" + body).put("problem", "prefix");
        tokensInvalid.addObject().put("name", "standard base64 character").put("text", "spm1:+" + body.substring(1)).put("problem", "characters");
        tokensInvalid.addObject().put("name", "one character missing").put("text", "spm1:" + body.substring(1)).put("problem", "length");
        tokensInvalid.addObject().put("name", "one byte short").put("text", tokenText(Arrays.copyOf(raw, 76), false)).put("problem", "length");
        byte[] typo = raw.clone();
        typo[40] ^= 0x01;
        tokensInvalid.addObject().put("name", "a changed seed bit").put("text", tokenText(typo, false)).put("problem", "checksum");
        tokensInvalid.addObject().put("name", "version 2").put("text", tokenText(withByte(raw, 0, 2), true)).put("problem", "version");
        tokensInvalid.addObject().put("name", "memory below 64 MiB")
                .put("text", tokenText(withInt(raw, 1, 65535), true)).put("problem", "parameters");
        tokensInvalid.addObject().put("name", "m * t below the floor (t 2)")
                .put("text", tokenText(withByte(raw, 5, 2), true)).put("problem", "parameters");
        tokensInvalid.addObject().put("name", "17 lanes").put("text", tokenText(withByte(raw, 6, 17), true)).put("problem", "parameters");
        tokensInvalid.addObject().put("name", "length 7").put("text", tokenText(withByte(raw, 71, 7), true)).put("problem", "parameters");
        tokensInvalid.addObject().put("name", "length 129").put("text", tokenText(withByte(raw, 71, 129), true)).put("problem", "parameters");
        tokensInvalid.addObject().put("name", "no class").put("text", tokenText(withByte(raw, 72, 0), true)).put("problem", "parameters");
        tokensInvalid.addObject().put("name", "unknown class bit 16").put("text", tokenText(withByte(raw, 72, 0x1f), true)).put("problem", "parameters");
        tokensInvalid.addObject().put("name", "below 64 bits: digits only, 19")
                .put("text", tokenText(withByte(withByte(raw, 71, 19), 72, 0b0100), true)).put("problem", "parameters");

        // --- age (scrypt recipient), the export format
        ArrayNode age = root.putArray("age");
        record G(String name, String passphrase, int logN, byte[] plaintext, String generatedSeed, int generatedLength, boolean fullFile) {
        }
        G[] ageInputs = {
                new G("empty content", "correct horse battery staple", 10, new byte[0], null, 0, true),
                new G("short JSON export", "correct horse battery staple", 10,
                        "{\"items\":[{\"title\":\"Example\",\"password\":\"p4ss\"}]}".getBytes(UTF_8), null, 0, true),
                new G("passphrase as typed (NFD kept, not normalised)", "Café au lait sous la pluie", 11,
                        "x".getBytes(US_ASCII), null, 0, true),
                new G("exactly one full chunk (65 536 bytes)", "correct horse battery staple", 10, null,
                        "seed-perm-pw-mgr/v1/test/age-64kib", 65536, false),
                new G("one chunk and one byte (65 537 bytes)", "correct horse battery staple", 10, null,
                        "seed-perm-pw-mgr/v1/test/age-64kib-plus-1", 65537, false),
                new G("three chunks (200 000 bytes)", "correct horse battery staple", 10, null,
                        "seed-perm-pw-mgr/v1/test/age-200000", 200000, false),
        };
        byte[] invalidSource = null;
        byte[] invalidPassphrase = null;
        for (int i = 0; i < ageInputs.length; i++) {
            G g = ageInputs[i];
            byte[] passphrase = g.passphrase().getBytes(UTF_8);
            byte[] fileKey = bytes("age/file-key/" + i, 16);
            byte[] salt = bytes("age/salt/" + i, 16);
            byte[] nonce = bytes("age/nonce/" + i, 16);
            byte[] plaintext = g.plaintext() != null ? g.plaintext() : generated(g.generatedSeed(), g.generatedLength());
            byte[] file = ageEncrypt(plaintext, passphrase, g.logN(), fileKey, salt, nonce);
            byte[] labelledSalt = ByteBuffer.allocate(44).put("age-encryption.org/v1/scrypt".getBytes(US_ASCII)).put(salt).array();
            String text = new String(file, US_ASCII);
            String header = text.substring(0, text.indexOf("\n---") + 4);
            ObjectNode v = age.addObject().put("name", g.name()).put("passphrase", g.passphrase())
                    .put("passphraseUtf8", hex(passphrase)).put("logN", g.logN())
                    .put("fileKey", hex(fileKey)).put("salt", hex(salt)).put("nonce", hex(nonce));
            if (g.plaintext() != null) {
                v.put("plaintext", hex(plaintext));
            } else {
                v.putObject("plaintextGenerated").put("seed", g.generatedSeed()).put("length", g.generatedLength());
            }
            v.put("wrapKey", hex(Scrypt.derive(passphrase, labelledSalt, g.logN(), 32)))
                    .put("header", header).put("fileLength", file.length).put("fileSha256", hex(sha256(file)));
            if (g.fullFile()) {
                v.put("file", hex(file));
            }
            if (i == 1) {
                invalidSource = file;
                invalidPassphrase = passphrase;
            }
        }
        ArrayNode ageInvalid = root.putArray("ageInvalid");
        String source = new String(invalidSource, US_ASCII);
        int macStart = source.indexOf("\n--- ") + 5;
        int payload = source.indexOf('\n', macStart) + 1;
        addAgeInvalid(ageInvalid, "wrong passphrase", invalidSource, "correct horse battery stapler".getBytes(UTF_8), "WRONG_EXPORT_PASSPHRASE");
        byte[] mac = invalidSource.clone();
        mac[macStart] = (byte) (mac[macStart] == 'A' ? 'B' : 'A');
        addAgeInvalid(ageInvalid, "header MAC changed", mac, invalidPassphrase, "AGE_DAMAGED");
        byte[] tag = invalidSource.clone();
        tag[tag.length - 1] ^= 0x01;
        addAgeInvalid(ageInvalid, "payload tag changed", tag, invalidPassphrase, "AGE_DAMAGED");
        byte[] ciphertext = invalidSource.clone();
        ciphertext[payload + 16] ^= 0x80;
        addAgeInvalid(ageInvalid, "payload ciphertext changed", ciphertext, invalidPassphrase, "AGE_DAMAGED");
        addAgeInvalid(ageInvalid, "truncated by one byte", Arrays.copyOf(invalidSource, invalidSource.length - 1), invalidPassphrase, "AGE_DAMAGED");
        byte[] appended = Arrays.copyOf(invalidSource, invalidSource.length + 1);
        addAgeInvalid(ageInvalid, "one byte appended", appended, invalidPassphrase, "AGE_DAMAGED");
        addAgeInvalid(ageInvalid, "payload nonce missing", Arrays.copyOf(invalidSource, payload + 15), invalidPassphrase, "AGE_DAMAGED");
        addAgeInvalid(ageInvalid, "work factor 2^9 (below what the app accepts)",
                source.replaceFirst(" 10\n", " 9\n").getBytes(US_ASCII), invalidPassphrase, "AGE_UNSUPPORTED");
        addAgeInvalid(ageInvalid, "work factor 2^21 (above what the app accepts)",
                source.replaceFirst(" 10\n", " 21\n").getBytes(US_ASCII), invalidPassphrase, "AGE_WORK_FACTOR_TOO_HIGH");
        addAgeInvalid(ageInvalid, "work factor with a leading zero", source.replaceFirst(" 10\n", " 010\n").getBytes(US_ASCII),
                invalidPassphrase, "AGE_DAMAGED");
        addAgeInvalid(ageInvalid, "not an age file", "hello world\n".getBytes(US_ASCII), invalidPassphrase, "NOT_AN_AGE_FILE");
        return root;
    }

    private static void addAgeInvalid(ArrayNode out, String name, byte[] file, byte[] passphrase, String expected) {
        AgeException e = assertThrows(AgeException.class, () -> ageDecrypt(file, passphrase), name);
        assertEquals(expected, e.reason().name(), name);
        out.addObject().put("name", name).put("passphraseUtf8", hex(passphrase)).put("file", hex(file)).put("reason", expected);
    }

    private static void addToken(ArrayNode out, String name, String keySource, String master, byte[] key, KdfParameters kdf,
                                 byte[] salt, byte[] seed, int length, int classBits) {
        Token token = new Token(kdf, salt, seed, new PasswordPolicy(length, classes(classBits)));
        Derived derived = derive(key, token);
        ObjectNode v = out.addObject().put("name", name).put("keySource", keySource);
        if (master != null) {
            v.put("master", master);
        }
        v.put("key", hex(key));
        withKdf(v, kdf).put("salt", hex(salt)).put("seed", hex(seed)).put("length", length).put("classes", classBits)
                .put("alphabet", new String(token.policy().alphabet())).put("body", hex(TokenCodec.body(token)))
                .put("text", TokenCodec.encode(token)).put("info", hex(info(token)))
                .put("password", derived.password()).put("bytesConsumed", derived.bytesConsumed())
                .put("candidates", candidates(key, token));
        assertEquals(classBits, bits(token.policy().classes()));
    }

    /** The first labelled seed whose password needs more than one candidate, or (if not) a rejected byte. */
    private static byte[] seedWith(byte[] key, KdfParameters kdf, byte[] salt, int length, int classBits, boolean discardedCandidate) {
        for (int i = 0; ; i++) {
            byte[] seed = bytes("token/search/" + length + "/" + classBits + "/" + i, 32);
            Token token = new Token(kdf, salt, seed, new PasswordPolicy(length, classes(classBits)));
            int candidates = candidates(key, token);
            int consumed = derive(key, token).bytesConsumed();
            if (discardedCandidate ? candidates > 1 : candidates == 1 && consumed > length) {
                return seed;
            }
        }
    }

    private static String tokenText(byte[] raw, boolean newChecksum) {
        byte[] out = raw;
        if (newChecksum) {
            out = ByteBuffer.allocate(77).put(raw, 0, 73).put(sha256(Arrays.copyOf(raw, 73)), 0, 4).array();
        }
        return "spm1:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(out);
    }

    private static byte[] withByte(byte[] raw, int offset, int value) {
        byte[] copy = raw.clone();
        copy[offset] = (byte) value;
        return copy;
    }

    private static byte[] withInt(byte[] raw, int offset, int value) {
        byte[] copy = raw.clone();
        ByteBuffer.wrap(copy).putInt(offset, value);
        return copy;
    }
}
