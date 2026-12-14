package app.hatchlock.vault;

import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Known-answer vectors of the cryptographic steps of a re-key ({@code src/test/resources/vectors/rekey-vectors.json};
 * docs/vault-format-7.md sections 6, 7, 15, 16, 12.2 and 19, DESIGN.md 9.20; schema in the README next to it). The
 * former vault is the one of {@code format7-vectors.json} (its {@code DK} and records); the re-key gives it a new
 * {@code DK'} and token salt, puts the former {@code DK} into the keyring under the former token salt and parameters,
 * seals the state with {@code rotation} and every record anew under {@code RK'} with the same aad and plaintext.
 * <p>
 * This test redoes each step with the functions {@link SqliteVault#rekey} uses ({@link Keyring#retain},
 * {@link Keyring#append}, {@link Keyring#seal}, {@link RecordCipher#seal}, {@link RecordCipher#sealInto},
 * {@link VaultState#withRotation}), each drawing its nonce from a {@link SecureRandom} that hands out the listed
 * bytes (their public random parameter; no production code was changed). The transaction itself (new slots, rows,
 * manifest) is covered by {@code RekeyTest}; its random values are drawn inside the vault and are not part of
 * these vectors. The file is recomputed independently by {@code check_crypto_vectors.py}. It was written by
 * {@link #write} ({@code -Dhatchlock.writeRekeyVectors=<file>}) and is not written anew.
 */
class RekeyVectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /** A random source that hands out exactly the given bytes, in order. */
    private static final class ListedRandom extends SecureRandom {
        private final Deque<Byte> listed = new ArrayDeque<>();

        ListedRandom(byte[] bytes) {
            for (byte b : bytes) {
                listed.add(b);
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
    }

    private static String hex(byte[] value) {
        return HEX.formatHex(value);
    }

    private static byte[] unhex(JsonNode node) {
        return HEX.parseHex(node.asText());
    }

    private static byte[] bytes(String label, int length) {
        return Format6VectorsTest.bytes("rekey-vectors/" + label, length);
    }

    private static JsonNode resource(String name) throws Exception {
        try (InputStream in = RekeyVectorsTest.class.getResourceAsStream("/vectors/" + name)) {
            assertNotNull(in, "src/test/resources/vectors/" + name);
            return new ObjectMapper().readTree(in);
        }
    }

    private static Secret recordKey(byte[] dataKey) {
        try (Secret dk = Secret.wrap(dataKey.clone())) {
            return SqliteVault.recordKeyOf(dk);
        }
    }

    private static byte[] seal(byte[] key, byte[] aad, byte[] plaintext, byte[] nonce) {
        try (Secret k = Secret.wrap(key.clone())) {
            return RecordCipher.seal(k, aad, plaintext, new ListedRandom(nonce));
        }
    }

    /** A chunk as the re-key seals it: into a caller's array, as {@code Resealing} does. */
    private static byte[] sealChunk(byte[] key, byte[] aad, byte[] plaintext, byte[] nonce) {
        try (Secret k = Secret.wrap(key.clone())) {
            byte[] out = new byte[RecordCipher.OVERHEAD + plaintext.length];
            RecordCipher.sealInto(k, aad, plaintext, 0, plaintext.length, new ListedRandom(nonce), out);
            return out;
        }
    }

    private static byte[] open(byte[] key, byte[] aad, byte[] record) throws RecordCipher.InvalidRecordException {
        try (Secret k = Secret.wrap(key.clone())) {
            return RecordCipher.open(k, aad, record);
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

    private static String password(byte[] key, Token token) {
        try (Secret k = Secret.wrap(key.clone()); Password p = PasswordManager.passwordFromKey(k, token)) {
            return new String(p.characters());
        }
    }

    private static KdfParameters kdf(JsonNode node) {
        return new KdfParameters(node.get("m").asInt(), node.get("t").asInt(), node.get("p").asInt());
    }

    // ------------------------------------------------------------------ check

    @Test
    void everyVectorMatches() throws Exception {
        String target = System.getProperty("hatchlock.writeRekeyVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), MAPPER.writeValueAsString(write()) + "\n", UTF_8);
        }
        JsonNode v = resource("rekey-vectors.json");
        JsonNode former = v.get("former");
        JsonNode next = v.get("new");
        byte[] formerDk = unhex(former.get("dataKey"));
        byte[] newDk = unhex(next.get("dataKey"));
        byte[] formerRk;
        byte[] newRk;
        try (Secret a = recordKey(formerDk); Secret b = recordKey(newDk)) {
            formerRk = a.bytes().clone();
            newRk = b.bytes().clone();
        }
        assertEquals(former.get("recordKey").asText(), hex(formerRk));
        assertEquals(next.get("recordKey").asText(), hex(newRk));
        KdfParameters vaultKdf = kdf(former);
        assertEquals(next.get("tokenHeaderDigest").asText(), hex(Manifest.tokenHeaderDigest(unhex(next.get("tokenSalt")), vaultKdf)));

        // keyring: the former one opens under RK, the new one is the kept keys plus the former DK, under RK'
        JsonNode keyring = v.get("keyring");
        byte[] formerKeys;
        try (Secret k = Secret.wrap(formerRk.clone())) {
            formerKeys = Keyring.open(k, unhex(keyring.get("formerRecord")));
        }
        assertEquals(keyring.get("formerPlaintext").asText(), hex(formerKeys));
        Keyring.KeyId formerId = Keyring.KeyId.of(unhex(former.get("tokenSalt")), vaultKdf);
        Set<Keyring.KeyId> needed = Set.of(formerId, Keyring.KeyId.of(unhex(keyring.get("importedSalt")), kdf(keyring.get("importedKdf"))));
        byte[] newKeys;
        try (Secret dk = Secret.wrap(formerDk.clone())) {
            newKeys = Keyring.append(Keyring.retain(formerKeys, needed), formerId, dk);
        }
        assertEquals(keyring.get("newPlaintext").asText(), hex(newKeys));
        try (Secret k = Secret.wrap(newRk.clone())) {
            assertEquals(keyring.get("newRecord").asText(),
                    hex(Keyring.seal(k, newKeys, new ListedRandom(unhex(keyring.get("newNonce"))))));
            assertArrayEquals(newKeys, Keyring.open(k, unhex(keyring.get("newRecord"))));
            try (Secret key = Keyring.key(newKeys, formerId)) {
                assertArrayEquals(formerDk, key.bytes(), "the former DK is found by the former token salt and parameters");
            }
        }
        try (Secret k = Secret.wrap(formerRk.clone())) {
            assertThrows(VaultCorruptedException.class, () -> Keyring.open(k, unhex(keyring.get("newRecord"))),
                    "the new keyring does not open under the former RK");
        }

        // state with rotation, under RK'
        JsonNode state = v.get("state");
        byte[] stateJson = VaultState.empty().withRotation(Instant.parse(state.get("since").asText())).encode();
        assertEquals(state.get("json").asText(), new String(stateJson, UTF_8));
        assertEquals(state.get("record").asText(), hex(seal(newRk, VaultState.AAD, stateJson, unhex(state.get("nonce")))));
        assertTrue(VaultState.parse(stateJson).rotation().isPresent());

        // every record: opens under RK with its former bytes, sealed anew under RK' with the same aad and plaintext
        for (JsonNode r : v.get("resealed")) {
            String what = r.get("what").asText();
            byte[] aad = r.get("aad").asText().getBytes(US_ASCII);
            byte[] plaintext = unhex(r.get("plaintext"));
            assertArrayEquals(plaintext, open(formerRk, aad, unhex(r.get("formerRecord"))), what);
            byte[] resealed = r.get("table").asText().equals("chunks")
                    ? sealChunk(newRk, aad, plaintext, unhex(r.get("newNonce")))
                    : seal(newRk, aad, plaintext, unhex(r.get("newNonce")));
            assertEquals(r.get("newRecord").asText(), hex(resealed), what);
            assertArrayEquals(plaintext, open(newRk, aad, resealed), what);
            assertThrows(RecordCipher.InvalidRecordException.class, () -> open(formerRk, aad, resealed), what);
            assertThrows(RecordCipher.InvalidRecordException.class, () -> open(newRk, aad, unhex(r.get("formerRecord"))), what);
        }

        // passwords: a former token's key comes from the keyring now, a new token's is DK'
        for (JsonNode t : v.get("tokens")) {
            Token token = TokenCodec.decode(t.get("text").asText());
            byte[] key;
            if (t.get("keyFrom").asText().equals("keyring")) {
                try (Secret found = Keyring.key(newKeys, Keyring.KeyId.of(token))) {
                    assertNotNull(found, t.get("name").asText());
                    key = found.bytes().clone();
                }
            } else {
                assertEquals("newDataKey", t.get("keyFrom").asText());
                try (Secret found = Keyring.key(newKeys, Keyring.KeyId.of(token))) {
                    assertNull(found, "a token of the new vault has no keyring key");
                }
                key = newDk;
            }
            assertEquals(t.get("password").asText(), password(key, token), t.get("name").asText());
        }

        // an entry checked off after the re-key (ext.rotationDone, section 12.2)
        JsonNode done = v.get("rotationDone");
        byte[] entryJson = done.get("json").asText().getBytes(UTF_8);
        UUID entryId = UUID.fromString(done.get("entryId").asText());
        EntryV2 checked = EntryV2Codec.decode(entryId, entryJson);
        EntryV2 before = EntryV2Codec.decode(entryId, unhex(v.get("resealed").get(0).get("plaintext")));
        Instant since = Instant.parse(state.get("since").asText());
        assertTrue(RotationDone.open(before, since), "the entry is on the rotation list after the re-key");
        assertEquals(false, RotationDone.open(checked, since), "checked off");
        assertEquals(before.rev() + 1, checked.rev(), "checking off is a content change");
        assertEquals(checked.updated(), RotationDone.at(checked));
        assertEquals(done.get("record").asText(),
                hex(seal(newRk, done.get("entryId").asText().getBytes(US_ASCII), entryJson, unhex(done.get("nonce")))));
    }

    // ------------------------------------------------------------------ how the file was written

    static ObjectNode write() throws Exception {
        JsonNode f7 = resource("format7-vectors.json");
        ObjectNode root = JsonNodeFactory.instance.objectNode();
        root.put("about", "Known-answer vectors of the cryptographic steps of a re-key (docs/vault-format-7.md sections"
                + " 6, 7, 12.2, 15, 16, 19; DESIGN.md 9.20): the former vault is the one of format7-vectors.json."
                + " Schema: README.md next to this file. Written by RekeyVectorsTest (Java), recomputed by"
                + " check_crypto_vectors.py (Python).");
        KdfParameters vaultKdf = KdfParameters.DEFAULT;
        byte[] formerDk = unhex(f7.get("recordKey").get("dk"));
        byte[] formerSalt = bytes("former-token-salt", 32);
        byte[] newDk = bytes("new-data-key", 64);
        byte[] newSalt = bytes("new-token-salt", 32);
        byte[] formerRk;
        byte[] newRk;
        try (Secret a = recordKey(formerDk); Secret b = recordKey(newDk)) {
            formerRk = a.bytes().clone();
            newRk = b.bytes().clone();
        }
        ObjectNode former = root.putObject("former").put("dataKey", hex(formerDk)).put("recordKey", hex(formerRk))
                .put("tokenSalt", hex(formerSalt)).put("m", vaultKdf.memoryKiB()).put("t", vaultKdf.iterations())
                .put("p", vaultKdf.parallelism());
        assertEquals(f7.get("recordKey").get("rk").asText(), former.get("recordKey").asText());
        root.putObject("new").put("dataKey", hex(newDk)).put("recordKey", hex(newRk)).put("tokenSalt", hex(newSalt))
                .put("tokenHeaderDigest", hex(Manifest.tokenHeaderDigest(newSalt, vaultKdf)));

        // keyring: one imported key still needed, one no token needs any more (dropped), then the former DK
        byte[] importedSalt = bytes("imported-salt", 32);
        KdfParameters importedKdf = new KdfParameters(262144, 3, 2);
        byte[] importedKey = bytes("imported-key", 64);
        byte[] droppedSalt = bytes("dropped-salt", 32);
        byte[] formerKeys;
        try (Secret a = Secret.wrap(importedKey.clone()); Secret b = Secret.wrap(bytes("dropped-key", 64))) {
            formerKeys = Keyring.append(Keyring.append(new byte[0], Keyring.KeyId.of(importedSalt, importedKdf), a),
                    Keyring.KeyId.of(droppedSalt, KdfParameters.MINIMUM), b);
        }
        Keyring.KeyId formerId = Keyring.KeyId.of(formerSalt, vaultKdf);
        byte[] newKeys;
        try (Secret dk = Secret.wrap(formerDk.clone())) {
            newKeys = Keyring.append(Keyring.retain(formerKeys, Set.of(formerId, Keyring.KeyId.of(importedSalt, importedKdf))),
                    formerId, dk);
        }
        byte[] formerKeyringNonce = bytes("keyring/former-nonce", 32);
        byte[] newKeyringNonce = bytes("keyring/new-nonce", 32);
        ObjectNode keyring = root.putObject("keyring");
        keyring.put("importedSalt", hex(importedSalt));
        keyring.putObject("importedKdf").put("m", importedKdf.memoryKiB()).put("t", importedKdf.iterations()).put("p", importedKdf.parallelism());
        keyring.put("importedKey", hex(importedKey)).put("droppedSalt", hex(droppedSalt))
                .put("formerPlaintext", hex(formerKeys)).put("formerNonce", hex(formerKeyringNonce))
                .put("formerRecord", hex(seal(formerRk, Keyring.AAD, formerKeys, formerKeyringNonce)))
                .put("newPlaintext", hex(newKeys)).put("newNonce", hex(newKeyringNonce))
                .put("newRecord", hex(seal(newRk, Keyring.AAD, newKeys, newKeyringNonce)));

        // state
        Instant since = Instant.parse("2027-02-01T12:00:00.001Z");
        byte[] stateJson = VaultState.empty().withRotation(since).encode();
        byte[] stateNonce = bytes("state/nonce", 32);
        root.putObject("state").put("since", since.toString()).put("json", new String(stateJson, UTF_8))
                .put("aad", "vault-state").put("nonce", hex(stateNonce))
                .put("record", hex(seal(newRk, VaultState.AAD, stateJson, stateNonce)));

        // records of format7-vectors.json, sealed anew
        ArrayNode resealed = root.putArray("resealed");
        JsonNode entry = f7.get("entries").get(0);
        addResealed(resealed, "entry", "entries", entry.get("id").asText(), entry.get("json").asText().getBytes(UTF_8),
                unhex(entry.get("nonce")), unhex(entry.get("record")), newRk, 0);
        JsonNode secret = f7.get("secrets").get(0);
        addResealed(resealed, "secret (a password)", "secrets", secret.get("aad").asText(), unhex(secret.get("plaintext")),
                unhex(secret.get("nonce")), unhex(secret.get("record")), newRk, 1);
        JsonNode tombstone = f7.get("tombstones").get(0);
        addResealed(resealed, "tombstone", "tombstones", tombstone.get("aad").asText(), tombstone.get("json").asText().getBytes(UTF_8),
                unhex(tombstone.get("nonce")), unhex(tombstone.get("record")), newRk, 2);
        JsonNode attachment = f7.get("attachments").get(1);
        addResealed(resealed, "attachment header", "attachments", attachment.get("headerAad").asText(),
                attachment.get("header").asText().getBytes(UTF_8), unhex(attachment.get("headerNonce")),
                unhex(attachment.get("headerRecord")), newRk, 3);
        JsonNode chunk = attachment.get("chunks").get(0);
        addResealed(resealed, "chunk (streamed into a reused array)", "chunks", chunk.get("aad").asText(),
                unhex(attachment.get("content")), unhex(chunk.get("nonce")), unhex(chunk.get("record")), newRk, 4);
        for (JsonNode r : resealed) {
            assertArrayEquals(unhex(r.get("plaintext")), open(formerRk, r.get("aad").asText().getBytes(US_ASCII),
                    unhex(r.get("formerRecord"))), r.get("what").asText());
        }

        // tokens
        ArrayNode tokens = root.putArray("tokens");
        PasswordPolicy policy = new PasswordPolicy(24, classes(0b1111));
        Token formerToken = new Token(vaultKdf, formerSalt, bytes("token/former-seed", 32), policy);
        Token importedToken = new Token(importedKdf, importedSalt, bytes("token/imported-seed", 32), policy);
        Token newToken = new Token(vaultKdf, newSalt, bytes("token/new-seed", 32), policy);
        tokens.addObject().put("name", "a password generated before the re-key: same password from the keyring")
                .put("text", TokenCodec.encode(formerToken)).put("keyFrom", "keyring").put("password", password(formerDk, formerToken));
        tokens.addObject().put("name", "an imported token: its key is kept")
                .put("text", TokenCodec.encode(importedToken)).put("keyFrom", "keyring").put("password", password(importedKey, importedToken));
        tokens.addObject().put("name", "a password generated after the re-key: key DK'")
                .put("text", TokenCodec.encode(newToken)).put("keyFrom", "newDataKey").put("password", password(newDk, newToken));

        // an entry checked off the rotation list
        String doneJson = entry.get("json").asText()
                .replace("\"rev\":3,", "\"rev\":4,")
                .replace("\"updated\":\"2026-12-07T08:30:00Z\",\"ext\":{}",
                        "\"updated\":\"2027-02-03T09:15:00Z\",\"ext\":{\"rotationDone\":{\"at\":\"2027-02-03T09:15:00Z\"}}");
        assertTrue(doneJson.contains("rotationDone"), "the example entry changed");
        byte[] doneNonce = bytes("rotation-done/nonce", 32);
        root.putObject("rotationDone").put("entryId", entry.get("id").asText()).put("json", doneJson)
                .put("nonce", hex(doneNonce))
                .put("record", hex(seal(newRk, entry.get("id").asText().getBytes(US_ASCII), doneJson.getBytes(UTF_8), doneNonce)));
        return root;
    }

    private static void addResealed(ArrayNode out, String what, String table, String aad, byte[] plaintext, byte[] formerNonce,
                                    byte[] formerRecord, byte[] newRk, int i) {
        byte[] nonce = bytes("resealed/nonce/" + i, 32);
        byte[] aadBytes = aad.getBytes(US_ASCII);
        byte[] record = table.equals("chunks") ? sealChunk(newRk, aadBytes, plaintext, nonce) : seal(newRk, aadBytes, plaintext, nonce);
        out.addObject().put("what", what).put("table", table).put("aad", aad).put("plaintext", hex(plaintext))
                .put("formerNonce", hex(formerNonce)).put("formerRecord", hex(formerRecord))
                .put("newNonce", hex(nonce)).put("newRecord", hex(record));
    }
}
