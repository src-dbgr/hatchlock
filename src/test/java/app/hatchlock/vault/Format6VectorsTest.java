package app.hatchlock.vault;

import app.hatchlock.crypto.Argon2idKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Language-neutral known-answer vectors of everything vault format 6 adds
 * ({@code src/test/resources/vectors/format6-vectors.json}; docs/vault-format-6.md, section 16):
 * Argon2id with the program's associated data and NFC, slot parameter encodings, associated
 * data, the slot keys of every kind, the recovery code (text, checksum, typed forms with aliases,
 * typos and the group they are in) and a whole recovery slot key from its code, the record key,
 * the record encryption, the state record and the manifest. This test recomputes every output from the inputs in the file; the file was
 * written by {@link #write} and is recomputed independently (except Argon2id) by
 * {@code src/test/resources/vectors/check_format6_vectors.py}. A second implementation must
 * produce exactly these values.
 * <p>
 * To write the file anew (only while format 6 is unreleased): {@code mvn test
 * -Dtest=Format6VectorsTest -Dhatchlock.writeVectors=<path of the json file>}.
 */
class Format6VectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /** Deterministic test bytes: SHA-512 of "label/counter" chained, as in the fixture scripts. */
    static byte[] bytes(String label, int length) {
        try {
            ByteBuffer out = ByteBuffer.allocate(length + 64);
            for (int counter = 0; out.position() < length; counter++) {
                out.put(MessageDigest.getInstance("SHA-512").digest((label + "/" + counter).getBytes(UTF_8)));
            }
            return java.util.Arrays.copyOf(out.array(), length);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] filled(byte value) {
        byte[] bytes = new byte[32];
        java.util.Arrays.fill(bytes, value);
        return bytes;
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

    private static ObjectNode kdfNode(KdfParameters kdf) {
        return JsonNodeFactory.instance.objectNode().put("m", kdf.memoryKiB()).put("t", kdf.iterations()).put("p", kdf.parallelism());
    }

    // ------------------------------------------------------------------ the constructions, from inputs

    private static byte[] argon2id(String passphrase, byte[] salt, KdfParameters kdf) {
        try (Secret input = Secret.fromPassphrase(passphrase.toCharArray());
             Secret output = new Argon2idKdf().deriveKey(input, salt, kdf)) {
            return output.bytes().clone();
        }
    }

    private static byte[] params(JsonNode vector) {
        JsonNode f = vector.get("fields");
        return switch (vector.get("kind").asInt()) {
            case 1 -> new SlotParams.Master(unhex(f.get("kekSalt")), kdf(f), f.get("keyFileId").isNull() ? null
                    : unhex(f.get("keyFileId"))).encode();
            case 2 -> new SlotParams.Passkey(unhex(f.get("credentialId")), unhex(f.get("prfSalt"))).encode();
            case 3 -> new SlotParams.Recovery(unhex(f.get("salt")), kdf(f), f.get("sequence").asLong()).encode();
            case 4 -> new SlotParams.Device(f.get("platform").asInt()).encode();
            default -> throw new AssertionError();
        };
    }

    private static byte[] masterKey(byte[] kek, byte[] keyFileKey) {
        try (Secret k = Secret.wrap(kek.clone());
             KeyFile keyFile = keyFileKey == null ? null : keyFileOf(keyFileKey);
             Secret sk = SlotKeys.master(k, keyFile)) {
            return sk.bytes().clone();
        }
    }

    /** A key file from its 32 raw bytes, through its text form. */
    static KeyFile keyFileOf(byte[] key) {
        byte[] checksum;
        try {
            checksum = java.util.Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(key), 4);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        String text = KeyFile.PREFIX + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(ByteBuffer.allocate(36).put(key).put(checksum).array());
        return KeyFile.parse(text.getBytes(US_ASCII));
    }

    private static byte[] seal(byte[] key, byte[] aad, byte[] plaintext, byte[] nonce) {
        try (Secret k = Secret.wrap(key.clone())) {
            return RecordCipher.seal(k, aad, plaintext, nonce);
        }
    }

    private static Slot slot(JsonNode node) {
        return new Slot(unhex(node.get("id")), node.get("kind").asInt(), unhex(node.get("params")), unhex(node.get("wrapped")),
                unhex(node.get("meta")));
    }

    private static Map<String, byte[]> records(JsonNode node) {
        Map<String, byte[]> records = new LinkedHashMap<>();
        node.fields().forEachRemaining(field -> records.put(field.getKey(), unhex(field.getValue())));
        return records;
    }

    private static byte[] manifest(JsonNode v) {
        List<Slot> slots = new ArrayList<>();
        v.get("slots").forEach(node -> slots.add(slot(node)));
        Manifest manifest = Manifest.ofSlots(v.get("generation").asLong(),
                Manifest.tokenHeaderDigest(unhex(v.get("tokenSalt")), kdf(v.get("tokenKdf"))), unhex(v.get("keyring")),
                unhex(v.get("state")), slots, records(v.get("entries")), records(v.get("secrets")));
        return manifest.encode();
    }

    // ------------------------------------------------------------------ check

    private static JsonNode vectors() throws Exception {
        try (InputStream in = Format6VectorsTest.class.getResourceAsStream("/vectors/format6-vectors.json")) {
            assertNotNull(in, "src/test/resources/vectors/format6-vectors.json");
            return new ObjectMapper().readTree(in);
        }
    }

    @Test
    void everyVectorMatches() throws Exception {
        String target = System.getProperty("hatchlock.writeVectors");
        if (target != null && !target.isBlank()) {
            Files.writeString(Path.of(target), MAPPER.writeValueAsString(write()) + "\n", UTF_8);
        }
        JsonNode all = vectors();
        int checked = 0;
        for (JsonNode v : all.get("argon2id")) {
            assertArrayEquals(unhex(v.get("output")), argon2id(v.get("passphrase").asText(), unhex(v.get("salt")), kdf(v)),
                    v.toString());
            try (Secret nfc = Secret.fromPassphrase(v.get("passphrase").asText().toCharArray())) {
                assertArrayEquals(unhex(v.get("passphraseUtf8")), nfc.bytes(), "P is NFC, then UTF-8");
            }
            checked++;
        }
        for (JsonNode v : all.get("slotParams")) {
            assertEquals(v.get("params").asText(), hex(params(v)), v.toString());
            assertTrue(SlotParams.decode(v.get("kind").asInt(), unhex(v.get("params"))).isPresent());
            checked++;
        }
        for (JsonNode v : all.get("aad")) {
            SlotKind kind = SlotKind.of(v.get("kind").asInt()).orElseThrow();
            assertEquals(v.get("aad").asText(), new String(Slot.aad(kind, unhex(v.get("id")), unhex(v.get("params"))), US_ASCII));
            assertEquals(v.get("metaAad").asText(), new String(Slot.metaAad(unhex(v.get("id"))), US_ASCII));
            checked++;
        }
        for (JsonNode v : all.get("masterKey")) {
            byte[] keyFile = v.get("keyFile").isNull() ? null : unhex(v.get("keyFile"));
            assertEquals(v.get("sk").asText(), hex(masterKey(unhex(v.get("kek")), keyFile)), v.toString());
            if (keyFile != null) {
                try (KeyFile file = keyFileOf(keyFile)) {
                    assertEquals(v.get("keyFileId").asText(), hex(file.id()));
                    assertEquals(v.get("keyFileText").asText(), new String(file.encode(), US_ASCII).strip());
                }
            }
            checked++;
        }
        for (JsonNode v : all.get("passkeyKey")) {
            try (Secret sk = SlotKeys.passkey(unhex(v.get("slotId")), unhex(v.get("prf")))) {
                assertEquals(v.get("sk").asText(), hex(sk.bytes()));
            }
            checked++;
        }
        for (JsonNode v : all.get("recoveryKey")) {
            try (Secret stretched = Secret.wrap(unhex(v.get("stretched"))); Secret sk = SlotKeys.recovery(stretched)) {
                assertEquals(v.get("sk").asText(), hex(sk.bytes()));
            }
            checked++;
        }
        for (JsonNode v : all.get("recoveryCode")) {
            byte[] secret = unhex(v.get("secret"));
            assertEquals(v.get("check").asInt(), RecoveryCode.check(secret), v.toString());
            try (RecoveryCode code = RecoveryCode.ofSecret(secret)) {
                assertEquals(v.get("text").asText(), new String(code.text()));
            }
            for (JsonNode typed : v.get("typed")) {
                try (RecoveryCode code = RecoveryCode.parse(typed.asText().toCharArray())) {
                    assertArrayEquals(secret, code.secret(), typed.asText());
                }
            }
            checked++;
        }
        for (JsonNode v : all.get("recoveryCodeInvalid")) {
            InvalidRecoveryCodeException e = assertThrows(InvalidRecoveryCodeException.class,
                    () -> RecoveryCode.parse(v.get("typed").asText().toCharArray()), v.toString());
            assertEquals(v.get("problem").asText(), e.problem().name(), v.toString());
            assertEquals(v.get("group").isNull() ? java.util.OptionalInt.empty() : java.util.OptionalInt.of(v.get("group").asInt()),
                    e.group(), v.toString());
            checked++;
        }
        for (JsonNode v : all.get("recoverySlot")) {
            SlotParams.Recovery params = new SlotParams.Recovery(unhex(v.get("salt")), kdf(v), v.get("sequence").asLong());
            assertEquals(v.get("params").asText(), hex(params.encode()));
            try (RecoveryCode code = RecoveryCode.parse(v.get("text").asText().toCharArray())) {
                assertArrayEquals(unhex(v.get("secret")), code.secret());
            }
            try (Secret input = Secret.wrap(unhex(v.get("secret")));
                 Secret stretched = new Argon2idKdf().deriveKey(input, params.salt(), params.kdf())) {
                assertEquals(v.get("stretched").asText(), hex(stretched.bytes()), "Argon2id of the 32 raw bytes");
            }
            try (Secret sk = SlotKeys.recovery(new Argon2idKdf(), unhex(v.get("secret")), params)) {
                assertEquals(v.get("sk").asText(), hex(sk.bytes()));
            }
            checked++;
        }
        for (JsonNode v : all.get("deviceKey")) {
            try (Secret sk = SlotKeys.device(unhex(v.get("slotId")), unhex(v.get("deviceKey")))) {
                assertEquals(v.get("sk").asText(), hex(sk.bytes()));
            }
            checked++;
        }
        for (JsonNode v : all.get("recordKey")) {
            try (Secret dk = Secret.wrap(unhex(v.get("dk"))); Secret rk = SqliteVault.recordKeyOf(dk)) {
                assertEquals(v.get("rk").asText(), hex(rk.bytes()));
            }
            checked++;
        }
        for (JsonNode v : all.get("record")) {
            byte[] record = seal(unhex(v.get("key")), v.get("aad").asText().getBytes(US_ASCII), unhex(v.get("plaintext")),
                    unhex(v.get("nonce")));
            assertEquals(v.get("record").asText(), hex(record), v.get("what").asText());
            try (Secret key = Secret.wrap(unhex(v.get("key")))) {
                assertArrayEquals(unhex(v.get("plaintext")), RecordCipher.open(key, v.get("aad").asText().getBytes(US_ASCII), record));
            }
            checked++;
        }
        for (JsonNode v : all.get("state")) {
            VaultState state = VaultState.parse(v.get("json").asText().getBytes(UTF_8));
            assertEquals(v.get("unknownKeys").size(), state.unknownKeys().size());
            checked++;
        }
        for (JsonNode v : all.get("state")) {
            String rewritten = new String(VaultState.parse(v.get("json").asText().getBytes(UTF_8))
                    .recoveryCodeDue(java.time.Instant.parse("2027-01-01T00:00:00Z")).encode(), UTF_8);
            assertEquals(v.get("rewritten").asText(), rewritten);
            assertTrue(rewritten.contains("\"zFuture\":{\"kept\":true}"), rewritten);
            checked++;
        }
        for (JsonNode v : all.get("negative")) {
            try (Secret key = Secret.wrap(unhex(v.get("key")))) {
                assertThrows(RecordCipher.InvalidRecordException.class,
                        () -> RecordCipher.open(key, v.get("aad").asText().getBytes(US_ASCII), unhex(v.get("record"))),
                        v.get("what").asText());
            }
            checked++;
        }
        for (JsonNode v : all.get("manifest")) {
            assertEquals(v.get("plaintext").asText(), hex(manifest(v)));
            byte[] sealed = seal(unhex(v.get("rk")), Manifest.AAD, manifest(v), unhex(v.get("nonce")));
            assertEquals(v.get("record").asText(), hex(sealed));
            checked++;
        }
        assertTrue(checked >= 35, "every group has vectors: " + checked);
    }

    // ------------------------------------------------------------------ write

    /** The vectors, computed from fixed inputs with this implementation. */
    static ObjectNode write() {
        JsonNodeFactory f = JsonNodeFactory.instance;
        ObjectNode root = f.objectNode();
        root.put("about", "Known-answer vectors of vault format 6 (docs/vault-format-6.md). All byte values are"
                + " lower-case hex; text values are given as they are. Written by Format6VectorsTest (Java), recomputed by"
                + " check_format6_vectors.py (Python, all but Argon2id).");

        ArrayNode argon = root.putArray("argon2id");
        KdfParameters minimum = KdfParameters.MINIMUM;
        for (String[] input : new String[][] {{"fixture master passphrase", "kek salt 1"},
                {"Café au lait sous la pluie", "kek salt 2"}}) { // decomposed: NFC is applied first
            byte[] salt = bytes(input[1], 32);
            ObjectNode v = argon.addObject().put("passphrase", input[0]);
            try (Secret nfc = Secret.fromPassphrase(input[0].toCharArray())) {
                v.put("passphraseUtf8", hex(nfc.bytes()));
            }
            v.put("x", "seed-perm-pw-mgr/v1/argon2id").put("salt", hex(salt)).setAll(kdfNode(minimum));
            v.put("output", hex(argon2id(input[0], salt, minimum)));
        }

        ArrayNode params = root.putArray("slotParams");
        ObjectNode m0 = params.addObject().put("kind", 1);
        m0.putObject("fields").put("kekSalt", hex(bytes("kek salt 1", 32))).put("keyFileId", (String) null)
                .setAll(kdfNode(KdfParameters.DEFAULT));
        ObjectNode m1 = params.addObject().put("kind", 1);
        m1.putObject("fields").put("kekSalt", hex(bytes("kek salt 2", 32))).put("keyFileId", hex(bytes("key file id", 8)))
                .setAll(kdfNode(minimum));
        ObjectNode p = params.addObject().put("kind", 2);
        p.putObject("fields").put("credentialId", hex(bytes("credential id", 64))).put("prfSalt", hex(bytes("prf salt", 32)));
        ObjectNode r = params.addObject().put("kind", 3);
        r.putObject("fields").put("salt", hex(bytes("recovery salt", 32))).put("sequence", 3).setAll(kdfNode(KdfParameters.DEFAULT));
        ObjectNode d = params.addObject().put("kind", 4);
        d.putObject("fields").put("platform", 2);
        params.forEach(v -> ((ObjectNode) v).put("params", hex(params(v))));

        ArrayNode aad = root.putArray("aad");
        int n = 0;
        for (JsonNode v : params) {
            byte[] id = bytes("slot id " + n++, 16);
            SlotKind kind = SlotKind.of(v.get("kind").asInt()).orElseThrow();
            aad.addObject().put("kind", kind.code()).put("id", hex(id)).put("params", v.get("params").asText())
                    .put("aad", new String(Slot.aad(kind, id, unhex(v.get("params"))), US_ASCII))
                    .put("metaAad", new String(Slot.metaAad(id), US_ASCII));
        }

        ArrayNode masterKeys = root.putArray("masterKey");
        byte[] kek = argon2id("fixture master passphrase", bytes("kek salt 1", 32), minimum);
        masterKeys.addObject().put("kek", hex(kek)).put("keyFile", (String) null).put("sk", hex(masterKey(kek, null)));
        byte[] keyFileKey = bytes("key file", 32);
        try (KeyFile keyFile = keyFileOf(keyFileKey)) {
            masterKeys.addObject().put("kek", hex(kek)).put("keyFile", hex(keyFileKey))
                    .put("keyFileText", new String(keyFile.encode(), US_ASCII).strip()).put("keyFileId", hex(keyFile.id()))
                    .put("sk", hex(masterKey(kek, keyFileKey)));
        }
        byte[] slotId = bytes("slot id 2", 16);
        try (Secret sk = SlotKeys.passkey(slotId, bytes("prf output", 32))) {
            root.putArray("passkeyKey").addObject().put("slotId", hex(slotId)).put("prf", hex(bytes("prf output", 32)))
                    .put("sk", hex(sk.bytes()));
        }
        try (Secret stretched = Secret.wrap(bytes("argon2id of a recovery secret", 64)); Secret sk = SlotKeys.recovery(stretched)) {
            root.putArray("recoveryKey").addObject().put("stretched", hex(bytes("argon2id of a recovery secret", 64)))
                    .put("sk", hex(sk.bytes()));
        }
        // the recovery code (concept 3.3): secret, its 19-bit check, the canonical text, and typed forms
        ArrayNode codes = root.putArray("recoveryCode");
        byte[][] secrets = {bytes("recovery secret 1", 32), bytes("recovery secret 2", 32), new byte[32], filled((byte) 0xFF)};
        for (byte[] secret : secrets) {
            String text;
            try (RecoveryCode code = RecoveryCode.ofSecret(secret)) {
                text = new String(code.text());
            }
            String digits = text.substring(RecoveryCode.PREFIX.length()).replace("-", "");
            ObjectNode v = codes.addObject().put("secret", hex(secret)).put("check", RecoveryCode.check(secret)).put("text", text);
            ArrayNode typed = v.putArray("typed");
            typed.add(text).add(digits).add(digits.toLowerCase()).add("SPMR1:" + text.substring(6).replace('-', ' '))
                    .add(digits.replace('0', 'O').replace('1', 'I')).add(digits.replace('1', 'l').replace('0', 'o'))
                    .add("\t" + text.substring(6).replace("-", "\r\n") + "\n"); // tab, CR and LF are the only white space
        }
        ArrayNode invalid = root.putArray("recoveryCodeInvalid");
        String first;
        try (RecoveryCode code = RecoveryCode.ofSecret(secrets[0])) {
            first = new String(code.characters());
        }
        invalid.addObject().put("typed", first.substring(1)).put("problem", "LENGTH").putNull("group");
        invalid.addObject().put("typed", first.substring(0, 12) + "U" + first.substring(13)).put("problem", "CHARACTER").put("group", 3);
        // a no-break space is not white space in a recovery code (only space, tab, CR, LF): every reader refuses it
        invalid.addObject().put("typed", first.substring(0, 5) + "\u00A0" + first.substring(5)).put("problem", "CHARACTER").put("group", 2);
        // single substitutions: the group of the typo (all candidates that pass lie in it)
        for (int position : new int[] {0, 17, 54}) {
            char[] typo = first.toCharArray();
            typo[position] = RecoveryCode.ALPHABET.charAt((RecoveryCode.ALPHABET.indexOf(typo[position]) + 7) % 32);
            ObjectNode v = invalid.addObject().put("typed", new String(typo)).put("problem", "CHECKSUM");
            java.util.OptionalInt group = ((InvalidRecoveryCodeException) assertThrows(InvalidRecoveryCodeException.class,
                    () -> RecoveryCode.parse(typo))).group();
            if (group.isPresent()) {
                v.put("group", group.getAsInt());
            } else {
                v.putNull("group");
            }
        }
        // a recovery slot: SK_R from the secret through Argon2id (minimum parameters) and HKDF
        byte[] recoverySalt = bytes("recovery salt", 32);
        SlotParams.Recovery recoveryParams = new SlotParams.Recovery(recoverySalt, minimum, 1);
        ObjectNode recoverySlot = root.putArray("recoverySlot").addObject().put("secret", hex(secrets[0]))
                .put("text", codes.get(0).get("text").asText()).put("salt", hex(recoverySalt)).put("sequence", 1);
        recoverySlot.setAll(kdfNode(minimum));
        recoverySlot.put("params", hex(recoveryParams.encode()));
        try (Secret input = Secret.wrap(secrets[0].clone());
             Secret stretched = new Argon2idKdf().deriveKey(input, recoverySalt, minimum);
             Secret sk = SlotKeys.recovery(stretched)) {
            recoverySlot.put("stretched", hex(stretched.bytes())).put("sk", hex(sk.bytes()));
        }
        byte[] deviceSlot = bytes("slot id 4", 16);
        try (Secret sk = SlotKeys.device(deviceSlot, bytes("device key", 32))) {
            root.putArray("deviceKey").addObject().put("slotId", hex(deviceSlot)).put("deviceKey", hex(bytes("device key", 32)))
                    .put("sk", hex(sk.bytes()));
        }
        byte[] dk = bytes("data key", 64);
        byte[] rk;
        try (Secret dkSecret = Secret.wrap(dk.clone()); Secret rkSecret = SqliteVault.recordKeyOf(dkSecret)) {
            rk = rkSecret.bytes().clone();
        }
        root.putArray("recordKey").addObject().put("dk", hex(dk)).put("rk", hex(rk));

        // records: the master slot's wrap, its meta, the state record, an entry
        ArrayNode records = root.putArray("record");
        byte[] masterId = bytes("slot id 0", 16);
        byte[] masterParams = unhex(params.get(0).get("params"));
        String masterAad = new String(Slot.aad(SlotKind.MASTER, masterId, masterParams), US_ASCII);
        byte[] wrapped = seal(masterKey(kek, null), masterAad.getBytes(US_ASCII), dk, bytes("nonce wrap", 32));
        records.addObject().put("what", "master slot wrap: seal(SK_M, aad, DK)").put("key", hex(masterKey(kek, null)))
                .put("aad", masterAad).put("nonce", hex(bytes("nonce wrap", 32))).put("plaintext", hex(dk)).put("record", hex(wrapped));
        byte[] metaJson = "{\"label\":\"\",\"created\":\"2026-12-06T10:00:00Z\"}".getBytes(UTF_8);
        byte[] meta = seal(rk, Slot.metaAad(masterId), metaJson, bytes("nonce meta", 32));
        records.addObject().put("what", "slot meta: seal(RK, \"vault-slot-meta/\" || hex(id), JSON)").put("key", hex(rk))
                .put("aad", new String(Slot.metaAad(masterId), US_ASCII)).put("nonce", hex(bytes("nonce meta", 32)))
                .put("plaintext", hex(metaJson)).put("record", hex(meta));
        String stateText = "{\"migratedFrom\":5,\"migratedAt\":\"2026-12-06T10:00:00Z\",\"recoveryCode\":{\"requiredSince\":"
                + "\"2026-12-06T10:00:00Z\"},\"preUpdateBackups\":[{\"file\":\"/home/me/.hatchlock/backups/vault-before-"
                + "format-6-g7-0a1b2c3d.db\",\"fromFormat\":5,\"created\":\"2026-12-06T10:00:00Z\"}],\"zFuture\":{\"kept\":true}}";
        byte[] stateRecord = seal(rk, VaultState.AAD, stateText.getBytes(UTF_8), bytes("nonce state", 32));
        records.addObject().put("what", "state record: seal(RK, \"vault-state\", JSON)").put("key", hex(rk))
                .put("aad", "vault-state").put("nonce", hex(bytes("nonce state", 32)))
                .put("plaintext", hex(stateText.getBytes(UTF_8))).put("record", hex(stateRecord));
        String entryId = "0b0e7a5c-6f1e-4a8e-9c1b-3f6d2b8e4a11";
        byte[] entryJson = ("{\"site\":\"github.com\",\"url\":\"\",\"username\":\"octo\",\"notes\":\"\",\"token\":null,"
                + "\"secret\":\"5f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b\",\"history\":[],\"created\":\"2026-12-06T10:00:00Z\","
                + "\"updated\":\"2026-12-06T10:00:00Z\"}").getBytes(UTF_8);
        byte[] entry = seal(rk, entryId.getBytes(US_ASCII), entryJson, bytes("nonce entry", 32));
        records.addObject().put("what", "entry: seal(RK, entry id, JSON)").put("key", hex(rk)).put("aad", entryId)
                .put("nonce", hex(bytes("nonce entry", 32))).put("plaintext", hex(entryJson)).put("record", hex(entry));
        String secretId = "5f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
        String secretAad = entryId + "/secret/" + secretId;
        byte[] secret = seal(rk, secretAad.getBytes(US_ASCII), "a stored Pässword".getBytes(UTF_8), bytes("nonce secret", 32));
        records.addObject().put("what", "secret: seal(RK, entry id || \"/secret/\" || secret id, UTF-8)").put("key", hex(rk))
                .put("aad", secretAad).put("nonce", hex(bytes("nonce secret", 32)))
                .put("plaintext", hex("a stored Pässword".getBytes(UTF_8))).put("record", hex(secret));
        byte[] keyring = seal(rk, Keyring.AAD, new byte[0], bytes("nonce keyring", 32));
        records.addObject().put("what", "empty keyring: seal(RK, \"vault-keyring\", empty)").put("key", hex(rk))
                .put("aad", "vault-keyring").put("nonce", hex(bytes("nonce keyring", 32))).put("plaintext", "")
                .put("record", hex(keyring));

        ObjectNode state = root.putArray("state").addObject().put("json", stateText);
        state.putArray("unknownKeys").add("zFuture");
        // rewritten by this version (the recovery code due from another time): the unknown key stays byte for byte
        state.put("rewrittenWith", "recoveryCodeDue 2027-01-01T00:00:00Z").put("rewritten", new String(VaultState
                .parse(stateText.getBytes(UTF_8)).recoveryCodeDue(java.time.Instant.parse("2027-01-01T00:00:00Z")).encode(), UTF_8));

        // negative vectors: the master slot's wrap with one byte of the parameters changed (the aad then
        // names another hash) and with one byte of the record changed: both must fail the tag
        ArrayNode negative = root.putArray("negative");
        byte[] flippedParams = masterParams.clone();
        flippedParams[1] ^= 1;
        negative.addObject().put("what", "params byte 1 flipped: another aad").put("key", hex(masterKey(kek, null)))
                .put("aad", new String(Slot.aad(SlotKind.MASTER, masterId, flippedParams), US_ASCII)).put("record", hex(wrapped));
        byte[] flippedRecord = wrapped.clone();
        flippedRecord[40] ^= 1;
        negative.addObject().put("what", "ciphertext byte flipped").put("key", hex(masterKey(kek, null)))
                .put("aad", masterAad).put("record", hex(flippedRecord));
        negative.addObject().put("what", "the wrap under a key file it was not sealed with").put("key", hex(masterKey(kek, keyFileKey)))
                .put("aad", masterAad).put("record", hex(wrapped));

        ObjectNode manifest = root.putArray("manifest").addObject();
        manifest.put("generation", 8).put("tokenSalt", hex(bytes("token salt", 32)));
        manifest.set("tokenKdf", kdfNode(KdfParameters.DEFAULT));
        manifest.put("keyring", hex(keyring)).put("state", hex(stateRecord));
        ArrayNode slots = manifest.putArray("slots");
        slots.addObject().put("id", hex(masterId)).put("kind", 1).put("params", hex(masterParams)).put("wrapped", hex(wrapped))
                .put("meta", hex(meta));
        byte[] deviceParams = unhex(params.get(4).get("params"));
        slots.addObject().put("id", hex(deviceSlot)).put("kind", 4).put("params", hex(deviceParams))
                .put("wrapped", hex(bytes("a device wrap", 161))).put("meta", hex(bytes("a device meta", 130)));
        slots.addObject().put("id", hex(bytes("a slot of kind 9", 16))).put("kind", 9).put("params", hex(bytes("kind 9 params", 5)))
                .put("wrapped", hex(bytes("kind 9 wrap", 40))).put("meta", hex(bytes("kind 9 meta", 40)));
        manifest.putObject("entries").put(entryId, hex(entry));
        manifest.putObject("secrets").put(secretId, hex(secret));
        manifest.put("plaintext", hex(manifest(manifest)));
        manifest.put("rk", hex(rk)).put("nonce", hex(bytes("nonce manifest", 32)));
        manifest.put("record", hex(seal(rk, Manifest.AAD, manifest(manifest), bytes("nonce manifest", 32))));
        return root;
    }
}
