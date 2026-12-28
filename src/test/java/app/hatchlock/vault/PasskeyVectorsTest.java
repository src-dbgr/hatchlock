package app.hatchlock.vault;

import app.hatchlock.TestAuthenticator;
import app.hatchlock.crypto.Secret;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Known-answer vectors of the passkey slot ({@code src/test/resources/vectors/passkey-vectors.json}; schema in the
 * README next to it): from the authenticator's secret and the PRF salt to the PRF output (WebAuthn Level 3, PRF
 * extension over CTAP2 {@code hmac-secret}), the slot key {@code SK_P}, the wrap and the meta record. The vault side
 * runs the production code. {@code check_passkey_vectors.py} recomputes everything independently. The section
 * {@code assertions} is checked by {@code PasskeyAssertionVectorsTest}. The file was written by {@link #write}
 * ({@code -Dhatchlock.writePasskeyVectors=<file>}) and is not written anew.
 */
class PasskeyVectorsTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final String ORIGIN = "http://localhost:53124";

    private static byte[] unhex(JsonNode node) {
        return HEX.parseHex(node.asText());
    }

    private static JsonNode vectors() throws Exception {
        try (InputStream in = PasskeyVectorsTest.class.getResourceAsStream("/vectors/passkey-vectors.json")) {
            assertNotNull(in);
            return MAPPER.readTree(in);
        }
    }

    /** What the authenticator computes: HMAC-SHA-256(CredRandom, SHA-256("WebAuthn PRF" || 0x00 || PRF salt)). */
    private static byte[] prf(byte[] credRandom, byte[] prfSalt) throws Exception {
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(credRandom, "HmacSHA256"));
        return hmac.doFinal(hmacSecretSalt(prfSalt));
    }

    private static byte[] hmacSecretSalt(byte[] prfSalt) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        sha256.update("WebAuthn PRF\0".getBytes(UTF_8));
        return sha256.digest(prfSalt);
    }

    @Test
    void everySlotVectorMatches() throws Exception {
        JsonNode slots = vectors().get("slots");
        assertEquals(3, slots.size());
        for (JsonNode vector : slots) {
            String name = vector.get("name").asText();
            assertEquals(slot(vector.get("inputs"), name), vector, name);
        }
    }

    @Test
    void theSlotOpensWithItsPrfOutputOnly() throws Exception {
        for (JsonNode vector : vectors().get("slots")) {
            byte[] id = unhex(vector.get("inputs").get("slotId"));
            byte[] aad = vector.get("aad").asText().getBytes(UTF_8);
            byte[] wrapped = unhex(vector.get("wrapped"));
            try (Secret sk = SlotKeys.passkey(id, unhex(vector.get("prfOutput")))) {
                assertArrayEquals(unhex(vector.get("inputs").get("dataKey")), RecordCipher.open(sk, aad, wrapped));
            }
            try (Secret sk = SlotKeys.passkey(id, unhex(vector.get("prfOutputWithoutUserVerification")))) {
                assertThrows(RecordCipher.InvalidRecordException.class, () -> RecordCipher.open(sk, aad, wrapped));
            }
            id[0] ^= 1;
            try (Secret sk = SlotKeys.passkey(id, unhex(vector.get("prfOutput")))) {
                assertThrows(RecordCipher.InvalidRecordException.class, () -> RecordCipher.open(sk, aad, wrapped), "another slot id");
            }
        }
    }

    /** Every output of one slot from its inputs, in the order of the file. */
    private static ObjectNode slot(JsonNode in, String name) throws Exception {
        byte[] prfSalt = unhex(in.get("prfSalt"));
        byte[] id = unhex(in.get("slotId"));
        byte[] output = prf(unhex(in.get("credRandomWithUserVerification")), prfSalt);
        byte[] outputWithout = prf(unhex(in.get("credRandomWithoutUserVerification")), prfSalt);
        assertNotEquals(HEX.formatHex(output), HEX.formatHex(outputWithout));
        byte[] params = new SlotParams.Passkey(unhex(in.get("credentialId")), prfSalt).encode();
        byte[] aad = Slot.aad(SlotKind.PASSKEY, id, params);
        byte[] metaJson = in.get("metaJson").asText().getBytes(UTF_8);
        assertArrayEquals(metaJson, SlotMeta.parse(metaJson).encode(), "as this version writes it");
        ObjectNode out = JsonNodeFactory.instance.objectNode().put("name", name);
        out.set("inputs", in);
        try (Secret sk = SlotKeys.passkey(id, output); Secret dk = Secret.wrap(unhex(in.get("dataKey")));
             Secret rk = SqliteVault.recordKeyOf(dk)) {
            return out.put("hmacSecretSalt", HEX.formatHex(hmacSecretSalt(prfSalt)))
                    .put("prfOutput", HEX.formatHex(output))
                    .put("prfOutputWithoutUserVerification", HEX.formatHex(outputWithout))
                    .put("params", HEX.formatHex(params))
                    .put("aad", new String(aad, UTF_8))
                    .put("slotKey", HEX.formatHex(sk.bytes()))
                    .put("wrapped", HEX.formatHex(RecordCipher.seal(sk, aad, dk.bytes(), unhex(in.get("wrapNonce")))))
                    .put("recordKey", HEX.formatHex(rk.bytes()))
                    .put("metaAad", new String(Slot.metaAad(id), UTF_8))
                    .put("meta", HEX.formatHex(RecordCipher.seal(rk, Slot.metaAad(id), metaJson, unhex(in.get("metaNonce")))));
        }
    }

    // ------------------------------------------------------------------ how the file was made

    @Test
    void write() throws Exception {
        String target = System.getProperty("hatchlock.writePasskeyVectors");
        if (target == null) {
            return;
        }
        ObjectNode root = JsonNodeFactory.instance.objectNode();
        root.put("about", "Known-answer vectors of the passkey slot (docs/vault-format-7.md, 4.4; docs/API.md, \"Passkey"
                + " assertion\"). Byte values are lower-case hex; JSON values are given as text. Written by PasskeyVectorsTest"
                + " (Java), recomputed by check_passkey_vectors.py (Python). Schema in README.md next to this file.");
        ArrayNode slots = root.putArray("slots");
        slots.add(slot(inputs("security key", 64, "{\"label\":\"YubiKey blue\",\"created\":\"2026-12-28T09:00:00Z\","
                + "\"transports\":[\"usb\",\"nfc\"]}"), "security key"));
        slots.add(slot(inputs("shortest credential id", 1, "{\"label\":\"\"}"), "shortest credential id"));
        slots.add(slot(inputs("longest credential id", 1023, "{\"label\":\"Zürich, Büro\",\"created\":\"2026-12-28T09:00:00.123456Z\","
                + "\"transports\":[\"internal\",\"hybrid\"]}"), "longest credential id"));

        byte[] challenge = Format6VectorsTest.bytes("passkey-vectors/challenge", 32);
        ObjectNode assertions = root.putObject("assertions").put("origin", ORIGIN).put("challenge", HEX.formatHex(challenge));
        ArrayNode cases = assertions.putArray("cases");
        byte[] good = TestAuthenticator.authenticatorData("localhost", 0x05);
        String client = new String(TestAuthenticator.clientData("webauthn.get", challenge, ORIGIN), UTF_8);
        add(cases, "good", good, client, null);
        add(cases, "backed up, with extension data", withExtensions(good), client, null);
        add(cases, "crossOrigin absent, an unknown key", good, client.replace("\"crossOrigin\":false", "\"later\":[1]"), null);
        add(cases, "no user verification", TestAuthenticator.authenticatorData("localhost", 0x01), client, "userVerification");
        add(cases, "no user presence", TestAuthenticator.authenticatorData("localhost", 0x04), client, "userPresence");
        add(cases, "another RP ID", TestAuthenticator.authenticatorData("example.com", 0x05), client, "rpId");
        add(cases, "authenticatorData too short", Arrays.copyOf(good, 36), client, "malformed");
        add(cases, "a creation", good, client.replace("webauthn.get", "webauthn.create"), "type");
        add(cases, "another challenge", good, client.replace(base64(challenge), base64(new byte[32])), "challenge");
        add(cases, "a padded challenge", good, client.replace(base64(challenge), base64(challenge) + "="), "challenge");
        add(cases, "another port", good, client.replace(ORIGIN, "http://localhost:53125"), "origin");
        add(cases, "an IP address", good, client.replace(ORIGIN, "http://127.0.0.1:53124"), "origin");
        add(cases, "https", good, client.replace(ORIGIN, "https://localhost:53124"), "origin");
        add(cases, "a trailing slash", good, client.replace(ORIGIN, ORIGIN + "/"), "origin");
        add(cases, "cross-origin", good, client.replace("\"crossOrigin\":false", "\"crossOrigin\":true"), "crossOrigin");
        add(cases, "a top origin", good, client.replace("}", ",\"topOrigin\":\"" + ORIGIN + "\"}"), "crossOrigin");
        add(cases, "a key twice", good, client.replace("}", ",\"type\":\"webauthn.get\"}"), "malformed");
        add(cases, "not an object", good, "[]", "malformed");
        Files.writeString(Path.of(target), MAPPER.writeValueAsString(root) + "\n");
    }

    private static ObjectNode inputs(String label, int credentialIdLength, String metaJson) {
        ObjectNode in = JsonNodeFactory.instance.objectNode();
        String prefix = "passkey-vectors/" + label + "/";
        for (String key : new String[] {"credRandomWithUserVerification", "credRandomWithoutUserVerification", "prfSalt",
                "wrapNonce", "metaNonce"}) {
            in.put(key, HEX.formatHex(Format6VectorsTest.bytes(prefix + key, 32)));
        }
        return in.put("credentialId", HEX.formatHex(Format6VectorsTest.bytes(prefix + "credentialId", credentialIdLength)))
                .put("slotId", HEX.formatHex(Format6VectorsTest.bytes(prefix + "slotId", Slot.ID_LENGTH)))
                .put("dataKey", HEX.formatHex(Format6VectorsTest.bytes(prefix + "dataKey", 64)))
                .put("metaJson", metaJson);
    }

    private static byte[] withExtensions(byte[] authenticatorData) {
        byte[] longer = Arrays.copyOf(authenticatorData, 60); // the server does not read the extension data
        longer[32] |= (byte) 0x98; // BE, BS, ED
        return longer;
    }

    private static String base64(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static void add(ArrayNode cases, String name, byte[] authenticatorData, String clientData, String failed) {
        cases.addObject().put("name", name).put("authenticatorData", HEX.formatHex(authenticatorData))
                .put("clientDataJSON", clientData).put("fails", failed);
    }
}
