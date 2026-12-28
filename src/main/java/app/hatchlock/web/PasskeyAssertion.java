package app.hatchlock.web;

import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.vault.ReEntry;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.function.Predicate;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The answer of a WebAuthn {@code get()} with the PRF extension, as the web app sends it: two fields of a secret
 * frame (docs/API.md, "Passkey assertion"):
 * <ol>
 *   <li>a frame of its own with the credential id, {@code authenticatorData} and {@code clientDataJSON};</li>
 *   <li>the PRF output, 32 bytes (the secret).</li>
 * </ol>
 * {@link #check} is the part of the WebAuthn verification that needs no public key: the type, the challenge (issued
 * by this server, used once), the origin, the RP ID, user presence and user verification. The signature is not
 * verified: the proof of possession is that the PRF output opens the slot (concept unlock-and-recovery 7.2). These
 * checks therefore catch a broken or careless browser, password manager or authenticator, above all one that skips
 * the user verification, not an attacker who already has a PRF output.
 */
final class PasskeyAssertion {

    /** The WebAuthn relying party id of every Hatchlock instance: the port is not part of it. */
    static final String RP_ID = "localhost";
    /** Fields of a frame that hold an assertion. */
    static final int FIELDS = 2;

    private static final int PRF_LENGTH = 32;
    private static final int MAX_CREDENTIAL_ID = 1023;
    /** rpIdHash (32), flags (1), signature counter (4); extension data may follow */
    private static final int MIN_AUTHENTICATOR_DATA = 37;
    private static final int USER_PRESENT = 0x01;
    private static final int USER_VERIFIED = 0x04;

    private static final byte[] RP_ID_HASH = sha256(RP_ID.getBytes(US_ASCII));
    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private PasskeyAssertion() {
    }

    /**
     * Reads and checks the assertion in the fields {@code index} and {@code index + 1}. The caller closes the PRF
     * output of the result.
     *
     * @param origin    the app's own origin, {@code http://localhost:<port>}
     * @param challenge takes the challenge that was answered; false if this server did not issue it, or it was
     *                  used or has expired
     */
    static ReEntry.Passkey read(SecretFrame frame, int index, String origin, Predicate<byte[]> challenge) {
        byte[] credentialId;
        try (SecretFrame parts = SecretFrame.parse(frame.field(index), 3)) {
            credentialId = parts.field(0).clone();
            check(parts.field(1), parts.field(2), origin, challenge);
        }
        if (credentialId.length == 0 || credentialId.length > MAX_CREDENTIAL_ID) {
            throw failed("malformed", "The credential id is empty or too long");
        }
        byte[] prf = frame.field(index + 1);
        if (prf.length != PRF_LENGTH) {
            throw new InvalidInputException(Code.PASSKEY_NO_PRF,
                    "This passkey provider does not support unlocking (it returned no PRF output)");
        }
        return new ReEntry.Passkey(credentialId, Secret.wrap(prf.clone()));
    }

    /**
     * @throws InvalidInputException {@code PASSKEY_CHECK_FAILED} with what failed; the challenge is used up as soon
     *                               as it could be read
     */
    static void check(byte[] authenticatorData, byte[] clientDataJson, String origin, Predicate<byte[]> challenge) {
        JsonNode client = clientData(clientDataJson);
        if (!challenge.test(challengeOf(client))) {
            throw failed("challenge", "The passkey answered a request that Hatchlock did not make, or an expired one");
        }
        if (!isText(client.get("type"), "webauthn.get")) {
            throw failed("type", "The passkey answered another kind of request");
        }
        if (!isText(client.get("origin"), origin)) {
            throw failed("origin", "The passkey was used on another page");
        }
        JsonNode crossOrigin = client.get("crossOrigin");
        if (crossOrigin != null && !(crossOrigin.isBoolean() && !crossOrigin.booleanValue()) || client.has("topOrigin")) {
            throw failed("crossOrigin", "The passkey was used inside another page");
        }
        if (authenticatorData.length < MIN_AUTHENTICATOR_DATA) {
            throw failed("malformed", "The answer of the passkey is malformed");
        }
        if (!MessageDigest.isEqual(RP_ID_HASH, Arrays.copyOf(authenticatorData, RP_ID_HASH.length))) {
            throw failed("rpId", "The passkey belongs to another website");
        }
        int flags = authenticatorData[RP_ID_HASH.length];
        if ((flags & USER_PRESENT) == 0) {
            throw failed("userPresence", "The passkey was used without a touch or confirmation");
        }
        if ((flags & USER_VERIFIED) == 0) {
            throw failed("userVerification", "The passkey was used without a fingerprint, face or PIN");
        }
    }

    private static JsonNode clientData(byte[] json) {
        try {
            JsonNode node = MAPPER.readTree(new String(json, UTF_8));
            if (node != null && node.isObject()) {
                return node;
            }
        } catch (JsonProcessingException e) {
            // malformed: below
        }
        throw failed("malformed", "The answer of the passkey is malformed");
    }

    /** The challenge as answered: base64url without padding (WebAuthn, 5.8.1); empty if it is anything else. */
    private static byte[] challengeOf(JsonNode client) {
        JsonNode value = client.get("challenge");
        if (value == null || !value.isTextual() || value.textValue().contains("=")) {
            return new byte[0];
        }
        try {
            return Base64.getUrlDecoder().decode(value.textValue());
        } catch (IllegalArgumentException e) {
            return new byte[0];
        }
    }

    private static boolean isText(JsonNode node, String expected) {
        return node != null && node.isTextual() && node.textValue().equals(expected);
    }

    private static InvalidInputException failed(String what, String message) {
        return new InvalidInputException(Code.PASSKEY_CHECK_FAILED, message, Map.of("what", what));
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing", e);
        }
    }
}
