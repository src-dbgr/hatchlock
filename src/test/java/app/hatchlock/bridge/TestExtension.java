package app.hatchlock.bridge;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The extension's side of the protocol for tests, written independently of the app's code: JCE's HMAC, HKDF by
 * hand (RFC 5869) and JCE's AES-GCM, as WebCrypto would do it.
 */
public final class TestExtension {

    static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    final BridgeService service;
    final BridgeService.Connection connection;
    public String pairingId;
    byte[] pairingKey;
    byte[] sessionKey;
    long sent;
    long received;

    public TestExtension(BridgeService service, String caller) {
        this.service = service;
        this.connection = service.connect(new Caller(caller));
    }

    /** Sends raw bytes; returns the raw answer. */
    byte[] raw(byte[] message) {
        return service.handle(connection, message);
    }

    /** Sends a message in clear; returns the answer in clear. */
    JsonNode clear(String json) {
        try {
            return JSON.readTree(raw(json.getBytes(UTF_8)));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    public static String error(JsonNode answer) {
        return answer.path("type").asText().equals("error") ? answer.path("error").asText() : null;
    }

    /** pair.begin, then pair.confirm with the code the app shows; keeps the pairing. */
    public void pair(String browser, String label) {
        JsonNode begun = clear("{\"type\":\"pair.begin\",\"browser\":\"" + browser + "\",\"label\":" + quote(label) + "}");
        assertEquals("pair.pending", begun.path("type").asText(), begun.toString());
        String code = String.valueOf(service.uiState().pairing().code());
        JsonNode paired = clear("{\"type\":\"pair.confirm\",\"code\":\"" + code + "\"}");
        assertEquals("paired", paired.path("type").asText(), paired.toString());
        pairingId = paired.path("pairingId").asText();
        pairingKey = Base64.getDecoder().decode(paired.path("key").asText());
        assertEquals(32, pairingKey.length);
    }

    static String quote(String text) {
        try {
            return JSON.writeValueAsString(text);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    /** hello; verifies the app's MAC and derives the session key. Returns the answer (an error answer as it is). */
    public JsonNode hello(String instance) {
        byte[] ne = new byte[32];
        RANDOM.nextBytes(ne);
        JsonNode answer = clear("{\"type\":\"hello\",\"pairingId\":\"" + pairingId + "\",\"instance\":\"" + instance
                + "\",\"nonce\":\"" + Base64.getEncoder().encodeToString(ne) + "\"}");
        if (error(answer) != null) {
            return answer;
        }
        byte[] na = Base64.getDecoder().decode(answer.path("nonce").asText());
        byte[] mac = Base64.getDecoder().decode(answer.path("mac").asText());
        String caller = connection.caller().value();
        byte[] salt = concat(ne, na);
        byte[] kh = hkdf(pairingKey, salt, info("hatchlock/bridge/v1/hello", instance, caller));
        byte[] expected = hmac(kh, concat("hello".getBytes(US_ASCII), new byte[]{0}, instance.getBytes(US_ASCII),
                new byte[]{0}, caller.getBytes(US_ASCII), new byte[]{0}, pairingId.getBytes(US_ASCII), ne, na));
        assertTrue(MessageDigest.isEqual(expected, mac), "the app proves that it holds the pairing");
        sessionKey = hkdf(pairingKey, salt, info("hatchlock/bridge/v1/session", instance, caller));
        sent = 0;
        received = 0;
        return answer;
    }

    static byte[] info(String label, String instance, String caller) {
        return concat(label.getBytes(US_ASCII), new byte[]{0}, instance.getBytes(US_ASCII), new byte[]{0},
                caller.getBytes(US_ASCII));
    }

    /** RFC 5869 with HMAC-SHA-256, 32 bytes of output. */
    static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info) {
        byte[] prk = hmac(salt, ikm);
        return Arrays.copyOf(hmac(prk, concat(info, new byte[]{1})), 32);
    }

    static byte[] hmac(byte[] key, byte[] message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(message);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    static byte[] nonce(int direction, long sequence) {
        byte[] nonce = new byte[12];
        nonce[0] = (byte) direction;
        for (int i = 11; i >= 1; i--) {
            nonce[i] = (byte) sequence;
            sequence >>>= 8;
        }
        return nonce;
    }

    static byte[] gcm(int mode, byte[] key, byte[] nonce, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            return cipher.doFinal(input);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    /** A sealed message for sequence {@code s}, under {@code key}. */
    byte[] envelope(byte[] key, long s, String plaintext) {
        byte[] sealed = gcm(Cipher.ENCRYPT_MODE, key, nonce(1, s), plaintext.getBytes(UTF_8));
        return ("{\"s\":" + s + ",\"c\":\"" + Base64.getEncoder().encodeToString(sealed) + "\"}").getBytes(US_ASCII);
    }

    /** The next sealed message of this session. */
    byte[] next(String plaintext) {
        return envelope(sessionKey, ++sent, plaintext);
    }

    /** An answer: a clear error, a sealed JSON answer (parsed) or a sealed secret frame (field 2 as text). */
    public record Answer(JsonNode json, String what, byte[] secret, byte[] raw) {
        public String error() {
            return json == null ? null : TestExtension.error(json);
        }
    }

    Answer read(byte[] raw) {
        try {
            JsonNode outer = JSON.readTree(raw);
            if (!outer.has("s")) {
                return new Answer(outer, null, null, raw);
            }
            long s = outer.path("s").asLong();
            assertEquals(received + 1, s, "the app's sequence numbers count up from 1");
            received = s;
            byte[] plain = gcm(Cipher.DECRYPT_MODE, sessionKey, nonce(2, s),
                    Base64.getDecoder().decode(outer.path("c").asText()));
            if (plain[0] == '{') {
                return new Answer(JSON.readTree(plain), null, null, raw);
            }
            assertEquals(0, plain[0]);
            int at = 1;
            int nameLength = length(plain, at);
            String what = new String(plain, at + 4, nameLength, US_ASCII);
            at += 4 + nameLength;
            int valueLength = length(plain, at);
            assertEquals(plain.length, at + 4 + valueLength, "nothing after the frame");
            return new Answer(null, what, Arrays.copyOfRange(plain, at + 4, at + 4 + valueLength), raw);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static int length(byte[] b, int at) {
        return (b[at] & 0xff) << 24 | (b[at + 1] & 0xff) << 16 | (b[at + 2] & 0xff) << 8 | b[at + 3] & 0xff;
    }

    /** Sends a sealed request; returns the answer. */
    Answer request(String plaintext) {
        return read(raw(next(plaintext)));
    }

    Answer candidates(String scheme, String host, int port) {
        return request("{\"type\":\"candidates\",\"scheme\":\"" + scheme + "\",\"host\":\"" + host + "\",\"port\":" + port
                + "}");
    }

    public Answer secret(String ref, String host, String what) {
        return request("{\"type\":\"secret\",\"ref\":\"" + ref + "\",\"scheme\":\"https\",\"host\":\"" + host
                + "\",\"port\":443,\"what\":\"" + what + "\"}");
    }

    /** {@code items}: the cards or identities a page's form may take ({@code kinds} as a JSON array's content). */
    Answer items(String scheme, String host, int port, String kinds) {
        return request("{\"type\":\"items\",\"scheme\":\"" + scheme + "\",\"host\":\"" + host + "\",\"port\":" + port
                + ",\"kinds\":[" + kinds + "]}");
    }

    /** {@code values}: the parts ({@code parts} as a JSON array's content) of one card or identity. */
    Answer values(String ref, String scheme, String host, int port, String parts) {
        return request("{\"type\":\"values\",\"ref\":\"" + ref + "\",\"scheme\":\"" + scheme + "\",\"host\":\""
                + host + "\",\"port\":" + port + ",\"parts\":[" + parts + "]}");
    }

    /** The parts of a values frame's value: name and value (UTF-8), in order. */
    static java.util.LinkedHashMap<String, String> parts(byte[] value) {
        java.util.LinkedHashMap<String, String> out = new java.util.LinkedHashMap<>();
        int at = 0;
        while (at < value.length) {
            int nameLength = length(value, at);
            String name = new String(value, at + 4, nameLength, US_ASCII);
            at += 4 + nameLength;
            int valueLength = length(value, at);
            out.put(name, new String(value, at + 4, valueLength, UTF_8));
            at += 4 + valueLength;
        }
        assertEquals(value.length, at, "nothing after the last part");
        return out;
    }

    /** {@code copy}: the app copies {@code what} to its clipboard; the answer never holds the value. */
    Answer copy(String ref, String host, String what) {
        return request("{\"type\":\"copy\",\"ref\":\"" + ref + "\",\"scheme\":\"https\",\"host\":\"" + host
                + "\",\"port\":443,\"what\":\"" + what + "\"}");
    }

    /** {@code copy} with {@code "confirmed"}: the popup's confirmation of a {@code site} match. */
    Answer copy(String ref, String host, String what, boolean confirmed) {
        return request("{\"type\":\"copy\",\"ref\":\"" + ref + "\",\"scheme\":\"https\",\"host\":\"" + host
                + "\",\"port\":443,\"what\":\"" + what + "\",\"confirmed\":" + confirmed + "}");
    }

    Answer copyTotp(String ref, String host) {
        return request("{\"type\":\"copyTotp\",\"ref\":\"" + ref + "\",\"scheme\":\"https\",\"host\":\"" + host
                + "\",\"port\":443}");
    }

    /**
     * The plaintext of a request frame: {@code 0x00}, a 4-byte big-endian length and the JSON head, a 4-byte
     * big-endian length and the value (UTF-8).
     */
    static byte[] requestFrame(String head, byte[] value) {
        byte[] h = head.getBytes(UTF_8);
        byte[] out = new byte[1 + 4 + h.length + 4 + value.length];
        out[0] = 0;
        putLength(out, 1, h.length);
        System.arraycopy(h, 0, out, 5, h.length);
        putLength(out, 5 + h.length, value.length);
        System.arraycopy(value, 0, out, 9 + h.length, value.length);
        return out;
    }

    private static void putLength(byte[] out, int at, int length) {
        out[at] = (byte) (length >>> 24);
        out[at + 1] = (byte) (length >>> 16);
        out[at + 2] = (byte) (length >>> 8);
        out[at + 3] = (byte) length;
    }

    /** A sealed request whose plaintext is these bytes. */
    Answer requestBytes(byte[] plaintext) {
        byte[] sealed = gcm(Cipher.ENCRYPT_MODE, sessionKey, nonce(1, ++sent), plaintext);
        return read(raw(("{\"s\":" + sent + ",\"c\":\"" + Base64.getEncoder().encodeToString(sealed) + "\"}")
                .getBytes(US_ASCII)));
    }

    /** {@code save} for an origin: username in the head, the password as the frame's value. */
    Answer save(String scheme, String host, int port, String username, String password) {
        return requestBytes(requestFrame("{\"type\":\"save\",\"scheme\":\"" + scheme + "\",\"host\":\"" + host
                + "\",\"port\":" + port + ",\"username\":" + quote(username) + "}", password.getBytes(UTF_8)));
    }

    Answer save(String host, String username, String password) {
        return save("https", host, 443, username, password);
    }

    /** {@code generate} with extra option fields (e.g. {@code ,"words":6}). */
    Answer generate(String scheme, String host, int port, String username, String options) {
        return request("{\"type\":\"generate\",\"scheme\":\"" + scheme + "\",\"host\":\"" + host + "\",\"port\":"
                + port + ",\"username\":" + quote(username) + options + "}");
    }

    Answer generate(String host, String username, String options) {
        return generate("https", host, 443, username, options);
    }

    Answer confirmWrite(String token, String scheme, String host, int port) {
        return request("{\"type\":\"write.confirm\",\"token\":\"" + token + "\",\"scheme\":\"" + scheme
                + "\",\"host\":\"" + host + "\",\"port\":" + port + "}");
    }

    Answer confirmWrite(String token, String host) {
        return confirmWrite(token, "https", host, 443);
    }

    /** {@code pick} ("Search in Hatchlock") for an origin. */
    Answer pick(String scheme, String host, int port) {
        return request("{\"type\":\"pick\",\"scheme\":\"" + scheme + "\",\"host\":\"" + host + "\",\"port\":" + port
                + "}");
    }

    Answer pick(String host) {
        return pick("https", host, 443);
    }

    /** The ref of the first candidate for an https origin on 443. */
    public String firstRef(String host) {
        Answer answer = candidates("https", host, 443);
        assertNull(answer.error(), () -> String.valueOf(answer.json()));
        JsonNode first = answer.json().path("candidates").path(0);
        assertFalse(first.isMissingNode(), "a candidate for " + host);
        return first.path("ref").asText();
    }

    static ObjectNode object() {
        return JSON.createObjectNode();
    }
}
