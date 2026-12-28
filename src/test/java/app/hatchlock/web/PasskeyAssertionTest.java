package app.hatchlock.web;

import app.hatchlock.TestAuthenticator;
import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.vault.ReEntry;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicLong;

import static app.hatchlock.TestAuthenticator.UP;
import static app.hatchlock.TestAuthenticator.UV;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Every rejection of the server-side check of a passkey assertion, and the life of its challenge. */
class PasskeyAssertionTest {

    private static final String ORIGIN = "http://localhost:53124";

    private final AtomicLong clock = new AtomicLong(-5); // System.nanoTime() may be negative
    private final PasskeyChallenges challenges = new PasskeyChallenges(new SecureRandom(), clock::get);

    private byte[] challenge() {
        return challenges.issue();
    }

    private void check(byte[] authenticatorData, byte[] clientData) {
        PasskeyAssertion.check(authenticatorData, clientData, ORIGIN,
                challenges::use);
    }

    private void refused(String what, byte[] authenticatorData, byte[] clientData) {
        InvalidInputException e = assertThrows(InvalidInputException.class, () -> check(authenticatorData, clientData), what);
        assertEquals(Code.PASSKEY_CHECK_FAILED, e.code());
        assertEquals(what, e.data().get("what"));
    }

    private static byte[] good() {
        return TestAuthenticator.authenticatorData("localhost", UP | UV);
    }

    private byte[] client() {
        return TestAuthenticator.clientData("webauthn.get", challenge(), ORIGIN);
    }

    /** A clientDataJSON with a fresh challenge and {@code rest} after it. */
    private byte[] client(String rest) {
        return ("{\"type\":\"webauthn.get\",\"challenge\":\"" + text(challenge()) + "\",\"origin\":\"" + ORIGIN + "\"" + rest)
                .getBytes(UTF_8);
    }

    private static String text(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    @Test
    void aGoodAssertionPasses() {
        check(good(), client());
        check(good(), client("}")); // crossOrigin may be absent
        check(good(), client(",\"later\":{\"a\":1}}")); // browsers may add keys
        byte[] withExtensions = Arrays.copyOf(good(), 120); // backup flags, extension data
        withExtensions[32] |= (byte) 0x98;
        check(withExtensions, client());
    }

    @Test
    void theRpIdMustBeLocalhost() {
        refused("rpId", TestAuthenticator.authenticatorData("example.com", UP | UV), client());
        refused("rpId", TestAuthenticator.authenticatorData("LOCALHOST", UP | UV), client());
        refused("rpId", TestAuthenticator.authenticatorData("127.0.0.1", UP | UV), client());
    }

    @Test
    void theUserMustBePresentAndVerified() {
        refused("userVerification", TestAuthenticator.authenticatorData("localhost", UP), client());
        refused("userPresence", TestAuthenticator.authenticatorData("localhost", UV), client());
        refused("userPresence", TestAuthenticator.authenticatorData("localhost", 0), client());
        refused("userVerification", TestAuthenticator.authenticatorData("localhost", 0xFF & ~UV), client());
    }

    @Test
    void theTypeMustBeAnAssertion() {
        refused("type", good(), TestAuthenticator.clientData("webauthn.create", challenge(), ORIGIN));
        refused("type", good(), TestAuthenticator.clientData("payment.get", challenge(), ORIGIN));
        refused("type", good(), ("{\"challenge\":\"" + text(challenge()) + "\",\"origin\":\"" + ORIGIN + "\"}").getBytes(UTF_8));
    }

    @Test
    void theOriginMustBeExactlyOurs() {
        for (String other : new String[] {"http://localhost:3000", "http://localhost", "https://localhost:53124",
                "http://127.0.0.1:53124", "http://LOCALHOST:53124", "http://localhost:53124/", "http://evil.localhost:53124", ""}) {
            refused("origin", good(), TestAuthenticator.clientData("webauthn.get", challenge(), other));
        }
    }

    @Test
    void anotherPageMayNotEmbedTheCeremony() {
        refused("crossOrigin", good(), client(",\"crossOrigin\":true}"));
        refused("crossOrigin", good(), client(",\"crossOrigin\":\"false\"}"));
        refused("crossOrigin", good(), client(",\"crossOrigin\":false,\"topOrigin\":\"http://localhost:3000\"}"));
    }

    @Test
    void theChallengeMustBeOursAndIsGoodForOneAnswer() {
        byte[] challenge = challenge();
        byte[] answer = TestAuthenticator.clientData("webauthn.get", challenge, ORIGIN);
        check(good(), answer);
        refused("challenge", good(), answer);
        refused("challenge", good(), TestAuthenticator.clientData("webauthn.get", new byte[32], ORIGIN));
        refused("challenge", good(), TestAuthenticator.clientData("webauthn.get", new byte[0], ORIGIN));
        refused("challenge", good(), ("{\"type\":\"webauthn.get\",\"origin\":\"" + ORIGIN + "\"}").getBytes(UTF_8));
        refused("challenge", good(), ("{\"type\":\"webauthn.get\",\"challenge\":7,\"origin\":\"" + ORIGIN + "\"}").getBytes(UTF_8));
        refused("challenge", good(), new String(client(), UTF_8).replaceFirst("(challenge\":\"[^\"]+)", "$1=").getBytes(UTF_8));

        // used up by a failed answer too
        byte[] once = challenge();
        refused("userVerification", TestAuthenticator.authenticatorData("localhost", UP),
                TestAuthenticator.clientData("webauthn.get", once, ORIGIN));
        refused("challenge", good(), TestAuthenticator.clientData("webauthn.get", once, ORIGIN));
    }

    @Test
    void aChallengeExpiresAndServesOnePurpose() {
        byte[] old = challenge();
        byte[] inTime = challenge();
        clock.addAndGet(PasskeyChallenges.LIFETIME_NANOS);
        check(good(), TestAuthenticator.clientData("webauthn.get", inTime, ORIGIN));
        clock.incrementAndGet();
        refused("challenge", good(), TestAuthenticator.clientData("webauthn.get", old, ORIGIN));

        byte[] setup = challenges.issueFor(new byte[] {7});
        refused("challenge", good(), TestAuthenticator.clientData("webauthn.get", setup, ORIGIN));
        assertNull(challenges.useOffer(setup), "used up by the attempt");
        assertNull(challenges.useOffer(challenge()), "an unlock adds nothing");
        assertArrayEquals(new byte[] {7}, challenges.useOffer(challenges.issueFor(new byte[] {7})));
    }

    @Test
    void onlyTheLatestChallengesStayOpen() {
        byte[] first = challenge();
        byte[] second = challenge();
        for (int i = 1; i < PasskeyChallenges.MAX_OPEN; i++) {
            challenge();
        }
        assertFalse(challenges.use(first));
        assertTrue(challenges.use(second));
    }

    @Test
    void malformedDataIsRefused() {
        refused("malformed", Arrays.copyOf(good(), 36), client());
        refused("malformed", new byte[0], client());
        for (String json : new String[] {"", "null", "[]", "{", "{} {}", "{\"type\":\"webauthn.get\",\"type\":\"webauthn.get\"}"}) {
            refused("malformed", good(), json.getBytes(UTF_8));
        }
    }

    @Test
    void theFrameFieldsAreChecked() {
        TestAuthenticator key = new TestAuthenticator(1);
        byte[] prf = key.prf(new byte[32]);
        try (SecretFrame frame = assertion(key.credentialId, good(), client(), prf);
             var output = read(frame).prfOutput()) {
            assertArrayEquals(prf, output.bytes());
        }
        try (SecretFrame frame = assertion(key.credentialId, good(), client(), new byte[0])) {
            assertEquals(Code.PASSKEY_NO_PRF, assertThrows(InvalidInputException.class, () -> read(frame)).code());
        }
        try (SecretFrame frame = assertion(key.credentialId, good(), client(), new byte[64])) {
            assertEquals(Code.PASSKEY_NO_PRF, assertThrows(InvalidInputException.class, () -> read(frame)).code());
        }
        for (int length : new int[] {0, 1024}) {
            try (SecretFrame frame = assertion(new byte[length], good(), client(), prf)) {
                assertEquals(Code.PASSKEY_CHECK_FAILED, assertThrows(InvalidInputException.class, () -> read(frame)).code());
            }
        }
        try (SecretFrame frame = SecretFrame.parse(SecretFrameTest.frame(new byte[] {1, 2}, prf), 2)) {
            assertEquals(Code.MALFORMED_REQUEST, assertThrows(InvalidInputException.class, () -> read(frame)).code());
        }
    }

    private ReEntry.Passkey read(SecretFrame frame) {
        return PasskeyAssertion.read(frame, 0, ORIGIN, challenges::use);
    }

    private static SecretFrame assertion(byte[] id, byte[] authenticatorData, byte[] clientData, byte[] prf) {
        return SecretFrame.parse(SecretFrameTest.frame(SecretFrameTest.frame(id, authenticatorData, clientData), prf), 2);
    }

    @Test
    void theRpIdHashIsThatOfLocalhost() {
        // SHA-256("localhost"), fixed: an independent value, not computed by the code under test
        byte[] hash = java.util.HexFormat.of().parseHex("49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763");
        check(ByteBuffer.allocate(37).put(hash).put((byte) (UP | UV)).array(), client());
    }
}
