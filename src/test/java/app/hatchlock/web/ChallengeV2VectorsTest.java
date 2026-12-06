package app.hatchlock.web;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The frozen known-answer vectors of challenge v2 ({@code challenge-v2-vectors.txt}, computed
 * with Python's hmac module). Starters from version 1.5 on check instances on
 * {@code http://localhost} with this construction, so every later instance must produce exactly
 * these proofs: the file is pinned by its hash and must never change.
 */
class ChallengeV2VectorsTest {

    /** SHA-256 of the vectors file. Changing it breaks every released starter: never update this. */
    private static final String FROZEN = "49a417df811f75e1b3aa08796aa6bfa46ba0e19dbbe27414825a3e8eae1cd037";

    private static byte[] vectorFile() throws IOException {
        try (InputStream in = ChallengeV2VectorsTest.class.getResourceAsStream("challenge-v2-vectors.txt")) {
            assertNotNull(in);
            return in.readAllBytes();
        }
    }

    private static List<String[]> vectors() throws IOException {
        return new String(vectorFile(), US_ASCII).lines()
                .filter(line -> !line.startsWith("#") && !line.isBlank())
                .map(line -> line.split(" "))
                .toList();
    }

    @Test
    void theVectorFileIsFrozen() throws Exception {
        assertEquals(FROZEN, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(vectorFile())));
        assertEquals(8, vectors().size());
    }

    @Test
    void everyVectorMatches() throws Exception {
        for (String[] vector : vectors()) {
            assertEquals(5, vector.length);
            String token = vector[0];
            String nonce = vector[1];
            int port = Integer.parseInt(vector[2]);
            String listener = vector[3];
            assertTrue(SessionToken.FORMAT.matcher(token).matches());
            assertTrue(SessionToken.FORMAT.matcher(nonce).matches());
            boolean ipv6 = listener.startsWith("[");
            assertEquals(listener, SessionToken.listener(ipv6, port), "the constant A string");
            assertEquals(vector[4], SessionToken.proofV2(token, nonce, listener), String.join(" ", vector));
            assertNotEquals(vector[4], SessionToken.proof(token, nonce), "v2 is not the v1 proof");
        }
    }

    @Test
    void theListenerStringsAreFixedTexts() {
        assertEquals("127.0.0.1:53124", SessionToken.listener(false, 53124));
        assertEquals("[::1]:53124", SessionToken.listener(true, 53124));
        assertEquals("[::1]:1", SessionToken.listener(true, 1));
        assertThrows(IllegalArgumentException.class, () -> SessionToken.listener(false, 0));
        assertThrows(IllegalArgumentException.class, () -> SessionToken.listener(true, 65536));
    }

    @Test
    void theProofDependsOnTheListener() {
        String token = "A".repeat(43);
        String nonce = "B".repeat(43);
        assertNotEquals(SessionToken.proofV2(token, nonce, "127.0.0.1:80"), SessionToken.proofV2(token, nonce, "[::1]:80"));
        assertNotEquals(SessionToken.proofV2(token, nonce, "127.0.0.1:80"), SessionToken.proofV2(token, nonce, "127.0.0.1:81"));
    }
}
