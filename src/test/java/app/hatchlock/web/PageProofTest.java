package app.hatchlock.web;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The page proof ({@link SessionToken#pageProof}, docs/API.md {@code GET /api/proof}): a known answer
 * computed independently with Python's hmac module, which the frontend's test
 * ({@code web/src/lib/instanceProof.test.ts}) checks as well, and its separation from both instance
 * challenges.
 */
class PageProofTest {

    private static final String TOKEN = "L".repeat(43);
    private static final String NONCE = "n".repeat(43);
    private static final String ORIGIN = "http://localhost:50123";

    @Test
    void knownAnswer() {
        // base64url(HMAC-SHA-256("L"*43, b"hatchlock page proof\0" + b"n"*43 + b"\0" + b"http://localhost:50123"))
        assertEquals("Uu-71ki6BrMFy4F17iZg-LqcPWuFhHqMS8ilVgUEIYI", SessionToken.pageProof(TOKEN, NONCE, ORIGIN));
    }

    @Test
    void boundToTokenNonceAndOrigin() {
        String proof = SessionToken.pageProof(TOKEN, NONCE, ORIGIN);
        assertNotEquals(proof, SessionToken.pageProof("M".repeat(43), NONCE, ORIGIN));
        assertNotEquals(proof, SessionToken.pageProof(TOKEN, "m".repeat(43), ORIGIN));
        assertNotEquals(proof, SessionToken.pageProof(TOKEN, NONCE, "http://localhost:50124"));
    }

    /** No answer of an instance challenge is a page proof, and no page proof answers a challenge. */
    @Test
    void separateFromTheInstanceChallenges() {
        String proof = SessionToken.pageProof(TOKEN, NONCE, ORIGIN);
        assertNotEquals(proof, SessionToken.proof(TOKEN, NONCE));
        for (String listener : new String[] {"127.0.0.1:50123", "[::1]:50123"}) {
            assertNotEquals(proof, SessionToken.proofV2(TOKEN, NONCE, listener));
        }
        assertTrue(SessionToken.PAGE_PROOF_LABEL.contains(" "),
                "the label holds a character no nonce has, so its messages never start like a challenge's");
    }
}
