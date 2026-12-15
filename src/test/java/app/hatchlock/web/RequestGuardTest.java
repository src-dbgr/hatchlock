package app.hatchlock.web;

import app.hatchlock.web.RequestGuard.Verdict;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The table of docs/concepts/unlock-and-recovery.md, section 6.4: every accepted and refused
 * {@code Host} and {@code Origin}, for static files, the API and the instance challenge, on both
 * listeners. Comparisons are exact.
 */
class RequestGuardTest {

    private static final int P = 50123;
    private static final String IPV4 = "127.0.0.1:" + P;
    private static final String IPV6 = "[::1]:" + P;
    private static final List<String> LISTENERS = List.of(IPV4, IPV6);

    private final SessionToken token = new SessionToken(new SecureRandom());
    private final RequestGuard guard = new RequestGuard(P, token);
    private final String bearer = "Bearer " + token.value();

    /** Every {@code Host} value that is not exactly {@code localhost:P}. */
    private static final List<String> FOREIGN_HOSTS = Arrays.asList(
            IPV4, IPV6, "LOCALHOST:" + P, "Localhost:" + P, "localhost.:" + P, "localhost", "localhost:",
            "localhost:" + (P + 1), "localhost:0" + P, "localhost:" + P + " ", " localhost:" + P,
            "evil.localhost:" + P, "localhost.evil.example:" + P, "evil.example:" + P, "127.0.0.1", "[::1]",
            "[0:0:0:0:0:0:0:1]:" + P, "127.1:" + P, "", null);

    /** Every {@code Origin} value that is not exactly {@code http://localhost:P}. */
    private static final List<String> FOREIGN_ORIGINS = List.of(
            "http://" + IPV4, "http://" + IPV6, "https://localhost:" + P, "http://localhost:" + (P + 1),
            "http://localhost", "http://LOCALHOST:" + P, "http://localhost.:" + P, "http://localhost:" + P + "/",
            "http://evil.localhost:" + P, "http://localhost:3000", "https://evil.example", "null", "");

    @Test
    void staticFilesAndTheApiAcceptExactlyLocalhostOnEitherListener() {
        for (String listener : LISTENERS) {
            for (String origin : Arrays.asList(null, "http://localhost:" + P)) {
                assertEquals(Verdict.PUBLIC, guard.check("GET", "/", "localhost:" + P, origin, null, listener));
                assertEquals(Verdict.PUBLIC, guard.check("GET", "/assets/app.js", "localhost:" + P, origin, null, listener));
                assertEquals(Verdict.AUTHENTICATED,
                        guard.check("GET", "/api/state", "localhost:" + P, origin, bearer, listener));
                assertEquals(Verdict.AUTHENTICATED,
                        guard.check("POST", "/api/lock", "localhost:" + P, origin, bearer, listener));
                assertEquals(Verdict.FORBIDDEN, guard.check("GET", "/api/state", "localhost:" + P, origin, null, listener),
                        "the API needs the token");
                assertEquals(Verdict.FORBIDDEN,
                        guard.check("GET", "/api/state", "localhost:" + P, origin, "Bearer " + "A".repeat(43), listener));
            }
        }
    }

    @Test
    void everyOtherHostIsRefusedForStaticFilesAndTheApi() {
        for (String listener : LISTENERS) {
            for (String host : FOREIGN_HOSTS) {
                for (String path : List.of("/", "/index.html", "/api/state", "/api")) {
                    assertEquals(Verdict.FORBIDDEN, guard.check("GET", path, host, null, bearer, listener),
                            path + " Host=" + host + " on " + listener);
                }
            }
        }
    }

    @Test
    void everyOtherOriginIsRefused() {
        for (String listener : LISTENERS) {
            for (String origin : FOREIGN_ORIGINS) {
                for (String path : List.of("/", "/api/state")) {
                    assertEquals(Verdict.FORBIDDEN, guard.check("GET", path, "localhost:" + P, origin, bearer, listener),
                            path + " Origin=" + origin);
                }
            }
        }
    }

    @Test
    void theChallengeAcceptsOnlyTheLiteralOfItsOwnListenerAndNoOrigin() {
        String path = RequestGuard.INSTANCE_PATH;
        assertEquals(Verdict.PUBLIC, guard.check("POST", path, IPV4, null, null, IPV4));
        assertEquals(Verdict.PUBLIC, guard.check("POST", path, IPV6, null, null, IPV6));

        // the literal of the other listener: a squatter of one family must not get the other's proof
        assertEquals(Verdict.FORBIDDEN, guard.check("POST", path, IPV6, null, null, IPV4));
        assertEquals(Verdict.FORBIDDEN, guard.check("POST", path, IPV4, null, null, IPV6));
        assertEquals(Verdict.FORBIDDEN, guard.check("POST", path, IPV4, null, null, null));
        for (String listener : LISTENERS) {
            List<String> hosts = new ArrayList<>(FOREIGN_HOSTS);
            hosts.remove(listener);
            hosts.add("localhost:" + P);
            for (String host : hosts) {
                assertEquals(Verdict.FORBIDDEN, guard.check("POST", path, host, null, null, listener),
                        "challenge Host=" + host + " on " + listener);
                assertEquals(Verdict.FORBIDDEN, guard.check("POST", path, host, null, bearer, listener),
                        "the token does not help");
            }
            List<String> origins = new ArrayList<>(FOREIGN_ORIGINS);
            origins.add("http://localhost:" + P); // even our own: no web page may call it
            for (String origin : origins) {
                assertEquals(Verdict.FORBIDDEN, guard.check("POST", path, listener, origin, null, listener),
                        "challenge Origin=" + origin);
            }
        }
    }

    /** The page proof: the tab's own origin only, like a static file, and without the token (it is asked for before the token is sent). */
    @Test
    void thePageProofAcceptsExactlyLocalhostWithoutTheToken() {
        String path = RequestGuard.PROOF_PATH;
        for (String listener : LISTENERS) {
            for (String origin : Arrays.asList(null, "http://localhost:" + P)) {
                assertEquals(Verdict.PUBLIC, guard.check("GET", path, "localhost:" + P, origin, null, listener));
                assertEquals(Verdict.PUBLIC, guard.check("GET", path, "localhost:" + P, origin, bearer, listener));
            }
            for (String host : FOREIGN_HOSTS) {
                assertEquals(Verdict.FORBIDDEN, guard.check("GET", path, host, null, null, listener),
                        "page proof Host=" + host + " on " + listener);
            }
            for (String origin : FOREIGN_ORIGINS) {
                assertEquals(Verdict.FORBIDDEN, guard.check("GET", path, "localhost:" + P, origin, null, listener),
                        "page proof Origin=" + origin);
            }
            assertEquals(Verdict.FORBIDDEN, guard.check("GET", path + "/x", "localhost:" + P, null, null, listener),
                    "only the exact path is public");
            assertEquals(Verdict.FORBIDDEN, guard.check("OPTIONS", path, "localhost:" + P, null, null, listener));
        }
    }

    @Test
    void optionsIsNeverAllowed() {
        for (String listener : LISTENERS) {
            assertEquals(Verdict.FORBIDDEN, guard.check("OPTIONS", "/", "localhost:" + P, null, null, listener));
            assertEquals(Verdict.FORBIDDEN,
                    guard.check("OPTIONS", "/api/state", "localhost:" + P, "http://localhost:" + P, bearer, listener));
            assertEquals(Verdict.FORBIDDEN, guard.check("OPTIONS", RequestGuard.INSTANCE_PATH, listener, null, null, listener));
        }
    }

    @Test
    void theOriginIsLocalhost() {
        assertEquals("http://localhost:" + P, guard.origin());
    }
}
