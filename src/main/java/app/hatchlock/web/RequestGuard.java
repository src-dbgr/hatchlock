package app.hatchlock.web;

/**
 * Decides whether a request may reach the application at all. Pure function of the
 * request line, the headers and the listener that accepted the connection, so every rule is
 * unit-testable (docs/concepts/unlock-and-recovery.md, section 6.4). Comparisons are exact: no
 * case folding, no trailing-dot normalisation; browsers send the host in lower case.
 * <table>
 *   <caption>What is accepted</caption>
 *   <tr><th>Request</th><th>{@code Host}</th><th>{@code Origin}</th><th>Token</th></tr>
 *   <tr><td>static files, {@code /api/*}</td><td>exactly {@code localhost:P}</td>
 *       <td>absent, or exactly {@code http://localhost:P}</td><td>required for {@code /api/*}</td></tr>
 *   <tr><td>{@value #PROOF_PATH} (page proof)</td><td>exactly {@code localhost:P}</td>
 *       <td>absent, or exactly {@code http://localhost:P}</td><td>none</td></tr>
 *   <tr><td>{@value #INSTANCE_PATH} (challenge)</td><td>exactly the address of the listener that
 *       received it: {@code 127.0.0.1:P} or {@code [::1]:P}</td><td>must be absent</td><td>none</td></tr>
 *   <tr><td>{@code OPTIONS}</td><td colspan="3">never</td></tr>
 * </table>
 * <ul>
 *   <li>A web page that re-binds its own domain name to a loopback address (DNS rebinding) sends
 *       its own host name and is rejected, and so is a page on {@code http://evil.localhost:P}.</li>
 *   <li>{@code Origin}, if present, must be our own origin. Browsers send it on every
 *       cross-origin request, so foreign pages (another app on {@code http://localhost:3000}
 *       too) are rejected even before CORS.</li>
 *   <li>The challenge is reachable only on an IP literal and never with an {@code Origin}: no
 *       web page can call it, and it cannot be reached through DNS rebinding. It proves knowledge
 *       of the token without receiving it.</li>
 *   <li>The page proof needs no token: the tab asks for it precisely so that it never sends its
 *       token to a program that is not this app. It proves knowledge of the token without receiving it.</li>
 *   <li>{@code OPTIONS} (CORS preflight) is always rejected; no CORS header is ever sent.</li>
 * </ul>
 */
final class RequestGuard {

    /** Rejected; allowed without a token (static files, page proof, instance challenge); allowed with the token. */
    enum Verdict { FORBIDDEN, PUBLIC, AUTHENTICATED }

    static final String INSTANCE_PATH = "/api/instance";
    static final String PROOF_PATH = "/api/proof";

    private final String expectedHost;
    private final String expectedOrigin;
    private final SessionToken token;

    RequestGuard(int port, SessionToken token) {
        this.expectedHost = "localhost:" + port;
        this.expectedOrigin = "http://" + expectedHost;
        this.token = token;
    }

    /** {@code http://localhost:<port>} */
    String origin() {
        return expectedOrigin;
    }

    /**
     * @param listener the fixed address text of the listener that accepted the connection
     *                 ({@code 127.0.0.1:P} or {@code [::1]:P}, {@link SessionToken#listener})
     */
    Verdict check(String method, String path, String host, String origin, String authorization, String listener) {
        if ("OPTIONS".equals(method)) {
            return Verdict.FORBIDDEN;
        }
        if (INSTANCE_PATH.equals(path)) {
            return listener != null && listener.equals(host) && origin == null ? Verdict.PUBLIC : Verdict.FORBIDDEN;
        }
        if (!expectedHost.equals(host)) {
            return Verdict.FORBIDDEN;
        }
        if (origin != null && !expectedOrigin.equals(origin)) {
            return Verdict.FORBIDDEN;
        }
        if (!isApi(path) || PROOF_PATH.equals(path)) {
            return Verdict.PUBLIC;
        }
        return token.matchesHeader(authorization) ? Verdict.AUTHENTICATED : Verdict.FORBIDDEN;
    }

    static boolean isApi(String path) {
        return path.equals("/api") || path.startsWith("/api/");
    }
}
