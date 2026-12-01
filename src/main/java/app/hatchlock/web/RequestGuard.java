package app.hatchlock.web;

/**
 * Decides whether a request may reach the application at all. Pure function of the
 * request line and headers, so every rule is unit-testable.
 * <ul>
 *   <li>{@code Host} must be exactly our loopback address and port. A web page that
 *       re-binds its own domain name to 127.0.0.1 (DNS rebinding) sends its own host
 *       name and is rejected.</li>
 *   <li>{@code Origin}, if present, must be our own origin. Browsers send it on every
 *       cross-origin request, so foreign pages are rejected even before CORS.</li>
 *   <li>{@code /api} requires the session token, except the instance challenge
 *       ({@value #INSTANCE_PATH}), which proves knowledge of the token without receiving it.</li>
 *   <li>{@code OPTIONS} (CORS preflight) is always rejected; no CORS header is ever sent.</li>
 * </ul>
 */
final class RequestGuard {

    /** Rejected; allowed without a token (static files, instance challenge); allowed with the token. */
    enum Verdict { FORBIDDEN, PUBLIC, AUTHENTICATED }

    static final String INSTANCE_PATH = "/api/instance";

    private final String expectedHost;
    private final String expectedOrigin;
    private final SessionToken token;

    RequestGuard(int port, SessionToken token) {
        this.expectedHost = "127.0.0.1:" + port;
        this.expectedOrigin = "http://" + expectedHost;
        this.token = token;
    }

    String origin() {
        return expectedOrigin;
    }

    Verdict check(String method, String path, String host, String origin, String authorization) {
        if ("OPTIONS".equals(method)) {
            return Verdict.FORBIDDEN;
        }
        if (!expectedHost.equals(host)) {
            return Verdict.FORBIDDEN;
        }
        if (origin != null && !expectedOrigin.equals(origin)) {
            return Verdict.FORBIDDEN;
        }
        if (!isApi(path) || path.equals(INSTANCE_PATH)) {
            return Verdict.PUBLIC;
        }
        return token.matchesHeader(authorization) ? Verdict.AUTHENTICATED : Verdict.FORBIDDEN;
    }

    static boolean isApi(String path) {
        return path.equals("/api") || path.startsWith("/api/");
    }
}
