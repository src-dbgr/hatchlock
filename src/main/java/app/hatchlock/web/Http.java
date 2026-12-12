package app.hatchlock.web;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Small helpers for reading requests and writing responses with the security headers
 * every response carries.
 */
final class Http {

    static final int MAX_BODY_BYTES = 64 * 1024;

    /**
     * Most bytes of an unread request body that are discarded before an early answer to an
     * authenticated request: the largest accepted body (a complete JSON export of Hatchlock's
     * own) and 8 MiB more, so a file a little too large for the import is still answered with
     * 413. A larger body is cut off. Discarding reads into one small buffer, so it costs no heap.
     * Requests without a valid token never get anything discarded.
     */
    static final long MAX_DISCARDED_BYTES = app.hatchlock.importer.BitwardenJson.MAX_OWN_EXPORT_BYTES + 8L * 1024 * 1024;

    /** Discarding stops after this time, also below {@link #MAX_DISCARDED_BYTES} (slow senders). */
    static final long MAX_DISCARD_NANOS = TimeUnit.SECONDS.toNanos(2);

    /** Exchange attribute set for requests with a valid session token (see {@link #endRequestBody}). */
    static final String AUTHENTICATED = "hatch.authenticated";

    private static final byte[] FORBIDDEN_BODY = "{\"error\":\"Forbidden\"}".getBytes(US_ASCII);

    static final String CONTENT_SECURITY_POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; "
            + "img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; "
            + "frame-ancestors 'none'";

    /** Strict JSON: unknown fields are an error, not silently ignored. */
    static final ObjectMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .build();

    /** The request body exceeds {@link #MAX_BODY_BYTES}. */
    static final class BodyTooLargeException extends IOException {
        BodyTooLargeException() {
            super("Request body too large");
        }
    }

    private Http() {
    }

    /**
     * Reads the whole body into an array owned by the caller (who wipes it if it is secret).
     * Never more than {@link #MAX_BODY_BYTES}; intermediate buffers are wiped.
     */
    static byte[] readBody(HttpExchange exchange) throws IOException {
        return readBody(exchange, MAX_BODY_BYTES);
    }

    /**
     * Like {@link #readBody(HttpExchange)} with another limit, for the few endpoints that
     * accept larger bodies (the CSV import). A declared {@code Content-Length} above the limit
     * is rejected before anything is read; a known length is allocated once, which matters
     * under the non-collecting Epsilon GC.
     */
    static byte[] readBody(HttpExchange exchange, int maxBytes) throws IOException {
        long declared = declaredLength(exchange);
        if (declared > maxBytes) {
            throw new BodyTooLargeException();
        }
        // Not closed here: after a too large body the rest must stay readable for
        // endRequestBody, and the exchange closes the stream itself.
        InputStream in = exchange.getRequestBody();
        if (declared > 0) {
            // a known length: read into an array of exactly that size, no second copy (a KeePass database is 40 MiB)
            byte[] exact = new byte[(int) declared];
            boolean done = false;
            try {
                int length = 0;
                while (length < exact.length) {
                    int read = in.read(exact, length, exact.length - length);
                    if (read == -1) {
                        throw new IOException("The request body ended before its declared length");
                    }
                    length += read;
                }
                if (in.read() != -1) {
                    throw new BodyTooLargeException();
                }
                done = true;
                return exact;
            } finally {
                if (!done) {
                    Arrays.fill(exact, (byte) 0);
                }
            }
        }
        // Small start, grown on demand: under the non-collecting Epsilon GC every allocation counts
        byte[] buffer = new byte[declared >= 0 ? (int) declared + 1 : 1024];
        int length = 0;
        try {
            int read;
            while ((read = in.read(buffer, length, buffer.length - length)) != -1) {
                length += read;
                if (length > maxBytes) {
                    throw new BodyTooLargeException();
                }
                if (length == buffer.length) {
                    byte[] larger = Arrays.copyOf(buffer, (int) Math.min(buffer.length * 4L, maxBytes + 1L));
                    Arrays.fill(buffer, (byte) 0);
                    buffer = larger;
                }
            }
            return Arrays.copyOf(buffer, length);
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    /** The Content-Length header, -1 if absent or not a plain number. */
    static long declaredLength(HttpExchange exchange) {
        String value = exchange.getRequestHeaders().getFirst("Content-Length");
        if (value == null || value.isEmpty() || value.length() > 18 || !value.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return -1;
        }
        return Long.parseLong(value);
    }

    static <T> T readJson(HttpExchange exchange, Class<T> type) throws IOException {
        requireContentType(exchange, "application/json");
        return parseJson(readBody(exchange), type);
    }

    /** Strict JSON from bytes (e.g. a field of a secret frame); the bytes are not modified. */
    static <T> T parseJson(byte[] json, Class<T> type) {
        T value;
        try {
            value = JSON.readValue(json, type);
        } catch (IOException e) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.MALFORMED_REQUEST,
                    "Invalid request body", java.util.Map.of(), e);
        }
        if (value == null) { // the JSON literal null
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.MALFORMED_REQUEST,
                    "Invalid request body");
        }
        return value;
    }

    static void sendJson(HttpExchange exchange, int status, Object body) throws IOException {
        send(exchange, status, "application/json; charset=utf-8", JSON.writeValueAsBytes(body));
    }

    static void sendError(HttpExchange exchange, int status, String message) throws IOException {
        sendJson(exchange, status, Map.of("error", message));
    }

    /** Error with a machine-readable reason, e.g. WRONG_KEY_FILE (see docs/API.md). */
    static void sendError(HttpExchange exchange, int status, String message, String reason) throws IOException {
        sendJson(exchange, status, Map.of("error", message, "reason", reason));
    }

    /** Error with a reason and further fields, e.g. the group of a typo in a recovery code. */
    static void sendError(HttpExchange exchange, int status, String message, String reason, Map<String, Object> fields)
            throws IOException {
        Map<String, Object> body = new java.util.LinkedHashMap<>(fields);
        body.put("error", message);
        body.put("reason", reason);
        sendJson(exchange, status, body);
    }

    static void sendNoContent(HttpExchange exchange) throws IOException {
        endRequestBody(exchange);
        securityHeaders(exchange.getResponseHeaders());
        exchange.sendResponseHeaders(204, -1);
        exchange.close();
    }

    /** Sends the body and wipes it afterwards (it may be a password). */
    static void send(HttpExchange exchange, int status, String contentType, byte[] body) throws IOException {
        try {
            sendPublic(exchange, status, contentType, body);
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    /** Sends a body that is not secret and stays in use (e.g. a cached static file). */
    static void sendPublic(HttpExchange exchange, int status, String contentType, byte[] body) throws IOException {
        endRequestBody(exchange);
        Headers headers = exchange.getResponseHeaders();
        securityHeaders(headers);
        headers.set("Content-Type", contentType);
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        if (body.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        }
        exchange.close();
    }

    /**
     * Answers a request that the guard rejected (403) with as little work as possible: a
     * constant body and {@code Connection: close}; the request body is never read, the
     * connection is closed right after the answer.
     */
    static void reject(HttpExchange exchange) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        securityHeaders(headers);
        headers.set("Content-Type", "application/json; charset=utf-8");
        headers.set("Connection", "close");
        exchange.sendResponseHeaders(403, FORBIDDEN_BODY.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(FORBIDDEN_BODY);
        }
        exchange.close();
    }

    /**
     * Answers a request beyond the rate limit: {@code 429} without a body and with
     * {@code Connection: close}; nothing of the request is read. The answer matters: an
     * exchange closed without one closes its connection behind the JDK server's back, which
     * then keeps counting it against {@code jdk.httpserver.maxConnections} for good.
     */
    static void tooManyRequests(HttpExchange exchange) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        securityHeaders(headers);
        headers.set("Connection", "close");
        exchange.sendResponseHeaders(429, -1);
        exchange.close();
    }

    /**
     * Runs before every response. If the handler has not read the request body to its end
     * (an early answer such as 413, 415 or 423), the response carries
     * {@code Connection: close}, so the client never sends its next request into the unread
     * rest of this one, and the connection is closed after the response.
     * <p>
     * For an authenticated request the rest is read and discarded first (up to
     * {@link #MAX_DISCARDED_BYTES} and {@link #MAX_DISCARD_NANOS}): closing a socket with
     * unread data makes the operating system send a TCP reset, which can destroy the response
     * before the client has read it (Linux). A request without a valid token gets no such
     * courtesy: nothing of its body is read (that would pin a worker thread).
     */
    static void endRequestBody(HttpExchange exchange) {
        if (exchange.getAttribute(AUTHENTICATED) == null && mayHaveBody(exchange)) {
            exchange.getResponseHeaders().set("Connection", "close");
            return;
        }
        InputStream in = exchange.getRequestBody();
        try {
            if (in.read() == -1) {
                return; // read completely (or no body): the connection can be reused
            }
            exchange.getResponseHeaders().set("Connection", "close");
            byte[] discard = new byte[8192];
            long total = 1;
            long deadline = System.nanoTime() + MAX_DISCARD_NANOS;
            int read;
            while (total <= MAX_DISCARDED_BYTES && System.nanoTime() - deadline < 0
                    && (read = in.read(discard)) != -1) {
                total += read;
            }
        } catch (IOException e) {
            exchange.getResponseHeaders().set("Connection", "close"); // broken or closed stream
        }
    }

    /**
     * False if the request declares no body (no {@code Content-Length} or 0, not chunked):
     * reading such a body ends at once, without waiting for the client.
     */
    private static boolean mayHaveBody(HttpExchange exchange) {
        Headers headers = exchange.getRequestHeaders();
        return headers.containsKey("Transfer-Encoding")
                || headers.containsKey("Content-Length") && declaredLength(exchange) != 0;
    }

    /**
     * Rejects bodies of the wrong type with 415. Not a CSRF defence (the session token is),
     * but it keeps the API strict.
     */
    static void requireContentType(HttpExchange exchange, String expected) {
        String actual = exchange.getRequestHeaders().getFirst("Content-Type");
        String mediaType = actual == null ? "" : actual.split(";", 2)[0].strip().toLowerCase(Locale.ROOT);
        if (!mediaType.equals(expected)) {
            throw new UnsupportedMediaTypeException(expected);
        }
    }

    static final class UnsupportedMediaTypeException extends RuntimeException {
        UnsupportedMediaTypeException(String expected) {
            super("Content-Type must be " + expected);
        }
    }

    static void securityHeaders(Headers headers) {
        headers.set("Cache-Control", "no-store");
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("Cross-Origin-Opener-Policy", "same-origin");
        headers.set("Cross-Origin-Resource-Policy", "same-origin");
        headers.set("X-Frame-Options", "DENY");
    }
}
