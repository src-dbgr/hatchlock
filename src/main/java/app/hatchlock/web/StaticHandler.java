package app.hatchlock.web;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Serves the built frontend from the class path ({@code /web/...}). Only plain file
 * names of known types are served, so path tricks ("..", encoded characters) cannot
 * reach anything else.
 */
final class StaticHandler implements HttpHandler {

    private static final Pattern SAFE_PATH = Pattern.compile("(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+");

    private static final Map<String, String> CONTENT_TYPES = Map.of(
            "html", "text/html; charset=utf-8",
            "js", "text/javascript; charset=utf-8",
            "css", "text/css; charset=utf-8",
            "svg", "image/svg+xml",
            "png", "image/png",
            "ico", "image/x-icon",
            "woff2", "font/woff2",
            "json", "application/json; charset=utf-8",
            "txt", "text/plain; charset=utf-8");

    private final String root;
    private final Map<String, byte[]> cache = new ConcurrentHashMap<>();

    StaticHandler(String classPathRoot) {
        this.root = classPathRoot;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (!"GET".equals(exchange.getRequestMethod())) {
            Http.sendError(exchange, 405, "Method not allowed");
            return;
        }
        String path = exchange.getRequestURI().getRawPath();
        if (path.equals("/")) {
            path = "/index.html";
        }
        String extension = path.substring(path.lastIndexOf('.') + 1);
        String contentType = CONTENT_TYPES.get(extension);
        if (!SAFE_PATH.matcher(path).matches() || path.contains("..") || contentType == null) {
            Http.sendError(exchange, 404, "Not found");
            return;
        }
        byte[] content = load(path);
        if (content == null) {
            Http.sendError(exchange, 404, "Not found");
            return;
        }
        if (extension.equals("html")) {
            exchange.getResponseHeaders().set("Content-Security-Policy", Http.CONTENT_SECURITY_POLICY);
        }
        Http.sendPublic(exchange, 200, contentType, content);
    }

    /**
     * Files are read once and kept: under the non-collecting Epsilon GC, reading the bundle
     * again for every request would use up the heap.
     */
    private byte[] load(String path) throws IOException {
        byte[] cached = cache.get(path);
        if (cached != null) {
            return cached;
        }
        try (InputStream resource = StaticHandler.class.getResourceAsStream(root + path)) {
            if (resource == null) {
                return null;
            }
            byte[] content = resource.readAllBytes();
            cache.put(path, content);
            return content;
        }
    }
}
