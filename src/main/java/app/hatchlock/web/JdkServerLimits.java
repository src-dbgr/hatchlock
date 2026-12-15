package app.hatchlock.web;

import java.util.List;
import java.util.Map;

/**
 * Limits of the JDK HTTP server. A client that sends its request too slowly is disconnected
 * (slowloris), and so is one that does not read its response; the number of parallel
 * connections and headers is bounded. The server itself never drains an unread request
 * body: our handlers read what they accept, and a request that is answered early is closed
 * (see {@link Http#endRequestBody}). With the JDK's default drain amount (64 KiB), a rejected
 * request with a slowly sent body would pin a worker thread.
 * <p>
 * The JDK reads these system properties <em>once</em>, when the first {@code HttpServer} of
 * the JVM is created; whatever is set later is ignored. {@link WebServer} applies them before
 * it creates its server, and {@code HardenedJvm} passes them on the command line of the app's
 * JVM, so they hold from its start, no matter which class is loaded first.
 */
public final class JdkServerLimits {

    /** Property and value; a value given on the command line is kept. */
    static final Map<String, String> LIMITS = Map.of(
            "sun.net.httpserver.maxReqTime", "10",
            "sun.net.httpserver.maxRspTime", "10",
            // per server: the app runs two (127.0.0.1 and ::1), so a browser that uses only one of
            // them keeps as many connections as before the second; 64 in all
            "jdk.httpserver.maxConnections", "32",
            "sun.net.httpserver.maxReqHeaders", "50",
            "sun.net.httpserver.drainAmount", "0");

    private JdkServerLimits() {
    }

    /** Sets every limit not set yet; must run before the JVM's first {@code HttpServer} is created. */
    static void apply() {
        LIMITS.forEach((property, value) -> System.setProperty(property, System.getProperty(property, value)));
    }

    /** The limits as {@code -D} options for the command line of a JVM. */
    public static List<String> jvmOptions() {
        return LIMITS.entrySet().stream()
                .map(limit -> "-D" + limit.getKey() + "=" + limit.getValue())
                .sorted()
                .toList();
    }
}
