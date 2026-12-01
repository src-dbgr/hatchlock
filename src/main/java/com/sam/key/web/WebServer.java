package com.sam.key.web;

import com.sam.key.vault.VaultService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Local web server for the frontend and the API: loopback only, random port, a small
 * fixed thread pool (the vault itself is synchronized), bounded request time.
 * <ul>
 *   <li><b>Guard:</b> every request passes {@link RequestGuard} first.</li>
 *   <li><b>Rate limit:</b> requests without a valid session token (rejected ones, static
 *       files, the instance challenge) pass a {@link RateLimiter}; beyond it they are dropped
 *       without any work. Rejected requests are answered without reading their body.</li>
 *   <li><b>Auto-lock:</b> the vault locks itself after a period without API requests.</li>
 *   <li><b>Memory budget:</b> under the non-collecting Epsilon GC the heap only grows. When
 *       85 % are used, the vault is locked and the server shuts down instead of running
 *       into an OutOfMemoryError in the middle of an operation.</li>
 * </ul>
 */
public final class WebServer implements AutoCloseable {

    public static final int DEFAULT_IDLE_LOCK_SECONDS = 600;
    static final int THREADS = 4;
    static final double MEMORY_BUDGET = 0.85;
    static final String STATIC_ROOT = "/web";
    /** Requests without a valid token: burst (a page load fetches about ten files) and rate per second. */
    static final int UNAUTHENTICATED_BURST = 64;
    static final int UNAUTHENTICATED_PER_SECOND = 16;
    /** Request header of the instance challenge (docs/API.md, {@code POST /api/instance}). */
    static final String NONCE_HEADER = "X-Spm-Nonce";

    static {
        // Limits of the JDK HTTP server; read once, when the first server is created.
        // A client that sends its request too slowly is disconnected (slowloris), and the
        // number of parallel connections and headers is bounded. The server itself never
        // drains an unread request body: our handlers read what they accept, and a request
        // that is answered early is closed (see Http.endRequestBody).
        System.setProperty("sun.net.httpserver.maxReqTime", System.getProperty("sun.net.httpserver.maxReqTime", "10"));
        System.setProperty("jdk.httpserver.maxConnections", System.getProperty("jdk.httpserver.maxConnections", "32"));
        System.setProperty("sun.net.httpserver.maxReqHeaders", System.getProperty("sun.net.httpserver.maxReqHeaders", "50"));
        System.setProperty("sun.net.httpserver.drainAmount", System.getProperty("sun.net.httpserver.drainAmount", "0"));
    }

    private final HttpServer server;
    private final ExecutorService executor;
    private final ScheduledExecutorService scheduler;
    private final VaultService vault;
    private final SessionToken token;
    private final RequestGuard guard;
    private final ApiHandler api;
    private final StaticHandler files;
    private final int idleLockSeconds;
    /** true when the heap is used beyond {@link #MEMORY_BUDGET}; replaceable in tests */
    private final BooleanSupplier memoryBudgetExceeded;
    /** {@link System#nanoTime()}; replaceable in tests */
    private final LongSupplier nanoClock;
    private final RateLimiter unauthenticated;
    private final CountDownLatch stopped = new CountDownLatch(1);

    private volatile long lastActivityNanos;
    private volatile boolean shuttingDown = false;

    private WebServer(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                      Path preloadedKeyFile, BooleanSupplier memoryBudgetExceeded, LongSupplier nanoClock)
            throws IOException {
        this.vault = vault;
        this.memoryBudgetExceeded = memoryBudgetExceeded;
        this.nanoClock = nanoClock;
        this.lastActivityNanos = nanoClock.getAsLong();
        this.unauthenticated = new RateLimiter(UNAUTHENTICATED_BURST, UNAUTHENTICATED_PER_SECOND, nanoClock);
        this.idleLockSeconds = idleLockSeconds;
        this.server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        this.token = new SessionToken(random);
        this.guard = new RequestGuard(server.getAddress().getPort(), token);
        this.api = new ApiHandler(vault, idleLockSeconds, this::shutdownSoon, random, preloadedKeyFile);
        this.files = new StaticHandler(staticRoot);
        this.executor = Executors.newFixedThreadPool(THREADS, runnable -> new Thread(runnable, "http"));
        this.scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "web-maintenance");
            thread.setDaemon(true);
            return thread;
        });
        server.createContext("/", this::handle);
        server.setExecutor(executor);
    }

    /**
     * @param preloadedKeyFile key file given at start (--keyfile), used when a request brings none; may be null
     */
    public static WebServer start(VaultService vault, SecureRandom random, int idleLockSeconds, Path preloadedKeyFile)
            throws IOException {
        return start(vault, random, idleLockSeconds, STATIC_ROOT, preloadedKeyFile);
    }

    static WebServer start(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot) throws IOException {
        return start(vault, random, idleLockSeconds, staticRoot, null);
    }

    static WebServer start(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                           Path preloadedKeyFile) throws IOException {
        return start(vault, random, idleLockSeconds, staticRoot, preloadedKeyFile, WebServer::heapBeyondBudget);
    }

    static WebServer start(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                           Path preloadedKeyFile, BooleanSupplier memoryBudgetExceeded) throws IOException {
        return start(vault, random, idleLockSeconds, staticRoot, preloadedKeyFile, memoryBudgetExceeded, System::nanoTime);
    }

    /** For tests: with a memory budget probe and a clock of their own. */
    static WebServer start(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                           Path preloadedKeyFile, BooleanSupplier memoryBudgetExceeded, LongSupplier nanoClock)
            throws IOException {
        WebServer webServer = new WebServer(vault, random, idleLockSeconds, staticRoot, preloadedKeyFile,
                memoryBudgetExceeded, nanoClock);
        webServer.server.start();
        long checkSeconds = Math.max(1, Math.min(5, idleLockSeconds));
        webServer.scheduler.scheduleAtFixedRate(webServer::lockIfIdle, checkSeconds, checkSeconds, TimeUnit.SECONDS);
        return webServer;
    }

    public int port() {
        return server.getAddress().getPort();
    }

    /** The session token, for the {@link InstanceFile}. */
    String sessionToken() {
        return token.value();
    }

    /** The address to open in the browser, including the session token in the fragment. */
    public String launchUrl() {
        return guard.origin() + "/#token=" + token.value();
    }

    /** Blocks until the server has been stopped (Quit, memory budget or {@link #close()}). */
    public void awaitStop() throws InterruptedException {
        stopped.await();
    }

    private void handle(HttpExchange exchange) throws IOException {
        var headers = exchange.getRequestHeaders();
        String path = exchange.getRequestURI().getRawPath();
        RequestGuard.Verdict verdict = guard.check(exchange.getRequestMethod(), path,
                headers.getFirst("Host"), headers.getFirst("Origin"), headers.getFirst("Authorization"));
        if (verdict != RequestGuard.Verdict.AUTHENTICATED && !unauthenticated.tryAcquire()) {
            exchange.close(); // beyond the rate: closes the connection, no answer, no work
            return;
        }
        if (verdict == RequestGuard.Verdict.FORBIDDEN) {
            Http.reject(exchange);
            return;
        }
        try {
            dispatch(exchange, path, verdict);
        } finally {
            // Every handled request counts, since under the Epsilon GC nothing is ever freed.
            // Stop before the next operation could run out of memory.
            stopIfMemoryBudgetExceeded();
        }
    }

    private void dispatch(HttpExchange exchange, String path, RequestGuard.Verdict verdict) throws IOException {
        stopIfMemoryBudgetExceeded(); // never start an operation beyond the budget
        if (shuttingDown) {
            Http.sendError(exchange, 503, "The app is shutting down - please restart it");
            return;
        }
        if (path.equals(RequestGuard.INSTANCE_PATH)) {
            answerInstanceChallenge(exchange); // no activity: it carries no token
            return;
        }
        if (verdict == RequestGuard.Verdict.PUBLIC) {
            files.handle(exchange);
            return;
        }
        exchange.setAttribute(Http.AUTHENTICATED, Boolean.TRUE);
        lastActivityNanos = nanoClock.getAsLong();
        api.handle(exchange);
    }

    /**
     * {@code POST /api/instance} with a random nonce in {@value #NONCE_HEADER}: proves that
     * this server knows the session token, without sending it (see {@link InstanceFile}).
     */
    private void answerInstanceChallenge(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("POST")) {
            Http.sendError(exchange, 405, "Method not allowed");
            return;
        }
        String nonce = exchange.getRequestHeaders().getFirst(NONCE_HEADER);
        if (nonce == null || !SessionToken.FORMAT.matcher(nonce).matches()) {
            Http.sendError(exchange, 400, "Invalid nonce");
            return;
        }
        Http.sendPublic(exchange, 200, "text/plain; charset=utf-8", token.proof(nonce).getBytes(US_ASCII));
    }

    /** Locks the vault if no API request came for {@code idleLockSeconds}; runs periodically. */
    void lockIfIdle() {
        long idleNanos = nanoClock.getAsLong() - lastActivityNanos;
        if (idleNanos > TimeUnit.SECONDS.toNanos(idleLockSeconds) && vault.state() == VaultService.State.UNLOCKED) {
            vault.lock();
        }
    }

    private void stopIfMemoryBudgetExceeded() {
        if (!shuttingDown && memoryBudgetExceeded.getAsBoolean()) {
            vault.lock();
            System.err.println("Memory budget reached: vault locked, shutting down. Please restart the app.");
            shutdownSoon();
        }
    }

    static boolean heapBeyondBudget() {
        Runtime runtime = Runtime.getRuntime();
        long used = runtime.totalMemory() - runtime.freeMemory();
        return used > runtime.maxMemory() * MEMORY_BUDGET;
    }

    /** Stops after the current response has been sent. */
    private void shutdownSoon() {
        shuttingDown = true;
        scheduler.schedule(this::close, 200, TimeUnit.MILLISECONDS);
    }

    /** True once the server stops (Quit, memory budget or {@link #close()}). */
    boolean isShuttingDown() {
        return shuttingDown;
    }

    @Override
    public void close() {
        shuttingDown = true;
        vault.lock();
        server.stop(0);
        executor.shutdownNow();
        scheduler.shutdownNow();
        stopped.countDown();
    }
}
