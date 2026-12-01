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

/**
 * Local web server for the frontend and the API: loopback only, random port, a small
 * fixed thread pool (the vault itself is synchronized), bounded request time.
 * <ul>
 *   <li><b>Guard:</b> every request passes {@link RequestGuard} first.</li>
 *   <li><b>Auto-lock:</b> the vault locks itself after a period without API requests.</li>
 *   <li><b>Memory budget:</b> under the non-collecting Epsilon GC the heap only grows. When
 *       85 % are used, the vault is locked and the server shuts down instead of running
 *       into an OutOfMemoryError in the middle of an operation.</li>
 * </ul>
 */
public final class WebServer implements AutoCloseable {

    public static final int DEFAULT_IDLE_LOCK_SECONDS = 600;
    static final int THREADS = 4;

    static {
        // Limits of the JDK HTTP server; read once, when the first server is created.
        // A client that sends its request too slowly is disconnected (slowloris), and the
        // number of parallel connections and headers is bounded.
        System.setProperty("sun.net.httpserver.maxReqTime", System.getProperty("sun.net.httpserver.maxReqTime", "10"));
        System.setProperty("jdk.httpserver.maxConnections", System.getProperty("jdk.httpserver.maxConnections", "32"));
        System.setProperty("sun.net.httpserver.maxReqHeaders", System.getProperty("sun.net.httpserver.maxReqHeaders", "50"));
    }
    static final double MEMORY_BUDGET = 0.85;
    static final String STATIC_ROOT = "/web";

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
    private final CountDownLatch stopped = new CountDownLatch(1);

    private volatile long lastActivityNanos = System.nanoTime();
    private volatile boolean shuttingDown = false;

    private WebServer(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                      Path preloadedKeyFile, BooleanSupplier memoryBudgetExceeded) throws IOException {
        this.vault = vault;
        this.memoryBudgetExceeded = memoryBudgetExceeded;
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
        WebServer webServer = new WebServer(vault, random, idleLockSeconds, staticRoot, preloadedKeyFile,
                memoryBudgetExceeded);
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
        try {
            dispatch(exchange);
        } finally {
            // Every request counts - also rejected ones and static files - since under the
            // Epsilon GC nothing is ever freed. Stop before the next operation could run out of memory.
            stopIfMemoryBudgetExceeded();
        }
    }

    private void dispatch(HttpExchange exchange) throws IOException {
        stopIfMemoryBudgetExceeded(); // never start an operation beyond the budget
        if (shuttingDown) {
            Http.sendError(exchange, 503, "The app is shutting down - please restart it");
            return;
        }
        var headers = exchange.getRequestHeaders();
        String path = exchange.getRequestURI().getRawPath();
        RequestGuard.Verdict verdict = guard.check(exchange.getRequestMethod(), path,
                headers.getFirst("Host"), headers.getFirst("Origin"), headers.getFirst("Authorization"));
        if (verdict == RequestGuard.Verdict.FORBIDDEN) {
            Http.sendError(exchange, 403, "Forbidden");
            return;
        }
        if (!RequestGuard.isApi(path)) {
            files.handle(exchange);
            return;
        }
        lastActivityNanos = System.nanoTime();
        api.handle(exchange);
    }

    private void lockIfIdle() {
        long idleNanos = System.nanoTime() - lastActivityNanos;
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
