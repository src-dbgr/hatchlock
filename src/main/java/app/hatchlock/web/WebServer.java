package app.hatchlock.web;

import app.hatchlock.bridge.BridgeService;
import app.hatchlock.bridge.PairingStore;
import app.hatchlock.vault.VaultService;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/**
 * Local web server for the frontend and the API: loopback only, random port, a small
 * fixed thread pool (the vault itself is synchronized), bounded request time.
 * <ul>
 *   <li><b>Addresses:</b> the browser opens {@code http://localhost:<port>}. The server holds
 *       {@code 127.0.0.1:<port>} and {@code [::1]:<port>}, both, since a browser may resolve
 *       {@code localhost} to either ({@link LoopbackListeners}); two JDK servers share the
 *       handler, the guard, the token, the rate limits, the worker threads and the memory
 *       budget.</li>
 *   <li><b>Guard:</b> every request passes {@link RequestGuard} first.</li>
 *   <li><b>Rate limit:</b> requests without a valid session token pass a {@link RateLimiter}:
 *       rejected ones (and malformed page proof requests) one bucket, static files and the
 *       instance challenge another, the page proof a third, so a flood of rejected requests never
 *       blocks a page load, a second start or an open tab. Beyond the rate a request gets
 *       {@code 429} without any work. What a browser reports as loaded by another page counts as
 *       rejected. Requests with the token are limited only in how many wait for the vault at a time
 *       ({@link #VAULT_REQUESTS}), so the page proof is answered during a long operation too. Rejected requests are answered without reading their
 *       body.</li>
 *   <li><b>Auto-lock:</b> the vault locks itself after a period without API requests, and
 *       after the computer slept: idle time counts on the wall clock as well, and a jump of
 *       the wall clock between two observations ({@link #TIME_JUMP_MILLIS}) locks at once
 *       (DESIGN.md, section 10).</li>
 *   <li><b>Memory budget:</b> under the non-collecting Epsilon GC the heap only grows. When
 *       85 % are used, the vault is locked and the server shuts down instead of running
 *       into an OutOfMemoryError in the middle of an operation. The heap is checked after
 *       every request (rejected and rate-limited ones included) and once a second. Every
 *       connection costs memory before any of this code runs, so a local process opening
 *       connections fast enough can force this stop; that costs availability, nothing else.</li>
 * </ul>
 */
public final class WebServer implements AutoCloseable {

    public static final int DEFAULT_IDLE_LOCK_SECONDS = 300;
    /**
     * Two observations of the wall clock further apart than this (or going back by more than
     * this) mean that the process was not running in between: the computer slept, the process
     * was stopped, or the clock was set. The vault then locks. The clock is observed once a
     * second and at the start of every authenticated request, so normally the gap is about a
     * second. The value is far above that, because the observing thread can be delayed for
     * seconds without any sleep: an Argon2id run of a default unlock on a request thread (its
     * lanes are computed one after the other; see {@code WebServerTest}, which measures the gaps
     * during one), a busy machine or memory pressure must not lock a vault that was just
     * unlocked. The observer has a thread of its own that never waits for the vault, so a long
     * operation holding the vault does not delay it. A false alarm only costs an unlock. A
     * sleep shorter than this is not noticed, nor needed: the idle lock counts it on the wall
     * clock.
     */
    static final long TIME_JUMP_MILLIS = 30_000;
    /**
     * Requests with the token wait for the vault while an operation holds it, for as long as that takes. So
     * that they never use up the worker threads, only this many run or wait at a time (a browser opens at
     * most 6 connections to the app), beside one lock and one quit; any other is refused at once.
     */
    static final int VAULT_REQUESTS = 6;
    /** One more than all requests that may wait for the vault: the page proof never waits behind them. */
    static final int THREADS = VAULT_REQUESTS + 3;
    /** Asking for the state does not count as activity (see {@link #dispatch}). */
    static final String STATE_PATH = "/api/state";
    static final double MEMORY_BUDGET = 0.85;
    static final String STATIC_ROOT = "/web";
    /**
     * Each of these two buckets for requests without a valid token (rejected ones; static files
     * and the instance challenge): burst (a page load fetches about ten files) and rate per second.
     */
    static final int UNAUTHENTICATED_BURST = 64;
    static final int UNAUTHENTICATED_PER_SECOND = 16;
    /** Request header of the instance challenge (docs/API.md, {@code POST /api/instance}). */
    // protocol identifier from the original name (older instances send it); never change
    static final String NONCE_HEADER = "X-Spm-Nonce";
    /** Request header of the page proof (docs/API.md, {@code GET /api/proof}): the tab's random nonce. */
    static final String PROOF_NONCE_HEADER = "X-Hatchlock-Proof-Nonce";
    /**
     * Budget of the page proof: an open tab asks for one before every request that carries a secret
     * and at most once a second besides, so this is far above what a tab needs; a bucket of its own,
     * so that neither a page load nor a second start competes with it.
     */
    static final int PROOF_BURST = 64;
    static final int PROOF_PER_SECOND = 32;

    static {
        JdkServerLimits.apply(); // before the first HttpServer of this JVM, which reads them once
    }

    /** The IPv4 listener first, then the IPv6 one (if any), all on {@link #port}. */
    private final List<LoopbackListeners.Listener> listeners;
    private final int port;
    /** The {@code hosts=} line of the instance file. */
    private final String hosts;
    private final ExecutorService executor;
    private final ScheduledExecutorService scheduler;
    private final VaultService vault;
    private final SessionToken token;
    private final RequestGuard guard;
    private final ApiHandler api;
    private final BridgeService bridge;
    /** Copies a username, password or code for the bridge's copy; null: no clipboard */
    private volatile Predicate<char[]> clipboard;
    /** Clears what {@link #clipboard} copied and is still there (a lock, a vault switch) */
    private volatile Runnable clipboardClear = () -> { };
    private final StaticHandler files;
    private final int idleLockSeconds;
    /** true when the heap is used beyond {@link #MEMORY_BUDGET}; replaceable in tests */
    private final BooleanSupplier memoryBudgetExceeded;
    /** {@link System#nanoTime()}; replaceable in tests */
    private final LongSupplier nanoClock;
    /**
     * {@link System#currentTimeMillis()}; replaceable in tests. Unlike the monotonic clock it
     * advances while the computer sleeps (on macOS and Linux {@code nanoTime} does not).
     */
    private final LongSupplier wallClock;
    /** Guards {@link #lastClockMillis}: one observer at a time sees a jump. */
    private final Object clockCheck = new Object();
    private long lastClockMillis;
    /** Observes the wall clock; never waits for the vault (locking is left to the other threads). */
    private final ScheduledExecutorService clockObserver;
    /** Jumps seen so far, and (guarded by {@link #jumpLock}) jumps whose lock is done. */
    private final AtomicLong jumpsSeen = new AtomicLong();
    private final Object jumpLock = new Object();
    private long jumpsHandled;
    /** Requests the guard rejects, and malformed page proof requests. */
    private final RateLimiter rejected;
    /** Static files and the instance challenge: never drained by rejected requests. */
    private final RateLimiter publicRequests;
    /** Well-formed page proof requests: never drained by malformed or rejected ones or page loads. */
    private final RateLimiter proofRequests;
    /** Places for requests with the token (see {@link #VAULT_REQUESTS}); a lock and a quit have one each. */
    private final Semaphore vaultRequests = new Semaphore(VAULT_REQUESTS);
    private final Semaphore lockRequest = new Semaphore(1);
    private final Semaphore quitRequest = new Semaphore(1);
    private final CountDownLatch stopped = new CountDownLatch(1);
    /** Set by the first check that finds the budget exceeded: only that one stops the server. */
    private final AtomicBoolean memoryBudgetReached = new AtomicBoolean();

    private volatile long lastActivityNanos;
    private volatile long lastActivityMillis;
    private volatile boolean shuttingDown = false;

    private WebServer(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                      Path preloadedKeyFile, BooleanSupplier memoryBudgetExceeded, LongSupplier nanoClock,
                      LongSupplier wallClock, LoopbackListeners.Bound bound) throws IOException {
        this.vault = vault;
        this.memoryBudgetExceeded = memoryBudgetExceeded;
        this.nanoClock = nanoClock;
        this.wallClock = wallClock;
        this.lastActivityNanos = nanoClock.getAsLong();
        this.lastActivityMillis = wallClock.getAsLong();
        this.lastClockMillis = lastActivityMillis;
        this.rejected = new RateLimiter(UNAUTHENTICATED_BURST, UNAUTHENTICATED_PER_SECOND, nanoClock);
        this.publicRequests = new RateLimiter(UNAUTHENTICATED_BURST, UNAUTHENTICATED_PER_SECOND, nanoClock);
        this.proofRequests = new RateLimiter(PROOF_BURST, PROOF_PER_SECOND, nanoClock);
        this.idleLockSeconds = idleLockSeconds;
        this.listeners = bound.listeners();
        this.port = bound.port();
        this.hosts = bound.hosts();
        this.token = new SessionToken(random);
        this.guard = new RequestGuard(port, token);
        this.bridge = new BridgeService(vault, pairingStore(), random, java.time.Clock.systemDefaultZone(), nanoClock,
                new BridgeHooks());
        this.api = new ApiHandler(vault, idleLockSeconds, this::shutdownSoon, random, preloadedKeyFile, bridge);
        this.files = new StaticHandler(staticRoot);
        this.executor = Executors.newFixedThreadPool(THREADS, runnable -> new Thread(runnable, "http"));
        this.clockObserver = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "web-clock");
            thread.setDaemon(true);
            return thread;
        });
        this.scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "web-maintenance");
            thread.setDaemon(true);
            return thread;
        });
        for (LoopbackListeners.Listener listener : listeners) {
            // the listener's address for the instance challenge is fixed here, never taken from the request
            String address = listener.address();
            listener.server().createContext("/", exchange -> handle(exchange, address));
            listener.server().setExecutor(executor);
        }
        ApiHandler.sweepImportFiles(); // ciphertext left by an encrypted import that could not delete it
    }

    /** The pairings folder of the current user; null if it cannot be used (the bridge then says so). */
    private static PairingStore pairingStore() {
        try {
            return new PairingStore(PairingFolder.forCurrentUser());
        } catch (java.io.IOException | RuntimeException e) {
            return null;
        }
    }

    /**
     * What the bridge asks of the server (docs/concepts/browser-extension.md 5.2, 5.5): the auto-lock and the clock
     * check before every request, the memory budget, a released secret as activity (only within the budget, decided
     * by the bridge), opening the UI, the clipboard.
     */
    private final class BridgeHooks implements BridgeService.Hooks {
        @Override
        public void beforeRequest() {
            lockIfClockJumped();
            lockIfIdle();
        }

        @Override
        public boolean memoryLow() {
            stopIfMemoryBudgetExceeded();
            return shuttingDown;
        }

        @Override
        public void activity() {
            recordActivity();
        }

        @Override
        public void openUi() {
            if (shuttingDown) {
                return;
            }
            if (localhostAsExpected()) {
                BrowserLauncher.open(launchUrl());
            } else {
                BrowserLauncher.showPage(ExplanationPage.LOCALHOST_UNEXPECTED.html(), false);
            }
        }

        @Override
        public boolean copy(char[] text) {
            Predicate<char[]> target = clipboard;
            return target != null && target.test(text);
        }

        @Override
        public void clearCopies() {
            clipboardClear.run();
        }

        @Override
        public String vaultName() {
            return api.currentVaultName();
        }

        @Override
        public void later(Runnable task, java.time.Duration delay) {
            if (!shuttingDown) {
                scheduler.schedule(() -> runMaintenance(task), delay.toMillis(), TimeUnit.MILLISECONDS);
            }
        }
    }

    /** The browser bridge of this app (its socket is started by {@link BridgeEndpoint}). */
    public BridgeService bridge() {
        return bridge;
    }

    /** Where the path of the Pwned Passwords file is remembered (tests: another folder). */
    void breachFiles(BreachFileStore store) {
        api.breachFiles(store);
    }

    /** Test hook: how long a request waits for a join. */
    void joinAnswers(java.time.Duration longest) {
        api.joinAnswers(longest);
    }

    /** The registration of the browser connection that the Browsers dialog shows and changes. */
    public void browserHosts(app.hatchlock.bridge.host.BrowserHosts hosts) {
        api.browserHosts(hosts);
    }

    /**
     * How the bridge's {@code copy} copies a value (the system clipboard, cleared after 20 s if unchanged; false: no
     * clipboard) and how a lock clears what is still there.
     */
    public void clipboard(Predicate<char[]> target, Runnable clearAll) {
        this.clipboard = target;
        this.clipboardClear = clearAll;
    }

    /** For tests: encrypted exports with a lower scrypt work factor (fast, little memory). */
    void exportWorkFactor(int logN) {
        api.exportWorkFactor(logN);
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
        return start(vault, random, idleLockSeconds, staticRoot, preloadedKeyFile, memoryBudgetExceeded, nanoClock,
                System::currentTimeMillis);
    }

    /** For tests: with a memory budget probe, a monotonic clock and a wall clock of their own. */
    static WebServer start(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                           Path preloadedKeyFile, BooleanSupplier memoryBudgetExceeded, LongSupplier nanoClock,
                           LongSupplier wallClock) throws IOException {
        return start(vault, random, idleLockSeconds, staticRoot, preloadedKeyFile, memoryBudgetExceeded, nanoClock,
                wallClock, LoopbackListeners.open());
    }

    /** For tests: on listeners bound by the test. */
    static WebServer start(VaultService vault, SecureRandom random, int idleLockSeconds, String staticRoot,
                           Path preloadedKeyFile, BooleanSupplier memoryBudgetExceeded, LongSupplier nanoClock,
                           LongSupplier wallClock, LoopbackListeners.Bound bound) throws IOException {
        WebServer webServer;
        try {
            webServer = new WebServer(vault, random, idleLockSeconds, staticRoot, preloadedKeyFile,
                    memoryBudgetExceeded, nanoClock, wallClock, bound);
        } catch (IOException | RuntimeException e) {
            bound.listeners().forEach(listener -> LoopbackListeners.release(listener.server()));
            throw e;
        }
        webServer.listeners.forEach(listener -> listener.server().start());
        long checkSeconds = Math.max(1, Math.min(5, idleLockSeconds));
        webServer.scheduler.scheduleAtFixedRate(() -> webServer.runMaintenance(webServer::lockIfIdle),
                checkSeconds, checkSeconds, TimeUnit.SECONDS);
        // Lock on wake: observes the wall clock once a second on a thread of its own, which never
        // waits for the vault, so a long unlock on a request thread does not delay it.
        webServer.clockObserver.scheduleAtFixedRate(() -> webServer.runMaintenance(() -> {
            if (webServer.observeClock()) {
                webServer.scheduler.execute(() -> webServer.runMaintenance(webServer::lockIfJumped));
            }
        }), 1, 1, TimeUnit.SECONDS);
        // Also without requests that reach dispatch: rejected ones and connections the JDK
        // server closes by itself allocate memory as well.
        webServer.scheduler.scheduleAtFixedRate(() -> webServer.runMaintenance(webServer::stopIfMemoryBudgetExceeded),
                1, 1, TimeUnit.SECONDS);
        // every lock (idle, on wake, from the UI) ends the browser sessions and wipes their keys within a second
        webServer.scheduler.scheduleAtFixedRate(() -> webServer.runMaintenance(webServer.bridge::sweep),
                1, 1, TimeUnit.SECONDS);
        return webServer;
    }

    public int port() {
        return port;
    }

    /** The {@code hosts=} line of the instance file: {@code 127.0.0.1,::1}, or {@code 127.0.0.1} (Linux without IPv6). */
    String hosts() {
        return hosts;
    }

    /** The fixed address texts of the listeners, for tests: {@code 127.0.0.1:P} first, then {@code [::1]:P}. */
    List<String> listenerAddresses() {
        return listeners.stream().map(LoopbackListeners.Listener::address).toList();
    }

    /** {@code http://localhost:<port>}, the origin of the app. */
    public String origin() {
        return guard.origin();
    }

    /**
     * Why the browser app must not start on this system, decided before the vault is opened or any
     * port is bound (docs/concepts/unlock-and-recovery.md, sections 6.2 and 6.3): a Java setting
     * that forces IPv4, a Linux IPv6 stack without {@code ::1}, or a {@code localhost} that does
     * not resolve to {@code 127.0.0.1} and {@code ::1} only.
     */
    public static Optional<ExplanationPage> startRefusal() {
        try {
            LoopbackListeners.plan(LoopbackListeners.Platform.SYSTEM);
        } catch (WebModeRefusedException e) {
            return Optional.of(e.page());
        }
        return localhostAsExpected() ? Optional.empty() : Optional.of(ExplanationPage.LOCALHOST_UNEXPECTED);
    }

    /** The safety net before any {@code localhost} address is opened (concept, section 6.3). */
    static boolean localhostAsExpected() {
        return InstanceFile.resolvesToLoopbackOnly(InstanceFile.Network.SYSTEM);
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

    /** @param listener the fixed address text of the listener that accepted the connection */
    private void handle(HttpExchange exchange, String listener) throws IOException {
        var headers = exchange.getRequestHeaders();
        String path = exchange.getRequestURI().getRawPath();
        RequestGuard.Verdict verdict = guard.check(exchange.getRequestMethod(), path,
                headers.getFirst("Host"), headers.getFirst("Origin"), headers.getFirst("Authorization"), listener);
        try {
            if (verdict == RequestGuard.Verdict.FORBIDDEN) {
                if (rejected.tryAcquire()) {
                    Http.reject(exchange);
                } else {
                    Http.tooManyRequests(exchange); // beyond the rate: no work
                }
                return;
            }
            if (verdict == RequestGuard.Verdict.PUBLIC && !bucketFor(exchange, path).tryAcquire()) {
                Http.tooManyRequests(exchange);
                return;
            }
            dispatch(exchange, path, verdict, listener);
        } finally {
            // Every request counts, rejected ones included, since under the Epsilon GC nothing
            // is ever freed. Stop before the next operation could run out of memory.
            stopIfMemoryBudgetExceeded();
        }
    }

    /**
     * Whether a browser says that another page made this request (another port of {@code localhost} included),
     * other than by opening the app in a tab, as the launcher's private page does.
     */
    private static boolean fromAnotherPage(HttpExchange exchange) {
        var headers = exchange.getRequestHeaders();
        String site = headers.getFirst("Sec-Fetch-Site");
        return ("cross-site".equals(site) || "same-site".equals(site))
                && !("navigate".equals(headers.getFirst("Sec-Fetch-Mode"))
                        && "document".equals(headers.getFirst("Sec-Fetch-Dest")));
    }

    /**
     * The bucket a request without a token is charged to. What another website loads (images, frames) counts as
     * rejected, so it cannot use up the budget of the app's own page load. A page proof request with another method or
     * without a well-formed nonce counts as rejected: any website can send one (a GET without
     * {@code Origin}), but not the nonce header, so it cannot use up the budget the open tab depends on.
     */
    private RateLimiter bucketFor(HttpExchange exchange, String path) {
        if (!RequestGuard.PROOF_PATH.equals(path)) {
            return fromAnotherPage(exchange) ? rejected : publicRequests;
        }
        return exchange.getRequestMethod().equals("GET") && pageProofNonce(exchange) != null ? proofRequests : rejected;
    }

    /** The nonce of a page proof request, or null if it is missing or malformed. */
    private static String pageProofNonce(HttpExchange exchange) {
        String nonce = exchange.getRequestHeaders().getFirst(PROOF_NONCE_HEADER);
        return nonce != null && SessionToken.FORMAT.matcher(nonce).matches() ? nonce : null;
    }

    private void dispatch(HttpExchange exchange, String path, RequestGuard.Verdict verdict, String listener)
            throws IOException {
        stopIfMemoryBudgetExceeded(); // never start an operation beyond the budget
        if (shuttingDown) {
            Http.sendError(exchange, 503, "The app is shutting down - please restart it");
            return;
        }
        if (path.equals(RequestGuard.INSTANCE_PATH)) {
            answerInstanceChallenge(exchange, listener); // no activity: it carries no token
            return;
        }
        if (path.equals(RequestGuard.PROOF_PATH)) {
            answerPageProof(exchange); // no activity: it carries no token
            return;
        }
        if (verdict == RequestGuard.Verdict.PUBLIC) {
            files.handle(exchange);
            return;
        }
        Semaphore places = placesFor(exchange.getRequestMethod(), path);
        if (!places.tryAcquire()) {
            Http.tooManyRequests(exchange); // no activity; a lock that already waits will still be done
            return;
        }
        try {
            exchange.setAttribute(Http.AUTHENTICATED, Boolean.TRUE);
            answerApi(exchange, path);
        } finally {
            places.release();
        }
    }

    /** Locking and quitting never compete with the requests that may be waiting for the vault. */
    private Semaphore placesFor(String method, String path) {
        return switch (method + " " + path) {
            case "POST /api/lock" -> lockRequest;
            case "POST /api/quit" -> quitRequest;
            default -> vaultRequests;
        };
    }

    /** A request with the token that has its place: may wait for the vault. */
    private void answerApi(HttpExchange exchange, String path) throws IOException {
        // Before this request counts as activity: the first request after a sleep (or after
        // the idle time) must not overtake the next tick of the maintenance task and keep
        // the vault open.
        lockIfClockJumped();
        lockIfIdle();
        // Asking for the state is no activity: the tab asks when it becomes visible again, and
        // that must not restart the idle time. Nor is asking for a one-time code: an open code view
        // asks once per period and must not keep the vault unlocked (concept 4.1). Nor are the lists that a
        // page loads again when the folder sync took something in.
        if (!ApiHandler.passive(exchange.getRequestMethod(), path)) {
            recordActivity();
        }
        try {
            api.handle(exchange);
        } finally {
            // A lock or a vault switch of this request ends the browser sessions at once, on the maintenance
            // thread: the bridge may wait up to 2 s for a pairing file held by another instance, and this
            // request must not wait with it.
            scheduler.execute(() -> runMaintenance(bridge::sweep));
        }
    }

    /** Answer to the instance challenge: the proof, the name of the open vault and the version. */
    record InstanceProof(String proof, String vault, String version) {
    }

    /**
     * {@code POST /api/instance} with a random nonce in {@value #NONCE_HEADER}: proves that
     * this server knows the session token, without sending it, and names the open vault, so
     * that a second start never needs to send the token at all (see {@link InstanceFile}).
     * Challenge v2: the proof is bound to {@code listener}, the fixed address text of the listener
     * that accepted the connection ({@link SessionToken#proofV2}), never to the {@code Host} header,
     * which the client chooses; a program squatting the other address family cannot relay it.
     */
    private void answerInstanceChallenge(HttpExchange exchange, String listener) throws IOException {
        if (!exchange.getRequestMethod().equals("POST")) {
            Http.sendError(exchange, 405, "Method not allowed");
            return;
        }
        String nonce = exchange.getRequestHeaders().getFirst(NONCE_HEADER);
        if (nonce == null || !SessionToken.FORMAT.matcher(nonce).matches()) {
            Http.sendError(exchange, 400, "Invalid nonce");
            return;
        }
        Http.sendJson(exchange, 200, new InstanceProof(SessionToken.proofV2(token.value(), nonce, listener),
                api.currentVaultName(), app.hatchlock.Version.current().orElse("unknown")));
    }

    /**
     * {@code GET /api/proof} with a random nonce in {@value #PROOF_NONCE_HEADER}: proves to an open tab
     * that this is the app whose token it holds, without the tab sending the token
     * ({@link SessionToken#pageProof}, bound to the app's origin). The tab asks before it sends its token
     * or a secret; a program that took the address after the app stopped cannot answer it.
     */
    private void answerPageProof(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("GET")) {
            Http.sendError(exchange, 405, "Method not allowed");
            return;
        }
        String nonce = pageProofNonce(exchange);
        if (nonce == null) {
            Http.sendError(exchange, 400, "Invalid nonce");
            return;
        }
        Http.sendJson(exchange, 200, java.util.Map.of("proof", SessionToken.pageProof(token.value(), nonce, guard.origin())));
    }

    /**
     * Locks the vault if no API request came for {@code idleLockSeconds}; runs periodically and
     * before every authenticated request. Idle time is the larger of the monotonic and the
     * wall-clock time since the last request, so time asleep counts (the monotonic clock stops
     * during sleep on macOS and Linux) and setting the clock back does not extend it.
     */
    void lockIfIdle() {
        // state() waits while another thread uses the vault (a long unlock): the idle time is
        // checked again afterwards, since that unlock was a request, i.e. activity
        if (isIdle()) {
            vault.announceLock(); // state() would wait for a sync cycle as well
            if (holdsSomething(vault.state()) && isIdle()) {
                vault.lockVault();
            }
        }
    }

    /**
     * Whether the vault holds keys or a recovery code that a lock must wipe: unlocked, in the recover flow ({@code RECOVERING}), or before it
     * exists with a recovery code offered for its creation. Only {@code LOCKED} and {@code TOO_NEW}
     * hold nothing.
     */
    static boolean holdsSomething(VaultService.State state) {
        return state != VaultService.State.LOCKED && state != VaultService.State.TOO_NEW;
    }

    /** An authenticated request: the idle time starts again. */
    void recordActivity() {
        lastActivityNanos = nanoClock.getAsLong();
        lastActivityMillis = wallClock.getAsLong();
    }

    private boolean isIdle() {
        long idleNanos = Math.max(nanoClock.getAsLong() - lastActivityNanos,
                TimeUnit.MILLISECONDS.toNanos(wallClock.getAsLong() - lastActivityMillis));
        return idleNanos > TimeUnit.SECONDS.toNanos(idleLockSeconds);
    }

    /**
     * Lock on wake, as done before every authenticated request (and by tests): observes the wall
     * clock, then locks if this or any earlier observation saw a jump whose lock is not done yet.
     */
    void lockIfClockJumped() {
        observeClock();
        lockIfJumped();
    }

    /**
     * Observes the wall clock: a move by more than {@link #TIME_JUMP_MILLIS} (either way) since
     * the last observation means that the process was not running in between (sleep, a stopped
     * process) or the clock was set. Never waits for the vault.
     *
     * @return true if this observation saw a jump (the vault must be locked)
     */
    boolean observeClock() {
        synchronized (clockCheck) {
            long now = wallClock.getAsLong();
            long gap = now - lastClockMillis;
            lastClockMillis = now;
            if (Math.abs(gap) <= TIME_JUMP_MILLIS) {
                return false;
            }
            jumpsSeen.incrementAndGet();
            System.err.println("Locking the vault: the clock jumped by " + gap / 1000
                    + " s (the computer slept, or the clock was set).");
            return true;
        }
    }

    /**
     * Locks the vault if a jump was seen and its lock is not done yet. One thread at a time: a
     * request that comes while another thread locks waits until the vault is locked, and only
     * then goes on, so no request is served between a jump being seen and the lock.
     */
    void lockIfJumped() {
        synchronized (jumpLock) {
            long seen = jumpsSeen.get();
            if (jumpsHandled < seen) {
                vault.announceLock();
                if (holdsSomething(vault.state())) {
                    vault.lockVault();
                }
                jumpsHandled = seen;
            }
        }
    }

    /**
     * Runs a periodic task so that a failure never ends it: a scheduled task that throws is
     * never run again, which would leave the vault unlocked for good. An exception is logged
     * and the task keeps running; an {@link Error} (OutOfMemoryError above all) locks the vault
     * and stops the server.
     */
    void runMaintenance(Runnable task) {
        try {
            task.run();
        } catch (Exception e) {
            System.err.println("Maintenance task failed (" + e.getClass().getSimpleName() + "), retrying.");
        } catch (Throwable e) {
            try {
                System.err.println("Fatal error (" + e.getClass().getSimpleName() + "): vault locked, shutting down.");
            } finally {
                close();
            }
        }
    }

    void stopIfMemoryBudgetExceeded() {
        // Several worker threads and the scheduler check at the same time: one of them stops.
        if (!shuttingDown && memoryBudgetExceeded.getAsBoolean() && memoryBudgetReached.compareAndSet(false, true)) {
            shuttingDown = true; // first: from now on no request is served, also while the vault is being locked
            vault.lockVault();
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
        try {
            vault.lockVault();
        } finally {
            listeners.forEach(listener -> listener.server().stop(0));
            executor.shutdownNow();
            scheduler.shutdownNow();
            clockObserver.shutdownNow();
            stopped.countDown();
        }
    }
}
