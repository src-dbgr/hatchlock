package app.hatchlock.web;

import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Which locks let the last edits reach the sync folder first (concept folder-sync 3.4), and which come at once. */
class SyncLockWebTest {

    private static final Set<String> RECORDED = Set.of("announceLock", "syncBeforeLock", "lockVault");

    private final InMemoryVault vault = new InMemoryVault();
    private final List<String> calls = new CopyOnWriteArrayList<>();
    private final AtomicLong wall = new AtomicLong(System.currentTimeMillis());
    private final AtomicLong nanos = new AtomicLong();
    private volatile boolean syncFails;
    private WebServer server;

    @BeforeEach
    void start() throws Exception {
        VaultService recorded = (VaultService) Proxy.newProxyInstance(VaultService.class.getClassLoader(),
                new Class<?>[] {VaultService.class}, (proxy, method, args) -> {
                    if (RECORDED.contains(method.getName())) {
                        calls.add(method.getName());
                    }
                    if (syncFails && method.getName().equals("syncBeforeLock")) {
                        throw new IllegalStateException("no rule for this");
                    }
                    try {
                        return method.invoke(vault, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
        server = WebServer.start(recorded, new SecureRandom(), 600, "/web-test", null, () -> false, nanos::get, wall::get);
        TestVaults.create(vault, Secret.fromPassphrase("a long master passphrase".toCharArray()));
        assertEquals(VaultService.State.UNLOCKED, vault.state());
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private int post(String path) throws Exception {
        String token = server.launchUrl().substring(server.launchUrl().indexOf("#token=") + 7);
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + server.port() + path))
                    .header("Authorization", "Bearer " + token).POST(HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode();
        }
    }

    @Test
    void theUsersLockAndQuitLetEditsOutFirst() throws Exception {
        assertEquals(204, post("/api/lock"));
        assertEquals(List.of("syncBeforeLock", "lockVault"), calls);
        calls.clear();
        assertEquals(204, post("/api/quit"));
        assertEquals(List.of("syncBeforeLock", "lockVault"), calls.subList(0, 2));
    }

    @Test
    void theVaultIsLockedEvenIfThatFails() throws Exception {
        syncFails = true;
        post("/api/lock");
        assertEquals(VaultService.State.LOCKED, vault.state());
    }

    @Test
    void theIdleLockAndTheLockOnWakeAreAnnouncedAndNeverWait() {
        server.lockIfIdle();
        assertEquals(List.of(), calls, "not idle: nothing is announced");
        nanos.addAndGet(601_000_000_000L);
        server.lockIfIdle();
        assertEquals("announceLock", calls.getFirst());
        assertTrue(calls.contains("lockVault"));
        assertEquals(VaultService.State.LOCKED, vault.state());
        calls.clear();
        wall.addAndGet(3_600_000);
        server.lockIfClockJumped();
        assertEquals("announceLock", calls.getFirst());
        assertFalse(calls.contains("syncBeforeLock"));
    }
}
