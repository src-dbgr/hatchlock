package app.hatchlock.vault;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What a command that ends must do itself, since a sync cycle remembers it in memory only. */
class FolderSyncTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private Instant now = Instant.now();
    private Duration waited = Duration.ZERO;
    private final AtomicInteger told = new AtomicInteger();

    @BeforeEach
    void start() throws Exception {
        devices = new SyncedDevices(dir);
    }

    private FolderSync command(SqliteVault vault) {
        return new FolderSync(vault, () -> now, time -> {
            now = now.plus(time);
            waited = waited.plus(time);
        });
    }

    /** As iCloud leaves it when it frees space. */
    private void evictOwnFile(SqliteVault vault) throws Exception {
        String name = device(vault) + ".hlsync";
        Files.move(devices.exchange().resolve(name), devices.exchange().resolve("." + name + ".icloud"));
    }

    @Test
    void anEditGoesOutAfterTwoMinutesThoughTheOwnFileIsNotDownloaded() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example")) {
            assertNull(command(mac).now(told::incrementAndGet).problem());
            evictOwnFile(mac);
            edit(mac, "a.example", "by mac");
            FolderSync.Outcome outcome = command(mac).now(told::incrementAndGet);
            assertNull(outcome.problem());
            assertTrue(outcome.published());
            assertEquals(1, told.get());
            assertTrue(waited.compareTo(SyncCycle.OWN_UNREAD) >= 0, waited.toString());
        }
    }

    @Test
    void leaveWaitsForItToo() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example")) {
            command(mac).now(told::incrementAndGet);
            evictOwnFile(mac);
            edit(mac, "a.example", "by mac");
            assertNull(command(mac).leave(told::incrementAndGet).problem());
            assertNull(mac.syncDetails().folder());
            assertTrue(waited.compareTo(SyncCycle.OWN_UNREAD) >= 0, waited.toString());
        }
    }

    @Test
    void aSnapshotThatNeverArrivedGoesOutWithTheNextCommand() throws Exception {
        try (SqliteVault mac = devices.first("mac", "a.example")) {
            command(mac).now(told::incrementAndGet);
            edit(mac, "a.example", "by mac");
            mac.makeSnapshot(); // killed before it was copied
            assertFalse(command(mac).standing().unpublished(), "why the status must not say that all is in the folder");
            FolderSync.Outcome outcome = command(mac).now(told::incrementAndGet);
            assertNull(outcome.problem());
            assertTrue(outcome.published());
            assertEquals(Duration.ZERO, waited);
        }
    }

    @Test
    void aVaultWithoutBackgroundSyncNeverSyncsByItself() throws Exception {
        devices.first("mac", "a.example").close();
        try (SwitchableVault app = SwitchableVault.withoutBackgroundSync(new VaultDirectory(dir.resolve("mac")), "vault",
                new app.hatchlock.FastTestKdf(), SyncedDevices.RANDOM)) {
            app.unlockVault(SyncedDevices.master());
            Thread.sleep(300);
            assertFalse(Files.exists(devices.exchange()) && Files.list(devices.exchange()).findAny().isPresent());
            assertTrue(app.folderSync().now(told::incrementAndGet).published());
        }
    }
}
