package app.hatchlock.vault;

import app.hatchlock.sync.SyncSetupException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.InstantSource;
import java.util.List;
import java.util.NoSuchElementException;

import static app.hatchlock.vault.HeldSlots.reEntry;
import static app.hatchlock.vault.HeldSlots.secret;
import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.master;
import static app.hatchlock.vault.SyncedDevices.notes;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Another computer is removed from the sync (concept folder-sync 7.4). */
class SyncRemoveDeviceTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private SqliteVault mac;
    private SqliteVault pc;

    @BeforeEach
    void twoComputers() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example");
        pc = devices.join("pc", "mac");
        sync(mac);
        sync(pc);
        sync(mac);
    }

    @AfterEach
    void close() {
        mac.close();
        pc.close();
    }

    private static SyncCycle.Report sync(SqliteVault vault) {
        return new SyncCycle(vault, InstantSource.system()).run();
    }

    private static List<String> labels(SqliteVault vault) {
        return vault.syncDetails().devices().stream().map(SyncDetails.Device::label).toList();
    }

    @Test
    void theOtherStopsOnceItTakesTheMarkInAndKeepsItsVault() throws Exception {
        mac.removeDevice(reEntry(), device(pc));
        assertEquals(List.of("mac"), labels(mac));
        assertEquals(List.of(), mac.newDevices(), "whoever removed it knows it");
        assertNull(sync(mac).problem());

        edit(pc, "a.example", "by pc");
        assertEquals(SyncCycle.Problem.REMOVED, sync(pc).problem());
        assertEquals("[by pc]", notes(pc, "a.example"));
        assertNull(sync(mac).problem());
        assertEquals("[one]", notes(mac, "a.example"));

        // set up again, it brings what it had
        pc.forgetSync(pc.syncToken());
        pc.setUpSync(dir.resolve("cloud"), "family", "pc again");
        assertNull(sync(pc).problem());
        assertNull(sync(mac).problem());
        assertEquals("[by pc]", notes(mac, "a.example"));
    }

    @Test
    void onlyAPresentFileThatIsInTheVaultCountsAsTakenIn() throws Exception {
        String id = device(pc);
        java.nio.file.Path file = devices.exchange().resolve(id + ".hlsync");
        SyncCycle cycle = new SyncCycle(mac, InstantSource.system());
        assertEquals(java.util.Set.of(), cycle.takenIn(), "nobody looked yet");
        cycle.run();
        assertEquals(java.util.Set.of(id), cycle.takenIn());
        cycle.run(); // nothing new
        assertEquals(java.util.Set.of(id), cycle.takenIn());

        byte[] content = java.nio.file.Files.readAllBytes(file);
        java.nio.file.Files.delete(file);
        cycle.run();
        assertEquals(java.util.Set.of(), cycle.takenIn(), "absent");
        java.nio.file.Files.createDirectory(file);
        cycle.run();
        assertEquals(java.util.Set.of(), cycle.takenIn(), "something else");
        java.nio.file.Files.delete(file);
        content[content.length - 1] ^= 1;
        java.nio.file.Files.write(file, content);
        SyncCycle anew = new SyncCycle(mac, InstantSource.system());
        anew.run();
        anew.run(); // not reported a second time
        assertEquals(java.util.Set.of(), anew.takenIn(), "damaged");
    }

    @Test
    void anOlderFileThatWasPutBackIsNotItsLatest() throws Exception {
        String id = device(pc);
        java.nio.file.Path file = devices.exchange().resolve(id + ".hlsync");
        SyncCycle cycle = new SyncCycle(mac, InstantSource.system());
        cycle.run();
        byte[] old = java.nio.file.Files.readAllBytes(file);
        edit(pc, "a.example", "by pc");
        sync(pc);
        cycle.run();
        assertEquals(java.util.Set.of(id), cycle.takenIn());
        java.nio.file.Files.write(file, old);
        cycle.run();
        assertEquals(java.util.Set.of(), cycle.takenIn(), "merged before by this cycle");
        SyncCycle anew = new SyncCycle(mac, InstantSource.system());
        anew.run();
        assertEquals(java.util.Set.of(), anew.takenIn(), "known from the vault only");
    }

    @Test
    void whatItBroughtBeforeStays() throws Exception {
        edit(pc, "a.example", "by pc");
        sync(pc);
        sync(mac);
        mac.removeDevice(reEntry(), device(pc));
        sync(mac);
        assertEquals("[by pc]", notes(mac, "a.example"));
    }

    @Test
    void onlyAnotherActiveComputerAndOnlyWithTheMaster() throws Exception {
        String other = device(pc);
        assertThrows(WrongMasterException.class, () -> mac.removeDevice(new ReEntry.Master(secret("not this one"), null), other));
        assertThrows(NoSuchElementException.class, () -> mac.removeDevice(reEntry(), device(mac)));
        assertThrows(NoSuchElementException.class, () -> mac.removeDevice(reEntry(), "00000000"));
        assertEquals(List.of("mac", "pc"), labels(mac));
        mac.removeDevice(reEntry(), other);
        assertThrows(NoSuchElementException.class, () -> mac.removeDevice(reEntry(), other));
        sync(mac);
        sync(pc);
        assertThrows(SyncSetupException.class, () -> pc.removeDevice(reEntry(), device(mac)));
    }

    @Test
    void aWaitingUnlockMethodOfAnotherComputerGoesOnWaiting() throws Exception {
        pc.changeMaster(master(), secret("another long passphrase"), null);
        sync(pc);
        sync(mac);
        int waiting = mac.heldSlotChanges().size();
        mac.removeDevice(reEntry(), device(pc));
        assertEquals(waiting, mac.heldSlotChanges().size());
        sync(mac);
        assertEquals(waiting, mac.heldSlotChanges().size());
    }
}
