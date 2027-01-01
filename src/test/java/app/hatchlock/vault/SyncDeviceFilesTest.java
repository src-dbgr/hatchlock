package app.hatchlock.vault;

import app.hatchlock.sync.Envelope;
import app.hatchlock.vault.SyncDetails.DeviceFile;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.InstantSource;
import java.util.List;
import java.util.Map;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the user sees of every other computer: when its latest state was made and how its file is (concept folder-sync 9.1). */
class SyncDeviceFilesTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private SqliteVault mac;
    private SqliteVault pc;
    private Instant now = Instant.now();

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

    private static SyncDetails.Device seen(SqliteVault by, String id) {
        return by.syncDetails().devices().stream().filter(d -> d.id().equals(id)).findFirst().orElseThrow();
    }

    private static Instant heard(SqliteVault by, SqliteVault of) {
        return seen(by, device(of)).heard();
    }

    private Path fileOf(SqliteVault vault) {
        return devices.exchange().resolve(device(vault) + ".hlsync");
    }

    private DeviceFile look(SyncCycle cycle) {
        cycle.run();
        return cycle.found().files().get(device(pc));
    }

    private SyncCycle cycle() {
        return new SyncCycle(mac, () -> now);
    }

    // ---- when

    @Test
    void theTimeIsThatOfTheLatestStateTheVaultHolds() throws Exception {
        Instant first = heard(mac, pc);
        assertNotNull(first);
        assertNull(seen(mac, device(mac)).heard(), "this computer is not heard of");
        edit(pc, "a.example", "by pc");
        Instant before = Instant.now();
        sync(pc);
        assertEquals(first, heard(mac, pc), "not here yet");
        sync(mac);
        Instant second = heard(mac, pc);
        assertFalse(second.isBefore(before.minusSeconds(1)) || second.isAfter(Instant.now()), second.toString());

        String id = device(mac);
        mac.close();
        mac = SyncedDevices.open(devices.file("mac"));
        assertEquals(second, heard(mac, pc), "kept over a restart");
        assertEquals(id, device(mac), "and the id too");
    }

    @Test
    void aTimeThatCannotBeWrittenCostsNeitherTheMergeNorTheId() throws Exception {
        String id = device(mac);
        Instant first = heard(mac, pc);
        edit(pc, "a.example", "by pc");
        sync(pc);
        Path config = mac.syncConfigForTest();
        Path aside = dir.resolve("aside.json");
        mac.beforeHearForTest(() -> { // the write itself fails
            try {
                Files.move(config, aside);
                Files.createDirectories(config.resolve("in the way"));
            } catch (java.io.IOException e) {
                throw new AssertionError(e);
            }
        });
        assertEquals(1, mac.mergeSnapshots(devices.pullAll(mac)).updated());
        mac.beforeHearForTest(() -> {
        });
        assertTrue(Files.isDirectory(config), "not written");
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.move(aside, config);
        assertEquals("[by pc]", SyncedDevices.notes(mac, "a.example"));
        assertNotNull(first);
        assertNull(heard(mac, pc), "the time of an earlier state is not shown for this one");
        mac.close();
        mac = SyncedDevices.open(devices.file("mac"));
        assertEquals(id, device(mac));
        edit(pc, "a.example", "again");
        sync(pc);
        sync(mac);
        assertNotNull(heard(mac, pc));
    }

    @Test
    void aRestoredVaultHasNoTimeUntilItHoldsThatStateAgain() throws Exception {
        mac.close();
        Path backup = Files.copy(devices.file("mac"), dir.resolve("backup.db"));
        mac = SyncedDevices.open(devices.file("mac"));
        edit(pc, "a.example", "by pc");
        sync(pc);
        sync(mac);
        Instant latest = heard(mac, pc);
        mac.close();
        Files.copy(backup, devices.file("mac"), StandardCopyOption.REPLACE_EXISTING);
        mac = SyncedDevices.open(devices.file("mac"));
        assertEquals("[one]", SyncedDevices.notes(mac, "a.example"));
        assertNull(heard(mac, pc));
        sync(mac);
        assertEquals(latest, heard(mac, pc));
    }

    // ---- how its file is

    @Test
    void everyStateOfAFileIsTold() throws Exception {
        SyncCycle cycle = cycle();
        assertEquals(Map.of(), cycle.found().files(), "nobody looked yet");
        Path file = fileOf(pc);
        assertEquals(DeviceFile.TAKEN_IN, look(cycle));
        byte[] old = Files.readAllBytes(file);
        edit(pc, "a.example", "by pc");
        sync(pc);
        byte[] latest = Files.readAllBytes(file);
        assertEquals(DeviceFile.TAKEN_IN, look(cycle));
        Files.write(file, old);
        assertEquals(DeviceFile.OLDER, look(cycle));
        assertEquals(DeviceFile.OLDER, look(cycle()), "known from the vault only");

        Path placeholder = Files.createFile(file.resolveSibling("." + file.getFileName() + ".icloud"));
        Files.write(file, latest);
        assertEquals(DeviceFile.TAKEN_IN, look(cycle()), "whatever lies beside it");
        Files.delete(file);
        assertEquals(DeviceFile.WAITING, look(cycle));
        Files.delete(placeholder);
        assertEquals(DeviceFile.MISSING, look(cycle));
        Files.createDirectory(file);
        assertEquals(DeviceFile.UNREADABLE, look(cycle));
        Files.delete(file);
        Files.writeString(file, "something else");
        assertEquals(DeviceFile.UNREADABLE, look(cycle()));
        Files.copy(fileOf(mac), file, StandardCopyOption.REPLACE_EXISTING);
        SyncCycle again = cycle();
        again.run(); // the same snapshot twice: one of the names waits for the next run
        assertEquals(DeviceFile.NOT_ITS_OWN, look(again));

        byte[] damaged = latest.clone();
        damaged[damaged.length - 1] ^= 1;
        Files.write(file, damaged);
        SyncCycle anew = cycle();
        assertEquals(DeviceFile.UNREADABLE, look(anew));
        assertEquals(DeviceFile.UNREADABLE, look(anew), "not reported a second time, but still told");
        Files.write(file, latest);
        now = now.plusSeconds(4000);
        assertEquals(DeviceFile.TAKEN_IN, look(anew));
        anew.changingForTest(name -> true);
        edit(pc, "a.example", "again");
        sync(pc);
        assertEquals(DeviceFile.WAITING, look(anew));
    }

    @Test
    void aMissingFolderTellsNothing() throws Exception {
        SyncCycle cycle = cycle();
        look(cycle);
        Path away = dir.resolve("away");
        Files.move(devices.exchange(), away);
        assertEquals(SyncCycle.Problem.NO_FOLDER, cycle.run().problem());
        assertEquals(Map.of(), cycle.found().files());
        Files.move(away, devices.exchange());
        assertEquals(DeviceFile.TAKEN_IN, look(cycle));
    }

    /** A file as another key would make it; its tag is wrong as well, which nobody finds out. */
    private static byte[] otherEpoch(byte[] file) throws Exception {
        Envelope.Header header = Envelope.parse(file);
        byte[] salt = header.unlock().tokenSalt().clone();
        salt[0] ^= 1;
        return Envelope.encode(new byte[32], header.dev(), header.seq(), header.ident(), new Envelope.Unlock(salt,
                header.unlock().m(), header.unlock().t(), header.unlock().p(), header.unlock().slots()), new byte[4096]);
    }

    @Test
    void aFileWithAnotherKeyIsToldUnderAnyName() throws Exception {
        byte[] other = otherEpoch(Files.readAllBytes(fileOf(pc)));
        Path stranger = devices.exchange().resolve("0badc0de.hlsync");
        SyncCycle cycle = cycle();
        assertEquals(DeviceFile.TAKEN_IN, look(cycle));
        Files.write(stranger, other);
        assertEquals(DeviceFile.TAKEN_IN, look(cycle), "it was taken in before");
        assertTrue(cycle.found().otherKey());
        look(cycle);
        assertTrue(cycle.found().otherKey(), "also while it is not read again");
        Files.delete(stranger);
        look(cycle);
        assertTrue(cycle.found().otherKey(), "until the user decides");
        cycle.ignore(java.util.Set.of(cycle.found().pausing().getFirst().id()));
        look(cycle);
        assertFalse(cycle.found().otherKey());

        Files.write(fileOf(pc), other);
        assertEquals(DeviceFile.OTHER_KEY, look(cycle()));
    }

    // ---- what was brought

    @Test
    void theComputersWhoseFilesWereMergedAreNamed() throws Exception {
        edit(pc, "a.example", "by pc");
        sync(pc);
        SnapshotsOutcome merged = sync(mac).merged();
        assertEquals(List.of(device(pc)), merged.from());
        assertEquals(1, merged.updated());
        edit(mac, "a.example", "by mac");
        assertEquals(List.of(), sync(mac).merged().from(), "only its own");
        assertNotEquals(device(pc), device(mac));
    }
}
