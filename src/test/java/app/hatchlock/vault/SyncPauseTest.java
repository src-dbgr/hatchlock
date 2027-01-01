package app.hatchlock.vault;

import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.vault.SyncCycle.Problem;
import app.hatchlock.vault.SyncCycle.Report;
import app.hatchlock.vault.SyncDetails.DeviceFile;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.notes;
import static app.hatchlock.vault.TestVaults.unknown;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A file with a key that the vault never had keeps the others' files out until the user decides (concept folder-sync 7.2). */
class SyncPauseTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private SqliteVault mac;
    private SqliteVault pc;
    private SyncCycle cycle;
    private Duration later = Duration.ZERO;

    @BeforeEach
    void twoComputers() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example");
        pc = devices.join("pc", "mac");
        for (SqliteVault vault : List.of(mac, pc, mac, pc, mac)) {
            assertNull(cycleOf(vault).run().problem());
        }
        cycle = cycleOf(mac);
    }

    @AfterEach
    void close() {
        mac.close();
        pc.close();
    }

    private SyncCycle cycleOf(SqliteVault vault) {
        return new SyncCycle(vault, () -> Instant.now().plus(later));
    }

    private Path file(String name) {
        return devices.exchange().resolve(name);
    }

    private Path fileOf(SqliteVault vault) {
        return file(ExchangeFolder.nameOf(device(vault)));
    }

    private byte[] unknownOfThePc(int key) throws Exception {
        return unknown(Files.readAllBytes(fileOf(pc)), key, 0);
    }

    /** The pc publishes an edit, as someone with the former key could. */
    private void editOfThePc(String notes) throws Exception {
        edit(pc, "a.example", notes);
        devices.publish(pc);
    }

    private Report paused() {
        Report report = cycle.run();
        assertEquals(Problem.OTHER_KEY, report.problem(), report.detail());
        assertEquals("[one]", notes(mac, "a.example"), "nothing of the others is merged");
        return report;
    }

    private void goesOn(String notes) {
        Report report = cycle.run();
        assertNull(report.problem(), report.detail());
        assertEquals("[" + notes + "]", notes(mac, "a.example"));
        assertEquals(List.of(), cycle.found().pausing());
    }

    private String only() {
        List<SyncDetails.Pausing> found = cycle.found().pausing();
        assertEquals(1, found.size());
        return found.getFirst().id();
    }

    private void restart() throws Exception {
        mac.close();
        mac = SyncedDevices.open(devices.file("mac"));
        cycle = cycleOf(mac);
    }

    /** Sorted before and after the files of this vault, whose names are hex digits; or the others' budget is one file. */
    @ParameterizedTest
    @ValueSource(strings = {"!.hlsync", "zz (conflict).hlsync"})
    void nothingIsMergedWhereverTheFileLies(String name) throws Exception {
        editOfThePc("by pc");
        Files.write(file(name), unknownOfThePc(1));
        cycle.budgetsForTest(1, 1L << 30);
        edit(mac, "a.example", "one");
        Report report = paused();
        assertTrue(report.published(), "its own edits go out");
        assertFalse(mac.syncView().unpublished());
        SyncDetails.Pausing one = cycle.found().pausing().getFirst();
        assertEquals(name, one.file());
        assertNull(one.device());
        assertFalse(paused().published());
    }

    @Test
    void aFileUnderTheNameOfAComputerIsToldAsSuch() throws Exception {
        Files.write(fileOf(pc), unknownOfThePc(1));
        paused();
        assertEquals(device(pc), cycle.found().pausing().getFirst().device());
        assertEquals(DeviceFile.OTHER_KEY, cycle.found().files().get(device(pc)));
        assertFalse(cycle.takenIn().contains(device(pc)));
    }

    /** Whoever has the former key could take the file away to have its own merged. */
    @Test
    void onlyTheUserEndsIt() throws Exception {
        editOfThePc("by pc");
        byte[] good = Files.readAllBytes(fileOf(pc));
        Files.write(fileOf(pc), unknownOfThePc(1));
        paused();
        Files.write(fileOf(pc), java.util.Arrays.copyOf(unknownOfThePc(1), 20));
        paused();
        Files.delete(fileOf(pc));
        paused();
        Files.write(fileOf(pc), good);
        paused();
        restart();
        paused();
        mac.lockVault();
        mac.unlockVault(SyncedDevices.master());
        paused();
        cycle.ignore(Set.of(only()));
        goesOn("by pc");
        restart();
        goesOn("by pc");
    }

    @Test
    void aFileThatIsNotDownloadedOrChangingAfterARestartStillPauses() throws Exception {
        Path stranger = file("0badc0de.hlsync");
        Files.write(stranger, unknownOfThePc(1));
        editOfThePc("by pc");
        paused();
        Path placeholder = Files.createFile(file(".0badc0de.hlsync.icloud"));
        Files.move(stranger, dir.resolve("aside"));
        restart();
        paused();
        Files.delete(placeholder);
        restart();
        paused();
    }

    /** Then the folder is listed once an hour only. */
    @Test
    void aCrowdedFolderDoesNotHideIt() throws Exception {
        Files.write(file("!.hlsync"), unknownOfThePc(1));
        for (int i = 0; i < 80; i++) {
            Files.writeString(file("junk " + i + ".hlsync"), "x");
        }
        editOfThePc("by pc");
        paused();
        paused();
        cycle.ignore(Set.of(only()));
        goesOn("by pc");
        goesOn("by pc");
        later = Duration.ofMinutes(61);
        goesOn("by pc");
    }

    @Test
    void aFileThatWaitsForAnotherAttemptIsLookedAtWhenItChanged() throws Exception {
        byte[] good = Files.readAllBytes(fileOf(pc));
        byte[] damaged = good.clone();
        damaged[damaged.length - 1] ^= 1;
        Files.write(fileOf(pc), damaged);
        assertNull(cycle.run().problem());
        SqliteVault nas = devices.join("nas", "pc");
        try {
            assertNull(cycleOf(nas).run().problem());
            edit(nas, "a.example", "by nas");
            cycleOf(nas).run();
        } finally {
            nas.close();
        }
        Files.write(fileOf(pc), unknown(good, 1, 0));
        paused();
    }

    @Test
    void anIgnoredFileIsIgnoredByItsContent() throws Exception {
        byte[] good = Files.readAllBytes(fileOf(pc));
        Path stranger = file("0badc0de.hlsync");
        Files.write(stranger, unknown(good, 1, 0));
        FileTime time = Files.getLastModifiedTime(stranger);
        editOfThePc("by pc");
        paused();
        cycle.ignore(Set.of(only()));
        goesOn("by pc");
        restart();
        goesOn("by pc");
        later = Duration.ofMinutes(61);
        goesOn("by pc");
        Files.write(stranger, unknown(good, 1, 1)); // the same header and size
        Files.setLastModifiedTime(stranger, time);
        later = Duration.ofMinutes(122);
        assertEquals(Problem.OTHER_KEY, cycle.run().problem());
        cycle.ignore(Set.of(only()));
        goesOn("by pc");
    }

    @Test
    void anotherFileThanTheOneTheUserSawStillPauses() throws Exception {
        byte[] good = Files.readAllBytes(fileOf(pc));
        Path stranger = file("0badc0de.hlsync");
        Files.write(stranger, unknown(good, 1, 0));
        editOfThePc("by pc");
        paused();
        String seen = only();
        Files.write(stranger, unknown(good, 2, 0));
        cycle.ignore(Set.of(seen));
        paused();
        assertNotEquals(seen, only());
        cycle.ignore(Set.of(seen));
        paused();
        cycle.ignore(Set.of(only()));
        goesOn("by pc");
    }

    @Test
    void moreFilesThanAreOnRecordCanAllBeIgnored() throws Exception {
        for (int i = 1; i <= 20; i++) {
            Files.write(file("x" + i + ".hlsync"), unknownOfThePc(i));
        }
        editOfThePc("by pc");
        paused();
        assertEquals(16, cycle.found().pausing().size());
        cycle.ignore(Set.copyOf(cycle.found().pausing().stream().map(SyncDetails.Pausing::id).toList()));
        paused();
        assertEquals(4, cycle.found().pausing().size());
        cycle.ignore(Set.copyOf(cycle.found().pausing().stream().map(SyncDetails.Pausing::id).toList()));
        goesOn("by pc");
        restart();
        goesOn("by pc");
    }

    @Test
    void theFileUnderTheNameOfAComputerIsToldEvenIfTheListIsFull() throws Exception {
        byte[] good = Files.readAllBytes(fileOf(pc));
        for (int i = 1; i <= 16; i++) {
            Files.write(file("x" + i + ".hlsync"), unknown(good, i, 0));
        }
        paused();
        Files.write(fileOf(pc), unknown(good, 17, 0));
        paused();
        assertEquals(1, cycle.found().pausing().stream().filter(one -> device(pc).equals(one.device())).count());
        assertEquals(16, cycle.found().pausing().size());
    }

    @Test
    void aFileThatTurnsUnknownWhileOthersAreReadStopsThemAll() throws Exception {
        byte[] good = Files.readAllBytes(fileOf(pc));
        Path last = Files.write(file("zz.hlsync"), good);
        editOfThePc("by pc");
        cycle.beforeReadForTest(name -> {
            if (name.equals("zz.hlsync")) {
                try {
                    Files.write(last, unknown(good, 1, 0));
                } catch (Exception e) {
                    throw new AssertionError(e);
                }
            }
        });
        paused();
        paused();
    }

    /** Its header is known, its hash is not: someone who keeps touching it must not hide it. */
    @Test
    void aFileThatChangesWhileItIsReadPausesAlsoAfterAnotherWasIgnored() throws Exception {
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        paused();
        cycle.ignore(Set.of(only()));
        goesOn("one");
        Files.write(file("0badc0d1.hlsync"), unknownOfThePc(2));
        editOfThePc("by pc");
        cycle.changingForTest(name -> name.equals("0badc0d1.hlsync"));
        paused();
        assertEquals("0badc0d1.hlsync", cycle.found().pausing().getFirst().file());
    }

    @Test
    void filesThatCannotBeReadDoNotUseUpTheLooks() throws Exception {
        Files.write(file("junk.hlsync"), new byte[10]);
        cycle.changingForTest(name -> name.equals("junk.hlsync"));
        for (int i = 0; i < 300; i++) {
            cycle.run();
        }
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        editOfThePc("by pc");
        paused();
    }

    /** Its size and time stay the same: it is looked at as soon as it can be read, however long that took. */
    @Test
    void aFileThatCanBeReadAgainPausesAtOnce() throws Exception {
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        cycle.unreadableForTest(name -> name.equals("0badc0de.hlsync"));
        for (int minute = 0; minute < 64; minute++) {
            later = Duration.ofMinutes(minute);
            cycle.run();
        }
        cycle.unreadableForTest(name -> false);
        editOfThePc("by pc");
        paused();
    }

    @Test
    void manyIgnoredFilesStayIgnoredWhateverTheBudget() throws Exception {
        for (int i = 1; i <= 4; i++) {
            Files.write(file("x" + i + ".hlsync"), unknownOfThePc(i));
        }
        cycle.budgetsForTest(1L << 30, 5000); // one file, maybe two
        for (int round = 0; round < 6 && (round == 0 || !cycle.found().pausing().isEmpty()); round++) {
            cycle.run();
            cycle.ignore(Set.copyOf(cycle.found().pausing().stream().map(SyncDetails.Pausing::id).toList()));
            cycle.run();
            later = later.plusMinutes(61);
        }
        editOfThePc("by pc");
        goesOn("by pc");
    }

    @Test
    void aPausedComputerCanStopSyncing() throws Exception {
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        editOfThePc("by pc");
        paused();
        assertNull(cycle.leave(mac.syncToken()).problem());
        assertEquals("[one]", notes(mac, "a.example"));
    }

    /** A mark that a computer was removed can be forged as well, before the new key arrives. */
    @Test
    void theFileOfARemovedComputerPausesToo() throws Exception {
        mac.removeDevice(new ReEntry.Master(SyncedDevices.master(), null), device(pc));
        Files.write(fileOf(pc), unknownOfThePc(1));
        assertEquals(Problem.OTHER_KEY, cycle.run().problem());
    }

    @Test
    void aFormerKeyDoesNotPause() throws Exception {
        mac.allowRekeyWhileSyncingForTest();
        RekeyTest.rekey(mac, "a long master passphrase", RekeyTest.NEW, null, null, false);
        assertNull(cycle.run().problem());
        assertEquals(DeviceFile.OTHER_KEY, cycle.found().files().get(device(pc)));
        assertEquals(List.of(), cycle.found().pausing());
        // the other one finds a key that it never had
        SyncCycle there = cycleOf(pc);
        edit(pc, "a.example", "by pc");
        Report report = there.run();
        assertEquals(Problem.OTHER_KEY, report.problem());
        assertTrue(report.published());
        assertEquals(device(mac), there.found().pausing().getFirst().device());
    }

    @Test
    void underThisComputersOwnNameItIsReplacedAndStillPauses() throws Exception {
        Files.write(fileOf(mac), unknownOfThePc(1));
        editOfThePc("by pc");
        assertTrue(paused().published());
        assertEquals(mac.liveStateForTest().epoch(), devices.pull(mac, ExchangeFolder.nameOf(device(mac))).header().epochHex());
        paused();
        cycle.ignore(Set.of(only()));
        goesOn("by pc");
    }

    /** Another computer's good snapshot under this one's name is a merge today: not during the pause. */
    @Test
    void aSnapshotUnderThisComputersNameIsNotMerged() throws Exception {
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        editOfThePc("by pc");
        Files.move(fileOf(pc), fileOf(mac), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        assertTrue(paused().published());
        paused();
    }

    @Test
    void aPauseThatCannotBeRecordedMergesNothing() throws Exception {
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        editOfThePc("by pc");
        Path config = mac.syncConfigForTest();
        Path aside = dir.resolve("aside.json");
        Files.move(config, aside);
        Files.createDirectories(config.resolve("in the way"));
        assertEquals(Problem.LOCAL_FILES, cycle.run().problem());
        assertEquals("[one]", notes(mac, "a.example"));
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.move(aside, config);
        later = Duration.ofMinutes(2);
        paused();

        cycle.ignore(Set.of(only())); // nor does ignoring it that cannot be recorded
        Files.move(config, aside);
        Files.createDirectories(config.resolve("in the way"));
        assertEquals(Problem.LOCAL_FILES, cycle.run().problem());
        assertEquals("[one]", notes(mac, "a.example"));
        assertEquals(1, cycle.found().pausing().size());
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.move(aside, config);
        later = Duration.ofMinutes(10);
        assertNull(cycle.run().problem(), "the wish stands"); // after such a failure the files are read one at a time
        goesOn("by pc");
    }

    @Test
    void aPausedCycleWithoutNewsCostsNextToNothing() throws Exception {
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        for (int i = 0; i < 200; i++) {
            cycle.run();
        }
        long start = HostIndexMemoryTest.allocated();
        for (int i = 0; i < 100; i++) {
            assertFalse(cycle.run().published());
        }
        long each = (HostIndexMemoryTest.allocated() - start) / 100;
        System.out.printf("a paused sync cycle allocates %d bytes%n", each);
        assertTrue(each < 150_000, each + " bytes");
    }

    @Test
    void theSetUpKeepsBothLists() throws Exception {
        Files.write(file("0badc0de.hlsync"), unknownOfThePc(1));
        Files.write(file("0badc0d1.hlsync"), unknownOfThePc(2));
        paused();
        cycle.ignore(Set.of(cycle.found().pausing().getFirst().id()));
        paused();
        app.hatchlock.sync.LocalRecord record = mac.identityForTest().record();
        assertEquals(1, record.folder().ignored().size());
        assertEquals(1, record.folder().strangers().size());
        assertEquals(record.folder(), app.hatchlock.sync.LocalRecord.parse(record.toText()).folder());
        app.hatchlock.sync.LocalRecord renewed = record.renewed("0123abcd", mac.liveStateForTest());
        assertEquals(record.folder().ignored(), renewed.folder().ignored());
        assertEquals(record.folder().strangers(), renewed.folder().strangers());
    }
}
