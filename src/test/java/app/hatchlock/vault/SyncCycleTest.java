package app.hatchlock.vault;

import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.ExchangeFolder.Status;
import app.hatchlock.vault.SnapshotsOutcome.Verdict;
import app.hatchlock.vault.SyncCycle.Problem;
import app.hatchlock.vault.SyncCycle.Report;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.notes;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** One sync cycle (concept folder-sync 3.4) between devices that share a folder, and what a hostile folder can do to it. */
class SyncCycleTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private Duration later = Duration.ZERO;
    private SqliteVault mac;
    private SqliteVault pc;
    private SyncCycle macs;
    private SyncCycle pcs;

    /** Two computers that are up to date with each other. */
    @BeforeEach
    void twoDevices() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example", "b.example");
        pc = devices.join("pc", "mac");
        macs = cycle(mac);
        pcs = cycle(pc);
        for (int i = 0; i < 3; i++) {
            ok(macs.run());
            ok(pcs.run());
        }
    }

    @AfterEach
    void close() {
        HeapCheck.resetForTest();
        mac.close();
        pc.close();
    }

    private SyncCycle cycle(SqliteVault vault) {
        return new SyncCycle(vault, () -> Instant.now().plus(later));
    }

    private static Report ok(Report report) {
        assertNull(report.problem(), report.detail());
        return report;
    }

    private Path own(SqliteVault vault) {
        return devices.exchange().resolve(ExchangeFolder.nameOf(device(vault)));
    }

    private static List<Object> why(Report report) {
        return List.copyOf(report.refused().stream().map(SyncCycle.Refused::why).toList());
    }

    /** Everything in the local folder for temporary copies, whose files must all be gone after a cycle. */
    private static List<Path> temporary(SqliteVault vault) throws Exception {
        Path folder = vault.pullFolder().getParent();
        try (Stream<Path> files = Files.walk(folder)) {
            return files.filter(Files::isRegularFile).toList();
        }
    }

    @org.junit.jupiter.api.Nested
    class Exchange {

        @Test
        void editsTravelInBothDirections() throws Exception {
            edit(mac, "a.example", "by mac");
            edit(pc, "b.example", "by pc");
            assertTrue(ok(macs.run()).published());
            Report report = ok(pcs.run());
            assertEquals(1, report.merged().updated());
            assertTrue(report.published());
            assertEquals(1, ok(macs.run()).merged().updated());
            for (SqliteVault vault : List.of(mac, pc)) {
                assertEquals("[by mac]", notes(vault, "a.example"));
                assertEquals("[by pc]", notes(vault, "b.example"));
                assertEquals(List.of(), temporary(vault));
            }
        }

        @Test
        void devicesDoNotAnswerEachOtherForEver() throws Exception {
            edit(mac, "a.example", "by mac");
            for (int i = 0; i < 3; i++) {
                ok(macs.run());
                ok(pcs.run());
            }
            long before = mac.generationForTest();
            long there = pc.generationForTest();
            for (int i = 0; i < 3; i++) {
                Report here = ok(macs.run());
                assertFalse(here.published());
                assertNull(here.merged());
                assertFalse(ok(pcs.run()).published());
            }
            assertEquals(before, mac.generationForTest(), "a cycle that finds nothing writes nothing");
            assertEquals(there, pc.generationForTest());
        }

        @Test
        void anEditOfAnEarlierSessionIsPublished() throws Exception {
            edit(mac, "a.example", "by mac");
            mac.lockVault();
            mac.unlockVault(SyncedDevices.master());
            assertTrue(ok(cycle(mac).run()).published());
            ok(pcs.run());
            assertEquals("[by mac]", notes(pc, "a.example"));
        }

        @Test
        void aLockedVaultIsLeftAlone() {
            mac.lockVault();
            assertThrows(RefusedException.class, macs::run);
        }

        @Test
        void threeDevicesConvergeAndNoEditIsLost() throws Exception {
            for (long seed = 1; seed <= 6; seed++) {
                Path folder = Files.createDirectories(dir.resolve("seed" + seed));
                converge(new SyncedDevices(folder), new Random(seed), "seed " + seed);
            }
        }

        private void converge(SyncedDevices all, Random random, String message) throws Exception {
            List<SqliteVault> vaults = new ArrayList<>(List.of(all.first("0", "a.example", "b.example", "c.example")));
            vaults.add(all.join("1", "0"));
            vaults.add(all.join("2", "0"));
            List<SyncCycle> cycles = new ArrayList<>(vaults.stream().map(SyncCycleTest.this::cycle).toList());
            Set<String> alive = new TreeSet<>(); // every text that nobody replaced knowingly
            try {
                for (int step = 0; step < 40; step++) {
                    int d = random.nextInt(3);
                    SqliteVault vault = vaults.get(d);
                    switch (random.nextInt(6)) {
                        case 0, 1, 2 -> {
                            Entry entry = vault.entries().get(random.nextInt(vault.entries().size()));
                            alive.remove(entry.draft().notes());
                            alive.add("step " + step);
                            Thread.sleep(2);
                            vault.update(entry.id(), draft(entry.draft().site(), "step " + step));
                        }
                        case 3, 4 -> {
                            cycles.get(d).run();
                            later = later.plusSeconds(61);
                        }
                        default -> {
                            if (random.nextBoolean()) { // the folder loses a file
                                Files.deleteIfExists(all.exchange().resolve(ExchangeFolder.nameOf(device(vault))));
                            } else { // a restart
                                vault.lockVault();
                                vault.unlockVault(SyncedDevices.master());
                                cycles.set(d, cycle(vault));
                            }
                        }
                    }
                }
                for (int round = 0; round < 4; round++) {
                    for (SyncCycle one : cycles) {
                        ok(one.run());
                    }
                    later = later.plusMinutes(61);
                }
                assertEquals(vaults.get(0).logicalEntriesForTest(), vaults.get(1).logicalEntriesForTest(), message);
                assertEquals(vaults.get(0).logicalEntriesForTest(), vaults.get(2).logicalEntriesForTest(), message);
                List<String> found = vaults.getFirst().entries().stream().map(e -> e.draft().notes()).toList();
                assertTrue(found.containsAll(alive), message + ": " + alive + " in " + found);
            } finally {
                vaults.forEach(SqliteVault::close);
            }
        }

        @Test
        void aJoinedDeviceUnderANewIdIsRegisteredAndHeard() throws Exception {
            // the pc's vault as it was before an edit that the others have: its id may have counted for it
            pc.lockVault();
            byte[] old = Files.readAllBytes(devices.file("pc"));
            pc.unlockVault(SyncedDevices.master());
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            String before = device(pc);
            pc.close();
            Files.write(devices.file("pc"), old);
            pc = SyncedDevices.open(devices.file("pc"));
            pcs = cycle(pc);
            assertTrue(ok(pcs.run()).published());
            assertNotEquals(before, device(pc));
            assertEquals("[by pc]", notes(pc, "b.example"), "from the file under its old id");
            assertFalse(app.hatchlock.sync.LocalMerge.isRemoved(pc.stateForTest().json(), before));
            edit(pc, "a.example", "under the new id");
            ok(pcs.run());
            ok(macs.run());
            assertEquals("[under the new id]", notes(mac, "a.example"));
        }
    }

    @org.junit.jupiter.api.Nested
    class FolderFiles {

        @Test
        void aDamagedFileIsReportedOnceAndStopsNothing() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            byte[] content = Files.readAllBytes(own(pc));
            byte[] id = java.util.HexFormat.of().parseHex(device(pc));
            int at = 0;
            while (!Arrays.equals(id, Arrays.copyOfRange(content, at, at + 4))) {
                at++;
            }
            content[at] ^= 1; // of a device that nobody knows
            Files.write(devices.exchange().resolve("00 copy.hlsync"), content);
            Files.writeString(devices.exchange().resolve("notes.txt"), "a shopping list, long enough to be read as something");
            Report report = ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"));
            assertEquals(new TreeSet<>(Set.of("DAMAGED", "NOT_A_SNAPSHOT")),
                    new TreeSet<>(why(report).stream().map(Object::toString).toList()));
            assertTrue(report.refused().stream().allMatch(file -> file.device() == null), "a header can be forged");
            later = later.plusMinutes(2);
            assertEquals(List.of(), ok(macs.run()).refused());
            // the same content under another name is no news either
            Files.move(devices.exchange().resolve("00 copy.hlsync"), devices.exchange().resolve("01 copy.hlsync"));
            assertEquals(List.of(), ok(macs.run()).refused());
        }

        @Test
        void aFailedNameIsReadAgainAfterAWhile() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            byte[] content = Files.readAllBytes(own(pc));
            byte[] torn = content.clone();
            Arrays.fill(torn, torn.length / 2, torn.length, (byte) 0);
            Files.write(own(pc), torn);
            assertEquals(List.of(Status.DAMAGED), why(ok(macs.run())));
            Files.write(own(pc), content);
            ok(macs.run());
            assertEquals("[one]", notes(mac, "b.example"), "it waits for a minute");
            later = later.plusSeconds(61);
            ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"));
        }

        @Test
        void aUserWhoAsksDoesNotWaitAfterWhatNobodyForesaw() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            macs.beforeMergeForTest(files -> {
                throw new IllegalStateException("unforeseen");
            });
            assertThrows(IllegalStateException.class, macs::run);
            macs.beforeMergeForTest(files -> {
            });
            assertEquals(Problem.UNEXPECTED, macs.run().problem());
            ok(macs.runAsked());
            assertEquals("[by pc]", notes(mac, "b.example"));
        }

        /** Someone else can delete it for ever, and each repair costs memory. */
        @Test
        void aDeletedOwnFileKeepsItsWaitingTimeThoughTheUserAsks() throws Exception {
            Files.delete(own(mac));
            assertTrue(ok(macs.runAsked()).published());
            Files.delete(own(mac));
            assertFalse(ok(macs.runAsked()).published());
        }

        @Test
        void afterAFailedPublishAnotherFolderGetsItsFirstSnapshotAtOnce() throws Exception {
            Files.delete(own(mac));
            Files.createDirectory(own(mac));
            edit(mac, "a.example", "by mac");
            assertEquals(Problem.CANNOT_PUBLISH, macs.run().problem());
            mac.setUpSync(Files.createDirectory(dir.resolve("other cloud")), "family", "mac");
            assertTrue(ok(macs.runAsked()).published());
            assertTrue(Files.exists(dir.resolve("other cloud/family").resolve(ExchangeFolder.nameOf(device(mac)))));
        }

        @Test
        void aPlantedHeaderHidesNoRealFile() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            byte[] content = Files.readAllBytes(own(pc));
            byte[] forged = content.clone();
            forged[forged.length - 1] ^= 1; // the header of the real file, first in the order of names
            Files.write(devices.exchange().resolve("0.hlsync"), forged);
            Files.move(own(pc), devices.exchange().resolve("9 (conflicted copy).hlsync"));
            ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"));
        }

        @Test
        void whatIsAboveTheBudgetOfACycleWaitsForTheNext() throws Exception {
            try (SqliteVault tablet = devices.join("tablet", "pc")) {
                SyncCycle tablets = cycle(tablet);
                ok(tablets.run());
                ok(macs.run());
                edit(tablet, "a.example", "by the tablet");
                ok(tablets.run());
                edit(pc, "b.example", "by pc");
                ok(pcs.run());
                macs = cycle(mac); // all is read anew, this device's own file first
                macs.budgetsForTest(1, Long.MAX_VALUE);
                assertTrue(ok(macs.run()).more());
                assertEquals("[one]", notes(mac, "a.example"));
                assertEquals("[one]", notes(mac, "b.example"));
                int cycles = 1;
                while (ok(macs.run()).more()) {
                    assertTrue(++cycles < 8, "every cycle gets on");
                }
                assertEquals("[by the tablet]", notes(mac, "a.example"));
                assertEquals("[by pc]", notes(mac, "b.example"));
            }
        }

        @Test
        void junkUsesUpAnHoursBudgetButKeepsNoRegisteredDeviceOut() throws Exception {
            byte[] junk = Files.readAllBytes(own(pc));
            byte[] id = java.util.HexFormat.of().parseHex(device(pc));
            for (int at = 0; at < 200; at++) {
                if (Arrays.equals(id, Arrays.copyOfRange(junk, at, at + 4))) {
                    junk[at] ^= 1;
                    break;
                }
            }
            Files.write(devices.exchange().resolve("0 junk.hlsync"), junk);
            macs.budgetsForTest(Long.MAX_VALUE, 1);
            assertEquals(List.of(Status.DAMAGED), why(ok(macs.run())));
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            Files.move(devices.exchange().resolve("0 junk.hlsync"), devices.exchange().resolve("1 junk.hlsync"));
            Files.copy(own(pc), devices.exchange().resolve("2 copy.hlsync"));
            Report report = ok(macs.run());
            assertEquals(1, report.merged().files().size());
            assertEquals("[by pc]", notes(mac, "b.example"));
            junk[junk.length - 1] ^= 1;
            Files.write(devices.exchange().resolve("3 junk.hlsync"), junk);
            assertEquals(List.of(), ok(macs.run()).refused(), "not read: the hour's budget is used up");
            macs.budgetsForTest(Long.MAX_VALUE, Files.size(own(pc)) * 5 / 2);
            assertEquals(List.of(Status.DAMAGED), why(ok(macs.run())), "it was the budget");
        }

        /** The service has every version of every file, all with a right tag. */
        @Test
        void oldSnapshotsPutBackCostNoMerge() throws Exception {
            List<byte[]> old = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                old.add(Files.readAllBytes(own(pc)));
                edit(pc, "b.example", "edit " + i);
                ok(pcs.run());
            }
            ok(macs.run());
            ok(macs.run());
            macs = cycle(mac);
            for (byte[] one : old) {
                Files.write(own(pc), one);
                Report report = ok(macs.run());
                assertEquals(List.of(Verdict.OLDER), why(report));
                assertNull(report.merged(), "it would go through the whole vault");
            }
        }

        @Test
        void aFileThatCannotBeReadHereWaitsAloneAndNotEverLonger() throws Exception {
            for (int i = 0; i < 4; i++) {
                edit(pc, "b.example", "by pc " + i);
                ok(pcs.run());
                edit(mac, "a.example", "by mac " + i);
                macs.beforeMergeForTest(files -> files.forEach(file -> file.payload().toFile().delete()));
                Report report = macs.run();
                assertEquals(Problem.LOCAL_FILES, report.problem());
                assertTrue(report.published(), "this device's edit goes out all the same");
                macs.beforeMergeForTest(files -> {
                });
                later = later.plusSeconds(61);
                ok(macs.run());
                assertEquals("[by pc " + i + "]", notes(mac, "b.example"));
                ok(pcs.run());
                assertEquals("[by mac " + i + "]", notes(pc, "a.example"));
            }
        }

        /** All files of a cycle together were too much for the disk: one at a time, then together again. */
        @Test
        void afterALocalFailureFilesComeOneAtATime() throws Exception {
            try (SqliteVault tablet = devices.join("tablet", "pc")) {
                SyncCycle tablets = cycle(tablet);
                ok(tablets.run());
                ok(macs.run());
                edit(tablet, "a.example", "by the tablet");
                ok(tablets.run());
                edit(pc, "b.example", "by pc");
                ok(pcs.run());
                macs.beforeMergeForTest(files -> files.forEach(file -> file.payload().toFile().delete()));
                assertEquals(Problem.LOCAL_FILES, macs.run().problem());
                List<Integer> sizes = new ArrayList<>();
                macs.beforeMergeForTest(files -> sizes.add(files.size()));
                later = later.plusSeconds(61);
                assertTrue(ok(macs.run()).more());
                assertFalse(ok(macs.run()).more());
                assertEquals(List.of(1, 1), sizes);
                edit(tablet, "a.example", "again");
                ok(tablets.run());
                edit(pc, "b.example", "again");
                ok(pcs.run());
                ok(macs.run());
                assertEquals(2, sizes.getLast());
            }
        }

        @Test
        void aFileThatNeverFitsOnTheDiskKeepsTheOthersNotOut() throws Exception {
            try (SqliteVault tablet = devices.join("tablet", "pc")) {
                SyncCycle tablets = cycle(tablet);
                ok(tablets.run());
                ok(macs.run());
                boolean pcFirst = device(pc).compareTo(device(tablet)) < 0;
                edit(tablet, "a.example", "small");
                ok(tablets.run());
                edit(pc, "b.example", "small");
                ok(pcs.run());
                String large = own(pcFirst ? pc : tablet).getFileName().toString(); // the first in the order
                macs.beforeReadForTest(name -> {
                    if (name.equals(large)) {
                        throw new java.io.IOException("No space left on device");
                    }
                });
                assertEquals(Problem.LOCAL_FILES, macs.run().problem());
                String site = pcFirst ? "a.example" : "b.example"; // of the other one
                assertEquals("[one]", notes(mac, site));
                later = later.plusSeconds(61);
                macs.run();
                assertEquals("[small]", notes(mac, site));
            }
        }

        @Test
        void aFileThatCanNeverBeMergedHereKeepsTheOthersNotOut() throws Exception {
            try (SqliteVault tablet = devices.join("tablet", "pc")) {
                SyncCycle tablets = cycle(tablet);
                ok(tablets.run());
                ok(macs.run());
                boolean pcFirst = device(pc).compareTo(device(tablet)) < 0;
                edit(tablet, "a.example", "small");
                ok(tablets.run());
                edit(pc, "b.example", "small");
                ok(pcs.run());
                String large = own(pcFirst ? pc : tablet).getFileName().toString();
                macs.beforeMergeForTest(files -> files.stream().filter(file -> file.name().equals(large))
                        .forEach(file -> file.payload().toFile().delete()));
                for (int i = 0; i < 4; i++) {
                    macs.run();
                    later = later.plusMinutes(5);
                }
                assertEquals("[small]", notes(mac, pcFirst ? "a.example" : "b.example"));
            }
        }

        @Test
        void aCopyIsMergedOnce() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            Files.copy(own(pc), devices.exchange().resolve("a copy.hlsync"));
            Files.copy(own(pc), devices.exchange().resolve("another copy.hlsync"));
            Report report = ok(macs.run());
            assertEquals(1, report.merged().files().size());
            assertEquals(List.of(), report.refused());
            assertNull(ok(macs.run()).merged());
        }

        @Test
        void aFileWithTheSameSizeAndTimeIsFoundWithinAnHour() throws Exception {
            FileTime time = Files.getLastModifiedTime(own(pc));
            long size = Files.size(own(pc));
            edit(pc, "b.example", "two");
            ok(pcs.run());
            Files.setLastModifiedTime(own(pc), time);
            assertEquals(size, Files.size(own(pc)), "SQLite's pages: an edit seldom changes the size");
            ok(macs.run());
            later = later.plusMinutes(61);
            ok(macs.run());
            assertEquals("[two]", notes(mac, "b.example"));
        }

        @Test
        void aCrowdedFolderKeepsNoRegisteredDeviceOut() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            for (int i = 0; i < 1100; i++) {
                Files.writeString(devices.exchange().resolve(String.format("%04d.hlsync", i)), "x");
            }
            Report report = ok(macs.run());
            assertTrue(report.tooMany());
            assertEquals("[by pc]", notes(mac, "b.example"));
            edit(pc, "b.example", "again");
            ok(pcs.run());
            ok(macs.run());
            assertEquals("[again]", notes(mac, "b.example"));
        }

        /** Each attempt may cost as much memory as the first one, which is never freed. */
        @Test
        void afterWhatNobodyForesawTheNextCycleWaits() throws Exception {
            for (Throwable thrown : List.of(new IllegalStateException("unforeseen"), new OutOfMemoryError("unforeseen"))) {
                edit(pc, "b.example", thrown.toString());
                ok(pcs.run());
                int[] attempts = {0};
                macs.beforeMergeForTest(files -> {
                    if (attempts[0]++ == 0) {
                        if (thrown instanceof Error error) {
                            throw error;
                        }
                        throw (RuntimeException) thrown;
                    }
                });
                assertThrows(thrown.getClass(), macs::run);
                Report waits = macs.run();
                assertEquals(Problem.UNEXPECTED, waits.problem());
                assertEquals(thrown.toString(), waits.detail());
                assertEquals(1, attempts[0]);
                later = later.plusSeconds(61);
                ok(macs.run());
                assertEquals("[" + thrown + "]", notes(mac, "b.example"));
            }
        }

        @Test
        void aMissingFolderIsAProblemAndNothingElse() throws Exception {
            Path away = dir.resolve("away");
            Files.move(devices.exchange(), away);
            edit(mac, "a.example", "by mac");
            assertEquals(Problem.NO_FOLDER, macs.run().problem());
            assertFalse(Files.exists(devices.exchange()), "an unmounted folder is not made anew");
            Files.move(away, devices.exchange());
            assertTrue(ok(macs.run()).published());
        }

        @Test
        void aFileThatCannotBeMergedIsNotReadAgainUnderANewName() throws Exception {
            mac.addStored(draft("s.example", ""), "the stored password".toCharArray());
            ok(macs.run());
            ok(pcs.run());
            pc.moveEntryForTest(SyncedDevices.id(pc, "s.example")); // one secret under two entries
            ok(pcs.run());
            Report report = ok(macs.run());
            assertEquals(List.of(Verdict.CONTRADICTS), why(report));
            assertEquals(device(pc), report.refused().getFirst().device());
            assertEquals(List.of(), report.merged().from());
            assertEquals(SyncDetails.DeviceFile.REFUSED, macs.found().files().get(device(pc)));
            ok(macs.run());
            assertEquals(SyncDetails.DeviceFile.REFUSED, macs.found().files().get(device(pc)), "also while it waits");
            for (int i = 0; i < 3; i++) {
                Files.move(i == 0 ? own(pc) : devices.exchange().resolve("n" + (i - 1) + ".hlsync"),
                        devices.exchange().resolve("n" + i + ".hlsync"));
                report = ok(macs.run());
                assertNull(report.merged(), "every attempt costs memory");
            }
            later = later.plusSeconds(61);
            report = ok(macs.run());
            assertEquals(1, report.merged().files().size());
            assertEquals(List.of(), report.refused(), "it was reported");
        }

        @Test
        void aFileThatComesAfterALockGetsNoKey() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            for (boolean again : new boolean[] {false, true}) {
                long before = mac.syncToken();
                String epoch = mac.liveStateForTest().epoch();
                macs.beforeReadForTest(name -> {
                    mac.lockVault();
                    if (again) {
                        try {
                            mac.unlockVault(SyncedDevices.master());
                        } catch (WrongMasterException e) {
                            throw new AssertionError(e);
                        }
                    }
                });
                assertThrows(RefusedException.class, macs::run);
                assertThrows(RefusedException.class, () -> mac.snapshotKey(before, epoch));
                if (!again) {
                    mac.unlockVault(SyncedDevices.master());
                }
                assertThrows(RefusedException.class, () -> mac.snapshotKey(mac.syncToken(), "0".repeat(16)));
                assertEquals(List.of(), temporary(mac));
                assertEquals("[one]", notes(mac, "b.example"), "nothing is merged into a later unlock");
            }
            macs.beforeReadForTest(name -> {
            });
            ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"));
        }

        @Test
        void aFileReadBeforeALockIsNotMergedIntoALaterUnlock() throws Exception {
            try (SqliteVault tablet = devices.join("tablet", "pc")) {
                SyncCycle tablets = cycle(tablet);
                ok(tablets.run());
                ok(macs.run());
                edit(pc, "b.example", "again");
                ok(pcs.run());
                edit(tablet, "a.example", "again");
                ok(tablets.run());
                String own = own(mac).getFileName().toString();
                List<String> read = new ArrayList<>();
                macs.beforeReadForTest(name -> {
                    if (!name.equals(own)) {
                        read.add(name);
                    }
                    if (read.size() == 2) { // it needs no key any more
                        Files.delete(devices.exchange().resolve(name));
                        mac.lockVault();
                        try {
                            mac.unlockVault(SyncedDevices.master());
                        } catch (WrongMasterException e) {
                            throw new AssertionError(e);
                        }
                    }
                });
                String before = notes(mac, "a.example") + notes(mac, "b.example");
                assertThrows(RefusedException.class, macs::run);
                assertEquals(2, read.size());
                assertEquals(before, notes(mac, "a.example") + notes(mac, "b.example"));
                assertEquals(List.of(), temporary(mac));
            }
        }

        @Test
        void norIsOneThatIsAboutToBeMerged() throws Exception {
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            macs.beforeMergeForTest(files -> {
                mac.lockVault();
                try {
                    mac.unlockVault(SyncedDevices.master());
                } catch (WrongMasterException e) {
                    throw new AssertionError(e);
                }
            });
            assertThrows(RefusedException.class, macs::run);
            assertEquals("[one]", notes(mac, "b.example"));
            assertEquals(List.of(), temporary(mac));
        }

        @Test
        void aVaultFileReplacedWhileLockedForgetsWhatWasMerged() throws Exception {
            mac.lockVault();
            byte[] old = Files.readAllBytes(devices.file("mac"));
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            mac.unlockVault(SyncedDevices.master());
            ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"));
            mac.lockVault();
            Files.write(devices.file("mac"), old);
            mac.unlockVault(SyncedDevices.master());
            assertEquals("[one]", notes(mac, "b.example"));
            ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"));
        }
    }

    @org.junit.jupiter.api.Nested
    class Publishing {

        @Test
        void aDayWithoutChangesGivesASignOfLifeThatNobodyAnswers() throws Exception {
            assertFalse(ok(macs.run()).published());
            later = later.plusHours(25);
            assertTrue(ok(macs.run()).published());
            later = Duration.ZERO;
            pcs = cycle(pc);
            Report report = ok(pcs.run());
            assertNotNull(report.merged());
            assertFalse(report.merged().news());
            assertFalse(report.published());
        }

        @Test
        void aDeletedOwnFileComesBackButNotForEver() throws Exception {
            Files.delete(own(mac));
            assertTrue(ok(macs.run()).published());
            assertTrue(Files.exists(own(mac)));
            Files.delete(own(mac));
            assertFalse(ok(macs.run()).published(), "it waits, or who deletes it can use up the memory");
            later = later.plusSeconds(61);
            assertTrue(ok(macs.run()).published());
            Files.delete(own(mac));
            later = later.plusSeconds(61);
            assertFalse(ok(macs.run()).published(), "twice as long");
            edit(mac, "a.example", "by mac");
            assertTrue(ok(macs.run()).published(), "an edit does not wait");
        }

        /** A failed repair must not be made up for as if it were an edit, again and again. */
        @Test
        void whoeverPutsAFolderInTheWayGetsNoMorePublishes() throws Exception {
            int published = 0;
            for (int i = 0; i < 100; i++) {
                Files.deleteIfExists(own(mac));
                Files.createDirectory(own(mac));
                macs.run();
                Files.deleteIfExists(own(mac));
                later = later.plusSeconds(61);
                published += macs.run().published() ? 1 : 0;
            }
            assertTrue(published > 0 && published < 10, published + " publishes in less than two hours");
        }

        private void damage(Path file) throws Exception {
            byte[] bad = Files.readAllBytes(file);
            bad[bad.length - 1] ^= 1;
            Files.write(file, bad);
        }

        /** By a sync tool, right after it was written: the header is what this device wrote. */
        @Test
        void anOwnFileDamagedRightAfterThePublishIsReplaced() throws Exception {
            for (int i = 0; i < 3; i++) {
                edit(mac, "a.example", "by mac " + i);
                assertTrue(ok(macs.run()).published());
                damage(own(mac));
                boolean published = false;
                for (int minutes = 0; minutes < 12 && !published; minutes++) {
                    later = later.plusMinutes(1);
                    published = ok(macs.run()).published();
                }
                assertTrue(published);
                ok(pcs.run());
                later = later.plusMinutes(61);
                ok(pcs.run());
                assertEquals("[by mac " + i + "]", notes(pc, "a.example"));
                later = later.plusHours(1);
                ok(macs.run());
            }
        }

        @Test
        void damageDoneWhileNothingCanBeReadIsFound() throws Exception {
            later = later.plusMinutes(11);
            ok(macs.run()); // checked in full
            Files.writeString(devices.exchange().resolve("x.hlsync"), "something to read that brings no news");
            macs.beforeReadForTest(name -> {
                throw new java.io.IOException("No space left on device");
            });
            assertEquals(Problem.LOCAL_FILES, macs.run().problem());
            damage(own(mac));
            Files.setLastModifiedTime(own(mac), FileTime.fromMillis(1_000_000L));
            macs.run(); // reads its header only
            macs.beforeReadForTest(name -> {
            });
            boolean published = false;
            boolean found = false;
            for (int minutes = 0; minutes < 13; minutes++) {
                later = later.plusMinutes(1);
                Report report = ok(macs.run());
                published |= report.published();
                found |= why(report).contains(Status.DAMAGED);
            }
            assertTrue(published && found);
        }

        @Test
        void damageIsNotForgottenWhileTheRepairWaits() throws Exception {
            later = later.plusMinutes(11);
            ok(macs.run());
            for (int i = 0; i < 4; i++) { // the back-off is 8 minutes by now
                Files.delete(own(mac));
                assertTrue(ok(macs.run()).published());
                later = later.plusMinutes(1L << i).plusSeconds(1);
            }
            Files.delete(own(mac));
            assertTrue(ok(macs.run()).published()); // 16 minutes
            later = later.plusMinutes(11);
            damage(own(mac));
            Report report = ok(macs.run());
            assertEquals(List.of(Status.DAMAGED), why(report));
            assertFalse(report.published());
            int minutes = 0;
            while (!ok(macs.run()).published()) {
                assertTrue(++minutes < 20, "forgotten");
                later = later.plusMinutes(1);
            }
        }

        @Test
        void anOwnFileThatOnlyWasTouchedIsNotPublishedAgain() throws Exception {
            for (int i = 0; i < 30; i++) {
                Files.setLastModifiedTime(own(mac), FileTime.fromMillis(1_000_000L + i));
                later = later.plusMinutes(1);
                Report report = ok(macs.run());
                assertFalse(report.published());
                assertNull(report.merged());
            }
        }

        /** The pc has edits of a clone under the mac's id: found out by a merge in the middle of a cycle. */
        @Test
        void aNewIdInACycleReadsTheFolderAgainAndPublishes() throws Exception {
            Path twin = twin();
            try (SqliteVault clone = SyncedDevices.open(twin)) {
                edit(clone, "b.example", "by the clone");
                ok(cycle(clone).run());
            }
            ok(pcs.run());
            String before = device(mac);
            edit(mac, "a.example", "by mac");
            Report report = ok(macs.run());
            assertNotEquals(before, device(mac));
            assertTrue(report.merged().newId());
            assertEquals(List.of(), report.refused(), "what was said of files under the old id no longer holds");
            assertTrue(report.published());
            assertEquals("[by the clone]", notes(mac, "b.example"));
            ok(pcs.run());
            assertEquals("[by mac]", notes(pc, "a.example"));
            assertFalse(ok(macs.run()).published());
        }

        @Test
        void whatWasMadeGoesOutThoughTheOwnFileIsNotDownloaded() throws Exception {
            edit(mac, "a.example", "by mac");
            macs.beforePublishForTest(mac::lockVault);
            assertThrows(RefusedException.class, macs::run);
            macs.beforePublishForTest(() -> {
            });
            mac.unlockVault(SyncedDevices.master());
            Files.move(own(mac), devices.exchange().resolve("." + own(mac).getFileName() + ".icloud"));
            for (int i = 0; i < 100; i++) {
                Files.writeString(devices.exchange().resolve("junk " + i), "x"); // no listing next time
            }
            assertEquals(Problem.OWN_FILE_UNREAD, macs.run().problem());
            assertEquals(Problem.OWN_FILE_UNREAD, macs.run().problem());
            later = later.plusSeconds(121);
            assertTrue(ok(macs.run()).published());
        }

        @Test
        void anOldOwnFileIsReplaced() throws Exception {
            byte[] old = Files.readAllBytes(own(mac));
            edit(mac, "a.example", "by mac");
            ok(macs.run());
            ok(macs.run());
            Files.write(own(mac), old);
            Report report = ok(macs.run());
            assertEquals(List.of(Verdict.OWN_OLDER), why(report));
            assertTrue(report.published());
            ok(pcs.run());
            assertEquals("[by mac]", notes(pc, "a.example"));
        }

        @Test
        void whatCouldNotBePublishedIsPublishedLater() throws Exception {
            Files.delete(own(mac));
            Files.createDirectory(own(mac)); // nothing can be renamed over a folder
            edit(mac, "a.example", "by mac");
            assertEquals(Problem.CANNOT_PUBLISH, macs.run().problem());
            long generation = mac.generationForTest();
            assertEquals(Problem.CANNOT_PUBLISH, macs.run().problem());
            assertEquals(generation, mac.generationForTest(), "no attempt before its time");
            assertEquals(List.of(), temporary(mac));
            Files.delete(own(mac));
            // the number is on record as published by now: also after a restart the file in the folder decides
            mac.lockVault();
            mac.unlockVault(SyncedDevices.master());
            assertTrue(ok(cycle(mac).run()).published());
            ok(pcs.run());
            assertEquals("[by mac]", notes(pc, "a.example"));
        }

        @Test
        void aLockBetweenMakingAndPublishingLosesNothing() throws Exception {
            byte[] before = Files.readAllBytes(own(mac));
            edit(mac, "a.example", "by mac");
            macs.beforePublishForTest(mac::lockVault);
            assertThrows(RefusedException.class, macs::run);
            mac.unlockVault(SyncedDevices.master());
            assertArrayEquals(before, Files.readAllBytes(own(mac)));
            assertEquals(List.of(), temporary(mac));
            macs.beforePublishForTest(() -> {
            });
            assertTrue(ok(macs.run()).published(), "the same cycle object");
            ok(pcs.run());
            assertEquals("[by mac]", notes(pc, "a.example"));
        }

        @Test
        void aCrashBetweenMakingAndPublishingLosesNothing() throws Exception {
            edit(mac, "a.example", "by mac");
            macs.beforePublishForTest(mac::lockVault);
            assertThrows(RefusedException.class, macs::run);
            mac.close();
            mac = SyncedDevices.open(devices.file("mac"));
            assertTrue(ok(cycle(mac).run()).published(), "the folder holds an older one than was made last");
            ok(pcs.run());
            assertEquals("[by mac]", notes(pc, "a.example"));
        }

        @Test
        void anotherComputerUnderTheSameIdStopsPublishing() throws Exception {
            Path twin = twin();
            edit(mac, "a.example", "by mac");
            ok(macs.run());
            byte[] published = Files.readAllBytes(own(mac));
            try (SqliteVault clone = SyncedDevices.open(twin)) {
                edit(clone, "b.example", "by the clone");
                assertEquals(device(mac), device(clone));
                SyncCycle clones = cycle(clone);
                Report report = clones.run();
                assertEquals(Problem.SPLIT, report.problem());
                assertEquals(List.of(Verdict.OWN_SPLIT), why(report));
                assertEquals(Problem.SPLIT, clones.run().problem());
                clone.lockVault();
                clone.unlockVault(SyncedDevices.master());
                clones.budgetsForTest(1, Long.MAX_VALUE); // it is read before the budget goes to the others
                assertEquals(Problem.SPLIT, clones.run().problem());
                assertArrayEquals(published, Files.readAllBytes(own(mac)));
                assertEquals("[one]", notes(clone, "a.example"), "not merged either: its counters mean other edits");
            }
        }

        /** The clone's file is seen even if this computer has no room for it, also right after an unlock. */
        @Test
        void theFileOfACloneIsNotReplacedWhileItCannotBeRead() throws Exception {
            byte[] old = Files.readAllBytes(own(mac));
            edit(mac, "a.example", "by mac");
            ok(macs.run());
            byte[] newer = Files.readAllBytes(own(mac));
            newer[newer.length - 1] ^= 1; // the header claims a number, the tag is wrong
            Files.write(own(mac), old);
            edit(mac, "a.example", "again");
            Path folder = mac.pullFolder();
            Files.delete(folder);
            Files.writeString(folder, "in the way");
            // a header with a number above the last one made: that of the next snapshot, taken from a copy of the mac
            Files.write(own(mac), withNextNumber(newer));
            macs = cycle(mac);
            Report report = macs.run();
            assertEquals(Problem.LOCAL_FILES, report.problem());
            assertFalse(report.published());
            assertFalse(macs.run().published(), "also while pulling waits");
            later = later.plusMinutes(30);
            assertFalse(macs.run().published(), "however long");
            Files.delete(folder);
            later = later.plusMinutes(61);
            assertTrue(ok(macs.run()).published(), "the tag was wrong: junk");
        }

        @Test
        void anOwnFileThatIsReplacedAgainIsReadAtOnce() throws Exception {
            byte[] good = Files.readAllBytes(own(mac));
            byte[] junk = good.clone();
            junk[junk.length - 1] ^= 1;
            macs = cycle(mac);
            Files.write(own(mac), junk);
            assertTrue(ok(macs.run()).published());
            Files.write(own(mac), "junk that is no snapshot at all".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            assertEquals(List.of(Status.NOT_A_SNAPSHOT), why(ok(macs.run())));
            Files.write(own(mac), good); // an old one: verified though the name failed a moment ago
            assertEquals(List.of(Verdict.OWN_OLDER), why(ok(macs.run())));
        }

        /** The own file failed here once and is read last since: a clone's in its place is seen all the same. */
        @Test
        void theFileOfACloneIsSeenThoughTheOthersComeFirst() throws Exception {
            byte[] newer = withNextNumber(Files.readAllBytes(own(mac)));
            List<byte[]> old = new ArrayList<>();
            for (int i = 0; i < 12; i++) {
                edit(pc, "b.example", "by pc " + i);
                ok(pcs.run());
                old.add(Files.readAllBytes(own(pc)));
            }
            ok(macs.run());
            macs = cycle(mac);
            String name = own(mac).getFileName().toString();
            macs.beforeReadForTest(file -> {
                if (file.equals(name)) {
                    throw new java.io.IOException("No space left on device");
                }
            });
            assertEquals(Problem.LOCAL_FILES, macs.run().problem());
            macs.beforeReadForTest(file -> {
            });
            for (int i = 0; i < old.size(); i++) {
                Files.write(devices.exchange().resolve("copy " + i + ".hlsync"), old.get(i));
            }
            Files.write(own(mac), newer);
            edit(mac, "a.example", "by mac");
            later = later.plusSeconds(61);
            for (int i = 0; i < 6; i++) { // well beyond 2 minutes, while the old copies are taken one by one
                assertFalse(macs.run().published());
                assertArrayEquals(newer, Files.readAllBytes(own(mac)));
                later = later.plusSeconds(30);
            }
        }

        /** Anyone can write a header: with the hour's budget used up it must not hold an edit for that hour. */
        @Test
        void aForgedNumberHoldsAnEditForTwoMinutesAtMost() throws Exception {
            macs.budgetsForTest(Long.MAX_VALUE, 1);
            byte[] forged = withNextNumber(Files.readAllBytes(own(mac)));
            Files.write(own(mac), forged);
            assertTrue(ok(macs.run()).published(), "junk, which used up the budget");
            Files.write(own(mac), forged);
            Files.setLastModifiedTime(own(mac), FileTime.fromMillis(1_000_000L));
            macs.run();
            Files.write(own(mac), withNextNumber(forged));
            Files.setLastModifiedTime(own(mac), FileTime.fromMillis(2_000_000L));
            edit(mac, "a.example", "by mac");
            boolean published = macs.run().published();
            later = later.plusSeconds(121);
            assertTrue(published | macs.run().published());
        }

        private byte[] withNextNumber(byte[] file) {
            byte[] next = file.clone();
            long number = mac.syncView().last().seq();
            byte[] bytes = java.nio.ByteBuffer.allocate(8).putLong(number).array();
            for (int at = 0; at < 200; at++) {
                if (Arrays.equals(bytes, Arrays.copyOfRange(next, at, at + 8))) {
                    next[at + 7]++;
                    return next;
                }
            }
            throw new AssertionError("no number in the header");
        }

        @Test
        void anOwnFileThatIsNotDownloadedHoldsAnEditForTwoMinutes() throws Exception {
            Files.move(own(mac), devices.exchange().resolve("." + own(mac).getFileName() + ".icloud"));
            assertFalse(ok(macs.run()).published(), "no reason to publish");
            edit(mac, "a.example", "by mac");
            long generation = mac.generationForTest();
            Report report = macs.run();
            assertEquals(Problem.OWN_FILE_UNREAD, report.problem());
            assertEquals(List.of(own(mac).getFileName().toString()), report.notDownloaded());
            assertEquals(generation, mac.generationForTest(), "nor is the vault merged for nothing");
            later = later.plusSeconds(121);
            assertTrue(ok(macs.run()).published());
        }

        private Path twin() throws Exception {
            // a clone of the mac: its vault and its local files on another computer
            mac.close();
            Path twin = Files.createDirectories(dir.resolve("twin")).resolve("vault.db");
            Files.copy(devices.file("mac"), twin);
            Path from = configOf(devices.file("mac"));
            Path to = configOf(twin);
            for (String suffix : List.of(".json", ".hw")) {
                Files.copy(from.resolveSibling(from.getFileName().toString().replace(".json", suffix)),
                        to.resolveSibling(to.getFileName().toString().replace(".json", suffix)));
            }
            mac = SyncedDevices.open(devices.file("mac"));
            macs = cycle(mac);
            return twin;
        }

        private static Path configOf(Path vault) throws Exception {
            try (VaultLock lock = VaultLock.acquire(vault)) {
                return lock.syncConfig();
            }
        }

        @Test
        void aComputerThatCannotTakeFilesInStillPublishes() throws Exception {
            Path folder = mac.pullFolder();
            Files.delete(folder);
            Files.writeString(folder, "in the way");
            try {
                edit(pc, "b.example", "by pc");
                ok(pcs.run());
                edit(mac, "a.example", "by mac");
                Report report = macs.run();
                assertEquals(Problem.LOCAL_FILES, report.problem());
                assertTrue(report.published());
            } finally {
                Files.delete(folder);
            }
            ok(pcs.run());
            assertEquals("[by mac]", notes(pc, "a.example"));
            later = later.plusSeconds(61);
            ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"));
        }

        @Test
        void aComputerThatWasRemovedStops() throws Exception {
            VaultState state = VaultState.parse(app.hatchlock.sync.LocalMerge.registered(mac.stateForTest().json(), device(mac),
                    "mac", Set.of(device(pc)), Instant.now().toString()).canonical());
            mac.rewriteStateForTest(state);
            ok(macs.run());
            byte[] last = Files.readAllBytes(own(pc));
            edit(pc, "b.example", "by pc");
            assertEquals(Problem.REMOVED, pcs.run().problem());
            assertEquals(Problem.REMOVED, pcs.run().problem());
            assertArrayEquals(last, Files.readAllBytes(own(pc)));
        }
    }

    @org.junit.jupiter.api.Nested
    class Memory {
        @Test
        void tooLittleMemoryPausesAndLosesNothing() throws Exception {
            edit(mac, "a.example", "by mac");
            HeapCheck.setForTest(() -> 79, () -> 100);
            assertEquals(Problem.NO_MEMORY, macs.run().problem());
            HeapCheck.resetForTest();
            assertEquals(Problem.NO_MEMORY, macs.run().problem(), "it waits");
            later = later.plusSeconds(61);
            assertTrue(ok(macs.run()).published());
        }

        @Test
        void tooLittleMemoryAtAnyMomentLosesNothing() throws Exception {
            int stopped = 0;
            for (int enough = 1; enough <= 12; enough++) {
                edit(mac, "a.example", "by mac " + enough);
                edit(pc, "b.example", "by pc " + enough);
                ok(pcs.run());
                int[] left = {enough};
                HeapCheck.setForTest(() -> left[0]-- > 0 ? 0 : 1L << 40, () -> 1L << 40);
                Problem problem = macs.run().problem();
                stopped += problem == Problem.NO_MEMORY ? 1 : 0;
                HeapCheck.resetForTest();
                later = later.plusMinutes(61);
                ok(macs.run());
                ok(pcs.run());
                assertEquals("[by mac " + enough + "]", notes(pc, "a.example"));
                assertEquals("[by pc " + enough + "]", notes(mac, "b.example"));
            }
            assertTrue(stopped > 2, "in the merge and in the snapshot too: " + stopped);
        }

        /** Someone gives every file a new name before each cycle. */
        @Test
        void renamedFilesAreNotOpenedForEver() throws Exception {
            for (int i = 0; i < 60; i++) {
                Files.writeString(devices.exchange().resolve("junk " + i + " 0"), "x");
            }
            for (int round = 1; round <= 30; round++) {
                for (int i = 0; i < 60; i++) {
                    Files.move(devices.exchange().resolve("junk " + i + " " + (round - 1)),
                            devices.exchange().resolve("junk " + i + " " + round));
                }
                List<SyncCycle.Refused> refused = ok(macs.run()).refused();
                assertTrue(round < 6 || refused.isEmpty());
            }
            edit(pc, "b.example", "by pc");
            ok(pcs.run());
            ok(macs.run());
            assertEquals("[by pc]", notes(mac, "b.example"), "a registered device is heard all the same");
        }

        /** Without the wait of a day, 2880 cycles: one every half a minute. */
        @Test
        void anIdleCycleCostsNextToNothing() throws Exception {
            for (int i = 0; i < 60; i++) {
                Files.writeString(devices.exchange().resolve("junk " + i + ".hlsync"), "x");
            }
            for (int i = 0; i < 200; i++) { // the JIT, and the junk is refused
                macs.run();
            }
            long start = HostIndexMemoryTest.allocated();
            for (int i = 0; i < 100; i++) {
                assertFalse(macs.run().published());
            }
            long each = (HostIndexMemoryTest.allocated() - start) / 100;
            start = HostIndexMemoryTest.allocated();
            for (int i = 0; i < 100; i++) { // somebody touches the devices' files before every cycle
                Files.setLastModifiedTime(own(mac), FileTime.fromMillis(1_000_000L + i));
                Files.setLastModifiedTime(own(pc), FileTime.fromMillis(1_000_000L + i));
                assertFalse(macs.run().published());
            }
            long touched = (HostIndexMemoryTest.allocated() - start) / 100;
            System.out.printf("a sync cycle with 2 touched files allocates %d bytes%n", touched);
            assertTrue(touched < 300_000, touched + " bytes");
            System.out.printf("an idle sync cycle with 62 files allocates %d bytes%n", each);
            assertTrue(each < 150_000, each + " bytes");
        }
    }
}
