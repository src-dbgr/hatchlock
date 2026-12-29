package app.hatchlock.vault;

import app.hatchlock.sync.DeviceCounters.Held;
import app.hatchlock.sync.HighWater;
import app.hatchlock.sync.LiveState;
import app.hatchlock.sync.LocalRecord;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The two local files of folder sync: the order they are written in, and what a crash or a failed write costs. */
class DeviceIdentityTest {

    private static final String SYNC_ID = "ab".repeat(32);
    private static final String EPOCH = "c3a9000000000001";
    private static final String IDENT = "0f".repeat(32);

    @TempDir
    Path dir;
    private final SecureRandom random = new SecureRandom();
    private Path config;
    private Path highFile;

    // a vault with one entry, as far as the identity sees it
    private String publisher = "00000000";
    private long sequence;
    private long generation = 10;
    private long counter;

    @BeforeEach
    void files() {
        config = dir.resolve("sync").resolve("vault.json");
        highFile = config.resolveSibling("vault.hw");
    }

    private LiveState live() {
        return new LiveState(SYNC_ID, EPOCH, List.of(EPOCH), publisher, sequence, generation, Set.of());
    }

    private List<Held> vault(String device) {
        String vv = counter == 0 ? "" : "\"" + device + "\":" + counter;
        return List.of(new Held("00000000-0000-4000-8000-000000000001", JsonValue.parse(
                ("{\"sync\":{\"vv\":{" + vv + "},\"base\":[\"00112233aabbccdd\"],\"rev\":9}}").getBytes(StandardCharsets.UTF_8), 8), 9, false));
    }

    private DeviceIdentity unlock(String device) {
        return DeviceIdentity.of(config, vault(device), live(), random);
    }

    /** One edit: counters first, then the commit, then the high-water file. */
    private void edit(DeviceIdentity me) {
        counter++;
        me.reserve(vault(me.device()));
        generation++;
        me.committed(live());
    }

    private void publish(DeviceIdentity me) {
        sequence = me.nextSequence(live());
        publisher = me.device();
        generation++;
        me.committed(live());
        me.publishing(live(), IDENT);
    }

    private DeviceIdentity syncThrough(DeviceIdentity me, List<Held> vault) {
        return me.syncThrough(me.newId(vault, live(), random), "/home/me/Dropbox", "vault", "Mac", live());
    }

    private DeviceIdentity syncing() {
        DeviceIdentity me = syncThrough(unlock("00000000"), vault("00000000"));
        counter = 0;
        edit(me);
        publish(me);
        return me;
    }

    private HighWater high() throws Exception {
        return HighWater.parse(Files.readString(highFile));
    }

    @Test
    void withoutFolderSyncThereIsNoHighWaterFile() {
        DeviceIdentity me = unlock("00000000");
        edit(me);
        assertTrue(Files.exists(config));
        assertFalse(Files.exists(highFile));
        assertEquals(me.device(), unlock(me.device()).device());
    }

    @Test
    void theIdAndTheNumbersGoOnAfterEveryUnlock() throws Exception {
        DeviceIdentity me = syncing();
        for (int i = 2; i < 5; i++) {
            DeviceIdentity again = unlock(me.device());
            assertEquals(me.device(), again.device());
            edit(again);
            publish(again);
            assertEquals(i, sequence);
            assertEquals(new HighWater(me.device(), EPOCH, i, counter, generation), high());
        }
    }

    @Test
    void aMissingDamagedOrLaterHighWaterFileGivesANewIdThatStays() throws Exception {
        String first = syncing().device();
        String text = Files.readString(highFile);
        for (String found : List.of("", text.replace("\"sequence\":1", "\"sequence\":2"),
                new HighWater(first, EPOCH, 1, 1, generation + 1).toText(), new HighWater(first, EPOCH, 2, 1, generation).toText(),
                new HighWater("00000001", EPOCH, 1, 1, generation).toText())) {
            byte[] before = Files.readAllBytes(config);
            Files.writeString(highFile, found);
            DeviceIdentity second = unlock(first);
            assertNotEquals(first, second.device(), found);
            assertEquals(second.device(), unlock(first).device(), "the vault still names the old id, which costs nothing");
            assertEquals(List.of(first), second.record().folder().retire());
            Files.write(config, before);
        }
        Files.delete(highFile);
        assertNotEquals(first, unlock(first).device());
    }

    /** The commit happened, the process ended before the high-water file was written. */
    @Test
    void aCrashAfterACommitCostsNothing() {
        DeviceIdentity me = syncing();
        counter++;
        me.reserve(vault(me.device()));
        generation++;
        assertEquals(me.device(), unlock(me.device()).device());
    }

    /** The vault has the number, the process ended before it was recorded, or before the snapshot was in the folder. */
    @Test
    void aCrashWhilePublishingCostsANumberAndNotTheId() {
        DeviceIdentity me = syncing();
        sequence = me.nextSequence(live());
        generation++;
        DeviceIdentity again = unlock(me.device());
        assertEquals(me.device(), again.device());
        assertEquals(3, again.nextSequence(live()));
        me.publishing(live(), IDENT);
        again = unlock(me.device());
        assertEquals(me.device(), again.device());
        assertEquals(3, again.nextSequence(live()));
    }

    @Test
    void aNumberThatCannotBeRecordedInBothFilesIsNotPublished() throws Exception {
        DeviceIdentity me = syncing();
        for (Path blocked : List.of(config, highFile)) {
            sequence = me.nextSequence(live());
            generation++;
            byte[] content = Files.readAllBytes(blocked);
            Files.delete(blocked);
            Files.createDirectories(blocked.resolve("in the way"));
            assertThrows(VaultStorageException.class, () -> me.publishing(live(), IDENT));
            Files.delete(blocked.resolve("in the way"));
            Files.delete(blocked);
            Files.write(blocked, content);
            assertEquals(sequence + 1, me.nextSequence(live()));
            assertEquals(me.device(), unlock(me.device()).device());
        }
    }

    /**
     * The counters cannot be written: the edit goes on without a high-water file, so the next unlock takes a new id
     * and the folder is not forgotten. No high-water file comes back while the configuration lacks a counter.
     */
    @Test
    void countersThatCannotBeWrittenCostTheIdAndNotTheFolder() throws Exception {
        DeviceIdentity me = syncing();
        byte[] old = Files.readAllBytes(config);
        Files.delete(config);
        Files.createDirectories(config.resolve("in the way"));
        edit(me);
        assertFalse(Files.exists(highFile));
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.write(config, old);
        DeviceIdentity next = unlock(me.device());
        assertNotEquals(me.device(), next.device());
        assertEquals("/home/me/Dropbox", next.record().folder().folder());

        Files.write(config, old);
        Files.delete(highFile);
        generation++;
        me.committed(live()); // a change of a setting counts nothing, but both files can be completed now
        assertEquals(generation, high().generation());
        assertEquals(me.device(), unlock(me.device()).device());
    }

    /** An old high-water file would accept a restored vault: it goes, and while it cannot go, nothing is committed. */
    @Test
    void aHighWaterFileThatCannotBeWrittenIsNotLeftBehind() throws Exception {
        DeviceIdentity me = syncing();
        Path blocked = Files.createDirectories(blockHighFile());
        edit(me); // committed before the file could be written
        long counted = counter;
        assertThrows(VaultStorageException.class, () -> me.reserve(List.of()));
        assertThrows(VaultStorageException.class, () -> edit(me));
        counter = counted;
        Files.delete(blocked); // now it can be deleted or replaced
        me.reserve(List.of());
        assertTrue(Files.notExists(highFile) || Files.isRegularFile(highFile));
        edit(me);
        assertEquals(generation, high().generation());
        assertEquals(me.device(), unlock(me.device()).device());
    }

    /** It cannot be written over several sessions either: not one commit per unlock. */
    @Test
    void anOldHighWaterFileStopsTheFirstCommitAfterAnUnlock() throws Exception {
        DeviceIdentity me = syncing();
        byte[] old = Files.readAllBytes(highFile);
        edit(me);
        Files.write(highFile, old); // as if neither replaced nor deleted
        DeviceIdentity again = unlock(me.device());
        assertEquals(me.device(), again.device(), "a crash after the commit looks the same");
        Files.delete(highFile);
        Files.createDirectories(highFile.resolve("in the way"));
        assertThrows(VaultStorageException.class, () -> again.reserve(List.of()));
        Files.delete(highFile.resolve("in the way"));
        Files.delete(highFile);
        again.reserve(List.of());
        assertEquals(generation, high().generation(), "written before the next commit");
    }

    /** The backup of the configuration is older than folder sync: the high-water file still knows better. */
    @Test
    void aConfigurationFromBeforeTheSetupGivesANewId() throws Exception {
        DeviceIdentity me = unlock("00000000");
        edit(me);
        byte[] old = Files.readAllBytes(config);
        DeviceIdentity synced = syncThrough(me, vault(me.device()));
        assertNotEquals(me.device(), synced.device());
        Files.write(config, old);
        DeviceIdentity found = unlock(me.device());
        assertNotEquals(me.device(), found.device());
        assertFalse(Files.exists(highFile));
        assertEquals(found.device(), unlock(me.device()).device(), "once");

        // the same, but the new id cannot be written: what shows that the configuration is old stays
        Files.writeString(highFile, new HighWater(me.device(), EPOCH, 0, 9, generation).toText());
        Files.delete(config);
        Files.createDirectories(config.resolve("in the way"));
        assertNull(unlock(me.device()));
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.write(config, old);
        assertNotEquals(me.device(), unlock(me.device()).device());
    }

    /** Only the high-water file cannot be written: no id is used up, session after session. */
    @Test
    void anIdWithoutAHighWaterFileIsNotStarted() throws Exception {
        DeviceIdentity me = syncing();
        String before = Files.readString(config);
        Files.createDirectories(blockHighFile());
        for (int i = 0; i < 3; i++) {
            assertThrows(VaultStorageException.class, () -> unlock(me.device()));
            assertEquals(before, Files.readString(config));
        }
    }

    @Test
    void aConfigurationThatCannotBeReadIsNotReplaced() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        DeviceIdentity me = syncing();
        String before = Files.readString(config);
        Files.setPosixFilePermissions(config, java.util.Set.of());
        org.junit.jupiter.api.Assumptions.assumeFalse(Files.isReadable(config), "root reads everything");
        assertNull(unlock(me.device()), "no id for this session");
        assertNull(high(), "it writes without counting");
        Files.setPosixFilePermissions(config, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        assertEquals(before, Files.readString(config));
        DeviceIdentity later = unlock(me.device());
        assertNotEquals(me.device(), later.device());
        assertEquals("/home/me/Dropbox", later.record().folder().folder());

        Files.delete(highFile); // without folder sync there is nothing to forget: a new id at once
        Files.setPosixFilePermissions(config, java.util.Set.of());
        DeviceIdentity replaced = unlock(me.device());
        assertNotEquals(later.device(), replaced.device());
        assertEquals(replaced.device(), unlock(me.device()).device());
    }

    /** As after one run of the command line as another user: the vault can still be written, without an id. */
    @Test
    void aLocalFolderThatCannotBeEnteredStopsNoCommit() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.getFileStore(dir).supportsFileAttributeView("posix"));
        edit(unlock("00000000"));
        Path folder = config.getParent();
        Files.setPosixFilePermissions(folder, java.util.Set.of());
        try {
            org.junit.jupiter.api.Assumptions.assumeFalse(Files.isExecutable(folder), "root enters everything");
            assertNull(unlock("00000000"));
        } finally {
            Files.setPosixFilePermissions(folder, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"));
        }
    }

    @Test
    void aSaveWhileTheAppEndsIsRecorded() throws Exception {
        DeviceIdentity me = syncing();
        Thread.currentThread().interrupt();
        edit(me);
        assertTrue(Thread.interrupted(), "the interrupt is kept");
        assertEquals(generation, high().generation());
        assertEquals(me.device(), unlock(me.device()).device());
    }

    @Test
    void aNewIdIsNoneThatIsKnown() throws Exception {
        String first = syncing().device();
        publisher = "a07e55d2";
        Files.delete(highFile);
        java.util.Iterator<String> drawn = List.of(first, "a07e55d2", "77c0de11", first, "77c0de11", "77c0de12").iterator();
        SecureRandom fixed = new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                System.arraycopy(java.util.HexFormat.of().parseHex(drawn.next()), 0, bytes, 0, 4);
            }
        };
        assertEquals("77c0de11", DeviceIdentity.of(config, List.of(), live(), fixed).device());
        Files.delete(highFile);
        assertEquals("77c0de12", DeviceIdentity.of(config, List.of(), live(), fixed).device(), "a retired one neither");
    }

    @Test
    void aNewIdIsNoneOfTheRegistry() {
        java.util.Iterator<String> drawn = List.of("77c0de11", "77c0de12").iterator();
        SecureRandom fixed = new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                System.arraycopy(java.util.HexFormat.of().parseHex(drawn.next()), 0, bytes, 0, 4);
            }
        };
        LiveState live = new LiveState(SYNC_ID, EPOCH, List.of(EPOCH), publisher, sequence, generation, Set.of("77c0de11"));
        assertEquals("77c0de12", DeviceIdentity.of(config, List.of(), live, fixed).device());
    }

    private Path blockHighFile() throws Exception {
        Files.delete(highFile);
        return highFile.resolve("in the way");
    }

    /** A new id is due, but nothing can be written: no id is used up, and the old one never fits again. */
    @Test
    void aNewIdThatCannotBeRecordedLeavesNoOldHighWaterFile() throws Exception {
        DeviceIdentity me = syncing();
        generation -= 1; // restored
        byte[] old = Files.readAllBytes(config);
        Files.delete(config);
        Files.write(dir.resolve("old"), old);
        Files.createDirectories(config.resolve("in the way"));
        assertNull(unlock(me.device()));
        assertNull(high(), "no old one");
        generation += 5; // edits without an id
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.move(dir.resolve("old"), config);
        assertNotEquals(me.device(), unlock(me.device()).device());

        Files.delete(highFile);
        Files.createDirectories(highFile.resolve("in the way"));
        generation = 1;
        assertThrows(VaultStorageException.class, () -> unlock(me.device()));
    }

    /** The configuration comes back from a backup while another computer's file, without the last edit, is in place. */
    @Test
    void anOldConfigurationUnderAnotherComputersFileGivesANewId() throws Exception {
        for (boolean published : List.of(true, false)) {
            counter = 0;
            DeviceIdentity me = syncing();
            byte[] old = Files.readAllBytes(config);
            if (published) {
                publish(me);
            } else {
                edit(me);
                counter--;
            }
            Files.write(config, old);
            publisher = "a07e55d2";
            generation += 5;
            assertNotEquals(me.device(), unlock(me.device()).device());
            Files.delete(config);
        }
    }

    /** Two computers with folder sync that also take turns on one vault file keep their ids. */
    @Test
    void takingTurnsOnOneFileCostsNoId() {
        DeviceIdentity a = syncing();
        long numberOfA = sequence;
        Path configOfA = config;
        Path highOfA = highFile;
        config = dir.resolve("other").resolve("vault.json");
        highFile = config.resolveSibling("vault.hw");
        DeviceIdentity b = DeviceIdentity.of(config, List.of(), live(), random);
        b = syncThrough(b, List.of());
        for (int i = 0; i < 3; i++) {
            publish(b);
            long numberOfB = sequence;
            assertEquals(a.device(), DeviceIdentity.of(configOfA, vault(a.device()), live(), random).device());
            publish(a);
            assertEquals(++numberOfA, sequence);
            assertEquals(b.device(), DeviceIdentity.of(config, List.of(), live(), random).device());
            assertEquals(i + 1, numberOfB);
        }
        assertTrue(Files.exists(highOfA));
    }

    /** The transaction did not commit: the counters go back, and no number or generation of it is left. */
    @Test
    void aRefusedCommitCostsNothing() {
        DeviceIdentity me = syncing();
        counter++;
        var before = me.reserve(vault(me.device()));
        counter--;
        me.restore(before);
        assertEquals(me.device(), unlock(me.device()).device());
    }

    @Test
    void anotherVaultUnderTheSameNameDoesNotInheritTheFolder() {
        String first = syncing().device();
        counter = 0;
        LiveState other = new LiveState("cd".repeat(32), EPOCH, List.of(EPOCH), publisher, sequence, generation, Set.of());
        DeviceIdentity found = DeviceIdentity.of(config, List.of(), other, random);
        assertNull(found.record().folder());
        assertNotEquals(first, found.device());
        assertFalse(Files.exists(highFile));
    }

    @Test
    void bothFilesFollowARenamedVault() throws Exception {
        DeviceIdentity me = syncing();
        Path to = config.resolveSibling("renamed.json");
        Path toHigh = config.resolveSibling("renamed.hw");
        Files.writeString(to, "of an earlier vault");
        Files.writeString(toHigh, "of an earlier vault");

        DeviceIdentity.follow(config, to);
        assertFalse(Files.exists(config));
        assertFalse(Files.exists(highFile));
        DeviceIdentity after = DeviceIdentity.of(to, vault(me.device()), live(), random);
        assertEquals(me.device(), after.device());
        assertEquals(sequence + 1, after.nextSequence(live()));
        assertEquals("/home/me/Dropbox", after.record().folder().folder());
    }

    @Test
    void aVaultWithoutLocalFilesTakesNoneOver() throws Exception {
        syncing();
        DeviceIdentity.follow(config.resolveSibling("other.json"), config);
        assertFalse(Files.exists(config));
        assertFalse(Files.exists(highFile));
        DeviceIdentity.follow(dir.resolve("missing").resolve("a.json"), dir.resolve("missing").resolve("b.json"));
    }

    /** The first move is the configuration's, the second the high-water file's. No error may leave the rename. */
    private static Runnable stopBeforeMove(int number) {
        int[] move = {0};
        return () -> {
            if (++move[0] == number) {
                throw new OutOfMemoryError("test");
            }
        };
    }

    @Test
    void aMoveThatStopsBeforeTheHighWaterFileGivesANewIdAndKeepsTheFolder() throws Exception {
        String device = syncing().device();
        Path to = config.resolveSibling("renamed.json");
        DeviceIdentity.follow(config, to, stopBeforeMove(2));
        assertTrue(Files.exists(to));
        DeviceIdentity after = DeviceIdentity.of(to, vault(device), live(), random);
        assertNotEquals(device, after.device());
        assertEquals("/home/me/Dropbox", after.record().folder().folder());
        assertTrue(after.record().folder().retire().contains(device));
    }

    @Test
    void aMoveThatStopsNeverMakesAnOldConfigurationValid() throws Exception {
        // the configuration from before the setup came back; only the high-water file shows that it is old
        DeviceIdentity before = unlock("00000000");
        edit(before);
        String old = Files.readString(config);
        syncThrough(before, vault(before.device()));
        Files.writeString(config, old);
        String high = Files.readString(highFile);
        Path to = config.resolveSibling("renamed.json");
        Path toHigh = config.resolveSibling("renamed.hw");

        // under the old name, and the high-water file cannot be moved
        DeviceIdentity.follow(config, to, stopBeforeMove(2));
        assertEquals(old, Files.readString(to));
        assertNotEquals(before.device(), DeviceIdentity.of(to, vault(before.device()), live(), random).device());

        // left under the new name, and the configuration there is not replaced
        Files.writeString(to, old);
        Files.writeString(toHigh, high);
        Files.writeString(config, "of the renamed vault");
        DeviceIdentity.follow(config, to, stopBeforeMove(1));
        assertEquals(old, Files.readString(to));
        assertNotEquals(before.device(), DeviceIdentity.of(to, vault(before.device()), live(), random).device());
    }

    @Test
    void theFilesArePrivate() throws Exception {
        syncing();
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            for (Path file : List.of(config, highFile)) {
                assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
            }
        }
        try (var files = Files.list(config.getParent())) {
            assertEquals(2, files.count(), "no temporary file is left");
        }
        assertNotNull(LocalRecord.parse(Files.readString(config)));
    }

    @Test
    @EnabledOnOs(OS.MAC)
    void timeMachineLeavesOutTheHighWaterFileOnly() throws Exception {
        DeviceIdentity me = syncing();
        edit(me); // replaced once more
        for (Path file : List.of(highFile, config)) {
            Process process = new ProcessBuilder("/usr/bin/xattr", file.toString()).redirectErrorStream(true).start();
            String names = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertEquals(0, process.waitFor(), names);
            assertEquals(file.equals(highFile), names.contains("com.apple.metadata:com_apple_backup_excludeItem"), names);
        }
        Process process = new ProcessBuilder("/usr/bin/tmutil", "isexcluded", highFile.toString()).redirectErrorStream(true).start();
        String answer = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(answer.contains("[Excluded]"), answer);
    }
}
