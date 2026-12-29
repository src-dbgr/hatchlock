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
        return new LiveState(SYNC_ID, EPOCH, List.of(EPOCH), publisher, sequence, generation);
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

    private DeviceIdentity syncing() {
        DeviceIdentity me = unlock("00000000");
        me.syncThrough("/home/me/Dropbox", "vault", live());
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
        generation++;
        me.committed(live()); // a change of a setting: nothing counted
        assertFalse(Files.exists(highFile));

        byte[] behind = Files.readAllBytes(config);
        DeviceIdentity next = unlock(me.device());
        assertNotEquals(me.device(), next.device());
        assertEquals("/home/me/Dropbox", next.record().folder().folder());

        Files.write(config, behind);
        edit(me); // it can be written again: both files are complete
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
        assertFalse(Files.exists(highFile));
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
        b.syncThrough("/home/me/Dropbox", "vault", live());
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
        LiveState other = new LiveState("cd".repeat(32), EPOCH, List.of(EPOCH), publisher, sequence, generation);
        DeviceIdentity found = DeviceIdentity.of(config, List.of(), other, random);
        assertNull(found.record().folder());
        assertNotEquals(first, found.device());
        assertFalse(Files.exists(highFile));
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
