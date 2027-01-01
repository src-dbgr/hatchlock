package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.vault.CatchUpRefusedException.Reason;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static app.hatchlock.vault.SyncedDevices.RANDOM;
import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.id;
import static app.hatchlock.vault.TestVaults.unknown;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The mac re-keyed while the pc was away: what the pc finds out with the new master passphrase (concept folder-sync 7.2). */
class SyncCatchUpTest extends HeldSlots {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW = RekeyTest.NEW;

    private final CountingKdf kdf = new CountingKdf();

    /** Counts the runs, and can do something before one. */
    private static final class CountingKdf implements KeyDerivationFunction {
        private final FastTestKdf fast = new FastTestKdf();
        private int runs;
        private java.util.function.IntConsumer before = run -> {
        };

        @Override
        public Secret deriveKey(Secret passphrase, byte[] salt, KdfParameters parameters) {
            before.accept(++runs);
            return fast.deriveKey(passphrase, salt, parameters);
        }

        @Override
        public void requireMemory(KdfParameters parameters) {
        }
    }

    @BeforeEach
    void countTheRunsOfThePc() throws Exception {
        pc.close();
        pc = SqliteVault.open(devices.file("pc"), kdf, RANDOM);
        pc.unlockVault(SyncedDevices.master());
    }

    private static void rekey(SqliteVault vault, String from, String to, KeyFile its, KeyFile next) throws Exception {
        vault.allowRekeyWhileSyncingForTest();
        RekeyTest.rekey(vault, from, to, its, next, false);
    }

    private void rekeyTheMac() throws Exception {
        rekey(mac, MASTER, NEW, null, null);
        devices.publish(mac);
    }

    /** Someone with a copy of the pc's vault and all its former secrets makes a later epoch that opens with this. */
    private Path forge(String master, KeyFile itsKeyFile, String former, KeyFile formerKeyFile) throws Exception {
        SqliteVault thief = copyOfThePc(former, formerKeyFile);
        try (thief) {
            rekey(thief, former, "something in between", formerKeyFile, null);
            thief.setMaster(new ReEntry.Master(secret("something in between"), null), secret(master), itsKeyFile);
            return file(devices.publish(thief));
        }
    }

    private SqliteVault copyOfThePc(String master, KeyFile keyFile) throws Exception {
        Files.createDirectories(devices.file("thief").getParent());
        Files.copy(devices.file("pc"), devices.file("thief"));
        SqliteVault thief = SqliteVault.open(devices.file("thief"), new FastTestKdf(), RANDOM);
        thief.unlockVault(secret(master), keyFile);
        thief.setUpSync(devices.exchange().getParent(), "family", "mac");
        return thief;
    }

    private CatchUpPreview preview(String master) throws Exception {
        return preview(null, master, null, null);
    }

    private CatchUpPreview preview(String file, String master, KeyFile keyFile, KeyFile former) throws Exception {
        kdf.runs = 0;
        Map<String, String> before = everything();
        try {
            return SyncCatchUp.preview(pc, file, secret(master), keyFile, former);
        } finally {
            assertEquals(before, everything(), "nothing is written, and nothing stays");
        }
    }

    /** The pc's vault, its local files, and the exchange folder. */
    private Map<String, String> everything() throws Exception {
        Map<String, String> found = new TreeMap<>();
        Path config = pc.syncConfigForTest();
        for (Path folder : List.of(devices.file("pc").getParent(), devices.exchange(), config.getParent())) {
            try (java.util.stream.Stream<Path> files = Files.walk(folder)) {
                for (Path file : files.filter(Files::isRegularFile).toList()) {
                    if (!folder.equals(config.getParent()) || file.toString().contains(config.getFileName().toString().replace(".json", ""))) {
                        found.put(file.toString(), file.toString().endsWith(".lock") ? "" : java.util.HexFormat.of().formatHex(
                                java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file))));
                    }
                }
            }
        }
        return found;
    }

    private void refused(Reason reason, String file, Executable preview) {
        CatchUpRefusedException e = assertThrows(CatchUpRefusedException.class, preview);
        assertEquals(reason, e.reason());
        assertEquals(file, e.file());
    }

    private Path file(String name) {
        return devices.exchange().resolve(name);
    }

    private Path fileOf(SqliteVault vault) {
        return file(ExchangeFolder.nameOf(device(vault)));
    }

    private static String epoch(SqliteVault vault) {
        return vault.liveStateForTest().epoch();
    }

    // ---- what it says

    @Test
    void whatTakingItOverWouldDo() throws Exception {
        for (String site : List.of("same.example", "here.example", "there.example", "gone-here.example", "gone-there.example")) {
            mac.add(draft(site, "one"), app.hatchlock.password.PasswordPolicy.DEFAULT);
        }
        everywhere();
        edit(pc, "here.example", "by pc");
        edit(pc, "gone-there.example", "by pc");
        pc.add(draft("new.example", ""), app.hatchlock.password.PasswordPolicy.DEFAULT);
        pc.delete(id(pc, "gone-here.example"));
        edit(mac, "there.example", "by mac");
        mac.delete(id(mac, "gone-there.example"));
        rekeyTheMac();
        assertEquals(SyncCycle.Problem.OTHER_KEY, new SyncCycle(pc, InstantSource.system()).run().problem());

        CatchUpPreview found = preview(NEW);

        assertEquals(2, kdf.runs, "the snapshot's slot, then this vault's");
        assertEquals(1, found.added());
        assertEquals(2, found.copies());
        assertEquals(1, found.deletedHere());
        assertEquals(epoch(mac), found.epoch());
        assertEquals(fileOf(mac).getFileName().toString(), found.file());
        assertEquals(device(mac), found.deviceId());
        assertEquals(mac.liveStateForTest().sequence(), found.seq());
        assertEquals("mac", found.device());
        assertEquals(mac.rotation().orElseThrow().since().toString(), found.rekeyedAt());
        assertEquals(2, found.recoveryCode().sequence());
        assertEquals(2, found.slots().size());
        assertFalse(found.concurrent() || found.fromRemoved() || found.thisComputerRemoved() || found.needsKeyFile() || found.tooMany());
        assertEquals(List.of(), found.others());
        assertEquals(List.of(), found.unread());
        assertFalse(found.waitingUnknown());
        assertEquals(SyncCycle.Problem.OTHER_KEY, new SyncCycle(pc, InstantSource.system()).run().problem(), "the pause goes on");
    }

    @Test
    void bothWereRekeyed() throws Exception {
        rekey(pc, MASTER, "the one of the pc", null, null);
        rekeyTheMac();
        assertTrue(preview(NEW).concurrent());
    }

    /** The user typed the passphrase of an epoch that was itself given up: the later one must not go unmentioned. */
    @Test
    void aLaterEpochBesideItIsTold() throws Exception {
        rekeyTheMac();
        Files.copy(fileOf(mac), file("older.hlsync"));
        String second = epoch(mac);
        rekey(mac, NEW, "the third one", null, null);
        devices.publish(mac);
        CatchUpPreview found = preview(NEW);
        assertEquals(second, found.epoch());
        assertEquals(List.of(new JoinChoiceException.Unopened(epoch(mac), List.of(fileOf(mac).getFileName().toString()), false)),
                found.others());
        found = preview("the third one");
        assertEquals(epoch(mac), found.epoch());
        assertEquals(List.of(new JoinChoiceException.Unopened(second, List.of("older.hlsync"), true)), found.others());
    }

    @Test
    void whatCannotBeReadIsTold() throws Exception {
        rekeyTheMac();
        Files.write(file("aaaaaaaa.hlsync"), new byte[7]);
        assertEquals(List.of("aaaaaaaa.hlsync"), preview(NEW).unread());
        Files.createDirectory(file("later (conflict).hlsync"));
        Files.delete(fileOf(pc));
        Files.createDirectory(fileOf(pc));
        Files.write(file(".photo.jpg.icloud"), new byte[1]);
        Files.write(file(".bbbbbbbb.hlsync.icloud"), new byte[1]);
        assertEquals(java.util.Set.of("aaaaaaaa.hlsync", "later (conflict).hlsync", fileOf(pc).getFileName().toString(), "bbbbbbbb.hlsync"),
                java.util.Set.copyOf(preview(NEW).unread()));
    }

    @Test
    void removalsThereAreTold() throws Exception {
        rekeyTheMac();
        byte[] before = Files.readAllBytes(fileOf(mac));
        mac.removeDevice(new ReEntry.Master(secret(NEW), null), device(pc));
        devices.publish(mac);
        assertTrue(preview(NEW).thisComputerRemoved());
        Files.write(fileOf(mac), before);
        assertFalse(preview(NEW).thisComputerRemoved());
    }

    /** Only the file of a computer that another one removed is left, or both are there. */
    @Test
    void aRemovedComputerIsTheLastChoice() throws Exception {
        rekeyTheMac();
        Files.createDirectories(devices.file("third").getParent());
        Files.copy(devices.file("mac"), devices.file("third"));
        try (SqliteVault third = SqliteVault.open(devices.file("third"), new FastTestKdf(), RANDOM)) {
            third.unlockVault(secret(NEW));
            third.setUpSync(devices.exchange().getParent(), "family", "third");
            String file = devices.publish(third);
            boolean macFirst = device(mac).compareTo(device(pc)) < 0; // a name is only a hint, but the first one is tried first
            Path first = macFirst ? fileOf(mac) : fileOf(pc);
            Path second = macFirst ? fileOf(pc) : fileOf(mac);
            mac.mergeSnapshots(List.of(devices.pull(mac, file)));
            byte[] before = Files.readAllBytes(fileOf(mac));
            Files.move(file(file), first, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            Files.write(second, before);
            assertEquals(device(third), preview(NEW).deviceId());
            assertFalse(preview(NEW).fromRemoved());
            mac.removeDevice(new ReEntry.Master(secret(NEW), null), device(third));
            byte[] thirds = Files.readAllBytes(first);
            devices.publish(mac);
            byte[] after = Files.readAllBytes(fileOf(mac));
            Files.write(first, thirds);
            Files.write(second, after);
            CatchUpPreview found = preview(NEW);
            assertEquals(device(mac), found.deviceId());
            assertFalse(found.fromRemoved());
            // the master passphrase of the mac is another one by now: its file opens with the key, not with the passphrase
            mac.setMaster(new ReEntry.Master(secret(NEW), null), secret("the newest"), null);
            devices.publish(mac);
            after = Files.readAllBytes(fileOf(mac));
            Files.write(first, thirds);
            Files.write(second, after);
            found = preview(NEW);
            assertEquals(device(third), found.deviceId());
            assertTrue(found.fromRemoved());
        }
    }

    // ---- a file that someone with the former secrets made

    @Test
    void theFormerPassphraseOpensNothingNew() throws Exception {
        forge(MASTER, null, MASTER, null);
        refused(Reason.FORMER_MASTER, null, () -> preview(MASTER));
        assertEquals(2, kdf.runs);
        rekeyTheMac(); // beside the real one
        refused(Reason.FORMER_MASTER, null, () -> preview(MASTER));
        CatchUpPreview real = preview(NEW);
        assertEquals(epoch(mac), real.epoch());
        assertEquals(1, real.others().size());
    }

    @Test
    void theFormerPassphraseWithoutItsKeyFile() throws Exception {
        KeyFile former = KeyFile.generate(RANDOM);
        KeyFile another = KeyFile.generate(RANDOM);
        pc.setMaster(reEntry(), secret(MASTER), former);
        forge(MASTER, null, MASTER, former);
        refused(Reason.FORMER_KEY_FILE_NEEDED, null, () -> preview(MASTER));
        refused(Reason.FORMER_KEY_FILE_NEEDED, null, () -> preview(null, MASTER, null, another));
        refused(Reason.FORMER_MASTER, null, () -> preview(null, MASTER, null, former));
        refused(Reason.FORMER_MASTER, null, () -> preview(null, MASTER, former, null));
        Files.delete(fileOfTheThief());
        rekeyTheMac();
        refused(Reason.FORMER_KEY_FILE_NEEDED, null, () -> preview(NEW));
        assertEquals(epoch(mac), preview(null, NEW, null, former).epoch());
    }

    private Path fileOfTheThief() throws Exception {
        try (java.util.stream.Stream<Path> files = Files.list(devices.exchange())) {
            return files.filter(file -> !file.equals(fileOf(mac)) && !file.equals(fileOf(pc))).findFirst().orElseThrow();
        }
    }

    @Test
    void aNewKeyFile() throws Exception {
        KeyFile next = KeyFile.generate(RANDOM);
        rekey(mac, MASTER, NEW, null, next);
        devices.publish(mac);
        assertThrows(KeyFileRequiredException.class, () -> preview(NEW));
        assertThrows(WrongKeyFileException.class, () -> preview(null, NEW, KeyFile.generate(RANDOM), null));
        assertEquals(0, kdf.runs);
        assertTrue(preview(null, NEW, next, null).needsKeyFile());
    }

    /** The passphrase that the user knows as the newest, which this computer has not taken over yet. */
    @Test
    void aPassphraseThatWaitsIsAFormerOneToo() throws Exception {
        mac.setMaster(reEntry(), secret("the second one"), null);
        everywhere();
        assertEquals(1, pc.heldSlotChanges().size());
        forge("the second one", null, MASTER, null);
        refused(Reason.FORMER_MASTER, null, () -> preview("the second one"));
        rekey(mac, "the second one", NEW, null, null);
        devices.publish(mac);
        assertEquals(epoch(mac), preview(NEW).epoch());
    }

    @Test
    void aWaitingPassphraseThatCannotBeTriedIsADoubt() throws Exception {
        KeyFile second = KeyFile.generate(RANDOM);
        mac.setMaster(reEntry(), secret("the second one"), second);
        everywhere();
        forge("the second one", null, MASTER, null);
        refused(Reason.WAITING_MASTER, null, () -> preview("the second one"));
        refused(Reason.FORMER_MASTER, null, () -> preview(null, "the second one", null, second));
    }

    /** Whoever has the former key can bring as many as it likes, so that the real one is not among those tried. */
    @Test
    void tooManyPassphrasesThatWait() throws Exception {
        List<SqliteVault> others = new ArrayList<>();
        try {
            for (int i = 0; i < SyncCatchUp.MAX_WAITING + 1; i++) {
                SqliteVault other = devices.join("other " + i, "pc");
                others.add(other);
                other.setMaster(reEntry(), secret("the one of " + i), null);
                devices.publish(other);
            }
            devices.cycle(pc);
            forge("unrelated to all", null, MASTER, null);
            refused(Reason.WAITING_MASTER, null, () -> preview("unrelated to all"));
            assertEquals(1 + 1 + SyncCatchUp.MAX_WAITING, kdf.runs);
        } finally {
            others.forEach(SqliteVault::close);
        }
    }

    /** Without the index, which holds them, nobody knows whether one waited. */
    @Test
    void aMissingIndexIsTold() throws Exception {
        rekeyTheMac();
        Files.delete(DeviceIdentity.indexFile(pc.syncConfigForTest()));
        assertTrue(preview(NEW).waitingUnknown());
    }

    // ---- other files

    @Test
    void nothingIsThereOrThePassphraseIsWrong() throws Exception {
        assertEquals(SyncSetupException.Problem.NO_SNAPSHOT,
                assertThrows(SyncSetupException.class, () -> preview(MASTER)).problem());
        rekeyTheMac();
        assertThrows(WrongMasterException.class, () -> preview("not the one"));
        assertThrows(WrongMasterException.class, () -> preview(MASTER));
        assertEquals(1, kdf.runs);
    }

    @Test
    void atMostThreeStrangersAreTriedUnlessTheFileIsNamed() throws Exception {
        rekeyTheMac();
        byte[] real = Files.readAllBytes(fileOf(mac));
        Files.delete(fileOf(mac));
        Files.write(file("zz.hlsync"), real);
        for (int i = 1; i <= 4; i++) { // the slots of the file before the re-key, each with an epoch of its own
            Files.write(file(i + " planted.hlsync"), unknown(Files.readAllBytes(fileOf(pc)), i, 0));
        }
        assertEquals(SyncSetupException.Problem.NOT_ALL_TRIED,
                assertThrows(SyncSetupException.class, () -> preview(NEW)).problem());
        assertEquals(3, kdf.runs);
        assertEquals(epoch(mac), preview("zz.hlsync", NEW, null, null).epoch());
        assertEquals(2, kdf.runs);
        Files.write(fileOf(mac), real); // the name of a registered computer comes first
        assertEquals(epoch(mac), preview(NEW).epoch());
        assertEquals(2, kdf.runs);
    }

    /** The real slot opens, but the key does not fit the file. */
    @Test
    void aCopiedSlotUnderAnotherEpochIsPassedOver() throws Exception {
        rekeyTheMac();
        byte[] real = Files.readAllBytes(fileOf(mac));
        Files.write(fileOf(mac), unknown(real, 1, 0));
        Files.write(file("zz.hlsync"), real);
        assertEquals("zz.hlsync", preview(NEW).file());
        assertEquals(3, kdf.runs);
        Files.delete(file("zz.hlsync"));
        assertEquals(SyncSetupException.Problem.DAMAGED_SNAPSHOT,
                assertThrows(SyncSetupException.class, () -> preview(NEW)).problem());
    }

    /** Large files with a copied header would use up what is read from the folder. */
    @Test
    void theFilesOfRegisteredComputersAreReadFirst() throws Exception {
        rekeyTheMac();
        byte[] planted = Files.readAllBytes(fileOf(mac));
        planted[planted.length - 1] ^= 1;
        Files.write(file("00000000.hlsync"), planted);
        List<String> read = new ArrayList<>();
        SyncCatchUp.preview(pc, null, secret(NEW), null, null, read::add);
        assertEquals(fileOf(mac).getFileName().toString(), read.getFirst());
    }

    /** The real token salt and a slot of the attacker's own: the file names the real epoch. */
    @Test
    void anotherSlotUnderTheRealEpochIsPassedOver() throws Exception {
        rekeyTheMac();
        byte[] real = Files.readAllBytes(fileOf(mac));
        Envelope.Header its = Envelope.parse(Files.readAllBytes(fileOf(pc)));
        Envelope.Header header = Envelope.parse(real);
        Files.write(fileOf(mac), Envelope.encode(new byte[32], header.dev(), header.seq(), header.ident(),
                new Envelope.Unlock(header.unlock().tokenSalt(), header.unlock().m(), header.unlock().t(), header.unlock().p(),
                        its.unlock().slots()), new byte[4096]));
        Files.write(file("zz.hlsync"), real);
        assertEquals("zz.hlsync", preview(NEW).file());
    }

    @Test
    void anotherVaultWithTheSamePassphraseIsPassedOver() throws Exception {
        rekeyTheMac();
        byte[] real = Files.readAllBytes(fileOf(mac));
        SyncedDevices elsewhere = new SyncedDevices(dir.resolve("elsewhere"));
        try (SqliteVault other = elsewhere.first("other", "other.example")) {
            other.setMaster(reEntry(), secret(NEW), null);
            Files.copy(elsewhere.exchange().resolve(elsewhere.publish(other)), fileOf(mac),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        refused(Reason.NOT_THIS_VAULT, fileOf(mac).getFileName().toString(), () -> preview(NEW));
        assertFalse(assertThrows(CatchUpRefusedException.class, () -> preview(NEW)).isPartly());
        Files.write(file("aaaaaaaa.hlsync"), new byte[7]);
        assertTrue(assertThrows(CatchUpRefusedException.class, () -> preview(NEW)).isPartly());
        Files.delete(file("aaaaaaaa.hlsync"));
        Files.write(file("zz.hlsync"), real);
        CatchUpPreview found = preview(NEW);
        assertEquals(epoch(mac), found.epoch());
        assertEquals(List.of(fileOf(mac).getFileName().toString()), found.others().getFirst().files());
    }

    @Test
    void tooManyRekeysWereMissed() throws Exception {
        String from = MASTER;
        for (int i = 0; i < 16; i++) {
            rekey(mac, from, "master passphrase " + i, null, null);
            from = "master passphrase " + i;
            if (i == 14) {
                devices.publish(mac);
                assertEquals(epoch(mac), preview(from).epoch());
            }
        }
        devices.publish(mac);
        refused(Reason.TOO_FAR_BEHIND, fileOf(mac).getFileName().toString(), () -> preview("master passphrase 15"));
    }

    // ---- what happens meanwhile

    /** After a lock no key is derived, no file is read, and nothing stays, wherever it comes. */
    @Test
    void aLockEndsItAtOnce() throws Exception {
        mac.setMaster(reEntry(), secret("the second one"), null);
        everywhere();
        rekey(mac, "the second one", NEW, null, null);
        devices.publish(mac);
        preview(NEW);
        assertEquals(3, kdf.runs, "the snapshot's slot, this vault's, and the one that waits");
        for (int at = 1; at <= 3; at++) {
            int last = at;
            kdf.before = run -> {
                if (run == last) {
                    pc.lockVault();
                }
            };
            lockedAfter(at, name -> {
                throw new AssertionError("read " + name);
            });
        }
        kdf.before = run -> {
        };
        lockedAfter(3, name -> pc.lockVault());
    }

    private void lockedAfter(int runs, java.util.function.Consumer<String> beforeRead) throws Exception {
        kdf.runs = 0;
        RefusedException e = assertThrows(RefusedException.class, () -> SyncCatchUp.preview(pc, null, secret(NEW), null, null, beforeRead));
        assertEquals(Code.VAULT_STATE, e.code());
        assertEquals(runs, kdf.runs);
        java.util.function.IntConsumer before = kdf.before;
        kdf.before = run -> {
        };
        assertEquals(List.of(), everything().keySet().stream().filter(name -> name.contains("catch-up-")).toList());
        pc.unlockVault(SyncedDevices.master());
        kdf.before = before;
    }

    @Test
    void aLockThatIsAnnouncedEndsThePreviewOfALargeVault() throws Exception {
        rekeyTheMac();
        List<String> read = new ArrayList<>();
        assertThrows(RefusedException.class, () -> SyncCatchUp.preview(pc, null, secret(NEW), null, null, name -> {
            read.add(name);
            pc.announceLock();
        }));
        assertEquals(1, read.size());
        assertEquals(epoch(mac), preview(NEW).epoch(), "without a lock nothing is lost");
    }

    @Test
    void anotherMasterPassphraseMeanwhile() throws Exception {
        rekeyTheMac();
        refused(Reason.CHANGED_MEANWHILE, fileOf(mac).getFileName().toString(), () -> SyncCatchUp.preview(pc, null, secret(NEW),
                null, null, name -> change(() -> pc.setMaster(reEntry(), secret("the one of the pc"), null))));
    }

    @Test
    void aRekeyHereMeanwhile() throws Exception {
        rekeyTheMac();
        refused(Reason.CHANGED_MEANWHILE, fileOf(mac).getFileName().toString(), () -> SyncCatchUp.preview(pc, null, secret(NEW),
                null, null, name -> change(() -> rekey(pc, MASTER, "the one of the pc", null, null))));
    }

    @Test
    void aCycleAndAnotherPreviewMeanwhile() throws Exception {
        rekeyTheMac();
        CatchUpPreview found = SyncCatchUp.preview(pc, null, secret(NEW), null, null, name -> {
            assertEquals(SyncCycle.Problem.OTHER_KEY, new SyncCycle(pc, InstantSource.system()).run().problem());
            assertEquals(SyncSetupException.Problem.BUSY,
                    assertThrows(SyncSetupException.class, () -> SyncCatchUp.preview(pc, null, secret(NEW), null, null)).problem());
        });
        assertEquals(epoch(mac), found.epoch());
        assertEquals(epoch(mac), preview(NEW).epoch());
    }

    /** A killed run leaves the payload, which the next start removes. */
    @Test
    void whatAKilledRunLeftIsSwept() throws Exception {
        rekeyTheMac();
        Path[] left = new Path[1];
        SyncCatchUp.preview(pc, null, secret(NEW), null, null, name -> change(() -> left[0] = Files.write(
                pc.syncConfigForTest().resolveSibling("tmp").resolve("catch-up-" + pc.syncConfigForTest().getFileName().toString()
                        .replace(".json", "")).resolve("pull-1.db"), new byte[1])));
        assertFalse(Files.exists(left[0]));
        Files.write(left[0], new byte[1]);
        pc.deleteTemporaryFiles();
        assertFalse(Files.exists(left[0]));
    }

    private static void change(org.junit.jupiter.api.function.Executable change) {
        try {
            change.execute();
        } catch (Throwable e) {
            throw new AssertionError(e);
        }
    }
}
