package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.Epochs;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.sync.SyncSetupException.Problem;
import app.hatchlock.vault.SwitchableVault.JoinSteps;
import app.hatchlock.vault.SwitchableVault.Joined;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;

import static app.hatchlock.vault.HeldSlots.reEntry;
import static app.hatchlock.vault.HeldSlots.secret;
import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.master;
import static app.hatchlock.vault.SyncedDevices.notes;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A computer joins a synced vault with the folder and the master passphrase alone (concept folder-sync 8.2). */
class SyncJoinTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private SqliteVault mac;
    private SwitchableVault app;
    /** The vaults that the app opened, the latest last. Their schedules run no cycle: the tests do. */
    private final List<SqliteVault> opened = new ArrayList<>();
    private final CountingKdf kdf = new CountingKdf();

    /** Counts the runs, and refuses some for want of memory. */
    private static final class CountingKdf implements KeyDerivationFunction {
        private final FastTestKdf fast = new FastTestKdf();
        private volatile Runnable before = () -> {
        };
        private boolean full;

        @Override
        public Secret deriveKey(Secret passphrase, byte[] salt, KdfParameters parameters) {
            before.run();
            return fast.deriveKey(passphrase, salt, parameters);
        }

        @Override
        public void requireMemory(KdfParameters parameters) {
            if (full) {
                throw new RefusedException(Code.KDF_MEMORY_LOW, "full");
            }
        }
    }

    @BeforeEach
    void oneDevice() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example", "b.example");
        app = app("start");
    }

    @AfterEach
    void close() {
        HeapCheck.resetForTest();
        app.close();
        mac.close();
    }

    private SwitchableVault app(String current) {
        return new SwitchableVault(new VaultDirectory(dir.resolve("nas")), current, kdf, SyncedDevices.RANDOM, vault -> {
            opened.add(vault);
            return new SyncSchedule(new SyncSchedule.Work() {
                @Override
                public SqliteVault.SyncMode mode() {
                    return SqliteVault.SyncMode.OFF;
                }

                @Override
                public SyncCycle.Report cycle(boolean asked) {
                    throw new AssertionError();
                }

                @Override
                public boolean unpublished() {
                    return false;
                }

                @Override
                public long token() {
                    return 0;
                }

                @Override
                public SyncCycle.Report leave(long token) {
                    throw new AssertionError();
                }

                @Override
                public void forget(long token) {
                }
            }, SyncSchedule.Times.NORMAL, () -> 0, InstantSource.system());
        });
    }

    private SqliteVault joined() {
        return opened.getLast();
    }

    private Joined join(String file, String epoch, Secret master) throws Exception {
        return app.join("family", devices.exchange(), file, epoch, "nas", master, null);
    }

    private Joined join() throws Exception {
        return join(null, null, master());
    }

    private static SyncCycle cycle(SqliteVault vault) {
        return new SyncCycle(vault, InstantSource.system());
    }

    private static void ok(SyncCycle.Report report) {
        assertNull(report.problem(), report.detail());
    }

    private Path file() {
        return dir.resolve("nas").resolve("family.db");
    }

    /** No vault, no local sync files, no copy, and the name is free. */
    private void nothingIsLeft() throws Exception {
        try (java.util.stream.Stream<Path> files = Files.list(dir.resolve("nas"))) {
            assertEquals(List.of(), files.map(f -> f.getFileName().toString()).toList());
        }
        try (VaultLock lock = VaultLock.acquire(file())) {
            Path config = lock.syncConfig();
            assertFalse(Files.exists(config));
            assertFalse(Files.exists(DeviceIdentity.indexFile(config)));
            assertFalse(Files.exists(config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"))));
            Path pulled = config.resolveSibling("tmp").resolve("pull-" + config.getFileName().toString().replace(".json", ""));
            try (java.util.stream.Stream<Path> files = Files.list(pulled)) {
                assertEquals(0, files.count());
            }
        }
    }

    private void refused(Problem problem, Executable join) throws Exception {
        assertEquals(problem, assertThrows(SyncSetupException.class, join).problem());
        nothingIsLeft();
        assertEquals("start", app.currentName());
    }

    private void leaveOnly(String... names) throws Exception {
        try (java.util.stream.Stream<Path> files = Files.list(devices.exchange())) {
            for (Path file : files.toList()) {
                if (!List.of(names).contains(file.getFileName().toString())) {
                    Files.delete(file);
                }
            }
        }
    }

    // ---- files that somebody made

    private byte[] read(String name) throws Exception {
        return Files.readAllBytes(devices.exchange().resolve(name));
    }

    private void plant(String name, byte[] content) throws Exception {
        Files.write(devices.exchange().resolve(name), content);
    }

    /** A real file with another unlock block, made without any key. */
    private byte[] withSlot(byte[] file, UnaryOperator<Envelope.UnlockSlot> change) throws Exception {
        Envelope.Header h = Envelope.parse(file);
        Envelope.Unlock unlock = new Envelope.Unlock(h.unlock().tokenSalt(), h.unlock().m(), h.unlock().t(), h.unlock().p(),
                h.unlock().slots().stream().map(change).toList());
        return Envelope.encode(new byte[64], h.dev(), h.seq(), h.ident(), unlock, new byte[4096]);
    }

    private static byte[] flipped(byte[] bytes, int at) {
        byte[] copy = bytes.clone();
        copy[at] ^= 1;
        return copy;
    }

    /** A file of someone who has the key, with a payload that was changed. */
    private byte[] resealed(byte[] file, String sql) throws Exception {
        Envelope.Header h = Envelope.parse(file);
        Path payload = dir.resolve("payload.db");
        Files.write(payload, Arrays.copyOfRange(file, file.length - (int) h.payloadLength(), file.length));
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + payload);
             Statement statement = connection.createStatement()) {
            statement.executeUpdate(sql);
        }
        return Envelope.encode(mac.snapshotKeyForTest(), h.dev(), h.seq(), h.ident(), h.unlock(), Files.readAllBytes(payload));
    }

    @Nested
    class Joins {

        @Test
        void withThePassphraseAloneAndEditsGoBothWays() throws Exception {
            byte[] scan = new byte[3 * AttachmentHeader.CHUNK_SIZE + 17];
            SyncedDevices.RANDOM.nextBytes(scan);
            AttachmentInfo info = mac.attach(SyncedDevices.id(mac, "a.example"), "scan.pdf", scan);
            devices.publish(mac);

            Joined result = join();
            assertEquals("mac", result.device());
            assertTrue(Duration.between(Instant.parse(result.publishedAt()), Instant.now()).toMinutes() < 5);
            assertEquals("family", app.currentName());
            assertEquals(VaultService.State.UNLOCKED, app.state());
            assertArrayEquals(scan, app.attachment(SyncedDevices.id(joined(), "a.example"), info.id()));
            assertArrayEquals(mac.password(SyncedDevices.id(mac, "b.example")).characters(),
                    joined().password(SyncedDevices.id(joined(), "b.example")).characters());
            assertEquals(SqliteVault.SyncMode.ON, joined().syncMode());
            assertNotEquals(device(mac), device(joined()));

            SyncCycle nas = cycle(joined());
            ok(nas.run());
            edit(joined(), "a.example", "by nas");
            ok(nas.run());
            SyncCycle macs = cycle(mac);
            ok(macs.run());
            assertEquals("[by nas]", notes(mac, "a.example"));
            assertTrue(mac.liveStateForTest().devices().contains(device(joined())));
            edit(mac, "b.example", "by mac");
            ok(macs.run());
            ok(nas.run());
            assertEquals("[by mac]", notes(joined(), "b.example"));

            app.lockVault();
            app.unlockVault(master());
            assertEquals("[by mac]", notes(joined(), "b.example"));
            ok(cycle(joined()).run());
        }

        @Test
        void theOtherFilesAreMergedByTheFirstCycle() throws Exception {
            String first = devices.publish(mac);
            try (SqliteVault pc = devices.join("pc", "mac")) {
                edit(pc, "b.example", "by pc");
                devices.publish(pc);
                join(first, null, master());
                assertEquals("[one]", notes(joined(), "b.example"));
                ok(cycle(joined()).run());
                assertEquals("[by pc]", notes(joined(), "b.example"));
            }
        }

        /** Nobody vouches for the file that a join starts from, so the user is asked about every computer in it (5.8). */
        @Test
        void theUserIsAskedAboutTheComputersOfTheJoinedVault() throws Exception {
            try (SqliteVault pc = devices.join("pc", "mac")) {
                devices.cycle(pc);
                devices.cycle(mac);
                join(ExchangeFolder.nameOf(device(mac)), null, master());
                assertEquals(3, joined().syncDetails().devices().size());
                assertEquals(List.of("mac", "pc"), joined().newDevices().stream().map(SyncDetails.NewDevice::label).toList());
                joined().seenDevices(joined().newDevices().stream().map(SyncDetails.NewDevice::id).toList());
                assertEquals(List.of(), joined().newDevices());
                devices.cycle(joined());
                devices.cycle(mac);
                assertEquals(List.of("pc", "nas"), mac.newDevices().stream().map(SyncDetails.NewDevice::label).toList());
            }
            try (SqliteVault late = devices.join("late", "mac")) {
                devices.cycle(late);
                devices.cycle(joined());
                assertEquals(List.of("late"), joined().newDevices().stream().map(SyncDetails.NewDevice::label).toList());
            }
        }

        /** The other computer holds the change in its local index only, but has seen the file that brings it. */
        @Test
        void aSlotChangeThatTheFirstFileOnlyHeldArrives() throws Exception {
            devices.publish(mac);
            try (SqliteVault pc = devices.join("pc", "mac")) {
                devices.cycle(pc);
                devices.cycle(mac);
                mac.setMaster(reEntry(), secret("the one of the mac"), null);
                devices.publish(mac);
                devices.cycle(pc);
                assertEquals(1, pc.heldSlotChanges().size());
                join(ExchangeFolder.nameOf(device(pc)), null, master());
                ok(cycle(joined()).run());
                assertEquals(pc.heldSlotChanges().stream().map(HeldSlotChange::token).toList(),
                        joined().heldSlotChanges().stream().map(HeldSlotChange::token).toList());
                joined().takeOverMaster(joined().heldSlotChanges().getFirst().token(), secret("the one of the mac"), null);
            }
        }

        /** Someone with the key wrote that it saw a far later file of the mac. */
        @Test
        void whatTheFirstFileHasSeenHidesNothing() throws Exception {
            devices.publish(mac);
            try (SqliteVault pc = devices.join("pc", "mac")) {
                devices.cycle(pc);
                pc.rewriteStateForTest(VaultState.parse(new String(pc.stateForTest().encode(), java.nio.charset.StandardCharsets.UTF_8)
                        .replaceFirst("(\"" + device(mac) + "\":\\{\"seq\":)\\d+", "$1900719925474099")
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                String planted = devices.publish(pc);
                assertTrue(new String(pc.stateForTest().encode(), java.nio.charset.StandardCharsets.UTF_8).contains("900719925474099"));
                edit(mac, "a.example", "later");
                devices.publish(mac);
                join(planted, null, master());
                assertFalse(new String(joined().stateForTest().encode(), java.nio.charset.StandardCharsets.UTF_8)
                        .contains("900719925474099"));
                ok(cycle(joined()).run());
                assertEquals("[later]", notes(joined(), "a.example"));
            }
        }

        /** The app dies after the vault was changed and before the set-up is written. */
        @Test
        void aCrashWhileItIsSetUpLeavesAVaultThatDoesNotSync() throws Exception {
            devices.publish(mac);
            Path copy = Files.createDirectories(dir.resolve("copy")).resolve("vault.db");
            Files.copy(devices.file("mac"), copy);
            try (SqliteVault vault = SyncedDevices.open(copy)) {
                vault.betweenSetUpForTest(() -> {
                    throw new IllegalStateException("killed");
                });
                assertThrows(IllegalStateException.class, () -> vault.setUpSync(devices.exchange().getParent(), "family", "copy"));
            }
            try (SqliteVault vault = SyncedDevices.open(copy)) {
                assertEquals(SqliteVault.SyncMode.OFF, vault.syncMode());
                assertNotEquals(device(mac), vault.liveStateForTest().publisher());
                vault.setUpSync(devices.exchange().getParent(), "family", "copy");
                ok(cycle(vault).run());
            }
        }

        @Test
        void withAKeyFile() throws Exception {
            KeyFile keyFile = KeyFile.generate(SyncedDevices.RANDOM);
            mac.setMaster(reEntry(), master(), keyFile);
            devices.publish(mac);
            assertThrows(KeyFileRequiredException.class, SyncJoinTest.this::join);
            nothingIsLeft();
            assertThrows(WrongKeyFileException.class, () -> app.join("family", devices.exchange(), null, null, "nas", master(),
                    KeyFile.generate(SyncedDevices.RANDOM)));
            nothingIsLeft();
            assertEquals(0, kdf.fast.calls());
            app.join("family", devices.exchange(), null, null, "nas", master(), keyFile);
            assertTrue(joined().requiresKeyFile());
        }

        @Test
        void aWrongPassphrase() throws Exception {
            devices.publish(mac);
            assertThrows(WrongMasterException.class, () -> join(null, null, secret("not this one")));
            nothingIsLeft();
        }
    }

    @Nested
    class Untrusted {

        private String real;
        private byte[] content;

        @BeforeEach
        void published() throws Exception {
            real = devices.publish(mac);
            content = read(real);
        }

        @Test
        void aCopiedSlotWithABrokenWrapHidesNothing() throws Exception {
            plant("00000000.hlsync", withSlot(content, s -> new Envelope.UnlockSlot(s.id(), s.kind(), s.params(),
                    flipped(s.wrapped(), 5))));
            plant("00000001.hlsync", withSlot(content, s -> s)); // the real slot, and a tag of nobody
            JoinChoiceException e = assertThrows(JoinChoiceException.class, SyncJoinTest.this::join);
            assertEquals(1, kdf.fast.calls());
            assertEquals(List.of("00000000.hlsync", "00000001.hlsync"), e.unread().stream().sorted().toList());
            assertEquals(real, e.choices().getFirst().file());
            join(real, e.choices().getFirst().epoch(), master());
            assertEquals(2, joined().entries().size());
        }

        @Test
        void threeStrangersComeFirstUntilTheFileIsNamed() throws Exception {
            for (int i = 0; i < 5; i++) {
                int id = i;
                plant("0000000" + i + ".hlsync", withSlot(content, s -> new Envelope.UnlockSlot(flipped(s.id(), id), s.kind(),
                        s.params(), s.wrapped())));
            }
            refused(Problem.NOT_ALL_TRIED, SyncJoinTest.this::join);
            assertEquals(3, kdf.fast.calls());
            String epoch = mac.liveStateForTest().epoch();
            refused(Problem.NOT_ALL_TRIED, () -> join(null, epoch, master()));
            join(real, epoch, master());
            assertEquals(7, kdf.fast.calls());
        }

        @Test
        void aSlotThatNeedsUnusualMemoryIsTriedOnlyIfNamed() throws Exception {
            plant("00000000.hlsync", withSlot(content, s -> {
                byte[] params = s.params().clone();
                ByteBuffer.wrap(params).putInt(33, 2 * KdfParameters.DEFAULT.memoryKiB());
                return new Envelope.UnlockSlot(s.id(), s.kind(), params, s.wrapped());
            }));
            join(null, mac.liveStateForTest().epoch(), master());
            assertEquals(1, kdf.fast.calls());
            app.openNew("start");
            leaveOnly("00000000.hlsync");
            assertEquals(Problem.NAME_A_FILE, assertThrows(SyncSetupException.class, () -> app.join("other", devices.exchange(),
                    null, null, "nas", master(), null)).problem());
            assertThrows(WrongMasterException.class, () -> app.join("other", devices.exchange(), "00000000.hlsync", null, "nas",
                    master(), null));
            assertEquals(2, kdf.fast.calls());
        }

        @Test
        void tooLittleMemory() throws Exception {
            kdf.full = true;
            assertThrows(RefusedException.class, SyncJoinTest.this::join);
            assertEquals(0, kdf.fast.calls());
            kdf.full = false;
            HeapCheck.setForTest(() -> 79, () -> 100);
            assertThrows(HeapCheck.Refused.class, SyncJoinTest.this::join);
            nothingIsLeft();
        }

        @Test
        void aChangedFile() throws Exception {
            plant(real, flipped(content, content.length - 100));
            refused(Problem.DAMAGED_SNAPSHOT, SyncJoinTest.this::join);
        }

        /** Its tag is right: someone with the key made it, or a bug did. */
        @Test
        void aPayloadThatIsNotWhatItSays() throws Exception {
            plant(real, resealed(content, "DELETE FROM entries WHERE id = (SELECT MIN(id) FROM entries)"));
            refused(Problem.DAMAGED_SNAPSHOT, SyncJoinTest.this::join);
            Envelope.Header h = Envelope.parse(content);
            byte[] payload = Arrays.copyOfRange(content, content.length - (int) h.payloadLength(), content.length);
            plant(real, Envelope.encode(mac.snapshotKeyForTest(), h.dev(), h.seq() + 1, h.ident(), h.unlock(), payload));
            refused(Problem.DAMAGED_SNAPSHOT, SyncJoinTest.this::join);
            plant(real, Envelope.encode(mac.snapshotKeyForTest(), h.dev(), h.seq(), flipped(h.ident(), 0), h.unlock(), payload));
            refused(Problem.DAMAGED_SNAPSHOT, SyncJoinTest.this::join);
            plant("ffffffff.hlsync", content); // the next one with the same slot is good
            join(null, mac.liveStateForTest().epoch(), master());
        }

        @Test
        void aDamagedAttachment() throws Exception {
            mac.attach(SyncedDevices.id(mac, "a.example"), "scan.pdf", new byte[100]);
            devices.publish(mac);
            plant(real, resealed(read(real), "UPDATE chunks SET record = CAST(substr(record, 1, 60) "
                    + "|| CASE substr(record, 61, 1) WHEN x'00' THEN x'01' ELSE x'00' END || substr(record, 62) AS BLOB)")); // never the same byte
            refused(Problem.DAMAGED_SNAPSHOT, SyncJoinTest.this::join);
        }

        @Test
        void nothingToJoin() throws Exception {
            leaveOnly();
            refused(Problem.NO_SNAPSHOT, SyncJoinTest.this::join);
            plant("notes.txt", new byte[100]);
            refused(Problem.NO_SNAPSHOT, SyncJoinTest.this::join);
            plant("." + real + ".icloud", new byte[10]);
            refused(Problem.NOT_DOWNLOADED, SyncJoinTest.this::join);
            leaveOnly();
            plant(real, new byte[10]);
            refused(Problem.DAMAGED_SNAPSHOT, SyncJoinTest.this::join);
            Path missing = devices.exchange().resolveSibling("missing");
            refused(Problem.EXCHANGE, () -> app.join("family", missing, null, null, "nas", master(), null));
            assertFalse(Files.exists(missing));
        }

        /** Between the header and the content another file got the name, here one with a new master passphrase. */
        @Test
        void aFileThatIsReplacedMeanwhile() throws Exception {
            mac.setMaster(reEntry(), secret("another one"), null);
            devices.publish(mac);
            byte[] later = read(real);
            plant(real, content);
            JoinSteps steps = new JoinSteps() {
                @Override
                public void beforeRead(String file) {
                    assertEquals(real, file);
                    try {
                        plant(real, later);
                    } catch (Exception e) {
                        throw new AssertionError(e);
                    }
                }
            };
            refused(Problem.NOT_ALL_TRIED, () -> app.join("family", devices.exchange(), null, null, "nas", master(), null, steps));
        }

        /** The new file is read again: what is in memory is what lies on the disk. */
        @Test
        void aCopyThatIsNotWhatWasVerified() throws Exception {
            JoinSteps steps = new JoinSteps() {
                @Override
                public void placed(Path vault) {
                    try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + vault);
                         Statement statement = connection.createStatement()) {
                        statement.executeUpdate("DELETE FROM entries WHERE id = (SELECT MIN(id) FROM entries)");
                    } catch (java.sql.SQLException e) {
                        throw new AssertionError(e);
                    }
                }
            };
            assertThrows(VaultCorruptedException.class,
                    () -> app.join("family", devices.exchange(), null, null, "nas", master(), null, steps));
            nothingIsLeft();
        }

        /** The others take nothing from a removed computer any more, so nothing of it may come in through a new one. */
        @Test
        void aRemovedComputerIsNotTheStart() throws Exception {
            try (SqliteVault pc = devices.join("pc", "mac")) {
                devices.cycle(pc);
                devices.cycle(mac);
                String pcs = device(pc);
                mac.rewriteStateForTest(VaultState.parse(LocalMerge.withDevice(mac.stateForTest().json(), pcs,
                        (JsonValue.Obj) JsonValue.parse("{\"removed\":\"2026-12-30T00:00:00Z\"}".getBytes(), 4)).canonical()));
                devices.publish(mac);
                edit(pc, "a.example", "by the removed one");
                String file = devices.publish(pc);
                for (String named : new String[] {null, real}) {
                    join(named, null, master());
                    assertEquals("[one]", notes(joined(), "a.example"));
                    ok(cycle(joined()).run());
                    assertEquals("[one]", notes(joined(), "a.example"));
                    app.openNew("start");
                    app.delete("family");
                    leaveOnly(file, real);
                }
                JoinChoiceException e = assertThrows(JoinChoiceException.class, () -> join(file, null, master()));
                assertTrue(e.choices().getFirst().removed());
                assertEquals(file, e.choices().getFirst().file());
                plant(real, flipped(read(real), 5000)); // what it says of the pc cannot be read any more
                assertEquals(List.of(real), assertThrows(JoinChoiceException.class, SyncJoinTest.this::join).unread());
            }
        }

        /** The answer after the user chose it all the same. */
        @Test
        void theUserLearnsThatTheComputerWasRemoved() throws Exception {
            assertFalse(join().removed());
            app.openNew("start");
            app.delete("family");
            try (SqliteVault pc = devices.join("pc", "mac")) {
                devices.cycle(pc);
                pc.rewriteStateForTest(VaultState.parse(LocalMerge.withDevice(pc.stateForTest().json(), device(mac),
                        (JsonValue.Obj) JsonValue.parse("{\"removed\":\"2026-12-30T00:00:00Z\"}".getBytes(), 4)).canonical()));
                devices.publish(pc);
            }
            assertTrue(join(real, mac.liveStateForTest().epoch(), master()).removed());
        }

        /** The new passphrase is right, but the file that knows it is cut. */
        @Test
        void aPassphraseWhoseFileIsCut() throws Exception {
            mac.setMaster(reEntry(), secret("the new one"), null);
            devices.publish(mac);
            byte[] later = read(real);
            plant("00000000.hlsync", content);
            plant(real, Arrays.copyOf(later, 60));
            refused(Problem.NOT_ALL_TRIED, () -> join(null, null, secret("the new one")));
        }

        /** Someone who knows the passphrase wrapped another key under the same slot. */
        @Test
        void theRealWrapIsTriedAfterAnotherThatOpens() throws Exception {
            SlotParams.Master params = SqliteVault.masterOf(Envelope.parse(content).unlock().slots().getFirst());
            try (Secret kek = kdf.fast.deriveKey(master(), params.kekSalt(), params.kdf()); Secret key = SlotKeys.master(kek, null)) {
                plant("00000000.hlsync", withSlot(content, s -> new Envelope.UnlockSlot(s.id(), s.kind(), s.params(),
                        RecordCipher.seal(key, Slot.aad(SlotKind.MASTER, s.id(), s.params()), new byte[64], SyncedDevices.RANDOM))));
            }
            join(null, mac.liveStateForTest().epoch(), master());
            assertEquals(2, joined().entries().size());
        }

        /** A computer that left marked itself in its last snapshot, which is good. */
        @Test
        void aComputerThatLeftIsAGoodStart() throws Exception {
            SyncCycle macs = cycle(mac);
            ok(macs.run());
            ok(macs.leave(mac.syncToken()));
            join();
            ok(cycle(joined()).run());
        }

        @Test
        void aNewerFormatBesideAGoodFile() throws Exception {
            Envelope.Header h = Envelope.parse(content);
            byte[] payload = Arrays.copyOfRange(content, content.length - (int) h.payloadLength(), content.length);
            ByteBuffer.wrap(payload).putInt(60, VaultRepository.SCHEMA_VERSION + 1);
            plant("00000000.hlsync", Envelope.encode(mac.snapshotKeyForTest(), h.dev(), h.seq(), h.ident(), h.unlock(), payload));
            assertEquals(List.of("00000000.hlsync"), assertThrows(JoinChoiceException.class, SyncJoinTest.this::join).unread());
            join(null, mac.liveStateForTest().epoch(), master());
            app.openNew("start");
            app.delete("family");
            leaveOnly("00000000.hlsync");
            assertThrows(VaultTooNewException.class, SyncJoinTest.this::join);
        }

        @Test
        void aJournalOfAnEarlierVault() throws Exception {
            Path journal = Files.write(Files.createDirectories(dir.resolve("nas")).resolve("family.db-journal"), new byte[] {1, 2});
            assertThrows(VaultStorageException.class, SyncJoinTest.this::join);
            assertArrayEquals(new byte[] {1, 2}, Files.readAllBytes(journal));
            Files.delete(journal);
            nothingIsLeft();
        }

        @Test
        void namesThatComeFirstDoNotKeepTheSnapshotOut() throws Exception {
            for (int i = 0; i < 70; i++) {
                plant("!" + i + ".hlsync", new byte[10]);
            }
            JoinChoiceException choice = assertThrows(JoinChoiceException.class, SyncJoinTest.this::join);
            assertTrue(choice.tooMany());
            nothingIsLeft();
            join(null, choice.choices().getFirst().epoch(), master());
        }

        @Test
        void onlySoMuchIsRead() throws Exception {
            for (int i = 0; i < 4; i++) {
                Envelope.Header h = Envelope.parse(content);
                plant("0000000" + i + ".hlsync", Envelope.encode(new byte[64], h.dev(), h.seq(), h.ident(), h.unlock(),
                        new byte[1 << 20]));
            }
            assertTrue(assertThrows(JoinChoiceException.class, () -> find(null, null, 5 << 19)).tooMany(),
                    "two of the four, then the real one, which is small");
            assertEquals(Problem.NOT_ALL_TRIED, assertThrows(SyncSetupException.class, () -> find(null, null, 1000)).problem());
            find(real, mac.liveStateForTest().epoch(), 5 << 19).close();
        }

        private SqliteVault.Verified find(String file, String epoch, long bytes) throws Exception {
            return SyncJoin.find(devices.exchange(), file, epoch, master(), null, kdf,
                    Files.createDirectories(dir.resolve("pulled")), bytes, name -> {
                    });
        }
    }

    @Nested
    class Generations {

        private static final String NEW = "a new master passphrase";
        private String former;
        private String present;

        /** The mac re-keyed; the file of the pc, which was offline, is still under the former key. */
        @BeforeEach
        void rekeyed() throws Exception {
            devices.publish(mac);
            try (SqliteVault pc = devices.join("pc", "mac")) {
                devices.publish(pc);
                former = pc.liveStateForTest().epoch();
            }
        }

        private void rekey(String next) throws Exception {
            SyncCycle macs = cycle(mac);
            ok(macs.run());
            ok(macs.leave(mac.syncToken()));
            Files.delete(devices.exchange().resolve(ExchangeFolder.nameOf(Set.copyOf(mac.liveStateForTest().devices()).stream()
                    .filter(id -> LocalMerge.isRemoved(mac.stateForTest().json(), id)).findFirst().orElseThrow())));
            RekeyTest.rekey(mac, "a long master passphrase", next, null, null, false);
            mac.setUpSync(devices.exchange().getParent(), "family", "mac");
            ok(cycle(mac).run());
            present = mac.liveStateForTest().epoch();
            assertNotEquals(former, present);
        }

        @Test
        void aFormerEpochBesideTheOneThatOpensIsAQuestion() throws Exception {
            rekey(NEW);
            JoinChoiceException e = assertThrows(JoinChoiceException.class, () -> join(null, null, secret(NEW)));
            nothingIsLeft();
            JoinChoiceException.Choice choice = e.choices().getFirst();
            assertEquals(present, choice.epoch());
            assertEquals("mac", choice.device());
            assertFalse(choice.needsKeyFile());
            assertEquals(2, choice.recoveryCode().sequence());
            assertEquals(2, choice.slots().size());
            assertEquals(1, e.unopened().size());
            assertEquals(former, e.unopened().getFirst().epoch());
            assertTrue(e.unopened().getFirst().former());
            join(null, present, secret(NEW));
            assertEquals(present, joined().liveStateForTest().epoch());
        }

        /** Whoever types the old passphrase would join, and publish under, a key that may have leaked. */
        @Test
        void theOldPassphraseDoesNotJoinTheFormerEpochUnasked() throws Exception {
            rekey(NEW);
            JoinChoiceException e = assertThrows(JoinChoiceException.class, SyncJoinTest.this::join);
            assertEquals(List.of(former), e.choices().stream().map(JoinChoiceException.Choice::epoch).toList());
            assertEquals(present, e.unopened().getFirst().epoch());
            assertFalse(e.unopened().getFirst().former());
            nothingIsLeft();
        }

        @Test
        void aFileThatIsNotDownloadedYetIsAQuestionToo() throws Exception {
            for (int length : new int[] {0, 7, 60}) { // or only partly there
                plant("aaaaaaaa.hlsync", new byte[length]);
                aQuestionFor("aaaaaaaa.hlsync");
            }
            Files.delete(devices.exchange().resolve("aaaaaaaa.hlsync"));
            Files.createDirectory(devices.exchange().resolve("aaaaaaaa.hlsync"));
            aQuestionFor("aaaaaaaa.hlsync");
            Files.delete(devices.exchange().resolve("aaaaaaaa.hlsync"));
            plant(".aaaaaaaa.hlsync.icloud", new byte[10]);
            aQuestionFor("aaaaaaaa.hlsync");
            join(null, former, master());
        }

        private void aQuestionFor(String unread) throws Exception {
            JoinChoiceException e = assertThrows(JoinChoiceException.class, SyncJoinTest.this::join);
            assertEquals(List.of(unread), e.unread());
            assertEquals(List.of(), e.unopened());
            nothingIsLeft();
        }

        @Test
        void twoThatOpen() throws Exception {
            rekey(NEW);
            byte[] file = read(ExchangeFolder.nameOf(device(mac)));
            String mine = present;
            RekeyTest.rekey(leftAgain(), NEW, "a long master passphrase", null, null, false);
            mac.setUpSync(devices.exchange().getParent(), "family", "mac");
            ok(cycle(mac).run());
            String third = mac.liveStateForTest().epoch();
            plant("another copy.hlsync", file);
            JoinChoiceException e = assertThrows(JoinChoiceException.class, SyncJoinTest.this::join);
            assertEquals(Set.of(former, third), Set.copyOf(e.choices().stream().map(JoinChoiceException.Choice::epoch).toList()));
            for (JoinChoiceException.Choice choice : e.choices()) {
                assertEquals(choice.epoch().equals(third) ? Epochs.Verdict.FORMER : Epochs.Verdict.CATCH_UP,
                        choice.others().values().iterator().next());
            }
            assertEquals(mine, e.unopened().getFirst().epoch());
            assertTrue(e.unopened().getFirst().former());
            join(null, third, master());
            assertEquals(third, joined().liveStateForTest().epoch());
        }

        private SqliteVault leftAgain() {
            ok(cycle(mac).leave(mac.syncToken()));
            return mac;
        }

        /** Between question and answer another epoch's file got the name of the chosen one. */
        @Test
        void anotherFileUnderTheChosenName() throws Exception {
            rekey("a long master passphrase and more");
            String chosen = ExchangeFolder.nameOf(device(mac));
            leaveOnly(chosen);
            byte[] old = snapshotOfPc();
            plant(chosen, old);
            JoinChoiceException e = assertThrows(JoinChoiceException.class, () -> join(chosen, present, master()));
            assertEquals(former, e.choices().getFirst().epoch());
            nothingIsLeft();
        }

        private byte[] snapshotOfPc() throws Exception {
            try (SqliteVault pc = SyncedDevices.open(devices.file("pc"))) {
                Path snapshot = pc.makeSnapshot().file();
                byte[] content = Files.readAllBytes(snapshot);
                Files.delete(snapshot);
                return content;
            }
        }
    }

    @Nested
    class InTheApp {

        @BeforeEach
        void published() throws Exception {
            devices.publish(mac);
        }

        private void current(String name) {
            app.close();
            opened.clear();
            app = app(name);
        }

        /** A new computer: the app has its default vault, which nobody created yet. */
        @Test
        void underTheNameOfTheVaultThatIsNotCreatedYet() throws Exception {
            current("family");
            SqliteVault before = app.names().isEmpty() ? null : joined();
            join();
            assertEquals("family", app.currentName());
            assertNotEquals(before, joined());
            assertEquals(2, app.entries().size());
            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file()));
        }

        @Test
        void thatVaultCanBeCreatedAfterAJoinThatFailed() throws Exception {
            current("family");
            kdf.before = () -> {
                assertThrows(VaultInUseException.class, () -> TestVaults.create(app, master()));
                assertThrows(VaultInUseException.class, () -> app.rename("family", "other"));
                assertThrows(VaultInUseException.class, SyncJoinTest.this::join, "one at a time");
                assertEquals(VaultService.State.UNINITIALIZED, app.state());
            };
            assertThrows(WrongMasterException.class, () -> join(null, null, secret("not this one")));
            kdf.before = () -> {
            };
            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file()));
            TestVaults.create(app, master());
            app.lockVault();
            app.unlockVault(master());
        }

        @Test
        void theLockIsReleasedIfTheUserWentElsewhereMeanwhile() throws Exception {
            current("family");
            kdf.before = () -> app.openNew("elsewhere");
            assertThrows(WrongMasterException.class, () -> join(null, null, secret("not this one")));
            assertEquals("elsewhere", app.currentName());
            VaultLock.acquire(file()).close();
        }

        /** The user locked while the request was still being read. */
        @Test
        void aLockBeforeItBeganEndsItToo() throws Exception {
            SwitchableVault.Moment asked = app.moment();
            app.announceLock();
            app.lockVault();
            assertEquals(Code.VAULT_STATE, assertThrows(RefusedException.class, () -> app.join("family", devices.exchange(), null,
                    null, "nas", master(), null, asked)).code());
            assertFalse(Files.exists(file()));
        }

        @Test
        void aNameThatIsTakenOrInUse() throws Exception {
            TestVaults.create(app, master());
            assertThrows(VaultExistsException.class,
                    () -> app.join("start", devices.exchange(), null, null, "nas", master(), null));
            try (VaultLock lock = VaultLock.acquire(file())) {
                assertThrows(VaultInUseException.class, SyncJoinTest.this::join);
            }
            Files.write(file(), new byte[] {1});
            assertThrows(VaultExistsException.class, SyncJoinTest.this::join);
            assertArrayEquals(new byte[] {1}, Files.readAllBytes(file()));
            assertEquals(VaultService.State.UNLOCKED, app.state());
            assertEquals(0, kdf.fast.calls() - 2, "create and its re-use only");
        }

        @Test
        void aLateFailureLeavesNothingAndTheCurrentVaultOpen() throws Exception {
            TestVaults.create(app, master());
            assertThrows(IllegalStateException.class, () -> app.join("family", devices.exchange(), null, null, "nas", master(),
                    null, beforeSwitch(() -> {
                        assertTrue(Files.exists(file()));
                        throw new IllegalStateException("late");
                    })));
            assertEquals(VaultService.State.UNLOCKED, app.state());
            assertEquals("start", app.currentName());
            assertEquals(List.of("start"), app.names());
            Files.delete(dir.resolve("nas").resolve("start.db"));
            nothingIsLeft();
            join();
        }

        /** An earlier vault of this name left its local files, which name the same vault. */
        @Test
        void whatAnEarlierVaultLeftIsForgotten() throws Exception {
            join();
            ok(cycle(joined()).run());
            String first = device(joined());
            app.openNew("start");
            app.delete("family");
            join();
            assertNotEquals(first, device(joined()));
            assertEquals(List.of(), DeviceIdentity.recorded(joined().syncConfigForTest()).folder().retire());
        }

        private static JoinSteps beforeSwitch(Runnable step) {
            return new JoinSteps() {
                @Override
                public void beforeSwitch() {
                    step.run();
                }
            };
        }

        /** Also one that finds nothing to lock, as after the computer slept. */
        @Test
        void aLockMeanwhileEndsTheJoin() throws Exception {
            for (Runnable lock : List.<Runnable>of(() -> app.lockVault(), () -> app.announceLock())) {
                assertEquals(Code.VAULT_STATE, assertThrows(RefusedException.class, () -> app.join("family", devices.exchange(),
                        null, null, "nas", master(), null, beforeSwitch(lock))).code());
                nothingIsLeft();
                assertEquals("start", app.currentName());
            }
        }

        @Test
        void theAppEndsMeanwhile() throws Exception {
            assertThrows(VaultInUseException.class, () -> app.join("family", devices.exchange(), null, null, "nas", master(),
                    null, beforeSwitch(() -> app.close())));
            nothingIsLeft();
        }

        @Test
        void aLockDoesNotWaitForTheJoin() throws Exception {
            CountDownLatch hangs = new CountDownLatch(1);
            CountDownLatch goOn = new CountDownLatch(1);
            kdf.before = () -> {
                hangs.countDown();
                try {
                    assertTrue(goOn.await(20, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    throw new AssertionError(e);
                }
            };
            var join = java.util.concurrent.CompletableFuture.supplyAsync(() ->
                    assertThrows(RefusedException.class, SyncJoinTest.this::join));
            assertTrue(hangs.await(20, TimeUnit.SECONDS));
            app.lockVault();
            goOn.countDown();
            assertEquals(Code.VAULT_STATE, join.get(20, TimeUnit.SECONDS).code());
            nothingIsLeft();
        }

        /** With the real schedule: nobody edits anything, and the changes of the third computer arrive. */
        @Test
        void theFirstCycleFollowsByItself() throws Exception {
            app.close();
            app = new SwitchableVault(new VaultDirectory(dir.resolve("nas")), "start", kdf, SyncedDevices.RANDOM);
            try (SqliteVault pc = devices.join("pc", "mac")) {
                edit(pc, "b.example", "by pc");
                devices.publish(pc);
            }
            join(ExchangeFolder.nameOf(device(mac)), null, master());
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            while (app.syncStatus().state() != SyncStatus.State.SYNCED) {
                assertTrue(System.nanoTime() < until, () -> app.syncStatus().toString());
                Thread.sleep(20);
            }
            assertTrue(app.entries().stream().anyMatch(e -> e.draft().notes().equals("by pc")));
            try (java.util.stream.Stream<Path> files = Files.list(devices.exchange())) {
                assertEquals(3, files.count(), "it has published");
            }
        }
    }
}
