package app.hatchlock.sync;

import app.hatchlock.sync.ExchangeFolder.Entry;
import app.hatchlock.sync.ExchangeFolder.Pulled;
import app.hatchlock.sync.ExchangeFolder.Scan;
import app.hatchlock.sync.ExchangeFolder.Status;
import app.hatchlock.sync.FolderAccess.Cause;
import app.hatchlock.sync.FolderAccess.Failure;
import app.hatchlock.sync.FolderAccess.Stamp;
import app.hatchlock.sync.FolderAccess.Stat;
import app.hatchlock.web.WindowsSecurity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import com.sun.management.ThreadMXBean;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.channels.FileChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static app.hatchlock.sync.SyncFixtures.A;
import static app.hatchlock.sync.SyncFixtures.B;
import static app.hatchlock.sync.SyncFixtures.C;
import static app.hatchlock.sync.SyncFixtures.EPOCH;
import static app.hatchlock.sync.SyncFixtures.HEX;
import static app.hatchlock.sync.SyncFixtures.TOKEN_SALT;
import static app.hatchlock.sync.SyncFixtures.bytes;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The exchange folder against a fake sync client (concept folder-sync 13.2): whatever lies in the folder, or changes
 * in it at the worst moment ({@link Client}), a file is authenticated as a whole or not used at all, no link is
 * followed, and publishing replaces a snapshot in one step or not at all.
 */
class ExchangeFolderTest {

    private static final byte[] KEY = bytes("exchange/key", 64);
    private static final byte[] SQLITE = "SQLite format 3\0".getBytes(US_ASCII);
    private static final int MAX_PAYLOAD = 300_000;
    private static final Instant NOW = Instant.parse("2026-12-20T12:00:00Z");

    @TempDir
    Path root;
    private Path exchange;
    private Path local;
    private Client client;
    private ExchangeFolder folder;

    @BeforeEach
    void open() throws IOException {
        exchange = Files.createDirectory(root.resolve("exchange"));
        local = Files.createDirectory(root.resolve("local"));
        client = new Client(FolderAccess.open(exchange));
        folder = new ExchangeFolder(client, MAX_PAYLOAD, InstantSource.fixed(NOW));
    }

    /** The rules of 3.8 hold after every test: no SQLite file and no journal in the exchange folder. */
    @AfterEach
    void noSqliteFileInTheExchangeFolder() throws IOException {
        folder.close();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(exchange)) {
            for (Path file : files) {
                assertFalse(file.toString().endsWith("-journal") || file.toString().endsWith("-wal"), file.toString());
                if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    assertFalse(startsWith(Files.readAllBytes(file), SQLITE), file.toString());
                }
            }
        }
    }

    /** What a sync client, or whoever controls the folder, does between two calls of the engine. */
    private static final class Client implements FolderAccess {

        interface Step {
            void run() throws IOException;
        }

        interface Named {
            void run(String name) throws IOException;
        }

        private final FolderAccess real;
        Step beforeOpen = () -> { };
        Named beforeCreate = name -> { };
        Step beforeWrite = () -> { };
        /** Runs once, after the first read of payload bytes. */
        Step duringCopy;
        boolean notDownloaded;
        /** Names that the system lists before the real ones. */
        List<String> listedFirst = List.of();
        boolean endless;
        Step whenPublished = () -> { };
        int failReadAt = -1;
        int opened;
        long bytesRead;
        /** The folder does not answer any more. */
        boolean hangs;

        Client(FolderAccess real) {
            this.real = real;
        }

        @Override
        public void list(Predicate<String> goOn) throws IOException {
            boolean ended = false;
            for (int i = 0; i < listedFirst.size() && !ended; i++) {
                ended = !goOn.test(listedFirst.get(i));
            }
            for (int i = 0; endless && !ended; i++) {
                assertTrue(i < 100_000, "the listing is never ended");
                ended = !goOn.test(String.format("%06d.hlsync", i));
            }
            if (!ended) {
                real.list(goOn);
            }
        }

        @Override
        public Stat stat(String name) throws IOException {
            Stat stat = real.stat(name);
            return notDownloaded && stat != null ? new Stat(stat.regular(), false, stat.hidden(), stat.stamp()) : stat;
        }

        @Override
        public long open(String name) throws IOException {
            beforeOpen.run();
            opened++;
            return real.open(name);
        }

        @Override
        public Stat stat(long file) throws IOException {
            assertFalse(hangs, "waits for the folder");
            return real.stat(file);
        }

        @Override
        public int read(long file, byte[] buffer, int offset, int length) throws IOException {
            assertFalse(hangs, "waits for the folder");
            if (failReadAt >= 0 && bytesRead >= failReadAt) {
                throw new Failure(Cause.OTHER, "input/output error");
            }
            int count = real.read(file, buffer, offset, length);
            bytesRead += count;
            if (length > 32 * 1024 && duringCopy != null) {
                Step step = duringCopy;
                duringCopy = null;
                step.run();
            }
            return count;
        }

        @Override
        public long create(String name) throws IOException {
            beforeCreate.run(name);
            return real.create(name);
        }

        @Override
        public void write(long file, byte[] buffer, int length) throws IOException {
            beforeWrite.run();
            real.write(file, buffer, length);
        }

        @Override
        public void sync(long file) throws IOException {
            real.sync(file);
        }

        @Override
        public void close(long file) throws IOException {
            real.close(file);
        }

        @Override
        public void rename(String from, String to) throws IOException {
            real.rename(from, to);
        }

        @Override
        public boolean delete(String name, Stamp expected) throws IOException {
            return real.delete(name, expected);
        }

        @Override
        public void syncFolder() {
            real.syncFolder();
            try {
                whenPublished.run();
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        }

        @Override
        public void close() throws IOException {
            real.close();
        }
    }

    // ------------------------------------------------------------------ files

    private static byte[] payload(String label, int length) {
        byte[] payload = bytes("exchange/" + label, length);
        System.arraycopy(SQLITE, 0, payload, 0, Math.min(SQLITE.length, length));
        return payload;
    }

    private static byte[] snapshot(String device, long seq, byte[] payload) {
        return snapshot(device, seq, TOKEN_SALT, payload);
    }

    private static byte[] snapshot(String device, long seq, byte[] tokenSalt, byte[] payload) {
        Envelope.UnlockSlot master = new Envelope.UnlockSlot(HEX.parseHex(SyncFixtures.M1.id()), 1,
                HEX.parseHex(SyncFixtures.M1.params()), bytes("exchange/wrap", 161));
        return Envelope.encode(KEY, HEX.parseHex(device), seq, bytes("exchange/ident/" + seq, 32),
                new Envelope.Unlock(tokenSalt, 1_048_576, 2, 4, List.of(master)), payload);
    }

    private static int headerLength(byte[] file) throws Exception {
        return Envelope.parse(file).headerLength();
    }

    private Path plant(String name, byte[] content) throws IOException {
        return Files.write(exchange.resolve(name), content);
    }

    /** Writes a local file as the engine prepares it for {@code publish}. */
    private Path prepared(byte[] content) throws IOException {
        return Files.write(local.resolve("publish.hlsync"), content);
    }

    private Pulled read(String name) throws IOException {
        return folder.read(name, EPOCH, KEY::clone, local, header -> false);
    }

    private void assertNothingLocal() throws IOException {
        assertEquals(Set.of(), names(local));
    }

    private static Set<String> names(Path folder) throws IOException {
        try (Stream<Path> files = Files.list(folder)) {
            return new TreeSet<>(files.map(f -> f.getFileName().toString()).toList());
        }
    }

    private static List<String> names(Scan scan) {
        return scan.files().stream().map(Entry::name).toList();
    }

    private static boolean startsWith(byte[] bytes, byte[] start) {
        return bytes.length >= start.length && Arrays.equals(bytes, 0, start.length, start, 0, start.length);
    }

    private static void run(String... command) throws IOException {
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            process.getOutputStream().close();
            String output = new String(process.getInputStream().readAllBytes());
            assertEquals(0, process.waitFor(), output);
        } catch (InterruptedException e) {
            throw new IOException(e);
        }
    }

    // ------------------------------------------------------------------ scan

    @Test
    void theRegisteredDevicesComeFirstThenTheOthersByName() throws Exception {
        plant(B + ".hlsync", new byte[3]);
        plant(A + ".hlsync", new byte[2]);
        plant(C + ".hlsync", new byte[1]);
        plant("00 notes.txt", new byte[5]);
        plant(B + " (conflicted copy 2026-12-24).hlsync", new byte[4]);
        plant("." + B + ".hlsync.tmp-0123456789abcdef", new byte[1]);
        plant(".syncthing." + B + ".hlsync.tmp", new byte[1]);
        plant("~syncthing~" + B + ".hlsync.tmp", new byte[1]);
        plant("~$notes.docx", new byte[1]);
        plant(".DS_Store", new byte[1]);
        plant("." + C + "x.hlsync.icloud", new byte[1]);
        Files.createDirectory(exchange.resolve("folder.hlsync"));

        Scan scan = folder.scan(Set.of(A, B));

        assertEquals(List.of(A + ".hlsync", B + ".hlsync", "00 notes.txt", C + ".hlsync",
                B + " (conflicted copy 2026-12-24).hlsync"), names(scan));
        assertEquals(List.of(2L, 3L, 5L, 1L, 4L), scan.files().stream().map(Entry::size).toList());
        assertEquals(0, scan.excess());
        assertEquals(1, scan.unusable());
        assertEquals(List.of(C + "x.hlsync"), scan.notDownloaded());
    }

    @Test
    void plantedFilesDoNotKeepADeviceOutAndTheRestIsCounted() throws Exception {
        for (int i = 0; i < 65; i++) {
            plant(String.format("0%03d.hlsync", i), new byte[1]);
        }
        plant(B + ".hlsync", new byte[1]);

        Scan scan = folder.scan(Set.of(A, B));

        assertEquals(64, scan.files().size());
        assertEquals(B + ".hlsync", scan.files().getFirst().name());
        assertEquals("0062.hlsync", scan.files().getLast().name());
        assertEquals(2, scan.excess());
        assertFalse(scan.more());
    }

    @Test
    void aDeviceIsFoundBehindThousandsOfOtherFiles() throws Exception {
        for (int i = 0; i < 3000; i++) {
            Files.createFile(exchange.resolve(String.format("%05d.txt", i)));
        }
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        folder.scan(Set.of(A, B)); // links the native calls

        long before = allocated();
        Scan scan = folder.scan(Set.of(A, B));
        long cost = allocated() - before;

        assertEquals(B + ".hlsync", scan.files().getFirst().name());
        assertEquals(64, scan.files().size());
        assertTrue(scan.more());
        assertTrue(cost < 4_000_000, "a scan costs " + cost + " bytes");
        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000)))); // its own search is bounded as well
    }

    @Test
    void anEndlessListingIsEnded() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        client.endless = true;
        Scan scan = folder.scan(Set.of(B));
        assertEquals(List.of(B + ".hlsync"), names(scan));
        assertTrue(scan.more());
        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));
    }

    /** The app's JVM never frees memory, and a scan runs every 30 seconds. */
    @Test
    void aScanThatFindsNothingNewCostsLittle() throws Exception {
        for (String device : List.of(A, B, C)) {
            plant(device + ".hlsync", snapshot(device, 7, payload("good", 1000)));
        }
        int rounds = 200;
        long before = 0;
        for (int i = 0; i < 2 * rounds; i++) {
            if (i == rounds) {
                before = allocated();
            }
            try (ExchangeFolder opened = ExchangeFolder.open(exchange)) {
                assertEquals(3, opened.scan(Set.of(A, B, C)).files().size());
            }
        }
        long cost = (allocated() - before) / rounds;
        assertTrue(cost < 40_000, "a scan costs " + cost + " bytes");
    }

    private static long allocated() {
        return ((ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }

    @Test
    void aNameNobodyCanOpenIsCountedAndDoesNotStopTheScan() throws Exception {
        plant(B + ".hlsync", new byte[3]);
        plant("notes.txt", new byte[3]);
        client.listedFirst = Arrays.asList("x".repeat(800), "x".repeat(2000), "\u20ac".repeat(400), "a/b", null);
        Scan scan = folder.scan(Set.of(B));
        assertEquals(List.of(B + ".hlsync", "notes.txt"), names(scan));
        assertEquals(5, scan.unusable());
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aStreamOfAFileIsNoName() throws Exception {
        plant("notes.txt", new byte[3]);
        client.listedFirst = List.of("notes.txt:stream", "a\\b", "C:");
        Scan scan = folder.scan(Set.of());
        assertEquals(List.of("notes.txt"), names(scan));
        assertEquals(3, scan.unusable());
    }

    /** {@code readdir} returns null for an error as for the end: a part of the folder must not pass for all of it. */
    @Test
    @EnabledOnOs(OS.LINUX)
    void aListingThatFailsHalfwayIsAnError() throws Exception {
        for (int i = 0; i < 3000; i++) { // more than the system hands over at once
            Files.createFile(exchange.resolve(String.format("%05d.txt", i)));
        }
        try (FolderAccess access = FolderAccess.open(exchange)) {
            Set<String> before = openOnTheFolder();
            boolean[] closed = {false};
            assertThrows(IOException.class, () -> access.list(name -> {
                if (!closed[0]) {
                    closed[0] = true;
                    try {
                        Set<String> own = openOnTheFolder();
                        own.removeAll(before);
                        assertEquals(1, own.size());
                        access.close(Long.parseLong(own.iterator().next()));
                    } catch (IOException e) {
                        throw new AssertionError(e);
                    }
                }
                return true;
            }));
            assertTrue(closed[0]);
        }
    }

    /** This process's descriptors of the exchange folder. */
    private Set<String> openOnTheFolder() throws IOException {
        Path real = exchange.toRealPath();
        Set<String> open = new TreeSet<>();
        for (String descriptor : names(Path.of("/proc/self/fd"))) {
            try {
                if (Files.readSymbolicLink(Path.of("/proc/self/fd", descriptor)).equals(real)) {
                    open.add(descriptor);
                }
            } catch (java.nio.file.NoSuchFileException e) {
                // the one that listed /proc/self/fd
            }
        }
        return open;
    }

    @Test
    void onlyAMissingFullSyncIsReplacedByFsync() {
        for (int unsupported : new int[]{45, 102, 22, 25}) { // ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY of macOS
            assertTrue(PosixFolder.fullSyncUnsupported(unsupported));
        }
        for (int lost : new int[]{5, 28, 9, 4}) { // EIO, ENOSPC, EBADF, EINTR
            assertFalse(PosixFolder.fullSyncUnsupported(lost));
        }
    }

    @Test
    void aScanTellsAChangedFile() throws Exception {
        Path file = plant(B + ".hlsync", new byte[3]);
        Files.setLastModifiedTime(file, FileTime.from(NOW));
        Entry before = folder.scan(Set.of(B)).files().getFirst();
        assertEquals(NOW.getEpochSecond(), before.modifiedSeconds());
        assertEquals(before, folder.scan(Set.of(B)).files().getFirst());
        Files.setLastModifiedTime(file, FileTime.from(NOW.plusSeconds(2)));
        assertEquals(NOW.getEpochSecond() + 2, folder.scan(Set.of(B)).files().getFirst().modifiedSeconds());
    }

    @Test
    void namesAreOrderedAsBytes() {
        List<String> names = new ArrayList<>(List.of("\ud83d\ude00", "\uffee", "b", "ab", "a", "\u00e9"));
        names.sort(ExchangeFolder::compareAsBytes);
        assertEquals(List.of("a", "ab", "b", "\u00e9", "\uffee", "\ud83d\ude00"), names);
    }

    @Test
    @EnabledOnOs(OS.LINUX) // macOS and Windows keep only valid text as names
    void aNameThatIsNoTextIsCountedAndLeftAlone() throws Exception {
        run("sh", "-c", "printf x > \"$1/$(printf '\\377').hlsync\"", "sh", exchange.toString());
        Scan scan = folder.scan(Set.of());
        assertEquals(List.of(), scan.files());
        assertEquals(1, scan.unusable());
    }

    // ------------------------------------------------------------------ read

    @Test
    void aSnapshotIsCopiedAuthenticatedAndPrivate() throws Exception {
        byte[] payload = payload("good", 200_000); // more than one buffer
        plant(B + ".hlsync", snapshot(B, 7, payload));

        Pulled read = read(B + ".hlsync");

        assertEquals(Status.VERIFIED, read.status());
        assertEquals(B, read.header().devHex());
        assertEquals(7, read.header().seq());
        assertArrayEquals(payload, Files.readAllBytes(read.payload()));
        assertEquals(local, read.payload().getParent());
        assertEquals(1, names(local).size());
        if (OS.current() == OS.WINDOWS) {
            byte[] user = WindowsSecurity.currentUser();
            List<WindowsSecurity.Ace> aces = WindowsSecurity.read(read.payload()).aces();
            assertFalse(aces.isEmpty());
            assertTrue(aces.stream().allMatch(ace -> Arrays.equals(user, ace.sid())));
        } else {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(read.payload())));
        }
    }

    @Test
    void aRenamedCopyIsKnownByItsContent() throws Exception {
        String name = B + " (conflicted copy 2026-12-24) \u00e4.hlsync";
        plant(name, snapshot(B, 7, payload("good", 1000)));
        assertEquals(List.of(name), names(folder.scan(Set.of(B))));
        Pulled read = read(name);
        assertEquals(Status.VERIFIED, read.status());
        assertEquals(B, read.header().devHex());
    }

    @Test
    void oneChangedByteAnywhereIsDamage() throws Exception {
        byte[] good = snapshot(B, 7, payload("good", 100_000));
        int header = headerLength(good);
        for (int at : new int[]{20, 30, header, header + 63, header + 64, header + 70_000, good.length - 1}) {
            byte[] bad = good.clone();
            bad[at] ^= 1;
            plant(B + ".hlsync", bad);
            Pulled read = read(B + ".hlsync");
            assertEquals(Status.DAMAGED, read.status(), "byte " + at);
            assertNull(read.payload());
            assertNothingLocal();
        }
    }

    @Test
    void theKeyNeverWaitsForTheFolder() throws Exception {
        byte[] good = snapshot(B, 7, payload("good", 200_000));
        byte[] bad = good.clone();
        bad[bad.length - 1] ^= 1;
        for (byte[] file : List.of(good, bad)) {
            plant(B + ".hlsync", file);
            List<byte[]> given = new ArrayList<>();
            client.hangs = false;
            Pulled read = folder.read(B + ".hlsync", EPOCH, () -> {
                client.hangs = true;
                given.add(KEY.clone());
                return given.getLast();
            }, local, header -> false);
            assertEquals(file == good ? Status.VERIFIED : Status.DAMAGED, read.status());
            assertEquals(1, given.size());
            assertArrayEquals(new byte[KEY.length], given.getFirst(), "wiped");
        }
    }

    @Test
    void aFileThatIsNotCopiedInFullNeedsNoKey() throws Exception {
        Supplier<byte[]> none = () -> {
            throw new AssertionError("asked for the key");
        };
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 200_000)));
        assertEquals(Status.KNOWN, folder.read(B + ".hlsync", EPOCH, none, local, header -> true).status());
        assertEquals(Status.OTHER_EPOCH, folder.read(B + ".hlsync", "0".repeat(16), none, local, header -> false).status());
        client.failReadAt = 100_000;
        assertEquals(Status.UNREADABLE, folder.read(B + ".hlsync", EPOCH, none, local, header -> false).status());
        assertNothingLocal();
    }

    @Test
    void aCopyThatWasChangedHereIsNoDamageOfTheFile() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        List<byte[]> given = new ArrayList<>();
        assertThrows(IOException.class, () -> folder.read(B + ".hlsync", EPOCH, () -> {
            try (Stream<Path> files = Files.list(local)) {
                Files.write(files.findFirst().orElseThrow(), new byte[1], StandardOpenOption.APPEND);
            } catch (IOException e) {
                throw new AssertionError(e);
            }
            given.add(KEY.clone());
            return given.getLast();
        }, local, header -> false));
        assertArrayEquals(new byte[KEY.length], given.getFirst(), "wiped");
        assertNothingLocal();
    }

    @Test
    void withoutAKeyNoCopyStays() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        assertThrows(IllegalStateException.class, () -> folder.read(B + ".hlsync", EPOCH, () -> {
            throw new IllegalStateException("locked");
        }, local, header -> false));
        assertNothingLocal();
        assertEquals(Status.VERIFIED, read(B + ".hlsync").status());
    }

    @Test
    void aWrongKeyIsDamage() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        Pulled read = folder.read(B + ".hlsync", EPOCH, () -> bytes("other", 64), local, header -> false);
        assertEquals(Status.DAMAGED, read.status());
        assertEquals("tag", read.reason());
        assertEquals(HEX.formatHex(MessageDigest.getInstance("SHA-256")
                .digest(Files.readAllBytes(exchange.resolve(B + ".hlsync")))), read.sha256(), "to know it again");
        assertNothingLocal();
    }

    @Test
    void aReadThatFailsTellsWhatItCost() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 200_000)));
        client.failReadAt = 100_000;
        Pulled read = read(B + ".hlsync");
        assertEquals(Status.UNREADABLE, read.status());
        assertEquals(client.bytesRead, read.bytesRead());
        assertTrue(read.bytesRead() >= 100_000);
        assertNothingLocal();
    }

    @Test
    void aTornFileIsNeverAccepted() throws Exception {
        byte[] good = snapshot(B, 7, payload("good", 100_000));
        int header = headerLength(good);
        for (int length : new int[]{0, 8, 63, 64, header - 1, header, header + 64, header + 65, good.length - 1}) {
            plant(B + ".hlsync", Arrays.copyOf(good, length));
            assertEquals(length < 64 ? Status.NOT_A_SNAPSHOT : Status.DAMAGED, read(B + ".hlsync").status(),
                    "length " + length);
            assertNothingLocal();
        }
        // the start of the new file over the end of the old one
        byte[] mixed = snapshot(B, 6, payload("old", 100_000));
        System.arraycopy(good, 0, mixed, 0, 50_000);
        plant(B + ".hlsync", mixed);
        assertEquals("tag", read(B + ".hlsync").reason());
        assertNothingLocal();
    }

    @Test
    void anythingElseIsNoSnapshot() throws Exception {
        plant("notes.txt", "a note, long enough to hold the fixed part of a header, but none".repeat(9).getBytes(US_ASCII));
        assertEquals(Status.NOT_A_SNAPSHOT, read("notes.txt").status());
        assertTrue(client.bytesRead <= 64);
        assertNothingLocal();
    }

    @Test
    void theSizeIsBoundedBeforeAnythingIsRead() throws Exception {
        byte[] largest = snapshot(B, 7, payload("large", MAX_PAYLOAD));
        plant(B + ".hlsync", largest);
        assertEquals(Status.VERIFIED, read(B + ".hlsync").status());

        plant(B + ".hlsync", snapshot(B, 7, payload("large", MAX_PAYLOAD + 1)));
        assertEquals(Status.TOO_LARGE, read(B + ".hlsync").status());

        client.bytesRead = 0;
        plant(B + ".hlsync", Arrays.copyOf(largest, 2 * MAX_PAYLOAD));
        assertEquals(Status.TOO_LARGE, read(B + ".hlsync").status());
        assertEquals(0, client.bytesRead);
    }

    @Test
    void ofAnotherEpochOnlyTheHeaderIsRead() throws Exception {
        byte[] file = snapshot(B, 7, bytes("exchange/former", 32), payload("former", 100_000));
        plant(B + ".hlsync", file);
        Pulled read = read(B + ".hlsync");
        assertEquals(Status.OTHER_EPOCH, read.status());
        assertEquals(SyncHashes.epoch(bytes("exchange/former", 32)), read.header().epochHex());
        assertEquals(headerLength(file), client.bytesRead);
        assertNothingLocal();
    }

    @Test
    void ofAKnownFileOnlyTheHeaderIsRead() throws Exception {
        byte[] file = snapshot(B, 7, payload("known", 100_000));
        plant(B + ".hlsync", file);
        Pulled read = folder.read(B + ".hlsync", EPOCH, KEY::clone, local, header -> header.seq() == 7);
        assertEquals(Status.KNOWN, read.status());
        assertEquals(headerLength(file), client.bytesRead);
        assertNothingLocal();
    }

    @Test
    void aFileThatChangesDuringTheCopyWaitsForTheNextCycle() throws Exception {
        byte[] good = snapshot(B, 7, payload("good", 200_000));
        Path file = exchange.resolve(B + ".hlsync");
        List<Client.Step> changes = List.of(
                () -> Files.write(file, new byte[10], StandardOpenOption.APPEND),
                () -> {
                    try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
                        channel.truncate(100_000);
                    }
                },
                () -> Files.setLastModifiedTime(file, FileTime.from(NOW.plusSeconds(5))));
        for (Client.Step change : changes) {
            Files.write(file, good);
            Files.setLastModifiedTime(file, FileTime.from(NOW));
            client.duringCopy = change;
            assertEquals(Status.CHANGING, read(B + ".hlsync").status());
            assertNull(client.duringCopy, "the change happened");
            assertNothingLocal();
        }
    }

    @Test
    void aPlaceholderIsNotOpened() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        client.notDownloaded = true;
        Scan scan = folder.scan(Set.of(B));
        assertEquals(List.of(), scan.files());
        assertEquals(List.of(B + ".hlsync"), scan.notDownloaded());
        assertEquals(Status.NOT_DOWNLOADED, read(B + ".hlsync").status());
        assertEquals(0, client.opened);
    }

    @Test
    void aFolderAndAMissingFileAreTold() throws Exception {
        Files.createDirectory(exchange.resolve(B + ".hlsync"));
        assertEquals(Status.NOT_REGULAR, read(B + ".hlsync").status());
        assertEquals(Status.GONE, read(A + ".hlsync").status());

        Path file = plant(A + ".hlsync", snapshot(A, 1, payload("good", 1000)));
        client.beforeOpen = () -> Files.delete(file);
        assertEquals(Status.GONE, read(A + ".hlsync").status());
        plant(A + ".hlsync", new byte[1]);
        client.beforeOpen = () -> {
            Files.delete(file);
            Files.createDirectory(file);
        };
        assertEquals(Status.NOT_REGULAR, read(A + ".hlsync").status());
        assertNothingLocal();
    }

    @Test
    void aNameNeverLeavesTheFolder() throws Exception {
        Files.write(root.resolve("outside.hlsync"), snapshot(B, 7, payload("good", 1000)));
        assertThrows(IllegalArgumentException.class, () -> read("../outside.hlsync"));
        assertThrows(IllegalArgumentException.class, () -> read(root.resolve("outside.hlsync").toString()));
        assertThrows(IllegalArgumentException.class, () -> read(".."));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS) // a symbolic link needs a privilege on Windows; the junction tests below stand for it
    void aLinkIsNeverFollowed() throws Exception {
        Path outside = Files.write(root.resolve("outside.hlsync"), snapshot(B, 7, payload("good", 1000)));
        Path name = exchange.resolve(B + ".hlsync");
        Files.createSymbolicLink(name, outside);
        assertEquals(1, folder.scan(Set.of(B)).unusable());
        assertEquals(Status.NOT_REGULAR, read(B + ".hlsync").status());

        // swapped in after the check of the name
        Files.delete(name);
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        client.beforeOpen = () -> {
            Files.delete(name);
            Files.createSymbolicLink(name, outside);
        };
        assertEquals(Status.NOT_REGULAR, read(B + ".hlsync").status());
        assertNothingLocal();
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void aFifoIsNotWaitedFor() throws Exception {
        Path name = exchange.resolve(B + ".hlsync");
        run("mkfifo", name.toString());
        assertEquals(1, folder.scan(Set.of(B)).unusable());
        assertEquals(Status.NOT_REGULAR, read(B + ".hlsync").status());

        Files.delete(name);
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        // a native open that waits cannot be interrupted: in a thread of its own, with a folder of its own
        FutureTask<Status> swapped = new FutureTask<>(() -> {
            Client client = new Client(FolderAccess.open(exchange));
            client.beforeOpen = () -> {
                Files.delete(name);
                run("mkfifo", name.toString());
            };
            try (ExchangeFolder folder = new ExchangeFolder(client, MAX_PAYLOAD, InstantSource.fixed(NOW))) {
                return folder.read(B + ".hlsync", EPOCH, KEY::clone, local, header -> false).status();
            }
        });
        Thread.ofPlatform().daemon().start(swapped);
        assertEquals(Status.NOT_REGULAR, swapped.get(20, TimeUnit.SECONDS));
        assertNothingLocal();
    }

    @Test
    @DisabledOnOs(OS.WINDOWS) // there a rename over an open file is refused to the other program
    void aFileReplacedDuringTheCopyIsReadAsItWasOpened() throws Exception {
        byte[] old = payload("old", 200_000);
        plant(B + ".hlsync", snapshot(B, 7, old));
        Path next = Files.write(root.resolve("next"), snapshot(B, 8, payload("new", 200_000)));
        client.duringCopy = () -> Files.move(next, exchange.resolve(B + ".hlsync"), StandardCopyOption.ATOMIC_MOVE);

        Pulled read = read(B + ".hlsync");

        assertEquals(Status.VERIFIED, read.status());
        assertEquals(7, read.header().seq());
        assertArrayEquals(old, Files.readAllBytes(read.payload()));
        assertFalse(folder.delete(read), "the name stands for the new file");
        assertEquals(8, read(B + ".hlsync").header().seq());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void theFolderIsTheOneThatWasOpened() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        Path moved = root.resolve("moved");
        Path other = Files.createDirectory(root.resolve("other"));
        Files.move(exchange, moved);
        Files.createSymbolicLink(exchange, other);

        assertEquals(Status.VERIFIED, read(B + ".hlsync").status());
        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));
        assertEquals(Set.of(A + ".hlsync", B + ".hlsync"), names(moved));
        assertEquals(Set.of(), names(other));
        assertThrows(IOException.class, () -> ExchangeFolder.open(exchange), "a link is no exchange folder");
    }

    @Test
    void onlyAFolderCanBeOpened() throws Exception {
        assertThrows(IOException.class, () -> ExchangeFolder.open(root.resolve("missing")));
        assertThrows(IOException.class, () -> ExchangeFolder.open(Files.write(root.resolve("file"), new byte[1])));
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    void noDescriptorStaysOpen() throws Exception {
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        plant("bad.hlsync", Arrays.copyOf(snapshot(B, 7, payload("good", 1000)), 900));
        Path descriptors = Path.of("/proc/self/fd");
        int before = names(descriptors).size();
        for (int i = 0; i < 50; i++) {
            folder.scan(Set.of(B));
            Files.delete(read(B + ".hlsync").payload());
            read("bad.hlsync");
            folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));
            ExchangeFolder.open(exchange).close();
        }
        assertTrue(names(descriptors).size() < before + 25, "descriptors leak");
    }

    // ------------------------------------------------------------------ publish

    @Test
    void publishingReplacesTheSnapshotAndLeavesNothingElse() throws Exception {
        for (int seq = 1; seq <= 2; seq++) {
            byte[] file = snapshot(A, seq, payload("mine " + seq, 200_000));
            Path prepared = prepared(file);
            folder.publish(A, prepared);
            assertEquals(Set.of(A + ".hlsync"), names(exchange));
            assertArrayEquals(file, Files.readAllBytes(exchange.resolve(A + ".hlsync")));
            assertFalse(Files.exists(prepared));
        }
        if (OS.current() != OS.WINDOWS) {
            assertEquals("rw-------",
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(exchange.resolve(A + ".hlsync"))));
        }
        assertEquals(Status.VERIFIED, read(A + ".hlsync").status());
    }

    @Test
    void aLocalFileThatCannotBeDeletedDoesNotMakeAPublishFail() throws Exception {
        Path prepared = prepared(snapshot(A, 1, payload("mine", 1000)));
        client.whenPublished = () -> { // a folder that is not empty cannot be deleted, by nobody
            Files.delete(prepared);
            Files.createDirectory(prepared);
            Files.createFile(prepared.resolve("x"));
        };
        folder.publish(A, prepared);
        assertEquals(Status.VERIFIED, read(A + ".hlsync").status());
    }

    @Test
    void theWholeFileIsThereBeforeItGetsItsName() throws Exception {
        byte[] old = snapshot(A, 1, payload("old", 100_000));
        plant(A + ".hlsync", old);
        client.beforeWrite = () -> assertArrayEquals(old, Files.readAllBytes(exchange.resolve(A + ".hlsync")));
        folder.publish(A, prepared(snapshot(A, 2, payload("new", 200_000))));
        assertEquals(2, read(A + ".hlsync").header().seq());
    }

    @Test
    void onlyThisDevicesEnvelopeIsPublished() throws Exception {
        Path vault = prepared(payload("a bare vault file", 5000));
        assertThrows(IOException.class, () -> folder.publish(A, vault));
        assertThrows(IOException.class, () -> folder.publish(A, prepared(snapshot(B, 1, payload("other", 1000)))));
        assertThrows(ExchangeFolder.TooLargeException.class,
                () -> folder.publish(A, prepared(snapshot(A, 1, payload("large", MAX_PAYLOAD + 1)))));
        assertThrows(IllegalArgumentException.class, () -> folder.publish("../" + A, vault));
        assertEquals(Set.of(), names(exchange));
        assertTrue(Files.exists(vault), "the local file stays");
        folder.publish(A, prepared(snapshot(A, 1, payload("largest", MAX_PAYLOAD))));
    }

    @Test
    void aFailedPublishKeepsThePreviousSnapshot() throws Exception {
        byte[] old = snapshot(A, 1, payload("old", 1000));
        plant(A + ".hlsync", old);
        Path next = prepared(snapshot(A, 2, payload("new", 200_000)));
        int[] writes = {0};
        client.beforeWrite = () -> {
            if (++writes[0] == 2) {
                throw new Failure(Cause.OTHER, "disk full");
            }
        };
        assertThrows(IOException.class, () -> folder.publish(A, next));
        assertEquals(Set.of(A + ".hlsync"), names(exchange));
        assertArrayEquals(old, Files.readAllBytes(exchange.resolve(A + ".hlsync")));
        assertTrue(Files.exists(next));
    }

    @Test
    void aPublishThatIsNoLongerWantedKeepsThePreviousSnapshot() throws Exception {
        byte[] old = snapshot(A, 1, payload("old", 1000));
        plant(A + ".hlsync", old);
        assertFalse(folder.publish(A, prepared(snapshot(A, 2, payload("new", 1000))), () -> false));
        assertEquals(Set.of(A + ".hlsync"), names(exchange));
        assertArrayEquals(old, Files.readAllBytes(exchange.resolve(A + ".hlsync")));
    }

    @Test
    void theOwnFileComesFirstAndIsToldApart() throws Exception {
        plant(A + ".hlsync", snapshot(A, 1, payload("a", 1000)));
        assertEquals(ExchangeFolder.Presence.ABSENT, folder.scan(B, Set.of(A, B), true).first());
        plant("." + B + ".hlsync.icloud", new byte[0]);
        assertEquals(ExchangeFolder.Presence.NOT_DOWNLOADED, folder.scan(B, Set.of(A), true).first());
        plant(B + ".hlsync", snapshot(B, 1, payload("b", 1000)));
        plant("other.hlsync", new byte[1]);
        Scan scan = folder.scan(B, Set.of(A, B), false);
        assertEquals(ExchangeFolder.Presence.FILE, scan.first());
        assertEquals(List.of(B + ".hlsync", A + ".hlsync"), names(scan), "without a listing: only the devices'");
        Files.delete(exchange.resolve(B + ".hlsync"));
        Files.createDirectory(exchange.resolve(B + ".hlsync"));
        assertEquals(ExchangeFolder.Presence.SOMETHING_ELSE, folder.scan(B, Set.of(A), true).first());
    }

    @Test
    void aFolderAtTheSnapshotNameFailsThePublishAndNothingStays() throws Exception {
        Files.createDirectory(exchange.resolve(A + ".hlsync"));
        assertThrows(IOException.class, () -> folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000)))));
        assertEquals(Set.of(A + ".hlsync"), names(exchange));
        assertTrue(Files.isDirectory(exchange.resolve(A + ".hlsync")));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void aLinkAtTheSnapshotNameIsReplacedNotFollowed() throws Exception {
        Path victim = Files.write(root.resolve("victim"), new byte[]{1, 2, 3});
        Files.createSymbolicLink(exchange.resolve(A + ".hlsync"), victim);
        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));
        assertArrayEquals(new byte[]{1, 2, 3}, Files.readAllBytes(victim));
        assertTrue(Files.isRegularFile(exchange.resolve(A + ".hlsync"), LinkOption.NOFOLLOW_LINKS));
        assertEquals(Status.VERIFIED, read(A + ".hlsync").status());
    }

    @Test
    void aFilePlantedAtTheTransientNameIsNeverWrittenTo() throws Exception {
        List<String> planted = new ArrayList<>();
        client.beforeCreate = name -> {
            if (planted.size() < 3) {
                planted.add(name);
                plant(name, new byte[]{1, 2, 3});
            }
        };
        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));
        assertEquals(3, planted.size());
        for (String name : planted) {
            assertArrayEquals(new byte[]{1, 2, 3}, Files.readAllBytes(exchange.resolve(name)));
        }
        assertEquals(Status.VERIFIED, read(A + ".hlsync").status());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void aLinkPlantedAtTheTransientNameIsNotFollowed() throws Exception {
        Path victim = Files.write(root.resolve("victim"), new byte[]{1, 2, 3});
        Path missing = root.resolve("missing");
        List<Path> targets = new ArrayList<>(List.of(victim, missing));
        client.beforeCreate = name -> {
            if (!targets.isEmpty()) {
                Files.createSymbolicLink(exchange.resolve(name), targets.removeFirst());
            }
        };
        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));
        assertArrayEquals(new byte[]{1, 2, 3}, Files.readAllBytes(victim));
        assertFalse(Files.exists(missing));
        assertEquals(Status.VERIFIED, read(A + ".hlsync").status());
    }

    @Test
    void aPublishGivesUpWhenEveryNameIsTaken() throws Exception {
        byte[] old = snapshot(A, 1, payload("old", 1000));
        plant(A + ".hlsync", old);
        client.beforeCreate = name -> plant(name, new byte[1]);
        assertThrows(IOException.class, () -> folder.publish(A, prepared(snapshot(A, 2, payload("new", 1000)))));
        assertArrayEquals(old, Files.readAllBytes(exchange.resolve(A + ".hlsync")));
    }

    @Test
    void whatACrashLeftBehindIsRemovedAfterAnHour() throws Exception {
        String own = "." + A + ".hlsync.tmp-";
        String stale = own + "0000000000000001";
        List<String> kept = List.of(own + "0000000000000002", own + "short", own + "0000000000000003.txt",
                "." + B + ".hlsync.tmp-0000000000000004");
        plant(stale, new byte[1]);
        for (String name : kept) {
            plant(name, new byte[1]);
        }
        for (Path file : List.of(exchange.resolve(stale), exchange.resolve(kept.get(1)), exchange.resolve(kept.get(2)),
                exchange.resolve(kept.get(3)))) {
            Files.setLastModifiedTime(file, FileTime.from(NOW.minusSeconds(3601)));
        }
        Files.setLastModifiedTime(exchange.resolve(kept.getFirst()), FileTime.from(NOW.minusSeconds(3599)));

        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));

        Set<String> expected = new TreeSet<>(kept);
        expected.add(A + ".hlsync");
        assertEquals(expected, names(exchange));
    }

    // ------------------------------------------------------------------ delete

    @Test
    void onlyTheVerifiedFileItselfIsDeleted() throws Exception {
        String name = A + " (1).hlsync";
        byte[] file = snapshot(A, 1, payload("mine", 1000));
        plant(name, file);
        Pulled read = read(name);
        plant(name, snapshot(A, 2, payload("another", 1500)));
        assertFalse(folder.delete(read));
        assertTrue(Files.exists(exchange.resolve(name)));

        Pulled again = read(name);
        assertTrue(folder.delete(again));
        assertFalse(Files.exists(exchange.resolve(name)));
        assertFalse(folder.delete(again));

        plant(name, Arrays.copyOf(file, file.length - 1));
        Pulled damaged = read(name);
        assertThrows(IllegalArgumentException.class, () -> folder.delete(damaged));
        assertTrue(Files.exists(exchange.resolve(name)));
    }

    // ------------------------------------------------------------------ Windows

    private static void junction(Path link, Path target) throws IOException {
        run("cmd", "/c", "mklink", "/J", link.toString(), target.toString());
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aJunctionIsNeverFollowed() throws Exception {
        Path outside = Files.createDirectory(root.resolve("outside"));
        Files.write(outside.resolve(B + ".hlsync"), snapshot(B, 7, payload("good", 1000)));
        Path name = exchange.resolve(B + ".hlsync");
        junction(name, outside);
        assertEquals(1, folder.scan(Set.of(B)).unusable());
        assertEquals(Status.NOT_REGULAR, read(B + ".hlsync").status());

        Files.delete(name);
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        client.beforeOpen = () -> {
            Files.delete(name);
            junction(name, outside);
        };
        assertEquals(Status.NOT_REGULAR, read(B + ".hlsync").status());

        junction(root.resolve("junction"), outside);
        assertThrows(IOException.class, () -> ExchangeFolder.open(root.resolve("junction")));
        assertNothingLocal();
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aJunctionAtTheSnapshotOrTransientNameIsNotWrittenThrough() throws Exception {
        Path outside = Files.createDirectory(root.resolve("outside"));
        int[] planted = {0};
        client.beforeCreate = name -> {
            if (planted[0]++ == 0) {
                junction(exchange.resolve(name), outside);
            }
        };
        folder.publish(A, prepared(snapshot(A, 1, payload("mine", 1000))));
        assertEquals(2, planted[0]);
        assertEquals(Set.of(), names(outside));

        junction(exchange.resolve(B + ".hlsync"), outside);
        assertThrows(IOException.class, () -> folder.publish(B, prepared(snapshot(B, 1, payload("mine", 1000)))));
        assertEquals(Set.of(), names(outside));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void theFolderCannotBeSwappedWhileItIsOpen() throws Exception {
        assertThrows(IOException.class, () -> Files.move(exchange, root.resolve("moved")));
        assertThrows(IOException.class, () -> Files.delete(exchange));
        plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000))); // the sync client still writes into it
        assertEquals(Status.VERIFIED, read(B + ".hlsync").status());
        folder.close();
        Files.move(exchange, root.resolve("moved"));
        Files.move(root.resolve("moved"), exchange);
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aFileHeldByAnotherProgramWaitsAndAHiddenOneIsSkipped() throws Exception {
        Path file = plant(B + ".hlsync", snapshot(B, 7, payload("good", 1000)));
        try (FileChannel held = FileChannel.open(file, Set.of(StandardOpenOption.WRITE,
                com.sun.nio.file.ExtendedOpenOption.NOSHARE_READ))) {
            assertNotNull(held);
            assertEquals(Status.CHANGING, read(B + ".hlsync").status());
        }
        assertEquals(Status.VERIFIED, read(B + ".hlsync").status());
        Files.setAttribute(file, "dos:hidden", true);
        assertEquals(List.of(), folder.scan(Set.of(B)).files());
    }

    @Test
    void windowsPathsAreTakenLiterally() {
        assertEquals("\\\\?\\C:\\Users\\a\\", WindowsFolder.extended("C:\\Users\\a"));
        assertEquals("\\\\?\\D:\\", WindowsFolder.extended("D:\\"));
        assertEquals("\\\\?\\UNC\\server\\share\\x\\", WindowsFolder.extended("\\\\server\\share\\x"));
        assertEquals("\\\\?\\C:\\x\\", WindowsFolder.extended("\\\\?\\C:\\x"));
    }
}
