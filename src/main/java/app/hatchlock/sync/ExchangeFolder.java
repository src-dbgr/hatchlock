package app.hatchlock.sync;

import app.hatchlock.crypto.Hmac;
import app.hatchlock.sync.FolderAccess.Failure;
import app.hatchlock.sync.FolderAccess.Stamp;
import app.hatchlock.sync.FolderAccess.Stat;
import app.hatchlock.web.WindowsSecurity;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * The exchange folder of one vault (concept folder-sync 3.4 to 3.7): lists the snapshots in it, takes one of them into
 * a private local copy and authenticates it on the way, and publishes this device's own.
 * <p>
 * Everything in the folder is untrusted, and may change at any moment: whoever can write the folder can plant links,
 * FIFOs and files of any size and swap them at will. So the folder is one open handle ({@link FolderAccess}), a file
 * is judged once it is open, every length is bounded before it is read, and the bytes that were authenticated are the
 * bytes of the local copy. Nothing here opens SQLite, and only whole envelopes are ever written into the folder.
 * <p>
 * Opened once per sync cycle, used by one thread.
 */
public final class ExchangeFolder implements Closeable {

    /** Files taken per cycle. */
    public static final int MAX_FILES = 64;
    /** Names kept while listing; of more, the first by name. */
    private static final int MAX_NAMES = 1024;
    private static final int MAX_ATTEMPTS = 8;
    private static final long STALE_SECONDS = 3600;
    private static final String SUFFIX = ".hlsync";
    private static final Pattern DEVICE = Pattern.compile("[0-9a-f]{8}");
    private static final Pattern PLACEHOLDER = Pattern.compile("\\.(.+)\\.icloud");

    private final FolderAccess access;
    private final long maxPayload;
    private final InstantSource clock;
    private final SecureRandom random = new SecureRandom();
    /** The one buffer everything goes through; larger than the longest header with its tag. */
    private final byte[] buffer = new byte[64 * 1024];

    ExchangeFolder(FolderAccess access, long maxPayload, InstantSource clock) {
        this.access = access;
        this.maxPayload = maxPayload;
        this.clock = clock;
    }

    /** Opens the folder; fails if it is missing, no folder, or itself a link. */
    public static ExchangeFolder open(Path folder) throws IOException {
        return new ExchangeFolder(FolderAccess.open(folder), Envelope.MAX_PAYLOAD, InstantSource.system());
    }

    @Override
    public void close() throws IOException {
        access.close();
    }

    // ------------------------------------------------------------------ scan

    /** A regular file: its name is only a hint, its size and time only tell whether it changed since the last scan. */
    public record Entry(String name, long size, long modifiedSeconds, long modifiedNanos) {
    }

    /**
     * @param files         the files to read, in this order; at most {@link #MAX_FILES}
     * @param excess        how many further names were left out ("the sync folder holds too many files")
     * @param notDownloaded names of files that a sync client shows but has not downloaded yet
     * @param unusable      how many names stand for something else: a link, a folder, a FIFO, or are no valid text
     */
    public record Scan(List<Entry> files, int excess, List<String> notDownloaded, int unusable) {
    }

    /**
     * What is in the folder (3.4 step 1): first the canonical names of these devices, then the others by name, so
     * that no number of planted files keeps a peer's snapshot out. Hidden files, transient names and placeholders
     * are skipped.
     *
     * @param devices the ids of the devices in the vault's registry
     */
    public Scan scan(Set<String> devices) throws IOException {
        TreeSet<String> canonical = new TreeSet<>(ExchangeFolder::compareAsBytes);
        TreeSet<String> others = new TreeSet<>(ExchangeFolder::compareAsBytes);
        TreeSet<String> placeholders = new TreeSet<>(ExchangeFolder::compareAsBytes);
        int[] excess = {0};
        int unusable = access.list(name -> {
            var placeholder = PLACEHOLDER.matcher(name);
            if (placeholder.matches()) {
                add(placeholders, placeholder.group(1), MAX_FILES);
            } else if (isCanonical(name, devices)) {
                canonical.add(name);
            } else if (!isTransient(name) && !add(others, name, MAX_NAMES)) {
                excess[0]++;
            }
        });
        List<String> names = new ArrayList<>(canonical);
        names.addAll(others);
        List<Entry> files = new ArrayList<>();
        for (String name : names) {
            if (files.size() == MAX_FILES) {
                excess[0]++;
                continue;
            }
            Stat stat;
            try {
                stat = access.stat(name);
            } catch (Failure e) {
                unusable++;
                continue;
            }
            if (stat == null || stat.hidden()) {
                continue;
            }
            if (!stat.regular()) {
                unusable++;
            } else if (!stat.local()) {
                add(placeholders, name, MAX_FILES);
            } else {
                Stamp stamp = stat.stamp();
                files.add(new Entry(name, stamp.size(), stamp.seconds(), stamp.nanos()));
            }
        }
        return new Scan(List.copyOf(files), excess[0], List.copyOf(placeholders), unusable);
    }

    /** Adds a name and keeps the first {@code limit}; false if a name fell out. */
    private static boolean add(TreeSet<String> names, String name, int limit) {
        names.add(name);
        if (names.size() > limit) {
            names.pollLast();
            return false;
        }
        return true;
    }

    private static boolean isCanonical(String name, Set<String> devices) {
        return name.endsWith(SUFFIX) && devices.contains(name.substring(0, name.length() - SUFFIX.length()))
                && DEVICE.matcher(name.substring(0, name.length() - SUFFIX.length())).matches();
    }

    /** Hidden by its name (this app's and most tools' transient files) or a tool's visible transient name. */
    private static boolean isTransient(String name) {
        return name.startsWith(".") || name.startsWith("~$") || name.startsWith("~syncthing~");
    }

    /** The order of the names' UTF-8 bytes (sync-1, 14.5): that of {@code String} but for characters beyond 16 bits. */
    static int compareAsBytes(String a, String b) {
        int length = Math.min(a.length(), b.length());
        for (int i = 0; i < length; i++) {
            char x = a.charAt(i);
            char y = b.charAt(i);
            if (x != y) {
                return Character.isSurrogate(x) == Character.isSurrogate(y) ? Character.compare(x, y)
                        : Character.isSurrogate(x) ? 1 : -1;
            }
        }
        return Integer.compare(a.length(), b.length());
    }

    // ------------------------------------------------------------------ read

    /** What became of one file. */
    public enum Status {
        /** The tag is right; the payload lies in a private local copy. */
        VERIFIED,
        /** Skipped after its header, because the caller knows it. */
        KNOWN,
        /** Another epoch than the one asked for; nothing after the header was read. */
        OTHER_EPOCH,
        /** It starts like a snapshot, but its header is invalid or its tag is wrong. */
        DAMAGED,
        TOO_LARGE,
        /** Something else than a snapshot. */
        NOT_A_SNAPSHOT,
        /** It is being written or replaced: try again later. */
        CHANGING,
        /** Not there any more. */
        GONE,
        /** A link, a folder, a FIFO, a socket or a device. */
        NOT_REGULAR,
        /** A placeholder; reading it would make the sync client download it. */
        NOT_DOWNLOADED,
        /** The system cannot open or read it. */
        UNREADABLE
    }

    /**
     * @param reason  for {@code DAMAGED} and {@code NOT_A_SNAPSHOT} the code of sync-1, 14.3, else null
     * @param header  authenticated only if {@code VERIFIED}; null if none was read
     * @param size    the size of the file, 0 if it is not known
     * @param payload if {@code VERIFIED} the local copy of the payload, the caller's to delete; else null
     */
    public record Pulled(String name, Status status, String reason, Envelope.Header header, long size, Path payload,
                           Stamp stamp) {

        private static Pulled of(String name, Status status, Stat stat) {
            return new Pulled(name, status, null, null, stat == null ? 0 : stat.stamp().size(), null, null);
        }

        private static Pulled refused(String name, Status status, String reason, Envelope.Header header, Stat stat) {
            return new Pulled(name, status, reason, header, stat.stamp().size(), null, null);
        }
    }

    /**
     * Takes one file into a private local copy and checks its tag on the way (3.6 steps 0 to 3).
     *
     * @param epoch           the epoch that {@code snapshotKey} belongs to, 16 hex digits
     * @param temporaryFolder an existing, private folder of this device; it receives the payload of a verified file,
     *                        and nothing stays there of any other
     * @param known           tells from the header whether to skip the rest. The header is <b>not</b> authenticated:
     *                        only fields of a file that verified earlier are a reason to skip
     * @throws IOException if the local copy cannot be written; whatever is wrong with the file itself is a status
     */
    public Pulled read(String name, String epoch, byte[] snapshotKey, Path temporaryFolder,
                         Predicate<Envelope.Header> known) throws IOException {
        try {
            Stat named = access.stat(name);
            if (named == null) {
                return Pulled.of(name, Status.GONE, null);
            }
            if (!named.regular() || !named.local()) {
                return Pulled.of(name, named.regular() ? Status.NOT_DOWNLOADED : Status.NOT_REGULAR, null);
            }
            long file = access.open(name);
            try {
                return read(name, file, epoch, snapshotKey, temporaryFolder, known);
            } finally {
                closeQuietly(file);
            }
        } catch (Failure e) {
            return Pulled.of(name, switch (e.why()) {
                case GONE -> Status.GONE;
                case NOT_REGULAR -> Status.NOT_REGULAR;
                case BUSY -> Status.CHANGING;
                case EXISTS, OTHER -> Status.UNREADABLE;
            }, null);
        }
    }

    private Pulled read(String name, long file, String epoch, byte[] snapshotKey, Path temporaryFolder,
                          Predicate<Envelope.Header> known) throws IOException {
        Stat stat = access.stat(file); // of the open file: what the name stood for a moment ago does not count
        if (!stat.regular() || !stat.local()) {
            return Pulled.of(name, stat.regular() ? Status.NOT_DOWNLOADED : Status.NOT_REGULAR, stat);
        }
        long size = stat.stamp().size();
        if (size > maxPayload + Envelope.MAX_HEADER + Envelope.TAG) {
            return Pulled.of(name, Status.TOO_LARGE, stat);
        }
        Envelope.Header header;
        try {
            int first = (int) Math.min(size, Envelope.FIXED);
            if (!fill(file, 0, first)) {
                return Pulled.of(name, Status.CHANGING, stat);
            }
            int headerLength = Envelope.headerLength(buffer, size);
            if (size - headerLength - Envelope.TAG > maxPayload) {
                return Pulled.of(name, Status.TOO_LARGE, stat);
            }
            if (!fill(file, first, headerLength)) {
                return Pulled.of(name, Status.CHANGING, stat);
            }
            header = Envelope.parse(buffer, size);
        } catch (Envelope.Refused e) {
            if (changed(file, stat)) {
                return Pulled.of(name, Status.CHANGING, stat);
            }
            boolean other = e.reason().equals("truncated") || e.reason().equals("magic");
            return Pulled.refused(name, other ? Status.NOT_A_SNAPSHOT : Status.DAMAGED, e.reason(), null, stat);
        }
        if (!header.epochHex().equals(epoch)) {
            return Pulled.refused(name, Status.OTHER_EPOCH, null, header, stat);
        }
        if (known.test(header)) {
            return Pulled.refused(name, Status.KNOWN, null, header, stat);
        }
        return copy(name, file, stat, header, snapshotKey, temporaryFolder);
    }

    /** Copies the payload and computes the tag over the bytes that go into the copy; the buffer holds the header. */
    private Pulled copy(String name, long file, Stat stat, Envelope.Header header, byte[] snapshotKey,
                          Path temporaryFolder) throws IOException {
        Path copy = Files.createTempFile(temporaryFolder, "pull-", ".db"); // 600 where there are modes
        boolean verified = false;
        try (Hmac hmac = Envelope.tagger(snapshotKey)) {
            if (System.getProperty("os.name", "").startsWith("Windows")) {
                WindowsSecurity.setPrivate(copy, false, List.of(WindowsSecurity.currentUser()));
            }
            hmac.update(buffer, 0, header.headerLength());
            if (!fill(file, 0, Envelope.TAG)) {
                return Pulled.of(name, Status.CHANGING, stat);
            }
            byte[] tag = Arrays.copyOf(buffer, Envelope.TAG);
            try (FileChannel out = FileChannel.open(copy, StandardOpenOption.WRITE)) {
                for (long left = header.payloadLength(); left > 0; ) {
                    int count = access.read(file, buffer, 0, (int) Math.min(left, buffer.length));
                    if (count <= 0) {
                        return Pulled.of(name, Status.CHANGING, stat);
                    }
                    hmac.update(buffer, 0, count);
                    ByteBuffer bytes = ByteBuffer.wrap(buffer, 0, count);
                    while (bytes.hasRemaining()) {
                        out.write(bytes);
                    }
                    left -= count;
                }
            }
            if (access.read(file, buffer, 0, 1) > 0 || changed(file, stat)) {
                return Pulled.of(name, Status.CHANGING, stat);
            }
            verified = MessageDigest.isEqual(tag, hmac.doFinal());
            return verified
                    ? new Pulled(name, Status.VERIFIED, null, header, stat.stamp().size(), copy, stat.stamp())
                    : Pulled.refused(name, Status.DAMAGED, "tag", header, stat);
        } finally {
            if (!verified) {
                Files.deleteIfExists(copy);
            }
        }
    }

    /** Reads the file on until the buffer is filled from {@code from} to {@code to}; false if it ends before. */
    private boolean fill(long file, int from, int to) throws IOException {
        for (int at = from; at < to; ) {
            int count = access.read(file, buffer, at, to - at);
            if (count <= 0) {
                return false;
            }
            at += count;
        }
        return true;
    }

    private boolean changed(long file, Stat before) throws IOException {
        return !access.stat(file).stamp().equals(before.stamp());
    }

    private void closeQuietly(long file) {
        try {
            access.close(file);
        } catch (IOException e) {
            // it was only read
        }
    }

    // ------------------------------------------------------------------ publish

    /** This device's snapshot is above the size that the others accept: it must not be published. */
    public static final class TooLargeException extends IOException {
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        TooLargeException() {
            super("The snapshot is larger than the other devices accept.");
        }
    }

    /**
     * Puts this device's snapshot into the folder (3.5 steps 3 to 5): a transient file that did not exist before,
     * brought to the disk, then renamed in one step over {@code <device>.hlsync}. The others see the previous
     * snapshot or this one, never a part. Afterwards the local file is deleted; if publishing fails it stays, and the
     * previous snapshot with it.
     *
     * @param device   this device's id
     * @param snapshot a local file with the whole envelope
     * @throws TooLargeException if the others would refuse it for its size
     */
    public void publish(String device, Path snapshot) throws IOException {
        if (!DEVICE.matcher(device).matches()) {
            throw new IllegalArgumentException("not a device id");
        }
        try (FileChannel in = FileChannel.open(snapshot, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            long size = in.size();
            requireEnvelope(in, size, device);
            deleteStale(device);
            String name = null;
            long file = -1;
            for (int i = 0; name == null; i++) {
                String candidate = transientPrefix(device) + HexFormat.of().toHexDigits(random.nextLong());
                try {
                    file = access.create(candidate);
                    name = candidate;
                } catch (Failure e) {
                    if (e.why() != FolderAccess.Cause.EXISTS || i == MAX_ATTEMPTS - 1) {
                        throw e;
                    }
                }
            }
            boolean published = false;
            try {
                write(in, size, file);
                access.rename(name, device + SUFFIX);
                published = true;
            } finally {
                if (!published) {
                    deleteTransient(name, Long.MAX_VALUE);
                }
            }
        }
        access.syncFolder();
        Files.deleteIfExists(snapshot);
    }

    /** Nothing but this device's own envelope goes into the folder: no bare vault file, nothing the others refuse. */
    private void requireEnvelope(FileChannel in, long size, String device) throws IOException {
        ByteBuffer start = ByteBuffer.wrap(buffer, 0, (int) Math.min(size, Envelope.MAX_HEADER));
        while (start.hasRemaining()) {
            if (in.read(start, start.position()) < 0) {
                throw new IOException("The snapshot changed while it was read.");
            }
        }
        try {
            if (size - Envelope.headerLength(buffer, size) - Envelope.TAG > maxPayload) {
                throw new TooLargeException();
            }
            if (!Envelope.parse(buffer, size).devHex().equals(device)) {
                throw new IOException("The snapshot names another device.");
            }
        } catch (Envelope.Refused e) {
            throw new IOException("Not a valid snapshot (" + e.reason() + ").", e);
        }
    }

    private void write(FileChannel in, long size, long file) throws IOException {
        boolean written = false;
        try {
            in.position(0);
            long copied = 0;
            for (int count; (count = in.read(ByteBuffer.wrap(buffer))) > 0; copied += count) {
                access.write(file, buffer, count);
            }
            if (copied != size) {
                throw new IOException("The snapshot changed while it was read.");
            }
            access.sync(file);
            written = true;
        } finally {
            if (written) {
                access.close(file); // a network share may report a lost write only here
            } else {
                closeQuietly(file);
            }
        }
    }

    private static String transientPrefix(String device) {
        return "." + device + SUFFIX + ".tmp-";
    }

    /** What a crash of this device left behind; other devices' transient files are theirs. */
    private void deleteStale(String device) throws IOException {
        Pattern own = Pattern.compile(Pattern.quote(transientPrefix(device)) + "[0-9a-f]{16}");
        TreeSet<String> names = new TreeSet<>();
        access.list(name -> {
            if (own.matcher(name).matches()) {
                add(names, name, MAX_NAMES);
            }
        });
        long limit = clock.instant().getEpochSecond() - STALE_SECONDS;
        for (String name : names) {
            deleteTransient(name, limit);
        }
    }

    /** Deletes an own transient name (a planted link itself, not its target) last modified before a time; best effort. */
    private void deleteTransient(String name, long before) {
        try {
            Stat stat = access.stat(name);
            if (stat != null && stat.stamp().seconds() < before) {
                access.delete(name, stat.stamp());
            }
        } catch (IOException e) {
            // the next publish tries again
        }
    }

    // ------------------------------------------------------------------ delete

    /**
     * Deletes a file that was read and verified, if its name still stands for exactly that file. Which verified files
     * may go is the caller's decision (3.7); a file that did not verify cannot be named here.
     *
     * @return whether it was deleted; false if it is gone or something else took its name
     */
    public boolean delete(Pulled verified) throws IOException {
        if (verified.status() != Status.VERIFIED) {
            throw new IllegalArgumentException("only a verified file may be deleted");
        }
        return access.delete(verified.name(), verified.stamp());
    }
}
