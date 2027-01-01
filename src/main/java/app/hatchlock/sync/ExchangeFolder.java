package app.hatchlock.sync;

import app.hatchlock.crypto.Hmac;
import app.hatchlock.sync.FolderAccess.Failure;
import app.hatchlock.sync.FolderAccess.Stamp;
import app.hatchlock.sync.FolderAccess.Stat;
import app.hatchlock.web.WindowsSecurity;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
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
 * Opened once per sync cycle, used by one thread. A cycle that finds nothing new must cost next to no heap, since the
 * app's JVM never frees any: a listing is bounded, and the buffer exists only once a file is read.
 */
public final class ExchangeFolder implements Closeable {

    /** Files taken per cycle. */
    public static final int MAX_FILES = 64;
    /** Entries looked at in one listing, of any kind: far more than a real exchange folder ever holds. */
    static final int MAX_LISTED = 1024;
    private static final int MAX_ATTEMPTS = 8;
    private static final long STALE_SECONDS = 3600;
    private static final String SUFFIX = ".hlsync";
    private static final Pattern DEVICE = Pattern.compile("[0-9a-f]{8}");
    private static final String PLACEHOLDER = ".icloud";

    private final FolderAccess access;
    private final long maxPayload;
    private final InstantSource clock;
    /** The one buffer everything goes through; larger than the longest header with its tag. Null until it is needed. */
    private byte[] buffer;
    /** Bytes of the current file read so far. */
    private long bytesRead;

    ExchangeFolder(FolderAccess access, long maxPayload, InstantSource clock) {
        this.access = access;
        this.maxPayload = maxPayload;
        this.clock = clock;
    }

    /** The canonical name of a device's snapshot. */
    public static String nameOf(String device) {
        return device + SUFFIX;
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
     * @param more          whether the listing was ended early, so that there are more names than were counted
     * @param notDownloaded names of files that a sync client shows but has not downloaded yet
     * @param unusable      how many names stand for something else: a link, a folder, a FIFO, or are no valid text
     * @param first         what has the name that was looked up first; null if none was asked for
     * @param blocked       the canonical names of devices, except the first, that stand for something else than a file or
     *                      that the system tells nothing about: a snapshot may be missing because of that
     */
    public record Scan(List<Entry> files, int excess, boolean more, List<String> notDownloaded, int unusable,
                       Presence first, List<String> blocked) {
    }

    /** What has a name in the folder. */
    public enum Presence {
        ABSENT,
        /** A regular file. */
        FILE,
        /** A placeholder. */
        NOT_DOWNLOADED,
        /** A link, a folder, a FIFO, a socket or a device. */
        SOMETHING_ELSE,
        /** The system did not say. */
        UNKNOWN
    }

    /**
     * What is in the folder (3.4 step 1): first the canonical names of these devices, which are looked up and not
     * searched for, so that no number of planted files keeps a peer's snapshot out; then the others by name. Hidden
     * files, transient names and placeholders are skipped.
     *
     * @param devices the ids of the devices in the vault's registry
     */
    public Scan scan(Set<String> devices) throws IOException {
        return scan(null, devices, true);
    }

    /**
     * {@link #scan(Set)} with the file of {@code own} first, and on demand without the listing: then only the canonical
     * names are looked up. A folder that somebody filled with thousands of names costs memory at every listing, which
     * this JVM never gets back.
     *
     * @param own this device's id, whether it is registered or not; may be null
     */
    public Scan scan(String own, Set<String> devices, boolean others) throws IOException {
        List<String> names = new ArrayList<>();
        if (own != null) {
            names.add(own + SUFFIX);
        }
        for (String device : new TreeSet<>(devices)) {
            if (!device.equals(own) && DEVICE.matcher(device).matches()) {
                names.add(device + SUFFIX);
            }
        }
        TreeSet<String> listed = new TreeSet<>(ExchangeFolder::compareAsBytes);
        TreeSet<String> placeholders = new TreeSet<>(ExchangeFolder::compareAsBytes);
        int[] noNames = {0};
        boolean more = others && list(name -> {
            if (name == null) {
                noNames[0]++;
            } else if (name.startsWith(".") && name.endsWith(PLACEHOLDER) && name.length() > 1 + PLACEHOLDER.length()) {
                add(placeholders, name.substring(1, name.length() - PLACEHOLDER.length()));
            } else if (!isTransient(name) && !names.contains(name)) {
                listed.add(name);
            }
        });
        names.addAll(listed);
        int unusable = noNames[0];
        int excess = 0;
        int canonical = names.size() - listed.size();
        List<String> blocked = new ArrayList<>();
        List<Entry> files = new ArrayList<>();
        Presence first = own == null ? null : Presence.ABSENT;
        for (String name : names) {
            boolean isFirst = own != null && name.equals(names.getFirst());
            if (files.size() == MAX_FILES) {
                excess++;
                continue;
            }
            Stat stat;
            try {
                stat = access.stat(name);
            } catch (Failure | IllegalArgumentException e) { // or a name that the system lists but nobody can open
                unusable++;
                first = isFirst ? Presence.UNKNOWN : first;
                if (!isFirst && names.indexOf(name) < canonical) {
                    blocked.add(name);
                }
                continue;
            }
            if (stat == null || stat.hidden()) {
                continue;
            }
            if (!stat.regular()) {
                unusable++;
                first = isFirst ? Presence.SOMETHING_ELSE : first;
                if (!isFirst && names.indexOf(name) < canonical) {
                    blocked.add(name);
                }
            } else if (!stat.local()) {
                add(placeholders, name);
            } else {
                first = isFirst ? Presence.FILE : first;
                Stamp stamp = stat.stamp();
                files.add(new Entry(name, stamp.size(), stamp.seconds(), stamp.nanos()));
            }
        }
        if (first == Presence.ABSENT && (placeholders.contains(own + SUFFIX) || exists("." + own + SUFFIX + PLACEHOLDER))) {
            first = Presence.NOT_DOWNLOADED; // looked up as well: a listing may be left out or end before it
        }
        return new Scan(List.copyOf(files), excess, more, List.copyOf(placeholders), unusable, first,
                List.copyOf(blocked));
    }

    /**
     * The files for a device that knows no other yet (sync-1, 14.5): those with the name of a snapshot first, before the
     * cut to {@link #MAX_FILES}, then the others. Also what cannot be read is listed, with the size 0: the caller must not
     * take a folder for whole that is not.
     *
     * @return {@code excess} is only whether names were left out (0 or 1)
     */
    public Scan scanToJoin() throws IOException {
        Comparator<String> order = Comparator.comparing((String name) -> !isCanonical(name))
                .thenComparing(ExchangeFolder::compareAsBytes);
        TreeSet<String> names = new TreeSet<>(order);
        TreeSet<String> placeholders = new TreeSet<>(order);
        int[] excess = {0};
        boolean more = list(name -> {
            if (name == null) {
                return;
            }
            boolean placeholder = name.startsWith(".") && name.endsWith(PLACEHOLDER)
                    && name.length() > 1 + PLACEHOLDER.length();
            if (!placeholder && isTransient(name)) {
                return;
            }
            TreeSet<String> to = placeholder ? placeholders : names;
            to.add(placeholder ? name.substring(1, name.length() - PLACEHOLDER.length()) : name);
            if (to.size() > MAX_FILES) {
                to.pollLast();
                excess[0] = 1;
            }
        });
        List<Entry> files = new ArrayList<>();
        int unusable = 0;
        for (String name : names) {
            Stat stat;
            try {
                stat = access.stat(name);
            } catch (Failure | IllegalArgumentException e) {
                unusable++;
                files.add(new Entry(name, 0, 0, 0)); // reading it tells why
                continue;
            }
            if (stat != null && stat.hidden()) {
                continue;
            }
            if (stat == null || !stat.regular()) {
                unusable++;
                files.add(new Entry(name, 0, 0, 0));
            } else if (!stat.local()) {
                placeholders.add(name);
            } else {
                Stamp stamp = stat.stamp();
                files.add(new Entry(name, stamp.size(), stamp.seconds(), stamp.nanos()));
            }
        }
        // a placeholder of a file that is no snapshot is nobody's business
        placeholders.removeIf(name -> !isLikeSnapshot(name));
        return new Scan(List.copyOf(files), excess[0], more, List.copyOf(placeholders), unusable, null, List.of());
    }

    /** Whether a name is that of a snapshot or like a sync tool's copy of one. */
    public static boolean isLikeSnapshot(String name) {
        return name.toLowerCase(Locale.ROOT).contains(SUFFIX);
    }

    private static boolean isCanonical(String name) {
        return name.endsWith(SUFFIX) && DEVICE.matcher(name.substring(0, name.length() - SUFFIX.length())).matches();
    }

    /** Whether nothing has this name; false as well if the system does not tell. */
    public boolean isAbsent(String name) throws IOException {
        try {
            return access.stat(name) == null;
        } catch (Failure e) {
            return e.why() == FolderAccess.Cause.GONE;
        }
    }

    private boolean exists(String name) throws IOException {
        try {
            return access.stat(name) != null;
        } catch (Failure e) {
            return false;
        }
    }

    /**
     * Whether there may be snapshots in the folder, of any device: a name like one or like a sync tool's copy of one, a
     * file that is not downloaded, or more names than were looked at.
     */
    public boolean mayHoldSnapshots() throws IOException {
        Scan scan = scan(Set.of());
        return scan.more() || scan.excess() > 0 || !scan.notDownloaded().isEmpty()
                || scan.files().stream().anyMatch(file -> file.name().toLowerCase(Locale.ROOT).contains(SUFFIX));
    }

    /** Adds a name and keeps the first {@link #MAX_FILES}. */
    private static void add(TreeSet<String> names, String name) {
        names.add(name);
        if (names.size() > MAX_FILES) {
            names.pollLast();
        }
    }

    /** Passes on the first {@link #MAX_LISTED} entries, null for one without a usable name; true if there are more. */
    private boolean list(Consumer<String> names) throws IOException {
        int[] listed = {0};
        access.list(name -> {
            if (++listed[0] > MAX_LISTED) {
                return false;
            }
            names.accept(name);
            return true;
        });
        return listed[0] > MAX_LISTED;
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
     * @param bytesRead how many bytes were read from the folder, whatever came of it
     * @param sha256  the hash of the whole file if its tag is wrong, to know the content again; else null (a file
     *                refused before that was not read to its end)
     * @param payload if {@code VERIFIED} the local copy of the payload, the caller's to delete; else null
     */
    public record Pulled(String name, Status status, String reason, Envelope.Header header, long size, long bytesRead,
                         String sha256, Path payload, Stamp stamp) {
    }

    private Pulled refused(String name, Status status, Stat stat) {
        return refused(name, status, null, null, stat);
    }

    private Pulled refused(String name, Status status, String reason, Envelope.Header header, Stat stat) {
        return new Pulled(name, status, reason, header, stat == null ? 0 : stat.stamp().size(), bytesRead, null, null, null);
    }

    /**
     * Takes one file into a private local copy and checks its tag there (3.6 steps 0 to 3).
     *
     * @param epoch           the epoch that {@code snapshotKey} belongs to, 16 hex digits
     * @param snapshotKey     gives an array of its own, which is wiped here. Asked only once nothing of the file is read
     *                        from the folder any more: the folder may hang, and a key must not wait for it. What it throws
     *                        ends the call, and no copy stays
     * @param temporaryFolder an existing, private folder of this device; it receives the payload of a verified file,
     *                        and nothing stays there of any other
     * @param known           tells from the header whether to skip the rest. The header is <b>not</b> authenticated:
     *                        only fields of a file that verified earlier are a reason to skip
     * @throws IOException if the local copy cannot be written or read; whatever is wrong with the file itself is a status
     */
    public Pulled read(String name, String epoch, Supplier<byte[]> snapshotKey, Path temporaryFolder,
                         Predicate<Envelope.Header> known) throws IOException {
        return read(name, epoch, snapshotKey, temporaryFolder, known, other -> false);
    }

    /**
     * @param hashed asked for a file of another epoch: whether it is to be read to its end for its {@link Pulled#sha256}. Nothing
     *               of it is kept
     */
    public Pulled read(String name, String epoch, Supplier<byte[]> snapshotKey, Path temporaryFolder,
                         Predicate<Envelope.Header> known, Predicate<Envelope.Header> hashed) throws IOException {
        bytesRead = 0;
        try {
            Stat named = access.stat(name);
            if (named == null) {
                return refused(name, Status.GONE, null);
            }
            if (!named.regular() || !named.local()) {
                return refused(name, named.regular() ? Status.NOT_DOWNLOADED : Status.NOT_REGULAR, null);
            }
            long file = access.open(name);
            try {
                return read(name, file, epoch, snapshotKey, temporaryFolder, known, hashed);
            } finally {
                closeQuietly(file);
            }
        } catch (Failure e) {
            return refused(name, switch (e.why()) {
                case GONE -> Status.GONE;
                case NOT_REGULAR -> Status.NOT_REGULAR;
                case BUSY -> Status.CHANGING;
                case EXISTS, OTHER -> Status.UNREADABLE;
            }, null);
        }
    }

    /** Only the header of a file, which nothing vouches for: {@code OTHER_EPOCH} with a header, or why there is none. */
    public Pulled header(String name) throws IOException {
        return read(name, "", null, null, header -> true);
    }

    private Pulled read(String name, long file, String epoch, Supplier<byte[]> snapshotKey, Path temporaryFolder,
                          Predicate<Envelope.Header> known, Predicate<Envelope.Header> hashed) throws IOException {
        Stat stat = access.stat(file); // of the open file: what the name stood for a moment ago does not count
        if (!stat.regular() || !stat.local()) {
            return refused(name, stat.regular() ? Status.NOT_DOWNLOADED : Status.NOT_REGULAR, stat);
        }
        long size = stat.stamp().size();
        if (size > maxPayload + Envelope.MAX_HEADER + Envelope.TAG) {
            return refused(name, Status.TOO_LARGE, stat);
        }
        needBuffer();
        Envelope.Header header;
        try {
            int first = (int) Math.min(size, Envelope.FIXED);
            if (!fill(file, 0, first)) {
                return refused(name, Status.CHANGING, stat);
            }
            int headerLength = Envelope.headerLength(buffer, size);
            if (size - headerLength - Envelope.TAG > maxPayload) {
                return refused(name, Status.TOO_LARGE, stat);
            }
            if (!fill(file, first, headerLength)) {
                return refused(name, Status.CHANGING, stat);
            }
            header = Envelope.parse(buffer, size);
        } catch (Envelope.Refused e) {
            if (changed(file, stat)) {
                return refused(name, Status.CHANGING, stat);
            }
            boolean other = e.reason().equals("truncated") || e.reason().equals("magic");
            return refused(name, other ? Status.NOT_A_SNAPSHOT : Status.DAMAGED, e.reason(), null, stat);
        }
        if (!header.epochHex().equals(epoch)) {
            return hashed.test(header) ? hash(name, file, stat, header)
                    : refused(name, Status.OTHER_EPOCH, null, header, stat);
        }
        if (known.test(header)) {
            return refused(name, Status.KNOWN, null, header, stat);
        }
        return copy(name, file, stat, header, snapshotKey, temporaryFolder);
    }

    /** Of a file whose header, which lies in the buffer, names another epoch. */
    private Pulled hash(String name, long file, Stat stat, Envelope.Header header) throws IOException {
        MessageDigest whole = sha256();
        whole.update(buffer, 0, header.headerLength());
        for (long left = stat.stamp().size() - header.headerLength(); left > 0; ) {
            int count = readOn(file, 0, (int) Math.min(left, buffer.length));
            if (count <= 0) {
                return refused(name, Status.CHANGING, stat);
            }
            whole.update(buffer, 0, count);
            left -= count;
        }
        if (readOn(file, 0, 1) > 0 || changed(file, stat)) {
            return refused(name, Status.CHANGING, stat);
        }
        return new Pulled(name, Status.OTHER_EPOCH, null, header, stat.stamp().size(), bytesRead,
                HexFormat.of().formatHex(whole.digest()), null, stat.stamp());
    }

    /** Copies the payload, then computes the tag over the copy, whose bytes are those used later; the buffer holds the header. */
    private Pulled copy(String name, long file, Stat stat, Envelope.Header header, Supplier<byte[]> snapshotKey,
                          Path temporaryFolder) throws IOException {
        Path copy = Files.createTempFile(temporaryFolder, "pull-", ".db"); // 600 where there are modes
        boolean verified = false;
        try {
            if (System.getProperty("os.name", "").startsWith("Windows")) {
                WindowsSecurity.setPrivate(copy, false, List.of(WindowsSecurity.currentUser()));
            }
            byte[] headerBytes = Arrays.copyOf(buffer, header.headerLength());
            if (!fill(file, 0, Envelope.TAG)) {
                return refused(name, Status.CHANGING, stat);
            }
            byte[] tag = Arrays.copyOf(buffer, Envelope.TAG);
            try (FileChannel out = FileChannel.open(copy, StandardOpenOption.WRITE)) {
                for (long left = header.payloadLength(); left > 0; ) {
                    int count = readOn(file, 0, (int) Math.min(left, buffer.length));
                    if (count <= 0) {
                        return refused(name, Status.CHANGING, stat);
                    }
                    ByteBuffer bytes = ByteBuffer.wrap(buffer, 0, count);
                    while (bytes.hasRemaining()) {
                        out.write(bytes);
                    }
                    left -= count;
                }
            }
            if (readOn(file, 0, 1) > 0 || changed(file, stat)) {
                return refused(name, Status.CHANGING, stat);
            }
            verified = MessageDigest.isEqual(tag, tagOf(headerBytes, copy, header.payloadLength(), snapshotKey));
            if (verified) {
                return new Pulled(name, Status.VERIFIED, null, header, stat.stamp().size(), bytesRead, null, copy, stat.stamp());
            }
            // only a wrong tag costs this pass
            MessageDigest whole = sha256();
            whole.update(headerBytes);
            whole.update(tag);
            try (InputStream in = Files.newInputStream(copy)) {
                for (int count; (count = in.read(buffer)) > 0; ) {
                    whole.update(buffer, 0, count);
                }
            }
            return new Pulled(name, Status.DAMAGED, "tag", header, stat.stamp().size(), bytesRead,
                    HexFormat.of().formatHex(whole.digest()), null, null);
        } finally {
            if (!verified) {
                Files.deleteIfExists(copy);
            }
        }
    }

    /** The key exists only in here, where nothing but this computer's own disk is waited for. */
    private byte[] tagOf(byte[] header, Path copy, long length, Supplier<byte[]> snapshotKey) throws IOException {
        try (InputStream in = Files.newInputStream(copy)) {
            byte[] key = snapshotKey.get();
            try (Hmac hmac = Envelope.tagger(key)) {
                hmac.update(header);
                long read = 0;
                for (int count; (count = in.read(buffer)) > 0; read += count) {
                    hmac.update(buffer, 0, count);
                }
                if (read != length) { // this computer's fault, not the file's
                    throw new IOException("The local copy " + copy + " was changed");
                }
                return hmac.doFinal();
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }
    }

    /** Reads the file on until the buffer is filled from {@code from} to {@code to}; false if it ends before. */
    private boolean fill(long file, int from, int to) throws IOException {
        for (int at = from; at < to; ) {
            int count = readOn(file, at, to - at);
            if (count <= 0) {
                return false;
            }
            at += count;
        }
        return true;
    }

    private int readOn(long file, int offset, int length) throws IOException {
        int count = access.read(file, buffer, offset, length);
        bytesRead += Math.max(0, count);
        return count;
    }

    private void needBuffer() {
        if (buffer == null) {
            buffer = new byte[64 * 1024];
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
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

        public TooLargeException() {
            super("The snapshot is larger than the other devices accept.");
        }
    }

    /**
     * Puts this device's snapshot into the folder (3.5 steps 3 to 5): a transient file that did not exist before,
     * brought to the disk, then renamed in one step over {@code <device>.hlsync}. The others see the previous
     * snapshot or this one, never a part. Afterwards the local file is deleted (if that fails it stays until the
     * temporary folder is emptied); if publishing fails it stays, and the previous snapshot with it.
     *
     * @param device   this device's id
     * @param snapshot a local file with the whole envelope
     * @throws TooLargeException if the others would refuse it for its size
     */
    public void publish(String device, Path snapshot) throws IOException {
        publish(device, snapshot, () -> true);
    }

    /**
     * {@link #publish(String, Path)}, unless the answer is no when all is written: copying to a slow folder takes long,
     * and by then another process may have published a later snapshot of this device.
     *
     * @return whether it was published
     */
    public boolean publish(String device, Path snapshot, BooleanSupplier stillWanted) throws IOException {
        if (!DEVICE.matcher(device).matches()) {
            throw new IllegalArgumentException("not a device id");
        }
        needBuffer();
        try (FileChannel in = FileChannel.open(snapshot, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            long size = in.size();
            requireEnvelope(in, size, device);
            deleteStale(device);
            SecureRandom random = new SecureRandom();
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
                if (!stillWanted.getAsBoolean()) {
                    return false;
                }
                access.rename(name, device + SUFFIX);
                published = true;
            } finally {
                if (!published) {
                    deleteTransient(name, Long.MAX_VALUE);
                }
            }
        }
        access.syncFolder();
        try {
            Files.deleteIfExists(snapshot);
        } catch (IOException e) {
            // the snapshot is published: a failure here must not say otherwise
        }
        return true;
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
        list(name -> {
            if (name != null && own.matcher(name).matches()) {
                names.add(name);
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
